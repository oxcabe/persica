//! Discovery metadata and JSON Web Key Set verification suite.
//!
//! This module fetches the OAuth 2.1 and OpenID Connect discovery documents and
//! the published key set from a running server, validates every rule in
//! [`crate::check`], and probes every advertised endpoint on the base origin.
//!
//! # Security Invariant
//!
//! This suite trusts only the certificate file that its caller provides, opens
//! one TLS 1.3 HTTP/2 connection per document, follows no redirects, sends no
//! credentials, and reports only rule names and structural failures rather than
//! raw document values.

use std::path::Path;

use serde_json::Value;

use crate::check::{
    DOCUMENT_JSON, DOCUMENT_UNREACHABLE, Failure, METADATA_ENDPOINT_UNDEFINED,
    check_document_response, check_endpoint_status, check_well_known, key_set_assertions,
    metadata_assertions,
};
use crate::url::Url;
use crate::wire::{self, Response};

/// The well-known path that RFC 8414 section 3.1 defines for a root issuer.
const OAUTH_WELL_KNOWN: &str = "/.well-known/oauth-authorization-server";

/// The well-known path that OpenID Connect Discovery section 4 defines for a
/// root issuer.
const OIDC_WELL_KNOWN: &str = "/.well-known/openid-configuration";

/// The endpoint members that the check requests with `GET`.
const ENDPOINT_MEMBERS: [&str; 8] = [
    "authorization_endpoint",
    "pushed_authorization_request_endpoint",
    "token_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "userinfo_endpoint",
    "end_session_endpoint",
    "jwks_uri",
];

/// Runs every discovery metadata and JWKS assertion against one server origin.
///
/// Returns the total number of assertions that passed when zero rules fail.
///
/// # Security Invariant
///
/// Refuses non-`https` URLs and URLs carrying paths, queries, or fragments
/// before opening a socket. Requests advertised endpoints and `jwks_uri` only
/// when their origin matches `base_url`.
///
/// # Errors
///
/// Returns an error string when `base_url` is not a valid `https` origin or
/// when any discovery, endpoint-probe, or JWKS assertion fails.
pub fn run(base_url: &str, trust_cert: &Path) -> Result<usize, String> {
    let base = base_url.trim_end_matches('/');
    let Some(url) = Url::parse(base) else {
        return Err(String::from("metadata-check: the base URL is not absolute"));
    };
    if !url.scheme().eq_ignore_ascii_case("https") {
        return Err(String::from(
            "metadata-check: the check speaks TLS only, so the base URL uses https",
        ));
    }
    if url.has_query() || url.has_fragment() || !(url.path().is_empty() || url.path() == "/") {
        return Err(String::from(
            "metadata-check: the base URL must name an origin with no path, query, or fragment",
        ));
    }

    let mut report = Report::default();
    report.assertions += 1;
    check(&mut report, base, &url, trust_cert);
    report.finish()
}

/// Runs every check against one origin.
///
/// # Security Invariant
///
/// Requests only the two well-known paths, the advertised endpoints, and the
/// key set that `jwks_uri` names, and only when each advertised URL shares the
/// origin of `base_url`.
fn check(report: &mut Report, base: &str, base_url: &Url<'_>, trust: &Path) {
    let oauth = fetch(
        report,
        "the OAuth well-known document answers 200 with a JSON media type",
        "the OAuth well-known document",
        &format!("{base}{OAUTH_WELL_KNOWN}"),
        trust,
    );
    let oidc = fetch(
        report,
        "the OpenID well-known document answers 200 with a JSON media type",
        "the OpenID well-known document",
        &format!("{base}{OIDC_WELL_KNOWN}"),
        trust,
    );
    if let (Some(oauth), Some(oidc)) = (&oauth, &oidc) {
        report.report(
            "both well-known paths answer the same bytes",
            &check_well_known(oauth.body(), oidc.body()),
        );
    }

    let document = match oauth.or(oidc) {
        Some(response) => response,
        None => return,
    };
    let Some(document) = parse(report, "the well-known document", &document) else {
        return;
    };
    for assertion in metadata_assertions(&document, base) {
        report.report(assertion.description(), assertion.failures());
    }

    for member in ENDPOINT_MEMBERS {
        let Some(url) = document.get(member).and_then(Value::as_str) else {
            continue;
        };
        let description = format!("the endpoint at {member} answers a defined status");
        if !same_origin(base_url, url) {
            report.report(
                &description,
                &[Failure::new(
                    METADATA_ENDPOINT_UNDEFINED,
                    format!("{member} names another origin, so the check did not request it"),
                )],
            );
            continue;
        }
        match wire::get(url, Some(trust)) {
            Ok(response) => {
                report.report(
                    &description,
                    &check_endpoint_status(member, response.status()),
                );
            }
            Err(error) => report.report(
                &description,
                &[Failure::new(
                    METADATA_ENDPOINT_UNDEFINED,
                    format!("{member} could not be fetched: {}", error.detail()),
                )],
            ),
        }
    }

    let Some(jwks_uri) = document.get("jwks_uri").and_then(Value::as_str) else {
        report.report(
            "the key set answers 200 with a JSON media type",
            &[Failure::new(
                DOCUMENT_UNREACHABLE,
                "jwks_uri is absent or is not a string, so no key set can be fetched",
            )],
        );
        return;
    };
    if !same_origin(base_url, jwks_uri) {
        report.report(
            "the key set answers 200 with a JSON media type",
            &[Failure::new(
                DOCUMENT_UNREACHABLE,
                "jwks_uri names another origin, so the check did not request it",
            )],
        );
        return;
    }
    let Some(key_set) = fetch(
        report,
        "the key set answers 200 with a JSON media type",
        "the key set",
        jwks_uri,
        trust,
    ) else {
        return;
    };
    let Some(key_set) = parse(report, "the key set", &key_set) else {
        return;
    };
    let algorithms: Vec<&str> = document
        .get("id_token_signing_alg_values_supported")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |values| {
            values.iter().filter_map(Value::as_str).collect()
        });
    for assertion in key_set_assertions(&key_set, &algorithms) {
        report.report(assertion.description(), assertion.failures());
    }
}

/// Reports whether a published URL carries the origin of the base URL.
fn same_origin(base: &Url<'_>, value: &str) -> bool {
    Url::parse(value).is_some_and(|url| url.origin() == base.origin())
}

/// Fetches one document and checks its status and media type.
fn fetch(
    report: &mut Report,
    description: &str,
    label: &str,
    url: &str,
    trust: &Path,
) -> Option<Response> {
    match wire::get(url, Some(trust)) {
        Ok(response) => {
            let failures =
                check_document_response(label, response.status(), response.content_type());
            report.report(description, &failures);
            if failures.is_empty() {
                Some(response)
            } else {
                None
            }
        }
        Err(error) => {
            report.report(
                description,
                &[Failure::new(
                    DOCUMENT_UNREACHABLE,
                    format!("{label} could not be fetched: {}", error.detail()),
                )],
            );
            None
        }
    }
}

/// Parses one document body as JSON.
fn parse(report: &mut Report, label: &str, response: &Response) -> Option<Value> {
    match serde_json::from_slice::<Value>(response.body()) {
        Ok(value) => Some(value),
        Err(error) => {
            report.report(
                &format!("{label} parses as JSON"),
                &[Failure::new(
                    DOCUMENT_JSON,
                    format!(
                        "{label} is not JSON at line {} column {}",
                        error.line(),
                        error.column()
                    ),
                )],
            );
            None
        }
    }
}

/// The assertions that ran and the failures that they found.
#[derive(Default)]
struct Report {
    /// The number of assertions that ran.
    assertions: usize,
    /// The recorded failure lines.
    failure_lines: Vec<String>,
}

impl Report {
    /// Records one assertion and every failure that it found.
    fn report(&mut self, description: &str, failures: &[Failure]) {
        self.assertions += 1;
        if failures.is_empty() {
            return;
        }
        self.failure_lines.push(format!("FAIL: {description}"));
        for failure in failures {
            self.failure_lines
                .push(format!("  {}: {}", failure.rule(), failure.detail()));
        }
    }

    /// Returns the total assertion count when zero failures occurred.
    fn finish(self) -> Result<usize, String> {
        if self.failure_lines.is_empty() {
            Ok(self.assertions)
        } else {
            Err(format!(
                "metadata-check failed ({} assertions):\n{}",
                self.assertions,
                self.failure_lines.join("\n")
            ))
        }
    }
}
