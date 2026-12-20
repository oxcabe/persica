//! Authorization-code with PKCE verification suite.
//!
//! This module drives one complete authorization-code flow with PKCE against a
//! running server: it reads the discovery document and the key set, verifies
//! protocol refusals, requests an authorization, submits the fixture
//! credential, approves consent, reads the redirect, posts the code exchange,
//! verifies the access token, tests replay and verifier refusals, and runs a
//! concurrent over-the-socket code-redemption race.
//!
//! The independent token verifier in [`crate::token`] checks every issued
//! access token without sharing serializer code with the server.
//!
//! # Security Invariant
//!
//! This suite trusts only the certificate path passed by its caller and opens
//! one TLS 1.3 HTTP/2 connection per request. It follows no redirects, posts
//! credentials only to endpoints whose origin matches the base URL, and omits
//! codes, tokens, cookies, and claim values from all report output.

use std::path::Path;
use std::sync::Barrier;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::Method;
use http::header::{
    CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderValue, LOCATION, PRAGMA, SET_COOKIE,
};
use serde_json::Value;

use crate::check::{Assertion, Failure, check_document_response, key_set_assertions};
use crate::scan::{self, form, parameter, push_pair};
use crate::token::{self, Expected};
use crate::url::Url;
use crate::wire::{self, Request, Response};

/// Summary returned after all authorization-code assertions pass.
///
/// # Security Invariant
///
/// Recorded lines carry only assertion descriptions and rule identifiers, never
/// raw authorization codes, access tokens, cookies, or credential values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteReport {
    /// The total number of assertions that executed and passed.
    pub assertions: usize,
    /// The ordered human-readable verdict lines recorded during execution.
    pub lines: Vec<String>,
}

/// The well-known path that RFC 8414 section 3.1 defines for a root issuer.
const OAUTH_WELL_KNOWN: &str = "/.well-known/oauth-authorization-server";

/// The client identifier that the sample configuration registers.
const CLIENT_ID: &str = "sample-app";

/// The redirect URI that the sample client registers.
const REDIRECT_URI: &str = "http://127.0.0.1:5173/callback";

/// The scope that the sample client registers.
const SCOPE: &str = "example:read";

/// The resource indicator that the sample client registers as its audience.
const AUDIENCE: &[&str] = &["https://api.example.test"];

/// The access token lifetime that the sample configuration sets, in seconds.
const LIFETIME_SECONDS: u64 = 300;

/// The principal name that the committed fixture credential belongs to.
const PRINCIPAL_NAME: &str = "demo";

/// The password that the committed fixture credential verifies.
///
/// This value is a development fixture published in the repository guide.
const PRINCIPAL_PASSWORD: &str = "demo-password-for-development";

/// The cookie that binds a parked request to its browser.
const CORRELATOR_COOKIE: &str = "__Host-persica-correlator";

/// The cookie that carries the session identifier.
const SESSION_COOKIE: &str = "__Host-persica-session";

/// The media type of a posted form.
const FORM: &str = "application/x-www-form-urlencoded";

/// The longest cookie or redirect value that the checker reads, in bytes.
const MAX_COOKIE_BYTES: usize = 2_048;

/// The length of one minted state or verifier, in bytes.
const MINTED_BYTES: usize = 32;

/// The rule that a transport step produced no response.
const TRANSPORT: &str = "flow.transport";
/// The rule that a discovery or key set document is unusable.
const DOCUMENT: &str = "flow.document";
/// The rule that an advertised endpoint names another origin.
const ORIGIN: &str = "flow.origin";
/// The rule that the published issuer does not equal the requested origin.
const ISSUER: &str = "flow.issuer";
/// The rule that an authorization request or its refusal has the wrong shape.
const AUTHORIZE: &str = "flow.authorize";
/// The rule that the page and the cookie disagree about the handle.
const CORRELATION: &str = "flow.correlation";
/// The rule that the sign-in answer has the wrong shape.
const SIGN_IN: &str = "flow.sign-in";
/// The rule that the consent answer has the wrong shape.
const CONSENT: &str = "flow.consent";
/// The rule that the redirect carries an invalid destination or parameters.
const REDIRECT: &str = "flow.redirect";
/// The rule that the token answer has the wrong shape, headers, or claims.
const TOKEN: &str = "flow.token";
/// The rule that the operating system entropy source or wall clock failed.
const ENTROPY: &str = "flow.entropy";

/// Runs the authorization-code with PKCE verification suite against `base_url`.
///
/// Returns a [`SuiteReport`] containing the total assertion count and recorded
/// verdict lines when every assertion passes.
///
/// # Security Invariant
///
/// Refuses non-`https` URLs and URLs carrying paths, queries, or fragments
/// before contacting the network. Posts credentials only to endpoints on the
/// base origin while trusting only `trust_cert`.
///
/// # Errors
///
/// Returns an error string when `base_url` is not a valid `https` origin or
/// when any protocol, signature, replay, or concurrency assertion fails.
pub fn run(base_url: &str, trust_cert: &Path) -> Result<SuiteReport, String> {
    let base = base_url.trim_end_matches('/');
    let Some(url) = Url::parse(base) else {
        return Err(String::from(
            "authorization-code-check: the base URL is not absolute",
        ));
    };
    if !url.scheme().eq_ignore_ascii_case("https") {
        return Err(String::from(
            "authorization-code-check: the check speaks TLS only, so the base URL uses https",
        ));
    }
    if url.has_query() || url.has_fragment() || !(url.path().is_empty() || url.path() == "/") {
        return Err(String::from(
            "authorization-code-check: the base URL must name an origin with no path, query, or fragment",
        ));
    }

    let mut report = Report::default();
    report
        .lines
        .push(format!("ok: the base URL {base} names an origin"));
    report.assertions += 1;
    match check(&mut report, base, &url, trust_cert) {
        Ok(()) => Ok(SuiteReport {
            assertions: report.assertions,
            lines: report.lines,
        }),
        Err(refusal) => Err(format!(
            "authorization-code-check failed after {} assertions ({}: {}):\n{}",
            report.assertions,
            refusal.rule,
            refusal.detail,
            report.lines.join("\n")
        )),
    }
}

/// One assertion refusal naming a rule and a structural detail.
///
/// # Security Invariant
///
/// Neither field carries a received token, code, cookie, or claim value, so a
/// failure report discloses no secret material.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Refusal {
    /// The rule that the assertion broke.
    rule: &'static str,
    /// The structural detail that the rule found.
    detail: String,
}

impl Refusal {
    /// Builds one refusal.
    ///
    /// # Security Invariant
    ///
    /// The detail names a rule and a shape without interpolating received text.
    fn new(rule: &'static str, detail: impl Into<String>) -> Refusal {
        Refusal {
            rule,
            detail: detail.into(),
        }
    }
}

/// The assertions that ran and the lines recorded for the report.
///
/// # Security Invariant
///
/// A failing assertion always records its description and every failure rule,
/// even when quiet mode suppresses passing lines.
#[derive(Default)]
struct Report {
    /// The number of assertions that ran.
    assertions: usize,
    /// Whether passing assertions record nothing.
    quiet: bool,
    /// The ordered lines captured during the run.
    lines: Vec<String>,
}

impl Report {
    /// Records one assertion outcome and returns any refusal.
    fn check(&mut self, description: &str, outcome: Result<(), Refusal>) -> Result<(), Refusal> {
        self.assertions += 1;
        match outcome {
            Ok(()) => {
                if !self.quiet {
                    self.lines.push(format!("ok: {description}"));
                }
                Ok(())
            }
            Err(refusal) => {
                self.lines.push(format!("FAIL: {description}"));
                self.lines
                    .push(format!("  {}: {}", refusal.rule, refusal.detail));
                Err(refusal)
            }
        }
    }

    /// Records every assertion and every failure in a rule set.
    fn rule_set(&mut self, assertions: Vec<Assertion>) -> Result<(), Refusal> {
        let mut first_refusal = None;
        for assertion in assertions {
            self.assertions += 1;
            if assertion.failures().is_empty() {
                if !self.quiet {
                    self.lines.push(format!("ok: {}", assertion.description()));
                }
                continue;
            }
            self.lines
                .push(format!("FAIL: {}", assertion.description()));
            for failure in assertion.failures() {
                self.lines
                    .push(format!("  {}: {}", failure.rule(), failure.detail()));
                if first_refusal.is_none() {
                    first_refusal = Some(Refusal::new(failure.rule(), failure.detail().to_owned()));
                }
            }
        }
        match first_refusal {
            None => Ok(()),
            Some(refusal) => Err(refusal),
        }
    }

    /// Records one assertion and returns the required value when present.
    fn required<T>(
        &mut self,
        description: &str,
        value: Option<T>,
        rule: &'static str,
        detail: &'static str,
    ) -> Result<T, Refusal> {
        let outcome = if value.is_some() {
            Ok(())
        } else {
            Err(Refusal::new(rule, detail))
        };
        self.check(description, outcome)?;
        value.ok_or_else(|| Refusal::new(rule, detail))
    }

    /// Sets whether passing assertions record nothing.
    fn quiet(&mut self, quiet: bool) {
        self.quiet = quiet;
    }
}

/// The endpoints that the discovery document advertises.
///
/// # Security Invariant
///
/// Every endpoint URL passed the base-origin check before this value was
/// constructed, so subsequent requests cannot leave the configured origin.
struct Endpoints {
    /// The issuer identifier that this deployment publishes.
    issuer: String,
    /// The authorization endpoint URL.
    authorization: String,
    /// The token endpoint URL.
    token: String,
    /// The key set URL.
    key_set: String,
    /// The signing algorithms that the discovery document lists.
    algorithms: Vec<String>,
}

/// One authorization code and the PKCE verifier that redeems it.
struct Grant {
    /// The authorization code returned in the redirect.
    code: String,
    /// The PKCE code verifier bound to the authorization request.
    verifier: String,
}

/// The refusal shape that one authorization refusal test expects.
enum ExpectedRefusal {
    /// The endpoint must refuse directly without a `Location` header.
    NoLocation {
        /// The expected HTTP status code.
        status: u16,
    },
    /// The endpoint must redirect to the registered redirect URI with an error
    /// query parameter.
    ErrorRedirect {
        /// The expected OAuth 2.1 `error` code.
        code: &'static str,
    },
}

/// Drives every assertion of the authorization-code check.
fn check(report: &mut Report, base: &str, base_url: &Url<'_>, trust: &Path) -> Result<(), Refusal> {
    let discovery = document(
        report,
        trust,
        "the discovery document",
        &format!("{base}{OAUTH_WELL_KNOWN}"),
    )?;
    let endpoints = endpoints(report, base, base_url, &discovery)?;
    let key_set = document(report, trust, "the key set", &endpoints.key_set)?;
    let algorithms: Vec<&str> = endpoints.algorithms.iter().map(String::as_str).collect();
    report.rule_set(key_set_assertions(&key_set, &algorithms))?;

    refusals(report, trust, &endpoints)?;

    let grant = authorize(report, trust, &endpoints, &mint(MINTED_BYTES)?)?;
    let token = exchange(report, trust, &endpoints, &grant)?;
    verify_token(report, &endpoints, &key_set, &token)?;

    report.check(
        "a second redemption of the same code answers invalid_grant",
        refusal_exchange(trust, &endpoints, &grant),
    )?;

    report.quiet(true);
    let wrong = authorize(report, trust, &endpoints, &mint(MINTED_BYTES)?)?;
    report.quiet(false);
    report.check(
        "a code redeemed with another verifier answers invalid_grant",
        {
            let other = mint(MINTED_BYTES)?;
            refusal_exchange(
                trust,
                &endpoints,
                &Grant {
                    code: wrong.code,
                    verifier: other,
                },
            )
        },
    )?;

    report.quiet(true);
    let second = authorize(report, trust, &endpoints, &mint(MINTED_BYTES)?)?;
    let second_token = exchange(report, trust, &endpoints, &second)?;
    let second_verification = verify_token(report, &endpoints, &key_set, &second_token);
    report.quiet(false);
    report.check(
        "a second authorization completes with a fresh code",
        if second.code != grant.code {
            Ok(())
        } else {
            Err(Refusal::new(
                REDIRECT,
                "the second authorization returned the same code as the first",
            ))
        },
    )?;
    report.check(
        "the second token passes every token assertion",
        second_verification,
    )?;
    report.check(
        "two grants carry distinct token identifiers",
        another_identifier(&token, &second_token),
    )?;

    report.quiet(true);
    let raced = authorize(report, trust, &endpoints, &mint(MINTED_BYTES)?)?;
    report.quiet(false);
    if let Some(winning_token) = concurrent_redemption_race(report, trust, &endpoints, &raced)? {
        report.quiet(true);
        let race_verification = verify_token(report, &endpoints, &key_set, &winning_token);
        report.quiet(false);
        report.check(
            "the token from the concurrent redemption race passes every token assertion",
            race_verification,
        )?;
    } else {
        report.check(
            "the concurrent redemption race failed closed with zero tokens issued",
            Ok(()),
        )?;
    }

    Ok(())
}

/// Races two simultaneous `/oauth2/token` requests over separate connections
/// for one authorization code and verifies that at most one succeeds and every
/// remaining request answers `400 invalid_grant`.
///
/// # Security Invariant
///
/// Both threads wait on a [`Barrier`] before sending their HTTP/2 requests so
/// the server processes concurrent code redemption over real sockets. At most
/// one exchange succeeds with HTTP 200 and every remaining exchange fails with
/// HTTP 400 `invalid_grant`. When the losing replay revokes the grant before
/// the winning exchange commits token issuance, both requests fail closed with
/// `400 invalid_grant`, which satisfies RFC 6749 section 4.1.2 strictly.
fn concurrent_redemption_race(
    report: &mut Report,
    trust: &Path,
    endpoints: &Endpoints,
    grant: &Grant,
) -> Result<Option<String>, Refusal> {
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", grant.code.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", CLIENT_ID),
        ("code_verifier", grant.verifier.as_str()),
    ]);
    let barrier = Barrier::new(2);
    let (first, second) = std::thread::scope(|scope| {
        let left = {
            let barrier = &barrier;
            let body = body.as_str();
            let token_url = endpoints.token.as_str();
            scope.spawn(move || {
                barrier.wait();
                post(trust, token_url, "", body)
            })
        };
        let right = {
            let barrier = &barrier;
            let body = body.as_str();
            let token_url = endpoints.token.as_str();
            scope.spawn(move || {
                barrier.wait();
                post(trust, token_url, "", body)
            })
        };
        (
            left.join().expect("the first race thread completes"),
            right.join().expect("the second race thread completes"),
        )
    });

    let first = first?;
    let second = second?;
    let mut winners = Vec::new();
    let mut invalid_grants = 0_usize;
    let mut unexpected = 0_usize;

    for response in [first, second] {
        if response.status() == 200 {
            match extract_access_token(&response) {
                Ok(token) => winners.push(token),
                Err(_) => unexpected += 1,
            }
        } else if is_invalid_grant_response(&response) {
            invalid_grants += 1;
        } else {
            unexpected += 1;
        }
    }

    let verdict = if winners.len() <= 1 && winners.len() + invalid_grants == 2 && unexpected == 0 {
        Ok(())
    } else {
        Err(Refusal::new(
            TOKEN,
            format!(
                "concurrent redemption produced {} successes, {} invalid_grant refusals, and {} unexpected answers",
                winners.len(),
                invalid_grants,
                unexpected
            ),
        ))
    };
    let description = if winners.is_empty() && invalid_grants == 2 && unexpected == 0 {
        "concurrent redemption of one code failed closed with two 400 invalid_grant refusals"
    } else {
        "concurrent redemption of one code produces exactly one 200 and one 400 invalid_grant"
    };
    report.check(description, verdict)?;
    Ok(winners.pop())
}

/// Reads one document, asserts its status and media type, and parses it.
fn document(report: &mut Report, trust: &Path, label: &str, url: &str) -> Result<Value, Refusal> {
    let response = wire::get(url, Some(trust)).map_err(|error| {
        Refusal::new(
            TRANSPORT,
            format!("{label} could not be read: {}", error.detail()),
        )
    })?;
    let description = format!("{label} answers 200 with a JSON media type");
    let failures = check_document_response(label, response.status(), response.content_type());
    report.check(&description, outcome(&failures))?;
    serde_json::from_slice::<Value>(response.body()).map_err(|error| {
        Refusal::new(
            DOCUMENT,
            format!(
                "{label} is not JSON at line {} column {}",
                error.line(),
                error.column()
            ),
        )
    })
}

/// Reads the endpoint members and asserts that each carries the base origin.
fn endpoints(
    report: &mut Report,
    base: &str,
    base_url: &Url<'_>,
    discovery: &Value,
) -> Result<Endpoints, Refusal> {
    let member = |name: &str| -> Result<String, Refusal> {
        discovery
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                Refusal::new(
                    DOCUMENT,
                    format!("the discovery document carries no string {name} member"),
                )
            })
    };
    let issuer = member("issuer")?;
    let endpoints = Endpoints {
        authorization: member("authorization_endpoint")?,
        token: member("token_endpoint")?,
        key_set: member("jwks_uri")?,
        algorithms: discovery
            .get("id_token_signing_alg_values_supported")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            }),
        issuer,
    };

    report.check(
        "the discovery document publishes the issuer of the base URL",
        if endpoints.issuer == base {
            Ok(())
        } else {
            Err(Refusal::new(
                ISSUER,
                "the issuer member does not equal the base URL",
            ))
        },
    )?;

    for (name, url) in [
        ("authorization_endpoint", &endpoints.authorization),
        ("token_endpoint", &endpoints.token),
        ("jwks_uri", &endpoints.key_set),
    ] {
        report.check(
            &format!("the endpoint at {name} carries the origin of the base URL"),
            if Url::parse(url).is_some_and(|parsed| parsed.origin() == base_url.origin()) {
                Ok(())
            } else {
                Err(Refusal::new(
                    ORIGIN,
                    format!("{name} names another origin than the base URL"),
                ))
            },
        )?;
    }
    Ok(endpoints)
}

/// Asserts the authorization refusals that the flow depends on.
///
/// # Security Invariant
///
/// Requests with an unregistered redirect URI must answer directly with status
/// 400 and no `Location` header, while requests with a valid client and
/// redirect URI that omit PKCE must redirect back to the exact registered
/// redirect URI with `error=invalid_request`, `state`, and `iss`.
fn refusals(report: &mut Report, trust: &Path, endpoints: &Endpoints) -> Result<(), Refusal> {
    let proof = challenge(&mint(MINTED_BYTES)?);
    let state = mint(MINTED_BYTES)?;
    let request = |redirect: &str, challenge: Option<&str>| -> String {
        let mut query = String::new();
        for (name, value) in [
            ("response_type", "code"),
            ("client_id", CLIENT_ID),
            ("redirect_uri", redirect),
            ("scope", SCOPE),
            ("state", state.as_str()),
        ] {
            push_pair(&mut query, name, value, '&');
        }
        if let Some(challenge) = challenge {
            push_pair(&mut query, "code_challenge", challenge, '&');
            push_pair(&mut query, "code_challenge_method", "S256", '&');
        }
        format!("{}?{query}", endpoints.authorization)
    };

    let cases = [
        (
            "an authorization request without a code challenge answers 303 with invalid_request",
            request(REDIRECT_URI, None),
            ExpectedRefusal::ErrorRedirect {
                code: "invalid_request",
            },
        ),
        (
            "an authorization request whose redirect value matches by prefix answers 400 with no location",
            request(&format!("{REDIRECT_URI}/extra"), Some(&proof)),
            ExpectedRefusal::NoLocation { status: 400 },
        ),
    ];

    for (description, url, expected) in cases {
        let response = wire::get(&url, Some(trust)).map_err(|error| {
            Refusal::new(
                TRANSPORT,
                format!(
                    "the authorization request could not be sent: {}",
                    error.detail()
                ),
            )
        })?;
        let verdict = match expected {
            ExpectedRefusal::NoLocation { status } => no_location(&response, status),
            ExpectedRefusal::ErrorRedirect { code } => {
                error_redirect(&response, code, &state, &endpoints.issuer)
            }
        };
        report.check(description, verdict)?;
    }
    Ok(())
}

/// Drives one authorization round and returns the code and its verifier.
fn authorize(
    report: &mut Report,
    trust: &Path,
    endpoints: &Endpoints,
    verifier: &str,
) -> Result<Grant, Refusal> {
    let state = mint(MINTED_BYTES)?;
    let proof = challenge(verifier);
    let mut query = String::new();
    for (name, value) in [
        ("response_type", "code"),
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("scope", SCOPE),
        ("state", state.as_str()),
        ("code_challenge", proof.as_str()),
        ("code_challenge_method", "S256"),
    ] {
        push_pair(&mut query, name, value, '&');
    }
    let url = format!("{}?{query}", endpoints.authorization);

    let page = wire::get(&url, Some(trust)).map_err(|error| {
        Refusal::new(
            TRANSPORT,
            format!(
                "the authorization request could not be sent: {}",
                error.detail()
            ),
        )
    })?;
    report.check(
        "the authorization request answers the sign-in form",
        page_status(&page, 200, "text/html", SIGN_IN),
    )?;
    let handle = report.required(
        "the sign-in form carries a handle field",
        page_handle(&page),
        CORRELATION,
        "the sign-in form carries no handle field with a usable value",
    )?;
    let correlator = report.required(
        "the sign-in answer sets the correlator cookie",
        cookie(&page, CORRELATOR_COOKIE),
        CORRELATION,
        "the answer sets no correlator cookie",
    )?;
    report.check(
        "the sign-in form carries the handle that the correlator cookie carries",
        if handle == correlator {
            Ok(())
        } else {
            Err(Refusal::new(
                CORRELATION,
                "the handle of the form differs from the value of the correlator cookie",
            ))
        },
    )?;

    let sign_in = post(
        trust,
        &endpoints.authorization,
        &cookies(&[(CORRELATOR_COOKIE, handle)]),
        &form(&[
            ("handle", handle),
            ("username", PRINCIPAL_NAME),
            ("password", PRINCIPAL_PASSWORD),
        ]),
    )?;
    report.check(
        "the fixture credential answers the consent prompt",
        page_status(&sign_in, 200, "text/html", CONSENT),
    )?;
    let consent_handle = report.required(
        "the consent prompt carries a handle field",
        page_handle(&sign_in),
        CORRELATION,
        "the consent prompt carries no handle field with a usable value",
    )?;
    let correlator = report.required(
        "the consent answer sets the correlator cookie",
        cookie(&sign_in, CORRELATOR_COOKIE),
        CORRELATION,
        "the answer sets no correlator cookie",
    )?;
    let session = report.required(
        "the consent answer sets the session cookie",
        cookie(&sign_in, SESSION_COOKIE),
        CORRELATION,
        "the answer sets no session cookie",
    )?;
    report.check(
        "the consent prompt carries a fresh rotated handle and the session cookie",
        if consent_handle == correlator && consent_handle != handle && !session.is_empty() {
            Ok(())
        } else if consent_handle == handle {
            Err(Refusal::new(
                CORRELATION,
                "the consent prompt reused the sign-in handle instead of rotating it",
            ))
        } else {
            Err(Refusal::new(
                CORRELATION,
                "the consent prompt and the correlator cookie disagree about the handle",
            ))
        },
    )?;

    let consent = post(
        trust,
        &endpoints.authorization,
        &cookies(&[
            (CORRELATOR_COOKIE, consent_handle),
            (SESSION_COOKIE, session),
        ]),
        &form(&[("handle", consent_handle), ("decision", "approve")]),
    )?;
    report.check(
        "the approval answers 303 with a location",
        redirect_status(&consent),
    )?;
    let location = report.required(
        "the approval answer carries a location header",
        consent.header(&LOCATION),
        REDIRECT,
        "the answer carries no location header",
    )?;
    report.check(
        "the location targets the exact registered redirect URI",
        exact_redirect_base(location, REDIRECT),
    )?;
    let code = report.required(
        "the location carries a code parameter",
        parameter(location, "code"),
        REDIRECT,
        "the location carries no code parameter, or it carries an error instead",
    )?;
    report.check(
        "the location carries the requested state and the configured issuer",
        if parameter(location, "state").as_deref() == Some(state.as_str())
            && parameter(location, "iss").as_deref() == Some(endpoints.issuer.as_str())
        {
            Ok(())
        } else {
            Err(Refusal::new(
                REDIRECT,
                "the state or the iss parameter differs from the value of the request",
            ))
        },
    )?;
    report.check("the code is a bounded base64url value", code_value(&code))?;
    Ok(Grant {
        code,
        verifier: verifier.to_owned(),
    })
}

/// Posts one code exchange and asserts the token answer member by member.
fn exchange(
    report: &mut Report,
    trust: &Path,
    endpoints: &Endpoints,
    grant: &Grant,
) -> Result<String, Refusal> {
    let response = post(
        trust,
        &endpoints.token,
        "",
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", grant.code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", CLIENT_ID),
            ("code_verifier", grant.verifier.as_str()),
        ]),
    )?;
    let failures = check_document_response(
        "the token answer",
        response.status(),
        response.content_type(),
    );
    report.check(
        "the code exchange answers 200 with a JSON media type",
        outcome(&failures),
    )?;
    let body = serde_json::from_slice::<Value>(response.body())
        .map_err(|_| Refusal::new(TOKEN, "the token answer is not JSON"))?;
    let access_token = body
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= token::MAX_TOKEN_BYTES)
        .ok_or_else(|| {
            Refusal::new(
                TOKEN,
                "the token answer carries no bounded access_token member",
            )
        })?;
    report.check(
        "the token answer names the bearer type",
        if body
            .get("token_type")
            .and_then(Value::as_str)
            .is_some_and(|value| value.eq_ignore_ascii_case("bearer"))
        {
            Ok(())
        } else {
            Err(Refusal::new(TOKEN, "the token_type member is not Bearer"))
        },
    )?;
    report.check(
        "the token answer carries the configured lifetime",
        if body.get("expires_in").and_then(Value::as_u64) == Some(LIFETIME_SECONDS) {
            Ok(())
        } else {
            Err(Refusal::new(
                TOKEN,
                "the expires_in member differs from the configured lifetime",
            ))
        },
    )?;
    report.check(
        "the token answer names the registered scope when it carries one",
        match body.get("scope") {
            None => Ok(()),
            Some(Value::String(value)) if value == SCOPE => Ok(()),
            Some(_) => Err(Refusal::new(
                TOKEN,
                "the scope member differs from the registered scope",
            )),
        },
    )?;
    report.check(
        "the token answer forbids caching with Cache-Control: no-store and Pragma: no-cache",
        if has_header_token(&response, &CACHE_CONTROL, "no-store")
            && has_header_token(&response, &PRAGMA, "no-cache")
        {
            Ok(())
        } else if !has_header_token(&response, &CACHE_CONTROL, "no-store") {
            Err(Refusal::new(
                TOKEN,
                "the answer carries no Cache-Control no-store directive token",
            ))
        } else {
            Err(Refusal::new(
                TOKEN,
                "the answer carries no Pragma no-cache directive token",
            ))
        },
    )?;
    Ok(access_token.to_owned())
}

/// Verifies one compact access token against the published key set and current
/// Unix timestamp.
fn verify_token(
    report: &mut Report,
    endpoints: &Endpoints,
    key_set: &Value,
    token: &str,
) -> Result<(), Refusal> {
    let now = unix_now()?;
    let expected = Expected {
        issuer: endpoints.issuer.as_str(),
        audience: AUDIENCE,
        scope: SCOPE,
        client_id: CLIENT_ID,
        lifetime_seconds: LIFETIME_SECONDS,
        now: Some(now),
        subject: Some(PRINCIPAL_NAME),
    };
    report.rule_set(token::check_token(token, &expected, key_set))
}

/// Asserts that redeeming `grant` answers HTTP 400 with `invalid_grant`.
fn refusal_exchange(trust: &Path, endpoints: &Endpoints, grant: &Grant) -> Result<(), Refusal> {
    let response = post(
        trust,
        &endpoints.token,
        "",
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", grant.code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", CLIENT_ID),
            ("code_verifier", grant.verifier.as_str()),
        ]),
    )?;
    if response.status() != 400 {
        return Err(Refusal::new(
            TOKEN,
            "the exchange did not answer status 400",
        ));
    }
    if !is_invalid_grant_response(&response) {
        return Err(Refusal::new(
            TOKEN,
            "the answer does not carry the invalid_grant error",
        ));
    }
    Ok(())
}

/// Reports whether a response is HTTP 400 with JSON `"error": "invalid_grant"`.
fn is_invalid_grant_response(response: &Response) -> bool {
    response.status() == 400
        && serde_json::from_slice::<Value>(response.body())
            .ok()
            .and_then(|body| {
                body.get("error")
                    .and_then(Value::as_str)
                    .map(|value| value == "invalid_grant")
            })
            == Some(true)
}

/// Extracts a bounded `access_token` string from a 200 token response.
fn extract_access_token(response: &Response) -> Result<String, Refusal> {
    let body = serde_json::from_slice::<Value>(response.body())
        .map_err(|_| Refusal::new(TOKEN, "the token answer is not JSON"))?;
    body.get("access_token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= token::MAX_TOKEN_BYTES)
        .map(str::to_owned)
        .ok_or_else(|| {
            Refusal::new(
                TOKEN,
                "the token answer carries no bounded access_token member",
            )
        })
}

/// Asserts that two tokens carry distinct `jti` identifiers.
fn another_identifier(first: &str, second: &str) -> Result<(), Refusal> {
    let identifier = |token: &str| {
        token::parse_claims(token)
            .and_then(|claims| claims.get("jti").and_then(Value::as_str).map(str::to_owned))
    };
    let (first, second) = (identifier(first), identifier(second));
    match (first, second) {
        (Some(first), Some(second)) if first != second => Ok(()),
        (Some(_), Some(_)) => Err(Refusal::new(
            token::TOKEN_JTI,
            "the two tokens carry the same identifier",
        )),
        _ => Err(Refusal::new(
            token::TOKEN_CLAIM_ABSENT,
            "a token carries no string jti claim",
        )),
    }
}

/// Posts one form request and returns the response.
fn post(trust: &Path, url: &str, cookie: &str, body: &str) -> Result<Response, Refusal> {
    let mut request =
        Request::new(Method::POST).with_header(CONTENT_TYPE, HeaderValue::from_static(FORM));
    if !cookie.is_empty() {
        let value = HeaderValue::from_str(cookie)
            .map_err(|_| Refusal::new(TRANSPORT, "the cookie header cannot be built"))?;
        request = request.with_header(COOKIE, value);
    }
    wire::send(
        url,
        Some(trust),
        &request.with_body(body.as_bytes().to_vec()),
    )
    .map_err(|error| {
        Refusal::new(
            TRANSPORT,
            format!("the request could not be sent: {}", error.detail()),
        )
    })
}

/// Converts a slice of check failures into a `Result`.
fn outcome(failures: &[Failure]) -> Result<(), Refusal> {
    match failures.first() {
        None => Ok(()),
        Some(failure) => Err(Refusal::new(failure.rule(), failure.detail().to_owned())),
    }
}

/// Verifies that a response redirects with `303` to the exact registered
/// redirect URI carrying `error`, `state`, and `iss` query parameters.
///
/// # Security Invariant
///
/// This function checks the exact base URI before `?` and parses query
/// parameters through [`scan::parameter`], so a substring match or fragment
/// parameter cannot satisfy the refusal check.
fn error_redirect(
    response: &Response,
    code: &str,
    expected_state: &str,
    expected_issuer: &str,
) -> Result<(), Refusal> {
    if response.status() != 303 {
        return Err(Refusal::new(
            AUTHORIZE,
            "the refusal does not answer with status 303",
        ));
    }
    let Some(location) = response.header(&LOCATION) else {
        return Err(Refusal::new(
            AUTHORIZE,
            "the refusal carries no location header",
        ));
    };
    exact_redirect_base(location, AUTHORIZE)?;
    if parameter(location, "error").as_deref() != Some(code) {
        return Err(Refusal::new(
            AUTHORIZE,
            "the redirect location does not carry the expected error parameter",
        ));
    }
    if parameter(location, "state").as_deref() != Some(expected_state) {
        return Err(Refusal::new(
            AUTHORIZE,
            "the error redirect does not echo the request state parameter",
        ));
    }
    if parameter(location, "iss").as_deref() != Some(expected_issuer) {
        return Err(Refusal::new(
            AUTHORIZE,
            "the error redirect does not carry the expected iss parameter",
        ));
    }
    Ok(())
}

/// Verifies that a response carries `status` and omits the `Location` header.
///
/// # Security Invariant
///
/// The `Location` header must be absent so an invalid client or redirect URI
/// never turns the authorization endpoint into an open redirector.
fn no_location(response: &Response, status: u16) -> Result<(), Refusal> {
    if response.status() != status {
        return Err(Refusal::new(
            AUTHORIZE,
            "the answer carries another status than the one the rule expects",
        ));
    }
    if response.header(&LOCATION).is_some() {
        return Err(Refusal::new(
            AUTHORIZE,
            "the refusal carries a location header",
        ));
    }
    Ok(())
}

/// Verifies that `location` is bounded and that its base before `?` equals
/// [`REDIRECT_URI`] byte for byte.
fn exact_redirect_base(location: &str, rule: &'static str) -> Result<(), Refusal> {
    if location.len() > MAX_COOKIE_BYTES {
        return Err(Refusal::new(rule, "the location header exceeds the bound"));
    }
    if location.split_once('?').map(|(base, _)| base) != Some(REDIRECT_URI) {
        return Err(Refusal::new(
            rule,
            "the location base does not equal the exact registered redirect URI",
        ));
    }
    Ok(())
}

/// Reports whether any header value for `name` carries `expected` as an exact
/// comma-separated directive token (ASCII case-insensitive).
fn has_header_token(response: &Response, name: &http::HeaderName, expected: &str) -> bool {
    response.header_values(name).any(|header| {
        header
            .split(',')
            .map(str::trim)
            .any(|token| token.eq_ignore_ascii_case(expected))
    })
}

/// Verifies a status code and media type without inspecting the response body.
fn page_status(
    response: &Response,
    status: u16,
    media: &str,
    rule: &'static str,
) -> Result<(), Refusal> {
    if response.status() != status {
        return Err(Refusal::new(
            rule,
            "the answer carries another status than the one the rule expects",
        ));
    }
    let held = response
        .content_type()
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(media));
    if !held {
        return Err(Refusal::new(
            rule,
            "the answer carries another media type than the one the rule expects",
        ));
    }
    Ok(())
}

/// Verifies a `303` status and a present `Location` header.
fn redirect_status(response: &Response) -> Result<(), Refusal> {
    if response.status() != 303 {
        return Err(Refusal::new(
            REDIRECT,
            "the approval did not answer status 303",
        ));
    }
    if response.header(&LOCATION).is_none() {
        return Err(Refusal::new(
            REDIRECT,
            "the answer carries no location header",
        ));
    }
    Ok(())
}

/// Verifies that `code` is a bounded unpadded base64url value of at least 16
/// bytes.
fn code_value(code: &str) -> Result<(), Refusal> {
    if code.len() > MAX_COOKIE_BYTES {
        return Err(Refusal::new(REDIRECT, "the code is longer than the bound"));
    }
    match URL_SAFE_NO_PAD.decode(code) {
        Ok(bytes) if bytes.len() >= 16 => Ok(()),
        _ => Err(Refusal::new(
            REDIRECT,
            "the code is not unpadded base64url of at least sixteen bytes",
        )),
    }
}

/// Returns the hidden `handle` input value from a served HTML page.
fn page_handle(response: &Response) -> Option<&str> {
    scan::hidden_field(response.body(), "handle")
}

/// Returns the value of cookie `name` from a `Set-Cookie` header.
fn cookie<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response.header_values(&SET_COOKIE).find_map(|header| {
        let (field, _) = header.split_once(';')?;
        let (field_name, value) = field.split_once('=')?;
        (field_name.trim() == name && !value.is_empty() && value.len() <= MAX_COOKIE_BYTES)
            .then_some(value)
    })
}

/// Formats cookie pairs into one `Cookie` request header value.
fn cookies(pairs: &[(&str, &str)]) -> String {
    let mut header = String::new();
    for (name, value) in pairs {
        if !header.is_empty() {
            header.push_str("; ");
        }
        header.push_str(name);
        header.push('=');
        header.push_str(value);
    }
    header
}

/// Returns the `S256` PKCE challenge for `verifier`.
fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(carozo_crypto::sha256(verifier.as_bytes()))
}

/// Mints one unpredictable unpadded base64url string of `length` random bytes.
fn mint(length: usize) -> Result<String, Refusal> {
    let mut bytes = vec![0_u8; length];
    getrandom::fill(&mut bytes).map_err(|_| {
        Refusal::new(
            ENTROPY,
            "the operating system entropy source is unavailable",
        )
    })?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Returns the current Unix timestamp in seconds.
fn unix_now() -> Result<u64, Refusal> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Refusal::new(ENTROPY, "the system clock precedes the Unix epoch"))
}
