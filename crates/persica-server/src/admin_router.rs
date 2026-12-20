//! Exact linear router for the isolated `[admin]` listener.
//!
//! # Security invariant
//!
//! Compares paths byte for byte without URL decoding, dot-segment resolution,
//! or trailing-slash normalization. Single-segment identifier parameters are
//! parsed directly through [`ClientId::parse`], [`PrincipalId::parse`], or
//! [`PrincipalName::parse`] and reject slashes, percent-encoded separators,
//! dot-dot traversal, and empty segments.

use carozo::{ClientId, PasskeyCredentialId, PrincipalId, PrincipalName, TrustedIssuerId};
use http::Method;

/// Closed route set served by the isolated `[admin]` listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminRoute {
    /// `GET` and `POST /admin/v1/clients`.
    Clients,
    /// `GET`, `PUT`, and `DELETE /admin/v1/clients/{client_id}`.
    Client(ClientId),
    /// `PUT /admin/v1/clients/{client_id}/jwks`.
    ClientJwks(ClientId),
    /// `PUT /admin/v1/clients/{client_id}/status`.
    ClientStatus(ClientId),
    /// `GET` and `POST /admin/v1/trusted-issuers`.
    TrustedIssuers,
    /// `GET`, `PUT`, and `DELETE /admin/v1/trusted-issuers/{id}`.
    TrustedIssuer(TrustedIssuerId),
    /// `GET` and `POST /admin/v1/principals`.
    Principals,
    /// `GET`, `PUT`, and `DELETE /admin/v1/principals/{principal_id}`.
    Principal(PrincipalId),
    /// `GET /admin/v1/principals/{principal_id}/factors`.
    PrincipalFactors(PrincipalId),
    /// `DELETE /admin/v1/principals/{principal_id}/passkeys/{credential_id}`.
    PrincipalPasskey(PrincipalId, PasskeyCredentialId),
    /// `DELETE /admin/v1/principals/{principal_id}/totp`.
    PrincipalTotp(PrincipalId),
    /// `DELETE /admin/v1/lockouts/{principal_name}`.
    Lockout(PrincipalName),
    /// `GET /admin/v1/keys`.
    Keys,
    /// `POST /admin/v1/keys/stage`.
    KeyStage,
    /// `POST /admin/v1/keys/promote`.
    KeyPromote,
    /// `POST /admin/v1/keys/retire`.
    KeyRetire,
    /// `GET /admin/v1/audit`.
    Audit,
    /// `GET /admin/v1/tls`.
    Tls,
    /// `POST /admin/v1/tls/reload`.
    TlsReload,
    /// `GET /metrics`.
    Metrics,
}

impl AdminRoute {
    /// Returns the HTTP `Allow` header value for this route.
    #[must_use]
    pub const fn allowed_methods(&self) -> &'static str {
        match self {
            AdminRoute::Clients | AdminRoute::TrustedIssuers | AdminRoute::Principals => {
                "GET, POST"
            }
            AdminRoute::Client(_) | AdminRoute::TrustedIssuer(_) | AdminRoute::Principal(_) => {
                "GET, PUT, DELETE"
            }
            AdminRoute::ClientJwks(_) | AdminRoute::ClientStatus(_) => "PUT",
            AdminRoute::Lockout(_)
            | AdminRoute::PrincipalPasskey(_, _)
            | AdminRoute::PrincipalTotp(_) => "DELETE",
            AdminRoute::PrincipalFactors(_)
            | AdminRoute::Keys
            | AdminRoute::Audit
            | AdminRoute::Tls
            | AdminRoute::Metrics => "GET",
            AdminRoute::KeyStage
            | AdminRoute::KeyPromote
            | AdminRoute::KeyRetire
            | AdminRoute::TlsReload => "POST",
        }
    }

    /// Reports whether this route accepts `method`.
    #[must_use]
    pub fn accepts(&self, method: &Method) -> bool {
        match self {
            AdminRoute::Clients | AdminRoute::TrustedIssuers | AdminRoute::Principals => {
                method == Method::GET || method == Method::POST
            }
            AdminRoute::Client(_) | AdminRoute::TrustedIssuer(_) | AdminRoute::Principal(_) => {
                method == Method::GET || method == Method::PUT || method == Method::DELETE
            }
            AdminRoute::ClientJwks(_) | AdminRoute::ClientStatus(_) => method == Method::PUT,
            AdminRoute::Lockout(_)
            | AdminRoute::PrincipalPasskey(_, _)
            | AdminRoute::PrincipalTotp(_) => method == Method::DELETE,
            AdminRoute::PrincipalFactors(_)
            | AdminRoute::Keys
            | AdminRoute::Audit
            | AdminRoute::Tls
            | AdminRoute::Metrics => method == Method::GET,
            AdminRoute::KeyStage
            | AdminRoute::KeyPromote
            | AdminRoute::KeyRetire
            | AdminRoute::TlsReload => method == Method::POST,
        }
    }

    /// Returns a fixed bounded label string suitable for metrics and diagnostics.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            AdminRoute::Clients => "admin_clients",
            AdminRoute::Client(_) => "admin_client",
            AdminRoute::ClientJwks(_) => "admin_client_jwks",
            AdminRoute::ClientStatus(_) => "admin_client_status",
            AdminRoute::TrustedIssuers => "admin_trusted_issuers",
            AdminRoute::TrustedIssuer(_) => "admin_trusted_issuer",
            AdminRoute::Principals => "admin_principals",
            AdminRoute::Principal(_) => "admin_principal",
            AdminRoute::PrincipalFactors(_) => "admin_principal_factors",
            AdminRoute::PrincipalPasskey(_, _) => "admin_principal_passkey",
            AdminRoute::PrincipalTotp(_) => "admin_principal_totp",
            AdminRoute::Lockout(_) => "admin_lockout",
            AdminRoute::Keys => "admin_keys",
            AdminRoute::KeyStage => "admin_key_stage",
            AdminRoute::KeyPromote => "admin_key_promote",
            AdminRoute::KeyRetire => "admin_key_retire",
            AdminRoute::Audit => "admin_audit",
            AdminRoute::Tls => "admin_tls",
            AdminRoute::TlsReload => "admin_tls_reload",
            AdminRoute::Metrics => "admin_metrics",
        }
    }
}

/// Resolution outcome for one administrative HTTP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminResolution {
    /// Exact route and permitted method matched.
    Found(AdminRoute),
    /// Exact route matched, but `method` is not permitted.
    MethodNotAllowed(AdminRoute),
    /// Path does not match any registered administrative route.
    NotFound,
}

/// Rejects any path segment containing `/` or `%` or equal to `.` / `..`.
fn is_single_raw_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.contains('/')
        && !segment.contains('%')
}

/// Resolves one `(method, path)` pair against the administrative route table.
#[must_use]
pub fn resolve(method: &Method, path: &str) -> AdminResolution {
    let route = match path {
        "/admin/v1/clients" => Some(AdminRoute::Clients),
        "/admin/v1/trusted-issuers" => Some(AdminRoute::TrustedIssuers),
        "/admin/v1/principals" => Some(AdminRoute::Principals),
        "/admin/v1/keys" => Some(AdminRoute::Keys),
        "/admin/v1/keys/stage" => Some(AdminRoute::KeyStage),
        "/admin/v1/keys/promote" => Some(AdminRoute::KeyPromote),
        "/admin/v1/keys/retire" => Some(AdminRoute::KeyRetire),
        "/admin/v1/audit" => Some(AdminRoute::Audit),
        "/admin/v1/tls" => Some(AdminRoute::Tls),
        "/admin/v1/tls/reload" => Some(AdminRoute::TlsReload),
        "/metrics" => Some(AdminRoute::Metrics),
        _ => {
            if let Some(rest) = path.strip_prefix("/admin/v1/clients/") {
                let mut segments = rest.split('/');
                match (segments.next(), segments.next(), segments.next()) {
                    (Some(raw_id), None, None) if is_single_raw_segment(raw_id) => {
                        ClientId::parse(raw_id).ok().map(AdminRoute::Client)
                    }
                    (Some(raw_id), Some("jwks"), None) if is_single_raw_segment(raw_id) => {
                        ClientId::parse(raw_id).ok().map(AdminRoute::ClientJwks)
                    }
                    (Some(raw_id), Some("status"), None) if is_single_raw_segment(raw_id) => {
                        ClientId::parse(raw_id).ok().map(AdminRoute::ClientStatus)
                    }
                    _ => None,
                }
            } else if let Some(raw_id) = path.strip_prefix("/admin/v1/trusted-issuers/") {
                if is_single_raw_segment(raw_id) {
                    TrustedIssuerId::parse(raw_id)
                        .ok()
                        .map(AdminRoute::TrustedIssuer)
                } else {
                    None
                }
            } else if let Some(rest) = path.strip_prefix("/admin/v1/principals/") {
                let mut segments = rest.split('/');
                match (
                    segments.next(),
                    segments.next(),
                    segments.next(),
                    segments.next(),
                ) {
                    (Some(raw_id), None, None, None) if is_single_raw_segment(raw_id) => {
                        PrincipalId::parse(raw_id).ok().map(AdminRoute::Principal)
                    }
                    (Some(raw_id), Some("factors"), None, None)
                        if is_single_raw_segment(raw_id) =>
                    {
                        PrincipalId::parse(raw_id)
                            .ok()
                            .map(AdminRoute::PrincipalFactors)
                    }
                    (Some(raw_id), Some("totp"), None, None) if is_single_raw_segment(raw_id) => {
                        PrincipalId::parse(raw_id)
                            .ok()
                            .map(AdminRoute::PrincipalTotp)
                    }
                    (Some(raw_id), Some("passkeys"), Some(raw_cred_id), None)
                        if is_single_raw_segment(raw_id) && is_single_raw_segment(raw_cred_id) =>
                    {
                        match (
                            PrincipalId::parse(raw_id).ok(),
                            PasskeyCredentialId::parse_base64url(raw_cred_id),
                        ) {
                            (Some(id), Some(cred_id)) => {
                                Some(AdminRoute::PrincipalPasskey(id, cred_id))
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                }
            } else if let Some(raw_name) = path.strip_prefix("/admin/v1/lockouts/") {
                if is_single_raw_segment(raw_name) {
                    PrincipalName::parse(raw_name).ok().map(AdminRoute::Lockout)
                } else {
                    None
                }
            } else {
                None
            }
        }
    };

    match route {
        Some(matched) if matched.accepts(method) => AdminResolution::Found(matched),
        Some(matched) => AdminResolution::MethodNotAllowed(matched),
        None => AdminResolution::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_exact_admin_routes_and_rejects_traversal() {
        assert_eq!(
            resolve(&Method::POST, "/admin/v1/clients"),
            AdminResolution::Found(AdminRoute::Clients)
        );
        assert_eq!(
            resolve(&Method::GET, "/admin/v1/clients/app-1"),
            AdminResolution::Found(AdminRoute::Client(ClientId::parse("app-1").unwrap()))
        );
        assert_eq!(
            resolve(&Method::PUT, "/admin/v1/clients/app-1"),
            AdminResolution::Found(AdminRoute::Client(ClientId::parse("app-1").unwrap()))
        );
        assert_eq!(
            resolve(&Method::PUT, "/admin/v1/principals/demo"),
            AdminResolution::Found(AdminRoute::Principal(PrincipalId::parse("demo").unwrap()))
        );
        assert_eq!(
            resolve(&Method::DELETE, "/admin/v1/lockouts/demo"),
            AdminResolution::Found(AdminRoute::Lockout(PrincipalName::parse("demo").unwrap()))
        );
        assert_eq!(
            resolve(&Method::GET, "/admin/v1/keys"),
            AdminResolution::Found(AdminRoute::Keys)
        );
        assert_eq!(
            resolve(&Method::POST, "/admin/v1/keys/stage"),
            AdminResolution::Found(AdminRoute::KeyStage)
        );
        assert_eq!(
            resolve(&Method::POST, "/admin/v1/keys/promote"),
            AdminResolution::Found(AdminRoute::KeyPromote)
        );
        assert_eq!(
            resolve(&Method::POST, "/admin/v1/keys/retire"),
            AdminResolution::Found(AdminRoute::KeyRetire)
        );
        assert_eq!(
            resolve(&Method::GET, "/admin/v1/audit"),
            AdminResolution::Found(AdminRoute::Audit)
        );
        assert_eq!(
            resolve(&Method::GET, "/admin/v1/principals/demo/factors"),
            AdminResolution::Found(AdminRoute::PrincipalFactors(
                PrincipalId::parse("demo").unwrap()
            ))
        );
        assert_eq!(
            resolve(&Method::DELETE, "/admin/v1/principals/demo/totp"),
            AdminResolution::Found(AdminRoute::PrincipalTotp(
                PrincipalId::parse("demo").unwrap()
            ))
        );
        let cred = PasskeyCredentialId::from_bytes(vec![1, 2, 3]).unwrap();
        assert_eq!(
            resolve(
                &Method::DELETE,
                &format!(
                    "/admin/v1/principals/demo/passkeys/{}",
                    cred.encode_base64url()
                )
            ),
            AdminResolution::Found(AdminRoute::PrincipalPasskey(
                PrincipalId::parse("demo").unwrap(),
                cred
            ))
        );
        assert_eq!(
            resolve(&Method::POST, "/admin/v1/audit"),
            AdminResolution::MethodNotAllowed(AdminRoute::Audit)
        );
        assert_eq!(
            resolve(&Method::PUT, "/admin/v1/clients"),
            AdminResolution::MethodNotAllowed(AdminRoute::Clients)
        );
        for rejected in [
            "/admin/v1/clients/",
            "/admin/v1/clients/..",
            "/admin/v1/clients/.",
            "/admin/v1/clients/a/b",
            "/admin/v1/clients/a%2fb",
            "/admin/v1/principals/..",
            "/admin/v1/lockouts/..",
            "/oauth2/token",
        ] {
            assert_eq!(
                resolve(&Method::GET, rejected),
                AdminResolution::NotFound,
                "{rejected}"
            );
        }
    }
}
