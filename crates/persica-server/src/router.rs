//! The fixed route table.
//!
//! The table holds one entry per path that the server answers, and the lookup
//! is an exact comparison of the path component against each entry in turn.
//! There is no pattern, no wildcard, no prefix rule, and no catch-all.
//!
//! # Security invariant
//!
//! A request reaches a route only when its path component equals the path in
//! the table byte for byte. A percent-encoded, dot-segmented, double-slash, or
//! trailing-slash form therefore reaches no route, and no request path is ever
//! joined to a file name, so neither an ambiguous encoding nor a traversal
//! sequence can select a handler that the table does not name.

use carozo::Endpoint;
use http::Method;

/// A route that the server answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Process liveness.
    ///
    /// The route asserts only that the process is running and accepts a
    /// connection. It asserts nothing about storage or signing, because a
    /// liveness check that fails for a dependency directs an operator to
    /// restart a healthy process.
    Healthz,
    /// Process readiness.
    ///
    /// Reports the cached startup signing readiness verdict and, when a durable
    /// store is configured, probes store connectivity live within a bounded
    /// timeout.
    Readyz,
    /// The published verification key set.
    ///
    /// The route serves the document that a client fetches before it verifies
    /// a token, so it carries public material only.
    Jwks,
    /// The published discovery document, at both well-known paths.
    ///
    /// Both paths serve the same cached body, because RFC 8414 section 3.1 and
    /// OpenID Connect Discovery section 4 place the root-issuer form at those
    /// two locations. One route answers both entries, so the two answers cannot
    /// diverge.
    Discovery,
    /// The advertised authorization endpoint.
    ///
    /// `GET` answers the authorization request and renders the sign-in form, or
    /// the error page for a refusal that carries no redirect. `POST` answers the
    /// sign-in form that the page served, and it reads its body within the
    /// adapter body limit and the adapter read deadline.
    Authorize,
    /// Server-rendered consent prompt for a live authenticated parked request
    /// (`/oauth2/authorize/consent`).
    ///
    /// Answers `GET` alone with an empty query string, reading the session and
    /// correlator cookies without consuming the parked handle, and never admits
    /// CORS reads.
    AuthorizeConsent,
    /// The advertised token endpoint.
    ///
    /// The route reads the request body within the adapter body limit and the
    /// adapter read deadline, and then hands the text to the core exchange. A
    /// granted exchange answers `200` with the token response and the two cache
    /// directives, a denial answers `400` or `401` with the registered error
    /// code, `413` answers a body above the limit, and `408` answers a body
    /// that misses the deadline. It answers `POST` alone, so a browser that
    /// sends `OPTIONS` receives `405`; a cross-origin form post with
    /// `application/x-www-form-urlencoded` needs no preflight, because that
    /// media type is safelisted.
    Token,
    /// The advertised token revocation endpoint (RFC 7009).
    ///
    /// Answers `POST` alone within the adapter body limit and read deadline,
    /// and admits exact-origin CORS reads per RFC 7009 section 2.3.
    Revoke,
    /// The advertised token introspection endpoint (RFC 7662).
    ///
    /// Answers `POST` alone for authenticated confidential callers and never
    /// admits CORS reads.
    Introspect,
    /// The advertised Pushed Authorization Request endpoint (RFC 9126).
    ///
    /// Answers `POST` alone within the adapter body limit and read deadline,
    /// and never admits CORS reads.
    Par,
    /// The advertised OpenID Connect UserInfo endpoint (OIDC Core 1.0 §5.3).
    ///
    /// Answers `GET` and `POST` with RFC 6750 Bearer access tokens and admits
    /// exact-origin CORS reads.
    Userinfo,
    /// The advertised OpenID Connect RP-initiated logout endpoint.
    ///
    /// Answers `GET` and `POST` for browser navigations and confirmation forms
    /// and never admits CORS reads.
    EndSession,
    /// The principal-authenticated RFC 6238 TOTP enrollment page.
    ///
    /// Answers `GET` alone and never admits CORS reads.
    TotpEnroll,
    /// Starts a single-use RFC 6238 TOTP enrollment challenge.
    ///
    /// Answers `POST` alone and never admits CORS reads.
    TotpEnrollBegin,
    /// Confirms a single-use RFC 6238 TOTP enrollment challenge.
    ///
    /// Answers `POST` alone and never admits CORS reads.
    TotpEnrollConfirm,
    /// The isolated WebAuthn passkey authentication ceremony page.
    ///
    /// Answers `GET` alone and never admits CORS reads.
    WebAuthnAuthenticate,
    /// Starts a discoverable WebAuthn passkey authentication challenge.
    ///
    /// Answers `POST` alone and never admits CORS reads.
    WebAuthnAuthenticateOptions,
    /// Verifies a WebAuthn passkey authentication assertion.
    ///
    /// Answers `POST` alone and never admits CORS reads.
    WebAuthnAuthenticateFinish,
    /// The isolated WebAuthn passkey enrollment ceremony page.
    ///
    /// Answers `GET` alone and never admits CORS reads.
    WebAuthnEnroll,
    /// Starts a WebAuthn passkey registration challenge.
    ///
    /// Answers `POST` alone and never admits CORS reads.
    WebAuthnEnrollOptions,
    /// Verifies and persists a WebAuthn passkey registration response.
    ///
    /// Answers `POST` alone and never admits CORS reads.
    WebAuthnEnrollFinish,
    /// Built-in austere stylesheet (`/assets/persica.css`).
    ///
    /// Answers `GET` alone and never admits CORS reads.
    PersicaCss,
    /// Built-in standalone WebAuthn passkey script (`/assets/webauthn.js`).
    ///
    /// Answers `GET` alone when `[webauthn]` is configured and never admits
    /// CORS reads.
    WebAuthnJs,
    /// Optional startup-loaded static CSS override stylesheet
    /// (`/assets/override.css`).
    ///
    /// Answers `GET` alone when configured and never admits CORS reads.
    OverrideCss,
}

impl Route {
    /// Returns the methods that this route answers, formatted for the `allow`
    /// header.
    ///
    /// # Security invariant
    ///
    /// The value is the same set that [`Route::accepts`] admits, so a `405`
    /// answer cannot advertise a method that the route refuses.
    #[must_use]
    pub const fn allowed_methods(self) -> &'static str {
        match self {
            Route::Healthz
            | Route::Readyz
            | Route::Jwks
            | Route::Discovery
            | Route::AuthorizeConsent
            | Route::TotpEnroll
            | Route::WebAuthnAuthenticate
            | Route::WebAuthnEnroll
            | Route::PersicaCss
            | Route::WebAuthnJs
            | Route::OverrideCss => "GET",
            Route::Authorize | Route::Userinfo | Route::EndSession => "GET, POST",
            Route::Token
            | Route::Revoke
            | Route::Introspect
            | Route::Par
            | Route::TotpEnrollBegin
            | Route::TotpEnrollConfirm
            | Route::WebAuthnAuthenticateOptions
            | Route::WebAuthnAuthenticateFinish
            | Route::WebAuthnEnrollOptions
            | Route::WebAuthnEnrollFinish => "POST",
        }
    }

    /// Reports whether a browser page can read this route across origins.
    ///
    /// RFC 9700 section 2.6 permits a cross-origin read on the token endpoint,
    /// the metadata endpoint, and the key set endpoint, RFC 7009 section 2.3
    /// permits exact-origin CORS on the revocation endpoint, and OpenID Connect
    /// Core 1.0 section 5.3.1 requires CORS on the UserInfo endpoint. The
    /// authorization and introspection endpoints never admit CORS.
    ///
    /// # Security invariant
    ///
    /// The answer derives from the closed route set, so a route that the table
    /// does not hold carries no cross-origin grant and an unpublished path
    /// reaches no handler.
    #[must_use]
    pub const fn reads_cross_origin(self) -> bool {
        match self {
            Route::Jwks | Route::Discovery | Route::Token | Route::Revoke | Route::Userinfo => true,
            Route::Healthz
            | Route::Readyz
            | Route::Authorize
            | Route::AuthorizeConsent
            | Route::Introspect
            | Route::Par
            | Route::EndSession
            | Route::TotpEnroll
            | Route::TotpEnrollBegin
            | Route::TotpEnrollConfirm
            | Route::WebAuthnAuthenticate
            | Route::WebAuthnAuthenticateOptions
            | Route::WebAuthnAuthenticateFinish
            | Route::WebAuthnEnroll
            | Route::WebAuthnEnrollOptions
            | Route::WebAuthnEnrollFinish
            | Route::PersicaCss
            | Route::WebAuthnJs
            | Route::OverrideCss => false,
        }
    }

    /// Reports whether this route answers `method`.
    ///
    /// # Security invariant
    ///
    /// The comparison is against the closed set that the table lists, so a
    /// method that the table omits is refused rather than forwarded to the
    /// handler.
    #[must_use]
    pub fn accepts(self, method: &Method) -> bool {
        match self {
            Route::Healthz
            | Route::Readyz
            | Route::Jwks
            | Route::Discovery
            | Route::AuthorizeConsent
            | Route::TotpEnroll
            | Route::WebAuthnAuthenticate
            | Route::WebAuthnEnroll
            | Route::PersicaCss
            | Route::WebAuthnJs
            | Route::OverrideCss => method == Method::GET,
            Route::Authorize | Route::Userinfo | Route::EndSession => {
                method == Method::GET || method == Method::POST
            }
            Route::Token
            | Route::Revoke
            | Route::Introspect
            | Route::Par
            | Route::TotpEnrollBegin
            | Route::TotpEnrollConfirm
            | Route::WebAuthnAuthenticateOptions
            | Route::WebAuthnAuthenticateFinish
            | Route::WebAuthnEnrollOptions
            | Route::WebAuthnEnrollFinish => method == Method::POST,
        }
    }
}

/// What the route table says about one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// The table holds the path and the route answers the method.
    Found(Route),
    /// The table holds the path and the route does not answer the method.
    MethodNotAllowed(Route),
    /// The table holds no entry for the path.
    NotFound,
}

/// One entry of the table.
struct Entry {
    /// The path component that the entry matches exactly.
    path: &'static str,
    /// The route that the entry serves.
    route: Route,
}

/// Every path that the server answers.
///
/// A route joins this table in the change that makes it answer, and it leaves
/// the table in the change that removes it. A path that is absent answers
/// `404`, so the table is the complete public surface.
const ROUTES: &[Entry] = &[
    Entry {
        path: "/healthz",
        route: Route::Healthz,
    },
    Entry {
        path: "/readyz",
        route: Route::Readyz,
    },
    Entry {
        path: "/.well-known/oauth-authorization-server",
        route: Route::Discovery,
    },
    Entry {
        path: "/.well-known/openid-configuration",
        route: Route::Discovery,
    },
    Entry {
        path: Endpoint::Jwks.path(),
        route: Route::Jwks,
    },
    Entry {
        path: Endpoint::Authorize.path(),
        route: Route::Authorize,
    },
    Entry {
        path: "/oauth2/authorize/consent",
        route: Route::AuthorizeConsent,
    },
    Entry {
        path: Endpoint::Token.path(),
        route: Route::Token,
    },
    Entry {
        path: Endpoint::Revocation.path(),
        route: Route::Revoke,
    },
    Entry {
        path: Endpoint::Introspection.path(),
        route: Route::Introspect,
    },
    Entry {
        path: Endpoint::Par.path(),
        route: Route::Par,
    },
    Entry {
        path: Endpoint::Userinfo.path(),
        route: Route::Userinfo,
    },
    Entry {
        path: Endpoint::EndSession.path(),
        route: Route::EndSession,
    },
    Entry {
        path: "/oauth2/totp/enroll",
        route: Route::TotpEnroll,
    },
    Entry {
        path: "/oauth2/totp/enroll/begin",
        route: Route::TotpEnrollBegin,
    },
    Entry {
        path: "/oauth2/totp/enroll/confirm",
        route: Route::TotpEnrollConfirm,
    },
    Entry {
        path: "/oauth2/webauthn/authenticate",
        route: Route::WebAuthnAuthenticate,
    },
    Entry {
        path: "/oauth2/webauthn/authenticate/options",
        route: Route::WebAuthnAuthenticateOptions,
    },
    Entry {
        path: "/oauth2/webauthn/authenticate/finish",
        route: Route::WebAuthnAuthenticateFinish,
    },
    Entry {
        path: "/oauth2/webauthn/enroll",
        route: Route::WebAuthnEnroll,
    },
    Entry {
        path: "/oauth2/webauthn/enroll/options",
        route: Route::WebAuthnEnrollOptions,
    },
    Entry {
        path: "/oauth2/webauthn/enroll/finish",
        route: Route::WebAuthnEnrollFinish,
    },
    Entry {
        path: "/assets/persica.css",
        route: Route::PersicaCss,
    },
    Entry {
        path: "/assets/webauthn.js",
        route: Route::WebAuthnJs,
    },
    Entry {
        path: "/assets/override.css",
        route: Route::OverrideCss,
    },
];

/// Resolves one request against the table.
///
/// # Security invariant
///
/// The path is compared byte for byte against the table and is never decoded,
/// normalized, or joined to another string, so two requests that a lenient
/// parser would treat as one path resolve independently. An absent path is
/// [`Resolution::NotFound`], so a route exists only when the table names it.
///
/// ```
/// # use http::Method;
/// # use persica_server::router::{Resolution, Route, resolve};
/// assert_eq!(resolve(&Method::GET, "/healthz"), Resolution::Found(Route::Healthz));
/// assert_eq!(resolve(&Method::GET, "/readyz"), Resolution::Found(Route::Readyz));
/// assert_eq!(resolve(&Method::GET, "/oauth2/jwks"), Resolution::Found(Route::Jwks));
/// assert_eq!(
///     resolve(&Method::GET, "/.well-known/oauth-authorization-server"),
///     Resolution::Found(Route::Discovery),
/// );
/// assert_eq!(
///     resolve(&Method::GET, "/.well-known/openid-configuration"),
///     Resolution::Found(Route::Discovery),
/// );
/// assert_eq!(
///     resolve(&Method::GET, "/oauth2/authorize"),
///     Resolution::Found(Route::Authorize),
/// );
/// assert_eq!(
///     resolve(&Method::POST, "/oauth2/authorize"),
///     Resolution::Found(Route::Authorize),
/// );
/// assert_eq!(
///     resolve(&Method::POST, "/oauth2/token"),
///     Resolution::Found(Route::Token),
/// );
/// assert_eq!(resolve(&Method::POST, "/healthz"), Resolution::MethodNotAllowed(Route::Healthz));
/// assert_eq!(
///     resolve(&Method::GET, "/oauth2/token"),
///     Resolution::MethodNotAllowed(Route::Token),
/// );
/// assert_eq!(resolve(&Method::GET, "/healthz/"), Resolution::NotFound);
/// assert_eq!(resolve(&Method::GET, "/healthz%2f"), Resolution::NotFound);
/// assert_eq!(resolve(&Method::GET, "/"), Resolution::NotFound);
/// ```
#[must_use]
pub fn resolve(method: &Method, path: &str) -> Resolution {
    for entry in ROUTES {
        if entry.path == path {
            return if entry.route.accepts(method) {
                Resolution::Found(entry.route)
            } else {
                Resolution::MethodNotAllowed(entry.route)
            };
        }
    }
    Resolution::NotFound
}
