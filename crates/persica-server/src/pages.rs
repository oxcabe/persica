//! The compiled HTML documents and static browser assets served by the
//! interactive endpoints.
//!
//! Each document and built-in static asset is compiled into the binary, so a
//! deployment serves the files that the build carries and no path that a
//! request can name. A rendered page substitutes values that this server minted
//! or that the configuration registered, and it substitutes nothing that a
//! request supplied unvalidated.
//!
//! # Security invariant
//!
//! Output encoding lives exclusively at this rendering boundary. Every
//! caller-supplied string passes through a linear HTML byte scanner
//! ([`push_html_escaped`]) that escapes `&`, `<`, `>`, `"`, and `'` before
//! writing to the output buffer. Structured HTML fragments are sealed inside
//! the private `EscapedHtml` type so no caller outside this module can inject
//! raw markup into any template slot.
//!
//! Every HTML response emits one of three compile-time Content Security Policy
//! constants ([`CONTENT_SECURITY_POLICY`],
//! [`REDIRECTING_CONTENT_SECURITY_POLICY`], or
//! [`WEBAUTHN_CONTENT_SECURITY_POLICY`]), [`CACHE_CONTROL`],
//! [`REFERRER_POLICY`], and [`NOSNIFF`]. Every static asset response emits
//! [`REFERRER_POLICY`], [`NOSNIFF`], and zero CORS headers. Zero HTML
//! templates contain inline `<script>` or `<style>` tags.

use core::fmt;
use std::error::Error;
use std::fs;
use std::io::{self, Read as _};
use std::path::PathBuf;

use bytes::Bytes;
use carozo::{AuthorizationDetail, AuthorizationDetails, ClientIdentifier, Scope};
use http::header::{
    CACHE_CONTROL as CACHE_CONTROL_HEADER, CONTENT_TYPE, REFERRER_POLICY as REFERRER_POLICY_HEADER,
};
use http::{HeaderValue, Response, StatusCode};
use http_body_util::Full;

use crate::config::{BrandingConfig, MAX_OVERRIDE_CSS_BYTES, PageBranding};

/// The header value that forbids a browser from storing an interactive page.
pub const CACHE_CONTROL: &str = "no-store";

/// The fixed public path serving the built-in austere stylesheet.
pub const PERSICA_CSS_PATH: &str = "/assets/persica.css";

/// The fixed public path serving the standalone WebAuthn passkey script.
pub const WEBAUTHN_JS_PATH: &str = "/assets/webauthn.js";

/// The fixed public path serving the optional startup-loaded CSS override.
pub const OVERRIDE_CSS_PATH: &str = "/assets/override.css";

/// The media type emitted on CSS asset responses.
pub const CSS_CONTENT_TYPE: &str = "text/css; charset=utf-8";

/// The media type emitted on `/assets/webauthn.js`.
pub const JS_CONTENT_TYPE: &str = "text/javascript; charset=utf-8";

/// The cache directive emitted on static stylesheet and script assets.
pub const CSS_CACHE_CONTROL: &str = "public, max-age=300";

/// The header value that prevents browsers from leaking page URLs or handles in
/// `Referer` headers.
pub const REFERRER_POLICY: &str = "no-referrer";

/// The strict zero-script Content Security Policy for non-redirecting HTML
/// pages.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The strict zero-script Content Security Policy for pages whose form
/// submission answers with a redirect to a registered client origin.
///
/// A browser applies `form-action` to the destination of a redirect that
/// answers a form submission, so `form-action 'self'` blocks consent and
/// logout confirmations that redirect to the client origin. The page therefore
/// omits `form-action`; its form posts only to this origin and every redirect
/// destination is a validated registered URI chosen by the server.
pub const REDIRECTING_CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The Content Security Policy for WebAuthn-enabled pages that load the
/// standalone `/assets/webauthn.js` script without inline scripts or styles.
pub const WEBAUTHN_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The header value that stops a browser from guessing a content type.
pub const NOSNIFF: &str = "nosniff";

/// The static stylesheet link tag substituted for `{{override_css_link}}` only
/// when `[branding].override_css` is configured and validated at startup.
const OVERRIDE_CSS_LINK_TAG: &str = "\n<link rel=\"stylesheet\" href=\"/assets/override.css\">";

/// Forbidden ASCII case-insensitive CSS constructs refused at startup.
const FORBIDDEN_CSS_TOKENS: &[&str] = &["@import", "url(", "image-set(", "expression(", "</style"];

/// Built-in austere stylesheet served at [`PERSICA_CSS_PATH`].
const PERSICA_CSS: &str = include_str!("pages/persica.css");

/// Built-in zero-inline-script WebAuthn ceremony script served at
/// [`WEBAUTHN_JS_PATH`] when `[webauthn]` is configured.
const WEBAUTHN_JS: &str = include_str!("pages/webauthn.js");

/// Startup-loaded interactive page branding assets.
///
/// # Security invariant
///
/// Loads and validates `branding.override_css` once at startup into an
/// immutable [`Bytes`] buffer capped at [`MAX_OVERRIDE_CSS_BYTES`] so request
/// handlers perform zero filesystem IO and never serve unvalidated CSS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrandingAssets {
    title: Option<String>,
    override_css: Option<Bytes>,
}

impl BrandingAssets {
    /// Loads and validates the optional branding assets named by `config`.
    ///
    /// # Security invariant
    ///
    /// Reads `branding.override_css` at most once from a regular file bounded
    /// by [`MAX_OVERRIDE_CSS_BYTES`], validates UTF-8, rejects forbidden ASCII
    /// control bytes and backslash escapes, and runs a bounded linear byte
    /// scanner refusing `@import`, `url(`, `image-set(`, `expression(`, and
    /// `</style`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`BrandingLoadError`] when the configured CSS file does not
    /// exist, cannot be read, is not a regular file, exceeds
    /// [`MAX_OVERRIDE_CSS_BYTES`], is not valid UTF-8, contains forbidden
    /// control bytes or backslash escapes, or contains a disallowed CSS
    /// construct.
    pub fn load(config: &BrandingConfig) -> Result<BrandingAssets, BrandingLoadError> {
        let override_css = match config.override_css() {
            None => None,
            Some(path) => {
                let file = fs::File::open(path).map_err(|source| {
                    if source.kind() == io::ErrorKind::NotFound {
                        BrandingLoadError::Missing {
                            path: path.to_path_buf(),
                        }
                    } else {
                        BrandingLoadError::Unreadable {
                            path: path.to_path_buf(),
                            source,
                        }
                    }
                })?;
                let metadata = file
                    .metadata()
                    .map_err(|source| BrandingLoadError::Unreadable {
                        path: path.to_path_buf(),
                        source,
                    })?;
                if !metadata.is_file() {
                    return Err(BrandingLoadError::Unreadable {
                        path: path.to_path_buf(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "branding.override_css must name a regular file",
                        ),
                    });
                }
                if metadata.len() > MAX_OVERRIDE_CSS_BYTES as u64 {
                    return Err(BrandingLoadError::TooLarge {
                        path: path.to_path_buf(),
                        max_bytes: MAX_OVERRIDE_CSS_BYTES,
                    });
                }
                let mut bytes = Vec::new();
                file.take(MAX_OVERRIDE_CSS_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|source| BrandingLoadError::Unreadable {
                        path: path.to_path_buf(),
                        source,
                    })?;
                validate_override_css(&bytes).map_err(|reason| match reason {
                    CssViolation::TooLarge => BrandingLoadError::TooLarge {
                        path: path.to_path_buf(),
                        max_bytes: MAX_OVERRIDE_CSS_BYTES,
                    },
                    CssViolation::InvalidUtf8 => BrandingLoadError::InvalidUtf8 {
                        path: path.to_path_buf(),
                    },
                    CssViolation::ControlByte => BrandingLoadError::ForbiddenControlByte {
                        path: path.to_path_buf(),
                    },
                    CssViolation::BackslashEscape => BrandingLoadError::ForbiddenBackslash {
                        path: path.to_path_buf(),
                    },
                    CssViolation::ForbiddenConstruct(construct) => {
                        BrandingLoadError::ForbiddenConstruct {
                            path: path.to_path_buf(),
                            construct,
                        }
                    }
                })?;
                Some(Bytes::from(bytes))
            }
        };
        Ok(BrandingAssets {
            title: config.title().map(ToOwned::to_owned),
            override_css,
        })
    }

    /// Returns the startup-loaded CSS bytes when `branding.override_css` was
    /// configured.
    #[must_use]
    pub fn override_css(&self) -> Option<Bytes> {
        self.override_css.clone()
    }

    /// Returns the narrowed [`PageBranding`] projection for
    /// [`crate::config::EndpointConfig`].
    #[must_use]
    pub fn page_branding(&self) -> PageBranding {
        PageBranding::new(self.title.clone(), self.override_css.is_some())
    }
}

/// Reason that a candidate static CSS override document is refused.
///
/// # Security invariant
///
/// Names only the validation category or static disallowed token and never
/// echoes arbitrary input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CssViolation {
    /// The candidate CSS exceeds [`MAX_OVERRIDE_CSS_BYTES`].
    TooLarge,
    /// The candidate CSS is not valid UTF-8.
    InvalidUtf8,
    /// The candidate CSS contains a forbidden ASCII control byte.
    ControlByte,
    /// The candidate CSS contains a backslash (`\`), which can obfuscate
    /// disallowed CSS constructs through CSS escape sequences.
    BackslashEscape,
    /// The candidate CSS contains a disallowed construct (`@import`, `url(`,
    /// `image-set(`, `expression(`, or `</style`).
    ForbiddenConstruct(&'static str),
}

/// Validates a bounded static CSS override document using a single linear byte
/// scan with zero regular expressions.
///
/// # Security invariant
///
/// Enforces the [`MAX_OVERRIDE_CSS_BYTES`] size ceiling, valid UTF-8, absence
/// of ASCII control bytes other than tab, newline, and carriage return,
/// unconditional rejection of backslash (`\`) CSS escape characters, and ASCII
/// case-insensitive rejection of `@import`, `url(`, `image-set(`,
/// `expression(`, and `</style`.
///
/// # Error Conditions
///
/// Returns [`CssViolation`] when `bytes` violates any ceiling, encoding,
/// control-byte, backslash-escape, or forbidden-construct invariant.
pub fn validate_override_css(bytes: &[u8]) -> Result<(), CssViolation> {
    if bytes.len() > MAX_OVERRIDE_CSS_BYTES {
        return Err(CssViolation::TooLarge);
    }
    if core::str::from_utf8(bytes).is_err() {
        return Err(CssViolation::InvalidUtf8);
    }
    for (index, &byte) in bytes.iter().enumerate() {
        if (byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r')) || byte == 0x7F {
            return Err(CssViolation::ControlByte);
        }
        if byte == b'\\' {
            return Err(CssViolation::BackslashEscape);
        }
        let rest = &bytes[index..];
        for &token in FORBIDDEN_CSS_TOKENS {
            let needle = token.as_bytes();
            if rest.len() >= needle.len() && rest[..needle.len()].eq_ignore_ascii_case(needle) {
                return Err(CssViolation::ForbiddenConstruct(token));
            }
        }
    }
    Ok(())
}

/// Failure returned when loading `[branding].override_css` at startup.
///
/// # Security invariant
///
/// Reports the file path and refusal category without echoing arbitrary CSS
/// bytes.
#[derive(Debug)]
pub enum BrandingLoadError {
    /// The configured `branding.override_css` file does not exist.
    Missing {
        /// Configured path.
        path: PathBuf,
    },
    /// The configured `branding.override_css` file could not be read.
    Unreadable {
        /// Configured path.
        path: PathBuf,
        /// Underlying IO error.
        source: io::Error,
    },
    /// The configured CSS file exceeds [`MAX_OVERRIDE_CSS_BYTES`].
    TooLarge {
        /// Configured path.
        path: PathBuf,
        /// Inclusive byte ceiling.
        max_bytes: usize,
    },
    /// The configured CSS file is not valid UTF-8.
    InvalidUtf8 {
        /// Configured path.
        path: PathBuf,
    },
    /// The configured CSS file contains a forbidden ASCII control byte.
    ForbiddenControlByte {
        /// Configured path.
        path: PathBuf,
    },
    /// The configured CSS file contains a backslash (`\`) escape character.
    ForbiddenBackslash {
        /// Configured path.
        path: PathBuf,
    },
    /// The configured CSS file contains a disallowed construct (`@import`,
    /// `url(`, `image-set(`, `expression(`, or `</style`).
    ForbiddenConstruct {
        /// Configured path.
        path: PathBuf,
        /// Disallowed token detected by the linear byte scanner.
        construct: &'static str,
    },
}

impl fmt::Display for BrandingLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BrandingLoadError::Missing { path } => {
                write!(
                    formatter,
                    "{}: branding.override_css does not exist",
                    path.display()
                )
            }
            BrandingLoadError::Unreadable { path, source } => write!(
                formatter,
                "{}: cannot read branding.override_css: {source}",
                path.display()
            ),
            BrandingLoadError::TooLarge { path, max_bytes } => write!(
                formatter,
                "{}: branding.override_css exceeds the {max_bytes}-byte limit",
                path.display()
            ),
            BrandingLoadError::InvalidUtf8 { path } => write!(
                formatter,
                "{}: branding.override_css must be valid UTF-8",
                path.display()
            ),
            BrandingLoadError::ForbiddenControlByte { path } => write!(
                formatter,
                "{}: branding.override_css contains a forbidden ASCII control byte",
                path.display()
            ),
            BrandingLoadError::ForbiddenBackslash { path } => write!(
                formatter,
                "{}: branding.override_css contains a forbidden backslash escape",
                path.display()
            ),
            BrandingLoadError::ForbiddenConstruct { path, construct } => write!(
                formatter,
                "{}: branding.override_css contains forbidden construct {construct}",
                path.display()
            ),
        }
    }
}

impl Error for BrandingLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            BrandingLoadError::Unreadable { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// The media type of every page that this module renders.
const HTML: &str = "text/html; charset=utf-8";

/// The opening delimiter of a substitution slot.
const OPEN: &str = "{{";

/// The closing delimiter of a substitution slot.
const CLOSE: &str = "}}";

/// The sign-in form, which the authorization endpoint serves for a parked
/// request.
const SIGN_IN: &str = include_str!("pages/sign-in.html");

/// The consent prompt, which the endpoint serves once a principal signed in.
const CONSENT: &str = include_str!("pages/consent.html");

/// The error page, which the endpoint serves for a refusal that does not
/// redirect.
const ERROR: &str = include_str!("pages/error.html");

/// The logout confirmation prompt served when RP-initiated logout requires
/// explicit confirmation.
const LOGOUT_CONFIRM: &str = include_str!("pages/logout-confirm.html");

/// The post-logout status page served when no redirect URI is requested or
/// logout is cancelled.
const SIGNED_OUT: &str = include_str!("pages/signed-out.html");

/// The TOTP authenticator enrollment page served to authenticated principals.
const TOTP_ENROLL: &str = include_str!("pages/totp-enroll.html");

/// The standalone WebAuthn passkey authentication ceremony page.
const PASSKEY_SIGN_IN: &str = include_str!("pages/passkey-signin.html");

/// The standalone WebAuthn passkey enrollment ceremony page.
const PASSKEY_ENROLL: &str = include_str!("pages/passkey-enroll.html");

/// Sealed container for HTML fragments constructed exclusively inside this
/// module with every dynamic value passed through [`push_html_escaped`].
struct EscapedHtml(String);

impl EscapedHtml {
    /// Returns an empty HTML fragment.
    const fn empty() -> EscapedHtml {
        EscapedHtml(String::new())
    }

    /// Returns the sealed HTML string slice.
    fn as_str(&self) -> &str {
        &self.0
    }
}

/// Inputs required to render the interactive sign-in page.
///
/// # Security invariant
///
/// Carries only validated domain types and deployment configuration so
/// [`sign_in_page`] escapes every dynamic string at the HTML boundary and
/// omits WebAuthn markup and script privileges when `webauthn_enabled` is
/// `false`.
#[derive(Clone, Copy, Debug)]
pub struct SignInView<'a> {
    /// Deployment title and optional override stylesheet flag.
    pub branding: &'a PageBranding,
    /// Encoded parked request handle for hidden form and WebAuthn correlation.
    pub handle: &'a str,
    /// Validated requesting client identifier (registered ID or CIMD URL).
    pub client: &'a ClientIdentifier,
    /// Requested canonical scope set.
    pub scopes: &'a Scope,
    /// Optional validated RFC 9396 `authorization_details`.
    pub authorization_details: Option<&'a AuthorizationDetails>,
    /// Configured issuer URL.
    pub issuer: &'a str,
    /// Whether `[webauthn]` is configured on this deployment.
    pub webauthn_enabled: bool,
    /// Optional closed status notice displayed above the sign-in controls.
    pub notice: Option<&'a str>,
}

/// Inputs required to render the interactive consent approval page.
///
/// # Security invariant
///
/// Carries only validated domain types from a live parked consent prompt so
/// [`consent_page`] renders verified client origin provenance, optional
/// scopes, and structured RFC 9396 permissions with full HTML escaping and
/// [`REDIRECTING_CONTENT_SECURITY_POLICY`].
#[derive(Clone, Copy, Debug)]
pub struct ConsentPageView<'a> {
    /// Deployment title and optional override stylesheet flag.
    pub branding: &'a PageBranding,
    /// Encoded parked request handle for double-submit correlation.
    pub handle: &'a str,
    /// Validated requesting client identifier (registered ID or CIMD URL).
    pub client: &'a ClientIdentifier,
    /// Requested canonical scope set.
    pub scopes: &'a Scope,
    /// Optional validated RFC 9396 `authorization_details`.
    pub authorization_details: Option<&'a AuthorizationDetails>,
    /// Configured issuer URL.
    pub issuer: &'a str,
    /// Authenticated principal name.
    pub subject: &'a str,
}

/// Active RFC 6238 TOTP provisioning challenge values displayed after starting
/// enrollment.
///
/// # Security invariant
///
/// Populated only during the single `POST /oauth2/totp/enroll/begin` response
/// carrying `Cache-Control: no-store`.
#[derive(Clone, Copy, Debug)]
pub struct TotpEnrollmentView<'a> {
    /// Single-use enrollment challenge identifier.
    pub challenge_id: &'a str,
    /// Base32-encoded shared TOTP secret.
    pub secret_base32: &'a str,
    /// `otpauth://` provisioning URI.
    pub otpauth_uri: &'a str,
}

/// Inputs required to render the TOTP authenticator enrollment page.
///
/// # Security invariant
///
/// Renders provisioning details and recovery codes conditionally only when
/// present so initial enrollment views omit empty secret boxes.
#[derive(Clone, Copy, Debug)]
pub struct TotpPageView<'a> {
    /// Deployment title and optional override stylesheet flag.
    pub branding: &'a PageBranding,
    /// Configured issuer URL.
    pub issuer: &'a str,
    /// Authenticated principal name.
    pub subject: &'a str,
    /// Closed status message describing the current enrollment step.
    pub status: &'a str,
    /// Double-submit CSRF token mirrored in hidden form inputs.
    pub csrf: &'a str,
    /// Optional active provisioning challenge details.
    pub enrollment: Option<TotpEnrollmentView<'a>>,
    /// Optional newline-delimited one-time recovery codes after confirmation.
    pub recovery_codes: Option<&'a str>,
}

/// Inputs required to render the RP-initiated logout confirmation page.
///
/// # Security invariant
///
/// Carries only validated logout prompt parameters and the freshly minted
/// double-submit logout confirmation token.
#[derive(Clone, Copy, Debug)]
pub struct LogoutConfirmView<'a> {
    /// Deployment title and optional override stylesheet flag.
    pub branding: &'a PageBranding,
    /// Authenticated principal name.
    pub subject: &'a str,
    /// Configured issuer URL.
    pub issuer: &'a str,
    /// Double-submit logout confirmation token.
    pub token: &'a str,
    /// Optional client identifier from the logout request.
    pub client: &'a str,
    /// Optional validated post-logout redirect URI.
    pub redirect: &'a str,
    /// Optional opaque client state value.
    pub state: &'a str,
}

/// One document that the endpoint serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    /// The sign-in form.
    SignIn,
    /// The consent prompt.
    Consent,
    /// The error page.
    Error,
    /// The RP-initiated logout confirmation form.
    LogoutConfirm,
    /// The RP-initiated logout status page.
    SignedOut,
    /// The TOTP authenticator enrollment form.
    TotpEnroll,
    /// The standalone WebAuthn passkey sign-in ceremony page.
    PasskeySignIn,
    /// The standalone WebAuthn passkey enrollment ceremony page.
    PasskeyEnroll,
}

impl Page {
    /// Returns the document that this page carries.
    ///
    /// # Security invariant
    ///
    /// The document is a constant of the build, so a request cannot select a
    /// file and a deployment cannot serve a page that the build did not review.
    #[must_use]
    pub const fn document(self) -> &'static str {
        match self {
            Page::SignIn => SIGN_IN,
            Page::Consent => CONSENT,
            Page::Error => ERROR,
            Page::LogoutConfirm => LOGOUT_CONFIRM,
            Page::SignedOut => SIGNED_OUT,
            Page::TotpEnroll => TOTP_ENROLL,
            Page::PasskeySignIn => PASSKEY_SIGN_IN,
            Page::PasskeyEnroll => PASSKEY_ENROLL,
        }
    }

    /// Returns the default `<title>` text for this page when `[branding].title`
    /// is omitted.
    #[must_use]
    pub const fn default_title(self) -> &'static str {
        match self {
            Page::SignIn => "Sign in",
            Page::Consent => "Approve access",
            Page::Error => "Authorization error",
            Page::LogoutConfirm => "Sign out",
            Page::SignedOut => "Session status",
            Page::TotpEnroll => "Enroll authenticator",
            Page::PasskeySignIn => "Sign in with a passkey",
            Page::PasskeyEnroll => "Enroll passkey",
        }
    }

    /// Renders the document with a table of escaped text substitutions.
    ///
    /// The scan is linear: it copies each byte once, and it looks a slot name up
    /// in a short fixed table. A slot that the table does not name is copied
    /// through, so a page and its caller cannot disagree silently about an
    /// unknown value. When `title` is absent from `values`, the `{{title}}`
    /// slot defaults to [`Page::default_title`].
    ///
    /// # Security invariant
    ///
    /// Output encoding lives at this rendering boundary. Every substituted
    /// value passes through a linear HTML byte scanner that escapes `&`, `<`,
    /// `>`, `"`, and `'` before writing to the output buffer. A substituted
    /// value is never re-read as a slot, because the scan writes the escaped
    /// value into the output and resumes after the slot.
    #[must_use]
    pub fn render(self, values: &[(&str, &str)]) -> String {
        self.render_with_branding(&PageBranding::default(), values)
    }

    /// Renders the document with deployment branding (`[branding].title` and
    /// optional `/assets/override.css` stylesheet link) and a table of escaped
    /// text substitutions.
    ///
    /// # Security invariant
    ///
    /// Both `branding.title()` and every caller-supplied value pass through
    /// linear HTML escaping. The `<link rel="stylesheet"
    /// href="/assets/override.css">` tag is a compile-time constant emitted
    /// only when `branding.has_override_css()` is `true`.
    #[must_use]
    pub fn render_with_branding(self, branding: &PageBranding, values: &[(&str, &str)]) -> String {
        self.render_fragments(branding, values, &[])
    }

    /// Renders the document with escaped text slots and module-sealed
    /// `EscapedHtml` fragment slots.
    fn render_fragments(
        self,
        branding: &PageBranding,
        text_values: &[(&str, &str)],
        fragments: &[(&str, &EscapedHtml)],
    ) -> String {
        let computed_title = branding
            .title()
            .map(|brand| format!("{} - {brand}", self.default_title()));
        let default_title = computed_title
            .as_deref()
            .unwrap_or_else(|| self.default_title());

        let document = self.document();
        let mut rendered = String::with_capacity(document.len() + 512);
        let mut rest = document;
        while let Some(start) = rest.find(OPEN) {
            rendered.push_str(&rest[..start]);
            let after = &rest[start + OPEN.len()..];
            let Some(end) = after.find(CLOSE) else {
                rendered.push_str(&rest[start..]);
                return rendered;
            };
            let name = &after[..end];
            if let Some((_, value)) = text_values.iter().find(|(key, _)| *key == name) {
                push_html_escaped(&mut rendered, value);
            } else if let Some((_, fragment)) = fragments.iter().find(|(key, _)| *key == name) {
                rendered.push_str(fragment.as_str());
            } else if name == "title" {
                push_html_escaped(&mut rendered, default_title);
            } else if name == "override_css_link" {
                if branding.has_override_css() {
                    rendered.push_str(OVERRIDE_CSS_LINK_TAG);
                }
            } else {
                rendered.push_str(OPEN);
                rendered.push_str(name);
                rendered.push_str(CLOSE);
            }
            rest = &after[end + CLOSE.len()..];
        }
        rendered.push_str(rest);
        rendered
    }
}

/// Reports whether any DNS label in `host` begins with the RFC 5891 ASCII
/// Punycode ACE prefix (`xn--`), matched ASCII case-insensitively in bounded
/// linear time.
pub(crate) fn has_punycode_label(host: &str) -> bool {
    host.split('.')
        .any(|label| label.len() >= 4 && label.as_bytes()[..4].eq_ignore_ascii_case(b"xn--"))
}

/// Renders a validated [`ClientIdentifier`] into a sealed provenance card.
fn render_client_card(client: &ClientIdentifier) -> EscapedHtml {
    let mut out = String::with_capacity(256);
    out.push_str("<section class=\"client-card\" aria-label=\"Application\">\n");
    match client {
        ClientIdentifier::Registered(id) => {
            out.push_str("<p class=\"client-label\">Registered application</p>\n");
            out.push_str("<p class=\"client-name\"><code class=\"client-id\">");
            push_html_escaped(&mut out, id.as_str());
            out.push_str("</code></p>\n");
        }
        ClientIdentifier::MetadataUrl(url) => {
            out.push_str(
                "<p class=\"client-label\"><span class=\"badge\">Verified origin</span></p>\n",
            );
            out.push_str("<strong class=\"origin-primary\">https://");
            push_html_escaped(&mut out, url.authority());
            out.push_str("</strong>\n");
            out.push_str("<p class=\"origin-url\"><code>");
            push_html_escaped(&mut out, url.as_str());
            out.push_str("</code></p>\n");
            if has_punycode_label(url.unbracketed_host()) {
                out.push_str("<p class=\"notice notice-warn\" role=\"note\"><strong>Internationalized domain name (Punycode):</strong> Check the exact ASCII domain spelling before approving access.</p>\n");
            }
        }
    }
    out.push_str("</section>\n");
    EscapedHtml(out)
}

/// Renders requested scope tokens as a sealed HTML list, omitting the section
/// when `scopes` is empty.
fn render_scopes_section(scopes: &Scope) -> EscapedHtml {
    if scopes.is_empty() {
        return EscapedHtml::empty();
    }
    let mut out = String::with_capacity(160);
    out.push_str("<section class=\"detail-section\" aria-label=\"Requested scopes\">\n");
    out.push_str("<h2>Requested scopes</h2>\n");
    out.push_str("<ul class=\"scope-list\">\n");
    for token in scopes.tokens() {
        out.push_str("<li><code>");
        push_html_escaped(&mut out, token);
        out.push_str("</code></li>\n");
    }
    out.push_str("</ul>\n</section>\n");
    EscapedHtml(out)
}

/// Appends one `<dt>` / `<dd>` pair containing comma-separated `<code>` items.
fn push_rar_code_list<'a>(out: &mut String, label: &str, items: impl IntoIterator<Item = &'a str>) {
    let mut iter = items.into_iter().peekable();
    if iter.peek().is_none() {
        return;
    }
    out.push_str("<dt>");
    push_html_escaped(out, label);
    out.push_str("</dt><dd>");
    for (index, item) in iter.enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push_str("<code>");
        push_html_escaped(out, item);
        out.push_str("</code>");
    }
    out.push_str("</dd>\n");
}

/// Appends one structured `<article class="rar-card">` for a validated RFC 9396
/// [`AuthorizationDetail`].
fn push_authorization_detail_card(out: &mut String, detail: &AuthorizationDetail) {
    out.push_str("<article class=\"rar-card\">\n<dl class=\"rar-dl\">\n");
    out.push_str("<dt>Type</dt><dd><code>");
    push_html_escaped(out, detail.detail_type().as_str());
    out.push_str("</code></dd>\n");
    push_rar_code_list(
        out,
        "Locations",
        detail.locations().iter().map(carozo::ResourceUri::as_str),
    );
    push_rar_code_list(out, "Actions", detail.actions().iter().map(String::as_str));
    push_rar_code_list(
        out,
        "Data types",
        detail.datatypes().iter().map(String::as_str),
    );
    if let Some(identifier) = detail.identifier() {
        out.push_str("<dt>Identifier</dt><dd><code>");
        push_html_escaped(out, identifier);
        out.push_str("</code></dd>\n");
    }
    push_rar_code_list(
        out,
        "Privileges",
        detail.privileges().iter().map(String::as_str),
    );
    for (key, value) in detail.extensions() {
        out.push_str("<dt><code>");
        push_html_escaped(out, key);
        out.push_str("</code></dt><dd><code>");
        push_html_escaped(out, &value.to_json_string());
        out.push_str("</code></dd>\n");
    }
    out.push_str("</dl>\n</article>\n");
}

/// Renders optional validated RFC 9396 `authorization_details` as structured
/// cards, omitting the section completely when `details` is `None`.
fn render_authorization_details_section(details: Option<&AuthorizationDetails>) -> EscapedHtml {
    let Some(details) = details else {
        return EscapedHtml::empty();
    };
    let mut out = String::with_capacity(256);
    out.push_str("<section class=\"rar-section\" aria-label=\"Requested permissions\">\n");
    out.push_str("<h2>Requested permissions</h2>\n");
    for detail in details.items() {
        push_authorization_detail_card(&mut out, detail);
    }
    out.push_str("</section>\n");
    EscapedHtml(out)
}

/// Renders an optional closed status notice banner.
fn render_notice_section(notice: Option<&str>) -> EscapedHtml {
    let Some(message) = notice else {
        return EscapedHtml::empty();
    };
    let mut out = String::with_capacity(message.len() + 64);
    out.push_str("<p class=\"status-box status-danger\" role=\"alert\">");
    push_html_escaped(&mut out, message);
    out.push_str("</p>\n");
    EscapedHtml(out)
}

/// Renders `<main>` data attributes enabling WebAuthn Conditional UI when
/// `[webauthn]` is configured.
fn render_webauthn_attrs(handle: &str, webauthn_enabled: bool) -> EscapedHtml {
    if !webauthn_enabled {
        return EscapedHtml::empty();
    }
    let mut out = String::with_capacity(handle.len() + 48);
    out.push_str(" data-webauthn-mode=\"signin\" data-handle=\"");
    push_html_escaped(&mut out, handle);
    out.push('"');
    EscapedHtml(out)
}

/// Renders the passkey-first sign-in section when `[webauthn]` is configured.
fn render_passkey_section(webauthn_enabled: bool) -> EscapedHtml {
    if !webauthn_enabled {
        return EscapedHtml::empty();
    }
    EscapedHtml(String::from(
        "<section id=\"passkey-section\" class=\"passkey-box\" hidden>\n\
<button type=\"button\" id=\"passkey-signin-button\" class=\"btn btn-primary btn-block\">Sign in with a passkey</button>\n\
<p id=\"passkey-status\" class=\"status-text\" role=\"status\" aria-live=\"polite\"></p>\n\
<div class=\"divider\" role=\"separator\"><span>or sign in with a password</span></div>\n\
</section>\n",
    ))
}

/// Renders the standalone WebAuthn script tag when `[webauthn]` is configured.
fn render_webauthn_script(webauthn_enabled: bool) -> EscapedHtml {
    if !webauthn_enabled {
        return EscapedHtml::empty();
    }
    EscapedHtml(String::from(
        "<script src=\"/assets/webauthn.js\" defer></script>",
    ))
}

/// Renders the TOTP provisioning secret and confirmation form only when an
/// active enrollment challenge is present.
fn render_totp_enrollment_section(
    csrf: &str,
    enrollment: Option<TotpEnrollmentView<'_>>,
) -> EscapedHtml {
    let Some(challenge) = enrollment else {
        return EscapedHtml::empty();
    };
    let mut out = String::with_capacity(512);
    out.push_str("<section class=\"detail-section\" aria-label=\"Provisioning details\">\n");
    out.push_str("<h2>Provisioning details</h2>\n");
    out.push_str("<p>Base32 secret: <code>");
    push_html_escaped(&mut out, challenge.secret_base32);
    out.push_str("</code></p>\n");
    out.push_str("<p>Provisioning URI: <code>");
    push_html_escaped(&mut out, challenge.otpauth_uri);
    out.push_str("</code></p>\n");
    out.push_str("</section>\n");
    out.push_str(
        "<form method=\"post\" action=\"/oauth2/totp/enroll/confirm\" class=\"stack-form\">\n",
    );
    out.push_str("<input type=\"hidden\" name=\"csrf\" value=\"");
    push_html_escaped(&mut out, csrf);
    out.push_str("\">\n");
    out.push_str("<input type=\"hidden\" name=\"challenge_id\" value=\"");
    push_html_escaped(&mut out, challenge.challenge_id);
    out.push_str("\">\n");
    out.push_str("<div class=\"field\">\n");
    out.push_str("<label for=\"code\">6-digit authenticator code</label>\n");
    out.push_str("<input id=\"code\" name=\"code\" type=\"text\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required>\n");
    out.push_str("</div>\n");
    out.push_str(
        "<button type=\"submit\" class=\"btn btn-primary btn-block\">Confirm enrollment</button>\n",
    );
    out.push_str("</form>\n");
    EscapedHtml(out)
}

/// Renders the one-time TOTP recovery codes section only after enrollment
/// confirmation succeeds.
fn render_totp_recovery_section(recovery_codes: Option<&str>) -> EscapedHtml {
    let Some(codes) = recovery_codes.filter(|text| !text.is_empty()) else {
        return EscapedHtml::empty();
    };
    let mut out = String::with_capacity(codes.len() + 128);
    out.push_str("<section class=\"detail-section\" aria-label=\"Recovery codes\">\n");
    out.push_str("<h2>Recovery codes</h2>\n");
    out.push_str("<pre>");
    push_html_escaped(&mut out, codes);
    out.push_str("</pre>\n</section>\n");
    EscapedHtml(out)
}

/// Appends `value` to `target` with HTML special bytes escaped.
///
/// The linear byte scanner inspects each byte once and writes entity
/// references for `&`, `<`, `>`, `"`, and `'`. Because every escaped byte is
/// single-byte ASCII, every slice boundary falls on a valid UTF-8 character
/// boundary.
fn push_html_escaped(target: &mut String, value: &str) {
    let bytes = value.as_bytes();
    let mut last = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        let replacement = match byte {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#x27;",
            _ => continue,
        };
        target.push_str(&value[last..index]);
        target.push_str(replacement);
        last = index + 1;
    }
    target.push_str(&value[last..]);
}

/// Renders the sign-in page with deployment branding, client origin provenance,
/// optional scopes and RFC 9396 permissions, and Conditional UI when
/// `[webauthn]` is enabled.
///
/// # Security invariant
///
/// Emits [`WEBAUTHN_CONTENT_SECURITY_POLICY`] only when `view.webauthn_enabled`
/// is `true` and [`CONTENT_SECURITY_POLICY`] (strictly zero-script) otherwise.
/// Every dynamic string passes through linear HTML escaping.
#[must_use]
pub fn sign_in_page(view: &SignInView<'_>) -> Response<Full<Bytes>> {
    let webauthn_attrs = render_webauthn_attrs(view.handle, view.webauthn_enabled);
    let notice_section = render_notice_section(view.notice);
    let client_card = render_client_card(view.client);
    let scopes_section = render_scopes_section(view.scopes);
    let authorization_details_section =
        render_authorization_details_section(view.authorization_details);
    let passkey_section = render_passkey_section(view.webauthn_enabled);
    let webauthn_script = render_webauthn_script(view.webauthn_enabled);
    let username_autocomplete = if view.webauthn_enabled {
        "username webauthn"
    } else {
        "username"
    };
    let document = Page::SignIn.render_fragments(
        view.branding,
        &[
            ("handle", view.handle),
            ("issuer", view.issuer),
            ("username_autocomplete", username_autocomplete),
        ],
        &[
            ("webauthn_attrs", &webauthn_attrs),
            ("notice_section", &notice_section),
            ("client_card", &client_card),
            ("scopes_section", &scopes_section),
            (
                "authorization_details_section",
                &authorization_details_section,
            ),
            ("passkey_section", &passkey_section),
            ("webauthn_script", &webauthn_script),
        ],
    );
    let policy = if view.webauthn_enabled {
        WEBAUTHN_CONTENT_SECURITY_POLICY
    } else {
        CONTENT_SECURITY_POLICY
    };
    response_with(StatusCode::OK, document, policy)
}

/// Renders the consent approval page with verified client provenance, optional
/// scopes, structured RFC 9396 permissions, and side-by-side Approve/Deny
/// actions.
///
/// # Security invariant
///
/// Always emits [`REDIRECTING_CONTENT_SECURITY_POLICY`] (strictly zero-script),
/// `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and
/// `X-Content-Type-Options: nosniff`.
#[must_use]
pub fn consent_page(view: &ConsentPageView<'_>) -> Response<Full<Bytes>> {
    let client_card = render_client_card(view.client);
    let scopes_section = render_scopes_section(view.scopes);
    let authorization_details_section =
        render_authorization_details_section(view.authorization_details);
    let document = Page::Consent.render_fragments(
        view.branding,
        &[
            ("handle", view.handle),
            ("issuer", view.issuer),
            ("subject", view.subject),
        ],
        &[
            ("client_card", &client_card),
            ("scopes_section", &scopes_section),
            (
                "authorization_details_section",
                &authorization_details_section,
            ),
        ],
    );
    response_with(
        StatusCode::OK,
        document,
        REDIRECTING_CONTENT_SECURITY_POLICY,
    )
}

/// Renders the standalone WebAuthn passkey authentication ceremony page.
///
/// # Security invariant
///
/// Emits [`WEBAUTHN_CONTENT_SECURITY_POLICY`] with `form-action 'self'`, zero
/// inline scripts, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
/// and `X-Content-Type-Options: nosniff`.
#[must_use]
pub fn passkey_sign_in_page(
    branding: &PageBranding,
    issuer: &str,
    handle: &str,
) -> Response<Full<Bytes>> {
    let document = Page::PasskeySignIn
        .render_with_branding(branding, &[("issuer", issuer), ("handle", handle)]);
    response_with(StatusCode::OK, document, WEBAUTHN_CONTENT_SECURITY_POLICY)
}

/// Renders the standalone WebAuthn passkey enrollment ceremony page.
///
/// # Security invariant
///
/// Emits [`WEBAUTHN_CONTENT_SECURITY_POLICY`] with zero inline scripts,
/// `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and
/// `X-Content-Type-Options: nosniff`.
#[must_use]
pub fn passkey_enroll_page(
    branding: &PageBranding,
    issuer: &str,
    subject: &str,
    csrf: &str,
) -> Response<Full<Bytes>> {
    let document = Page::PasskeyEnroll.render_with_branding(
        branding,
        &[("issuer", issuer), ("subject", subject), ("csrf", csrf)],
    );
    response_with(StatusCode::OK, document, WEBAUTHN_CONTENT_SECURITY_POLICY)
}

/// Renders the TOTP authenticator enrollment page.
///
/// # Security invariant
///
/// Always emits [`CONTENT_SECURITY_POLICY`] (strictly zero-script),
/// `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and
/// `X-Content-Type-Options: nosniff`, omitting empty secret and recovery-code
/// sections when absent.
#[must_use]
pub fn totp_enroll_page(view: &TotpPageView<'_>) -> Response<Full<Bytes>> {
    let enrollment_section = render_totp_enrollment_section(view.csrf, view.enrollment);
    let recovery_section = render_totp_recovery_section(view.recovery_codes);
    let document = Page::TotpEnroll.render_fragments(
        view.branding,
        &[
            ("issuer", view.issuer),
            ("subject", view.subject),
            ("status", view.status),
            ("csrf", view.csrf),
        ],
        &[
            ("enrollment_section", &enrollment_section),
            ("recovery_section", &recovery_section),
        ],
    );
    response_with(StatusCode::OK, document, CONTENT_SECURITY_POLICY)
}

/// Renders the RP-initiated logout confirmation prompt.
///
/// # Security invariant
///
/// Always emits [`REDIRECTING_CONTENT_SECURITY_POLICY`] (strictly zero-script),
/// `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and
/// `X-Content-Type-Options: nosniff`.
#[must_use]
pub fn logout_confirm_page(view: &LogoutConfirmView<'_>) -> Response<Full<Bytes>> {
    let document = Page::LogoutConfirm.render_with_branding(
        view.branding,
        &[
            ("subject", view.subject),
            ("issuer", view.issuer),
            ("token", view.token),
            ("client", view.client),
            ("redirect", view.redirect),
            ("state", view.state),
        ],
    );
    response_with(
        StatusCode::OK,
        document,
        REDIRECTING_CONTENT_SECURITY_POLICY,
    )
}

/// Renders the post-logout session status page.
///
/// # Security invariant
///
/// Always emits [`CONTENT_SECURITY_POLICY`] (strictly zero-script),
/// `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and
/// `X-Content-Type-Options: nosniff`.
#[must_use]
pub fn signed_out_page(
    branding: &PageBranding,
    issuer: &str,
    message: &str,
) -> Response<Full<Bytes>> {
    let document =
        Page::SignedOut.render_with_branding(branding, &[("issuer", issuer), ("message", message)]);
    response_with(StatusCode::OK, document, CONTENT_SECURITY_POLICY)
}

/// Renders the closed-code HTML error page with status `status`.
///
/// # Security invariant
///
/// Displays only a closed error identifier escaped at the rendering boundary
/// under [`CONTENT_SECURITY_POLICY`] (strictly zero-script),
/// `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and
/// `X-Content-Type-Options: nosniff`.
#[must_use]
pub fn error_page(
    status: StatusCode,
    branding: &PageBranding,
    code: &str,
) -> Response<Full<Bytes>> {
    let document = Page::Error.render_with_branding(branding, &[("code", code)]);
    response_with(status, document, CONTENT_SECURITY_POLICY)
}

/// Builds the answer that serves one rendered page under
/// [`CONTENT_SECURITY_POLICY`].
///
/// # Security invariant
///
/// Every page answer carries `Cache-Control: no-store`,
/// [`CONTENT_SECURITY_POLICY`], `Referrer-Policy: no-referrer`, and
/// `X-Content-Type-Options: nosniff`, so a page that any route renders cannot
/// be stored, cannot execute scripts, cannot leak a `Referer`, and cannot be
/// framed.
#[must_use]
pub fn response(status: StatusCode, document: String) -> Response<Full<Bytes>> {
    response_with(status, document, CONTENT_SECURITY_POLICY)
}

/// Builds a page response with a compile-time Content Security Policy constant.
///
/// # Security invariant
///
/// The policy is a static value stated by this module, so a caller cannot build
/// a policy from a received value. Cache, referrer, and nosniff headers are
/// attached unconditionally so no page reaches a browser with one missing.
#[must_use]
pub fn response_with(
    status: StatusCode,
    document: String,
    policy: &'static str,
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::from(Bytes::from(document)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(HTML));
    headers.insert(
        CACHE_CONTROL_HEADER,
        HeaderValue::from_static(CACHE_CONTROL),
    );
    headers.insert(
        http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(policy),
    );
    headers.insert(
        REFERRER_POLICY_HEADER,
        HeaderValue::from_static(REFERRER_POLICY),
    );
    headers.insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(NOSNIFF),
    );
    response
}

/// Builds the HTTP `200 OK` response serving the built-in austere stylesheet at
/// [`PERSICA_CSS_PATH`].
///
/// # Security invariant
///
/// Serves compile-time bytes with `Content-Type: text/css; charset=utf-8`,
/// `Cache-Control: public, max-age=300`, `Referrer-Policy: no-referrer`,
/// `X-Content-Type-Options: nosniff`, and zero CORS headers.
#[must_use]
pub fn persica_css_response() -> Response<Full<Bytes>> {
    static_asset_response(Bytes::from_static(PERSICA_CSS.as_bytes()), CSS_CONTENT_TYPE)
}

/// Builds the HTTP `200 OK` response serving the standalone WebAuthn passkey
/// script at [`WEBAUTHN_JS_PATH`].
///
/// # Security invariant
///
/// Serves compile-time bytes with `Content-Type: text/javascript; charset=utf-8`,
/// `Cache-Control: public, max-age=300`, `Referrer-Policy: no-referrer`,
/// `X-Content-Type-Options: nosniff`, and zero CORS headers.
#[must_use]
pub fn webauthn_js_response() -> Response<Full<Bytes>> {
    static_asset_response(Bytes::from_static(WEBAUTHN_JS.as_bytes()), JS_CONTENT_TYPE)
}

/// Builds the HTTP `200 OK` response serving the startup-loaded CSS override
/// stylesheet at [`OVERRIDE_CSS_PATH`].
///
/// # Security invariant
///
/// Emits `Content-Type: text/css; charset=utf-8`,
/// `Cache-Control: public, max-age=300`, `Referrer-Policy: no-referrer`,
/// `X-Content-Type-Options: nosniff`, and zero CORS headers.
#[must_use]
pub fn override_css_response(bytes: Bytes) -> Response<Full<Bytes>> {
    static_asset_response(bytes, CSS_CONTENT_TYPE)
}

/// Builds a static asset response with hardened cache, referrer, and MIME
/// headers and zero CORS headers.
fn static_asset_response(bytes: Bytes, content_type: &'static str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::from(bytes));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        CACHE_CONTROL_HEADER,
        HeaderValue::from_static(CSS_CACHE_CONTROL),
    );
    headers.insert(
        REFERRER_POLICY_HEADER,
        HeaderValue::from_static(REFERRER_POLICY),
    );
    headers.insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static(NOSNIFF),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use carozo::{ClientId, ClientMetadataUrl};
    use http_body_util::BodyExt as _;

    async fn body_text(response: Response<Full<Bytes>>) -> String {
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body collects")
            .to_bytes();
        String::from_utf8(bytes.to_vec()).expect("valid UTF-8 HTML")
    }

    #[test]
    fn built_in_persica_css_passes_override_css_validator() {
        assert_eq!(validate_override_css(PERSICA_CSS.as_bytes()), Ok(()));
    }

    #[test]
    fn punycode_label_detection_is_exact_and_case_insensitive() {
        assert!(has_punycode_label("xn--bcher-kva.example"));
        assert!(has_punycode_label("app.XN--80AK6AA92E.example"));
        assert!(has_punycode_label("a.b.xN--test"));
        assert!(!has_punycode_label("example.com"));
        assert!(!has_punycode_label("not-xn--prefix.example"));
        assert!(!has_punycode_label("xn-.example"));
        assert!(!has_punycode_label("127.0.0.1"));
        assert!(!has_punycode_label(""));
    }

    #[test]
    fn templates_and_webauthn_js_contain_zero_inline_scripts_styles_or_unsafe_dom_sinks() {
        for page in [
            Page::SignIn,
            Page::Consent,
            Page::Error,
            Page::LogoutConfirm,
            Page::SignedOut,
            Page::TotpEnroll,
            Page::PasskeySignIn,
            Page::PasskeyEnroll,
        ] {
            let doc = page.document();
            let lower = doc.to_ascii_lowercase();
            assert!(
                !lower.contains("<style"),
                "{page:?} must contain zero inline <style> tags"
            );
            assert!(
                !lower.contains("style="),
                "{page:?} must contain zero inline style attributes"
            );
            assert!(
                doc.contains("<link rel=\"stylesheet\" href=\"/assets/persica.css\">"),
                "{page:?} must link /assets/persica.css"
            );
            // Only static external <script src="/assets/webauthn.js" defer></script> is permitted.
            for (idx, _) in lower.match_indices("<script") {
                let tail = &doc[idx..];
                assert!(
                    tail.starts_with("<script src=\"/assets/webauthn.js\" defer></script>"),
                    "{page:?} carries disallowed script tag: {tail}"
                );
            }
        }

        for page in [
            Page::SignIn,
            Page::Consent,
            Page::Error,
            Page::LogoutConfirm,
            Page::SignedOut,
            Page::TotpEnroll,
        ] {
            assert!(
                !page.document().to_ascii_lowercase().contains("<script"),
                "template {page:?} must carry zero literal <script> tags"
            );
        }

        for forbidden in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "Function(",
        ] {
            assert!(
                !WEBAUTHN_JS.contains(forbidden),
                "webauthn.js must never contain {forbidden}"
            );
        }
    }

    #[tokio::test]
    async fn every_typed_page_entrypoint_fills_every_slot_and_sets_hardened_headers() {
        let branding = PageBranding::default();
        let registered = ClientIdentifier::Registered(ClientId::parse("sample-app").unwrap());
        let scopes = Scope::parse("example:read openid").unwrap();
        let details = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool","locations":["https://mcp.example"],"actions":["read"],"datatypes":["records"],"identifier":"item-1","privileges":["admin"],"limit":5}]"#,
        )
        .unwrap();

        let responses = [
            (
                "sign_in_no_webauthn",
                sign_in_page(&SignInView {
                    branding: &branding,
                    handle: "AAAAAAAAAAAAAAAAAAAAAA",
                    client: &registered,
                    scopes: &scopes,
                    authorization_details: Some(&details),
                    issuer: "https://issuer.example",
                    webauthn_enabled: false,
                    notice: Some("Sign-in was refused."),
                }),
                CONTENT_SECURITY_POLICY,
            ),
            (
                "sign_in_with_webauthn",
                sign_in_page(&SignInView {
                    branding: &branding,
                    handle: "AAAAAAAAAAAAAAAAAAAAAA",
                    client: &registered,
                    scopes: &scopes,
                    authorization_details: None,
                    issuer: "https://issuer.example",
                    webauthn_enabled: true,
                    notice: None,
                }),
                WEBAUTHN_CONTENT_SECURITY_POLICY,
            ),
            (
                "consent",
                consent_page(&ConsentPageView {
                    branding: &branding,
                    handle: "AAAAAAAAAAAAAAAAAAAAAA",
                    client: &registered,
                    scopes: &scopes,
                    authorization_details: Some(&details),
                    issuer: "https://issuer.example",
                    subject: "demo",
                }),
                REDIRECTING_CONTENT_SECURITY_POLICY,
            ),
            (
                "passkey_sign_in",
                passkey_sign_in_page(
                    &branding,
                    "https://issuer.example",
                    "AAAAAAAAAAAAAAAAAAAAAA",
                ),
                WEBAUTHN_CONTENT_SECURITY_POLICY,
            ),
            (
                "passkey_enroll",
                passkey_enroll_page(
                    &branding,
                    "https://issuer.example",
                    "demo",
                    "CCCCCCCCCCCCCCCCCCCCCC",
                ),
                WEBAUTHN_CONTENT_SECURITY_POLICY,
            ),
            (
                "totp_initial",
                totp_enroll_page(&TotpPageView {
                    branding: &branding,
                    issuer: "https://issuer.example",
                    subject: "demo",
                    status: "Generate a secret key to enroll an authenticator application.",
                    csrf: "CCCCCCCCCCCCCCCCCCCCCC",
                    enrollment: None,
                    recovery_codes: None,
                }),
                CONTENT_SECURITY_POLICY,
            ),
            (
                "totp_populated",
                totp_enroll_page(&TotpPageView {
                    branding: &branding,
                    issuer: "https://issuer.example",
                    subject: "demo",
                    status: "Confirm enrollment.",
                    csrf: "CCCCCCCCCCCCCCCCCCCCCC",
                    enrollment: Some(TotpEnrollmentView {
                        challenge_id: "DDDDDDDDDDDDDDDDDDDDDD",
                        secret_base32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                        otpauth_uri: "otpauth://totp/issuer:demo?secret=ABC",
                    }),
                    recovery_codes: Some("ABCD-EFGH-JKLM-NPQR"),
                }),
                CONTENT_SECURITY_POLICY,
            ),
            (
                "logout_confirm",
                logout_confirm_page(&LogoutConfirmView {
                    branding: &branding,
                    subject: "demo",
                    issuer: "https://issuer.example",
                    token: "BBBBBBBBBBBBBBBBBBBBBB",
                    client: "sample-app",
                    redirect: "https://rp.example/signed-out",
                    state: "xyz",
                }),
                REDIRECTING_CONTENT_SECURITY_POLICY,
            ),
            (
                "signed_out",
                signed_out_page(&branding, "https://issuer.example", "You have signed out."),
                CONTENT_SECURITY_POLICY,
            ),
            (
                "error",
                error_page(StatusCode::BAD_REQUEST, &branding, "invalid_request"),
                CONTENT_SECURITY_POLICY,
            ),
        ];

        for (label, resp, expected_csp) in responses {
            assert_eq!(
                resp.headers()
                    .get(http::header::CONTENT_SECURITY_POLICY)
                    .unwrap(),
                expected_csp,
                "CSP mismatch for {label}"
            );
            assert_eq!(
                resp.headers().get(CACHE_CONTROL_HEADER).unwrap(),
                CACHE_CONTROL,
                "Cache-Control mismatch for {label}"
            );
            assert_eq!(
                resp.headers().get(REFERRER_POLICY_HEADER).unwrap(),
                REFERRER_POLICY,
                "Referrer-Policy mismatch for {label}"
            );
            assert_eq!(
                resp.headers()
                    .get(http::header::X_CONTENT_TYPE_OPTIONS)
                    .unwrap(),
                NOSNIFF,
                "X-Content-Type-Options mismatch for {label}"
            );
            let html = body_text(resp).await;
            assert!(
                !html.contains(OPEN),
                "{label} carries an unfilled template slot: {html}"
            );
        }
    }

    #[test]
    fn a_slot_name_that_the_table_omits_is_copied_through() {
        let rendered = Page::SignIn.render(&[("handle", "h")]);
        assert!(rendered.contains("{{issuer}}"), "{rendered}");
    }

    #[test]
    fn a_substituted_value_is_never_read_as_a_slot() {
        let rendered = Page::Error.render(&[("code", "{{issuer}}")]);
        assert!(rendered.contains("{{issuer}}"), "{rendered}");
        assert!(!rendered.contains("{{code}}"), "{rendered}");
    }

    #[test]
    fn every_page_carries_the_form_action_that_the_router_answers() {
        for page in [Page::SignIn, Page::Consent] {
            let document = page.document();
            let action = document
                .split_once("action=\"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .map(|(action, _)| action)
                .expect("the page carries a form action");
            assert_eq!(action, "/oauth2/authorize", "{page:?}");
        }
    }

    #[tokio::test]
    async fn cimd_client_card_renders_verified_origin_and_punycode_warning() {
        let branding = PageBranding::default();
        let ascii_cimd = ClientIdentifier::MetadataUrl(
            ClientMetadataUrl::parse("https://app.example.test/oauth/client.json").unwrap(),
        );
        let punycode_cimd = ClientIdentifier::MetadataUrl(
            ClientMetadataUrl::parse("https://xn--80ak6aa92e.example/client.json").unwrap(),
        );
        let scopes = Scope::parse("openid").unwrap();

        let ascii_html = body_text(consent_page(&ConsentPageView {
            branding: &branding,
            handle: "h1",
            client: &ascii_cimd,
            scopes: &scopes,
            authorization_details: None,
            issuer: "https://issuer.example",
            subject: "demo",
        }))
        .await;
        assert!(ascii_html.contains("Verified origin"), "{ascii_html}");
        assert!(
            ascii_html.contains("https://app.example.test"),
            "{ascii_html}"
        );
        assert!(
            ascii_html.contains("https://app.example.test/oauth/client.json"),
            "{ascii_html}"
        );
        assert!(!ascii_html.contains("Punycode"), "{ascii_html}");
        assert!(!ascii_html.contains("<pre>"), "{ascii_html}");

        let puny_html = body_text(consent_page(&ConsentPageView {
            branding: &branding,
            handle: "h2",
            client: &punycode_cimd,
            scopes: &Scope::empty(),
            authorization_details: None,
            issuer: "https://issuer.example",
            subject: "demo",
        }))
        .await;
        assert!(puny_html.contains("Verified origin"), "{puny_html}");
        assert!(
            puny_html.contains("https://xn--80ak6aa92e.example"),
            "{puny_html}"
        );
        assert!(
            puny_html.contains("Internationalized domain name (Punycode)"),
            "{puny_html}"
        );
        assert!(!puny_html.contains("Requested scopes"), "{puny_html}");
    }

    #[tokio::test]
    async fn rar_dl_and_rfc_6749_scopes_escape_html_special_characters() {
        let branding = PageBranding::default();
        let client = ClientIdentifier::Registered(ClientId::parse("sample-app").unwrap());
        let scopes =
            Scope::parse("read&write a<b c>d e'f").expect("RFC 6749 scope accepts &, <, >, and '");
        let details = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool","locations":["https://api.example/v1?a=1&b=2"],"actions":["read<all>"],"datatypes":["user's"],"identifier":"<script>alert(1)</script>","privileges":["admin\"1"],"note":"<img src=x onerror=alert(1)>"}]"#,
        )
        .unwrap();

        for html in [
            body_text(sign_in_page(&SignInView {
                branding: &branding,
                handle: "\" onclick=\"alert(1)",
                client: &client,
                scopes: &scopes,
                authorization_details: Some(&details),
                issuer: "https://issuer.example/café",
                webauthn_enabled: false,
                notice: None,
            }))
            .await,
            body_text(consent_page(&ConsentPageView {
                branding: &branding,
                handle: "\" onclick=\"alert(1)",
                client: &client,
                scopes: &scopes,
                authorization_details: Some(&details),
                issuer: "https://issuer.example/café",
                subject: "<demo&'user>",
            }))
            .await,
        ] {
            assert!(
                html.contains("value=\"&quot; onclick=&quot;alert(1)\""),
                "{html}"
            );
            assert!(html.contains("read&amp;write"), "{html}");
            assert!(html.contains("a&lt;b"), "{html}");
            assert!(html.contains("c&gt;d"), "{html}");
            assert!(html.contains("e&#x27;f"), "{html}");
            assert!(
                html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
                "{html}"
            );
            assert!(html.contains("read&lt;all&gt;"), "{html}");
            assert!(html.contains("user&#x27;s"), "{html}");
            assert!(html.contains("admin&quot;1"), "{html}");
            assert!(
                html.contains("&lt;img src=x onerror=alert(1)&gt;"),
                "{html}"
            );
            assert!(html.contains("<dl class=\"rar-dl\">"), "{html}");
            assert!(!html.contains("<script>"), "{html}");
            assert!(!html.contains("<img"), "{html}");
        }
    }

    #[tokio::test]
    async fn totp_initial_page_omits_empty_secret_and_recovery_sections() {
        let branding = PageBranding::default();
        let initial = body_text(totp_enroll_page(&TotpPageView {
            branding: &branding,
            issuer: "https://issuer.example",
            subject: "demo",
            status: "Generate a secret key to enroll an authenticator application.",
            csrf: "CCCCCCCCCCCCCCCCCCCCCC",
            enrollment: None,
            recovery_codes: None,
        }))
        .await;
        assert!(!initial.contains("Base32 secret:"), "{initial}");
        assert!(!initial.contains("Provisioning URI:"), "{initial}");
        assert!(!initial.contains("Recovery codes"), "{initial}");
        assert!(!initial.contains("<pre>"), "{initial}");

        let active = body_text(totp_enroll_page(&TotpPageView {
            branding: &branding,
            issuer: "https://issuer.example",
            subject: "demo",
            status: "Confirm enrollment.",
            csrf: "CCCCCCCCCCCCCCCCCCCCCC",
            enrollment: Some(TotpEnrollmentView {
                challenge_id: "DDDDDDDDDDDDDDDDDDDDDD",
                secret_base32: "GEZDGNBVGY3TQOJQ",
                otpauth_uri: "otpauth://totp/issuer:demo?secret=GEZDGNBVGY3TQOJQ",
            }),
            recovery_codes: None,
        }))
        .await;
        assert!(
            active.contains("Base32 secret: <code>GEZDGNBVGY3TQOJQ</code>"),
            "{active}"
        );
        assert!(
            active.contains(
                "Provisioning URI: <code>otpauth://totp/issuer:demo?secret=GEZDGNBVGY3TQOJQ</code>"
            ),
            "{active}"
        );
        assert!(!active.contains("<pre>"), "{active}");
    }

    #[tokio::test]
    async fn sign_in_webauthn_toggle_controls_script_and_passkey_markup() {
        let branding = PageBranding::default();
        let client = ClientIdentifier::Registered(ClientId::parse("sample-app").unwrap());
        let scopes = Scope::parse("openid").unwrap();

        let off = sign_in_page(&SignInView {
            branding: &branding,
            handle: "HANDLE123",
            client: &client,
            scopes: &scopes,
            authorization_details: None,
            issuer: "https://issuer.example",
            webauthn_enabled: false,
            notice: None,
        });
        assert_eq!(
            off.headers()
                .get(http::header::CONTENT_SECURITY_POLICY)
                .unwrap(),
            CONTENT_SECURITY_POLICY
        );
        let off_html = body_text(off).await;
        assert!(!off_html.contains("<script"), "{off_html}");
        assert!(!off_html.contains("passkey"), "{off_html}");
        assert!(off_html.contains("autocomplete=\"username\""), "{off_html}");
        assert!(!off_html.contains("username webauthn"), "{off_html}");

        let on = sign_in_page(&SignInView {
            branding: &branding,
            handle: "HANDLE123",
            client: &client,
            scopes: &scopes,
            authorization_details: None,
            issuer: "https://issuer.example",
            webauthn_enabled: true,
            notice: None,
        });
        assert_eq!(
            on.headers()
                .get(http::header::CONTENT_SECURITY_POLICY)
                .unwrap(),
            WEBAUTHN_CONTENT_SECURITY_POLICY
        );
        let on_html = body_text(on).await;
        assert!(
            on_html.contains("<script src=\"/assets/webauthn.js\" defer></script>"),
            "{on_html}"
        );
        assert!(
            on_html.contains("data-webauthn-mode=\"signin\""),
            "{on_html}"
        );
        assert!(on_html.contains("data-handle=\"HANDLE123\""), "{on_html}");
        assert!(on_html.contains("id=\"passkey-section\""), "{on_html}");
        assert!(
            on_html.contains("id=\"passkey-signin-button\""),
            "{on_html}"
        );
        assert!(
            on_html.contains("autocomplete=\"username webauthn\""),
            "{on_html}"
        );
    }

    #[test]
    fn static_asset_responses_emit_referrer_nosniff_and_zero_cors() {
        for (resp, expected_ct) in [
            (persica_css_response(), CSS_CONTENT_TYPE),
            (webauthn_js_response(), JS_CONTENT_TYPE),
            (
                override_css_response(Bytes::from_static(b"body{}")),
                CSS_CONTENT_TYPE,
            ),
        ] {
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), expected_ct);
            assert_eq!(
                resp.headers().get(CACHE_CONTROL_HEADER).unwrap(),
                CSS_CACHE_CONTROL
            );
            assert_eq!(
                resp.headers().get(REFERRER_POLICY_HEADER).unwrap(),
                REFERRER_POLICY
            );
            assert_eq!(
                resp.headers()
                    .get(http::header::X_CONTENT_TYPE_OPTIONS)
                    .unwrap(),
                NOSNIFF
            );
            assert!(!resp.headers().contains_key("access-control-allow-origin"));
        }
    }
}
