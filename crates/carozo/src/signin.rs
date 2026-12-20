//! The sign-in form, and the decision that authenticates a principal.
//!
//! This module is the second use case of the authorization code grant. It reads
//! the body of the sign-in form, checks the submitted credential, and either
//! answers with the consent view or refuses the attempt. The consent decision,
//! the redirect, and the code exchange are later use cases, and this module
//! implements none of them.
//!
//! # The Checks and Their Order
//!
//! The order is part of the decision, because the audit trail records it and
//! because one check exists to keep another from answering:
//!
//! 1. The submitted name parses as a [`PrincipalName`]. An empty value, an
//!    oversized one, and a byte outside the alphabet produce the refusal that a
//!    wrong password produces, so the answer cannot separate the two.
//! 2. The submitted handle parses as a [`ParkedHandle`]. A value that is not a
//!    minted handle names no request, and the attempt never reaches a credential.
//! 3. The attempt limiter counts the attempt, keyed on the submitted name. This
//!    check runs before the directory is consulted, so the count is the same for
//!    a name that exists and one that does not, and a limited answer cannot
//!    confirm that a principal exists.
//! 4. The directory resolves the name, and then the verifier of that principal.
//!    When the name is unknown or has no stored verifier, the use case still
//!    verifies the submitted password against a configured-cost Argon2id dummy
//!    verifier so unknown accounts preserve timing and saturation parity.
//! 5. [`crate::CredentialCheck`] answers a closed [`crate::Verdict`], and
//!    [`crate::Verdict::Rejected`] and [`crate::Verdict::Unusable`] become one
//!    refusal. The capability is reached through a port rather than inline in
//!    this module so the adapter owns concurrency bounds and worker isolation.
//!    A capability that refuses to start the check within its own bound answers
//!    [`SigninOutcome::Busy`] and records [`AuditEvent::CredentialCheckBusy`].
//! 6. The entropy capability mints a session identifier and a fresh consent
//!    handle, and [`crate::Sessions::admit`] atomically verifies that the
//!    submitted handle is live and awaiting sign-in, consumes it, creates the
//!    session, and parks the request at [`crate::ParkedStep::AwaitingConsent`]
//!    under the fresh handle. A handle that names no eligible live request
//!    returns [`SigninOutcome::Refused`] without clearing the attempt counter
//!    or emitting [`AuditEvent::SigninSucceeded`].
//! 7. After admission commits, the use case clears the attempt count for the
//!    authenticated name and records [`AuditEvent::SigninSucceeded`].
//!
//! # One Refusal
//!
//! [`SigninOutcome::Refused`] is a unit variant, so nothing in the answer
//! separates a malformed name from a name that does not exist, or either one
//! from a wrong password. The difference is exactly the fact that an attacker
//! wants, and a distinct error would disclose it. The trail records which check
//! ran, so the operator keeps the distinction and the browser does not receive
//! it.
//!
//! # The Password
//!
//! The submitted password moves out of [`Form`] into a [`Secret`] before the
//! checks run, and the wrapper renders no material and erases its contents on
//! drop. No audit event has a field that can hold it, and every event
//! constructor takes domain values, so a record cannot carry the password even
//! when a later variant is added without care.
//!
//! # Security invariant
//!
//! The refusal carries no received text, and the consent view holds only domain
//! values: the minted handle, the minted session identifier, the client and the
//! scope set that the parked request recorded, and nothing that the form
//! submitted. The password never leaves the [`Secret`] that holds it, and the
//! attempt is counted before the directory is consulted. Unknown accounts and
//! password-only accounts execute the same Argon2id verification cost so timing
//! and saturation behavior do not separate them. For TOTP-enrolled principals,
//! the use case checks the second factor before acquiring an Argon2id permit
//! per ADR 0008 to protect password-verification permits from unauthenticated
//! stuffing while keeping one uniform [`SigninOutcome::Refused`] response.
//! The use case consumes no entropy and mutates no session state until the
//! credential matched.

use crate::audit::{AuditEvent, AuditTrail, Decision, RefusalReason};
use crate::authorization_details::AuthorizationDetails;
use crate::authorize::AuthorizationError;
use crate::caps::SigninCaps;
use crate::client::ClientIdentifier;
use crate::digest::SessionHash;
use crate::fault::Fault;
use crate::mfa::{
    AuthStrength, RecoveryCode, RecoveryCodeHash, RecoveryCodeOutcome, TotpCode, TotpFactor,
    TotpStepOutcome,
};
use crate::outcome::{ErrorCode, ProtocolError};
use crate::port::{AdmissionRequest, Attempts, Retrieved, Verdict};
use crate::principal::{CredentialVerifier, PrincipalId, PrincipalName};
use crate::scope::Scope;
use crate::secret::Secret;
use crate::session::{ParkedHandle, SessionId};
use crate::time::{Lifetime, Timestamp};
use crate::wire::Form;

/// Maximum accepted password length in bytes, matching `carozo-crypto`.
pub const MAX_PASSWORD_BYTES: usize = carozo_crypto::MAX_PASSWORD_BYTES;

/// Builds a dummy [`CredentialVerifier`] parameterized to `cost` for timing
/// and saturation parity on unknown or missing-verifier accounts.
fn dummy_verifier(cost: carozo_crypto::Argon2Params) -> CredentialVerifier {
    let phc = carozo_crypto::dummy_verifier_for(cost);
    CredentialVerifier::parse(&phc).expect("the dummy verifier is a valid PHC string")
}

/// The form field that names the parked authorization request.
///
/// The sign-in form and the use case read this constant, so the field that the
/// page writes and the field that the use case reads cannot disagree.
pub const HANDLE_FIELD: &str = "handle";

/// The form field that carries the name that the person typed.
///
/// The wire spelling is `username`, which is the name that a specification
/// defines for the field. The domain term for the value is [`PrincipalName`],
/// and it is the only form that the rest of this crate handles.
pub const USERNAME_FIELD: &str = "username";

/// The form field that carries the submitted password.
///
/// The value reaches this crate as received text and moves into a [`Secret`]
/// before any check runs, so the only place that reads it is the comparison.
pub const PASSWORD_FIELD: &str = "password";

/// The optional form field that carries a 6-digit RFC 6238 TOTP code or one
/// single-use recovery code.
///
/// The value moves into a [`Secret`] before any check runs and is verified
/// before password hashing when the resolved principal has an enrolled TOTP
/// factor.
pub const TOTP_FIELD: &str = "totp";

/// The values that the consent page renders.
///
/// # Security invariant
///
/// Every field is a domain value that this crate produced or that a parser
/// accepted: the handle and the session identifier come from the entropy
/// capability, the client identifier, the scope set, and the subject come from
/// the parked request and the directory that the credential check read. The page
/// therefore receives no text that the form submitted, so a refused attempt
/// cannot reflect a name or a password into the page. The session identifier
/// renders a fixed placeholder in its [`core::fmt::Debug`] form, and the handle
/// is a name for a request and never a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentView {
    handle: ParkedHandle,
    session: SessionId,
    client: ClientIdentifier,
    scopes: Scope,
    authorization_details: Option<AuthorizationDetails>,
    subject: PrincipalId,
}

impl ConsentView {
    /// Builds a consent view from validated domain values inside this crate.
    pub(crate) const fn new(
        handle: ParkedHandle,
        session: SessionId,
        client: ClientIdentifier,
        scopes: Scope,
        authorization_details: Option<AuthorizationDetails>,
        subject: PrincipalId,
    ) -> ConsentView {
        ConsentView {
            handle,
            session,
            client,
            scopes,
            authorization_details,
            subject,
        }
    }

    /// Returns the handle that names the parked request at the consent step.
    ///
    /// # Security invariant
    ///
    /// The value is a fresh handle that the store accepted, so the form field
    /// that carries it names the request that this decision parked. It is not
    /// the handle that the sign-in form submitted, so the value that the browser
    /// holds changes at sign-in.
    #[must_use]
    pub fn handle(&self) -> &ParkedHandle {
        &self.handle
    }

    /// Returns the session identifier that the browser carries as a cookie.
    ///
    /// # Security invariant
    ///
    /// The value is the identifier whose digest the store holds, so the browser
    /// and the store never share a stored value. The identifier is minted by
    /// this decision, so the value that a browser held before sign-in is not a
    /// session.
    #[must_use]
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// Returns the identifier of the client that asked.
    ///
    /// # Security invariant
    ///
    /// The value comes from the parked request, which the authorization use case
    /// resolved, so the page names a validated application and never an
    /// attempted one.
    #[must_use]
    pub fn client(&self) -> &ClientIdentifier {
        &self.client
    }

    /// Returns the scope set that the person is asked to grant.
    ///
    /// # Security invariant
    ///
    /// The set is the one that the parked request recorded, so the page cannot
    /// ask for a permission that the authorization request did not include.
    #[must_use]
    pub fn scopes(&self) -> &Scope {
        &self.scopes
    }

    /// Returns the optional RFC 9396 rich authorization details that the
    /// principal is asked to grant.
    ///
    /// # Security invariant
    ///
    /// The value comes from the validated parked request, so the consent page
    /// displays only policy-approved structured permissions.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.authorization_details.as_ref()
    }

    /// Returns the principal that the credential check authenticated.
    ///
    /// # Security invariant
    ///
    /// The value is the identifier that the directory returned for the
    /// credential that matched, so the page names the principal that grants the
    /// access and never the name that the form submitted. The adapter renders it
    /// from this value and never from the audit trail.
    #[must_use]
    pub fn subject(&self) -> &PrincipalId {
        &self.subject
    }
}

/// What the sign-in endpoint returns.
///
/// One variant carries the consent view, one carries the refusal, and one
/// carries the instant at which the attempt window admits an attempt again. The
/// three are exclusive, so a caller cannot read one outcome as another.
///
/// # Security invariant
///
/// The refusal holds no field, so a rendering layer cannot separate a malformed
/// name from a name that does not exist or from a wrong password. The limited
/// answer holds the instant and no count, so it cannot tell an attacker how many
/// guesses remain. Nothing in any variant echoes received text.
///
/// ```compile_fail,E0308
/// # use carozo::{ConsentView, SigninOutcome};
/// // A refusal is not a consent view, so a caller cannot render a refused
/// // attempt as the page that grants access.
/// let outcome: SigninOutcome = SigninOutcome::Refused;
/// let view: ConsentView = outcome;
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigninOutcome {
    /// The credential matched, and the consent page renders this value.
    Consent(ConsentView),
    /// The credential matched, but the resulting authentication strength did
    /// not satisfy the RFC 9470 `acr_values` requirement of the parked
    /// request, so the user agent must be redirected back to the client with
    /// `error=unmet_authentication_requirements`.
    Redirected(AuthorizationError),
    /// The attempt was refused, and the sign-in page renders no reason.
    Refused,
    /// The attempt window refused the attempt until the named instant.
    Limited {
        /// The instant at which the window admits an attempt again.
        until: Timestamp,
    },
    /// The credential capability refused to start the check within its bound,
    /// so no comparison ran.
    Busy {
        /// The delay after which the capability expects to admit a check.
        retry_after: Lifetime,
    },
}

impl SigninOutcome {
    /// Returns the consent view when the credential matched, and `None` for
    /// every other case.
    ///
    /// # Security invariant
    ///
    /// A refusal and a limited answer produce no view, so an adapter that
    /// renders the result of this method cannot render a refused attempt as the
    /// page that grants access.
    #[must_use]
    pub fn consent(self) -> Option<ConsentView> {
        match self {
            SigninOutcome::Consent(view) => Some(view),
            SigninOutcome::Redirected(_)
            | SigninOutcome::Refused
            | SigninOutcome::Limited { .. }
            | SigninOutcome::Busy { .. } => None,
        }
    }

    /// Returns the authorization error redirect when the authentication
    /// strength did not satisfy the requested step-up level, and `None` for
    /// every other case.
    ///
    /// # Security invariant
    ///
    /// The redirect target is the validated callback URI stored on the parked
    /// authorization request.
    #[must_use]
    pub fn redirected(self) -> Option<AuthorizationError> {
        match self {
            SigninOutcome::Redirected(error) => Some(error),
            SigninOutcome::Consent(_)
            | SigninOutcome::Refused
            | SigninOutcome::Limited { .. }
            | SigninOutcome::Busy { .. } => None,
        }
    }

    /// Reports whether the outcome carries the consent view.
    ///
    /// # Security invariant
    ///
    /// The predicate reads the variant and never a field, so a caller selects
    /// the rendering path before it consumes the outcome.
    #[must_use]
    pub const fn is_consent(&self) -> bool {
        matches!(self, SigninOutcome::Consent(_))
    }

    /// Reports whether the outcome redirects back to the client with an
    /// authorization error.
    #[must_use]
    pub const fn is_redirected(&self) -> bool {
        matches!(self, SigninOutcome::Redirected(_))
    }

    /// Reports whether the outcome carries the one refusal.
    ///
    /// # Security invariant
    ///
    /// The predicate names the refusal variant, so a caller that renders the
    /// sign-in page again cannot miss it by reading another variant.
    #[must_use]
    pub const fn is_refused(&self) -> bool {
        matches!(self, SigninOutcome::Refused)
    }

    /// Returns the instant at which the window admits an attempt again, when the
    /// window refused this one.
    ///
    /// # Security invariant
    ///
    /// The value is the instant that the limiter reported, so an adapter that
    /// derives a delay from it cannot invent a shorter window than the one that
    /// the limiter applied.
    #[must_use]
    pub const fn limited_until(&self) -> Option<Timestamp> {
        match self {
            SigninOutcome::Limited { until } => Some(*until),
            SigninOutcome::Consent(_)
            | SigninOutcome::Redirected(_)
            | SigninOutcome::Refused
            | SigninOutcome::Busy { .. } => None,
        }
    }

    /// Returns the delay at which the credential capability expects to admit a
    /// check, when the capability refused this one.
    ///
    /// # Security invariant
    ///
    /// The value is the delay that the capability that owns the bound stated, so
    /// an adapter that answers with a `Retry-After` value cannot invent a
    /// shorter wait than the one that the capability applied. The variant
    /// carries no count and no reason, so the answer tells an attacker that the
    /// process is saturated and nothing about a credential.
    #[must_use]
    pub const fn retry_after(&self) -> Option<Lifetime> {
        match self {
            SigninOutcome::Busy { retry_after } => Some(*retry_after),
            SigninOutcome::Consent(_)
            | SigninOutcome::Redirected(_)
            | SigninOutcome::Refused
            | SigninOutcome::Limited { .. } => None,
        }
    }
}

/// Answers the sign-in form with the consent step or with one refusal.
///
/// The function reads a parsed sign-in [`Form`], parses the name and handle,
/// counts the attempt, verifies the credential through `caps.credentials`
/// (running a configured-cost dummy verification when the principal or verifier
/// is absent), and atomically transitions the parked handle into an
/// authenticated session and consent handle through [`crate::Sessions::admit`].
///
/// The module documentation states the check order, the one-refusal rule, and
/// the treatment of the password.
///
/// Every case is a [`SigninOutcome`] on the granted channel of the [`Decision`],
/// and none is a protocol denial, because no stored specification defines an
/// OAuth error code for a sign-in form. A denial would need a code from the
/// protocol error registry, and inventing one would put a protocol error on a
/// surface that no document governs.
///
/// # Security invariant
///
/// The refusal is one value with no field, so the answer does not depend on
/// whether a name exists, whether a verifier is usable, or whether the password
/// is merely wrong. The attempt is counted before the directory is consulted,
/// and missing accounts still run [`crate::CredentialCheck::check`] against a
/// valid configured-cost dummy verifier, preserving timing and saturation
/// parity.
/// The parked request is consumed only after the credential matched, and the
/// attempt counter is cleared and [`AuditEvent::SigninSucceeded`] is emitted
/// only after admission commits. The password lives in a [`Secret`] and reaches
/// no record.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with the capability name `attempt_limiter`,
/// `principal_lookup`, `credential_store`, `totp_store`, `credential_check`,
/// `sessions`, or `entropy` when the corresponding capability cannot be
/// reached, and [`Fault::Invariant`] when the session or parked expiry leaves
/// the representable range. A refusal is an outcome and never a fault. A check
/// that the credential capability could not start inside its own bound is
/// [`SigninOutcome::Busy`] and never a fault either, because a saturated
/// process can serve the next attempt and a broken one cannot.
///
/// # Examples
///
/// A form that names no principal is refused, and the trail names the check.
///
/// ```
/// # use carozo::{
/// #     AdmissionRequest, AttemptLimiter, Attempts, Creation, CredentialCheck, CredentialStore,
/// #     CredentialVerifier, Deletion, Entropy, Form, Issuer, Lifetime, ParkedSignInStatus, Policy,
/// #     PolicyLifetimes, PortFuture, Principal, PrincipalId, PrincipalLookup, PrincipalName,
/// #     RandomSource, Recognized, RecoveryCodeHash, RecoveryCodeOutcome, Retrieved, Secret, Sessions,
/// #     SigninCaps, Timestamp, TotpFactor, TotpFactorSummary, TotpStepOutcome, TotpStore,
/// #     TotpStoreOutcome, Unavailable, Verdict, submit,
/// # };
/// # struct NoCheck;
/// # impl CredentialCheck for NoCheck {
/// #     fn check(&self, _v: CredentialVerifier, _p: Secret<String>) -> PortFuture<'_, Verdict> {
/// #         Box::pin(async { Ok(Verdict::Rejected) })
/// #     }
/// # }
/// # struct NoPrincipals;
/// # impl PrincipalLookup for NoPrincipals {
/// #     fn resolve(&self, _name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// #     fn find(&self, _id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// # }
/// # impl CredentialStore for NoPrincipals {
/// #     fn verifier(&self, _id: PrincipalId) -> PortFuture<'_, Option<CredentialVerifier>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// # }
/// # impl TotpStore for NoPrincipals {
/// #     fn set_totp(
/// #         &self,
/// #         _p: PrincipalId,
/// #         _f: TotpFactor,
/// #         _r: Vec<RecoveryCodeHash>,
/// #     ) -> PortFuture<'_, TotpStoreOutcome> {
/// #         Box::pin(async { Ok(TotpStoreOutcome::PrincipalUnknown) })
/// #     }
/// #     fn totp_factor(&self, _p: PrincipalId) -> PortFuture<'_, Option<TotpFactor>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// #     fn totp_summary(&self, _p: PrincipalId) -> PortFuture<'_, Option<TotpFactorSummary>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// #     fn consume_totp_step(&self, _p: PrincipalId, _s: i64) -> PortFuture<'_, TotpStepOutcome> {
/// #         Box::pin(async { Ok(TotpStepOutcome::Unknown) })
/// #     }
/// #     fn has_recovery_code(&self, _p: PrincipalId, _h: RecoveryCodeHash) -> PortFuture<'_, bool> {
/// #         Box::pin(async { Ok(false) })
/// #     }
/// #     fn consume_recovery_code(
/// #         &self,
/// #         _p: PrincipalId,
/// #         _h: RecoveryCodeHash,
/// #     ) -> PortFuture<'_, RecoveryCodeOutcome> {
/// #         Box::pin(async { Ok(RecoveryCodeOutcome::Unknown) })
/// #     }
/// #     fn recovery_code_count(&self, _p: PrincipalId) -> PortFuture<'_, u32> {
/// #         Box::pin(async { Ok(0) })
/// #     }
/// #     fn delete_totp(&self, _p: PrincipalId) -> PortFuture<'_, Deletion> {
/// #         Box::pin(async { Ok(Deletion::Unknown) })
/// #     }
/// # }
/// # struct NoSessions;
/// # impl Sessions for NoSessions {
/// #     fn park(
/// #         &self,
/// #         _h: carozo::ParkedHandle,
/// #         _r: carozo::ParkedRequest,
/// #         _n: Timestamp,
/// #         _e: Timestamp,
/// #     ) -> PortFuture<'_, Creation> { Box::pin(async { Ok(Creation::Created) }) }
/// #     fn parked_sign_in_requirements(
/// #         &self,
/// #         _h: carozo::ParkedHandle,
/// #         _n: Timestamp,
/// #     ) -> PortFuture<'_, ParkedSignInStatus> {
/// #         Box::pin(async { Ok(ParkedSignInStatus::Absent) })
/// #     }
/// #     fn parked_consent(
/// #         &self,
/// #         _h: carozo::ParkedHandle,
/// #         _n: Timestamp,
/// #     ) -> PortFuture<'_, Option<carozo::ParkedRequest>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// #     fn lookup(&self, _s: carozo::SessionHash, _n: Timestamp)
/// #         -> PortFuture<'_, Recognized> { Box::pin(async { Ok(Recognized::Unknown) }) }
/// #     fn admit(&self, _req: AdmissionRequest) -> PortFuture<'_, Retrieved> {
/// #         Box::pin(async { Ok(Retrieved::Unknown) })
/// #     }
/// #     fn consume(&self, _h: carozo::ParkedHandle, _n: Timestamp) -> PortFuture<'_, Retrieved> {
/// #         Box::pin(async { Ok(Retrieved::Unknown) }) }
/// #     fn touch(&self, _s: carozo::SessionHash, _n: Timestamp, _e: Timestamp)
/// #         -> PortFuture<'_, Recognized> { Box::pin(async { Ok(Recognized::Unknown) }) }
/// #     fn destroy(&self, _s: carozo::SessionHash, _n: Timestamp) -> PortFuture<'_, Recognized> {
/// #         Box::pin(async { Ok(Recognized::Unknown) })
/// #     }
/// #     fn destroy_by_principal(&self, _p: carozo::PrincipalId) -> PortFuture<'_, u64> {
/// #         Box::pin(async { Ok(0) })
/// #     }
/// # }
/// # struct Permissive;
/// # impl AttemptLimiter for Permissive {
/// #     fn attempt(&self, _n: PrincipalName, _now: Timestamp) -> PortFuture<'_, Attempts> {
/// #         Box::pin(async { Ok(Attempts::Permitted) })
/// #     }
/// #     fn clear(&self, _n: PrincipalName) -> PortFuture<'_, ()> { Box::pin(async { Ok(()) }) }
/// # }
/// # struct Fixed;
/// # impl RandomSource for Fixed {
/// #     fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
/// #         dst.fill(0);
/// #         Ok(())
/// #     }
/// # }
/// # fn block_on<F: core::future::Future>(future: F) -> F::Output {
/// #     let mut future = core::pin::pin!(future);
/// #     let waker = core::task::Waker::noop();
/// #     let mut context = core::task::Context::from_waker(waker);
/// #     loop {
/// #         if let core::task::Poll::Ready(output) = future.as_mut().poll(&mut context) {
/// #             return output;
/// #         }
/// #     }
/// # }
/// let policy = Policy::new(PolicyLifetimes {
///     access_token: Lifetime::from_millis(900_000),
///     refresh_token: Lifetime::from_millis(86_400_000),
///     authorization_code: Lifetime::from_millis(600_000),
///     identifier_token: Lifetime::from_millis(300_000),
///     parked_request: Lifetime::from_millis(450_000),
///     session: Lifetime::from_millis(3_600_000),
/// });
/// let principals = NoPrincipals;
/// let credentials = NoCheck;
/// let sessions = NoSessions;
/// let limiter = Permissive;
/// let source = Fixed;
/// let entropy = Entropy::new(&source);
/// let issuer = Issuer::parse("https://issuer.example").unwrap();
/// let caps = SigninCaps {
///     now: Timestamp::from_millis(1_700_000_000_000),
///     issuer: &issuer,
///     policy: &policy,
///     principals: &principals,
///     credential_store: &principals,
///     totp: &principals,
///     credentials: &credentials,
///     sessions: &sessions,
///     attempts: &limiter,
///     entropy,
/// };
/// let form = Form::parse("handle=AAAAAAAAAAAAAAAAAAAAAA&username=demo&password=x").unwrap();
/// let decision = block_on(submit(&caps, form)).expect("the fixture answers");
/// let outcome = decision.outcome.granted().expect("an answer, not a fault");
/// assert!(outcome.is_refused());
/// assert_eq!(decision.audit.len(), 1);
/// assert_eq!(decision.audit.events()[0].kind(), "signin_refused");
/// ```
pub async fn submit(
    caps: &SigninCaps<'_>,
    mut form: Form<'_>,
) -> Result<Decision<SigninOutcome>, Fault> {
    // A name outside the alphabet cannot name a principal, so it cannot key an
    // attempt either, and the answer is the refusal that a wrong password
    // produces.
    let Some(name) = form
        .value(USERNAME_FIELD)
        .and_then(|raw| PrincipalName::parse(raw).ok())
    else {
        return Ok(refused(RefusalReason::NameMalformed));
    };

    // A value that is not a minted handle names no request. The check runs
    // before the credential, because a request that cannot be admitted is not
    // worth one password verification.
    let Some(handle) = form
        .value(HANDLE_FIELD)
        .and_then(|raw| ParkedHandle::parse(raw).ok())
    else {
        return Ok(refused(RefusalReason::HandleMalformed));
    };

    // Move the password and optional second factor directly into zeroizing
    // secret wrappers before any fallible check runs. An omitted password field
    // is treated as an empty password.
    let password = form
        .take_secret(PASSWORD_FIELD)
        .unwrap_or_else(|| Secret::new(String::new()));
    let totp_input = form.take_secret(TOTP_FIELD);

    // `AttemptLimiter::attempt` runs before `PrincipalLookup` to prevent an
    // account oracle: both registered and unknown names share one lockout
    // counter, so an exhausted window cannot confirm that a principal exists.
    if let Attempts::Exhausted { until } = caps
        .attempts
        .attempt(name.clone(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("attempt_limiter"))?
    {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::attempt_limited(until));
        return Ok(Decision::granted(SigninOutcome::Limited { until }, audit));
    }

    // Refuse passwords exceeding the 512-byte ceiling before touching the
    // lookup store or acquiring an Argon2id permit.
    if password.expose().len() > MAX_PASSWORD_BYTES {
        return Ok(refused(RefusalReason::PasswordTooLong));
    }

    let lookup = match caps
        .principals
        .resolve(name.clone())
        .await
        .map_err(|_| Fault::unavailable("principal_lookup"))?
    {
        Some(principal) => match caps
            .credential_store
            .verifier(principal.id().clone())
            .await
            .map_err(|_| Fault::unavailable("credential_store"))?
        {
            Some(verifier) => Ok((principal, verifier)),
            None => Err(RefusalReason::VerifierUnusable),
        },
        None => Err(RefusalReason::PrincipalUnknown),
    };

    let (principal, verifier, missing_reason) = match lookup {
        Ok((principal, verifier)) => (Some(principal), verifier, None),
        // Run the configured-cost dummy credential check when the account or
        // stored verifier is missing so unknown accounts preserve timing and
        // saturation parity with configured real accounts.
        Err(reason) => (
            None,
            dummy_verifier(caps.policy.argon2_cost()),
            Some(reason),
        ),
    };

    // Pre-check any enrolled TOTP second factor or recovery code BEFORE
    // running Argon2id so automated password stuffing against TOTP-enrolled
    // accounts acquires zero password-hashing permits. Do not consume the TOTP
    // step or recovery code until the password also matches.
    let second_factor = if let Some(ref resolved) = principal {
        if let Some(factor) = caps
            .totp
            .totp_factor(resolved.id().clone())
            .await
            .map_err(|_| Fault::unavailable("totp_store"))?
        {
            match precheck_second_factor(caps, resolved.id(), &factor, totp_input.as_ref()).await? {
                PrecheckResult::Matched(matched) => matched,
                PrecheckResult::Refused(decision) => return Ok(decision),
            }
        } else {
            SecondFactorMatch::None
        }
    } else {
        SecondFactorMatch::None
    };
    drop(totp_input);

    // `Rejected` and `Unusable` reach the answer as one refusal so the response
    // never exposes a misconfigured record. `Busy` is its own outcome because
    // the capability refused to start verification within its concurrency bound.
    // Because `AttemptLimiter::attempt` already ran before `PrincipalLookup`
    // to prevent an account oracle, the attempt remains counted when the
    // capability reports `Busy`.
    match caps.credentials.check(verifier, password).await {
        Ok(Verdict::Matched) => {
            if let Some(reason) = missing_reason {
                return Ok(refused(reason));
            }
        }
        Ok(Verdict::Rejected) => {
            return Ok(refused(
                missing_reason.unwrap_or(RefusalReason::CredentialRefused),
            ));
        }
        Ok(Verdict::Unusable) => {
            return Ok(refused(
                missing_reason.unwrap_or(RefusalReason::VerifierUnusable),
            ));
        }
        Ok(Verdict::Busy { retry_after }) => {
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::credential_check_busy(retry_after));
            return Ok(Decision::granted(
                SigninOutcome::Busy { retry_after },
                audit,
            ));
        }
        Err(_) => return Err(Fault::unavailable("credential_check")),
    }

    let Some(principal) = principal else {
        return Ok(refused(RefusalReason::PrincipalUnknown));
    };

    // Derive authentication strength from the read-only second-factor match and
    // admit the parked handle BEFORE mutating TOTP or recovery-code storage so
    // an unknown, expired, or already-consumed handle never burns a valid TOTP
    // step or single-use recovery code.
    let auth_strength = match second_factor {
        SecondFactorMatch::None => AuthStrength::password_only(),
        SecondFactorMatch::TotpStep(_) => AuthStrength::password_and_totp(),
        SecondFactorMatch::RecoveryCode(_) => AuthStrength::password_and_recovery_code(),
    };

    let session = caps.entropy.session_id().map_err(Fault::Unavailable)?;
    let next_handle = caps.entropy.parked_handle().map_err(Fault::Unavailable)?;
    let session_expires_at =
        caps.now
            .checked_add(caps.policy.session_lifetime())
            .ok_or(Fault::invariant(
                "the session expiry leaves the representable range",
            ))?;
    let parked_expires_at = caps
        .now
        .checked_add(caps.policy.parked_request_lifetime())
        .ok_or(Fault::invariant(
            "the parked request expiry leaves the representable range",
        ))?;

    let session_hash = SessionHash::from_id(&session);
    let retrieved = caps
        .sessions
        .admit(AdmissionRequest {
            handle,
            session: session_hash,
            principal: principal.id().clone(),
            auth_strength,
            next_handle: next_handle.clone(),
            now: caps.now,
            session_expires_at,
            parked_expires_at,
        })
        .await
        .map_err(|_| Fault::unavailable("sessions"))?;
    let request = match retrieved {
        Retrieved::Found(request) => request,
        Retrieved::InsufficientAcr {
            request: parked,
            required_acr,
        } => {
            // Credentials matched cleanly; clear lockout state on a best-effort
            // basis before redirecting with `unmet_authentication_requirements`.
            let _ = caps.attempts.clear(principal.name().clone()).await;
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::step_up_unmet(parked.client(), required_acr));
            let redirect = AuthorizationError::new(
                parked.redirect().clone(),
                ProtocolError::new(ErrorCode::UnmetAuthenticationRequirements),
                parked.state().cloned(),
                caps.issuer.clone(),
            );
            return Ok(Decision::granted(
                SigninOutcome::Redirected(redirect),
                audit,
            ));
        }
        Retrieved::Unknown => {
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::parked_request_unknown());
            return Ok(Decision::granted(SigninOutcome::Refused, audit));
        }
    };

    // Atomically consume the verified second factor only after session
    // admission succeeds. If a concurrent race or storage failure rejects the
    // second-factor consumption, clean up both the newly minted session and the
    // parked consent handle cleanly.
    match second_factor {
        SecondFactorMatch::None => {}
        SecondFactorMatch::TotpStep(step) => {
            match caps
                .totp
                .consume_totp_step(principal.id().clone(), step)
                .await
            {
                Ok(TotpStepOutcome::Accepted) => {}
                Ok(TotpStepOutcome::Replayed) => {
                    let _ = caps.sessions.consume(next_handle, caps.now).await;
                    let _ = caps.sessions.destroy(session_hash, caps.now).await;
                    return Ok(totp_replayed(principal.id()));
                }
                Ok(TotpStepOutcome::Unknown) => {
                    let _ = caps.sessions.consume(next_handle, caps.now).await;
                    let _ = caps.sessions.destroy(session_hash, caps.now).await;
                    return Ok(totp_refused(principal.id()));
                }
                Err(_) => {
                    let _ = caps.sessions.consume(next_handle, caps.now).await;
                    let _ = caps.sessions.destroy(session_hash, caps.now).await;
                    return Err(Fault::unavailable("totp_store"));
                }
            }
        }
        SecondFactorMatch::RecoveryCode(hash) => {
            match caps
                .totp
                .consume_recovery_code(principal.id().clone(), hash)
                .await
            {
                Ok(RecoveryCodeOutcome::Consumed) => {}
                Ok(RecoveryCodeOutcome::Unknown) => {
                    let _ = caps.sessions.consume(next_handle, caps.now).await;
                    let _ = caps.sessions.destroy(session_hash, caps.now).await;
                    return Ok(totp_refused(principal.id()));
                }
                Err(_) => {
                    let _ = caps.sessions.consume(next_handle, caps.now).await;
                    let _ = caps.sessions.destroy(session_hash, caps.now).await;
                    return Err(Fault::unavailable("totp_store"));
                }
            }
        }
    }

    // Session admission and factor consumption have committed; clear the
    // attempt counter on a best-effort basis so a transient limiter outage
    // never drops `SigninSucceeded` on a committed sign-in.
    let _ = caps.attempts.clear(name).await;
    let mut audit = AuditTrail::empty();
    match second_factor {
        SecondFactorMatch::None => {}
        SecondFactorMatch::TotpStep(_) => audit.push(AuditEvent::totp_verified(principal.id())),
        SecondFactorMatch::RecoveryCode(_) => {
            audit.push(AuditEvent::recovery_code_used(principal.id()));
        }
    }
    audit.push(AuditEvent::signin_succeeded(&principal));

    let view = ConsentView {
        handle: next_handle,
        session,
        client: request.client().clone(),
        scopes: request.scopes().clone(),
        authorization_details: request.authorization_details().cloned(),
        subject: principal.id().clone(),
    };
    Ok(Decision::granted(SigninOutcome::Consent(view), audit))
}

/// Verified second-factor evidence held between pre-check and post-password
/// atomic consumption.
#[derive(Clone, Copy)]
enum SecondFactorMatch {
    /// The principal has no enrolled TOTP factor.
    None,
    /// A 6-digit RFC 6238 TOTP code matched this 30-second time step.
    TotpStep(i64),
    /// A recovery code matched this digest in storage.
    RecoveryCode(RecoveryCodeHash),
}

/// Outcome of the pre-Argon2id TOTP or recovery code check.
enum PrecheckResult {
    /// Second factor passed read-only verification and awaits consumption after
    /// password verification.
    Matched(SecondFactorMatch),
    /// Second factor was missing, malformed, wrong, or replayed.
    Refused(Decision<SigninOutcome>),
}

/// Verifies a submitted TOTP or recovery code without mutating stored state.
async fn precheck_second_factor(
    caps: &SigninCaps<'_>,
    principal_id: &PrincipalId,
    factor: &TotpFactor,
    submitted: Option<&Secret<String>>,
) -> Result<PrecheckResult, Fault> {
    let raw = submitted.map_or("", |secret| secret.expose().as_str());
    if let Some(code) = TotpCode::parse(raw) {
        let Ok(unix_seconds) = u64::try_from(caps.now.as_millis() / 1_000) else {
            return Ok(PrecheckResult::Refused(totp_refused(principal_id)));
        };
        let Some(matched_step) = carozo_crypto::verify_totp_6(
            factor.algorithm().to_crypto(),
            factor.secret().expose(),
            unix_seconds,
            code.as_bytes(),
            crate::mfa::TOTP_SKEW_STEPS,
        ) else {
            return Ok(PrecheckResult::Refused(totp_refused(principal_id)));
        };
        if factor
            .last_used_step()
            .is_some_and(|last| matched_step <= last)
        {
            return Ok(PrecheckResult::Refused(totp_replayed(principal_id)));
        }
        return Ok(PrecheckResult::Matched(SecondFactorMatch::TotpStep(
            matched_step,
        )));
    }

    if let Some(recovery_code) = RecoveryCode::parse(raw) {
        let hash = RecoveryCodeHash::from_code(&recovery_code);
        let present = caps
            .totp
            .has_recovery_code(principal_id.clone(), hash)
            .await
            .map_err(|_| Fault::unavailable("totp_store"))?;
        if present {
            return Ok(PrecheckResult::Matched(SecondFactorMatch::RecoveryCode(
                hash,
            )));
        }
    }

    Ok(PrecheckResult::Refused(totp_refused(principal_id)))
}

/// Builds the decision that refuses one attempt and records the check that ran.
fn refused(reason: RefusalReason) -> Decision<SigninOutcome> {
    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::signin_refused(reason));
    Decision::granted(SigninOutcome::Refused, audit)
}

/// Builds the refusal decision for a missing, malformed, or wrong TOTP or
/// recovery code.
fn totp_refused(principal: &PrincipalId) -> Decision<SigninOutcome> {
    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::totp_refused(principal));
    audit.push(AuditEvent::signin_refused(RefusalReason::TotpRefused));
    Decision::granted(SigninOutcome::Refused, audit)
}

/// Builds the refusal decision for a replayed TOTP time step.
fn totp_replayed(principal: &PrincipalId) -> Decision<SigninOutcome> {
    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::totp_replayed(principal));
    audit.push(AuditEvent::signin_refused(RefusalReason::TotpReplayed));
    Decision::granted(SigninOutcome::Refused, audit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ClientType;
    use crate::entropy::{Entropy, IDENTIFIER_LENGTH};
    use crate::fault::Unavailable;
    use crate::mfa::{Acr, TotpFactorSummary};
    use crate::policy::Policy;
    use crate::port::{
        AttemptLimiter, Creation, CredentialCheck, CredentialStore, PortFuture, PrincipalLookup,
        Sessions, TotpStore,
    };
    use crate::principal::{CredentialVerifier, Principal, PrincipalId};
    use crate::redirect::RegisteredRedirects;
    use crate::session::{Challenge, ClientState, ParkedRequest, ParkedStep};
    use crate::test_support::{FixtureSessions, SequenceSource, block_on, default_policy};
    use crate::time::Lifetime;
    use proptest::prelude::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The instant that every test runs at.
    const NOW: i64 = 1_700_000_000_000;

    /// The password that the fixture verifier holds.
    const PASSWORD: &str = "Tr0ub4dor-and-3";

    /// The registered name and identifier of the fixture principal.
    const NAME: &str = "demo";

    /// The window that the fixture limiter applies, in milliseconds.
    const WINDOW: u64 = 60_000;

    /// The number of failures that the fixture window admits.
    const LIMIT: u32 = 5;

    /// A directory of principals, their optional verifiers, TOTP factors, and
    /// hashed recovery codes.
    struct FixtureDirectory {
        entries: Vec<(Principal, Option<CredentialVerifier>)>,
        totp: Mutex<HashMap<PrincipalId, TotpFactor>>,
        recovery: Mutex<HashMap<PrincipalId, HashSet<RecoveryCodeHash>>>,
        available: bool,
        resolutions: AtomicUsize,
    }

    impl FixtureDirectory {
        fn new(verifier: CredentialVerifier) -> FixtureDirectory {
            FixtureDirectory {
                entries: vec![(principal(), Some(verifier))],
                totp: Mutex::new(HashMap::new()),
                recovery: Mutex::new(HashMap::new()),
                available: true,
                resolutions: AtomicUsize::new(0),
            }
        }

        fn without_verifier() -> FixtureDirectory {
            FixtureDirectory {
                entries: vec![(principal(), None)],
                totp: Mutex::new(HashMap::new()),
                recovery: Mutex::new(HashMap::new()),
                available: true,
                resolutions: AtomicUsize::new(0),
            }
        }

        fn unavailable(verifier: CredentialVerifier) -> FixtureDirectory {
            FixtureDirectory {
                available: false,
                ..FixtureDirectory::new(verifier)
            }
        }

        fn resolutions(&self) -> usize {
            self.resolutions.load(Ordering::Relaxed)
        }
    }

    impl PrincipalLookup for FixtureDirectory {
        fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            self.resolutions.fetch_add(1, Ordering::Relaxed);
            let found = self
                .entries
                .iter()
                .find(|(principal, _)| principal.name() == &name)
                .map(|(principal, _)| principal.clone());
            Box::pin(async move { Ok(found) })
        }

        fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let found = self
                .entries
                .iter()
                .find(|(principal, _)| principal.id() == &id)
                .map(|(principal, _)| principal.clone());
            Box::pin(async move { Ok(found) })
        }
    }

    impl CredentialStore for FixtureDirectory {
        fn verifier(&self, id: PrincipalId) -> PortFuture<'_, Option<CredentialVerifier>> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let found = self
                .entries
                .iter()
                .find(|(principal, _)| principal.id() == &id)
                .and_then(|(_, verifier)| verifier.clone());
            Box::pin(async move { Ok(found) })
        }
    }

    impl TotpStore for FixtureDirectory {
        fn set_totp(
            &self,
            principal_id: PrincipalId,
            factor: TotpFactor,
            recovery_codes: Vec<RecoveryCodeHash>,
        ) -> PortFuture<'_, crate::mfa::TotpStoreOutcome> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            if !self.entries.iter().any(|(p, _)| p.id() == &principal_id) {
                return Box::pin(async { Ok(crate::mfa::TotpStoreOutcome::PrincipalUnknown) });
            }
            self.totp
                .lock()
                .expect("the fixture lock")
                .insert(principal_id.clone(), factor);
            self.recovery
                .lock()
                .expect("the fixture lock")
                .insert(principal_id, recovery_codes.into_iter().collect());
            Box::pin(async { Ok(crate::mfa::TotpStoreOutcome::Stored) })
        }

        fn totp_factor(&self, principal_id: PrincipalId) -> PortFuture<'_, Option<TotpFactor>> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let found = self
                .totp
                .lock()
                .expect("the fixture lock")
                .get(&principal_id)
                .cloned();
            Box::pin(async move { Ok(found) })
        }

        fn totp_summary(
            &self,
            principal_id: PrincipalId,
        ) -> PortFuture<'_, Option<TotpFactorSummary>> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let summary = self
                .totp
                .lock()
                .expect("the fixture lock")
                .get(&principal_id)
                .map(|factor| {
                    let count = self
                        .recovery
                        .lock()
                        .expect("the fixture lock")
                        .get(&principal_id)
                        .map_or(0, |set| u32::try_from(set.len()).unwrap_or(u32::MAX));
                    TotpFactorSummary {
                        algorithm: factor.algorithm(),
                        recovery_codes_remaining: count,
                    }
                });
            Box::pin(async move { Ok(summary) })
        }

        fn consume_totp_step(
            &self,
            principal_id: PrincipalId,
            step: i64,
        ) -> PortFuture<'_, TotpStepOutcome> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let mut guard = self.totp.lock().expect("the fixture lock");
            let Some(factor) = guard.get_mut(&principal_id) else {
                return Box::pin(async { Ok(TotpStepOutcome::Unknown) });
            };
            if factor.last_used_step().is_some_and(|last| step <= last) {
                return Box::pin(async { Ok(TotpStepOutcome::Replayed) });
            }
            *factor = TotpFactor::new(
                factor.algorithm(),
                factor.secret().clone(),
                Some(step),
                factor.created_at(),
            );
            Box::pin(async { Ok(TotpStepOutcome::Accepted) })
        }

        fn has_recovery_code(
            &self,
            principal_id: PrincipalId,
            hash: RecoveryCodeHash,
        ) -> PortFuture<'_, bool> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let present = self
                .recovery
                .lock()
                .expect("the fixture lock")
                .get(&principal_id)
                .is_some_and(|set| set.contains(&hash));
            Box::pin(async move { Ok(present) })
        }

        fn consume_recovery_code(
            &self,
            principal_id: PrincipalId,
            hash: RecoveryCodeHash,
        ) -> PortFuture<'_, RecoveryCodeOutcome> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let removed = self
                .recovery
                .lock()
                .expect("the fixture lock")
                .get_mut(&principal_id)
                .is_some_and(|set| set.remove(&hash));
            let outcome = if removed {
                RecoveryCodeOutcome::Consumed
            } else {
                RecoveryCodeOutcome::Unknown
            };
            Box::pin(async move { Ok(outcome) })
        }

        fn recovery_code_count(&self, principal_id: PrincipalId) -> PortFuture<'_, u32> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let count = self
                .recovery
                .lock()
                .expect("the fixture lock")
                .get(&principal_id)
                .map_or(0, |set| u32::try_from(set.len()).unwrap_or(u32::MAX));
            Box::pin(async move { Ok(count) })
        }

        fn delete_totp(&self, principal_id: PrincipalId) -> PortFuture<'_, crate::port::Deletion> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_directory")) });
            }
            let removed = self
                .totp
                .lock()
                .expect("the fixture lock")
                .remove(&principal_id)
                .is_some();
            self.recovery
                .lock()
                .expect("the fixture lock")
                .remove(&principal_id);
            let outcome = if removed {
                crate::port::Deletion::Deleted
            } else {
                crate::port::Deletion::Unknown
            };
            Box::pin(async move { Ok(outcome) })
        }
    }

    /// A limiter with a fixed window.
    struct FixtureLimiter {
        counts: Mutex<HashMap<PrincipalName, (Timestamp, u32)>>,
        available: bool,
    }

    impl FixtureLimiter {
        fn new() -> FixtureLimiter {
            FixtureLimiter {
                counts: Mutex::new(HashMap::new()),
                available: true,
            }
        }

        fn unavailable() -> FixtureLimiter {
            FixtureLimiter {
                available: false,
                ..FixtureLimiter::new()
            }
        }

        fn count(&self, name: &PrincipalName) -> u32 {
            self.counts
                .lock()
                .expect("the fixture lock")
                .get(name)
                .map(|(_, count)| *count)
                .unwrap_or(0)
        }
    }

    impl AttemptLimiter for FixtureLimiter {
        fn attempt(&self, name: PrincipalName, now: Timestamp) -> PortFuture<'_, Attempts> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_limiter")) });
            }
            let mut counts = self.counts.lock().expect("the fixture lock");
            let (start, count) = counts.entry(name).or_insert((now, 0));
            let ends = start
                .checked_add(Lifetime::from_millis(WINDOW))
                .expect("the fixture window is in range");
            if now.as_millis() >= ends.as_millis() {
                // The window ended, so it begins again at this attempt.
                *start = now;
                *count = 1;
                return Box::pin(async { Ok(Attempts::Permitted) });
            }
            *count += 1;
            let count = *count;
            let until = ends;
            Box::pin(async move {
                if count > LIMIT {
                    Ok(Attempts::Exhausted { until })
                } else {
                    Ok(Attempts::Permitted)
                }
            })
        }

        fn clear(&self, name: PrincipalName) -> PortFuture<'_, ()> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("a_fixture_limiter")) });
            }
            self.counts.lock().expect("the fixture lock").remove(&name);
            Box::pin(async { Ok(()) })
        }
    }

    /// Operating mode for [`FixtureCheck`].
    #[derive(Clone, Copy)]
    enum CheckMode {
        /// Run real `carozo_crypto::verify_password`.
        Real,
        /// Immediately reject without running Argon2id (for high-iteration property tests).
        FastReject,
        /// Report `Verdict::Busy`.
        Busy,
        /// Report `Unavailable`.
        Unavailable,
    }

    /// A credential check stub supporting real verification, fast rejection,
    /// saturation, and fault injection.
    struct FixtureCheck {
        mode: CheckMode,
        checks: AtomicUsize,
    }

    impl FixtureCheck {
        fn new() -> FixtureCheck {
            FixtureCheck {
                mode: CheckMode::Real,
                checks: AtomicUsize::new(0),
            }
        }

        fn fast_reject() -> FixtureCheck {
            FixtureCheck {
                mode: CheckMode::FastReject,
                checks: AtomicUsize::new(0),
            }
        }

        fn busy() -> FixtureCheck {
            FixtureCheck {
                mode: CheckMode::Busy,
                checks: AtomicUsize::new(0),
            }
        }

        fn unavailable() -> FixtureCheck {
            FixtureCheck {
                mode: CheckMode::Unavailable,
                checks: AtomicUsize::new(0),
            }
        }

        fn checks(&self) -> usize {
            self.checks.load(Ordering::Relaxed)
        }
    }

    impl CredentialCheck for FixtureCheck {
        fn check(
            &self,
            verifier: CredentialVerifier,
            password: Secret<String>,
        ) -> PortFuture<'_, Verdict> {
            match self.mode {
                CheckMode::Busy => Box::pin(async {
                    Ok(Verdict::Busy {
                        retry_after: Lifetime::from_millis(1_000),
                    })
                }),
                CheckMode::Unavailable => {
                    Box::pin(async { Err(Unavailable::new("a_fixture_checker")) })
                }
                CheckMode::FastReject => {
                    self.checks.fetch_add(1, Ordering::Relaxed);
                    Box::pin(async { Ok(Verdict::Rejected) })
                }
                CheckMode::Real => {
                    self.checks.fetch_add(1, Ordering::Relaxed);
                    let verdict = match carozo_crypto::verify_password(
                        verifier.expose(),
                        password.expose().as_bytes(),
                    ) {
                        carozo_crypto::PasswordVerdict::Matched => Verdict::Matched,
                        carozo_crypto::PasswordVerdict::Rejected => Verdict::Rejected,
                        carozo_crypto::PasswordVerdict::Unusable => Verdict::Unusable,
                    };
                    Box::pin(async move { Ok(verdict) })
                }
            }
        }
    }

    /// The fixture that one test runs against.
    struct Harness {
        policy: Policy,
        directory: FixtureDirectory,
        sessions: FixtureSessions,
        limiter: FixtureLimiter,
        credentials: FixtureCheck,
        source: SequenceSource,
    }

    impl Harness {
        fn new(verifier: CredentialVerifier) -> Harness {
            Harness {
                policy: default_policy(),
                directory: FixtureDirectory::new(verifier),
                sessions: FixtureSessions::new(),
                limiter: FixtureLimiter::new(),
                credentials: FixtureCheck::new(),
                source: SequenceSource::default(),
            }
        }

        fn run(&self, body: &str) -> Result<Decision<SigninOutcome>, Fault> {
            self.run_at(body, Timestamp::from_millis(NOW))
        }

        fn run_at(&self, body: &str, now: Timestamp) -> Result<Decision<SigninOutcome>, Fault> {
            let form = Form::parse(body).expect("the fixture body is a valid form");
            let entropy = Entropy::new(&self.source);
            let issuer = crate::issuer::Issuer::parse("https://issuer.example").unwrap();
            let caps = SigninCaps {
                now,
                issuer: &issuer,
                policy: &self.policy,
                principals: &self.directory,
                credential_store: &self.directory,
                totp: &self.directory,
                credentials: &self.credentials,
                sessions: &self.sessions,
                attempts: &self.limiter,
                entropy,
            };
            block_on(submit(&caps, form))
        }

        /// Parks the request that the authorization use case parks, and returns
        /// its handle.
        fn park(&self) -> ParkedHandle {
            let handle = ParkedHandle::new([11u8; IDENTIFIER_LENGTH]);
            let now = Timestamp::from_millis(NOW);
            let expires_at = now
                .checked_add(self.policy.parked_request_lifetime())
                .expect("the fixture window is in range");
            assert_eq!(
                block_on(
                    self.sessions
                        .park(handle.clone(), parked_request(), now, expires_at),
                )
                .expect("the fixture parks"),
                Creation::Created
            );
            handle
        }
    }

    fn principal() -> Principal {
        Principal::new(
            PrincipalId::parse(NAME).expect("a valid identifier"),
            PrincipalName::parse(NAME).expect("a valid name"),
        )
    }

    fn name() -> PrincipalName {
        PrincipalName::parse(NAME).expect("a valid name")
    }

    /// Returns a verifier that holds [`PASSWORD`].
    fn correct_verifier() -> CredentialVerifier {
        let verifier = carozo_crypto::hash_password(PASSWORD.as_bytes(), &[9u8; 16])
            .expect("the crate mints a verifier");
        CredentialVerifier::parse(&verifier).expect("the value is a stored verifier")
    }

    /// Returns a verifier that no password can match.
    fn unusable_verifier() -> CredentialVerifier {
        CredentialVerifier::parse("$argon2id$fixture").expect("the value is a stored verifier")
    }

    fn parked_request() -> ParkedRequest {
        let redirects = RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"])
            .expect("a registered redirect");
        let redirect = redirects
            .matches("https://client.example/cb")
            .expect("the registered value matches itself");
        ParkedRequest::new(
            ClientIdentifier::parse_protocol("sample-app").expect("a valid identifier"),
            crate::authorization_details::GrantedPermissions::from_scope(
                Scope::parse("example:read").expect("a valid scope"),
            )
            .expect("non-empty scope"),
            Challenge::parse(&"a".repeat(43)).expect("a valid challenge"),
            redirect,
            Some(ClientState::parse("opaque-state").expect("a valid state")),
        )
    }

    /// Percent-encodes one form component so arbitrary ASCII test inputs parse cleanly.
    fn encode_component(value: &str) -> String {
        let mut encoded = String::with_capacity(value.len());
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    encoded.push(char::from(byte));
                }
                _ => {
                    encoded.push('%');
                    encoded.push(char::from(b"0123456789ABCDEF"[usize::from(byte >> 4)]));
                    encoded.push(char::from(b"0123456789ABCDEF"[usize::from(byte & 0x0f)]));
                }
            }
        }
        encoded
    }

    /// Builds a sign-in body for one handle, name, and password.
    fn body(handle: &ParkedHandle, name: &str, password: &str) -> String {
        format!(
            "{HANDLE_FIELD}={}&{USERNAME_FIELD}={}&{PASSWORD_FIELD}={}",
            handle.encode(),
            encode_component(name),
            encode_component(password),
        )
    }

    /// Returns the consent view that a decision carries, and `None` for another
    /// outcome.
    fn consent_of(decision: &Decision<SigninOutcome>) -> Option<ConsentView> {
        decision
            .outcome
            .clone()
            .granted()
            .and_then(SigninOutcome::consent)
    }

    fn succeeded() -> AuditEvent {
        AuditEvent::signin_succeeded(&principal())
    }

    #[test]
    fn a_correct_credential_yields_the_consent_view_and_a_session() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        let decision = harness
            .run(&body(&handle, NAME, PASSWORD))
            .expect("the fixture answers");

        let view = consent_of(&decision).expect("the credential matches");
        assert_eq!(view.client().as_str(), "sample-app");
        assert_eq!(view.scopes().to_string(), "example:read");
        assert_eq!(view.subject().as_str(), NAME, "the page names the subject");
        assert_eq!(
            decision.audit.events(),
            [succeeded()],
            "the trail records the sign-in and nothing else"
        );

        // The parked request that the sign-in form named was consumed.
        assert!(!harness.sessions.has_parked(&handle), "admission consumes");
        // The session exists under the digest of the identifier that the view
        // carries, and it expires at the configured refresh lifetime.
        let session = harness
            .sessions
            .session(SessionHash::from_id(view.session()))
            .expect("the store holds the session");
        assert_eq!(session.principal().as_str(), NAME);
        assert_eq!(session.issued_at(), Timestamp::from_millis(NOW));
        assert_eq!(
            session.expires_at(),
            Timestamp::from_millis(NOW)
                .checked_add(harness.policy.session_lifetime())
                .expect("the fixture window is in range")
        );
        // The consent form carries a fresh handle, and it names the request at
        // the next step.
        assert_ne!(view.handle(), &handle, "the handle rotates at sign-in");
        let consent = harness
            .sessions
            .request(view.handle())
            .expect("the store holds the request at the consent step");
        assert_eq!(
            consent.step(),
            &ParkedStep::AwaitingConsent {
                subject: PrincipalId::parse(NAME).expect("a valid identifier"),
                auth: crate::session::AuthContext::new(
                    Timestamp::from_millis(NOW),
                    AuthStrength::password_only(),
                ),
            }
        );
        assert_eq!(
            consent.subject().map(PrincipalId::as_str),
            Some(NAME),
            "the consent step records the principal that signed in"
        );
        assert_eq!(consent.client(), parked_request().client());
        assert_eq!(consent.scopes(), parked_request().scopes());
        assert_eq!(consent.challenge(), parked_request().challenge());
        assert_eq!(consent.redirect(), parked_request().redirect());
        assert_eq!(consent.state(), parked_request().state());
        assert_eq!(
            harness.sessions.expires_at(view.handle()),
            Some(
                Timestamp::from_millis(NOW)
                    .checked_add(harness.policy.parked_request_lifetime())
                    .expect("the fixture window is in range")
            ),
            "the parked window restarts at sign-in"
        );
        // The success cleared the count for the name.
        assert_eq!(harness.limiter.count(&name()), 0);
    }

    #[test]
    fn a_wrong_credential_is_refused_and_leaves_the_request_for_the_next_attempt() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();

        let decision = harness
            .run(&body(&handle, NAME, "wrong-password"))
            .expect("the fixture answers");
        assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::CredentialRefused)]
        );
        assert_eq!(harness.limiter.count(&name()), 1, "the refusal is counted");
        assert!(
            harness.sessions.has_parked(&handle),
            "a refused attempt consumes nothing"
        );
        assert_eq!(harness.sessions.session_count(), 0);

        // The same handle with the right password is the next attempt, and it
        // succeeds. That property is the reason the attempt is recorded before
        // the check and the handle is consumed after it.
        let decision = harness
            .run(&body(&handle, NAME, PASSWORD))
            .expect("the fixture answers");
        assert!(consent_of(&decision).is_some());
    }

    #[test]
    fn five_failures_are_counted_and_the_sixth_reports_the_window_end() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        for attempt in 1..=LIMIT {
            let decision = harness
                .run(&body(&handle, NAME, "wrong-password"))
                .expect("the fixture answers");
            assert_eq!(
                decision.outcome.granted(),
                Some(SigninOutcome::Refused),
                "attempt {attempt}"
            );
            assert_eq!(harness.limiter.count(&name()), attempt);
        }
        let resolutions = harness.directory.resolutions();

        let decision = harness
            .run(&body(&handle, NAME, "wrong-password"))
            .expect("the fixture answers");
        let until = Timestamp::from_millis(NOW)
            .checked_add(Lifetime::from_millis(WINDOW))
            .expect("the fixture window is in range");
        assert_eq!(
            decision.outcome.granted(),
            Some(SigninOutcome::Limited { until })
        );
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::attempt_limited(until)]
        );
        assert_eq!(
            harness.directory.resolutions(),
            resolutions,
            "a limited answer never consults the directory"
        );
        assert!(
            harness.sessions.has_parked(&handle),
            "a limited answer consumes nothing"
        );

        // The window ends sixty seconds after the first attempt, and the next
        // attempt is admitted.
        let decision = harness
            .run_at(&body(&handle, NAME, PASSWORD), until)
            .expect("the fixture answers");
        assert!(consent_of(&decision).is_some());
    }

    #[test]
    fn a_success_clears_the_count_for_that_name_alone() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        for _ in 0..3 {
            let decision = harness
                .run(&body(&handle, NAME, "wrong-password"))
                .expect("the fixture answers");
            assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        }
        assert_eq!(harness.limiter.count(&name()), 3);
        let decision = harness
            .run(&body(&handle, NAME, PASSWORD))
            .expect("the fixture answers");
        assert!(consent_of(&decision).is_some());
        assert_eq!(harness.limiter.count(&name()), 0, "the success clears it");

        // Three more failures stay inside the window that the success reset, so
        // a success cannot leave a name one attempt from a lockout.
        for attempt in 1..=3 {
            let decision = harness
                .run(&body(&handle, NAME, "wrong-password"))
                .expect("the fixture answers");
            assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
            assert_eq!(harness.limiter.count(&name()), attempt);
        }
    }

    #[test]
    fn a_malformed_name_and_an_absent_name_produce_the_one_refusal() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        let malformed = harness
            .run(&body(&handle, "two words", PASSWORD))
            .expect("the fixture answers");
        let unknown = harness
            .run(&body(&handle, "nobody", PASSWORD))
            .expect("the fixture answers");
        assert_eq!(
            malformed.outcome, unknown.outcome,
            "the answer is one value for both cases"
        );
        assert_eq!(malformed.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            malformed.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::NameMalformed)]
        );
        assert_eq!(
            unknown.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::PrincipalUnknown)],
            "the trail keeps the distinction that the answer drops"
        );
        assert_eq!(
            harness
                .limiter
                .count(&PrincipalName::parse("nobody").expect("a valid name")),
            1,
            "an absent name is counted, a malformed one cannot be"
        );
        assert_eq!(harness.limiter.count(&name()), 0);
    }

    #[test]
    fn every_refusal_is_the_same_value() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        let cases = [
            String::from("username=demo&password=x"),
            String::from("handle=not-a-handle&username=demo&password=x"),
            body(&handle, "two words", PASSWORD),
            body(&handle, "nobody", PASSWORD),
            body(&handle, NAME, "wrong-password"),
        ];
        for case in cases {
            let decision = harness.run(&case).expect("the fixture answers");
            assert_eq!(
                decision.outcome.granted(),
                Some(SigninOutcome::Refused),
                "{case} is refused"
            );
        }
    }

    #[test]
    fn an_absent_password_is_a_refused_guess() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        let body = format!("{HANDLE_FIELD}={}&{USERNAME_FIELD}={NAME}", handle.encode());
        let decision = harness.run(&body).expect("the fixture answers");
        assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::CredentialRefused)]
        );
        assert_eq!(harness.limiter.count(&name()), 1);
    }

    #[test]
    fn an_unusable_verifier_is_the_refusal_that_a_wrong_password_produces() {
        let harness = Harness::new(unusable_verifier());
        let handle = harness.park();
        let decision = harness
            .run(&body(&handle, NAME, PASSWORD))
            .expect("the fixture answers");
        assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::VerifierUnusable)],
            "the trail records which check failed"
        );
        assert!(harness.sessions.has_parked(&handle));
    }

    #[test]
    fn a_handle_that_names_no_live_request_is_refused_and_carries_no_session() {
        let harness = Harness::new(correct_verifier());
        let handle = ParkedHandle::new([12u8; IDENTIFIER_LENGTH]);
        let decision = harness
            .run(&body(&handle, NAME, PASSWORD))
            .expect("the fixture answers");
        assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::parked_request_unknown()],
            "signin_succeeded is not emitted when admission fails"
        );
        assert_eq!(harness.sessions.session_count(), 0);
        assert_eq!(
            harness.limiter.count(&name()),
            1,
            "attempt counter is not cleared when admission fails"
        );
    }

    #[test]
    fn dummy_verifier_executes_floor_cost_argon2id_and_preserves_parity() {
        // Prove the dummy verifier is accepted by carozo-crypto and runs Argon2id
        // rather than short-circuiting as Unusable.
        let floor_dummy = dummy_verifier(carozo_crypto::Argon2Params::floor());
        assert_eq!(
            carozo_crypto::verify_password(floor_dummy.expose(), b"any-password"),
            carozo_crypto::PasswordVerdict::Rejected
        );

        // Unknown principal runs CredentialCheck::check with the dummy verifier.
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        let decision = harness
            .run(&body(&handle, "nobody", PASSWORD))
            .expect("the fixture answers");
        assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::PrincipalUnknown)]
        );
        assert_eq!(harness.credentials.checks(), 1);

        // Unknown principal propagates Busy identically to an existing principal.
        let busy_harness = Harness {
            credentials: FixtureCheck::busy(),
            ..Harness::new(correct_verifier())
        };
        let busy_handle = busy_harness.park();
        let retry_after = Lifetime::from_millis(1_000);
        let decision = busy_harness
            .run(&body(&busy_handle, "nobody", PASSWORD))
            .expect("the fixture answers");
        assert_eq!(
            decision.outcome.granted(),
            Some(SigninOutcome::Busy { retry_after })
        );
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::credential_check_busy(retry_after)]
        );

        // Unknown principal propagates Unavailable identically to an existing principal.
        let fault_harness = Harness {
            credentials: FixtureCheck::unavailable(),
            ..Harness::new(correct_verifier())
        };
        let fault_handle = fault_harness.park();
        assert_eq!(
            fault_harness
                .run(&body(&fault_handle, "nobody", PASSWORD))
                .expect_err("credential_check outage is a fault"),
            Fault::Unavailable(Unavailable::new("credential_check"))
        );

        // Existing principal with no stored verifier also runs dummy check and
        // preserves Busy parity.
        let missing_verifier = Harness {
            directory: FixtureDirectory::without_verifier(),
            ..Harness::new(correct_verifier())
        };
        let mv_handle = missing_verifier.park();
        let decision = missing_verifier
            .run(&body(&mv_handle, NAME, PASSWORD))
            .expect("the fixture answers");
        assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::VerifierUnusable)]
        );
        assert_eq!(missing_verifier.credentials.checks(), 1);
    }

    #[test]
    fn a_password_never_reaches_the_trail_or_the_view() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        let password = "PASSWORD-SENTINEL-77";
        let decision = harness
            .run(&body(&handle, NAME, password))
            .expect("the fixture answers");
        let trail = format!("{:?}", decision.audit);
        assert!(!trail.contains(password), "the trail carried the password");
        let whole = format!("{decision:?}");
        assert!(
            !whole.contains(password),
            "the decision carried the password"
        );
        assert!(!whole.contains(NAME), "the decision carried the name");
    }

    #[test]
    fn an_unavailable_capability_is_a_fault_that_names_it() {
        let handle = Harness::new(correct_verifier()).park();
        let body = body(&handle, NAME, PASSWORD);

        let unavailable_directory = Harness {
            directory: FixtureDirectory::unavailable(correct_verifier()),
            ..Harness::new(correct_verifier())
        };
        let fault = unavailable_directory
            .run(&body)
            .expect_err("a fault is not a decision");
        assert_eq!(
            fault,
            Fault::Unavailable(Unavailable::new("principal_lookup"))
        );

        let unavailable_limiter = Harness {
            limiter: FixtureLimiter::unavailable(),
            ..Harness::new(correct_verifier())
        };
        let fault = unavailable_limiter
            .run(&body)
            .expect_err("a fault is not a decision");
        assert_eq!(
            fault,
            Fault::Unavailable(Unavailable::new("attempt_limiter"))
        );

        let unavailable_store = Harness {
            sessions: FixtureSessions::unavailable(),
            ..Harness::new(correct_verifier())
        };
        let fault = unavailable_store
            .run(&body)
            .expect_err("a fault is not a decision");
        assert_eq!(fault, Fault::Unavailable(Unavailable::new("sessions")));

        let unavailable_checker = Harness {
            credentials: FixtureCheck::unavailable(),
            ..Harness::new(correct_verifier())
        };
        let fault = unavailable_checker
            .run(&body)
            .expect_err("a fault is not a decision");
        assert_eq!(
            fault,
            Fault::Unavailable(Unavailable::new("credential_check"))
        );
    }

    #[test]
    fn the_fixture_parked_request_is_the_one_that_the_store_holds() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        let stored = harness
            .sessions
            .request(&handle)
            .expect("the fixture parked the request");
        assert_eq!(stored.step(), &ParkedStep::AwaitingSignIn);
        assert_eq!(
            harness.sessions.expires_at(&handle),
            Some(
                Timestamp::from_millis(NOW)
                    .checked_add(harness.policy.parked_request_lifetime())
                    .expect("the fixture window is in range")
            )
        );
        assert_eq!(stored.client(), parked_request().client());
    }

    proptest! {
        // A name that a parser refuses and a name that the directory does not
        // hold produce one outcome, so the answer cannot separate the two.
        #[test]
        fn a_refused_name_is_one_outcome(
            received in proptest::collection::vec(0x21u8..=0x7e, 0..=72)
                .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes")),
            absent in "[A-Za-z0-9-]{8,16}",
        ) {
            let harness = Harness {
                credentials: FixtureCheck::fast_reject(),
                ..Harness::new(unusable_verifier())
            };
            let handle = harness.park();
            let received = harness
                .run(&body(&handle, &received, "wrong-password"))
                .expect("the fixture answers");
            let absent = harness
                .run(&body(&handle, &format!("absent-{absent}"), "wrong-password"))
                .expect("the fixture answers");
            prop_assert_eq!(&received.outcome, &absent.outcome);
            prop_assert_eq!(
                received.outcome.clone().granted(),
                Some(SigninOutcome::Refused)
            );
            prop_assert!(harness.sessions.session_count() == 0);
        }

        // No event carries any six-byte window of a submitted password, and the
        // consent view carries none of the name that the form submitted.
        #[test]
        fn no_event_carries_a_byte_of_the_password(
            password in "[A-Za-z0-9]{12,32}",
        ) {
            let harness = Harness {
                credentials: FixtureCheck::fast_reject(),
                ..Harness::new(unusable_verifier())
            };
            let handle = harness.park();
            let decision = harness
                .run(&body(&handle, NAME, &password))
                .expect("the fixture answers");
            let rendered = format!("{:?}", decision.audit);
            prop_assert!(!rendered.contains(&password));
            for window in password.as_bytes().windows(6) {
                let window = core::str::from_utf8(window).expect("ASCII bytes");
                prop_assert!(!rendered.contains(window), "the trail carried {window:?}");
            }
            let whole = format!("{decision:?}");
            prop_assert!(!whole.contains(&password));
        }
    }

    #[test]
    fn the_reason_spellings_are_stable() {
        let reasons = [
            (RefusalReason::FormMalformed, "form_malformed"),
            (RefusalReason::NameMalformed, "name_malformed"),
            (RefusalReason::HandleMalformed, "handle_malformed"),
            (RefusalReason::PrincipalUnknown, "principal_unknown"),
            (RefusalReason::CredentialRefused, "credential_refused"),
            (RefusalReason::VerifierUnusable, "verifier_unusable"),
            (RefusalReason::PasswordTooLong, "password_too_long"),
            (RefusalReason::TotpRefused, "totp_refused"),
            (RefusalReason::TotpReplayed, "totp_replayed"),
        ];
        for (reason, spelling) in reasons {
            assert_eq!(reason.as_str(), spelling);
            assert_eq!(AuditEvent::signin_refused(reason).kind(), "signin_refused");
        }
        assert_eq!(
            AuditEvent::attempt_limited(Timestamp::from_millis(NOW)).kind(),
            "attempt_limited"
        );
        assert_eq!(
            AuditEvent::credential_check_busy(Lifetime::from_millis(1_000)).kind(),
            "credential_check_busy"
        );
        assert_eq!(
            AuditEvent::parked_request_unknown().kind(),
            "parked_request_unknown"
        );
    }

    #[test]
    fn a_capability_that_cannot_start_a_check_answers_with_a_delay() {
        let harness = Harness {
            credentials: FixtureCheck::busy(),
            ..Harness::new(correct_verifier())
        };
        let handle = harness.park();
        let retry_after = Lifetime::from_millis(1_000);
        let decision = harness
            .run(&body(&handle, NAME, PASSWORD))
            .expect("the fixture answers");

        assert_eq!(
            decision.outcome.granted(),
            Some(SigninOutcome::Busy { retry_after })
        );
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::credential_check_busy(retry_after)]
        );
        // The attempt is counted before the check runs, so a saturated
        // capability cannot become a way to guess without a count.
        assert_eq!(harness.limiter.count(&name()), 1);
        assert!(
            harness.sessions.has_parked(&handle),
            "a busy answer consumes nothing"
        );
        assert_eq!(harness.sessions.session_count(), 0);
        assert_eq!(
            harness.credentials.checks(),
            0,
            "a busy answer runs no comparison"
        );
    }

    #[test]
    fn a_handle_of_the_wrong_shape_names_no_request() {
        let harness = Harness::new(correct_verifier());
        let decision = harness
            .run(&format!(
                "{HANDLE_FIELD}=short&{USERNAME_FIELD}={NAME}&{PASSWORD_FIELD}={PASSWORD}"
            ))
            .expect("the fixture answers");
        assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::HandleMalformed)]
        );
        assert_eq!(
            harness.directory.resolutions(),
            0,
            "a handle that names nothing never reaches a credential"
        );
        assert_eq!(harness.limiter.count(&name()), 0);
    }

    #[test]
    fn a_password_longer_than_512_bytes_is_refused_before_credential_check() {
        let harness = Harness::new(correct_verifier());
        let handle = harness.park();
        let long_password = "p".repeat(MAX_PASSWORD_BYTES + 1);
        let decision = harness
            .run(&body(&handle, NAME, &long_password))
            .expect("the fixture answers");
        assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::PasswordTooLong)]
        );
        assert_eq!(harness.limiter.count(&name()), 1);
        assert_eq!(harness.directory.resolutions(), 0);
        assert_eq!(harness.credentials.checks(), 0);
    }

    #[test]
    fn dummy_verifier_matches_configured_argon2_cost() {
        let cost = carozo_crypto::Argon2Params::new(32 * 1024, 3, 2).expect("valid custom cost");
        let dummy = dummy_verifier(cost);
        assert!(dummy.expose().contains("m=32768,t=3,p=2"));
    }

    fn body_with_totp(handle: &ParkedHandle, name: &str, password: &str, totp: &str) -> String {
        format!(
            "{}&{TOTP_FIELD}={}",
            body(handle, name, password),
            encode_component(totp)
        )
    }

    fn enroll_totp(harness: &Harness) -> (Vec<u8>, RecoveryCode) {
        let secret_bytes = b"12345678901234567890".to_vec();
        let secret =
            crate::mfa::TotpSecret::from_bytes(secret_bytes.clone()).expect("valid secret");
        let factor = TotpFactor::new(
            crate::mfa::TotpHash::Sha1,
            secret,
            None,
            Timestamp::from_millis(NOW - 60_000),
        );
        let recovery = RecoveryCode::parse("ABCD-EFGH-JKLM-NPQR").expect("valid recovery code");
        let outcome = block_on(harness.directory.set_totp(
            principal().id().clone(),
            factor,
            vec![RecoveryCodeHash::from_code(&recovery)],
        ))
        .expect("set_totp succeeds");
        assert_eq!(outcome, crate::mfa::TotpStoreOutcome::Stored);
        (secret_bytes, recovery)
    }

    #[test]
    fn totp_missing_or_wrong_refuses_before_argon2_check() {
        let harness = Harness::new(correct_verifier());
        let (_secret, _recovery) = enroll_totp(&harness);
        let handle = harness.park();

        // Missing TOTP field acquires zero Argon2id checks.
        let missing = harness
            .run(&body(&handle, NAME, PASSWORD))
            .expect("the fixture answers");
        assert_eq!(missing.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            missing.audit.events(),
            [
                AuditEvent::totp_refused(principal().id()),
                AuditEvent::signin_refused(RefusalReason::TotpRefused),
            ]
        );
        assert_eq!(harness.credentials.checks(), 0);
        assert_eq!(harness.limiter.count(&name()), 1);

        // Wrong 6-digit code also acquires zero Argon2id checks.
        let wrong = harness
            .run(&body_with_totp(&handle, NAME, PASSWORD, "000000"))
            .expect("the fixture answers");
        assert_eq!(wrong.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            wrong.audit.events(),
            [
                AuditEvent::totp_refused(principal().id()),
                AuditEvent::signin_refused(RefusalReason::TotpRefused),
            ]
        );
        assert_eq!(harness.credentials.checks(), 0);
        assert_eq!(harness.limiter.count(&name()), 2);
    }

    #[test]
    fn totp_signin_succeeds_sets_level2_strength_and_rejects_same_step_replay() {
        let harness = Harness::new(correct_verifier());
        let (secret, _recovery) = enroll_totp(&harness);
        let handle = harness.park();
        let code_bytes = carozo_crypto::totp_code_6(
            carozo_crypto::TotpAlgorithm::Sha1,
            &secret,
            u64::try_from(NOW / 1_000).unwrap(),
        )
        .expect("code computes");
        let code = core::str::from_utf8(&code_bytes).expect("ASCII digits");

        let decision = harness
            .run(&body_with_totp(&handle, NAME, PASSWORD, code))
            .expect("the fixture answers");
        let view = consent_of(&decision).expect("TOTP sign-in succeeds");
        assert_eq!(harness.credentials.checks(), 1);
        assert_eq!(
            decision.audit.events(),
            [
                AuditEvent::totp_verified(principal().id()),
                AuditEvent::signin_succeeded(&principal()),
            ]
        );
        let session = harness
            .sessions
            .session(SessionHash::from_id(view.session()))
            .expect("session stored");
        assert_eq!(session.auth_strength(), AuthStrength::password_and_totp());
        let consent = harness
            .sessions
            .request(view.handle())
            .expect("consent parked");
        assert_eq!(
            consent.auth_strength(),
            Some(AuthStrength::password_and_totp())
        );

        // Replaying the same TOTP code in the same 30-second window fails before
        // running Argon2id.
        let handle2 = harness.park();
        let replay = harness
            .run(&body_with_totp(&handle2, NAME, PASSWORD, code))
            .expect("replay answers");
        assert_eq!(replay.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            replay.audit.events(),
            [
                AuditEvent::totp_replayed(principal().id()),
                AuditEvent::signin_refused(RefusalReason::TotpReplayed),
            ]
        );
        assert_eq!(harness.credentials.checks(), 1);
    }

    #[test]
    fn wrong_password_preserves_valid_totp_step_and_recovery_code() {
        let harness = Harness::new(correct_verifier());
        let (secret, recovery) = enroll_totp(&harness);
        let handle = harness.park();
        let code_bytes = carozo_crypto::totp_code_6(
            carozo_crypto::TotpAlgorithm::Sha1,
            &secret,
            u64::try_from(NOW / 1_000).unwrap(),
        )
        .expect("code computes");
        let code = core::str::from_utf8(&code_bytes).expect("ASCII digits");

        // Valid TOTP + wrong password fails on password and does NOT burn the step.
        let bad_pw = harness
            .run(&body_with_totp(&handle, NAME, "wrong-password", code))
            .expect("answers");
        assert_eq!(bad_pw.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            bad_pw.audit.events(),
            [AuditEvent::signin_refused(RefusalReason::CredentialRefused)]
        );
        assert_eq!(harness.credentials.checks(), 1);

        // Valid recovery code + wrong password fails on password and preserves the recovery code.
        let bad_pw_rec = harness
            .run(&body_with_totp(
                &handle,
                NAME,
                "wrong-password",
                &recovery.format_display(),
            ))
            .expect("answers");
        assert_eq!(bad_pw_rec.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(harness.credentials.checks(), 2);
        assert_eq!(
            block_on(
                harness
                    .directory
                    .recovery_code_count(principal().id().clone())
            )
            .unwrap(),
            1
        );

        // Retrying with the right password and the same recovery code succeeds once.
        let ok = harness
            .run(&body_with_totp(
                &handle,
                NAME,
                PASSWORD,
                &recovery.format_display(),
            ))
            .expect("answers");
        let view = consent_of(&ok).expect("recovery code sign-in succeeds");
        assert_eq!(
            ok.audit.events(),
            [
                AuditEvent::recovery_code_used(principal().id()),
                AuditEvent::signin_succeeded(&principal()),
            ]
        );
        let session = harness
            .sessions
            .session(SessionHash::from_id(view.session()))
            .expect("session stored");
        assert_eq!(
            session.auth_strength(),
            AuthStrength::password_and_recovery_code()
        );
        assert_eq!(
            block_on(
                harness
                    .directory
                    .recovery_code_count(principal().id().clone())
            )
            .unwrap(),
            0
        );

        // Reusing the spent recovery code fails before running Argon2id.
        let checks_before = harness.credentials.checks();
        let handle2 = harness.park();
        let reuse = harness
            .run(&body_with_totp(
                &handle2,
                NAME,
                PASSWORD,
                &recovery.format_display(),
            ))
            .expect("answers");
        assert_eq!(reuse.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            reuse.audit.events(),
            [
                AuditEvent::totp_refused(principal().id()),
                AuditEvent::signin_refused(RefusalReason::TotpRefused),
            ]
        );
        assert_eq!(harness.credentials.checks(), checks_before);
    }

    #[test]
    fn unknown_or_expired_handle_preserves_totp_step_and_recovery_code() {
        // Case 1: Valid password + valid TOTP with unknown or expired handle
        // does not advance `last_used_step`, so the exact same code succeeds on
        // a valid handle immediately afterward.
        let harness = Harness::new(correct_verifier());
        let (secret, _recovery) = enroll_totp(&harness);
        let code_bytes = carozo_crypto::totp_code_6(
            carozo_crypto::TotpAlgorithm::Sha1,
            &secret,
            u64::try_from(NOW / 1_000).unwrap(),
        )
        .expect("code computes");
        let code = core::str::from_utf8(&code_bytes).expect("ASCII digits");

        let unknown_handle = ParkedHandle::new([0xAA_u8; IDENTIFIER_LENGTH]);
        let unknown_res = harness
            .run(&body_with_totp(&unknown_handle, NAME, PASSWORD, code))
            .expect("answers");
        assert_eq!(unknown_res.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            unknown_res.audit.events(),
            [AuditEvent::parked_request_unknown()]
        );
        let factor = block_on(harness.directory.totp_factor(principal().id().clone()))
            .unwrap()
            .expect("totp enrolled");
        assert_eq!(
            factor.last_used_step(),
            None,
            "unknown handle must not burn TOTP time step"
        );

        let expired_handle = ParkedHandle::new([0xBB_u8; IDENTIFIER_LENGTH]);
        assert_eq!(
            block_on(harness.sessions.park(
                expired_handle.clone(),
                parked_request(),
                Timestamp::from_millis(NOW - 1_000),
                Timestamp::from_millis(NOW),
            ))
            .unwrap(),
            Creation::Created
        );
        let expired_res = harness
            .run(&body_with_totp(&expired_handle, NAME, PASSWORD, code))
            .expect("answers");
        assert_eq!(expired_res.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            expired_res.audit.events(),
            [AuditEvent::parked_request_unknown()]
        );
        let factor = block_on(harness.directory.totp_factor(principal().id().clone()))
            .unwrap()
            .expect("totp enrolled");
        assert_eq!(
            factor.last_used_step(),
            None,
            "expired handle must not burn TOTP time step"
        );

        // Same TOTP code succeeds on a live handle.
        let live_handle = harness.park();
        let ok = harness
            .run(&body_with_totp(&live_handle, NAME, PASSWORD, code))
            .expect("answers");
        assert!(
            consent_of(&ok).is_some(),
            "unconsumed TOTP code must succeed on a valid handle"
        );

        // Case 2: Valid password + valid recovery code with unknown or expired
        // handle preserves the single-use recovery code intact.
        let rec_harness = Harness::new(correct_verifier());
        let (_secret, recovery) = enroll_totp(&rec_harness);
        let rec_display = recovery.format_display();

        let rec_unknown = rec_harness
            .run(&body_with_totp(
                &unknown_handle,
                NAME,
                PASSWORD,
                &rec_display,
            ))
            .expect("answers");
        assert_eq!(rec_unknown.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            rec_unknown.audit.events(),
            [AuditEvent::parked_request_unknown()]
        );
        assert_eq!(
            block_on(
                rec_harness
                    .directory
                    .recovery_code_count(principal().id().clone())
            )
            .unwrap(),
            1,
            "unknown handle must not consume single-use recovery code"
        );

        let rec_expired_handle = ParkedHandle::new([0xCC_u8; IDENTIFIER_LENGTH]);
        assert_eq!(
            block_on(rec_harness.sessions.park(
                rec_expired_handle.clone(),
                parked_request(),
                Timestamp::from_millis(NOW - 1_000),
                Timestamp::from_millis(NOW),
            ))
            .unwrap(),
            Creation::Created
        );
        let rec_expired = rec_harness
            .run(&body_with_totp(
                &rec_expired_handle,
                NAME,
                PASSWORD,
                &rec_display,
            ))
            .expect("answers");
        assert_eq!(rec_expired.outcome.granted(), Some(SigninOutcome::Refused));
        assert_eq!(
            block_on(
                rec_harness
                    .directory
                    .recovery_code_count(principal().id().clone())
            )
            .unwrap(),
            1,
            "expired handle must not consume single-use recovery code"
        );

        let rec_live = rec_harness.park();
        let rec_ok = rec_harness
            .run(&body_with_totp(&rec_live, NAME, PASSWORD, &rec_display))
            .expect("answers");
        assert!(
            consent_of(&rec_ok).is_some(),
            "preserved recovery code must succeed on a valid handle"
        );
    }

    #[test]
    fn concurrent_second_factor_race_or_outage_after_admit_destroys_minted_session() {
        #[derive(Clone, Copy)]
        enum ConsumeMode {
            TotpReplayed,
            RecoveryUnknown,
            Unavailable,
        }

        struct RacingDirectory {
            inner: FixtureDirectory,
            mode: ConsumeMode,
        }

        impl TotpStore for RacingDirectory {
            fn set_totp(
                &self,
                p: PrincipalId,
                f: TotpFactor,
                r: Vec<RecoveryCodeHash>,
            ) -> PortFuture<'_, crate::mfa::TotpStoreOutcome> {
                self.inner.set_totp(p, f, r)
            }
            fn totp_factor(&self, p: PrincipalId) -> PortFuture<'_, Option<TotpFactor>> {
                self.inner.totp_factor(p)
            }
            fn totp_summary(&self, p: PrincipalId) -> PortFuture<'_, Option<TotpFactorSummary>> {
                self.inner.totp_summary(p)
            }
            fn consume_totp_step(
                &self,
                _p: PrincipalId,
                _step: i64,
            ) -> PortFuture<'_, TotpStepOutcome> {
                match self.mode {
                    ConsumeMode::TotpReplayed => Box::pin(async { Ok(TotpStepOutcome::Replayed) }),
                    ConsumeMode::Unavailable => {
                        Box::pin(async { Err(Unavailable::new("totp_store")) })
                    }
                    ConsumeMode::RecoveryUnknown => {
                        Box::pin(async { Ok(TotpStepOutcome::Accepted) })
                    }
                }
            }
            fn has_recovery_code(
                &self,
                p: PrincipalId,
                h: RecoveryCodeHash,
            ) -> PortFuture<'_, bool> {
                self.inner.has_recovery_code(p, h)
            }
            fn consume_recovery_code(
                &self,
                _p: PrincipalId,
                _h: RecoveryCodeHash,
            ) -> PortFuture<'_, RecoveryCodeOutcome> {
                match self.mode {
                    ConsumeMode::RecoveryUnknown => {
                        Box::pin(async { Ok(RecoveryCodeOutcome::Unknown) })
                    }
                    ConsumeMode::Unavailable => {
                        Box::pin(async { Err(Unavailable::new("totp_store")) })
                    }
                    ConsumeMode::TotpReplayed => {
                        Box::pin(async { Ok(RecoveryCodeOutcome::Consumed) })
                    }
                }
            }
            fn recovery_code_count(&self, p: PrincipalId) -> PortFuture<'_, u32> {
                self.inner.recovery_code_count(p)
            }
            fn delete_totp(&self, p: PrincipalId) -> PortFuture<'_, crate::port::Deletion> {
                self.inner.delete_totp(p)
            }
        }

        let secret_bytes = b"12345678901234567890".to_vec();
        let code_bytes = carozo_crypto::totp_code_6(
            carozo_crypto::TotpAlgorithm::Sha1,
            &secret_bytes,
            u64::try_from(NOW / 1_000).unwrap(),
        )
        .expect("code computes");
        let totp_code = core::str::from_utf8(&code_bytes).expect("ASCII digits");
        let recovery = RecoveryCode::parse("ABCD-EFGH-JKLM-NPQR").expect("valid recovery code");
        let rec_display = recovery.format_display();

        for (mode, second_factor_value, expect_fault) in [
            (ConsumeMode::TotpReplayed, totp_code, false),
            (ConsumeMode::RecoveryUnknown, rec_display.as_str(), false),
            (ConsumeMode::Unavailable, totp_code, true),
        ] {
            let inner = FixtureDirectory::new(correct_verifier());
            let secret =
                crate::mfa::TotpSecret::from_bytes(secret_bytes.clone()).expect("valid secret");
            let factor = TotpFactor::new(
                crate::mfa::TotpHash::Sha1,
                secret,
                None,
                Timestamp::from_millis(NOW - 60_000),
            );
            assert_eq!(
                block_on(inner.set_totp(
                    principal().id().clone(),
                    factor,
                    vec![RecoveryCodeHash::from_code(&recovery)],
                ))
                .unwrap(),
                crate::mfa::TotpStoreOutcome::Stored
            );
            let directory = RacingDirectory { inner, mode };
            let sessions = FixtureSessions::new();
            let handle = ParkedHandle::new([0xDD_u8; IDENTIFIER_LENGTH]);
            assert_eq!(
                block_on(sessions.park(
                    handle.clone(),
                    parked_request(),
                    Timestamp::from_millis(NOW),
                    Timestamp::from_millis(NOW + 300_000),
                ))
                .unwrap(),
                Creation::Created
            );
            let limiter = FixtureLimiter::new();
            let credentials = FixtureCheck::new();
            let source = SequenceSource::default();
            let entropy = Entropy::new(&source);
            let policy = default_policy();
            let issuer = crate::issuer::Issuer::parse("https://issuer.example").unwrap();
            let caps = SigninCaps {
                now: Timestamp::from_millis(NOW),
                issuer: &issuer,
                policy: &policy,
                principals: &directory.inner,
                credential_store: &directory.inner,
                totp: &directory,
                credentials: &credentials,
                attempts: &limiter,
                sessions: &sessions,
                entropy,
            };
            let raw = body_with_totp(&handle, NAME, PASSWORD, second_factor_value);
            let form = Form::parse(&raw).expect("valid form");
            let result = block_on(submit(&caps, form));
            if expect_fault {
                assert_eq!(
                    result.expect_err("expected unavailable fault"),
                    Fault::Unavailable(Unavailable::new("totp_store"))
                );
            } else {
                let decision = result.expect("no fault");
                assert_eq!(decision.outcome.granted(), Some(SigninOutcome::Refused));
            }
            assert_eq!(
                sessions.session_count(),
                0,
                "newly admitted session must be destroyed when post-admit second-factor consumption fails"
            );
            assert!(
                sessions.parked_entries().is_empty(),
                "newly admitted consent handle must be cleaned up when post-admit second-factor consumption fails"
            );
        }
    }

    #[test]
    fn step_up_required_acr_rejects_password_only_with_redirect_and_admits_totp() {
        let secret_bytes = b"12345678901234567890".to_vec();
        let code_bytes = carozo_crypto::totp_code_6(
            carozo_crypto::TotpAlgorithm::Sha1,
            &secret_bytes,
            u64::try_from(NOW / 1_000).unwrap(),
        )
        .unwrap();
        let totp_code = core::str::from_utf8(&code_bytes).unwrap();

        let details = crate::authorization_details::AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool_call","actions":["write"]}]"#,
        )
        .unwrap();

        // 1. Password-only principal cannot satisfy required_acr = Acr::Level2 -> Redirected.
        let directory = FixtureDirectory::new(correct_verifier());
        let sessions = FixtureSessions::new();
        let handle_pw = ParkedHandle::new([0xE1_u8; IDENTIFIER_LENGTH]);
        let req_pw = crate::session::ParkedRequest::new(
            ClientIdentifier::parse_protocol("sample-app").unwrap(),
            crate::authorization_details::GrantedPermissions::from_authorization_details(
                details.clone(),
            ),
            crate::session::Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
                .unwrap(),
            crate::redirect::RegisteredRedirects::new(
                crate::client::ClientType::Web,
                &["https://client.example/cb"],
            )
            .unwrap()
            .matches("https://client.example/cb")
            .unwrap(),
            None,
        )
        .with_required_acr(Some(Acr::Level2));
        assert_eq!(
            block_on(sessions.park(
                handle_pw.clone(),
                req_pw.clone(),
                Timestamp::from_millis(NOW),
                Timestamp::from_millis(NOW + 300_000),
            ))
            .unwrap(),
            Creation::Created
        );

        let limiter = FixtureLimiter::new();
        let credentials = FixtureCheck::new();
        let source = SequenceSource::default();
        let policy = default_policy();
        let issuer = crate::issuer::Issuer::parse("https://issuer.example").unwrap();
        let caps = SigninCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            policy: &policy,
            principals: &directory,
            credential_store: &directory,
            totp: &directory,
            credentials: &credentials,
            attempts: &limiter,
            sessions: &sessions,
            entropy: Entropy::new(&source),
        };
        let raw_pw = body(&handle_pw, NAME, PASSWORD);
        let decision_pw = block_on(submit(&caps, Form::parse(&raw_pw).unwrap())).unwrap();
        let redirect = decision_pw
            .outcome
            .granted()
            .and_then(SigninOutcome::redirected)
            .expect("password-only on acr:2 must redirect");
        assert_eq!(
            redirect.error().code(),
            ErrorCode::UnmetAuthenticationRequirements
        );
        assert!(
            decision_pw
                .audit
                .events()
                .contains(&AuditEvent::step_up_unmet(
                    &ClientIdentifier::parse_protocol("sample-app").unwrap(),
                    Acr::Level2
                ))
        );
        assert_eq!(
            sessions.session_count(),
            0,
            "insufficient acr must not create a session"
        );
        assert_eq!(
            limiter.count(&name()),
            0,
            "insufficient acr after valid credentials must clear attempt limiter"
        );

        // 2. Password + TOTP satisfies Acr::Level2 and preserves authorization_details on ConsentView.
        let secret = crate::mfa::TotpSecret::from_bytes(secret_bytes).unwrap();
        let factor = TotpFactor::new(
            crate::mfa::TotpHash::Sha1,
            secret,
            None,
            Timestamp::from_millis(NOW - 60_000),
        );
        assert_eq!(
            block_on(directory.set_totp(principal().id().clone(), factor, Vec::new())).unwrap(),
            crate::mfa::TotpStoreOutcome::Stored
        );
        let handle_mfa = ParkedHandle::new([0xE2_u8; IDENTIFIER_LENGTH]);
        assert_eq!(
            block_on(sessions.park(
                handle_mfa.clone(),
                req_pw,
                Timestamp::from_millis(NOW),
                Timestamp::from_millis(NOW + 300_000),
            ))
            .unwrap(),
            Creation::Created
        );
        let raw_mfa = body_with_totp(&handle_mfa, NAME, PASSWORD, totp_code);
        let decision_mfa = block_on(submit(&caps, Form::parse(&raw_mfa).unwrap())).unwrap();
        let view = decision_mfa
            .outcome
            .granted()
            .and_then(SigninOutcome::consent)
            .expect("password + TOTP satisfies acr:2");
        assert!(view.scopes().is_empty());
        assert_eq!(view.authorization_details(), Some(&details));
        assert_eq!(sessions.session_count(), 1);
    }

    #[test]
    fn post_admit_attempt_limiter_clear_outage_preserves_committed_signin_and_audit() {
        struct FailOnClearLimiter;

        impl AttemptLimiter for FailOnClearLimiter {
            fn attempt(&self, _name: PrincipalName, _now: Timestamp) -> PortFuture<'_, Attempts> {
                Box::pin(async { Ok(Attempts::Permitted) })
            }

            fn clear(&self, _name: PrincipalName) -> PortFuture<'_, ()> {
                Box::pin(async { Err(Unavailable::new("attempt_limiter")) })
            }
        }

        let directory = FixtureDirectory::new(correct_verifier());
        let sessions = FixtureSessions::new();
        let handle = ParkedHandle::new([0xF3_u8; IDENTIFIER_LENGTH]);
        let req = ParkedRequest::new(
            ClientIdentifier::parse_protocol("sample-app").unwrap(),
            crate::authorization_details::GrantedPermissions::from_scope(
                Scope::parse("example:read").unwrap(),
            )
            .unwrap(),
            Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").unwrap(),
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"])
                .unwrap()
                .matches("https://client.example/cb")
                .unwrap(),
            None,
        );
        assert_eq!(
            block_on(sessions.park(
                handle.clone(),
                req,
                Timestamp::from_millis(NOW),
                Timestamp::from_millis(NOW + 300_000),
            ))
            .unwrap(),
            Creation::Created
        );

        let limiter = FailOnClearLimiter;
        let credentials = FixtureCheck::new();
        let source = SequenceSource::default();
        let policy = default_policy();
        let issuer = crate::issuer::Issuer::parse("https://issuer.example").unwrap();
        let caps = SigninCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            policy: &policy,
            principals: &directory,
            credential_store: &directory,
            totp: &directory,
            credentials: &credentials,
            attempts: &limiter,
            sessions: &sessions,
            entropy: Entropy::new(&source),
        };
        let raw = body(&handle, NAME, PASSWORD);
        let decision = block_on(submit(&caps, Form::parse(&raw).unwrap()))
            .expect("clear outage after admission must not fault");
        assert!(decision.outcome.granted().is_some_and(|o| o.is_consent()));
        assert!(
            decision
                .audit
                .events()
                .contains(&AuditEvent::signin_succeeded(&principal()))
        );
    }
}
