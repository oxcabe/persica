//! PostgreSQL implementations of [`carozo::Grants`] and
//! [`carozo::ReplayStore`].
//!
//! # Security Invariant
//!
//! Every mutating transition commits inside a single PostgreSQL transaction
//! holding row-level locks (`FOR UPDATE`) on `"grant"` and its child rows:
//!
//! - `create` inserts `"grant"` and `grant_code` together, returning
//!   [`Creation::Duplicate`] on unique-key conflicts (`SQLSTATE 23505`).
//! - `redeem` resolves `grant_id`, locks `"grant"` first and `grant_code`
//!   second, and marks `consumed = TRUE` once.
//! - `issue` locks `"grant"` first and `grant_code` second, verifying
//!   `consumed = TRUE`, `revoked = FALSE`, and `tokens_issued = FALSE`, then
//!   inserting the initial token digests, optional narrowed RFC 8707 audience,
//!   and mutually exclusive confirmation claims in `grant_token`.
//! - `rotate` resolves `grant_id`, locks `"grant"` first and `grant_token`
//!   second, atomically revoking the grant on replay of any previously rotated
//!   refresh token, checking client binding, DPoP or certificate thumbprint
//!   binding, expiry, scope subset, and audience subset before marking
//!   `rotated_at` and inserting the next refresh generation and access token
//!   digest with optional narrowed scopes, audience, and authorization details.
//! - `resolve` performs a keyed join on `grant_token.token_hash` and decodes
//!   `grant_kind`, `subject_kind`, mutually exclusive confirmation claims,
//!   narrowed token scopes and audience, and optional RFC 8693
//!   `actor_chain_json`.
//! - `revoke` sets `"grant".revoked = TRUE` idempotently.
//! - `revoke_by_client` locks matching active grants in deterministic
//!   `grant_id` order and sets `revoked = TRUE`, returning the exact count
//!   transitioned from active to revoked.
//! - `revoke_by_principal` locks matching active principal-subject grants in
//!   deterministic `grant_id` order and sets `revoked = TRUE`, returning the
//!   exact count transitioned from active to revoked.
//! - `consume_replay_jti` executes one atomic `INSERT ... ON CONFLICT DO
//!   UPDATE` replacing only expired entries (`expires_at <= now`).

use carozo::{
    ActorChain, Audience, AuthContext, AuthorizationDetails, CertThumbprint, Challenge, ClientId,
    ClientIdentifier, ClientTokenGrant, CodeBinding, CodeHash, ConfirmationClaim, Consent,
    Creation, FederatedSubject, Grant, GrantId, GrantKind, GrantedPermissions, Grants,
    IDENTIFIER_LENGTH, Issuance, IssuedTokens, JwkThumbprint, NonInteractiveGrantKind, Nonce,
    PortFuture, PrincipalId, Redemption, Redirect, ReplayJtiHash, ReplayJtiKind, ReplayOutcome,
    ReplayStore, RotatedGrant, Rotation, RotationEvaluation, RotationRequest, Scope, Timestamp,
    TokenHash, TokenKind, TokenLookup, TokenRecord, TokenSubject, Unavailable,
};
use sqlx::Row as _;
use sqlx::postgres::PgPool;

use super::{PostgresStore, parse_auth_strength, row_decode_error};

/// Capability name reported when the grants store fails.
const CAPABILITY: &str = "grants";

/// Capability name reported when the single-use `jti` replay store fails.
const REPLAY_CAPABILITY: &str = "replay_store";

/// PostgreSQL SQLSTATE code for a `unique_violation`.
const UNIQUE_VIOLATION: &str = "23505";

/// PostgreSQL SQLSTATE code for a `deadlock_detected` transaction abort.
const DEADLOCK_DETECTED: &str = "40P01";

/// Maximum attempts for a grant transaction when PostgreSQL reports a deadlock.
const MAX_DEADLOCK_RETRIES: usize = 3;

/// Reports whether `error` is a PostgreSQL `unique_violation` (`SQLSTATE 23505`).
fn is_unique_violation(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(db) => db.code().as_deref() == Some(UNIQUE_VIOLATION),
        _ => false,
    }
}

/// Reports whether `error` is a PostgreSQL `deadlock_detected` (`SQLSTATE 40P01`).
fn is_deadlock(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(db) => db.code().as_deref() == Some(DEADLOCK_DETECTED),
        _ => false,
    }
}

/// Transaction outcome separating retryable PostgreSQL deadlocks from terminal
/// capability unavailability.
enum TxError {
    Deadlock,
    Unavailable(Unavailable),
}

impl From<sqlx::Error> for TxError {
    fn from(error: sqlx::Error) -> TxError {
        if is_deadlock(&error) {
            TxError::Deadlock
        } else {
            TxError::Unavailable(Unavailable::new(CAPABILITY))
        }
    }
}

impl From<Unavailable> for TxError {
    fn from(error: Unavailable) -> TxError {
        TxError::Unavailable(error)
    }
}

/// Reconstructs a [`GrantId`] from a stored 16-byte PostgreSQL `BYTEA` column.
fn parse_grant_id(bytes: &[u8]) -> Result<GrantId, Unavailable> {
    let array: [u8; IDENTIFIER_LENGTH] = bytes
        .try_into()
        .map_err(|_| row_decode_error("grant", "invalid_grant_id", CAPABILITY))?;
    Ok(GrantId::from_bytes(array))
}

/// Parses an optional stored `authorization_details_json` column into
/// [`AuthorizationDetails`].
fn parse_optional_authorization_details(
    table: &'static str,
    raw: Option<String>,
) -> Result<Option<AuthorizationDetails>, Unavailable> {
    match raw {
        None => Ok(None),
        Some(text) => AuthorizationDetails::parse_json(&text)
            .map(Some)
            .map_err(|_| row_decode_error(table, "invalid_authorization_details", CAPABILITY)),
    }
}

/// Reconstructs a [`Consent`] from stored `"grant"` columns.
fn parse_consent(
    client_id: &str,
    principal_id: &str,
    scopes_text: &str,
    authorization_details: Option<AuthorizationDetails>,
    audience_vec: &[String],
) -> Result<Consent, Unavailable> {
    let client = ClientIdentifier::parse_protocol(client_id)
        .map_err(|_| row_decode_error("grant", "invalid_client_id", CAPABILITY))?;
    let principal = PrincipalId::parse(principal_id)
        .map_err(|_| row_decode_error("grant", "invalid_principal_id", CAPABILITY))?;
    let scopes = if authorization_details.is_some() {
        Scope::parse_optional(scopes_text)
    } else {
        Scope::parse(scopes_text)
    }
    .map_err(|_| row_decode_error("grant", "invalid_scopes", CAPABILITY))?;
    let audience_refs: Vec<&str> = audience_vec.iter().map(String::as_str).collect();
    let audience = Audience::parse(&audience_refs)
        .map_err(|_| row_decode_error("grant", "invalid_audience", CAPABILITY))?;
    let permissions = GrantedPermissions::try_new(scopes, authorization_details)
        .map_err(|_| row_decode_error("grant", "empty_authorization", CAPABILITY))?;
    Ok(Consent::new(client, principal, permissions, audience))
}

/// Parses a stored `grant_token.token_kind` value.
fn parse_token_kind(raw: &str) -> Result<TokenKind, Unavailable> {
    match raw {
        "access" => Ok(TokenKind::Access),
        "refresh" => Ok(TokenKind::Refresh),
        _ => Err(row_decode_error(
            "grant_token",
            "invalid_token_kind",
            CAPABILITY,
        )),
    }
}

/// Parses an optional stored `dpop_jkt` column, failing closed on corruption.
fn parse_optional_dpop_jkt(
    table: &'static str,
    raw: Option<String>,
) -> Result<Option<JwkThumbprint>, Unavailable> {
    match raw {
        Some(text) => {
            Ok(Some(JwkThumbprint::parse(&text).map_err(|_| {
                row_decode_error(table, "invalid_dpop_jkt", CAPABILITY)
            })?))
        }
        None => Ok(None),
    }
}

/// Parses mutually exclusive `(dpop_jkt, cert_thumbprint)` columns into an
/// optional [`ConfirmationClaim`], failing closed if both columns are present.
fn parse_confirmation(
    table: &'static str,
    dpop_raw: Option<String>,
    cert_raw: Option<String>,
) -> Result<Option<ConfirmationClaim>, Unavailable> {
    match (dpop_raw, cert_raw) {
        (None, None) => Ok(None),
        (Some(dpop), None) => {
            let jkt = JwkThumbprint::parse(&dpop)
                .map_err(|_| row_decode_error(table, "invalid_dpop_jkt", CAPABILITY))?;
            Ok(Some(ConfirmationClaim::DpopJkt(jkt)))
        }
        (None, Some(cert)) => {
            let thumb = CertThumbprint::parse(&cert)
                .map_err(|_| row_decode_error(table, "invalid_cert_thumbprint", CAPABILITY))?;
            Ok(Some(ConfirmationClaim::CertThumbprint(thumb)))
        }
        (Some(_), Some(_)) => Err(row_decode_error(
            table,
            "conflicting_confirmation_claims",
            CAPABILITY,
        )),
    }
}

/// Parses a stored `(subject_kind, principal_id)` pair into [`TokenSubject`].
fn parse_token_subject(subject_kind: &str, subject_id: &str) -> Result<TokenSubject, Unavailable> {
    match subject_kind {
        "principal" => PrincipalId::parse(subject_id)
            .map(TokenSubject::Principal)
            .map_err(|_| row_decode_error("grant", "invalid_principal_id", CAPABILITY)),
        "client" => ClientId::parse(subject_id)
            .map(TokenSubject::Client)
            .map_err(|_| row_decode_error("grant", "invalid_client_id", CAPABILITY)),
        "federated" => FederatedSubject::parse(subject_id)
            .map(TokenSubject::Federated)
            .map_err(|_| row_decode_error("grant", "invalid_federated_subject", CAPABILITY)),
        _ => Err(row_decode_error(
            "grant",
            "invalid_subject_kind",
            CAPABILITY,
        )),
    }
}

/// Returns the storage label for a [`TokenSubject`] variant.
const fn subject_kind_str(subject: &TokenSubject) -> &'static str {
    match subject {
        TokenSubject::Principal(_) => "principal",
        TokenSubject::Client(_) => "client",
        TokenSubject::Federated(_) => "federated",
    }
}

/// Parses an optional stored `actor_chain_json` column into [`ActorChain`].
fn parse_optional_actor_chain(raw: Option<String>) -> Result<Option<ActorChain>, Unavailable> {
    match raw {
        None => Ok(None),
        Some(text) => {
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|_| row_decode_error("grant", "invalid_actor_chain_json", CAPABILITY))?;
            let chain = ActorChain::from_json_value(&value)
                .map_err(|_| row_decode_error("grant", "invalid_actor_chain", CAPABILITY))?;
            Ok(Some(chain))
        }
    }
}

/// Executes one atomic redemption attempt using canonical `"grant"`-first row
/// locking.
async fn redeem_once(pool: &PgPool, code: CodeHash) -> Result<Redemption, TxError> {
    let mut tx = pool.begin().await?;

    let lookup: Option<(Vec<u8>,)> =
        sqlx::query_as("SELECT grant_id FROM grant_code WHERE code_hash = $1")
            .bind(code.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await?;

    let Some((id_bytes,)) = lookup else {
        return Ok(Redemption::Unknown);
    };
    let grant_id = parse_grant_id(&id_bytes)?;

    let grant_row = sqlx::query(
        "SELECT client_id, principal_id, scopes, \
                authorization_details_json::text AS authorization_details_text, audience, \
                issued_at, nonce, auth_time, acr, amr, revoked \
           FROM \"grant\" \
          WHERE grant_id = $1 \
            FOR UPDATE",
    )
    .bind(grant_id.as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(grant_row) = grant_row else {
        return Ok(Redemption::Unknown);
    };
    let revoked: bool = grant_row.get("revoked");
    if revoked {
        return Ok(Redemption::Unknown);
    }

    let code_row = sqlx::query(
        "SELECT challenge, redirect_uri, code_expires_at, dpop_jkt, consumed \
           FROM grant_code \
          WHERE code_hash = $1 AND grant_id = $2 \
            FOR UPDATE",
    )
    .bind(code.as_bytes().as_slice())
    .bind(grant_id.as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(code_row) = code_row else {
        return Ok(Redemption::Unknown);
    };
    let consumed: bool = code_row.get("consumed");
    if consumed {
        return Ok(Redemption::Consumed(grant_id));
    }

    // Reconstruct and validate all stored fields before marking the code
    // consumed, so a corrupted row rolls back cleanly.
    let client_id: String = grant_row.get("client_id");
    let principal_id: String = grant_row.get("principal_id");
    let scopes_text: String = grant_row.get("scopes");
    let authorization_details_text: Option<String> = grant_row.get("authorization_details_text");
    let audience_vec: Vec<String> = grant_row.get("audience");
    let issued_at: i64 = grant_row.get("issued_at");
    let nonce_text: Option<String> = grant_row.get("nonce");
    let auth_time_ms: Option<i64> = grant_row.get("auth_time");
    let acr_text: String = grant_row.get("acr");
    let amr_vec: Vec<String> = grant_row.get("amr");
    let challenge_text: String = code_row.get("challenge");
    let redirect_text: String = code_row.get("redirect_uri");
    let code_expires_at: i64 = code_row.get("code_expires_at");
    let dpop_jkt_text: Option<String> = code_row.get("dpop_jkt");

    let authorization_details =
        parse_optional_authorization_details("grant", authorization_details_text)?;
    let consent = parse_consent(
        &client_id,
        &principal_id,
        &scopes_text,
        authorization_details,
        &audience_vec,
    )?;
    let auth_strength = parse_auth_strength("grant", &acr_text, &amr_vec, CAPABILITY)?;
    let challenge = Challenge::parse(&challenge_text)
        .map_err(|_| row_decode_error("grant_code", "invalid_challenge", CAPABILITY))?;
    let redirect = Redirect::parse_stored(&redirect_text)
        .map_err(|_| row_decode_error("grant_code", "invalid_redirect_uri", CAPABILITY))?;
    let nonce = match nonce_text {
        Some(text) => Some(
            Nonce::parse(&text)
                .map_err(|_| row_decode_error("grant", "invalid_nonce", CAPABILITY))?,
        ),
        None => None,
    };
    let dpop_jkt = parse_optional_dpop_jkt("grant_code", dpop_jkt_text)?;

    sqlx::query("UPDATE grant_code SET consumed = TRUE WHERE code_hash = $1")
        .bind(code.as_bytes().as_slice())
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    let grant = Grant::new(
        grant_id,
        consent,
        code,
        CodeBinding::new(challenge, redirect).with_dpop_jkt(dpop_jkt),
        Timestamp::from_millis(issued_at),
        Timestamp::from_millis(code_expires_at),
    )
    .with_oidc(
        nonce,
        Timestamp::from_millis(auth_time_ms.unwrap_or(issued_at)),
    )
    .with_auth_strength(auth_strength);
    Ok(Redemption::Open(Box::new(grant)))
}

/// Executes one atomic token-issuance attempt using canonical `"grant"`-first
/// row locking.
async fn issue_once(
    pool: &PgPool,
    grant: GrantId,
    tokens: &IssuedTokens,
) -> Result<Issuance, TxError> {
    let mut tx = pool.begin().await?;

    let grant_row = sqlx::query(
        "SELECT revoked, tokens_issued \
           FROM \"grant\" \
          WHERE grant_id = $1 \
            FOR UPDATE",
    )
    .bind(grant.as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(grant_row) = grant_row else {
        return Ok(Issuance::NotEligible);
    };
    let revoked: bool = grant_row.get("revoked");
    if revoked {
        return Ok(Issuance::NotEligible);
    }

    let code_row = sqlx::query(
        "SELECT consumed \
           FROM grant_code \
          WHERE grant_id = $1 \
            FOR UPDATE",
    )
    .bind(grant.as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(code_row) = code_row else {
        return Ok(Issuance::NotEligible);
    };
    let consumed: bool = code_row.get("consumed");
    if !consumed {
        return Ok(Issuance::NotEligible);
    }

    let tokens_issued: bool = grant_row.get("tokens_issued");
    if tokens_issued {
        return Ok(Issuance::Duplicate);
    }

    sqlx::query("UPDATE \"grant\" SET tokens_issued = TRUE WHERE grant_id = $1")
        .bind(grant.as_bytes().as_slice())
        .execute(&mut *tx)
        .await?;

    let access_cert = tokens.access_cert_thumbprint().map(CertThumbprint::encode);
    let access_audience: Option<Vec<&str>> =
        tokens.access_audience().map(|aud| aud.entries().collect());

    let insert_access = sqlx::query(
        "INSERT INTO grant_token \
             (token_hash, grant_id, token_kind, generation, issued_at, expires_at, \
              rotated_at, dpop_jkt, cert_thumbprint, audience) \
         VALUES ($1, $2, 'access', NULL, $3, $4, NULL, $5, $6, $7)",
    )
    .bind(tokens.access().as_bytes().as_slice())
    .bind(grant.as_bytes().as_slice())
    .bind(tokens.issued_at().as_millis())
    .bind(tokens.access_expires_at().as_millis())
    .bind(tokens.access_dpop_jkt().map(JwkThumbprint::as_str))
    .bind(access_cert.as_deref())
    .bind(&access_audience)
    .execute(&mut *tx)
    .await;

    if let Err(error) = insert_access {
        return if is_unique_violation(&error) {
            Ok(Issuance::Duplicate)
        } else {
            Err(TxError::from(error))
        };
    }

    if let Some(refresh) = tokens.refresh() {
        let refresh_cert = refresh.cert_thumbprint().map(CertThumbprint::encode);
        let insert_refresh = sqlx::query(
            "INSERT INTO grant_token \
                 (token_hash, grant_id, token_kind, generation, issued_at, expires_at, \
                  rotated_at, dpop_jkt, cert_thumbprint) \
             VALUES ($1, $2, 'refresh', 0, $3, $4, NULL, $5, $6)",
        )
        .bind(refresh.hash().as_bytes().as_slice())
        .bind(grant.as_bytes().as_slice())
        .bind(tokens.issued_at().as_millis())
        .bind(refresh.expires_at().as_millis())
        .bind(refresh.dpop_jkt().map(JwkThumbprint::as_str))
        .bind(refresh_cert.as_deref())
        .execute(&mut *tx)
        .await;

        if let Err(error) = insert_refresh {
            return if is_unique_violation(&error) {
                Ok(Issuance::Duplicate)
            } else {
                Err(TxError::from(error))
            };
        }
    }

    tx.commit().await?;
    Ok(Issuance::Issued)
}

/// Executes one atomic refresh-rotation attempt using canonical `"grant"`-first
/// row locking.
async fn rotate_once(pool: &PgPool, request: &RotationRequest) -> Result<Rotation, TxError> {
    let mut tx = pool.begin().await?;

    let lookup: Option<(Vec<u8>,)> = sqlx::query_as(
        "SELECT grant_id \
           FROM grant_token \
          WHERE token_hash = $1 AND token_kind = 'refresh'",
    )
    .bind(request.presented().as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some((id_bytes,)) = lookup else {
        return Ok(Rotation::Unknown);
    };
    let grant_id = parse_grant_id(&id_bytes)?;

    let grant_row = sqlx::query(
        "SELECT client_id, principal_id, scopes, \
                authorization_details_json::text AS authorization_details_text, audience, \
                issued_at, auth_time, acr, amr, revoked \
           FROM \"grant\" \
          WHERE grant_id = $1 \
            FOR UPDATE",
    )
    .bind(grant_id.as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(grant_row) = grant_row else {
        return Ok(Rotation::Unknown);
    };
    let revoked: bool = grant_row.get("revoked");
    if revoked {
        return Ok(Rotation::Unknown);
    }

    let token_row = sqlx::query(
        "SELECT generation, expires_at, rotated_at, dpop_jkt, cert_thumbprint \
           FROM grant_token \
          WHERE token_hash = $1 AND grant_id = $2 AND token_kind = 'refresh' \
            FOR UPDATE",
    )
    .bind(request.presented().as_bytes().as_slice())
    .bind(grant_id.as_bytes().as_slice())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(token_row) = token_row else {
        return Ok(Rotation::Unknown);
    };
    let rotated_at: Option<i64> = token_row.get("rotated_at");
    if rotated_at.is_some() {
        sqlx::query("UPDATE \"grant\" SET revoked = TRUE WHERE grant_id = $1")
            .bind(grant_id.as_bytes().as_slice())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(Rotation::Replayed(grant_id));
    }

    let client_id: String = grant_row.get("client_id");
    let principal_id: String = grant_row.get("principal_id");
    let scopes_text: String = grant_row.get("scopes");
    let authorization_details_text: Option<String> = grant_row.get("authorization_details_text");
    let audience_vec: Vec<String> = grant_row.get("audience");
    let grant_issued_at: i64 = grant_row.get("issued_at");
    let auth_time_ms: Option<i64> = grant_row.get("auth_time");
    let acr_text: String = grant_row.get("acr");
    let amr_vec: Vec<String> = grant_row.get("amr");
    let generation_i64: i64 = token_row.get("generation");
    let expires_at_ms: i64 = token_row.get("expires_at");
    let dpop_jkt_text: Option<String> = token_row.get("dpop_jkt");
    let cert_thumb_text: Option<String> = token_row.get("cert_thumbprint");

    let authorization_details =
        parse_optional_authorization_details("grant", authorization_details_text)?;
    let consent = parse_consent(
        &client_id,
        &principal_id,
        &scopes_text,
        authorization_details,
        &audience_vec,
    )?;
    let auth_strength = parse_auth_strength("grant", &acr_text, &amr_vec, CAPABILITY)?;
    let generation = u64::try_from(generation_i64)
        .map_err(|_| row_decode_error("grant_token", "invalid_generation", CAPABILITY))?;
    let refresh_expires_at = Timestamp::from_millis(expires_at_ms);
    let refresh_confirmation = parse_confirmation("grant_token", dpop_jkt_text, cert_thumb_text)?;

    let next_generation = match request.evaluate(
        grant_id,
        &consent,
        refresh_expires_at,
        generation,
        refresh_confirmation.as_ref(),
    ) {
        RotationEvaluation::Ready {
            next_generation, ..
        } => next_generation,
        RotationEvaluation::Denied(denial) => return Ok(denial),
        RotationEvaluation::GenerationOverflow => {
            return Err(TxError::Unavailable(Unavailable::new(CAPABILITY)));
        }
        _ => return Err(TxError::Unavailable(Unavailable::new(CAPABILITY))),
    };
    let next_generation_i64 =
        i64::try_from(next_generation).map_err(|_| Unavailable::new(CAPABILITY))?;

    sqlx::query("UPDATE grant_token SET rotated_at = $1 WHERE token_hash = $2")
        .bind(request.now().as_millis())
        .bind(request.presented().as_bytes().as_slice())
        .execute(&mut *tx)
        .await?;

    let refresh_dpop = refresh_confirmation
        .as_ref()
        .and_then(ConfirmationClaim::dpop_jkt)
        .map(JwkThumbprint::as_str);
    let refresh_cert = refresh_confirmation
        .as_ref()
        .and_then(ConfirmationClaim::cert_thumbprint)
        .map(CertThumbprint::encode);

    let insert_refresh = sqlx::query(
        "INSERT INTO grant_token \
             (token_hash, grant_id, token_kind, generation, issued_at, expires_at, \
              rotated_at, dpop_jkt, cert_thumbprint) \
         VALUES ($1, $2, 'refresh', $3, $4, $5, NULL, $6, $7)",
    )
    .bind(request.next_refresh().as_bytes().as_slice())
    .bind(grant_id.as_bytes().as_slice())
    .bind(next_generation_i64)
    .bind(request.now().as_millis())
    .bind(refresh_expires_at.as_millis())
    .bind(refresh_dpop)
    .bind(refresh_cert.as_deref())
    .execute(&mut *tx)
    .await;

    if let Err(error) = insert_refresh {
        return if is_unique_violation(&error) {
            Ok(Rotation::Duplicate)
        } else {
            Err(TxError::from(error))
        };
    }

    let next_access_cert = request
        .next_access_cert_thumbprint()
        .map(CertThumbprint::encode);
    let next_access_scopes = request.requested_scope().map(ToString::to_string);
    let next_access_audience: Option<Vec<&str>> = request
        .requested_audience()
        .map(|aud| aud.entries().collect());
    let next_access_details = request
        .requested_authorization_details()
        .map(AuthorizationDetails::to_json_string);

    let insert_access = sqlx::query(
        "INSERT INTO grant_token \
             (token_hash, grant_id, token_kind, generation, issued_at, expires_at, \
              rotated_at, dpop_jkt, cert_thumbprint, scopes, audience, authorization_details_json) \
         VALUES ($1, $2, 'access', NULL, $3, $4, NULL, $5, $6, $7, $8, $9::jsonb)",
    )
    .bind(request.next_access().as_bytes().as_slice())
    .bind(grant_id.as_bytes().as_slice())
    .bind(request.now().as_millis())
    .bind(request.access_expires_at().as_millis())
    .bind(request.next_access_dpop_jkt().map(JwkThumbprint::as_str))
    .bind(next_access_cert.as_deref())
    .bind(next_access_scopes.as_deref())
    .bind(&next_access_audience)
    .bind(next_access_details.as_deref())
    .execute(&mut *tx)
    .await;

    if let Err(error) = insert_access {
        return if is_unique_violation(&error) {
            Ok(Rotation::Duplicate)
        } else {
            Err(TxError::from(error))
        };
    }

    tx.commit().await?;

    Ok(Rotation::Rotated(RotatedGrant::new(
        grant_id,
        consent,
        next_generation,
        refresh_expires_at,
        AuthContext::new(
            Timestamp::from_millis(auth_time_ms.unwrap_or(grant_issued_at)),
            auth_strength,
        ),
    )))
}

impl Grants for PostgresStore {
    fn create(&self, grant: Grant) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            let audience: Vec<&str> = grant.consent().audience().entries().collect();
            let strength = grant.auth_strength();
            let amr = strength.amr().as_strs();
            let authorization_details_json = grant
                .consent()
                .authorization_details()
                .map(AuthorizationDetails::to_json_string);

            let insert_grant = sqlx::query(
                "INSERT INTO \"grant\" \
                     (grant_id, client_id, principal_id, subject_kind, scopes, \
                      authorization_details_json, audience, issued_at, \
                      nonce, auth_time, acr, amr, dpop_jkt, revoked) \
                 VALUES ($1, $2, $3, 'principal', $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12, FALSE)",
            )
            .bind(grant.id().as_bytes().as_slice())
            .bind(grant.consent().client().as_str())
            .bind(grant.consent().principal().as_str())
            .bind(grant.consent().scopes().to_string())
            .bind(authorization_details_json.as_deref())
            .bind(&audience)
            .bind(grant.issued_at().as_millis())
            .bind(grant.nonce().map(Nonce::as_str))
            .bind(grant.auth_time().as_millis())
            .bind(strength.acr().as_str())
            .bind(&amr)
            .bind(grant.binding().dpop_jkt().map(JwkThumbprint::as_str))
            .execute(&mut *tx)
            .await;

            if let Err(error) = insert_grant {
                return if is_unique_violation(&error) {
                    Ok(Creation::Duplicate)
                } else {
                    Err(Unavailable::new(CAPABILITY))
                };
            }

            let insert_code = sqlx::query(
                "INSERT INTO grant_code \
                     (code_hash, grant_id, challenge, redirect_uri, code_expires_at, dpop_jkt, consumed) \
                 VALUES ($1, $2, $3, $4, $5, $6, FALSE)",
            )
            .bind(grant.code().as_bytes().as_slice())
            .bind(grant.id().as_bytes().as_slice())
            .bind(grant.binding().challenge().as_str())
            .bind(grant.binding().redirect().as_str())
            .bind(grant.code_expires_at().as_millis())
            .bind(grant.binding().dpop_jkt().map(JwkThumbprint::as_str))
            .execute(&mut *tx)
            .await;

            if let Err(error) = insert_code {
                return if is_unique_violation(&error) {
                    Ok(Creation::Duplicate)
                } else {
                    Err(Unavailable::new(CAPABILITY))
                };
            }

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            Ok(Creation::Created)
        })
    }

    fn redeem(&self, code: CodeHash) -> PortFuture<'_, Redemption> {
        let pool = self.pool.clone();
        Box::pin(async move {
            for _ in 0..MAX_DEADLOCK_RETRIES {
                match redeem_once(&pool, code).await {
                    Ok(outcome) => return Ok(outcome),
                    Err(TxError::Deadlock) => continue,
                    Err(TxError::Unavailable(error)) => return Err(error),
                }
            }
            Err(Unavailable::new(CAPABILITY))
        })
    }

    fn issue(&self, grant: GrantId, tokens: IssuedTokens) -> PortFuture<'_, Issuance> {
        let pool = self.pool.clone();
        Box::pin(async move {
            if let Some(refresh) = tokens.refresh()
                && refresh.hash() == tokens.access()
            {
                return Ok(Issuance::Duplicate);
            }

            for _ in 0..MAX_DEADLOCK_RETRIES {
                match issue_once(&pool, grant, &tokens).await {
                    Ok(outcome) => return Ok(outcome),
                    Err(TxError::Deadlock) => continue,
                    Err(TxError::Unavailable(error)) => return Err(error),
                }
            }
            Err(Unavailable::new(CAPABILITY))
        })
    }

    fn rotate(&self, request: RotationRequest) -> PortFuture<'_, Rotation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            for _ in 0..MAX_DEADLOCK_RETRIES {
                match rotate_once(&pool, &request).await {
                    Ok(outcome) => return Ok(outcome),
                    Err(TxError::Deadlock) => continue,
                    Err(TxError::Unavailable(error)) => return Err(error),
                }
            }
            Err(Unavailable::new(CAPABILITY))
        })
    }

    fn resolve(&self, token: TokenHash) -> PortFuture<'_, TokenLookup> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT g.grant_id, g.client_id, g.principal_id, g.subject_kind, g.scopes, \
                        g.authorization_details_json::text AS grant_authorization_details_text, \
                        g.audience, g.grant_kind, g.issued_at AS grant_issued_at, \
                        g.auth_time, g.acr, g.amr, g.revoked, \
                        g.actor_chain_json::text AS actor_chain_text, \
                        gt.token_kind, gt.issued_at, gt.expires_at, gt.rotated_at, \
                        gt.dpop_jkt, gt.cert_thumbprint, gt.scopes AS token_scopes, \
                        gt.audience AS token_audience, \
                        gt.authorization_details_json::text AS token_authorization_details_text \
                   FROM grant_token gt \
                   JOIN \"grant\" g ON g.grant_id = gt.grant_id \
                  WHERE gt.token_hash = $1",
            )
            .bind(token.as_bytes().as_slice())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(CAPABILITY))?;

            let Some(row) = row else {
                return Ok(TokenLookup::Unknown);
            };

            let id_bytes: Vec<u8> = row.get("grant_id");
            let grant_id = parse_grant_id(&id_bytes)?;
            let client_id: String = row.get("client_id");
            let kind_raw: String = row.get("token_kind");
            let kind = parse_token_kind(&kind_raw)?;
            let revoked: bool = row.get("revoked");
            let rotated_at: Option<i64> = row.get("rotated_at");

            if revoked || (kind == TokenKind::Refresh && rotated_at.is_some()) {
                let client = ClientIdentifier::parse_protocol(&client_id)
                    .map_err(|_| row_decode_error("grant", "invalid_client_id", CAPABILITY))?;
                return Ok(TokenLookup::Inactive {
                    grant_id,
                    client,
                    kind,
                });
            }

            let principal_id: String = row.get("principal_id");
            let subject_kind: String = row.get("subject_kind");
            let grant_scopes_text: String = row.get("scopes");
            let token_scopes_text: Option<String> = row.get("token_scopes");
            let effective_scopes_text = token_scopes_text.as_deref().unwrap_or(&grant_scopes_text);
            let grant_authz_details_text: Option<String> =
                row.get("grant_authorization_details_text");
            let token_authz_details_text: Option<String> =
                row.get("token_authorization_details_text");
            let grant_audience_vec: Vec<String> = row.get("audience");
            let token_audience_vec: Option<Vec<String>> = row.get("token_audience");
            let effective_audience_vec =
                token_audience_vec.as_deref().unwrap_or(&grant_audience_vec);
            let grant_kind_raw: String = row.get("grant_kind");
            let grant_kind = GrantKind::parse(&grant_kind_raw)
                .ok_or_else(|| row_decode_error("grant", "invalid_grant_kind", CAPABILITY))?;
            let grant_issued_at: i64 = row.get("grant_issued_at");
            let auth_time_ms: Option<i64> = row.get("auth_time");
            let acr_text: String = row.get("acr");
            let amr_vec: Vec<String> = row.get("amr");
            let issued_at = Timestamp::from_millis(row.get("issued_at"));
            let expires_at = Timestamp::from_millis(row.get("expires_at"));
            let dpop_jkt_text: Option<String> = row.get("dpop_jkt");
            let cert_thumb_text: Option<String> = row.get("cert_thumbprint");
            let confirmation = parse_confirmation("grant_token", dpop_jkt_text, cert_thumb_text)?;
            let actor_chain_text: Option<String> = row.get("actor_chain_text");
            let actor_chain = parse_optional_actor_chain(actor_chain_text)?;
            let grant_authz_details =
                parse_optional_authorization_details("grant", grant_authz_details_text)?;
            let token_authz_details =
                parse_optional_authorization_details("grant_token", token_authz_details_text)?;
            let effective_authz_details = token_authz_details.or(grant_authz_details);

            let record = match grant_kind {
                GrantKind::AuthorizationCode => {
                    let consent = parse_consent(
                        &client_id,
                        &principal_id,
                        effective_scopes_text,
                        effective_authz_details,
                        effective_audience_vec,
                    )?;
                    let auth_strength =
                        parse_auth_strength("grant", &acr_text, &amr_vec, CAPABILITY)?;
                    let auth_time = Timestamp::from_millis(auth_time_ms.unwrap_or(grant_issued_at));
                    TokenRecord::for_principal(grant_id, consent, kind, issued_at, expires_at)
                        .with_auth_context(AuthContext::new(auth_time, auth_strength))
                }
                GrantKind::ClientCredentials | GrantKind::TokenExchange | GrantKind::JwtBearer => {
                    let non_interactive_kind = match grant_kind {
                        GrantKind::ClientCredentials => NonInteractiveGrantKind::ClientCredentials,
                        GrantKind::TokenExchange => NonInteractiveGrantKind::TokenExchange,
                        GrantKind::JwtBearer => NonInteractiveGrantKind::JwtBearer,
                        _ => unreachable!("matched non-interactive grant kind"),
                    };
                    if kind != TokenKind::Access {
                        return Err(row_decode_error(
                            "grant_token",
                            "non_interactive_refresh_token",
                            CAPABILITY,
                        ));
                    }
                    let client = ClientIdentifier::parse_protocol(&client_id)
                        .map_err(|_| row_decode_error("grant", "invalid_client_id", CAPABILITY))?;
                    let subject = parse_token_subject(&subject_kind, &principal_id)?;
                    let scopes = if effective_authz_details.is_some() {
                        Scope::parse_optional(effective_scopes_text)
                    } else {
                        Scope::parse(effective_scopes_text)
                    }
                    .map_err(|_| row_decode_error("grant", "invalid_scopes", CAPABILITY))?;
                    let aud_refs: Vec<&str> =
                        effective_audience_vec.iter().map(String::as_str).collect();
                    let audience = Audience::parse(&aud_refs)
                        .map_err(|_| row_decode_error("grant", "invalid_audience", CAPABILITY))?;
                    let permissions = GrantedPermissions::try_new(scopes, effective_authz_details)
                        .map_err(|_| {
                            row_decode_error("grant", "empty_authorization", CAPABILITY)
                        })?;
                    TokenRecord::for_non_interactive(
                        grant_id,
                        client,
                        subject,
                        non_interactive_kind,
                        permissions,
                        audience,
                        issued_at,
                        expires_at,
                    )
                    .with_actor_chain(actor_chain)
                }
                _ => {
                    return Err(row_decode_error("grant", "invalid_grant_kind", CAPABILITY));
                }
            };
            Ok(TokenLookup::Active(record.with_confirmation(confirmation)))
        })
    }

    fn revoke(&self, grant: GrantId) -> PortFuture<'_, ()> {
        let pool = self.pool.clone();
        Box::pin(async move {
            sqlx::query("UPDATE \"grant\" SET revoked = TRUE WHERE grant_id = $1")
                .bind(grant.as_bytes().as_slice())
                .execute(&pool)
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            Ok(())
        })
    }

    fn revoke_by_client(&self, client: ClientIdentifier) -> PortFuture<'_, u64> {
        let pool = self.pool.clone();
        Box::pin(async move {
            for _ in 0..MAX_DEADLOCK_RETRIES {
                let result = sqlx::query(
                    "UPDATE \"grant\" \
                        SET revoked = TRUE \
                      WHERE grant_id IN ( \
                          SELECT grant_id \
                            FROM \"grant\" \
                           WHERE client_id = $1 AND revoked = FALSE \
                           ORDER BY grant_id \
                             FOR UPDATE \
                      )",
                )
                .bind(client.as_str())
                .execute(&pool)
                .await;
                match result {
                    Ok(done) => return Ok(done.rows_affected()),
                    Err(error) if is_deadlock(&error) => continue,
                    Err(_) => return Err(Unavailable::new(CAPABILITY)),
                }
            }
            Err(Unavailable::new(CAPABILITY))
        })
    }

    fn revoke_by_principal(&self, principal: PrincipalId) -> PortFuture<'_, u64> {
        let pool = self.pool.clone();
        Box::pin(async move {
            for _ in 0..MAX_DEADLOCK_RETRIES {
                let result = sqlx::query(
                    "UPDATE \"grant\" \
                        SET revoked = TRUE \
                      WHERE grant_id IN ( \
                          SELECT grant_id \
                            FROM \"grant\" \
                           WHERE subject_kind = 'principal' \
                             AND principal_id = $1 \
                             AND revoked = FALSE \
                           ORDER BY grant_id \
                             FOR UPDATE \
                      )",
                )
                .bind(principal.as_str())
                .execute(&pool)
                .await;
                match result {
                    Ok(done) => return Ok(done.rows_affected()),
                    Err(error) if is_deadlock(&error) => continue,
                    Err(_) => return Err(Unavailable::new(CAPABILITY)),
                }
            }
            Err(Unavailable::new(CAPABILITY))
        })
    }

    fn issue_client_token(&self, grant: ClientTokenGrant) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            let audience: Vec<&str> = grant.audience().entries().collect();
            let subject = grant.subject();
            let subject_kind = subject_kind_str(subject);
            let cert_thumb = grant.cert_thumbprint().map(CertThumbprint::encode);
            let actor_chain_json = grant
                .actor_chain()
                .map(|chain| chain.to_json_value().to_string());
            let authorization_details_json = grant
                .authorization_details()
                .map(AuthorizationDetails::to_json_string);

            let insert_grant = sqlx::query(
                "INSERT INTO \"grant\" \
                     (grant_id, client_id, principal_id, subject_kind, scopes, \
                      authorization_details_json, audience, \
                      issued_at, grant_kind, dpop_jkt, cert_thumbprint, actor_chain_json, \
                      tokens_issued, revoked) \
                 VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12::jsonb, TRUE, FALSE)",
            )
            .bind(grant.id().as_bytes().as_slice())
            .bind(grant.client().as_str())
            .bind(subject.as_str())
            .bind(subject_kind)
            .bind(grant.scopes().to_string())
            .bind(authorization_details_json.as_deref())
            .bind(&audience)
            .bind(grant.issued_at().as_millis())
            .bind(grant.grant_kind().as_str())
            .bind(grant.dpop_jkt().map(JwkThumbprint::as_str))
            .bind(cert_thumb.as_deref())
            .bind(actor_chain_json.as_deref())
            .execute(&mut *tx)
            .await;

            if let Err(error) = insert_grant {
                return if is_unique_violation(&error) {
                    Ok(Creation::Duplicate)
                } else {
                    Err(Unavailable::new(CAPABILITY))
                };
            }

            let insert_token = sqlx::query(
                "INSERT INTO grant_token \
                     (token_hash, grant_id, token_kind, generation, issued_at, expires_at, \
                      rotated_at, dpop_jkt, cert_thumbprint, actor_chain_json) \
                 VALUES ($1, $2, 'access', NULL, $3, $4, NULL, $5, $6, $7::jsonb)",
            )
            .bind(grant.access().as_bytes().as_slice())
            .bind(grant.id().as_bytes().as_slice())
            .bind(grant.issued_at().as_millis())
            .bind(grant.expires_at().as_millis())
            .bind(grant.dpop_jkt().map(JwkThumbprint::as_str))
            .bind(cert_thumb.as_deref())
            .bind(actor_chain_json.as_deref())
            .execute(&mut *tx)
            .await;

            if let Err(error) = insert_token {
                return if is_unique_violation(&error) {
                    Ok(Creation::Duplicate)
                } else {
                    Err(Unavailable::new(CAPABILITY))
                };
            }

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            Ok(Creation::Created)
        })
    }
}

impl ReplayStore for PostgresStore {
    fn consume_replay_jti(
        &self,
        kind: ReplayJtiKind,
        digest: ReplayJtiHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, ReplayOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            // Single atomic UPSERT statement: inserts a fresh digest, or replaces
            // an already-expired entry (`expires_at <= now`). A live entry fails
            // the WHERE predicate and returns zero rows -> ReplayOutcome::Replayed.
            let inserted: Option<(Vec<u8>,)> = sqlx::query_as(
                "INSERT INTO replay_jti (jti_hash, kind, expires_at) \
                 VALUES ($1, $2, $3) \
                 ON CONFLICT (jti_hash) DO UPDATE \
                    SET kind = EXCLUDED.kind, expires_at = EXCLUDED.expires_at \
                  WHERE replay_jti.expires_at <= $4 \
                 RETURNING jti_hash",
            )
            .bind(digest.as_bytes().as_slice())
            .bind(kind.as_str())
            .bind(expires_at.as_millis())
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(REPLAY_CAPABILITY))?;

            if inserted.is_some() {
                Ok(ReplayOutcome::Accepted)
            } else {
                Ok(ReplayOutcome::Replayed)
            }
        })
    }
}
