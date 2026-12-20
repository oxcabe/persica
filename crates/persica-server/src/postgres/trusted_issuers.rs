//! PostgreSQL implementations of [`carozo::TrustedIssuers`] and
//! [`carozo::TrustedIssuerAdmin`].
//!
//! # Security Invariant
//!
//! Both `id` (primary key) and `issuer_url` (unique index) are enforced
//! atomically inside PostgreSQL. Static JWK Sets serialize public verification
//! keys only through [`ExternalKeySet::to_jwks_json`] and reconstruct through
//! [`ExternalKeySet::parse_jwks_json`] and [`TrustedIssuer::build`] so any
//! tampered row fails closed as [`Unavailable`].

use carozo::{
    Creation, Deletion, ExternalAlgorithm, ExternalAllowedGrants, ExternalGrant, ExternalIssuerUrl,
    ExternalKeySet, ExternalKeySource, ExternalReplayPolicy, HttpsEndpointUrl, Lifetime,
    MAX_LIST_LIMIT, PortFuture, Scope, SubjectMatchRule, SubjectMatchRuleRef, Timestamp,
    TrustedIssuer, TrustedIssuerAdmin, TrustedIssuerId, TrustedIssuerPutOutcome, TrustedIssuerSpec,
    TrustedIssuers, Unavailable,
};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;

use super::{PostgresStore, StoreError, row_decode_error, sanitize_sqlx_error};

/// Capability name reported on read-only trusted issuer lookup failures.
const LOOKUP_CAPABILITY: &str = "trusted_issuers";

/// Capability name reported on administrative trusted issuer failures.
const ADMIN_CAPABILITY: &str = "trusted_issuer_admin";

/// PostgreSQL SQLSTATE code for a `unique_violation`.
const UNIQUE_VIOLATION: &str = "23505";

/// Maximum retry attempts on concurrent `put` races.
const MAX_PUT_RETRIES: usize = 8;

/// Static `SELECT` query fetching one trusted issuer by `issuer_url`.
const SELECT_BY_ISSUER_SQL: &str = "SELECT id, issuer_url, key_source_kind, jwks_uri, \
    static_jwks_json::text AS static_jwks_text, allowed_algorithms, accepted_audiences, \
    allowed_grants, allowed_scopes, subject_rules_json::text AS subject_rules_text, \
    replay_policy, max_token_age_ms, enabled \
    FROM trusted_issuer \
    WHERE issuer_url = $1";

/// Static `SELECT` query fetching one trusted issuer by `id`.
const SELECT_BY_ID_SQL: &str = "SELECT id, issuer_url, key_source_kind, jwks_uri, \
    static_jwks_json::text AS static_jwks_text, allowed_algorithms, accepted_audiences, \
    allowed_grants, allowed_scopes, subject_rules_json::text AS subject_rules_text, \
    replay_policy, max_token_age_ms, enabled \
    FROM trusted_issuer \
    WHERE id = $1";

/// Static `SELECT` query listing trusted issuers in ascending `id` order.
const LIST_ISSUERS_SQL: &str = "SELECT id, issuer_url, key_source_kind, jwks_uri, \
    static_jwks_json::text AS static_jwks_text, allowed_algorithms, accepted_audiences, \
    allowed_grants, allowed_scopes, subject_rules_json::text AS subject_rules_text, \
    replay_policy, max_token_age_ms, enabled \
    FROM trusted_issuer \
    WHERE ($1::text IS NULL OR id > $1) \
    ORDER BY id ASC \
    LIMIT $2";

/// Reports whether `error` is a PostgreSQL `unique_violation` (`SQLSTATE 23505`).
fn is_unique_violation(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(db) => db.code().as_deref() == Some(UNIQUE_VIOLATION),
        _ => false,
    }
}

/// Stored JSON representation of one [`SubjectMatchRule`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSubjectRule {
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
}

impl StoredSubjectRule {
    fn from_domain(rule: &SubjectMatchRule) -> StoredSubjectRule {
        match rule.as_ref() {
            SubjectMatchRuleRef::Exact(v) => StoredSubjectRule {
                kind: String::from("exact"),
                value: Some(v.to_owned()),
            },
            SubjectMatchRuleRef::Prefix(v) => StoredSubjectRule {
                kind: String::from("prefix"),
                value: Some(v.to_owned()),
            },
            SubjectMatchRuleRef::Any => StoredSubjectRule {
                kind: String::from("any"),
                value: None,
            },
        }
    }

    fn into_domain(self, capability: &'static str) -> Result<SubjectMatchRule, Unavailable> {
        match (self.kind.as_str(), self.value) {
            ("exact", Some(v)) => SubjectMatchRule::exact(&v).map_err(|_| {
                row_decode_error("trusted_issuer", "invalid_subject_rule", capability)
            }),
            ("prefix", Some(v)) => SubjectMatchRule::prefix(&v).map_err(|_| {
                row_decode_error("trusted_issuer", "invalid_subject_rule", capability)
            }),
            ("any", None) => Ok(SubjectMatchRule::any()),
            _ => Err(row_decode_error(
                "trusted_issuer",
                "invalid_subject_rule",
                capability,
            )),
        }
    }
}

/// Encoded columns extracted from a validated [`TrustedIssuer`].
struct EncodedTrustedIssuer {
    id: String,
    issuer_url: String,
    key_source_kind: &'static str,
    jwks_uri: Option<String>,
    static_jwks_json: Option<String>,
    allowed_algorithms: Vec<&'static str>,
    accepted_audiences: Vec<String>,
    allowed_grants: Vec<&'static str>,
    allowed_scopes: Vec<String>,
    subject_rules_json: String,
    replay_policy: &'static str,
    max_token_age_ms: i64,
    enabled: bool,
}

impl EncodedTrustedIssuer {
    fn encode(
        issuer: &TrustedIssuer,
        capability: &'static str,
    ) -> Result<EncodedTrustedIssuer, Unavailable> {
        let (key_source_kind, jwks_uri, static_jwks_json) = match issuer.key_source() {
            ExternalKeySource::JwksUri(uri) => ("jwks_uri", Some(uri.as_str().to_owned()), None),
            ExternalKeySource::StaticKeys(keys) => ("static_jwks", None, Some(keys.to_jwks_json())),
        };
        let allowed_algorithms: Vec<&'static str> = issuer
            .allowed_algorithms()
            .iter()
            .map(ExternalAlgorithm::as_str)
            .collect();
        let accepted_audiences = issuer.accepted_audiences().to_vec();
        let mut allowed_grants = Vec::with_capacity(3);
        if issuer.allowed_grants().allows_token_exchange() {
            allowed_grants.push("token_exchange");
        }
        if issuer.allowed_grants().allows_jwt_bearer() {
            allowed_grants.push("jwt_bearer");
        }
        if issuer.allowed_grants().allows_id_jag() {
            allowed_grants.push("id_jag");
        }
        let allowed_scopes: Vec<String> = issuer
            .allowed_scopes()
            .tokens()
            .map(ToOwned::to_owned)
            .collect();
        let rules: Vec<StoredSubjectRule> = issuer
            .subject_rules()
            .iter()
            .map(StoredSubjectRule::from_domain)
            .collect();
        let subject_rules_json =
            serde_json::to_string(&rules).map_err(|_| Unavailable::new(capability))?;
        let max_token_age_ms = i64::try_from(issuer.max_token_age().as_millis())
            .map_err(|_| Unavailable::new(capability))?;

        Ok(EncodedTrustedIssuer {
            id: issuer.id().as_str().to_owned(),
            issuer_url: issuer.issuer_url().as_str().to_owned(),
            key_source_kind,
            jwks_uri,
            static_jwks_json,
            allowed_algorithms,
            accepted_audiences,
            allowed_grants,
            allowed_scopes,
            subject_rules_json,
            replay_policy: issuer.replay_policy().as_str(),
            max_token_age_ms,
            enabled: issuer.is_enabled(),
        })
    }
}

/// Decodes one `trusted_issuer` row through [`TrustedIssuer::build`].
fn decode_trusted_issuer_row(
    row: &sqlx::postgres::PgRow,
    capability: &'static str,
) -> Result<TrustedIssuer, Unavailable> {
    let raw_id: String = row.get("id");
    let raw_issuer_url: String = row.get("issuer_url");
    let key_source_kind: String = row.get("key_source_kind");
    let jwks_uri: Option<String> = row.get("jwks_uri");
    let static_jwks_text: Option<String> = row.get("static_jwks_text");
    let raw_algorithms: Vec<String> = row.get("allowed_algorithms");
    let accepted_audiences: Vec<String> = row.get("accepted_audiences");
    let raw_grants: Vec<String> = row.get("allowed_grants");
    let raw_scopes: Vec<String> = row.get("allowed_scopes");
    let subject_rules_text: String = row.get("subject_rules_text");
    let raw_replay_policy: String = row.get("replay_policy");
    let max_token_age_ms: i64 = row.get("max_token_age_ms");
    let enabled: bool = row.get("enabled");

    let id = TrustedIssuerId::parse(&raw_id)
        .map_err(|_| row_decode_error("trusted_issuer", "invalid_id", capability))?;
    let issuer_url = ExternalIssuerUrl::parse(&raw_issuer_url)
        .map_err(|_| row_decode_error("trusted_issuer", "invalid_issuer_url", capability))?;

    let key_source = match key_source_kind.as_str() {
        "jwks_uri" => {
            let uri_str = jwks_uri.ok_or_else(|| {
                row_decode_error("trusted_issuer", "missing_jwks_uri", capability)
            })?;
            let uri = HttpsEndpointUrl::parse(&uri_str)
                .map_err(|_| row_decode_error("trusted_issuer", "invalid_jwks_uri", capability))?;
            ExternalKeySource::JwksUri(uri)
        }
        "static_jwks" => {
            let jwks_str = static_jwks_text.ok_or_else(|| {
                row_decode_error("trusted_issuer", "missing_static_jwks", capability)
            })?;
            let keys = ExternalKeySet::parse_jwks_json(&jwks_str).map_err(|_| {
                row_decode_error("trusted_issuer", "invalid_static_jwks", capability)
            })?;
            ExternalKeySource::StaticKeys(keys)
        }
        _ => {
            return Err(row_decode_error(
                "trusted_issuer",
                "invalid_key_source_kind",
                capability,
            ));
        }
    };

    let mut allowed_algorithms = Vec::with_capacity(raw_algorithms.len());
    for raw in &raw_algorithms {
        let alg = ExternalAlgorithm::parse_jws_alg(raw).ok_or_else(|| {
            row_decode_error("trusted_issuer", "invalid_allowed_algorithm", capability)
        })?;
        allowed_algorithms.push(alg);
    }

    let mut grants = Vec::with_capacity(raw_grants.len());
    for raw in &raw_grants {
        let grant = match raw.as_str() {
            "token_exchange" => ExternalGrant::TokenExchange,
            "jwt_bearer" => ExternalGrant::JwtBearer,
            "id_jag" => ExternalGrant::IdJag,
            _ => {
                return Err(row_decode_error(
                    "trusted_issuer",
                    "invalid_allowed_grant",
                    capability,
                ));
            }
        };
        grants.push(grant);
    }
    let allowed_grants = ExternalAllowedGrants::from_grants(&grants)
        .map_err(|_| row_decode_error("trusted_issuer", "empty_allowed_grants", capability))?;

    let scope_joined = raw_scopes.join(" ");
    let allowed_scopes = Scope::parse(&scope_joined)
        .map_err(|_| row_decode_error("trusted_issuer", "invalid_allowed_scopes", capability))?;

    let stored_rules: Vec<StoredSubjectRule> =
        serde_json::from_str(&subject_rules_text).map_err(|_| {
            row_decode_error("trusted_issuer", "invalid_subject_rules_json", capability)
        })?;
    let mut subject_rules = Vec::with_capacity(stored_rules.len());
    for rule in stored_rules {
        subject_rules.push(rule.into_domain(capability)?);
    }

    let replay_policy = ExternalReplayPolicy::parse(&raw_replay_policy)
        .ok_or_else(|| row_decode_error("trusted_issuer", "invalid_replay_policy", capability))?;
    let max_age_u64 = u64::try_from(max_token_age_ms)
        .map_err(|_| row_decode_error("trusted_issuer", "invalid_max_token_age", capability))?;

    TrustedIssuer::build(TrustedIssuerSpec {
        id,
        issuer_url,
        key_source,
        allowed_algorithms,
        accepted_audiences,
        allowed_grants,
        allowed_scopes,
        subject_rules,
        replay_policy,
        max_token_age: Lifetime::from_millis(max_age_u64),
        enabled,
    })
    .map_err(|_| row_decode_error("trusted_issuer", "invalid_trusted_issuer", capability))
}

/// Inserts a trusted issuer policy using `ON CONFLICT DO NOTHING` across both
/// unique keys (`id` and `issuer_url`).
async fn insert_trusted_issuer_if_absent(
    pool: &sqlx::PgPool,
    issuer: &TrustedIssuer,
    now_ms: i64,
) -> Result<u64, sqlx::Error> {
    let encoded = EncodedTrustedIssuer::encode(issuer, ADMIN_CAPABILITY)
        .map_err(|_| sqlx::Error::Protocol(String::from("invalid trusted issuer encoding")))?;

    sqlx::query(
        "INSERT INTO trusted_issuer ( \
             id, issuer_url, key_source_kind, jwks_uri, static_jwks_json, \
             allowed_algorithms, accepted_audiences, allowed_grants, allowed_scopes, \
             subject_rules_json, replay_policy, max_token_age_ms, enabled, updated_at_ms \
         ) VALUES ( \
             $1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, $14 \
         ) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&encoded.id)
    .bind(&encoded.issuer_url)
    .bind(encoded.key_source_kind)
    .bind(&encoded.jwks_uri)
    .bind(&encoded.static_jwks_json)
    .bind(&encoded.allowed_algorithms)
    .bind(&encoded.accepted_audiences)
    .bind(&encoded.allowed_grants)
    .bind(&encoded.allowed_scopes)
    .bind(&encoded.subject_rules_json)
    .bind(encoded.replay_policy)
    .bind(encoded.max_token_age_ms)
    .bind(encoded.enabled)
    .bind(now_ms)
    .execute(pool)
    .await
    .map(|result| result.rows_affected())
}

impl PostgresStore {
    /// Seeds startup-configured TOML trusted issuers into PostgreSQL using
    /// `ON CONFLICT DO NOTHING`, preserving runtime-managed trusted issuers
    /// across restarts.
    pub async fn seed_trusted_issuers(
        &self,
        issuers: &[TrustedIssuer],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let now_ms = now.as_millis();
        for issuer in issuers {
            insert_trusted_issuer_if_absent(&self.pool, issuer, now_ms)
                .await
                .map_err(|error| StoreError::Database {
                    message: sanitize_sqlx_error(&error),
                })?;
        }
        Ok(())
    }
}

impl TrustedIssuers for PostgresStore {
    fn find_by_issuer(&self, issuer: ExternalIssuerUrl) -> PortFuture<'_, Option<TrustedIssuer>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(SELECT_BY_ISSUER_SQL)
                .bind(issuer.as_str())
                .fetch_optional(&pool)
                .await
                .map_err(|_| Unavailable::new(LOOKUP_CAPABILITY))?;

            match row {
                Some(row) => Ok(Some(decode_trusted_issuer_row(&row, LOOKUP_CAPABILITY)?)),
                None => Ok(None),
            }
        })
    }

    fn find_by_id(&self, id: TrustedIssuerId) -> PortFuture<'_, Option<TrustedIssuer>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(SELECT_BY_ID_SQL)
                .bind(id.as_str())
                .fetch_optional(&pool)
                .await
                .map_err(|_| Unavailable::new(LOOKUP_CAPABILITY))?;

            match row {
                Some(row) => Ok(Some(decode_trusted_issuer_row(&row, LOOKUP_CAPABILITY)?)),
                None => Ok(None),
            }
        })
    }
}

impl TrustedIssuerAdmin for PostgresStore {
    fn register(&self, issuer: TrustedIssuer, now: Timestamp) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let affected = insert_trusted_issuer_if_absent(&pool, &issuer, now.as_millis())
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
            if affected == 1 {
                Ok(Creation::Created)
            } else {
                Ok(Creation::Duplicate)
            }
        })
    }

    fn put(
        &self,
        issuer: TrustedIssuer,
        now: Timestamp,
    ) -> PortFuture<'_, TrustedIssuerPutOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let encoded = EncodedTrustedIssuer::encode(&issuer, ADMIN_CAPABILITY)?;
            let now_ms = now.as_millis();

            for _ in 0..MAX_PUT_RETRIES {
                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                let owner_by_url: Option<(String,)> = sqlx::query_as(
                    "SELECT id FROM trusted_issuer WHERE issuer_url = $1 FOR UPDATE",
                )
                .bind(&encoded.issuer_url)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                if let Some((owner_id,)) = owner_by_url
                    && owner_id != encoded.id
                {
                    return Ok(TrustedIssuerPutOutcome::IssuerUrlConflict);
                }

                let existing: Option<(i32,)> =
                    sqlx::query_as("SELECT 1 FROM trusted_issuer WHERE id = $1 FOR UPDATE")
                        .bind(&encoded.id)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                if existing.is_some() {
                    let update_res = sqlx::query(
                        "UPDATE trusted_issuer \
                            SET issuer_url = $2, \
                                key_source_kind = $3, \
                                jwks_uri = $4, \
                                static_jwks_json = $5::jsonb, \
                                allowed_algorithms = $6, \
                                accepted_audiences = $7, \
                                allowed_grants = $8, \
                                allowed_scopes = $9, \
                                subject_rules_json = $10::jsonb, \
                                replay_policy = $11, \
                                max_token_age_ms = $12, \
                                enabled = $13, \
                                updated_at_ms = $14 \
                          WHERE id = $1",
                    )
                    .bind(&encoded.id)
                    .bind(&encoded.issuer_url)
                    .bind(encoded.key_source_kind)
                    .bind(&encoded.jwks_uri)
                    .bind(&encoded.static_jwks_json)
                    .bind(&encoded.allowed_algorithms)
                    .bind(&encoded.accepted_audiences)
                    .bind(&encoded.allowed_grants)
                    .bind(&encoded.allowed_scopes)
                    .bind(&encoded.subject_rules_json)
                    .bind(encoded.replay_policy)
                    .bind(encoded.max_token_age_ms)
                    .bind(encoded.enabled)
                    .bind(now_ms)
                    .execute(&mut *tx)
                    .await;

                    match update_res {
                        Ok(_) => {
                            tx.commit()
                                .await
                                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
                            return Ok(TrustedIssuerPutOutcome::Updated);
                        }
                        Err(ref err) if is_unique_violation(err) => {
                            return Ok(TrustedIssuerPutOutcome::IssuerUrlConflict);
                        }
                        Err(_) => return Err(Unavailable::new(ADMIN_CAPABILITY)),
                    }
                }

                let insert_res = sqlx::query(
                    "INSERT INTO trusted_issuer ( \
                         id, issuer_url, key_source_kind, jwks_uri, static_jwks_json, \
                         allowed_algorithms, accepted_audiences, allowed_grants, allowed_scopes, \
                         subject_rules_json, replay_policy, max_token_age_ms, enabled, \
                         updated_at_ms \
                     ) VALUES ( \
                         $1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, $14 \
                     )",
                )
                .bind(&encoded.id)
                .bind(&encoded.issuer_url)
                .bind(encoded.key_source_kind)
                .bind(&encoded.jwks_uri)
                .bind(&encoded.static_jwks_json)
                .bind(&encoded.allowed_algorithms)
                .bind(&encoded.accepted_audiences)
                .bind(&encoded.allowed_grants)
                .bind(&encoded.allowed_scopes)
                .bind(&encoded.subject_rules_json)
                .bind(encoded.replay_policy)
                .bind(encoded.max_token_age_ms)
                .bind(encoded.enabled)
                .bind(now_ms)
                .execute(&mut *tx)
                .await;

                match insert_res {
                    Ok(_) => {
                        tx.commit()
                            .await
                            .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
                        return Ok(TrustedIssuerPutOutcome::Created);
                    }
                    Err(ref err) if is_unique_violation(err) => {
                        drop(tx);
                    }
                    Err(_) => return Err(Unavailable::new(ADMIN_CAPABILITY)),
                }
            }

            Err(Unavailable::new(ADMIN_CAPABILITY))
        })
    }

    fn delete(&self, id: TrustedIssuerId) -> PortFuture<'_, Deletion> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let affected = sqlx::query("DELETE FROM trusted_issuer WHERE id = $1")
                .bind(id.as_str())
                .execute(&pool)
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?
                .rows_affected();
            if affected == 1 {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }

    fn list(
        &self,
        after: Option<TrustedIssuerId>,
        limit: u16,
    ) -> PortFuture<'_, Vec<TrustedIssuer>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let bounded = i64::from(limit.clamp(1, MAX_LIST_LIMIT));
            let cursor = after.as_ref().map(TrustedIssuerId::as_str);
            let rows = sqlx::query(LIST_ISSUERS_SQL)
                .bind(cursor)
                .bind(bounded)
                .fetch_all(&pool)
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                out.push(decode_trusted_issuer_row(row, ADMIN_CAPABILITY)?);
            }
            Ok(out)
        })
    }
}
