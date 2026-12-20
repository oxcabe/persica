//! The configuration file and the values that it produces.
//!
//! The file is read once at startup and becomes a [`Config`] value that the
//! rest of the process reads. Nothing in the configuration varies per request,
//! so the configuration is a value rather than a port, and the process never
//! reloads it.
//!
//! Every table in the document refuses a field that it does not know. A
//! mistyped field then fails at startup, where the operator sees it, rather
//! than taking a default that the operator did not choose.

mod error;
mod parse;
mod types;

pub use error::ConfigError;
pub use types::{
    AccountConfig, AcmeStorageConfig, AcmeTlsConfig, AdminConfig, BrandingConfig, CimdConfig,
    ClientSecretConfig, Config, DEFAULT_ACME_POLL_INTERVAL_SECONDS,
    DEFAULT_FEDERATION_REFRESH_COOLDOWN_SECONDS, DEFAULT_INTERNAL_LEAF_LIFETIME_SECONDS,
    DEFAULT_SERVER_MAX_CONNECTIONS, DEFAULT_TELEMETRY_EXPORT_INTERVAL_SECONDS,
    DEFAULT_TELEMETRY_MAX_QUEUE_SIZE, DEFAULT_TELEMETRY_SERVICE_NAME, DpopConfig, EndpointConfig,
    EntropySource, FederationConfig, FilesTlsConfig, InternalTlsConfig, KeysConfig,
    MAX_ACME_POLL_INTERVAL_SECONDS, MAX_BRANDING_TITLE_BYTES,
    MAX_FEDERATION_REFRESH_COOLDOWN_SECONDS, MAX_INTERNAL_LEAF_LIFETIME_SECONDS,
    MAX_OVERRIDE_CSS_BYTES, MAX_SERVER_CONNECTIONS, MAX_TELEMETRY_EXPORT_INTERVAL_SECONDS,
    MAX_TELEMETRY_MAX_QUEUE_SIZE, MAX_TELEMETRY_SERVICE_NAME_BYTES,
    MAX_TLS_RELOAD_INTERVAL_SECONDS, MIN_ACME_POLL_INTERVAL_SECONDS,
    MIN_FEDERATION_REFRESH_COOLDOWN_SECONDS, MIN_INTERNAL_LEAF_LIFETIME_SECONDS,
    MIN_TELEMETRY_EXPORT_INTERVAL_SECONDS, MIN_TELEMETRY_MAX_QUEUE_SIZE,
    MIN_TLS_RELOAD_INTERVAL_SECONDS, MtlsConfig, PageBranding, PrincipalsConfig, StoreConfig,
    StoreUrlSource, TelemetryConfig, TelemetryProtocol, TlsConfig, TlsKeyType, TrustedIssuerConfig,
    TrustedIssuerKeySourceConfig,
};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use carozo::Argon2Params;

    use super::Config;

    const MINIMAL_DOC: &str = r#"
[server]
listen = "127.0.0.1:8443"
issuer = "https://auth.example.test"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "/var/lib/persica/keys"
active = "2026-11-signing"

[tls]
certificate = "/etc/persica/cert.pem"
key = "/etc/persica/key.pem"
"#;

    #[test]
    fn passwords_section_defaults_to_argon2_params_floor() {
        let config = Config::parse(Path::new("test.toml"), MINIMAL_DOC).expect("valid config");
        assert_eq!(config.policy().argon2_cost(), Argon2Params::floor());
    }

    #[test]
    fn passwords_section_parses_custom_argon2_params() {
        let doc = format!(
            "{MINIMAL_DOC}\n[passwords]\nargon2_memory_kib = 32768\nargon2_time_cost = 3\nargon2_parallelism = 2\n"
        );
        let config = Config::parse(Path::new("test.toml"), &doc).expect("valid config");
        assert_eq!(
            config.policy().argon2_cost(),
            Argon2Params::new(32_768, 3, 2).expect("valid Argon2Params")
        );
    }

    #[test]
    fn endpoint_config_carries_narrowed_handler_fields() {
        let config = Config::parse(Path::new("test.toml"), MINIMAL_DOC).expect("valid config");
        let endpoint = config.endpoint_config();
        assert_eq!(endpoint.issuer(), config.issuer());
        assert_eq!(endpoint.policy(), config.policy());
        assert_eq!(endpoint.cors(), config.cors());
        assert_eq!(endpoint.webauthn(), config.webauthn());
    }

    #[test]
    fn acme_storage_enum_matches_store_presence() {
        use std::path::PathBuf;

        use super::AcmeStorageConfig;

        let base = r#"
[server]
listen = "127.0.0.1:8443"
issuer = "https://auth.example.test"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "/var/lib/persica/keys"
active = "2026-11-signing"
"#;
        let local_doc = format!(
            "{base}\n[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme.example/dir\"\nstorage_dir = \"/var/lib/persica/acme\"\naccept_terms_of_service = true\n"
        );
        let local_cfg = Config::parse(Path::new("local.toml"), &local_doc).expect("valid local");
        assert_eq!(
            local_cfg.tls().as_acme().expect("acme").storage(),
            &AcmeStorageConfig::LocalDir(PathBuf::from("/var/lib/persica/acme"))
        );

        let pg_doc = format!(
            "{base}\n[store]\nurl_env = \"PERSICA_DB\"\n[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme.example/dir\"\nstorage_key_file = \"/etc/persica/acme.key\"\naccept_terms_of_service = true\n"
        );
        let pg_cfg = Config::parse(Path::new("pg.toml"), &pg_doc).expect("valid pg");
        assert_eq!(
            pg_cfg.tls().as_acme().expect("acme").storage(),
            &AcmeStorageConfig::PostgresMasterKey(PathBuf::from("/etc/persica/acme.key"))
        );
    }

    #[test]
    fn cimd_config_is_none_when_disabled_and_some_with_policy_when_enabled() {
        let omitted = Config::parse(Path::new("omitted.toml"), MINIMAL_DOC).expect("valid config");
        assert!(omitted.cimd().is_none());
        assert!(!omitted.policy().cimd_supported());

        let disabled_doc = format!("{MINIMAL_DOC}\n[cimd]\nenabled = false\n");
        let disabled =
            Config::parse(Path::new("disabled.toml"), &disabled_doc).expect("valid disabled");
        assert!(disabled.cimd().is_none());
        assert!(!disabled.policy().cimd_supported());

        let enabled_doc = format!(
            "{MINIMAL_DOC}\n[cimd]\nenabled = true\nmode = \"allowlist\"\nallowed_hosts = [\"agent.example.test\"]\nallowed_audiences = [\"https://api.example.test\"]\nallowed_scopes = [\"openid\"]\n"
        );
        let enabled =
            Config::parse(Path::new("enabled.toml"), &enabled_doc).expect("valid enabled");
        let cimd = enabled.cimd().expect("enabled CIMD config");
        assert!(enabled.policy().cimd_supported());
        assert!(cimd.policy().allow_public());
        assert!(cimd.policy().allow_private_key_jwt());
    }

    #[test]
    fn mtls_reload_interval_defaults_to_none_and_enforces_bounds_across_all_tls_modes() {
        use core::time::Duration;

        let base = r#"
[server]
listen = "127.0.0.1:8443"
issuer = "https://auth.example.test"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "/var/lib/persica/keys"
active = "2026-11-signing"
"#;
        let mtls_default = r#"
[mtls]
listen = "127.0.0.1:9443"
public_url = "https://mtls.example.test"
client_ca_certs = ["/etc/persica/ca.pem"]
"#;
        let files_default = format!(
            "{base}\n[tls]\ncertificate = \"/etc/persica/cert.pem\"\nkey = \"/etc/persica/key.pem\"\n{mtls_default}"
        );
        let parsed_default =
            Config::parse(Path::new("mtls-default.toml"), &files_default).expect("valid default");
        assert_eq!(parsed_default.mtls().expect("mtls").reload_interval(), None);

        let tls_modes = [
            "[tls]\nmode = \"files\"\ncertificate = \"/etc/persica/cert.pem\"\nkey = \"/etc/persica/key.pem\"\n",
            "[tls]\nmode = \"internal\"\nstorage_dir = \"/var/lib/persica/pki\"\n",
            "[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme.example/dir\"\nstorage_dir = \"/var/lib/persica/acme\"\naccept_terms_of_service = true\n",
        ];
        for (idx, tls_block) in tls_modes.iter().enumerate() {
            let doc = format!("{base}\n{tls_block}\n{mtls_default}reload_interval_seconds = 30\n");
            let parsed =
                Config::parse(Path::new("mtls-mode.toml"), &doc).expect("valid mtls reload");
            assert_eq!(
                parsed.mtls().expect("mtls").reload_interval(),
                Some(Duration::from_secs(30)),
                "mode index {idx}"
            );
        }

        for bound in [
            super::MIN_TLS_RELOAD_INTERVAL_SECONDS,
            super::MAX_TLS_RELOAD_INTERVAL_SECONDS,
        ] {
            let doc = format!("{files_default}reload_interval_seconds = {bound}\n");
            let parsed = Config::parse(Path::new("mtls-bound.toml"), &doc).expect("in-range bound");
            assert_eq!(
                parsed.mtls().expect("mtls").reload_interval(),
                Some(Duration::from_secs(bound))
            );
        }

        for invalid in ["0", "86401", "\"30\""] {
            let doc = format!("{files_default}reload_interval_seconds = {invalid}\n");
            let err = Config::parse(Path::new("mtls-invalid.toml"), &doc)
                .expect_err("out-of-range or mistyped reload_interval_seconds must fail");
            assert!(
                err.to_string().contains("mtls.reload_interval_seconds"),
                "{err}"
            );
        }
    }

    #[test]
    fn federation_and_cimd_allow_http1_fallback_default_false_parse_true_and_reject_non_booleans() {
        use crate::outbound_http::OutboundProtocolPolicy;

        let defaults = Config::parse(Path::new("defaults.toml"), MINIMAL_DOC).expect("defaults");
        assert!(!defaults.federation().allow_http1_fallback());
        assert_eq!(
            defaults.federation().outbound_protocol_policy(),
            OutboundProtocolPolicy::H2Only
        );

        let fed_enabled_doc = format!("{MINIMAL_DOC}\n[federation]\nallow_http1_fallback = true\n");
        let fed_enabled =
            Config::parse(Path::new("fed-http1.toml"), &fed_enabled_doc).expect("valid federation");
        assert!(fed_enabled.federation().allow_http1_fallback());
        assert_eq!(
            fed_enabled.federation().outbound_protocol_policy(),
            OutboundProtocolPolicy::H2WithHttp1Fallback
        );

        for bad in ["\"true\"", "1", "[]"] {
            let doc = format!("{MINIMAL_DOC}\n[federation]\nallow_http1_fallback = {bad}\n");
            let err = Config::parse(Path::new("fed-bad.toml"), &doc)
                .expect_err("non-boolean federation.allow_http1_fallback must fail");
            assert!(
                err.to_string().contains("federation.allow_http1_fallback"),
                "{err}"
            );
        }

        let cimd_base = format!(
            "{MINIMAL_DOC}\n[cimd]\nenabled = true\nmode = \"allowlist\"\nallowed_hosts = [\"agent.example.test\"]\nallowed_audiences = [\"https://api.example.test\"]\nallowed_scopes = [\"openid\"]\n"
        );
        let cimd_default =
            Config::parse(Path::new("cimd-default.toml"), &cimd_base).expect("cimd default");
        let cimd = cimd_default.cimd().expect("cimd present");
        assert!(!cimd.allow_http1_fallback());
        assert_eq!(
            cimd.outbound_protocol_policy(),
            OutboundProtocolPolicy::H2Only
        );

        let cimd_enabled_doc = format!("{cimd_base}allow_http1_fallback = true\n");
        let cimd_enabled =
            Config::parse(Path::new("cimd-http1.toml"), &cimd_enabled_doc).expect("cimd http1");
        let cimd = cimd_enabled.cimd().expect("cimd present");
        assert!(cimd.allow_http1_fallback());
        assert_eq!(
            cimd.outbound_protocol_policy(),
            OutboundProtocolPolicy::H2WithHttp1Fallback
        );

        for bad in ["\"true\"", "1", "[]"] {
            let doc = format!("{cimd_base}allow_http1_fallback = {bad}\n");
            let err = Config::parse(Path::new("cimd-bad.toml"), &doc)
                .expect_err("non-boolean cimd.allow_http1_fallback must fail");
            assert!(
                err.to_string().contains("cimd.allow_http1_fallback"),
                "{err}"
            );
        }
    }
}
