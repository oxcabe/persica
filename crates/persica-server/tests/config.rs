//! The configuration loader.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use carozo::ClientType;
use persica_server::config::{Config, ConfigError, EntropySource};

/// A document that every test below starts from.
const DOCUMENT: &str = r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8080"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "fixtures/tls/dev-certificate.pem"
key = "fixtures/tls/dev-key.pem"
accept_fixture_key = true
"#;

/// Parses a document under a fixed name, so a message can name it.
fn parse(text: &str) -> Result<Config, ConfigError> {
    Config::parse(Path::new("test.toml"), text)
}

/// Returns the refusal message of a document that must not load.
fn refusal(text: &str) -> String {
    parse(text)
        .expect_err("the document must be refused")
        .to_string()
}

/// Returns the path of the committed example configuration.
fn example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/example.toml")
}

#[test]
fn the_committed_example_parses() {
    let config = Config::load(&example()).expect("the committed example must load");

    assert_eq!(
        config.listen(),
        "127.0.0.1:8080"
            .parse::<SocketAddr>()
            .expect("a valid address")
    );
    assert_eq!(config.issuer().as_str(), "https://127.0.0.1:8080");
    assert_eq!(config.policy().access_token_lifetime().as_secs(), 300);
    assert_eq!(config.policy().refresh_token_lifetime().as_secs(), 86_400);
    assert_eq!(config.policy().authorization_code_lifetime().as_secs(), 60);
    assert_eq!(config.policy().identifier_token_lifetime().as_secs(), 300);
    assert_eq!(config.policy().parked_request_lifetime().as_secs(), 300);
    assert_eq!(config.policy().session_lifetime().as_secs(), 86_400);
    assert_eq!(
        config.keys().directory(),
        Path::new("fixtures/keys"),
        "the sample configuration names the committed fixture directory"
    );
    assert_eq!(config.keys().active().as_str(), "es256-fixture");
    assert!(
        config.keys().accept_fixture_key(),
        "the sample configuration accepts the committed fixture"
    );
    let tls = config
        .tls()
        .as_files()
        .expect("sample config uses files mode");
    assert_eq!(
        tls.certificate(),
        Path::new("fixtures/tls/dev-certificate.pem"),
        "the sample configuration names the committed certificate"
    );
    assert_eq!(
        tls.key(),
        Path::new("fixtures/tls/dev-key.pem"),
        "the sample configuration names the committed key"
    );
    assert!(
        tls.accept_fixture_key(),
        "the sample configuration accepts the committed transport pair"
    );
}

#[test]
fn a_port_of_zero_is_the_operating_system_choice() {
    let config = parse(DOCUMENT).expect("the document is valid");
    assert_eq!(config.listen().port(), 0);
    assert!(config.listen().ip().is_loopback());
}

#[test]
fn a_missing_field_is_refused_by_name() {
    let document = DOCUMENT.replace("issuer = \"https://127.0.0.1:8080\"\n", "");
    let message = refusal(&document);
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(
        message.contains("server.issuer"),
        "the message is {message}"
    );
    assert!(message.contains("missing"), "the message is {message}");
}

#[test]
fn a_missing_table_is_refused_by_name() {
    let document = DOCUMENT.split("[policy]").next().expect("a prefix");
    let message = refusal(document);
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(message.contains("policy"), "the message is {message}");
    assert!(message.contains("missing"), "the message is {message}");
}

#[test]
fn the_entropy_source_defaults_to_the_operating_system() {
    let config = parse(DOCUMENT).expect("the document is valid");
    assert_eq!(config.entropy(), EntropySource::System);
    assert!(!config.accept_counter_entropy());
}

#[test]
fn a_document_that_asks_for_the_counting_source_keeps_the_acknowledgement() {
    let document = DOCUMENT.replace(
        "issuer = \"https://127.0.0.1:8080\"",
        "issuer = \"https://127.0.0.1:8080\"\nentropy = \"counter\"\naccept_counter_entropy = true",
    );
    let config = parse(&document).expect("the document is valid");
    assert_eq!(config.entropy(), EntropySource::Counter);
    assert!(config.accept_counter_entropy());
}

#[test]
fn a_document_that_asks_for_the_counting_source_without_acknowledgement_is_refused() {
    let document = DOCUMENT.replace(
        "issuer = \"https://127.0.0.1:8080\"",
        "issuer = \"https://127.0.0.1:8080\"\nentropy = \"counter\"",
    );
    let message = refusal(&document);
    assert!(
        message.contains("server.accept_counter_entropy"),
        "the message is {message}"
    );
}

#[test]
fn optional_parked_and_session_lifetimes_default_and_override() {
    let defaulted = parse(DOCUMENT).expect("minimal document parses");
    assert_eq!(defaulted.policy().parked_request_lifetime().as_secs(), 300);
    assert_eq!(defaulted.policy().session_lifetime().as_secs(), 86_400);

    let custom = DOCUMENT.replace(
        "id_token_lifetime_seconds = 300",
        "id_token_lifetime_seconds = 300\nparked_request_lifetime_seconds = 120\nsession_lifetime_seconds = 3600",
    );
    let configured = parse(&custom).expect("explicit lifetimes parse");
    assert_eq!(configured.policy().parked_request_lifetime().as_secs(), 120);
    assert_eq!(configured.policy().session_lifetime().as_secs(), 3_600);

    let zero_parked = DOCUMENT.replace(
        "id_token_lifetime_seconds = 300",
        "id_token_lifetime_seconds = 300\nparked_request_lifetime_seconds = 0",
    );
    let message = refusal(&zero_parked);
    assert!(
        message.contains("policy.parked_request_lifetime_seconds"),
        "{message}"
    );

    let zero_session = DOCUMENT.replace(
        "id_token_lifetime_seconds = 300",
        "id_token_lifetime_seconds = 300\nsession_lifetime_seconds = 0",
    );
    let message = refusal(&zero_session);
    assert!(
        message.contains("policy.session_lifetime_seconds"),
        "{message}"
    );
}

#[test]
fn a_document_that_names_another_source_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "issuer = \"https://127.0.0.1:8080\"",
        "issuer = \"https://127.0.0.1:8080\"\nentropy = \"kernel\"",
    );
    let message = refusal(&document);
    assert!(
        message.contains("server.entropy"),
        "the message is {message}"
    );
    assert!(message.contains("counter"), "the message is {message}");
}

#[test]
fn an_unknown_field_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "listen = \"127.0.0.1:0\"",
        "listen = \"127.0.0.1:0\"\nlisen = \"127.0.0.1:8080\"",
    );
    let message = refusal(&document);
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(message.contains("server.lisen"), "the message is {message}");
    assert!(message.contains("not known"), "the message is {message}");
    assert!(message.contains("listen"), "the message is {message}");
}

#[test]
fn an_unknown_root_table_is_refused_by_name() {
    let document = format!("{DOCUMENT}\n[store]\nurl = \"postgres://localhost\"\n");
    let message = refusal(&document);
    assert!(message.contains("store"), "the message is {message}");
    assert!(message.contains("not known"), "the message is {message}");
}

#[test]
fn a_missing_keys_table_is_refused_by_name() {
    let document = DOCUMENT
        .split("[keys]")
        .next()
        .expect("the document carries a keys table");
    let message = refusal(document);
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(message.contains("keys"), "the message is {message}");
    assert!(message.contains("missing"), "the message is {message}");
}

#[test]
fn an_unknown_keys_field_is_refused_by_name() {
    let document = DOCUMENT.replace("active = \"es256-fixture\"", "path = \"key.pem\"");
    let message = refusal(&document);
    assert!(message.contains("keys.path"), "the message is {message}");
    assert!(message.contains("not known"), "the message is {message}");
    assert!(message.contains("directory"), "the message is {message}");
}

#[test]
fn a_missing_key_directory_is_refused_by_name() {
    let document = DOCUMENT.replace("directory = \"fixtures/keys\"\n", "");
    let message = refusal(&document);
    assert!(
        message.contains("keys.directory"),
        "the message is {message}"
    );
    assert!(message.contains("missing"), "the message is {message}");
}

#[test]
fn an_empty_key_directory_is_refused_by_name() {
    let document = DOCUMENT.replace("directory = \"fixtures/keys\"", "directory = \"\"");
    let message = refusal(&document);
    assert!(
        message.contains("keys.directory"),
        "the message is {message}"
    );
    assert!(
        message.contains("must not be empty"),
        "the message is {message}"
    );
}

#[test]
fn an_invalid_active_identifier_is_refused_by_name() {
    for value in ["key/1", "a b", ""] {
        let document = DOCUMENT.replace(
            "active = \"es256-fixture\"",
            &format!("active = \"{value}\""),
        );
        let message = refusal(&document);
        assert!(message.contains("keys.active"), "the message is {message}");
        assert!(
            message.contains("not a key identifier"),
            "the message is {message}"
        );
    }
}

#[test]
fn the_fixture_opt_in_defaults_to_false() {
    let document = DOCUMENT.replace("accept_fixture_key = true\n", "");
    let config = parse(&document).expect("the field is optional");
    assert!(
        !config.keys().accept_fixture_key(),
        "an absent field does not accept a development key"
    );
}

#[test]
fn the_fixture_opt_in_reads_the_boolean() {
    let document = DOCUMENT.replace("accept_fixture_key = true", "accept_fixture_key = false");
    let config = parse(&document).expect("the document is valid");
    assert!(!config.keys().accept_fixture_key());
}

#[test]
fn a_text_fixture_opt_in_is_refused_by_name() {
    let document = DOCUMENT.replace("accept_fixture_key = true", "accept_fixture_key = \"yes\"");
    let message = refusal(&document);
    assert!(
        message.contains("keys.accept_fixture_key"),
        "the message is {message}"
    );
    assert!(
        message.contains("must be a boolean"),
        "the message is {message}"
    );
}

#[test]
fn a_malformed_address_is_refused_by_name() {
    let document = DOCUMENT.replace("listen = \"127.0.0.1:0\"", "listen = \"127.0.0.1\"");
    let message = refusal(&document);
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(
        message.contains("server.listen"),
        "the message is {message}"
    );
    assert!(
        message.contains("not a socket address"),
        "the message is {message}"
    );
}

#[test]
fn a_cleartext_issuer_is_refused_by_name() {
    for value in ["http://example.com", "http://127.0.0.1:8080"] {
        let document = DOCUMENT.replace(
            "issuer = \"https://127.0.0.1:8080\"",
            &format!("issuer = \"{value}\""),
        );
        let message = refusal(&document);
        assert!(message.contains("test.toml"), "the message is {message}");
        assert!(
            message.contains("server.issuer"),
            "the message is {message}"
        );
        assert!(
            message.contains("the listener serves no cleartext transport"),
            "the message is {message}"
        );
    }
}

#[test]
fn an_issuer_with_a_query_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "issuer = \"https://127.0.0.1:8080\"",
        "issuer = \"https://example.com?tenant=1\"",
    );
    let message = refusal(&document);
    assert!(
        message.contains("server.issuer"),
        "the message is {message}"
    );
    assert!(
        message.contains("not an acceptable issuer identifier"),
        "the message is {message}"
    );
}

#[test]
fn an_issuer_with_a_path_is_refused_by_name() {
    for value in [
        "https://example.com/tenant",
        "https://example.com/tenant/",
        "https://127.0.0.1:8080/tenant",
    ] {
        let document = DOCUMENT.replace(
            "issuer = \"https://127.0.0.1:8080\"",
            &format!("issuer = \"{value}\""),
        );
        let message = refusal(&document);
        assert!(message.contains("test.toml"), "the message is {message}");
        assert!(
            message.contains("server.issuer"),
            "the message is {message}"
        );
        assert!(
            message.contains("root issuer only"),
            "the message is {message}"
        );
        assert!(
            message.contains("path component"),
            "the message is {message}"
        );
    }
}

#[test]
fn a_root_issuer_is_accepted_with_or_without_a_trailing_slash() {
    for value in ["https://example.com", "https://example.com/"] {
        let document = DOCUMENT.replace(
            "issuer = \"https://127.0.0.1:8080\"",
            &format!("issuer = \"{value}\""),
        );
        let config = parse(&document).expect("the issuer carries a root path");
        assert_eq!(
            config.issuer().as_str(),
            value,
            "the value is not rewritten"
        );
    }
}

#[test]
fn an_issuer_with_userinfo_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "issuer = \"https://127.0.0.1:8080\"",
        "issuer = \"https://user@example.com\"",
    );
    let message = refusal(&document);
    assert!(
        message.contains("server.issuer"),
        "the message is {message}"
    );
    assert!(message.contains("userinfo"), "the message is {message}");
}

#[test]
fn a_zero_lifetime_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "access_token_lifetime_seconds = 300",
        "access_token_lifetime_seconds = 0",
    );
    let message = refusal(&document);
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(
        message.contains("policy.access_token_lifetime_seconds"),
        "the message is {message}"
    );
    assert!(
        message.contains("positive count of seconds"),
        "the message is {message}"
    );
}

#[test]
fn a_negative_lifetime_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "refresh_token_lifetime_seconds = 86400",
        "refresh_token_lifetime_seconds = -1",
    );
    let message = refusal(&document);
    assert!(
        message.contains("policy.refresh_token_lifetime_seconds"),
        "the message is {message}"
    );
    assert!(
        message.contains("positive count of seconds"),
        "the message is {message}"
    );
}

#[test]
fn a_text_lifetime_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "authorization_code_lifetime_seconds = 60",
        "authorization_code_lifetime_seconds = \"60\"",
    );
    let message = refusal(&document);
    assert!(
        message.contains("policy.authorization_code_lifetime_seconds"),
        "the message is {message}"
    );
    assert!(
        message.contains("integer count of seconds"),
        "the message is {message}"
    );
}

#[test]
fn a_lifetime_beyond_the_range_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "id_token_lifetime_seconds = 300",
        "id_token_lifetime_seconds = 9223372036854775807",
    );
    let message = refusal(&document);
    assert!(
        message.contains("policy.id_token_lifetime_seconds"),
        "the message is {message}"
    );
    assert!(message.contains("too large"), "the message is {message}");
}

#[test]
fn a_missing_file_is_reported_with_its_path() {
    let error =
        Config::load(Path::new("no-such-configuration.toml")).expect_err("the file does not exist");
    let message = error.to_string();
    assert!(
        message.contains("no-such-configuration.toml"),
        "the message is {message}"
    );
    assert!(
        message.contains("cannot read the file"),
        "the message is {message}"
    );
    assert_eq!(error.path(), Path::new("no-such-configuration.toml"));
}

#[test]
fn a_malformed_document_is_reported_with_its_path() {
    let message = refusal("[server\nlisten = 12");
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(
        message.contains("not valid TOML"),
        "the message is {message}"
    );
}

/// The transport table is required, because the process has no cleartext mode.
#[test]
fn a_missing_tls_table_is_refused_by_name() {
    let document = DOCUMENT
        .split("[tls]")
        .next()
        .expect("the document carries a transport table");
    let message = refusal(document);
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(message.contains("tls"), "the message is {message}");
    assert!(message.contains("missing"), "the message is {message}");
}

/// A mistyped field of the transport table fails at startup rather than taking
/// a default that the operator did not choose.
#[test]
fn an_unknown_tls_field_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "key = \"fixtures/tls/dev-key.pem\"",
        "key = \"fixtures/tls/dev-key.pem\"\nkeystore = \"file\"",
    );
    let message = refusal(&document);
    assert!(message.contains("test.toml"), "the message is {message}");
    assert!(message.contains("tls.keystore"), "the message is {message}");
    assert!(message.contains("not known"), "the message is {message}");
    assert!(message.contains("certificate"), "the message is {message}");
}

#[test]
fn a_missing_certificate_path_is_refused_by_name() {
    let document = DOCUMENT.replace("certificate = \"fixtures/tls/dev-certificate.pem\"\n", "");
    let message = refusal(&document);
    assert!(
        message.contains("tls.certificate"),
        "the message is {message}"
    );
    assert!(message.contains("missing"), "the message is {message}");
}

#[test]
fn a_missing_key_path_is_refused_by_name() {
    let document = DOCUMENT.replace("key = \"fixtures/tls/dev-key.pem\"\n", "");
    let message = refusal(&document);
    assert!(message.contains("tls.key"), "the message is {message}");
    assert!(message.contains("missing"), "the message is {message}");
}

#[test]
fn an_empty_certificate_path_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "certificate = \"fixtures/tls/dev-certificate.pem\"",
        "certificate = \"\"",
    );
    let message = refusal(&document);
    assert!(
        message.contains("tls.certificate"),
        "the message is {message}"
    );
    assert!(
        message.contains("must not be empty"),
        "the message is {message}"
    );
}

#[test]
fn an_empty_key_path_is_refused_by_name() {
    let document = DOCUMENT.replace("key = \"fixtures/tls/dev-key.pem\"", "key = \"\"");
    let message = refusal(&document);
    assert!(message.contains("tls.key"), "the message is {message}");
    assert!(
        message.contains("must not be empty"),
        "the message is {message}"
    );
}

#[test]
fn the_transport_opt_in_defaults_to_false() {
    let document = DOCUMENT.replacen(
        "key = \"fixtures/tls/dev-key.pem\"\naccept_fixture_key = true\n",
        "key = \"fixtures/tls/dev-key.pem\"\n",
        1,
    );
    assert_ne!(document, DOCUMENT, "the test removes the transport opt-in");
    let config = parse(&document).expect("the field is optional");
    assert!(
        !config
            .tls()
            .as_files()
            .expect("files mode")
            .accept_fixture_key(),
        "an absent field does not accept a development key"
    );
}

#[test]
fn a_text_transport_opt_in_is_refused_by_name() {
    let document = DOCUMENT.replace(
        "key = \"fixtures/tls/dev-key.pem\"\naccept_fixture_key = true",
        "key = \"fixtures/tls/dev-key.pem\"\naccept_fixture_key = \"yes\"",
    );
    let message = refusal(&document);
    assert!(
        message.contains("tls.accept_fixture_key"),
        "the message is {message}"
    );
    assert!(
        message.contains("must be a boolean"),
        "the message is {message}"
    );
}

/// The two tables that the sample configuration registers.
const CLIENT_TABLES: &str = r#"
[[clients]]
identifier = "sample-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
scopes = ["example:read"]
audience = ["https://api.example.test"]

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "fixtures/credentials/demo.phc"
"#;

/// Returns the test document with the two registered tables.
fn with_tables() -> String {
    format!("{DOCUMENT}{CLIENT_TABLES}")
}

#[test]
fn the_committed_example_registers_the_sample_client_and_the_demo_principal() {
    let config = Config::load(&example()).expect("the committed example loads");

    assert_eq!(config.clients().len(), 2);
    let client = &config.clients()[0];
    assert_eq!(client.id.as_str(), "sample-app");
    assert_eq!(client.client_type, ClientType::Native);
    assert_eq!(
        client.scopes.to_string(),
        "email example:read openid profile"
    );
    assert!(
        client
            .post_logout_redirects
            .as_ref()
            .and_then(|r| r.matches("http://127.0.0.1:5173/signed-out"))
            .is_some(),
        "the sample client registers its post-logout redirect"
    );
    assert_eq!(client.audience.to_string(), "https://api.example.test");
    assert!(client.allowed_grants.has_refresh_token());
    assert!(
        client
            .redirects
            .as_ref()
            .expect("the sample client registers redirects")
            .matches("http://127.0.0.1:5173/callback")
            .is_some(),
        "the sample client registers the sample redirect"
    );
    assert!(
        client.access_token_lifetime.is_none(),
        "the sample client uses the deployment lifetime"
    );

    let confidential = &config.clients()[1];
    assert_eq!(confidential.id.as_str(), "sample-confidential");
    assert_eq!(confidential.client_type, ClientType::Web);
    assert!(confidential.allowed_grants.has_refresh_token());
    assert_eq!(
        confidential
            .introspect_audiences
            .as_ref()
            .expect("introspect audiences")
            .to_string(),
        "https://api.example.test"
    );
    assert_eq!(config.client_secrets().len(), 1);
    assert_eq!(config.client_secrets()[0].0.as_str(), "sample-confidential");
    assert_eq!(
        config.client_secrets()[0].1.verifier(),
        Path::new("fixtures/credentials/sample-confidential.sha256")
    );
    assert!(config.client_secrets()[0].1.accept_fixture_secret());

    assert!(config.principals().accept_fixture_credential());
    assert_eq!(config.principals().accounts().len(), 1);
    let account = &config.principals().accounts()[0];
    assert_eq!(account.subject().as_str(), "demo");
    assert_eq!(account.name().as_str(), "demo");
    assert_eq!(
        account.verifier(),
        Path::new("fixtures/credentials/demo.phc")
    );
}

#[test]
fn confidential_client_fields_validate_consistency() {
    let without_verifier = with_tables().replace(
        "audience = [\"https://api.example.test\"]",
        "audience = [\"https://api.example.test\"]\naccept_fixture_secret = true",
    );
    let message = refusal(&without_verifier);
    assert!(
        message.contains("accept_fixture_secret"),
        "the message is {message}"
    );

    let public_introspect = with_tables().replace(
        "audience = [\"https://api.example.test\"]",
        "audience = [\"https://api.example.test\"]\nintrospect_audiences = [\"https://api.example.test\"]",
    );
    let message = refusal(&public_introspect);
    assert!(
        message.contains("introspect_audiences"),
        "the message is {message}"
    );

    let no_refresh = with_tables().replace(
        "audience = [\"https://api.example.test\"]",
        "audience = [\"https://api.example.test\"]\nissue_refresh_tokens = false",
    );
    let parsed = parse(&no_refresh).expect("issue_refresh_tokens = false parses");
    assert!(!parsed.clients()[0].allowed_grants.has_refresh_token());
}

#[test]
fn the_two_registered_tables_are_optional() {
    let config = parse(DOCUMENT).expect("the document registers no client and no principal");
    assert!(config.clients().is_empty());
    assert!(config.principals().accounts().is_empty());
    assert!(!config.principals().accept_fixture_credential());
}

#[test]
fn a_client_access_token_lifetime_is_optional_and_reads_the_value() {
    let document = with_tables().replace(
        "audience = [\"https://api.example.test\"]",
        "audience = [\"https://api.example.test\"]\naccess_token_lifetime_seconds = 120",
    );
    let config = parse(&document).expect("the override is accepted");
    assert_eq!(
        config.clients()[0]
            .access_token_lifetime
            .expect("the override is present")
            .as_secs(),
        120
    );

    let document = with_tables().replace(
        "audience = [\"https://api.example.test\"]",
        "audience = [\"https://api.example.test\"]\naccess_token_lifetime_seconds = 0",
    );
    let message = refusal(&document);
    assert!(
        message.contains("clients[0].access_token_lifetime_seconds"),
        "the message is {message}"
    );
}

#[test]
fn an_unknown_client_field_is_refused_by_name() {
    let document = with_tables().replace("client_type = \"native\"", "type = \"native\"");
    let message = refusal(&document);
    assert!(
        message.contains("clients[0].type"),
        "the message is {message}"
    );
    assert!(message.contains("not known"), "the message is {message}");
}

#[test]
fn an_unknown_principals_field_is_refused_by_name() {
    let document = with_tables().replace("accept_fixture_credential = true", "accept = true");
    let message = refusal(&document);
    assert!(
        message.contains("principals.accept"),
        "the message is {message}"
    );
    assert!(message.contains("not known"), "the message is {message}");
}

#[test]
fn a_duplicate_client_identifier_is_refused() {
    let duplicate = CLIENT_TABLES.replace(
        "[[principals.accounts]]",
        "[[clients]]\nidentifier = \"sample-app\"\nclient_type = \"web\"\n\
         redirect_uris = [\"https://client.example/cb\"]\nscopes = [\"example:read\"]\n\
         audience = [\"https://api.example.test\"]\n\n[[principals.accounts]]",
    );
    let message = refusal(&format!("{DOCUMENT}{duplicate}"));
    assert!(
        message.contains("clients[1].identifier"),
        "the message is {message}"
    );
    assert!(
        message.contains("registered twice"),
        "the message is {message}"
    );
}

#[test]
fn a_duplicate_principal_identifier_or_name_is_refused() {
    let document = with_tables();
    let extra = format!(
        "{document}\n[[principals.accounts]]\nsubject = \"demo\"\nname = \"other\"\n\
         verifier = \"other.phc\"\n"
    );
    let message = refusal(&extra);
    assert!(
        message.contains("principals.accounts[1].subject"),
        "the message is {message}"
    );

    let extra = format!(
        "{document}\n[[principals.accounts]]\nsubject = \"other\"\nname = \"demo\"\n\
         verifier = \"other.phc\"\n"
    );
    let message = refusal(&extra);
    assert!(
        message.contains("principals.accounts[1].name"),
        "the message is {message}"
    );
}

#[test]
fn a_malformed_client_value_is_refused_by_name() {
    for (from, to, field) in [
        (
            "identifier = \"sample-app\"",
            "identifier = \"sample app\"",
            "clients[0].identifier",
        ),
        (
            "client_type = \"native\"",
            "client_type = \"device\"",
            "clients[0].client_type",
        ),
        (
            "redirect_uris = [\"http://127.0.0.1:5173/callback\"]",
            "redirect_uris = [\"https://client.example/cb#f\"]",
            "clients[0].redirect_uris",
        ),
        (
            "scopes = [\"example:read\"]",
            "scopes = ['read\\write']",
            "clients[0].scopes",
        ),
        (
            "audience = [\"https://api.example.test\"]",
            "audience = [\"not a uri\"]",
            "clients[0].audience",
        ),
    ] {
        let message = refusal(&with_tables().replace(from, to));
        assert!(message.contains(field), "the message is {message}");
    }
}

#[test]
fn a_web_client_cannot_register_a_cleartext_redirect() {
    let message =
        refusal(&with_tables().replace("client_type = \"native\"", "client_type = \"web\""));
    assert!(
        message.contains("clients[0].redirect_uris"),
        "the message is {message}"
    );
    assert!(message.contains("cleartext"), "the message is {message}");
}

#[test]
fn a_malformed_principal_value_is_refused_by_name() {
    for (from, to, field) in [
        (
            "subject = \"demo\"",
            "subject = \"de mo\"",
            "principals.accounts[0].subject",
        ),
        (
            "name = \"demo\"",
            "name = \"two words\"",
            "principals.accounts[0].name",
        ),
        (
            "verifier = \"fixtures/credentials/demo.phc\"",
            "verifier = \"\"",
            "principals.accounts[0].verifier",
        ),
    ] {
        let message = refusal(&with_tables().replace(from, to));
        assert!(message.contains(field), "the message is {message}");
    }
}

#[test]
fn a_table_that_must_be_an_array_of_tables_is_refused_by_name() {
    let document = format!("{DOCUMENT}\n[clients]\nidentifier = \"sample-app\"\n");
    let message = refusal(&document);
    assert!(message.contains("clients"), "the message is {message}");
    assert!(
        message.contains("array of tables"),
        "the message is {message}"
    );

    let document = format!("{DOCUMENT}\n[principals]\naccounts = \"none\"\n");
    let message = refusal(&document);
    assert!(
        message.contains("principals.accounts"),
        "the message is {message}"
    );
    assert!(
        message.contains("array of tables"),
        "the message is {message}"
    );
}

#[test]
fn an_empty_lists_of_clients_is_refused_by_the_reader_of_the_value() {
    let document = with_tables().replace("scopes = [\"example:read\"]", "scopes = []");
    let message = refusal(&document);
    assert!(
        message.contains("clients[0].scopes"),
        "the message is {message}"
    );
    assert!(
        message.contains("must not be empty"),
        "the message is {message}"
    );
}

/// Returns the document with an origin table appended.
fn with_cors(origins: &str) -> String {
    format!("{DOCUMENT}\n[cors]\norigins = [{origins}]\n")
}

#[test]
fn the_sample_configuration_registers_the_browser_origin() {
    let config = Config::load(&example()).expect("the committed example loads");
    let origins = config.cors().origins();
    assert_eq!(origins.len(), 1);
    assert_eq!(origins[0].as_str(), "http://127.0.0.1:5173");
}

#[test]
fn an_origin_table_is_parsed_into_canonical_origins() {
    let config = parse(&with_cors(
        "\"HTTPS://Client.Example:443\", \"http://127.0.0.1:5173\"",
    ))
    .expect("the document is valid");
    let origins = config.cors().origins();
    assert_eq!(origins.len(), 2);
    assert_eq!(origins[0].as_str(), "https://client.example");
    assert_eq!(origins[1].as_str(), "http://127.0.0.1:5173");
}

#[test]
fn a_document_without_an_origin_table_admits_no_origin() {
    let config = parse(DOCUMENT).expect("the document is valid");
    assert!(config.cors().origins().is_empty());
}

#[test]
fn an_unknown_origin_table_field_is_refused_by_name() {
    let document =
        format!("{DOCUMENT}\n[cors]\norigins = [\"https://client.example\"]\nmethod = \"*\"\n");
    let message = refusal(&document);
    assert!(message.contains("cors.method"), "the message is {message}");
    assert!(message.contains("not known"), "the message is {message}");
}

#[test]
fn an_origin_table_that_is_not_a_table_is_refused_by_name() {
    let message = refusal(&format!(
        "{DOCUMENT}\n[cors]\norigins = \"https://client.example\"\n"
    ));
    assert!(message.contains("cors.origins"), "the message is {message}");
    assert!(
        message.contains("array of strings"),
        "the message is {message}"
    );
}

#[test]
fn a_malformed_origin_is_refused_by_name() {
    for origin in [
        "\"client.example\"",
        "\"ftp://client.example\"",
        "\"https://client.example/callback\"",
        "\"https://client.example?next=1\"",
        "\"https://client.example:65536\"",
        "\"*\"",
    ] {
        let message = refusal(&with_cors(origin));
        assert!(
            message.contains("cors.origins"),
            "{origin}: the message is {message}"
        );
        assert!(
            message.contains("browser origin"),
            "{origin}: the message is {message}"
        );
    }
}

#[test]
fn a_duplicate_origin_is_refused() {
    let message = refusal(&with_cors(
        "\"https://client.example\", \"HTTPS://CLIENT.EXAMPLE:443\"",
    ));
    assert!(message.contains("cors.origins"), "the message is {message}");
    assert!(message.contains("twice"), "the message is {message}");
}

#[test]
fn an_empty_origin_list_is_refused() {
    let message = refusal(&with_cors(""));
    assert!(message.contains("cors.origins"), "the message is {message}");
    assert!(
        message.contains("must not be empty"),
        "the message is {message}"
    );
}

#[test]
fn passwords_table_parameterizes_argon2_dummy_cost_and_enforces_bounds() {
    let custom = format!(
        "{DOCUMENT}\n[passwords]\nargon2_memory_kib = 32768\nargon2_time_cost = 3\nargon2_parallelism = 2\n"
    );
    let parsed = Config::parse(Path::new("test.toml"), &custom).expect("valid passwords table");
    assert_eq!(parsed.policy().argon2_cost().memory_kib(), 32_768);
    assert_eq!(parsed.policy().argon2_cost().time_cost(), 3);
    assert_eq!(parsed.policy().argon2_cost().parallelism(), 2);

    let too_low = format!("{DOCUMENT}\n[passwords]\nargon2_memory_kib = 1024\n");
    let message = refusal(&too_low);
    assert!(
        message.contains("passwords.argon2_memory_kib"),
        "the message is {message}"
    );

    let unknown_field = format!("{DOCUMENT}\n[passwords]\nunknown = 1\n");
    let message = refusal(&unknown_field);
    assert!(
        message.contains("passwords.unknown"),
        "the message is {message}"
    );
}

#[test]
fn the_committed_passkey_example_parses_with_webauthn_policy() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/passkey.example.toml");
    let config = Config::load(&path).expect("config/passkey.example.toml must parse");

    assert_eq!(config.issuer().as_str(), "https://localhost:8080");
    let webauthn = config
        .webauthn()
        .expect("passkey.example.toml configures [webauthn]");
    assert_eq!(webauthn.rp_id(), "localhost");
    assert_eq!(webauthn.rp_name(), "Local IAM Example");
    assert_eq!(
        webauthn.allowed_origins(),
        &[String::from("https://localhost:8080")]
    );
    assert_eq!(config.endpoint_config().webauthn(), Some(webauthn));
}

#[test]
fn webauthn_table_refuses_ip_literals_non_https_origins_and_unknown_fields() {
    let ip_rp = format!(
        r#"{DOCUMENT}
[webauthn]
rp_id = "127.0.0.1"
rp_name = "Local IAM"
allowed_origins = ["https://localhost:8080"]
"#
    );
    let message = refusal(&ip_rp);
    assert!(
        message.contains("webauthn.rp_id"),
        "the message is {message}"
    );

    let ipv6_rp = format!(
        r#"{DOCUMENT}
[webauthn]
rp_id = "[::1]"
rp_name = "Local IAM"
allowed_origins = ["https://localhost:8080"]
"#
    );
    assert!(refusal(&ipv6_rp).contains("webauthn.rp_id"));

    for bad_origin in [
        "http://localhost:8080",
        "https://localhost:8080/",
        "https://localhost:8080/path",
        "https://127.0.0.1:8080",
        "https://other.example",
    ] {
        let doc = format!(
            r#"{DOCUMENT}
[webauthn]
rp_id = "localhost"
rp_name = "Local IAM"
allowed_origins = ["{bad_origin}"]
"#
        );
        let msg = refusal(&doc);
        assert!(
            msg.contains("webauthn.allowed_origins"),
            "{bad_origin}: {msg}"
        );
    }

    let unknown = format!(
        r#"{DOCUMENT}
[webauthn]
rp_id = "localhost"
rp_name = "Local IAM"
allowed_origins = ["https://localhost:8080"]
extra = true
"#
    );
    assert!(refusal(&unknown).contains("webauthn.extra"));
}

#[test]
fn admin_grpc_enabled_defaults_to_false_parses_booleans_and_refuses_invalid_values() {
    let default_doc = format!(
        r#"{DOCUMENT}
[admin]
listen = "127.0.0.1:8443"
token_verifier = "fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
"#
    );
    let default_cfg = parse(&default_doc).expect("admin table without grpc_enabled parses");
    assert!(
        !default_cfg
            .admin()
            .expect("admin table present")
            .grpc_enabled()
    );

    let enabled_doc = format!("{default_doc}grpc_enabled = true\n");
    let enabled_cfg = parse(&enabled_doc).expect("admin table with grpc_enabled = true parses");
    assert!(
        enabled_cfg
            .admin()
            .expect("admin table present")
            .grpc_enabled()
    );

    let disabled_doc = format!("{default_doc}grpc_enabled = false\n");
    let disabled_cfg = parse(&disabled_doc).expect("admin table with grpc_enabled = false parses");
    assert!(
        !disabled_cfg
            .admin()
            .expect("admin table present")
            .grpc_enabled()
    );

    let non_bool = format!("{default_doc}grpc_enabled = \"yes\"\n");
    let message = refusal(&non_bool);
    assert!(
        message.contains("admin.grpc_enabled"),
        "the message is {message}"
    );
    assert!(message.contains("boolean"), "the message is {message}");

    let unknown = format!("{default_doc}grpc_port = 9000\n");
    let message = refusal(&unknown);
    assert!(
        message.contains("admin.grpc_port"),
        "the message is {message}"
    );
    assert!(message.contains("not known"), "the message is {message}");
}
