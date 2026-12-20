//! The binary. It reads the configuration, loads the transport pair and the
//! signing key, binds the socket, and serves HTTP/2 over TLS until the process
//! receives a signal that asks it to stop.
//!
//! A startup failure writes one line to standard error and exits with status
//! one. A shutdown after a served request exits with status zero.

#![forbid(unsafe_code)]

use core::net::SocketAddr;
use core::time::Duration;
use std::env;
use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use carozo::{AuditEvent, AuditSink, AuditTrail, Issuer, KeyDirectory, Signer};
use persica_server::acme::{
    AcmeCryptoBox, AcmeManager, AcmeStorage, FileAcmeStorage, PostgresAcmeStorage,
};
use persica_server::admin_auth;
use persica_server::admin_control::{AdminReloadConfig, AdminTokenRing};
use persica_server::admin_service::AdminRoutes;
use persica_server::cli::{self, Invocation};
use persica_server::composition::{self, Adapters};
use persica_server::config::{AcmeStorageConfig, AdminConfig, Config, FilesTlsConfig, TlsConfig};
use persica_server::diagnostics;
use persica_server::keys::FileKeys;
use persica_server::metrics::Metrics;
use persica_server::mtls::{MtlsTrust, MtlsTrustSpec, read_file_fingerprints};
use persica_server::pages::BrandingAssets;
use persica_server::postgres::{PRUNE_INTERVAL, PostgresStore};
use persica_server::provisioning;
use persica_server::reconcile;
use persica_server::server::{AdminServer, MtlsServer, Server};
use persica_server::service::Routes;
use persica_server::telemetry::TelemetryExporter;
use persica_server::tls::{ALPN_NAME, Tls, VERSION_NAME};
use persica_server::tls_internal::InternalPki;
use tokio::sync::watch;

/// The value that a startup failure returns.
const FAILURE: ExitCode = ExitCode::FAILURE;

/// The value that a completed run returns.
const SUCCESS: ExitCode = ExitCode::SUCCESS;

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(error) = diagnostics::init() {
        eprintln!("persica: cannot start diagnostics: {error}");
        return FAILURE;
    }

    match run().await {
        Ok(()) => SUCCESS,
        Err(error) => {
            eprintln!("persica: {error}");
            FAILURE
        }
    }
}

/// Runs the process once.
///
/// # Error Conditions
///
/// Returns an error when the arguments are refused, when the configuration file
/// cannot be read or parsed, when the transport certificate or its key is
/// refused, when the configured signing key is refused, when the metadata
/// documents cannot be published, and when the address cannot be bound.
async fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
    let invocation = cli::parse(env::args_os().skip(1))?;
    invocation.write_banner();

    let path = match invocation {
        Invocation::Serve(path) => path,
        Invocation::Probe(probe) => return probe.run().await,
        Invocation::Migrate(path) => {
            let config = Config::load(&path)?;
            let Some(store_config) = config.store() else {
                return Err("migrate requires a [store] table in the configuration file".into());
            };
            let report = PostgresStore::migrate(store_config, config.issuer()).await?;
            tracing::info!(
                issuer = %report.issuer,
                schema_version = report.schema_version,
                newly_applied = report.newly_applied,
                total_migrations = report.total_migrations,
                "migrated"
            );
            return Ok(());
        }
        Invocation::Init(options) => {
            let summary = provisioning::run_init(&options)?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            return Ok(());
        }
        Invocation::Keygen(options) => {
            let summary = provisioning::run_keygen(&options)?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            return Ok(());
        }
        Invocation::HashPassword(options) => {
            let phc = provisioning::run_hash_password(&options, std::io::stdin().lock())?;
            if options.out.is_none() {
                println!("{phc}");
            }
            return Ok(());
        }
        Invocation::Reconcile(options) => {
            let summary = reconcile::run(&options).await?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            return Ok(());
        }
        Invocation::Help | Invocation::Version => return Ok(()),
    };

    let config = Config::load(&path)?;
    // The transport loads before anything binds, so a process that cannot
    // serve TLS never reaches the socket.
    let startup_now = composition::system_clock();
    let (tls, internal_pki) = match config.tls() {
        TlsConfig::Files(files) => (Tls::load_files_at(files, startup_now)?, None),
        TlsConfig::Internal(internal) => {
            let (pki, pair) = InternalPki::load_or_init(internal, config.issuer(), startup_now)?;
            let tls = Tls::from_pair(&pair, pki.leaf_key_path())?;
            (tls, Some(Arc::new(pki)))
        }
        TlsConfig::Acme(_) => (Tls::pending()?, None),
    };
    let ca_cert_display = internal_pki
        .as_ref()
        .map(|pki| pki.ca_cert_path().display().to_string());
    let admin_token = match config.admin() {
        Some(admin_cfg) => Some(admin_auth::load(admin_cfg)?),
        None => None,
    };
    let mtls_trust = match config.mtls() {
        Some(mtls_cfg) => Some(MtlsTrust::load(
            tls.clone(),
            MtlsTrustSpec::from_config(mtls_cfg),
        )?),
        None => None,
    };
    let file_keys = Arc::new(FileKeys::load_at(
        config.keys(),
        startup_now,
        config.longest_token_lifetime(),
    )?);
    let branding_cfg = config.branding().clone();
    let branding = tokio::task::spawn_blocking(move || BrandingAssets::load(&branding_cfg))
        .await
        .map_err(|error| format!("branding asset loading task failed: {error}"))??;
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    // The capabilities are built from the same configuration that the endpoint
    // pages describe, so a request reaches the clients and the principals that the
    // operator registered, and the credential check runs under the bounded pool
    // configured in `BlockingCredentialCheck` (ADR 0008).
    let adapters = Adapters::connect_from_config(&config, composition::system_clock).await?;
    if let Some(meta) = tls.metadata() {
        adapters
            .metrics()
            .set_tls_certificate_not_after(meta.not_after());
    }
    let reload_metrics = Arc::clone(adapters.metrics());
    let reload_audit = Arc::clone(adapters.audit());
    let admin_adapters = adapters.clone();
    let store_handle = adapters.store().cloned();
    let (telemetry_exporter, telemetry_handle) = match config.telemetry() {
        Some(telemetry_cfg) => {
            let (exporter, handle) =
                TelemetryExporter::start(telemetry_cfg, Arc::clone(&reload_metrics))?;
            (Some(exporter), Some(handle))
        }
        None => (None, None),
    };

    let acme_manager = match config.tls() {
        TlsConfig::Acme(acme_cfg) => {
            let storage: Arc<dyn AcmeStorage> = match (acme_cfg.storage(), store_handle.as_ref()) {
                (AcmeStorageConfig::PostgresMasterKey(key_path), Some(store)) => {
                    let crypto = Arc::new(AcmeCryptoBox::load_key_file(
                        key_path,
                        config.issuer().as_str(),
                    )?);
                    Arc::new(PostgresAcmeStorage::from_store(store, crypto))
                }
                (AcmeStorageConfig::LocalDir(dir), None) => Arc::new(FileAcmeStorage::open(dir)?),
                (AcmeStorageConfig::PostgresMasterKey(_), None)
                | (AcmeStorageConfig::LocalDir(_), Some(_)) => {
                    unreachable!("Config::parse binds ACME storage mode to [store] presence")
                }
            };
            Some(
                AcmeManager::new(
                    acme_cfg.clone(),
                    config.issuer(),
                    storage,
                    tls.clone(),
                    Arc::clone(&reload_metrics),
                )
                .await?,
            )
        }
        TlsConfig::Files(_) | TlsConfig::Internal(_) => None,
    };
    if let Some(store) = store_handle.as_ref() {
        store
            .sync_signing_keys(
                file_keys.active_signing_key().key_id(),
                &file_keys.public_key_set(),
                composition::system_clock(),
                config.longest_token_lifetime(),
            )
            .await?;
    }
    let store_mode = if store_handle.is_some() {
        "postgres"
    } else {
        "memory"
    };
    let mut routes = Routes::new(&config, directory, signer, adapters)
        .await?
        .with_branding(branding);
    if let Some(exporter) = telemetry_exporter.as_ref() {
        routes = routes.with_telemetry(exporter.clone());
    }

    let admin_tls = tls.clone();
    let reload_tls = tls.clone();
    let mut server = Server::bind(&config, tls, routes).await?;
    if let Some(manager) = acme_manager.as_ref() {
        server = server.with_acme_responder(manager.responder());
    }
    let address = server.local_addr();
    let reload_routes = server.routes();
    let mtls_server = match (config.mtls(), mtls_trust.as_ref()) {
        (Some(mtls_cfg), Some(trust)) => Some(
            MtlsServer::bind_with_cap(
                mtls_cfg.listen(),
                trust.clone(),
                Arc::clone(&reload_routes),
                mtls_cfg.max_connections(),
            )
            .await?,
        ),
        _ => None,
    };
    let mtls_address = mtls_server.as_ref().map(MtlsServer::local_addr);
    let (admin_server, admin_token_ring, admin_reload_config) = match (config.admin(), admin_token)
    {
        (Some(admin_cfg), Some(token_hash)) => {
            let mut admin_routes = AdminRoutes::new(
                token_hash,
                admin_adapters,
                Arc::clone(&reload_routes),
                Arc::clone(&file_keys),
                admin_tls.clone(),
                &config,
            );
            if let Some(pki) = internal_pki.as_ref() {
                admin_routes = admin_routes.with_internal_pki(Arc::clone(pki));
            }
            if let Some(trust) = mtls_trust.as_ref() {
                admin_routes = admin_routes.with_mtls_trust(trust.clone());
            }
            if let Some(exporter) = telemetry_exporter.as_ref() {
                admin_routes = admin_routes.with_telemetry(exporter.clone());
            }
            let token_ring = admin_routes.token_ring();
            let reload_config = admin_routes.control().reload_config();
            (
                Some(
                    AdminServer::bind_with_cap(
                        admin_cfg.listen(),
                        admin_tls,
                        admin_routes,
                        config.max_connections(),
                    )
                    .await?,
                ),
                Some(token_ring),
                Some(reload_config),
            )
        }
        _ => (None, None, None),
    };
    let admin_address = admin_server.as_ref().map(AdminServer::local_addr);

    // Spawn the background pruner only after both listeners bind cleanly so a
    // bind failure never leaves an unstopped background task behind.
    let (stop_pruner, pruner_handle) = match store_handle.as_ref() {
        Some(store) => {
            let (tx, mut rx) = watch::channel(false);
            let store = Arc::clone(store);
            let task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(PRUNE_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // Consume the immediate first tick so startup does not add
                // unnecessary write load before the first interval elapses.
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = rx.changed() => break,
                        _ = ticker.tick() => {
                            let now = composition::system_clock();
                            match store.prune_expired(now).await {
                                Ok(report) => {
                                    if report.total() > 0 {
                                        tracing::debug!(
                                            total = report.total(),
                                            parked_requests = report.parked_requests,
                                            sessions = report.sessions,
                                            attempt_windows = report.attempt_windows,
                                            expired_access_tokens = report.expired_access_tokens,
                                            expired_non_interactive_grants =
                                                report.expired_non_interactive_grants,
                                            auth_challenges = report.auth_challenges,
                                            par_requests = report.par_requests,
                                            replay_jtis = report.replay_jtis,
                                            acme_challenges = report.acme_challenges,
                                            "pruned expired ephemeral rows"
                                        );
                                    }
                                }
                                Err(_) => {
                                    tracing::warn!("ephemeral store pruning pass failed");
                                }
                            }
                        }
                    }
                }
            });
            (Some(tx), Some(task))
        }
        None => (None, None),
    };
    let (stop_tls_manager, tls_manager_handle) = if let Some(manager) = acme_manager {
        let (tx, handle) = manager.spawn();
        (Some(tx), Some(handle))
    } else {
        spawn_tls_manager(
            config.tls(),
            reload_tls.clone(),
            internal_pki.clone(),
            Arc::clone(&reload_metrics),
        )
    };
    let (stop_mtls_manager, mtls_manager_handle) = match (config.mtls(), mtls_trust.as_ref()) {
        (Some(mtls_cfg), Some(trust)) => spawn_mtls_trust_manager(
            mtls_cfg.reload_interval(),
            trust.clone(),
            Arc::clone(&reload_audit),
            Arc::clone(&reload_metrics),
        ),
        _ => (None, None),
    };
    let started_mtls = match (config.mtls(), mtls_trust) {
        (Some(mtls_cfg), Some(trust)) => Some(StartedMtls {
            listen: mtls_cfg.listen(),
            public_url: mtls_cfg.public_url().clone(),
            max_connections: mtls_cfg.max_connections(),
            reload_interval: mtls_cfg.reload_interval(),
            trust,
        }),
        _ => None,
    };
    let (stop_reloader, reloader_handle) = spawn_sighup_reloader(
        path.clone(),
        file_keys,
        reload_routes,
        reload_tls,
        config.tls().mode_name(),
        internal_pki,
        admin_token_ring,
        admin_reload_config,
        started_mtls,
        reload_audit,
        reload_metrics,
    );
    let mtls_address_display = mtls_address.map(|addr| addr.to_string());
    if let Some(admin_addr) = admin_address {
        let admin_grpc = config.admin().is_some_and(AdminConfig::grpc_enabled);
        tracing::info!(
            %address,
            admin_address = %admin_addr,
            admin_grpc,
            mtls_address = mtls_address_display.as_deref().unwrap_or(""),
            issuer = %config.issuer(),
            key = %config.keys().active(),
            clients = config.clients().len(),
            accounts = config.principals().accounts().len(),
            store = store_mode,
            alpn = ALPN_NAME,
            tls = VERSION_NAME,
            tls_mode = config.tls().mode_name(),
            ca_certificate = ca_cert_display.as_deref().unwrap_or(""),
            "listening"
        );
    } else {
        tracing::info!(
            %address,
            mtls_address = mtls_address_display.as_deref().unwrap_or(""),
            issuer = %config.issuer(),
            key = %config.keys().active(),
            clients = config.clients().len(),
            accounts = config.principals().accounts().len(),
            store = store_mode,
            alpn = ALPN_NAME,
            tls = VERSION_NAME,
            tls_mode = config.tls().mode_name(),
            ca_certificate = ca_cert_display.as_deref().unwrap_or(""),
            "listening"
        );
    }

    if admin_server.is_some() || mtls_server.is_some() {
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut public_stop = stop_rx.clone();
        let mut mtls_stop = stop_rx.clone();
        let mut admin_stop = stop_rx;
        let signal_task = tokio::spawn(async move {
            shutdown().await;
            let _ = stop_tx.send(true);
        });
        tokio::join!(
            server.run(async move {
                let _ = public_stop.changed().await;
            }),
            async {
                if let Some(mtls_server) = mtls_server {
                    mtls_server
                        .run(async move {
                            let _ = mtls_stop.changed().await;
                        })
                        .await;
                }
            },
            async {
                if let Some(admin_server) = admin_server {
                    admin_server
                        .run(async move {
                            let _ = admin_stop.changed().await;
                        })
                        .await;
                }
            },
        );
        let _ = signal_task.await;
    } else {
        server.run(shutdown()).await;
    }
    if let Some(tx) = stop_tls_manager {
        let _ = tx.send(true);
    }
    if let Some(task) = tls_manager_handle {
        let _ = task.await;
    }
    if let Some(tx) = stop_mtls_manager {
        let _ = tx.send(true);
    }
    if let Some(task) = mtls_manager_handle {
        let _ = task.await;
    }
    if let Some(tx) = stop_reloader {
        let _ = tx.send(true);
    }
    if let Some(task) = reloader_handle {
        let _ = task.await;
    }
    if let Some(tx) = stop_pruner {
        let _ = tx.send(true);
    }
    if let Some(task) = pruner_handle {
        let _ = task.await;
    }
    if let Some(handle) = telemetry_handle {
        handle.shutdown().await;
    }
    if let Some(store) = store_handle {
        store.close().await;
    }
    tracing::info!(%address, "stopped");
    Ok(())
}

/// Spawns the supervised automatic TLS lifecycle task when configured:
/// - In `files` mode with `reload_interval_seconds`, polls certificate and key
///   file modification times and reloads atomically when either changes.
/// - In `internal` mode, renews the short-lived leaf certificate before two
///   thirds of its lifetime elapses.
fn spawn_tls_manager(
    tls_config: &TlsConfig,
    tls: Tls,
    internal_pki: Option<Arc<InternalPki>>,
    metrics: Arc<Metrics>,
) -> (
    Option<watch::Sender<bool>>,
    Option<tokio::task::JoinHandle<()>>,
) {
    match tls_config {
        TlsConfig::Files(files) => {
            let Some(interval) = files.reload_interval() else {
                return (None, None);
            };
            let files_cfg = files.clone();
            let (tx, mut rx) = watch::channel(false);
            let task = tokio::spawn(async move {
                let initial_cfg = files_cfg.clone();
                let mut last_mtimes =
                    tokio::task::spawn_blocking(move || read_tls_file_mtimes(&initial_cfg))
                        .await
                        .unwrap_or((None, None));
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = rx.changed() => break,
                        _ = ticker.tick() => {
                            let cfg_check = files_cfg.clone();
                            let current = match tokio::task::spawn_blocking(move || read_tls_file_mtimes(&cfg_check)).await {
                                Ok(pair) => pair,
                                Err(_) => continue,
                            };
                            if current == last_mtimes {
                                continue;
                            }
                            let now = composition::system_clock();
                            let tls_for_reload = tls.clone();
                            let cfg_for_reload = files_cfg.clone();
                            match tokio::task::spawn_blocking(move || {
                                tls_for_reload.reload_files_at(&cfg_for_reload, now)
                            })
                            .await
                            {
                                Ok(Ok(meta)) => {
                                    last_mtimes = current;
                                    metrics.record_tls_reload(meta.not_after());
                                    tracing::info!(
                                        trigger = "mtime",
                                        fingerprint = %meta.fingerprint_sha256(),
                                        not_after_ms = meta.not_after().as_millis(),
                                        "reloaded transport certificate"
                                    );
                                }
                                Ok(Err(error)) => {
                                    tracing::warn!(
                                        trigger = "mtime",
                                        %error,
                                        "transport certificate reload refused; keeping previous certificate"
                                    );
                                }
                                Err(error) => {
                                    tracing::warn!(
                                        trigger = "mtime",
                                        %error,
                                        "transport certificate reload task failed; keeping previous certificate"
                                    );
                                }
                            }
                        }
                    }
                }
            });
            (Some(tx), Some(task))
        }
        TlsConfig::Internal(_) => {
            let Some(pki) = internal_pki else {
                return (None, None);
            };
            let (tx, mut rx) = watch::channel(false);
            let task = tokio::spawn(async move {
                loop {
                    let now = composition::system_clock();
                    let Some(meta) = tls.metadata() else {
                        break;
                    };
                    let not_after = meta.not_after();
                    let delay = pki.next_check_delay(not_after, now);
                    tokio::select! {
                        biased;
                        _ = rx.changed() => break,
                        _ = tokio::time::sleep(delay) => {
                            let check_now = composition::system_clock();
                            let Some(current_meta) = tls.metadata() else {
                                break;
                            };
                            if !pki.needs_renewal(current_meta.not_after(), check_now) {
                                continue;
                            }
                            let pki_for_rotate = Arc::clone(&pki);
                            let tls_for_install = tls.clone();
                            match tokio::task::spawn_blocking(move || {
                                let pair = pki_for_rotate.rotate_leaf(check_now)?;
                                tls_for_install
                                    .install_pair(&pair, pki_for_rotate.leaf_key_path())
                                    .map_err(|error| error.to_string())
                                    .map_err(persica_server::tls_internal::InternalTlsError::Build)
                            })
                            .await
                            {
                                Ok(Ok(meta)) => {
                                    metrics.record_tls_reload(meta.not_after());
                                    tracing::info!(
                                        trigger = "internal",
                                        fingerprint = %meta.fingerprint_sha256(),
                                        not_after_ms = meta.not_after().as_millis(),
                                        "renewed internal transport certificate"
                                    );
                                }
                                Ok(Err(error)) => {
                                    tracing::warn!(
                                        trigger = "internal",
                                        %error,
                                        "internal transport certificate renewal failed; keeping previous certificate"
                                    );
                                }
                                Err(error) => {
                                    tracing::warn!(
                                        trigger = "internal",
                                        %error,
                                        "internal transport certificate renewal task failed; keeping previous certificate"
                                    );
                                }
                            }
                        }
                    }
                }
            });
            (Some(tx), Some(task))
        }
        TlsConfig::Acme(_) => (None, None),
    }
}

/// Reads the current `(certificate_mtime, key_mtime)` pair for mtime change
/// detection.
fn read_tls_file_mtimes(
    files: &FilesTlsConfig,
) -> (Option<std::time::SystemTime>, Option<std::time::SystemTime>) {
    let cert = std::fs::metadata(files.certificate())
        .and_then(|meta| meta.modified())
        .ok();
    let key = std::fs::metadata(files.key())
        .and_then(|meta| meta.modified())
        .ok();
    (cert, key)
}

/// Startup `[mtls]` listener settings paired with the live [`MtlsTrust`] handle
/// so `SIGHUP` can detect restart-only changes while reloading trust bundles.
struct StartedMtls {
    listen: SocketAddr,
    public_url: Issuer,
    max_connections: usize,
    reload_interval: Option<std::time::Duration>,
    trust: MtlsTrust,
}

/// Spawns the supervised automatic mutual TLS trust-bundle poller when
/// `[mtls].reload_interval_seconds` is configured.
fn spawn_mtls_trust_manager(
    reload_interval: Option<Duration>,
    trust: MtlsTrust,
    audit: Arc<dyn AuditSink>,
    metrics: Arc<Metrics>,
) -> (
    Option<watch::Sender<bool>>,
    Option<tokio::task::JoinHandle<()>>,
) {
    let Some(interval) = reload_interval else {
        return (None, None);
    };
    let (tx, mut rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = rx.changed() => break,
                _ = ticker.tick() => {
                    let last_loaded = trust.last_loaded_fingerprints();
                    let paths: Vec<PathBuf> = last_loaded.keys().cloned().collect();
                    let current = match tokio::task::spawn_blocking(move || read_file_fingerprints(&paths)).await {
                        Ok(fingerprints) => fingerprints,
                        Err(_) => continue,
                    };
                    if current == last_loaded {
                        continue;
                    }
                    let trust_for_reload = trust.clone();
                    match tokio::task::spawn_blocking(move || trust_for_reload.reload()).await {
                        Ok(Ok(summary)) => {
                            metrics.record_mtls_trust_reload();
                            let now = composition::system_clock();
                            let mut trail = AuditTrail::empty();
                            trail.push(AuditEvent::mtls_trust_bundles_reloaded());
                            diagnostics::persist_audit(audit.as_ref(), now, trail).await;
                            tracing::info!(
                                trigger = "mtime",
                                general_ca_certs = summary.general_ca_certs,
                                spiffe_ca_certs = summary.spiffe_ca_certs,
                                spiffe_trust_domains = summary.spiffe_trust_domains,
                                allow_self_signed = summary.allow_self_signed,
                                "reloaded mutual TLS trust bundles"
                            );
                        }
                        Ok(Err(error)) => {
                            metrics.record_mtls_trust_reload_error();
                            tracing::warn!(
                                trigger = "mtime",
                                %error,
                                "mutual TLS trust bundle reload refused; keeping previous trust bundles"
                            );
                        }
                        Err(error) => {
                            metrics.record_mtls_trust_reload_error();
                            tracing::warn!(
                                trigger = "mtime",
                                %error,
                                "mutual TLS trust bundle reload task failed; keeping previous trust bundles"
                            );
                        }
                    }
                }
            }
        }
    });
    (Some(tx), Some(task))
}

/// Spawns a supervised Unix `SIGHUP` handler that re-reads `[keys]`, `[tls]`,
/// `[admin]`, and `[mtls]` from `config_path` and atomically reloads the live
/// signing key ring, published metadata, TLS 1.3 transport certificate,
/// administrative Bearer token verifier, and mutual TLS trust bundles without
/// dropping active connections.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn spawn_sighup_reloader(
    config_path: std::path::PathBuf,
    file_keys: Arc<FileKeys>,
    routes: Arc<Routes>,
    tls: Tls,
    started_tls_mode: &'static str,
    internal_pki: Option<Arc<InternalPki>>,
    admin_token_ring: Option<AdminTokenRing>,
    admin_reload_config: Option<AdminReloadConfig>,
    started_mtls: Option<StartedMtls>,
    audit: Arc<dyn AuditSink>,
    metrics: Arc<Metrics>,
) -> (
    Option<watch::Sender<bool>>,
    Option<tokio::task::JoinHandle<()>>,
) {
    let (tx, mut rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            Ok(signal) => signal,
            Err(error) => {
                tracing::error!(%error, "the hangup signal cannot be awaited");
                return;
            }
        };
        loop {
            tokio::select! {
                biased;
                _ = rx.changed() => break,
                received = sighup.recv() => {
                    if received.is_none() {
                        break;
                    }
                    let path_for_load = config_path.clone();
                    let reloaded =
                        match tokio::task::spawn_blocking(move || Config::load(&path_for_load))
                            .await
                        {
                            Ok(Ok(cfg)) => cfg,
                            Ok(Err(error)) => {
                                tracing::warn!(
                                    %error,
                                    "configuration reload failed on SIGHUP; keeping previous keys and certificate"
                                );
                                continue;
                            }
                            Err(error) => {
                                tracing::warn!(
                                    %error,
                                    "configuration reload task failed on SIGHUP; keeping previous keys and certificate"
                                );
                                continue;
                            }
                        };
                    let now = composition::system_clock();
                    match routes
                        .reload_keys(
                            &file_keys,
                            reloaded.keys(),
                            now,
                            reloaded.longest_token_lifetime(),
                        )
                        .await
                    {
                        Ok(active) => {
                            if let Some(cfg) = admin_reload_config.as_ref() {
                                cfg.update_keys(
                                    reloaded.keys().directory().to_path_buf(),
                                    reloaded.keys().accept_fixture_key(),
                                    reloaded.longest_token_lifetime(),
                                );
                            }
                            tracing::info!(
                                kid = %active.key_id(),
                                alg = active.algorithm().name(),
                                "reloaded signing keys"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(
                                %error,
                                "signing key reload refused on SIGHUP; keeping previous key ring"
                            );
                        }
                    }
                    let tls_for_reload = tls.clone();
                    let tls_config = reloaded.tls().clone();
                    let pki_for_reload = internal_pki.clone();
                    match tokio::task::spawn_blocking(move || match (&tls_config, started_tls_mode, pki_for_reload) {
                        (TlsConfig::Files(files), "files", _) => tls_for_reload
                            .reload_files_at(files, now)
                            .map_err(|e| e.to_string()),
                        (TlsConfig::Files(_), _, _) => Err(format!(
                            "cannot switch TLS mode from {started_tls_mode} to files on SIGHUP without restart"
                        )),
                        (TlsConfig::Internal(_), "internal", Some(pki)) => {
                            let pair = pki.rotate_leaf(now).map_err(|e| e.to_string())?;
                            tls_for_reload
                                .install_pair(&pair, pki.leaf_key_path())
                                .map_err(|e| e.to_string())
                        }
                        (TlsConfig::Internal(_), _, _) => Err(format!(
                            "cannot switch TLS mode from {started_tls_mode} to internal on SIGHUP without restart"
                        )),
                        (TlsConfig::Acme(_), _, _) => {
                            Err("ACME-managed TLS certificates renew automatically and ignore SIGHUP file reloads".to_owned())
                        }
                    })
                    .await
                    {
                        Ok(Ok(meta)) => {
                            if let Some(cfg) = admin_reload_config.as_ref()
                                && let TlsConfig::Files(files) = reloaded.tls()
                            {
                                cfg.update_tls_files(files.clone());
                            }
                            metrics.record_tls_reload(meta.not_after());
                            tracing::info!(
                                fingerprint = %meta.fingerprint_sha256(),
                                not_after_ms = meta.not_after().as_millis(),
                                "reloaded transport certificate"
                            );
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(
                                %error,
                                "transport certificate reload refused on SIGHUP; keeping previous certificate"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(
                                %error,
                                "transport certificate reload task failed on SIGHUP; keeping previous certificate"
                            );
                        }
                    }
                    if let Some(ring) = admin_token_ring.as_ref()
                        && let Err(error) = ring
                            .reload_from_config(reloaded.admin().cloned(), audit.as_ref(), now)
                            .await
                    {
                        tracing::warn!(
                            %error,
                            "administrative token verifier reload refused on SIGHUP; keeping previous verifier"
                        );
                    }
                    match (started_mtls.as_ref(), reloaded.mtls()) {
                        (Some(started), Some(mtls_cfg)) => {
                            if mtls_cfg.listen() != started.listen
                                || mtls_cfg.public_url() != &started.public_url
                                || mtls_cfg.max_connections() != started.max_connections
                                || mtls_cfg.reload_interval() != started.reload_interval
                            {
                                tracing::warn!(
                                    trigger = "sighup",
                                    "restart-only [mtls] settings changed on SIGHUP; keeping startup listener and polling settings until restart"
                                );
                            }
                            let trust_for_reload = started.trust.clone();
                            let next_spec = MtlsTrustSpec::from_config(mtls_cfg);
                            match tokio::task::spawn_blocking(move || {
                                trust_for_reload.reload_with_spec(next_spec)
                            })
                            .await
                            {
                                Ok(Ok(summary)) => {
                                    metrics.record_mtls_trust_reload();
                                    let mut trail = AuditTrail::empty();
                                    trail.push(AuditEvent::mtls_trust_bundles_reloaded());
                                    diagnostics::persist_audit(audit.as_ref(), now, trail).await;
                                    tracing::info!(
                                        trigger = "sighup",
                                        general_ca_certs = summary.general_ca_certs,
                                        spiffe_ca_certs = summary.spiffe_ca_certs,
                                        spiffe_trust_domains = summary.spiffe_trust_domains,
                                        allow_self_signed = summary.allow_self_signed,
                                        "reloaded mutual TLS trust bundles"
                                    );
                                }
                                Ok(Err(error)) => {
                                    metrics.record_mtls_trust_reload_error();
                                    tracing::warn!(
                                        trigger = "sighup",
                                        %error,
                                        "mutual TLS trust bundle reload refused on SIGHUP; keeping previous trust bundles"
                                    );
                                }
                                Err(error) => {
                                    metrics.record_mtls_trust_reload_error();
                                    tracing::warn!(
                                        trigger = "sighup",
                                        %error,
                                        "mutual TLS trust bundle reload task failed on SIGHUP; keeping previous trust bundles"
                                    );
                                }
                            }
                        }
                        (Some(_), None) => {
                            metrics.record_mtls_trust_reload_error();
                            tracing::warn!(
                                trigger = "sighup",
                                "cannot remove [mtls] on SIGHUP without restart; keeping previous trust bundles"
                            );
                        }
                        (None, Some(_)) => {
                            tracing::warn!(
                                trigger = "sighup",
                                "[mtls] was added to configuration on SIGHUP; restart required to bind the mutual TLS listener"
                            );
                        }
                        (None, None) => {}
                    }
                }
            }
        }
    });
    (Some(tx), Some(task))
}

/// No-op reloader on non-Unix platforms that do not expose `SIGHUP`.
#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
fn spawn_sighup_reloader(
    _config_path: std::path::PathBuf,
    _file_keys: Arc<FileKeys>,
    _routes: Arc<Routes>,
    _tls: Tls,
    _started_tls_mode: &'static str,
    _internal_pki: Option<Arc<InternalPki>>,
    _admin_token_ring: Option<AdminTokenRing>,
    _admin_reload_config: Option<AdminReloadConfig>,
    _started_mtls: Option<StartedMtls>,
    _audit: Arc<dyn AuditSink>,
    _metrics: Arc<Metrics>,
) -> (
    Option<watch::Sender<bool>>,
    Option<tokio::task::JoinHandle<()>>,
) {
    (None, None)
}

/// Resolves when the process receives a signal that asks it to stop.
///
/// A container runtime and a service manager send the terminate signal, and an
/// interactive shell sends the interrupt signal, so both are handled wherever
/// the platform provides them. A platform that has no Unix signal module
/// handles the interrupt signal only.
///
/// A signal handler that cannot be installed leaves the process unable to shut
/// down on request, so the failure is recorded and the future never resolves
/// rather than stopping a server that the operator did not ask to stop.
async fn shutdown() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => interrupted(result).await,
                    _ = terminate.recv() => {
                        tracing::info!("the terminate signal was received");
                    }
                }
                return;
            }
            Err(error) => tracing::error!(%error, "the terminate signal cannot be awaited"),
        }
    }

    interrupted(tokio::signal::ctrl_c().await).await;
}

/// Records the outcome of awaiting the interrupt signal.
///
/// A failure leaves the process without a way to stop on request, so the future
/// never resolves and the operator has to send a signal that ends the process.
async fn interrupted(result: std::io::Result<()>) {
    match result {
        Ok(()) => tracing::info!("the interrupt signal was received"),
        Err(error) => {
            tracing::error!(%error, "the interrupt signal cannot be awaited");
            core::future::pending::<()>().await;
        }
    }
}
