//! The command line of the binary.
//!
//! The surface supports `serve` (the default verb when omitted), `migrate`, `probe`, `reconcile`,
//! offline local provisioning commands (`init`, `keygen`, and
//! `hash-password`), `--config <path>`, `--help`, and `--version`. It exists
//! as a library function so that tests drive the argument scanner without
//! spawning a process.

use core::fmt;
use core::net::SocketAddr;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use carozo::{Issuer, KeyId};
use carozo_crypto::Argon2Params;

use crate::provisioning::{
    DEFAULT_INIT_LISTEN, HashPasswordOptions, InitOptions, InitStoreMode, InitTlsMode,
    KeyAlgorithm, KeygenKind, KeygenOptions,
};
use crate::reconcile::{ReconcileOptions, validate_admin_url};

mod probe;
pub use probe::Probe;

/// The subcommand that serves requests.
const SERVE_COMMAND: &str = "serve";

/// The subcommand that applies database migrations.
const MIGRATE_COMMAND: &str = "migrate";

/// The offline subcommand that scaffolds a non-fixture deployment directory.
const INIT_COMMAND: &str = "init";

/// The offline subcommand that generates a single signing key, DPoP secret, or
/// token verifier.
const KEYGEN_COMMAND: &str = "keygen";

/// The offline subcommand that reads a password from standard input and emits
/// an Argon2id PHC verifier.
const HASH_PASSWORD_COMMAND: &str = "hash-password";

/// The client-only subcommand that reconciles declarative clients and
/// principals over `/admin/v1/*`.
const RECONCILE_COMMAND: &str = "reconcile";

/// The option that names the configuration file.
const CONFIG_OPTION: &str = "--config";

/// The option that asks for the usage message.
const HELP_OPTION: &str = "--help";

/// The option that asks for the version.
const VERSION_OPTION: &str = "--version";

/// The prefix that carries a configuration path in the same argument.
const CONFIG_PREFIX: &str = "--config=";

/// One line that states the accepted top-level arguments.
const USAGE: &str = "persica [serve | migrate] --config <path> | persica <init | keygen | hash-password | reconcile | probe> [options]";

/// What the arguments ask the process to do.
///
/// # Security invariant
///
/// The variants are a closed set, so an argument that the process does not
/// recognize cannot become a silent directive. A configuration or output path
/// reaches the loader as a [`PathBuf`] and never as a string that a shell
/// reinterprets. Plaintext passwords are never accepted on the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    /// Read the configuration at this path and serve.
    Serve(PathBuf),
    /// Read the configuration at this path, apply database migrations, and exit.
    Migrate(PathBuf),
    /// Offline scaffold of a non-fixture deployment directory.
    Init(InitOptions),
    /// Offline generation of one mode-`0600` key, DPoP secret, or token verifier.
    Keygen(KeygenOptions),
    /// Offline Argon2id PHC hashing of a password read from standard input.
    HashPassword(HashPasswordOptions),
    /// Client-only declarative reconciliation against `/admin/v1/*`.
    Reconcile(ReconcileOptions),
    /// Check a local health endpoint over authenticated TLS and HTTP/2.
    Probe(Probe),
    /// Write the usage message and exit with a success status.
    Help,
    /// Write the version and exit with a success status.
    Version,
}

impl Invocation {
    /// Writes what this invocation asks for to standard output.
    ///
    /// Runtime and provisioning invocations write nothing here, because they
    /// emit their own structured output once their action completes.
    ///
    /// # Security invariant
    ///
    /// The written text is a fixed message, so a usage or version request
    /// cannot disclose a configuration value or an environment value.
    pub fn write_banner(&self) {
        match self {
            Invocation::Serve(_)
            | Invocation::Migrate(_)
            | Invocation::Init(_)
            | Invocation::Keygen(_)
            | Invocation::HashPassword(_)
            | Invocation::Reconcile(_)
            | Invocation::Probe(_) => {}
            Invocation::Help => {
                println!("persica {}", env!("CARGO_PKG_VERSION"));
                println!("Usage: {USAGE}");
                println!("Commands:");
                println!("  serve            start the server (default when omitted)");
                println!("  migrate          apply embedded PostgreSQL migrations and exit");
                println!(
                    "  probe            check /healthz or /readyz on 127.0.0.1 over TLS and HTTP/2"
                );
                println!(
                    "                   --url https://<name>:<port>/<path> --ca-bundle <path>"
                );
                println!("  init             scaffold a non-fixture deployment directory offline");
                println!(
                    "  keygen           generate a mode-0600 signing key, DPoP key, or token verifier"
                );
                println!(
                    "  hash-password    read a password from stdin and emit an Argon2id PHC verifier"
                );
                println!(
                    "  reconcile        apply desired issuers, clients, and principals via /admin/v1/*"
                );
                println!("Options:");
                println!(
                    "  --config <path>  read the configuration file at <path> (serve, migrate)"
                );
                println!(
                    "  --prune          delete unlisted entries in declared collections after all updates succeed (reconcile)"
                );
                println!(
                    "                   omitted collections stay unchanged, empty lists clear a collection"
                );
                println!("  --help           write this message and exit");
                println!("  --version        write the version and exit");
            }
            Invocation::Version => println!("persica {}", env!("CARGO_PKG_VERSION")),
        }
    }
}

/// The command verb selected on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    /// Start the server.
    Serve,
    /// Run database migrations.
    Migrate,
}

/// Parses the arguments that follow the program name.
///
/// # Security invariant
///
/// The scanner is a linear pass over the arguments, it accepts a closed set of
/// commands and options, and it refuses everything else. Duplicate options or
/// conflicting flags are refused rather than resolved by precedence, so the
/// process cannot read a file or run a mode that the operator did not intend.
///
/// # Error Conditions
///
/// Returns [`CliError`] when an argument is not recognized, when an option
/// carries no value or an invalid value, when an option is given more than
/// once, when a required option is missing, or when two options conflict.
///
/// ```
/// # use std::ffi::OsString;
/// # use std::path::PathBuf;
/// # use persica_server::cli::{Invocation, parse};
/// let arguments = [OsString::from("--config"), OsString::from("config/example.toml")];
/// assert_eq!(
///     parse(arguments),
///     Ok(Invocation::Serve(PathBuf::from("config/example.toml")))
/// );
/// let migrate = [
///     OsString::from("migrate"),
///     OsString::from("--config"),
///     OsString::from("config/postgres.example.toml"),
/// ];
/// assert_eq!(
///     parse(migrate),
///     Ok(Invocation::Migrate(PathBuf::from("config/postgres.example.toml")))
/// );
/// assert!(parse([OsString::from("--port")]).is_err());
/// ```
pub fn parse<I>(arguments: I) -> Result<Invocation, CliError>
where
    I: IntoIterator<Item = OsString>,
{
    let mut arguments = arguments.into_iter().peekable();
    if let Some(first) = arguments.peek() {
        if first == OsStr::new("probe") {
            let _ = arguments.next();
            return probe::parse(arguments);
        }
        if first == OsStr::new(INIT_COMMAND) {
            let _ = arguments.next();
            return parse_init(arguments);
        }
        if first == OsStr::new(KEYGEN_COMMAND) {
            let _ = arguments.next();
            return parse_keygen(arguments);
        }
        if first == OsStr::new(HASH_PASSWORD_COMMAND) {
            let _ = arguments.next();
            return parse_hash_password(arguments);
        }
        if first == OsStr::new(RECONCILE_COMMAND) {
            let _ = arguments.next();
            return parse_reconcile(arguments);
        }
    }

    let mut command: Option<Command> = None;
    let mut config: Option<PathBuf> = None;

    while let Some(argument) = arguments.next() {
        if argument == OsStr::new(HELP_OPTION) {
            return Ok(Invocation::Help);
        }
        if argument == OsStr::new(VERSION_OPTION) {
            return Ok(Invocation::Version);
        }

        if argument == OsStr::new(SERVE_COMMAND) {
            if command.replace(Command::Serve).is_some() {
                return Err(CliError::Unknown(argument));
            }
            continue;
        }
        if argument == OsStr::new(MIGRATE_COMMAND) {
            if command.replace(Command::Migrate).is_some() {
                return Err(CliError::Unknown(argument));
            }
            continue;
        }

        let value = if argument == OsStr::new(CONFIG_OPTION) {
            arguments.next().ok_or(CliError::MissingValue)?
        } else {
            let joined = argument
                .to_str()
                .and_then(|text| text.strip_prefix(CONFIG_PREFIX));
            match joined {
                Some(path) if !path.is_empty() => OsString::from(path),
                Some(_) => return Err(CliError::MissingValue),
                None => return Err(CliError::Unknown(argument)),
            }
        };

        if config.replace(PathBuf::from(value)).is_some() {
            return Err(CliError::Duplicate);
        }
    }

    let path = config.ok_or(CliError::MissingConfig)?;
    match command.unwrap_or(Command::Serve) {
        Command::Serve => Ok(Invocation::Serve(path)),
        Command::Migrate => Ok(Invocation::Migrate(path)),
    }
}

fn parse_init<I>(mut arguments: I) -> Result<Invocation, CliError>
where
    I: Iterator<Item = OsString>,
{
    let mut dir: Option<PathBuf> = None;
    let mut issuer: Option<Issuer> = None;
    let mut listen: Option<SocketAddr> = None;
    let mut store: Option<InitStoreMode> = None;
    let mut tls: Option<InitTlsMode> = None;
    let mut key_alg: Option<KeyAlgorithm> = None;
    let mut if_missing = false;

    while let Some(arg) = arguments.next() {
        if arg == OsStr::new(HELP_OPTION) {
            return Ok(Invocation::Help);
        }
        if arg == OsStr::new(VERSION_OPTION) {
            return Ok(Invocation::Version);
        }
        if arg == OsStr::new("--if-missing") {
            if if_missing {
                return Err(CliError::DuplicateOption("--if-missing"));
            }
            if_missing = true;
            continue;
        }
        let (flag, inline_val) = split_flag(&arg);
        match flag {
            "--dir" => {
                let value = take_os_value("--dir", inline_val, &mut arguments)?;
                if value.is_empty() {
                    return Err(CliError::InvalidValue {
                        flag: "--dir",
                        detail: "directory path must not be empty".to_owned(),
                    });
                }
                if dir.replace(PathBuf::from(value)).is_some() {
                    return Err(CliError::DuplicateOption("--dir"));
                }
            }
            "--issuer" => {
                let value = take_str_value("--issuer", inline_val, &mut arguments)?;
                let parsed = Issuer::parse(&value).map_err(|error| CliError::InvalidValue {
                    flag: "--issuer",
                    detail: error.to_string(),
                })?;
                if issuer.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--issuer"));
                }
            }
            "--listen" => {
                let value = take_str_value("--listen", inline_val, &mut arguments)?;
                let parsed = value
                    .parse::<SocketAddr>()
                    .map_err(|_| CliError::InvalidValue {
                        flag: "--listen",
                        detail: "must be an IP:port socket address".to_owned(),
                    })?;
                if listen.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--listen"));
                }
            }
            "--store" => {
                let value = take_str_value("--store", inline_val, &mut arguments)?;
                let parsed =
                    InitStoreMode::parse(&value).ok_or_else(|| CliError::InvalidValue {
                        flag: "--store",
                        detail: "must be memory or postgres".to_owned(),
                    })?;
                if store.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--store"));
                }
            }
            "--tls" => {
                let value = take_str_value("--tls", inline_val, &mut arguments)?;
                let parsed = InitTlsMode::parse(&value).ok_or_else(|| CliError::InvalidValue {
                    flag: "--tls",
                    detail: "must be internal, acme, or files".to_owned(),
                })?;
                if tls.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--tls"));
                }
            }
            "--key-alg" => {
                let value = take_str_value("--key-alg", inline_val, &mut arguments)?;
                let parsed = KeyAlgorithm::parse(&value).ok_or_else(|| CliError::InvalidValue {
                    flag: "--key-alg",
                    detail: "must be es256, es384, ed25519, mldsa44, mldsa65, or mldsa87"
                        .to_owned(),
                })?;
                if key_alg.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--key-alg"));
                }
            }
            _ => return Err(CliError::Unknown(arg)),
        }
    }

    let dir = dir.ok_or(CliError::MissingOption("--dir"))?;
    let issuer = issuer.ok_or(CliError::MissingOption("--issuer"))?;
    let listen = listen.unwrap_or_else(|| {
        DEFAULT_INIT_LISTEN
            .parse()
            .expect("default listen address is a valid SocketAddr")
    });
    Ok(Invocation::Init(InitOptions {
        dir,
        issuer,
        listen,
        store: store.unwrap_or(InitStoreMode::Memory),
        tls: tls.unwrap_or(InitTlsMode::Internal),
        key_alg: key_alg.unwrap_or(KeyAlgorithm::Es256),
        if_missing,
    }))
}

fn parse_keygen<I>(mut arguments: I) -> Result<Invocation, CliError>
where
    I: Iterator<Item = OsString>,
{
    let mut kind: Option<KeygenKind> = None;
    let mut alg: Option<KeyAlgorithm> = None;
    let mut kid: Option<KeyId> = None;
    let mut out: Option<PathBuf> = None;

    while let Some(arg) = arguments.next() {
        if arg == OsStr::new(HELP_OPTION) {
            return Ok(Invocation::Help);
        }
        if arg == OsStr::new(VERSION_OPTION) {
            return Ok(Invocation::Version);
        }
        let (flag, inline_val) = split_flag(&arg);
        match flag {
            "--kind" => {
                let value = take_str_value("--kind", inline_val, &mut arguments)?;
                let parsed = KeygenKind::parse(&value).ok_or_else(|| CliError::InvalidValue {
                    flag: "--kind",
                    detail: "must be signing, dpop, or token".to_owned(),
                })?;
                if kind.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--kind"));
                }
            }
            "--alg" => {
                let value = take_str_value("--alg", inline_val, &mut arguments)?;
                let parsed = KeyAlgorithm::parse(&value).ok_or_else(|| CliError::InvalidValue {
                    flag: "--alg",
                    detail: "must be es256, es384, ed25519, mldsa44, mldsa65, or mldsa87"
                        .to_owned(),
                })?;
                if alg.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--alg"));
                }
            }
            "--kid" => {
                let value = take_str_value("--kid", inline_val, &mut arguments)?;
                let parsed = KeyId::parse(&value).map_err(|error| CliError::InvalidValue {
                    flag: "--kid",
                    detail: error.to_string(),
                })?;
                if kid.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--kid"));
                }
            }
            "--out" => {
                let value = take_os_value("--out", inline_val, &mut arguments)?;
                if value.is_empty() {
                    return Err(CliError::InvalidValue {
                        flag: "--out",
                        detail: "output path must not be empty".to_owned(),
                    });
                }
                if out.replace(PathBuf::from(value)).is_some() {
                    return Err(CliError::DuplicateOption("--out"));
                }
            }
            _ => return Err(CliError::Unknown(arg)),
        }
    }

    let kind = kind.ok_or(CliError::MissingOption("--kind"))?;
    let out = out.ok_or(CliError::MissingOption("--out"))?;
    if kind != KeygenKind::Signing {
        if alg.is_some() {
            return Err(CliError::ConflictingOption(
                "--alg is only valid with --kind signing",
            ));
        }
        if kid.is_some() {
            return Err(CliError::ConflictingOption(
                "--kid is only valid with --kind signing",
            ));
        }
    }
    Ok(Invocation::Keygen(KeygenOptions {
        kind,
        algorithm: alg.unwrap_or(KeyAlgorithm::Es256),
        kid,
        out,
    }))
}

fn parse_hash_password<I>(mut arguments: I) -> Result<Invocation, CliError>
where
    I: Iterator<Item = OsString>,
{
    let mut memory_kib: Option<u32> = None;
    let mut time_cost: Option<u32> = None;
    let mut parallelism: Option<u32> = None;
    let mut out: Option<PathBuf> = None;

    while let Some(arg) = arguments.next() {
        if arg == OsStr::new(HELP_OPTION) {
            return Ok(Invocation::Help);
        }
        if arg == OsStr::new(VERSION_OPTION) {
            return Ok(Invocation::Version);
        }
        let (flag, inline_val) = split_flag(&arg);
        match flag {
            "--memory-kib" => {
                let value = take_str_value("--memory-kib", inline_val, &mut arguments)?;
                let parsed = value.parse::<u32>().map_err(|_| CliError::InvalidValue {
                    flag: "--memory-kib",
                    detail: "must be a positive integer between 19456 and 65536".to_owned(),
                })?;
                if memory_kib.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--memory-kib"));
                }
            }
            "--time-cost" => {
                let value = take_str_value("--time-cost", inline_val, &mut arguments)?;
                let parsed = value.parse::<u32>().map_err(|_| CliError::InvalidValue {
                    flag: "--time-cost",
                    detail: "must be a positive integer between 2 and 16".to_owned(),
                })?;
                if time_cost.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--time-cost"));
                }
            }
            "--parallelism" => {
                let value = take_str_value("--parallelism", inline_val, &mut arguments)?;
                let parsed = value.parse::<u32>().map_err(|_| CliError::InvalidValue {
                    flag: "--parallelism",
                    detail: "must be a positive integer between 1 and 8".to_owned(),
                })?;
                if parallelism.replace(parsed).is_some() {
                    return Err(CliError::DuplicateOption("--parallelism"));
                }
            }
            "--out" => {
                let value = take_os_value("--out", inline_val, &mut arguments)?;
                if value.is_empty() {
                    return Err(CliError::InvalidValue {
                        flag: "--out",
                        detail: "output path must not be empty".to_owned(),
                    });
                }
                if out.replace(PathBuf::from(value)).is_some() {
                    return Err(CliError::DuplicateOption("--out"));
                }
            }
            _ => return Err(CliError::Unknown(arg)),
        }
    }

    let floor = Argon2Params::floor();
    let params = Argon2Params::new(
        memory_kib.unwrap_or(floor.memory_kib()),
        time_cost.unwrap_or(floor.time_cost()),
        parallelism.unwrap_or(floor.parallelism()),
    )
    .ok_or_else(|| CliError::InvalidValue {
        flag: "argon2 parameters",
        detail: "must satisfy memory 19456..=65536 KiB, time 2..=16, parallelism 1..=8".to_owned(),
    })?;

    Ok(Invocation::HashPassword(HashPasswordOptions {
        params,
        out,
    }))
}

fn parse_reconcile<I>(mut arguments: I) -> Result<Invocation, CliError>
where
    I: Iterator<Item = OsString>,
{
    let mut file: Option<PathBuf> = None;
    let mut admin_url: Option<String> = None;
    let mut admin_token_file: Option<PathBuf> = None;
    let mut ca_bundle: Option<PathBuf> = None;
    let mut prune = false;

    while let Some(arg) = arguments.next() {
        if arg == OsStr::new(HELP_OPTION) {
            return Ok(Invocation::Help);
        }
        if arg == OsStr::new(VERSION_OPTION) {
            return Ok(Invocation::Version);
        }
        if arg == OsStr::new("--prune") {
            if prune {
                return Err(CliError::DuplicateOption("--prune"));
            }
            prune = true;
            continue;
        }
        let (flag, inline_val) = split_flag(&arg);
        match flag {
            "--file" => {
                let value = take_os_value("--file", inline_val, &mut arguments)?;
                if value.is_empty() {
                    return Err(CliError::InvalidValue {
                        flag: "--file",
                        detail: "state file path must not be empty".to_owned(),
                    });
                }
                if file.replace(PathBuf::from(value)).is_some() {
                    return Err(CliError::DuplicateOption("--file"));
                }
            }
            "--admin-url" => {
                let value = take_str_value("--admin-url", inline_val, &mut arguments)?;
                validate_admin_url(&value).map_err(|detail| CliError::InvalidValue {
                    flag: "--admin-url",
                    detail,
                })?;
                if admin_url.replace(value).is_some() {
                    return Err(CliError::DuplicateOption("--admin-url"));
                }
            }
            "--admin-token-file" => {
                let value = take_os_value("--admin-token-file", inline_val, &mut arguments)?;
                if value.is_empty() {
                    return Err(CliError::InvalidValue {
                        flag: "--admin-token-file",
                        detail: "admin token file path must not be empty".to_owned(),
                    });
                }
                if admin_token_file.replace(PathBuf::from(value)).is_some() {
                    return Err(CliError::DuplicateOption("--admin-token-file"));
                }
            }
            "--ca-bundle" => {
                let value = take_os_value("--ca-bundle", inline_val, &mut arguments)?;
                if value.is_empty() {
                    return Err(CliError::InvalidValue {
                        flag: "--ca-bundle",
                        detail: "CA bundle path must not be empty".to_owned(),
                    });
                }
                if ca_bundle.replace(PathBuf::from(value)).is_some() {
                    return Err(CliError::DuplicateOption("--ca-bundle"));
                }
            }
            _ => return Err(CliError::Unknown(arg)),
        }
    }

    let file = file.ok_or(CliError::MissingOption("--file"))?;
    let admin_url = admin_url.ok_or(CliError::MissingOption("--admin-url"))?;
    let admin_token_file = admin_token_file.ok_or(CliError::MissingOption("--admin-token-file"))?;
    Ok(Invocation::Reconcile(ReconcileOptions {
        file,
        admin_url,
        admin_token_file,
        ca_bundle,
        prune,
    }))
}

fn split_flag(arg: &OsStr) -> (&str, Option<&str>) {
    let Some(text) = arg.to_str() else {
        return ("", None);
    };
    match text.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (text, None),
    }
}

fn take_os_value<I>(
    flag: &'static str,
    inline: Option<&str>,
    arguments: &mut I,
) -> Result<OsString, CliError>
where
    I: Iterator<Item = OsString>,
{
    if let Some(value) = inline {
        if value.is_empty() {
            return Err(CliError::InvalidValue {
                flag,
                detail: "value must not be empty".to_owned(),
            });
        }
        return Ok(OsString::from(value));
    }
    arguments.next().ok_or_else(|| CliError::InvalidValue {
        flag,
        detail: "requires a value".to_owned(),
    })
}

fn take_str_value<I>(
    flag: &'static str,
    inline: Option<&str>,
    arguments: &mut I,
) -> Result<String, CliError>
where
    I: Iterator<Item = OsString>,
{
    let raw = take_os_value(flag, inline, arguments)?;
    raw.into_string().map_err(|_| CliError::InvalidValue {
        flag,
        detail: "must be valid UTF-8".to_owned(),
    })
}

/// Why the arguments were refused.
///
/// # Security invariant
///
/// The rendering names the argument or option that the process refused, so an
/// operator can correct it, and carries no secret or configuration value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    /// An argument is not one that the process accepts.
    Unknown(OsString),
    /// `--config` carries no path.
    MissingValue,
    /// `--config` is given more than once.
    Duplicate,
    /// No `--config` is given.
    MissingConfig,
    /// A required option for a subcommand was omitted.
    MissingOption(&'static str),
    /// A subcommand option was supplied more than once.
    DuplicateOption(&'static str),
    /// A subcommand option carried a missing or invalid value.
    InvalidValue {
        /// Option flag that failed validation.
        flag: &'static str,
        /// Safe diagnostic description.
        detail: String,
    },
    /// Two subcommand options conflict.
    ConflictingOption(&'static str),
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Unknown(argument) => write!(
                formatter,
                "the argument \"{}\" is not known; the usage is: {USAGE}",
                argument.to_string_lossy()
            ),
            CliError::MissingValue => {
                write!(formatter, "--config requires a path; the usage is: {USAGE}")
            }
            CliError::Duplicate => write!(
                formatter,
                "--config is given more than once; the usage is: {USAGE}"
            ),
            CliError::MissingConfig => {
                write!(formatter, "--config is required; the usage is: {USAGE}")
            }
            CliError::MissingOption(flag) => {
                write!(formatter, "{flag} is required; the usage is: {USAGE}")
            }
            CliError::DuplicateOption(flag) => {
                write!(formatter, "{flag} is given more than once")
            }
            CliError::InvalidValue { flag, detail } => {
                write!(formatter, "invalid value for {flag}: {detail}")
            }
            CliError::ConflictingOption(message) => write!(formatter, "{message}"),
        }
    }
}

impl std::error::Error for CliError {}
