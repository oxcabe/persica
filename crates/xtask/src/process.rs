//! Process, temporary directory, and ephemeral PostgreSQL RAII primitives.
//!
//! Every managed child executes in its own Unix process group (`pgid == pid`)
//! and tears down deterministically when dropped so signal cancellation or
//! early errors never leak orphan daemons or temporary directories.
//!
//! # Security Invariant
//!
//! Signals target strictly the child process group (`-pgid`) and never the
//! caller's process group. Ephemeral PostgreSQL clusters bind only local Unix
//! domain sockets under short `px-<pid>-<seq>/s` paths with mode `0700`
//! (preferring `env::temp_dir()` when 50 bytes or shorter, otherwise `/tmp`
//! with a sandbox fallback to `env::temp_dir()`) and never expose TCP ports.

use std::env;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Monotonic sequence counter for temporary directory names.
static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default startup deadline for a `persica` subprocess.
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);

/// Graceful stop budget inside `Drop` before escalating to `SIGKILL`.
const DROP_GRACE_PERIOD: Duration = Duration::from_millis(500);

/// Maximum number of retries when probing ephemeral loopback ports.
const EPHEMERAL_PORT_ATTEMPTS: usize = 5;

/// Poll interval while waiting for a subprocess exit.
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Owned temporary directory removed automatically on drop.
pub struct TempWorkDir {
    path: PathBuf,
}

/// Creates a private (`0o700`) directory exclusively so pre-existing paths or
/// symlinks in shared temporary directories fail closed with `AlreadyExists`.
fn create_private_dir_exclusive(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path)
}

impl TempWorkDir {
    /// Creates a unique temporary directory under the host temporary directory.
    ///
    /// # Errors
    ///
    /// Returns an error string when directory creation fails.
    pub fn new(label: &str) -> Result<Self, String> {
        Self::new_in(&env::temp_dir(), label)
    }

    /// Creates an exclusive private directory on the same filesystem as `parent`
    /// so the caller can replace a file with a single rename.
    pub(crate) fn new_in(parent: &Path, label: &str) -> Result<Self, String> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let clean_label: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("persica-xtask-{clean_label}-{pid}-{stamp}-{seq}"));
            match create_private_dir_exclusive(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!(
                        "failed to create temp dir {}: {err}",
                        path.display()
                    ));
                }
            }
        }
        Err(format!(
            "failed to allocate unique temp dir for {clean_label} after 64 attempts"
        ))
    }

    /// Creates a short temporary directory (`px-<pid>-<seq>`) so Unix domain
    /// socket paths stay well inside the 104-byte macOS `sun_path` limit.
    ///
    /// Prefers `env::temp_dir()` when its path is 50 bytes or shorter,
    /// otherwise targets `/tmp` and falls back to `env::temp_dir()` if `/tmp`
    /// is read-only or denied by a build sandbox.
    ///
    /// # Errors
    ///
    /// Returns an error string when directory creation fails.
    pub fn short_socket_dir(label: &str) -> Result<Self, String> {
        let pid = std::process::id();
        let host_tmp = env::temp_dir();
        let mut base = if host_tmp.to_string_lossy().len() <= 50 {
            host_tmp.clone()
        } else {
            PathBuf::from("/tmp")
        };
        for _ in 0..64 {
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("px-{pid}-{seq}"));
            match create_private_dir_exclusive(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::PermissionDenied
                            | std::io::ErrorKind::ReadOnlyFilesystem
                    ) && base != host_tmp =>
                {
                    base = host_tmp.clone();
                    continue;
                }
                Err(err) => {
                    return Err(format!(
                        "failed to create short socket dir ({label}) {}: {err}",
                        path.display()
                    ));
                }
            }
        }
        Err(format!(
            "failed to allocate unique short socket dir ({label}) after 64 attempts"
        ))
    }

    /// Returns the root path of this temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates a subdirectory inside this work directory with `mode`.
    ///
    /// # Errors
    ///
    /// Returns an error string when directory creation or permission update
    /// fails.
    pub fn create_subdir(&self, rel: &str, mode: u32) -> Result<PathBuf, String> {
        let dir = self.path.join(rel);
        fs::create_dir_all(&dir)
            .map_err(|err| format!("failed to create subdir {}: {err}", dir.display()))?;
        set_mode(&dir, mode)?;
        Ok(dir)
    }

    /// Writes `contents` to `rel` inside this work directory and applies
    /// `mode`.
    ///
    /// # Errors
    ///
    /// Returns an error string when writing or changing permissions fails.
    pub fn write_file(
        &self,
        rel: &str,
        contents: impl AsRef<[u8]>,
        mode: u32,
    ) -> Result<PathBuf, String> {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create parent {}: {err}", parent.display()))?;
        }
        fs::write(&target, contents)
            .map_err(|err| format!("failed to write {}: {err}", target.display()))?;
        set_mode(&target, mode)?;
        Ok(target)
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Applies POSIX file permissions on Unix targets.
///
/// # Errors
///
/// Returns an error string when setting permissions fails.
pub fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|err| format!("failed to chmod {mode:o} {}: {err}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Lifecycle state of a managed child process.
enum ChildState {
    Running(Child),
    Exited(ExitStatus),
}

/// RAII handle for a subprocess running in its own Unix process group with
/// continuously drained standard output and standard error pipes.
pub struct ManagedProcess {
    label: String,
    child: Mutex<ChildState>,
    pid: u32,
    stdout_log: Arc<Mutex<String>>,
    stderr_log: Arc<Mutex<String>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl ManagedProcess {
    /// Spawns `cmd` in its own process group with piped stdout and stderr.
    ///
    /// # Errors
    ///
    /// Returns an error string when the operating system refuses to spawn the
    /// child process.
    pub fn spawn(cmd: &mut Command, label: &str) -> Result<Self, String> {
        Self::spawn_with_stdout_observer(cmd, label, None)
    }

    /// Spawns `cmd` in its own process group and optionally forwards stdout
    /// lines to a readiness channel until the first match arrives.
    fn spawn_with_stdout_observer(
        cmd: &mut Command,
        label: &str,
        listening_tx: Option<mpsc::SyncSender<ListeningInfo>>,
    ) -> Result<Self, String> {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed to spawn {label}: {err}"))?;
        let pid = child.id();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("failed to capture stdout for {label}"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| format!("failed to capture stderr for {label}"))?;

        let stdout_log = Arc::new(Mutex::new(String::new()));
        let stderr_log = Arc::new(Mutex::new(String::new()));

        let stdout_buf = Arc::clone(&stdout_log);
        let stdout_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut raw = Vec::new();
            let mut tx = listening_tx;
            loop {
                raw.clear();
                match reader.read_until(b'\n', &mut raw) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&raw);
                        if let Some(sender) = tx.as_ref()
                            && let Some(info) = parse_listening_info(&line)
                        {
                            let _ = sender.send(info);
                            tx = None;
                        }
                        lock_unpoison(&stdout_buf).push_str(&line);
                    }
                }
            }
        });

        let stderr_buf = Arc::clone(&stderr_log);
        let stderr_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut raw = Vec::new();
            loop {
                raw.clear();
                match reader.read_until(b'\n', &mut raw) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&raw);
                        lock_unpoison(&stderr_buf).push_str(&line);
                    }
                }
            }
        });

        Ok(Self {
            label: label.to_owned(),
            child: Mutex::new(ChildState::Running(child)),
            pid,
            stdout_log,
            stderr_log,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
        })
    }

    /// Returns the operating system process identifier.
    #[allow(dead_code)]
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Reports whether the subprocess is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        let mut guard = lock_unpoison(&self.child);
        match &mut *guard {
            ChildState::Running(child) => match child.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    *guard = ChildState::Exited(status);
                    false
                }
                Err(_) => false,
            },
            ChildState::Exited(_) => false,
        }
    }

    /// Non-blocking poll for child exit status.
    ///
    /// # Errors
    ///
    /// Returns an error string when `try_wait` fails.
    pub fn try_wait(&self) -> Result<Option<ExitStatus>, String> {
        let mut guard = lock_unpoison(&self.child);
        match &mut *guard {
            ChildState::Running(child) => match child.try_wait() {
                Ok(None) => Ok(None),
                Ok(Some(status)) => {
                    *guard = ChildState::Exited(status);
                    Ok(Some(status))
                }
                Err(err) => Err(format!("try_wait failed for {}: {err}", self.label)),
            },
            ChildState::Exited(status) => Ok(Some(*status)),
        }
    }

    /// Returns a snapshot of captured standard output.
    #[must_use]
    pub fn stdout_log(&self) -> String {
        lock_unpoison(&self.stdout_log).clone()
    }

    /// Returns a snapshot of captured standard error.
    #[must_use]
    pub fn stderr_log(&self) -> String {
        lock_unpoison(&self.stderr_log).clone()
    }

    /// Sends `SIGHUP` to the running child process.
    ///
    /// # Errors
    ///
    /// Returns an error string when the child already exited or `kill` fails.
    pub fn send_sighup(&self) -> Result<(), String> {
        if !self.is_running() {
            return Err(format!(
                "cannot send SIGHUP to {}: process already exited",
                self.label
            ));
        }
        #[cfg(unix)]
        {
            let status = Command::new("kill")
                .args(["-s", "HUP", "--", &self.pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|err| format!("failed to run kill -s HUP for {}: {err}", self.label))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!(
                    "kill -s HUP -- {} failed with status {status}",
                    self.pid
                ))
            }
        }
        #[cfg(not(unix))]
        {
            Err("SIGHUP is supported only on Unix platforms".to_owned())
        }
    }

    /// Reads the current resident set size (RSS) of the child in KiB via `ps`.
    ///
    /// # Errors
    ///
    /// Returns an error string when `ps` fails or returns unparseable output.
    #[allow(dead_code)]
    pub fn rss_kib(&self) -> Result<u64, String> {
        let output = Command::new("ps")
            .args(["-o", "rss=", "-p", &self.pid.to_string()])
            .stdin(Stdio::null())
            .output()
            .map_err(|err| format!("failed to query RSS for {}: {err}", self.label))?;
        if !output.status.success() {
            return Err(format!(
                "ps exited with {} while querying RSS for {}",
                output.status, self.label
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        text.trim()
            .parse::<u64>()
            .map_err(|err| format!("failed to parse RSS '{text}' for {}: {err}", self.label))
    }

    /// Stops the child process group idempotently with `SIGTERM` followed by
    /// `SIGKILL` after a 2-second grace window, and joins both drain threads.
    pub fn stop(&mut self) -> Option<ExitStatus> {
        self.stop_with_timeout(Duration::from_secs(2))
    }

    /// Stops the child process group idempotently with a custom grace period.
    pub fn stop_with_timeout(&mut self, grace: Duration) -> Option<ExitStatus> {
        let status = {
            let mut guard = lock_unpoison(&self.child);
            match &mut *guard {
                ChildState::Exited(status) => Some(*status),
                ChildState::Running(child) => {
                    let status = terminate_process_group(child, self.pid, grace);
                    *guard = ChildState::Exited(status);
                    Some(status)
                }
            }
        };
        self.join_drainers();
        status
    }

    /// Joins both pipe-draining threads if they are still attached.
    pub fn join_drainers(&mut self) {
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        let _ = self.stop_with_timeout(DROP_GRACE_PERIOD);
    }
}

/// Structured startup metadata parsed from a `persica` `"listening"` log line.
#[derive(Debug, Clone)]
pub struct ListeningInfo {
    /// Bound socket address of the public TLS 1.3 HTTP/2 listener.
    pub public_addr: SocketAddr,
    /// Bound socket address of the isolated administrative listener.
    pub admin_addr: Option<SocketAddr>,
    /// Bound socket address of the mutual TLS listener.
    #[allow(dead_code)]
    pub mtls_addr: Option<SocketAddr>,
    /// Exported internal PKI root CA path, when present.
    #[allow(dead_code)]
    pub ca_certificate: Option<PathBuf>,
    /// Active storage backend name (`memory` or `postgres`).
    pub store: String,
    /// Negotiated ALPN protocol label (`h2`).
    #[allow(dead_code)]
    pub alpn: String,
    /// Active TLS version label (`TLS1.3`).
    #[allow(dead_code)]
    pub tls: String,
}

/// Managed `persica serve` subprocess with parsed listener addresses and RAII
/// cleanup.
pub struct PersicaProcess {
    /// Declared before `_work_dir` so the child terminates before directory
    /// removal.
    process: ManagedProcess,
    info: ListeningInfo,
    _work_dir: Option<TempWorkDir>,
}

impl PersicaProcess {
    /// Spawns `persica serve --config <config>` and waits for its `"listening"`
    /// JSON log line.
    ///
    /// # Errors
    ///
    /// Returns an error string when the process fails to spawn, exits early, or
    /// exceeds `startup_timeout`.
    pub fn spawn(
        binary: &Path,
        config: &Path,
        current_dir: &Path,
        envs: &[(&str, &str)],
        startup_timeout: Duration,
    ) -> Result<Self, String> {
        Self::spawn_inner(binary, config, current_dir, envs, startup_timeout, None)
            .map_err(|err| err.into_message())
    }

    /// Probes `port_count` distinct loopback ports, renders a TOML
    /// configuration via `prepare`, and launches `persica` with up to five
    /// retries on `AddrInUse` races.
    ///
    /// # Errors
    ///
    /// Returns an error string when all retry attempts fail or startup exits
    /// with a non-collision error.
    pub fn spawn_ephemeral<F>(
        binary: &Path,
        current_dir: &Path,
        label: &str,
        port_count: usize,
        envs: &[(&str, &str)],
        prepare: F,
    ) -> Result<Self, String>
    where
        F: Fn(&TempWorkDir, &[u16]) -> Result<String, String>,
    {
        let mut last_addr_in_use: Option<String> = None;
        for attempt in 1..=EPHEMERAL_PORT_ATTEMPTS {
            let ports = probe_free_ports(port_count)?;
            let dir = TempWorkDir::new(label)?;
            let toml_text = prepare(&dir, &ports)?;
            let cfg_path = dir.write_file("persica.toml", toml_text.as_bytes(), 0o600)?;
            match Self::spawn_inner(
                binary,
                &cfg_path,
                current_dir,
                envs,
                DEFAULT_STARTUP_TIMEOUT,
                Some(dir),
            ) {
                Ok(server) => return Ok(server),
                Err(PersicaSpawnError::AddrInUse(msg)) if attempt < EPHEMERAL_PORT_ATTEMPTS => {
                    last_addr_in_use = Some(msg);
                }
                Err(err) => return Err(err.into_message()),
            }
        }
        Err(format!(
            "failed to spawn persica after {EPHEMERAL_PORT_ATTEMPTS} ephemeral-port attempts: {}",
            last_addr_in_use.unwrap_or_default()
        ))
    }

    fn spawn_inner(
        binary: &Path,
        config: &Path,
        current_dir: &Path,
        envs: &[(&str, &str)],
        startup_timeout: Duration,
        work_dir: Option<TempWorkDir>,
    ) -> Result<Self, PersicaSpawnError> {
        let mut cmd = Command::new(binary);
        cmd.arg("serve")
            .arg("--config")
            .arg(config)
            .current_dir(current_dir);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        let (tx, rx) = mpsc::sync_channel::<ListeningInfo>(1);
        let mut process = ManagedProcess::spawn_with_stdout_observer(&mut cmd, "persica", Some(tx))
            .map_err(PersicaSpawnError::Fatal)?;

        match rx.recv_timeout(startup_timeout) {
            Ok(info) => Ok(Self {
                process,
                info,
                _work_dir: work_dir,
            }),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let status = process.stop();
                let stdout = process.stdout_log();
                let stderr = process.stderr_log();
                let combined_lower = format!("{stdout}\n{stderr}").to_ascii_lowercase();
                if combined_lower.contains("address already in use")
                    || combined_lower.contains("addrinuse")
                {
                    Err(PersicaSpawnError::AddrInUse(format!(
                        "persica port bind collision (status: {status:?})\nstdout:\n{stdout}\nstderr:\n{stderr}"
                    )))
                } else {
                    Err(PersicaSpawnError::Fatal(format!(
                        "persica exited before emitting listening record (status: {status:?})\nstdout:\n{stdout}\nstderr:\n{stderr}"
                    )))
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = process.stop();
                let stdout = process.stdout_log();
                let stderr = process.stderr_log();
                Err(PersicaSpawnError::Fatal(format!(
                    "persica did not emit listening record within {startup_timeout:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
                )))
            }
        }
    }

    /// Returns parsed listener metadata.
    #[must_use]
    pub fn info(&self) -> &ListeningInfo {
        &self.info
    }

    /// Returns the public listener origin URL (`https://127.0.0.1:<port>`).
    #[must_use]
    pub fn public_url(&self) -> String {
        format!("https://{}", self.info.public_addr)
    }

    /// Returns the public listener localhost URL (`https://localhost:<port>`).
    #[must_use]
    pub fn public_localhost_url(&self) -> String {
        format!("https://localhost:{}", self.info.public_addr.port())
    }

    /// Returns the administrative listener socket address, when enabled.
    #[must_use]
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.info.admin_addr
    }

    /// Returns the administrative listener origin URL, when enabled.
    #[must_use]
    pub fn admin_url(&self) -> Option<String> {
        self.info.admin_addr.map(|addr| format!("https://{addr}"))
    }

    /// Returns captured standard output.
    #[must_use]
    pub fn stdout_log(&self) -> String {
        self.process.stdout_log()
    }

    /// Returns captured standard error.
    #[must_use]
    pub fn stderr_log(&self) -> String {
        self.process.stderr_log()
    }

    /// Sends `SIGHUP` to trigger live configuration or certificate reload.
    ///
    /// # Errors
    ///
    /// Returns an error string when `SIGHUP` delivery fails.
    pub fn send_sighup(&self) -> Result<(), String> {
        self.process.send_sighup()
    }

    /// Stops `persica` cleanly with `SIGTERM` and returns its exit status.
    pub fn stop(&mut self) -> Option<ExitStatus> {
        self.process.stop()
    }
}

enum PersicaSpawnError {
    AddrInUse(String),
    Fatal(String),
}

impl PersicaSpawnError {
    fn into_message(self) -> String {
        match self {
            PersicaSpawnError::AddrInUse(msg) | PersicaSpawnError::Fatal(msg) => msg,
        }
    }
}

// Check the cluster itself. Different installations can supply initdb and
// the client utilities on a developer's PATH.
fn check_postgres_version(data_dir: &Path) -> Result<(), String> {
    let version = fs::read_to_string(data_dir.join("PG_VERSION"))
        .map_err(|error| format!("cannot read PG_VERSION after initdb: {error}"))?;
    if version.trim() != "18" {
        return Err("verification requires PostgreSQL 18. Check the initdb version on PATH".into());
    }
    Ok(())
}

/// Ephemeral PostgreSQL 18 cluster listening strictly on a short local Unix
/// domain socket path.
///
/// Field declaration order guarantees `Drop` invokes `pg_ctl -m fast stop`
/// before `_work_dir` removes the cluster directory.
pub struct EphemeralPostgres {
    data_dir: PathBuf,
    socket_dir: PathBuf,
    running: bool,
    _work_dir: TempWorkDir,
}

impl EphemeralPostgres {
    /// Initializes and starts a fresh ephemeral PostgreSQL cluster.
    ///
    /// # Errors
    ///
    /// Returns an error string when required PostgreSQL tools are missing or
    /// `initdb` / `pg_ctl` fails.
    pub fn start(label: &str, max_connections: u32) -> Result<Self, String> {
        require_tool("initdb")?;
        require_tool("pg_ctl")?;
        require_tool("createdb")?;

        let work_dir = TempWorkDir::short_socket_dir(label)?;
        let socket_dir = work_dir.create_subdir("s", 0o700)?;
        let data_dir = work_dir.path().join("d");
        let log_path = work_dir.path().join("pg.log");

        let mut init_cmd = Command::new("initdb");
        init_cmd.args([
            "-D",
            &data_dir.to_string_lossy(),
            "--auth=trust",
            "--encoding=UTF8",
            "--no-locale",
        ]);
        run_checked(&mut init_cmd, "initdb")?;
        check_postgres_version(&data_dir)?;

        let pg_opts = format!(
            "-h '' -k {} -c max_connections={max_connections}",
            socket_dir.display()
        );
        let mut start_cmd = Command::new("pg_ctl");
        start_cmd.args([
            "-D",
            &data_dir.to_string_lossy(),
            "-o",
            &pg_opts,
            "-l",
            &log_path.to_string_lossy(),
            "start",
        ]);
        run_checked(&mut start_cmd, "pg_ctl start")?;

        Ok(Self {
            data_dir,
            socket_dir,
            running: true,
            _work_dir: work_dir,
        })
    }

    /// Returns the Unix domain socket directory for this cluster.
    #[must_use]
    pub fn socket_dir(&self) -> &Path {
        &self.socket_dir
    }

    /// Creates a new database and returns its Unix-socket PostgreSQL URL.
    ///
    /// # Errors
    ///
    /// Returns an error string when `createdb` fails.
    pub fn create_db(&self, name: &str) -> Result<String, String> {
        let mut cmd = Command::new("createdb");
        cmd.args(["-h", &self.socket_dir.to_string_lossy(), name]);
        run_checked(&mut cmd, &format!("createdb {name}"))?;
        Ok(format!(
            "postgres:///{name}?host={}",
            self.socket_dir.display()
        ))
    }

    /// Stops the cluster immediately via `pg_ctl -m fast stop` (idempotent).
    ///
    /// # Errors
    ///
    /// Returns an error string when `pg_ctl stop` fails while running.
    pub fn stop_now(&mut self) -> Result<(), String> {
        if !self.running {
            return Ok(());
        }
        self.running = false;
        let mut cmd = Command::new("pg_ctl");
        cmd.args(["-D", &self.data_dir.to_string_lossy(), "-m", "fast", "stop"]);
        run_checked(&mut cmd, "pg_ctl stop")?;
        Ok(())
    }
}

impl Drop for EphemeralPostgres {
    fn drop(&mut self) {
        let _ = self.stop_now();
    }
}

/// Checks whether an executable named `name` is present on `PATH`.
#[must_use]
pub fn has_tool(name: &str) -> bool {
    find_tool(name).is_some()
}

/// Resolves an executable named `name` on `PATH` or returns an actionable error.
///
/// # Errors
///
/// Returns an error string when `name` is absent from `PATH`.
pub fn require_tool(name: &str) -> Result<PathBuf, String> {
    find_tool(name).ok_or_else(|| {
        format!("{name} is required on PATH (enter `nix develop` or install {name} locally)")
    })
}

/// Searches `PATH` entries for an executable file named `name`.
fn find_tool(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Executes `cmd` synchronously and returns its UTF-8 stdout on success.
///
/// # Errors
///
/// Returns an error string containing stdout and stderr when the command cannot
/// launch or exits with a non-zero status.
pub fn run_checked(cmd: &mut Command, label: &str) -> Result<String, String> {
    let output = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("{label}: failed to execute: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(format!(
            "{label}: exited with {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    Ok(stdout)
}

/// Executes `cmd` asynchronously inside its own process group so top-level
/// signal cancellation tears down the child immediately on drop.
///
/// # Errors
///
/// Returns an error string containing stdout and stderr when execution fails.
pub async fn run_checked_async(cmd: &mut Command, label: &str) -> Result<String, String> {
    let mut proc = ManagedProcess::spawn(cmd, label)?;
    let status = loop {
        if let Some(status) = proc.try_wait()? {
            break status;
        }
        tokio::time::sleep(EXIT_POLL_INTERVAL).await;
    };
    proc.join_drainers();
    let stdout = proc.stdout_log();
    let stderr = proc.stderr_log();
    if !status.success() {
        return Err(format!(
            "{label}: exited with {status}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        ));
    }
    Ok(stdout)
}

/// RAII guard for a streaming subprocess whose stdout and stderr inherit the
/// terminal while running in its own Unix process group.
struct StreamingChildGuard {
    child: Child,
    pid: u32,
    exited: bool,
}

impl Drop for StreamingChildGuard {
    fn drop(&mut self) {
        if !self.exited {
            let _ = terminate_process_group(&mut self.child, self.pid, DROP_GRACE_PERIOD);
        }
    }
}

/// Executes `cmd` with inherited terminal output in its own process group and
/// awaits exit asynchronously so signal cancellation cleans up the entire
/// process group.
///
/// # Errors
///
/// Returns an error string when spawning fails or the child exits non-zero.
pub async fn run_streaming_async(cmd: &mut Command, label: &str) -> Result<(), String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    let child = cmd
        .spawn()
        .map_err(|err| format!("{label}: failed to spawn: {err}"))?;
    let pid = child.id();
    let mut guard = StreamingChildGuard {
        child,
        pid,
        exited: false,
    };
    let status = loop {
        match guard.child.try_wait() {
            Ok(Some(status)) => {
                guard.exited = true;
                break status;
            }
            Ok(None) => tokio::time::sleep(EXIT_POLL_INTERVAL).await,
            Err(err) => return Err(format!("{label}: try_wait failed: {err}")),
        }
    };
    if !status.success() {
        return Err(format!("{label}: exited with {status}"));
    }
    Ok(())
}

/// Executes `cmd` with explicit bytes delivered to standard input and returns
/// stdout on success.
///
/// # Errors
///
/// Returns an error string when spawning, writing stdin, or exiting fails.
pub fn run_with_stdin(
    cmd: &mut Command,
    stdin_bytes: &[u8],
    label: &str,
) -> Result<String, String> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|err| format!("{label}: failed to spawn: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .map_err(|err| format!("{label}: failed to write stdin: {err}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("{label}: failed to wait: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(format!(
            "{label}: exited with {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    Ok(stdout)
}

/// Probes one unused loopback TCP port.
///
/// # Errors
///
/// Returns an error string when binding `127.0.0.1:0` fails.
pub fn probe_free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|err| format!("failed to probe ephemeral loopback port: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("failed to inspect ephemeral port: {err}"))?
        .port();
    Ok(port)
}

/// Probes `count` distinct unused loopback TCP ports simultaneously.
///
/// # Errors
///
/// Returns an error string when any probe bind fails.
pub fn probe_free_ports(count: usize) -> Result<Vec<u16>, String> {
    let mut listeners = Vec::with_capacity(count);
    for _ in 0..count {
        listeners.push(
            TcpListener::bind("127.0.0.1:0")
                .map_err(|err| format!("failed to probe ephemeral loopback port: {err}"))?,
        );
    }
    let mut ports = Vec::with_capacity(count);
    for listener in &listeners {
        ports.push(
            listener
                .local_addr()
                .map_err(|err| format!("failed to inspect ephemeral port: {err}"))?
                .port(),
        );
    }
    Ok(ports)
}

/// Performs a bounded HTTP/1.1 `GET` request against a local loopback server
/// such as an ephemeral Prometheus query endpoint.
///
/// # Errors
///
/// Returns an error string when connecting, writing, or reading fails or when
/// the HTTP status is not `200`.
pub fn loopback_http_get(port: u16, path_and_query: &str) -> Result<String, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|err| format!("connect 127.0.0.1:{port} failed: {err}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|err| format!("write request to 127.0.0.1:{port} failed: {err}"))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|err| format!("read response from 127.0.0.1:{port} failed: {err}"))?;
    let text = String::from_utf8_lossy(&response);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response from 127.0.0.1:{port}"))?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(format!(
            "HTTP GET http://127.0.0.1:{port}{path_and_query} returned '{status_line}': {body}"
        ));
    }
    Ok(body.to_owned())
}

/// Parses one JSON log line emitted by `persica` when its message is
/// `"listening"`.
fn parse_listening_info(line: &str) -> Option<ListeningInfo> {
    let json: serde_json::Value = serde_json::from_str(line).ok()?;
    let fields = json.get("fields")?;
    if fields.get("message").and_then(serde_json::Value::as_str) != Some("listening") {
        return None;
    }
    let public_addr: SocketAddr = fields
        .get("address")
        .and_then(serde_json::Value::as_str)?
        .parse()
        .ok()?;
    let admin_addr = fields
        .get("admin_address")
        .and_then(serde_json::Value::as_str)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse().ok());
    let mtls_addr = fields
        .get("mtls_address")
        .and_then(serde_json::Value::as_str)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse().ok());
    let ca_certificate = fields
        .get("ca_certificate")
        .and_then(serde_json::Value::as_str)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let store = fields
        .get("store")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let alpn = fields
        .get("alpn")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let tls = fields
        .get("tls")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    Some(ListeningInfo {
        public_addr,
        admin_addr,
        mtls_addr,
        ca_certificate,
        store,
        alpn,
        tls,
    })
}

fn lock_unpoison<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(unix)]
fn signal_process_group(pgid: u32, signal: &str) {
    let target = format!("-{pgid}");
    let _ = Command::new("kill")
        .args(["-s", signal, "--", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn poll_until_exit(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn terminate_process_group(child: &mut Child, pgid: u32, grace: Duration) -> ExitStatus {
    if let Ok(Some(status)) = child.try_wait() {
        return status;
    }
    #[cfg(unix)]
    {
        signal_process_group(pgid, "TERM");
        if let Some(status) = poll_until_exit(child, Instant::now() + grace) {
            return status;
        }
        signal_process_group(pgid, "KILL");
        let _ = child.kill();
    }
    #[cfg(not(unix))]
    {
        let _ = (pgid, grace);
        let _ = child.kill();
    }
    child.wait().expect("child process reaps after termination")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_postgres_18_cluster_qualifies() {
        let dir = TempWorkDir::new("pg-version").unwrap();
        let marker = dir.path().join("PG_VERSION");
        assert!(check_postgres_version(dir.path()).is_err());
        for other in ["", "17\n", "180\n", "19\n"] {
            fs::write(&marker, other).unwrap();
            assert!(check_postgres_version(dir.path()).is_err());
        }
        fs::write(&marker, "18\n").unwrap();
        check_postgres_version(dir.path()).unwrap();
    }

    #[test]
    fn short_socket_dir_fits_macos_sun_path_and_cleans_up_on_drop() {
        let sock_path = {
            let dir = TempWorkDir::short_socket_dir("pg").expect("short dir");
            let sock = dir.create_subdir("s", 0o700).expect("sock subdir");
            let pg_socket_file = sock.join(".s.PGSQL.5432");
            assert!(
                pg_socket_file.to_string_lossy().len() < 80,
                "socket path too long: {}",
                pg_socket_file.display()
            );
            assert!(sock.is_dir());
            dir.path().to_path_buf()
        };
        assert!(
            !sock_path.exists(),
            "TempWorkDir must remove itself on drop"
        );
    }

    #[test]
    fn parse_listening_info_reads_all_optional_fields() {
        let line = r#"{"fields":{"message":"listening","address":"127.0.0.1:8080","admin_address":"127.0.0.1:8443","mtls_address":"127.0.0.1:8444","ca_certificate":"/tmp/ca.pem","store":"postgres","alpn":"h2","tls":"TLS1.3"}}"#;
        let info = parse_listening_info(line).expect("parses listening record");
        assert_eq!(info.public_addr.port(), 8080);
        assert_eq!(info.admin_addr.expect("admin").port(), 8443);
        assert_eq!(info.mtls_addr.expect("mtls").port(), 8444);
        assert_eq!(
            info.ca_certificate.as_deref(),
            Some(Path::new("/tmp/ca.pem"))
        );
        assert_eq!(info.store, "postgres");
        assert_eq!(info.alpn, "h2");
        assert_eq!(info.tls, "TLS1.3");
    }
}
