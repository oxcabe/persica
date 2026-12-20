//! Fail-closed dependency purity, port neutrality, HTTP/1.1 isolation, and
//! workspace publishability gate (`cargo xtask gate-deps`).
//!
//! This module implements eight checks without external regular expression
//! engines or shell pipelines.
//!
//! 1. Exact transitive dependency set equality of `carozo` against
//!    `crates/xtask/core-deps.allow`.
//! 2. Zero entropy crates (`getrandom`, `rand`) across all features of `carozo`
//!    and `carozo-crypto`.
//! 3. Pure-source scan forbidding ambient IO, clocks, runtimes, and grouped
//!    `use std::{...}` / `use std::time::{...}` imports in `carozo` and
//!    `carozo-crypto`.
//! 4. Port-trait technology neutrality scan across `crates/carozo/src`.
//! 5. Zero C, assembly, or `regex` crates in `persica-server` across all
//!    targets.
//! 6. Full Rust 2024 linear byte lexer enforcing strictly HTTP/2-only inbound
//!    listeners and confining outbound HTTP/1.1 and `"http/1.1"` ALPN tokens to
//!    `outbound_http.rs` and `http2_transport.rs`.
//! 7. Workspace publishability policy enforcement across all workspace members.
//! 8. Isolation of advisory exceptions from normal and build dependencies of
//!    every release crate across all features and targets.
//!
//! # Security Invariant
//!
//! Every check fails closed on missing files, empty source trees, or Cargo
//! resolution errors. Every source scanner runs in linear time over input bytes
//! without backtracking.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::cargo_meta::{
    WorkspaceMetadata, cargo_tree_packages, load_workspace_metadata, release_tree,
};

const ALLOWLIST_REL_PATH: &str = "crates/xtask/core-deps.allow";

const ENTROPY_NAMES: &[&str] = &["getrandom", "rand"];

const PURE_WORD_NAMES: &[&str] = &[
    "std::fs",
    "std::net",
    "std::process",
    "std::env",
    "std::io",
    "std::time::SystemTime",
    "std::time::Instant",
    "std::os",
    "tokio",
    "hyper",
    "sqlx",
    "rustls",
    "reqwest",
    "getrandom",
];

const GROUPED_STD_FORBIDDEN: &[&str] = &[
    "fs",
    "net",
    "process",
    "env",
    "io",
    "os",
    "SystemTime",
    "Instant",
];

const GROUPED_TIME_FORBIDDEN: &[&str] = &["SystemTime", "Instant"];

const PORT_NAMES: &[&str] = &[
    "tokio",
    "hyper",
    "hyper-util",
    "hyper_util",
    "http-body-util",
    "http_body_util",
    "http",
    "sqlx",
    "tracing",
    "tracing-subscriber",
    "tracing_subscriber",
    "toml",
    "getrandom",
    "reqwest",
    "rustls",
    "argon2",
    "ed25519_dalek",
    "ml-dsa",
    "ml_dsa",
    "ml-kem",
    "ml_kem",
    "x25519-dalek",
    "x25519_dalek",
    "persica-server",
    "persica_server",
    "carozo-crypto",
    "carozo_crypto",
    "persica-tls",
    "persica_tls",
    "sha2",
    "sha3",
    "shake",
    "p256",
    "p384",
    "rsa",
    "libc",
    "std::fs",
    "std::net",
    "std::process",
    "std::env",
    "std::io",
];

const SERVER_FORBIDDEN_NAMES: &[&str] = &[
    "cc",
    "cmake",
    "bindgen",
    "pkg-config",
    "nasm-rs",
    "autotools",
    "meson",
    "vcpkg",
    "ring",
    "aws-lc-sys",
    "aws-lc-rs",
    "openssl",
    "openssl-sys",
    "libsqlite3-sys",
    "libpq-sys",
    "libz-sys",
    "zstd-sys",
    "bzip2-sys",
    "curl-sys",
    "boring-sys",
    "libsodium-sys",
    "regex",
    "regex-automata",
    "regex-syntax",
    "regex-lite",
    "fancy-regex",
];

const PUBLISHABLE_CRATES: &[&str] = &["carozo", "carozo-crypto"];
const UNPUBLISHED_CRATES: &[&str] = &["persica-tls", "persica-server", "persica-testkit", "xtask"];

/// Only verification tools can use the advisory exception for older `rsa` releases.
pub(crate) const RSA_ADVISORY: &str = "RUSTSEC-2023-0071";
/// Only verification tools can use the advisory exception for `chrono`.
pub(crate) const CHRONO_ADVISORY: &str = "RUSTSEC-2026-0543";

/// Runs the dependency and architectural boundary gates against `root`.
///
/// # Errors
///
/// Returns an error string detailing the first violated gate rule.
pub fn run(root: &Path) -> Result<(), String> {
    check_core_allowlist(root)?;
    check_entropy(root)?;
    check_pure_sources(root)?;
    check_ports(root)?;
    check_server_dependencies(root)?;
    check_server_http1_isolation(root)?;
    let meta = load_workspace_metadata(root)?;
    check_workspace_publishability(&meta)?;
    check_release_dependencies(root, &meta)?;
    println!(
        "gate-deps: ok: verified the core allowlist, entropy restrictions, pure sources, ports, \
         server dependencies, HTTP/2 isolation, publishability, and advisory exceptions"
    );
    Ok(())
}

/// Parses an allowlist file, ignoring blank lines and `#` comment lines.
fn parse_allowlist(text: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(first) = trimmed.split_whitespace().next() {
            set.insert(first.to_owned());
        }
    }
    set
}

/// Check 1: exact `carozo` dependency set equality with `crates/xtask/core-deps.allow`.
fn check_core_allowlist(root: &Path) -> Result<(), String> {
    let allowlist_path = root.join(ALLOWLIST_REL_PATH);
    let allow_text = fs::read_to_string(&allowlist_path).map_err(|err| {
        format!(
            "gate-deps: FAILED: allowlist {} is unreadable: {err}",
            allowlist_path.display()
        )
    })?;
    let allow = parse_allowlist(&allow_text);

    let mut lock_names = cargo_tree_packages(root, "carozo", "normal,build", false, true)?;
    if !lock_names.remove("carozo") {
        return Err(
            "gate-deps: FAILED: cargo tree returned no entry for carozo, so the gate cannot compare a set"
                .to_owned(),
        );
    }

    let missing_from_lock: Vec<&String> = allow.difference(&lock_names).collect();
    let missing_from_allow: Vec<&String> = lock_names.difference(&allow).collect();

    if missing_from_lock.is_empty() && missing_from_allow.is_empty() {
        return Ok(());
    }

    let mut msg = String::from(
        "gate-deps: FAILED\n\
         gate-deps: rule: the carozo dependency set must equal crates/xtask/core-deps.allow\n\
         gate-deps: in allowlist and not in Cargo.lock:\n",
    );
    if missing_from_lock.is_empty() {
        msg.push_str("  (none)\n");
    } else {
        for name in missing_from_lock {
            msg.push_str(&format!("  {name}\n"));
        }
    }
    msg.push_str("gate-deps: in Cargo.lock and not in allowlist:\n");
    if missing_from_allow.is_empty() {
        msg.push_str("  (none)\n");
    } else {
        for name in missing_from_allow {
            msg.push_str(&format!("  {name}\n"));
        }
    }
    Err(msg)
}

/// Check 2: zero entropy crates across all features of `carozo` and `carozo-crypto`.
fn check_entropy(root: &Path) -> Result<(), String> {
    for crate_name in ["carozo", "carozo-crypto"] {
        let names = cargo_tree_packages(root, crate_name, "normal,build,features", true, true)?;
        if !names.contains(crate_name) {
            return Err(format!(
                "gate-deps: FAILED: cargo tree returned no entry for {crate_name}"
            ));
        }
        let hits: Vec<&&str> = ENTROPY_NAMES
            .iter()
            .filter(|name| names.contains(**name))
            .collect();
        if !hits.is_empty() {
            let joined = hits.iter().map(|s| **s).collect::<Vec<_>>().join(", ");
            return Err(format!(
                "gate-deps: FAILED: {crate_name} feature-expanded dependency set contains forbidden entropy crates: {joined}"
            ));
        }
    }
    Ok(())
}

/// Check 3: pure-source ambient IO and grouped `use std::{...}` scan.
fn check_pure_sources(root: &Path) -> Result<(), String> {
    let carozo_src = root.join("crates/carozo/src");
    let crypto_src = root.join("crates/carozo-crypto/src");
    if !carozo_src.is_dir() || !crypto_src.is_dir() {
        return Err("gate-deps: FAILED: pure crate source directories are missing".to_owned());
    }
    let mut files = collect_rs_files(&carozo_src)?;
    files.extend(collect_rs_files(&crypto_src)?);
    files.sort();
    if files.is_empty() {
        return Err(
            "gate-deps: FAILED: no Rust source files were found under carozo or carozo-crypto"
                .to_owned(),
        );
    }

    for file in files {
        let text = fs::read_to_string(&file)
            .map_err(|err| format!("gate-deps: FAILED: cannot read {}: {err}", file.display()))?;
        let hits = scan_pure_source(&text);
        if !hits.is_empty() {
            return Err(format!(
                "gate-deps: FAILED: carozo and carozo-crypto must perform no ambient IO and name no runtime, driver, or entropy crate:\n{}:\n{}",
                file.display(),
                hits.join("\n")
            ));
        }
    }
    Ok(())
}

/// Scans one pure-crate Rust source file for forbidden ambient IO tokens,
/// `rand::`, and grouped `use std::{...}` / `use std::time::{...}` imports.
fn scan_pure_source(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut in_std = false;
    let mut in_time = false;
    let mut depth: i32 = 0;

    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        for word in PURE_WORD_NAMES {
            if contains_word(line, word) {
                hits.push(format!("{lineno}:{line}"));
                break;
            }
        }
        if contains_rand_path(line) {
            hits.push(format!("{lineno}:{line}"));
        }

        let mut scan_slice = line;
        if !in_std && let Some(rest) = match_grouped_use_prefix(line, "std::{") {
            in_std = true;
            depth = 0;
            scan_slice = rest;
        } else if !in_time && let Some(rest) = match_grouped_use_prefix(line, "std::time::{") {
            in_time = true;
            depth = 0;
            scan_slice = rest;
        }

        if in_std {
            if GROUPED_STD_FORBIDDEN
                .iter()
                .any(|tok| contains_word(scan_slice, tok))
            {
                hits.push(format!("{lineno}:{line}"));
            }
            for byte in scan_slice.bytes() {
                if byte == b'{' {
                    depth += 1;
                } else if byte == b'}' {
                    depth -= 1;
                    if depth <= 0 {
                        in_std = false;
                        depth = 0;
                        break;
                    }
                }
            }
        } else if in_time {
            if GROUPED_TIME_FORBIDDEN
                .iter()
                .any(|tok| contains_word(scan_slice, tok))
            {
                hits.push(format!("{lineno}:{line}"));
            }
            for byte in scan_slice.bytes() {
                if byte == b'{' {
                    depth += 1;
                } else if byte == b'}' {
                    depth -= 1;
                    if depth <= 0 {
                        in_time = false;
                        depth = 0;
                        break;
                    }
                }
            }
        }
    }
    hits
}

/// Check 4: port trait technology neutrality scan across `crates/carozo/src`.
fn check_ports(root: &Path) -> Result<(), String> {
    let core_src = root.join("crates/carozo/src");
    let files = collect_rs_files(&core_src)?;
    for file in files {
        let text = fs::read_to_string(&file)
            .map_err(|err| format!("gate-deps: FAILED: cannot read {}: {err}", file.display()))?;
        if !declares_pub_trait(&text) {
            continue;
        }
        let hits = scan_port_file(&text);
        if !hits.is_empty() {
            return Err(format!(
                "gate-deps: FAILED: port declaration file must name no technology, driver, runtime, crypto library, or IO module:\n{}:\n{}",
                file.display(),
                hits.join("\n")
            ));
        }
    }
    Ok(())
}

/// Scans one port-trait file for any forbidden technology identifier.
fn scan_port_file(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        for name in PORT_NAMES {
            if contains_word(line, name) {
                hits.push(format!("{}:{line}", idx + 1));
                break;
            }
        }
    }
    hits
}

/// Returns `true` when any line declares a `pub` (or `pub(...)`) `trait`.
fn declares_pub_trait(text: &str) -> bool {
    text.lines().any(line_has_pub_trait)
}

fn line_has_pub_trait(line: &str) -> bool {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        let starts_at_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace();
        if starts_at_boundary && bytes[i..].starts_with(b"pub") {
            let mut j = i + 3;
            if j < n && bytes[j].is_ascii_alphanumeric() {
                i += 1;
                continue;
            }
            if j < n && bytes[j] == b'_' {
                i += 1;
                continue;
            }
            let mut k = j;
            while k < n && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < n && bytes[k] == b'(' {
                k += 1;
                while k < n && bytes[k] != b')' {
                    k += 1;
                }
                if k >= n {
                    return false;
                }
                j = k + 1;
            }
            if j < n && bytes[j].is_ascii_whitespace() {
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes[j..].starts_with(b"trait") {
                    let after = j + 5;
                    if after == n || bytes[after].is_ascii_whitespace() {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Check 5: zero C, assembly, or `regex` crates in `persica-server`.
fn check_server_dependencies(root: &Path) -> Result<(), String> {
    let names = cargo_tree_packages(root, "persica-server", "normal,build", false, true)?;
    if !names.contains("persica-server") {
        return Err(
            "gate-deps: FAILED: cargo tree returned no entry for persica-server".to_owned(),
        );
    }
    let hits: Vec<&&str> = SERVER_FORBIDDEN_NAMES
        .iter()
        .filter(|name| names.contains(**name))
        .collect();
    if !hits.is_empty() {
        let joined = hits.iter().map(|s| **s).collect::<Vec<_>>().join(", ");
        return Err(format!(
            "gate-deps: FAILED: persica-server contains forbidden C, assembly, or regex crates: {joined}"
        ));
    }
    Ok(())
}

/// Check 6: inbound HTTP/2-only and outbound HTTP/1.1 isolation across `persica-server`.
fn check_server_http1_isolation(root: &Path) -> Result<(), String> {
    let server_src = root.join("crates/persica-server/src");
    if !server_src.is_dir() {
        return Err("gate-deps: FAILED: server source directory is missing".to_owned());
    }
    let files = collect_rs_files(&server_src)?;
    if files.is_empty() {
        return Err(
            "gate-deps: FAILED: no Rust source files were found under persica-server".to_owned(),
        );
    }

    let outbound_http = server_src.join("outbound_http.rs");
    let http2_transport = server_src.join("http2_transport.rs");

    for file in files {
        let allow_outbound_http1 = file == outbound_http;
        let allow_http1_alpn = file == outbound_http || file == http2_transport;
        let text = fs::read_to_string(&file)
            .map_err(|err| format!("gate-deps: FAILED: cannot read {}: {err}", file.display()))?;
        let hits = scan_http1_isolation(&text, allow_outbound_http1, allow_http1_alpn);
        if !hits.is_empty() {
            return Err(format!(
                "gate-deps: FAILED: inbound persica-server listeners must remain HTTP/2-only and outbound HTTP/1.1 fallback is confined strictly to outbound_http.rs and http2_transport.rs:\n{}:\n{}",
                file.display(),
                hits.join("\n")
            ));
        }
    }
    Ok(())
}

/// Grouped import context tracked across lines while scanning HTTP/1.1 isolation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ImportGroupKind {
    None,
    ServerConn,
    ClientConn,
    Server,
    Hyper,
    Client,
}

/// Cross-line lexer state for Rust 2024 comments and string literals.
struct Rust2024LexerState {
    block_depth: usize,
    in_str: bool,
    str_esc: bool,
    in_raw_str: bool,
    raw_hashes: usize,
    current_str_literal: String,
    alpn_literal_hit: bool,
}

impl Rust2024LexerState {
    fn new() -> Self {
        Self {
            block_depth: 0,
            in_str: false,
            str_esc: false,
            in_raw_str: false,
            raw_hashes: 0,
            current_str_literal: String::new(),
            alpn_literal_hit: false,
        }
    }

    /// Lexes one line into `(code_without_comments, norm_without_literals, saw_http11_alpn)`.
    fn lex_line(&mut self, raw: &str) -> (String, String, bool) {
        let bytes = raw.as_bytes();
        let n = bytes.len();
        let mut code = String::with_capacity(n);
        let mut norm = String::with_capacity(n);
        self.alpn_literal_hit = false;

        let mut i = 0;
        while i < n {
            if self.block_depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    self.block_depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    self.block_depth -= 1;
                    if self.block_depth == 0 {
                        code.push(' ');
                        norm.push(' ');
                    }
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }

            if self.in_str {
                let ch = next_char(raw, i);
                let ch_len = ch.len_utf8();
                code.push(ch);
                if self.str_esc {
                    self.str_esc = false;
                    self.current_str_literal.push(ch);
                } else if ch == '\\' {
                    self.str_esc = true;
                } else if ch == '"' {
                    self.in_str = false;
                    if self.current_str_literal == "http/1.1" {
                        self.alpn_literal_hit = true;
                    }
                    self.current_str_literal.clear();
                } else {
                    self.current_str_literal.push(ch);
                }
                i += ch_len;
                continue;
            }

            if self.in_raw_str {
                let ch = next_char(raw, i);
                let ch_len = ch.len_utf8();
                code.push(ch);
                if ch == '"' && has_exact_hashes(bytes, i + 1, self.raw_hashes) {
                    for _ in 0..self.raw_hashes {
                        code.push('#');
                    }
                    if self.current_str_literal == "http/1.1" {
                        self.alpn_literal_hit = true;
                    }
                    self.current_str_literal.clear();
                    i += 1 + self.raw_hashes;
                    self.in_raw_str = false;
                    self.raw_hashes = 0;
                    continue;
                }
                self.current_str_literal.push(ch);
                i += ch_len;
                continue;
            }

            // Outside comments and string literals.
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                break;
            }
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                self.block_depth = 1;
                i += 2;
                continue;
            }

            // Byte character literal `b'...'`.
            if bytes[i] == b'b'
                && (i == 0 || !is_ident_byte(bytes[i - 1]))
                && i + 1 < n
                && bytes[i + 1] == b'\''
                && let Some(char_len) = match_char_literal(raw, i + 1)
            {
                code.push_str(&raw[i..i + 1 + char_len]);
                norm.push(' ');
                i += 1 + char_len;
                continue;
            }

            // Character literal `'...'` (distinct from lifetimes `'a`).
            if bytes[i] == b'\'' {
                if let Some(char_len) = match_char_literal(raw, i) {
                    code.push_str(&raw[i..i + char_len]);
                    norm.push(' ');
                    i += char_len;
                    continue;
                }
                code.push('\'');
                norm.push('\'');
                i += 1;
                continue;
            }

            // Raw strings (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) vs raw identifiers (`r#type`).
            if bytes[i] == b'r' {
                let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
                let is_bc_prefix = i > 0
                    && matches!(bytes[i - 1], b'b' | b'c')
                    && (i == 1 || !is_ident_byte(bytes[i - 2]));
                if !prev_is_ident || is_bc_prefix {
                    let mut j = i + 1;
                    while j < n && bytes[j] == b'#' {
                        j += 1;
                    }
                    if j < n && bytes[j] == b'"' {
                        self.in_raw_str = true;
                        self.raw_hashes = j - (i + 1);
                        self.current_str_literal.clear();
                        code.push_str(&raw[i..=j]);
                        norm.push(' ');
                        i = j + 1;
                        continue;
                    }
                    // Raw identifier `r#ident`: emit cleanly without entering raw string state.
                    if !prev_is_ident && j == i + 2 && j < n && is_ident_byte(bytes[j]) {
                        let mut end = j;
                        while end < n && is_ident_byte(bytes[end]) {
                            end += 1;
                        }
                        code.push_str(&raw[i..end]);
                        norm.push_str(&raw[i..end]);
                        i = end;
                        continue;
                    }
                }
            }

            // Normal, byte (`b"..."`), or C (`c"..."`) string start.
            if bytes[i] == b'"' {
                self.in_str = true;
                self.str_esc = false;
                self.current_str_literal.clear();
                code.push('"');
                norm.push(' ');
                i += 1;
                continue;
            }

            let ch = next_char(raw, i);
            code.push(ch);
            norm.push(ch);
            i += ch.len_utf8();
        }

        // A trailing backslash escapes the newline inside a multi-line string.
        self.str_esc = false;
        let saw_alpn = self.alpn_literal_hit || code.contains("\"http/1.1\"");
        (code, collapse_path_spaces(&norm), saw_alpn)
    }
}

/// Scans one server source file for HTTP/1.1 isolation violations.
pub(crate) fn scan_http1_isolation(
    text: &str,
    allow_outbound_http1: bool,
    allow_http1_alpn: bool,
) -> Vec<String> {
    let mut hits = Vec::new();
    let mut lexer = Rust2024LexerState::new();
    let mut group_kind = ImportGroupKind::None;
    let mut depth: i32 = 0;

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let (_code, norm, saw_alpn) = lexer.lex_line(raw);

        // 1. Inbound server HTTP/1.1, auto, or wildcard builders are forbidden everywhere.
        if contains_prefix_word(&norm, "server::conn::http1")
            || contains_prefix_word(&norm, "server::conn::auto")
            || norm.contains("server::conn::*")
            || contains_boundary_prefix(&norm, "server::*")
            || contains_boundary_word(&norm, "conn::auto")
            || has_use_target(&norm, "server::conn")
            || has_use_target(&norm, "hyper::server")
        {
            hits.push(format!("inbound:{lineno}:{raw}"));
        }
        if allow_outbound_http1
            && (contains_boundary_word(&norm, "hyper::server")
                || contains_boundary_prefix(&norm, "server::{"))
        {
            hits.push(format!("inbound:{lineno}:{raw}"));
        }

        if group_kind == ImportGroupKind::None
            && let Some(rest) = after_substring(&norm, "server::conn::")
            && rest.starts_with('{')
        {
            group_kind = ImportGroupKind::ServerConn;
            depth = 0;
            check_group_text(
                group_kind,
                rest,
                lineno,
                raw,
                allow_outbound_http1,
                &mut hits,
            );
            update_group_depth(rest, &mut group_kind, &mut depth);
        } else if group_kind == ImportGroupKind::None
            && let Some(rest) = after_substring(&norm, "server::")
            && rest.starts_with('{')
        {
            group_kind = ImportGroupKind::Server;
            depth = 0;
            check_group_text(
                group_kind,
                rest,
                lineno,
                raw,
                allow_outbound_http1,
                &mut hits,
            );
            update_group_depth(rest, &mut group_kind, &mut depth);
        } else if group_kind == ImportGroupKind::None
            && let Some(rest) = after_substring(&norm, "hyper::")
            && rest.starts_with('{')
        {
            group_kind = ImportGroupKind::Hyper;
            depth = 0;
            check_group_text(
                group_kind,
                rest,
                lineno,
                raw,
                allow_outbound_http1,
                &mut hits,
            );
            update_group_depth(rest, &mut group_kind, &mut depth);
        } else if matches!(
            group_kind,
            ImportGroupKind::ServerConn | ImportGroupKind::Server | ImportGroupKind::Hyper
        ) {
            check_group_text(
                group_kind,
                &norm,
                lineno,
                raw,
                allow_outbound_http1,
                &mut hits,
            );
            update_group_depth(&norm, &mut group_kind, &mut depth);
        }

        // 2. Outbound HTTP/1.1 client builders are confined strictly to outbound_http.rs.
        if !allow_outbound_http1 {
            if contains_prefix_word(&norm, "client::conn::http1")
                || norm.contains("client::conn::*")
                || contains_boundary_prefix(&norm, "client::*")
                || contains_boundary_word(&norm, "conn::http1")
                || has_use_target(&norm, "client::conn")
                || contains_word(&norm, "http1")
            {
                hits.push(format!("outbound:{lineno}:{raw}"));
            }
            if group_kind == ImportGroupKind::None
                && let Some(rest) = after_substring(&norm, "client::conn::")
                && rest.starts_with('{')
            {
                group_kind = ImportGroupKind::ClientConn;
                depth = 0;
                check_group_text(
                    group_kind,
                    rest,
                    lineno,
                    raw,
                    allow_outbound_http1,
                    &mut hits,
                );
                update_group_depth(rest, &mut group_kind, &mut depth);
            } else if group_kind == ImportGroupKind::None
                && let Some(rest) = after_substring(&norm, "client::")
                && rest.starts_with('{')
            {
                group_kind = ImportGroupKind::Client;
                depth = 0;
                check_group_text(
                    group_kind,
                    rest,
                    lineno,
                    raw,
                    allow_outbound_http1,
                    &mut hits,
                );
                update_group_depth(rest, &mut group_kind, &mut depth);
            } else if matches!(
                group_kind,
                ImportGroupKind::ClientConn | ImportGroupKind::Client
            ) {
                check_group_text(
                    group_kind,
                    &norm,
                    lineno,
                    raw,
                    allow_outbound_http1,
                    &mut hits,
                );
                update_group_depth(&norm, &mut group_kind, &mut depth);
            }
        }

        // 3. The http/1.1 ALPN token is confined to http2_transport.rs and outbound_http.rs.
        if !allow_http1_alpn && saw_alpn {
            hits.push(format!("alpn:{lineno}:{raw}"));
        }
    }

    hits
}

fn check_group_text(
    kind: ImportGroupKind,
    text: &str,
    lineno: usize,
    raw: &str,
    allow_outbound_http1: bool,
    hits: &mut Vec<String>,
) {
    match kind {
        ImportGroupKind::None => {}
        ImportGroupKind::ServerConn => {
            if contains_word(text, "http1") || contains_word(text, "auto") || text.contains('*') {
                hits.push(format!("inbound:{lineno}:{raw}"));
            }
        }
        ImportGroupKind::ClientConn => {
            if contains_word(text, "http1") || text.contains('*') {
                hits.push(format!("outbound:{lineno}:{raw}"));
            }
        }
        ImportGroupKind::Server => {
            if contains_word(text, "http1")
                || contains_word(text, "auto")
                || text.contains('*')
                || has_bare_segment(text, "conn")
            {
                hits.push(format!("inbound:{lineno}:{raw}"));
            }
        }
        ImportGroupKind::Hyper => {
            if contains_word(text, "http1")
                || contains_word(text, "auto")
                || text.contains('*')
                || has_bare_segment(text, "server")
                || (allow_outbound_http1 && contains_word(text, "server"))
            {
                hits.push(format!("inbound:{lineno}:{raw}"));
            }
        }
        ImportGroupKind::Client => {
            if contains_word(text, "http1") || text.contains('*') || has_bare_segment(text, "conn")
            {
                hits.push(format!("outbound:{lineno}:{raw}"));
            }
        }
    }
}

fn update_group_depth(text: &str, kind: &mut ImportGroupKind, depth: &mut i32) {
    for byte in text.bytes() {
        if byte == b'{' {
            *depth += 1;
        } else if byte == b'}' {
            *depth -= 1;
            if *depth <= 0 {
                *kind = ImportGroupKind::None;
                *depth = 0;
                break;
            }
        }
    }
}

/// Check 7: workspace publishability policy.
pub(crate) fn check_workspace_publishability(meta: &WorkspaceMetadata) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for pkg in &meta.packages {
        seen.insert(pkg.name.as_str());
        if PUBLISHABLE_CRATES.contains(&pkg.name.as_str()) {
            if pkg.publish.is_some() {
                return Err(format!(
                    "gate-deps: FAILED: pure core crate '{}' must remain publishable (omit publish = false)",
                    pkg.name
                ));
            }
            if pkg.description.as_deref().unwrap_or("").trim().is_empty() {
                return Err(format!(
                    "gate-deps: FAILED: publishable crate '{}' is missing package.description",
                    pkg.name
                ));
            }
            if pkg.license.as_deref().unwrap_or("").trim().is_empty() {
                return Err(format!(
                    "gate-deps: FAILED: publishable crate '{}' is missing package.license",
                    pkg.name
                ));
            }
            if pkg.repository.as_deref().unwrap_or("").trim().is_empty() {
                return Err(format!(
                    "gate-deps: FAILED: publishable crate '{}' is missing package.repository",
                    pkg.name
                ));
            }
            if pkg.readme.as_deref().unwrap_or("").trim().is_empty() {
                return Err(format!(
                    "gate-deps: FAILED: publishable crate '{}' is missing package.readme",
                    pkg.name
                ));
            }
            if pkg.keywords.is_empty() || pkg.categories.is_empty() {
                return Err(format!(
                    "gate-deps: FAILED: publishable crate '{}' must declare non-empty keywords and categories",
                    pkg.name
                ));
            }
            for dep in &pkg.dependencies {
                if dep.path.is_some() && dep.kind.as_deref() != Some("dev") {
                    let req = dep.req.trim();
                    if req.is_empty() || req == "*" {
                        return Err(format!(
                            "gate-deps: FAILED: publishable crate '{}' has unversioned path dependency '{}'",
                            pkg.name, dep.name
                        ));
                    }
                }
            }
        } else {
            let is_unpublished = matches!(pkg.publish.as_deref(), Some([]));
            if !is_unpublished {
                return Err(format!(
                    "gate-deps: FAILED: workspace crate '{}' must declare publish = false",
                    pkg.name
                ));
            }
        }
    }

    for required in PUBLISHABLE_CRATES.iter().chain(UNPUBLISHED_CRATES.iter()) {
        if !seen.contains(required) {
            return Err(format!(
                "gate-deps: FAILED: expected workspace member '{required}' is missing from Cargo metadata"
            ));
        }
    }
    Ok(())
}

/// Check 8 excludes only the verification tools as roots. If a release crate
/// depends on a tool, the check still covers its transitive dependencies.
fn check_release_dependencies(root: &Path, meta: &WorkspaceMetadata) -> Result<(), String> {
    for package in &meta.packages {
        if matches!(package.name.as_str(), "persica-testkit" | "xtask") {
            continue;
        }
        for (name, version) in release_tree(root, &package.name)? {
            if let Some(advisory) = tooling_advisory(&name, &version) {
                return Err(format!(
                    "gate-deps: FAILED: {} depends on {name} {version}. Only verification tools can use the {advisory} exception.",
                    package.name
                ));
            }
        }
    }
    Ok(())
}

/// Matches the affected ranges so a lockfile update cannot bypass the check.
fn tooling_advisory(name: &str, version: &str) -> Option<&'static str> {
    match name {
        "chrono" => Some(CHRONO_ADVISORY),
        "rsa" if !rsa_is_patched(version) => Some(RSA_ADVISORY),
        _ => None,
    }
}

/// RustSec lists `0.10.0` as the first patched release. Cargo validates
/// version syntax. Reject missing components and prereleases of `0.10.0`.
fn rsa_is_patched(version: &str) -> bool {
    let mut parts = version.split(['.', '-', '+']);
    let mut number = || parts.next()?.parse::<u64>().ok();
    let (Some(major), Some(minor), Some(patch)) = (number(), number(), number()) else {
        return false;
    };
    (major, minor, patch) >= (0, 10, 0) && !version.starts_with("0.10.0-")
}

/// Recursively collects all `.rs` files under `dir` in sorted order.
fn collect_rs_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    collect_rs_files_inner(dir, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_rs_files_inner(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| format!("failed to read directory entry in {}: {err}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|err| format!("failed to stat {}: {err}", path.display()))?;
        if file_type.is_dir() {
            collect_rs_files_inner(&path, out)?;
        } else if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn next_char(s: &str, idx: usize) -> char {
    s[idx..].chars().next().expect("idx is at a UTF-8 boundary")
}

fn has_exact_hashes(bytes: &[u8], start: usize, count: usize) -> bool {
    if start + count > bytes.len() {
        return false;
    }
    bytes[start..start + count].iter().all(|&b| b == b'#')
}

/// Attempts to match a Rust character literal starting at `raw[start] == '\''`.
/// Returns the byte length of the literal (including both single quotes) if valid.
fn match_char_literal(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let n = bytes.len();
    if start >= n || bytes[start] != b'\'' {
        return None;
    }
    if start + 1 >= n {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        // Escaped character literal.
        if start + 2 >= n {
            return None;
        }
        match bytes[start + 2] {
            b'x' => {
                if start + 5 < n
                    && bytes[start + 3].is_ascii_hexdigit()
                    && bytes[start + 4].is_ascii_hexdigit()
                    && bytes[start + 5] == b'\''
                {
                    return Some(6);
                }
                None
            }
            b'u' => {
                if start + 3 < n && bytes[start + 3] == b'{' {
                    let mut j = start + 4;
                    let mut hex_count = 0;
                    while j < n && bytes[j] != b'}' {
                        if bytes[j].is_ascii_hexdigit() {
                            hex_count += 1;
                        } else if bytes[j] != b'_' {
                            return None;
                        }
                        j += 1;
                    }
                    if hex_count > 0 && j + 1 < n && bytes[j] == b'}' && bytes[j + 1] == b'\'' {
                        return Some(j + 2 - start);
                    }
                }
                None
            }
            _ => {
                if start + 3 < n && bytes[start + 3] == b'\'' {
                    Some(4)
                } else {
                    None
                }
            }
        }
    } else {
        // Single UTF-8 scalar character literal, such as `'"'` or `'—'`.
        let ch = next_char(raw, start + 1);
        if ch == '\'' || ch == '\n' || ch == '\r' {
            return None;
        }
        let end = start + 1 + ch.len_utf8();
        if end < n && bytes[end] == b'\'' {
            Some(end + 1 - start)
        } else {
            None
        }
    }
}

/// Collapses ASCII spaces and tabs immediately surrounding `::`.
fn collapse_path_spaces(input: &str) -> String {
    let bytes = input.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    while i < n {
        if bytes[i] == b':' && i + 1 < n && bytes[i + 1] == b':' {
            while out.ends_with(' ') || out.ends_with('\t') {
                out.pop();
            }
            out.push_str("::");
            i += 2;
            while i < n && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
        } else {
            let ch = next_char(input, i);
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Returns `true` when `needle` appears in `haystack` bounded on both sides by
/// non-identifier bytes (matching `grep -wF`).
fn contains_word(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || h.len() < nb.len() {
        return false;
    }
    let mut pos = 0;
    while let Some(rel) = haystack[pos..].find(needle) {
        let start = pos + rel;
        let end = start + nb.len();
        let left_ok = start == 0 || !is_ident_byte(h[start - 1]);
        let right_ok = end == h.len() || !is_ident_byte(h[end]);
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Matches `needle` with only a right-side non-identifier boundary (matching
/// patterns like `server::conn::http1([^A-Za-z0-9_]|$)`).
fn contains_prefix_word(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let nb = needle.as_bytes();
    let mut pos = 0;
    while let Some(rel) = haystack[pos..].find(needle) {
        let start = pos + rel;
        let end = start + nb.len();
        if end == h.len() || !is_ident_byte(h[end]) {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Matches `needle` with only a left-side non-identifier boundary (matching
/// patterns like `(^|[^A-Za-z0-9_])server::\*`).
fn contains_boundary_prefix(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let mut pos = 0;
    while let Some(rel) = haystack[pos..].find(needle) {
        let start = pos + rel;
        if start == 0 || !is_ident_byte(h[start - 1]) {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Matches `needle` bounded on both sides by non-identifier bytes.
fn contains_boundary_word(haystack: &str, needle: &str) -> bool {
    contains_word(haystack, needle)
}

/// Matches `(^|[^A-Za-z0-9_])rand::`.
fn contains_rand_path(line: &str) -> bool {
    contains_boundary_prefix(line, "rand::")
}

/// Matches `(^|[ \t])use[ \t]+(::)?<target>` and returns the slice starting at `{`.
fn match_grouped_use_prefix<'a>(line: &'a str, target: &str) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        let boundary = i == 0 || matches!(bytes[i - 1], b' ' | b'\t');
        if boundary && bytes[i..].starts_with(b"use") {
            let mut j = i + 3;
            if j < n && matches!(bytes[j], b' ' | b'\t') {
                while j < n && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if bytes[j..].starts_with(b"::") {
                    j += 2;
                }
                if line[j..].starts_with(target) {
                    let brace_pos = j + target.len() - 1;
                    return Some(&line[brace_pos..]);
                }
            }
        }
        i += 1;
    }
    None
}

/// Matches `(^|[ \t])use[ \t]+[^;]*<target>([ \t]*(;|as[ \t]))`.
fn has_use_target(line: &str, target: &str) -> bool {
    let bytes = line.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        let boundary = i == 0 || matches!(bytes[i - 1], b' ' | b'\t');
        if boundary && bytes[i..].starts_with(b"use") {
            let mut j = i + 3;
            if j < n && matches!(bytes[j], b' ' | b'\t') {
                while j < n && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                let stmt_end = line[j..].find(';').map_or(n, |off| j + off + 1);
                let stmt = &line[j..stmt_end];
                let mut search = 0;
                while let Some(rel) = stmt[search..].find(target) {
                    let after = search + rel + target.len();
                    let rest = stmt[after..].trim_start_matches([' ', '\t']);
                    if rest.starts_with(';') || rest.starts_with("as ") || rest.starts_with("as\t")
                    {
                        return true;
                    }
                    search = search + rel + 1;
                }
            }
        }
        i += 1;
    }
    false
}

/// Matches `(^|[^A-Za-z0-9_:])<seg>([ \t]*(,|}|;|as[ \t]|$))`.
fn has_bare_segment(text: &str, seg: &str) -> bool {
    let bytes = text.as_bytes();
    let mut pos = 0;
    while let Some(rel) = text[pos..].find(seg) {
        let start = pos + rel;
        let left_ok = start == 0 || (!is_ident_byte(bytes[start - 1]) && bytes[start - 1] != b':');
        let rest = text[start + seg.len()..].trim_start_matches([' ', '\t']);
        let right_ok = rest.is_empty()
            || rest.starts_with(',')
            || rest.starts_with('}')
            || rest.starts_with(';')
            || rest.starts_with("as ")
            || rest.starts_with("as\t");
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Returns the suffix of `haystack` immediately after the last match of `needle`
/// (matching awk's greedy `sub(/^.*<needle>/, "", rest)`).
fn after_substring<'a>(haystack: &'a str, needle: &str) -> Option<&'a str> {
    let idx = haystack.rfind(needle)?;
    Some(&haystack[idx + needle.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cargo_meta::{DependencyMeta, PackageMeta};

    #[test]
    fn advisory_exceptions_cover_only_the_affected_versions() {
        for version in ["0.8.2", "0.9.10", "0.9.11", "0.10", "0.10.0-rc.1"] {
            assert_eq!(tooling_advisory("rsa", version), Some("RUSTSEC-2023-0071"));
        }
        for version in ["0.10.0", "0.10.0+build-1", "0.10.1-rc.1", "1.0.0"] {
            assert_eq!(tooling_advisory("rsa", version), None);
        }
        for version in ["0.4.45", "0.4.46"] {
            assert_eq!(
                tooling_advisory("chrono", version),
                Some("RUSTSEC-2026-0543")
            );
        }
        assert_eq!(tooling_advisory("chrono-tz", "0.4.45"), None);
    }

    #[test]
    fn allowlist_parser_ignores_comments_and_blank_lines() {
        let parsed = parse_allowlist("# comment\n\nbase64\n  serde  # note\nzeroize\n");
        let expected: BTreeSet<String> = ["base64", "serde", "zeroize"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(parsed, expected);
    }

    #[test]
    fn pure_source_scanner_catches_direct_and_grouped_imports() {
        assert!(scan_pure_source("use core::fmt;\nfn ok() {}\n").is_empty());
        assert!(!scan_pure_source("use std::fs::File;\n").is_empty());
        assert!(!scan_pure_source("let x = rand::random::<u8>();\n").is_empty());
        assert!(
            !scan_pure_source("use std::{\n    collections::BTreeMap,\n    io::Read,\n};\n")
                .is_empty()
        );
        assert!(!scan_pure_source("use ::std::time::{Duration, SystemTime};\n").is_empty());
        assert!(scan_pure_source("use std::time::Duration;\n").is_empty());
        assert!(scan_pure_source("let brand = 42;\n").is_empty());
    }

    #[test]
    fn port_scanner_detects_pub_traits_and_forbidden_tech() {
        assert!(declares_pub_trait("pub trait Store {}"));
        assert!(declares_pub_trait("pub(crate) trait Clock {}"));
        assert!(!declares_pub_trait("struct Private {}"));
        assert!(scan_port_file("pub trait Store { fn get(&self); }").is_empty());
        assert!(!scan_port_file("use sqlx::PgPool;\npub trait Store {}").is_empty());
        assert!(!scan_port_file("use carozo_crypto::sha256;\npub trait Signer {}").is_empty());
    }

    #[test]
    fn http1_lexer_handles_rust_2024_edge_cases() {
        // Nested block comments, line comments, raw strings, byte/C strings, char literals,
        // UTF-8 char literals, lifetimes, and raw identifiers must never confuse lexer state.
        let clean = r###"
// hyper::server::conn::http1::Builder::new();
/* outer /* nested hyper::server::conn::auto */ still comment "http/1.1" */
fn demo<'a>(x: &'a str) -> char {
    let q = '"';
    let bq = b'"';
    let sq = '\'';
    let uq = '\u{22}';
    let em = '—';
    let r#type = "hyper::server::conn::http1";
    let b = b"client::conn::http1";
    let c = c"server::conn::auto";
    let raw = r#"/* not a comment */ server::conn::http1"#;
    let braw = br##"client::conn::http1"##;
    let craw = cr#"conn::auto"#;
    let _ = (x, q, bq, sq, uq, em, r#type, b, c, raw, braw, craw);
    'x'
}
"###;
        assert!(
            scan_http1_isolation(clean, false, false).is_empty(),
            "clean Rust 2024 constructs must not trigger false positives"
        );
    }

    #[test]
    fn http1_lexer_catches_inbound_outbound_whitespace_and_alpn_violations() {
        assert!(
            !scan_http1_isolation("use hyper :: server :: conn :: http1;", false, false).is_empty()
        );
        assert!(!scan_http1_isolation("use hyper::server::conn::auto;", true, true).is_empty());
        assert!(!scan_http1_isolation("use hyper::server::{conn};", false, false).is_empty());
        assert!(!scan_http1_isolation("use hyper::{\n    server,\n};", true, true).is_empty());
        assert!(!scan_http1_isolation("use hyper::client::conn::http1;", false, false).is_empty());
        assert!(scan_http1_isolation("use hyper::client::conn::http1;", true, true).is_empty());
        assert!(!scan_http1_isolation(r#"const A: &[u8] = b"http/1.1";"#, false, false).is_empty());
        assert!(
            !scan_http1_isolation(r##"const A: &str = r#"http/1.1"#;"##, false, false).is_empty()
        );
        assert!(scan_http1_isolation(r#"const A: &[u8] = b"http/1.1";"#, false, true).is_empty());
        assert!(!scan_http1_isolation("let r#http1 = 1;", false, false).is_empty());
        assert!(
            !scan_http1_isolation(
                "use hyper::server::conn::{\n    http2,\n    http1,\n};",
                true,
                true
            )
            .is_empty()
        );
        assert!(
            !scan_http1_isolation("use hyper::client::conn::{\n    http1,\n};", false, false)
                .is_empty()
        );
        assert!(
            scan_http1_isolation("use hyper::client::conn::{\n    http1,\n};", true, true)
                .is_empty()
        );
        assert!(
            !scan_http1_isolation("use hyper::client::{\n    conn,\n};", false, false).is_empty()
        );
    }

    fn mk_pkg(name: &str, publish: Option<Vec<String>>, with_meta: bool) -> PackageMeta {
        PackageMeta {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            manifest_path: PathBuf::from("Cargo.toml"),
            publish,
            description: with_meta.then(|| "desc".to_owned()),
            license: with_meta.then(|| "Apache-2.0".to_owned()),
            repository: with_meta.then(|| "https://example.test/repo".to_owned()),
            readme: with_meta.then(|| "README.md".to_owned()),
            keywords: if with_meta {
                vec!["oauth".to_owned()]
            } else {
                vec![]
            },
            categories: if with_meta {
                vec!["authentication".to_owned()]
            } else {
                vec![]
            },
            dependencies: vec![],
        }
    }

    #[test]
    fn publishability_policy_enforces_split_and_unknown_members() {
        let valid = WorkspaceMetadata {
            packages: vec![
                mk_pkg("carozo", None, true),
                mk_pkg("carozo-crypto", None, true),
                mk_pkg("persica-tls", Some(vec![]), false),
                mk_pkg("persica-server", Some(vec![]), false),
                mk_pkg("persica-testkit", Some(vec![]), false),
                mk_pkg("xtask", Some(vec![]), false),
            ],
            workspace_members: vec![],
            target_directory: PathBuf::from("target"),
        };
        assert!(check_workspace_publishability(&valid).is_ok());

        let mut bad_unknown = valid.clone();
        bad_unknown.packages.push(mk_pkg("extra-tool", None, true));
        assert!(check_workspace_publishability(&bad_unknown).is_err());

        let mut bad_unversioned = valid.clone();
        bad_unversioned.packages[0]
            .dependencies
            .push(DependencyMeta {
                name: "carozo-crypto".to_owned(),
                req: "*".to_owned(),
                kind: None,
                path: Some(PathBuf::from("../carozo-crypto")),
            });
        assert!(check_workspace_publishability(&bad_unversioned).is_err());
    }
}
