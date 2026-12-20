//! Typed Cargo metadata and dependency-tree helpers.
//!
//! This module wraps `cargo metadata` and `cargo tree` behind typed structures
//! so dependency gates, packaging checks, and verification runners share one
//! parsing boundary.
//!
//! # Security Invariant
//!
//! Every Cargo invocation passes `--locked --offline` and executes inside the
//! explicit workspace root directory so no check resolves unpinned registry
//! versions, reaches the network, or operates on an unintended working tree.

use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::process::run_checked;

/// Subset of `cargo metadata --no-deps --format-version 1` used by workspace
/// verification commands.
#[derive(Debug, Clone, Deserialize)]
pub struct WorkspaceMetadata {
    /// Packages declared in the Cargo workspace.
    pub packages: Vec<PackageMeta>,
    /// Package identifiers belonging to the workspace.
    #[allow(dead_code)]
    pub workspace_members: Vec<String>,
    /// Target directory reported by Cargo.
    #[allow(dead_code)]
    pub target_directory: PathBuf,
}

/// Package metadata for one workspace member.
#[derive(Debug, Clone, Deserialize)]
pub struct PackageMeta {
    /// Crate name from `[package].name`.
    pub name: String,
    /// Crate version from `[package].version`.
    #[allow(dead_code)]
    pub version: String,
    /// Absolute path to the package `Cargo.toml`.
    #[allow(dead_code)]
    pub manifest_path: PathBuf,
    /// Allowed publish registries; `None` means publishable to crates.io, and
    /// `Some(vec![])` means `publish = false`.
    pub publish: Option<Vec<String>>,
    /// Package description required for published crates.
    pub description: Option<String>,
    /// SPDX license expression required for published crates.
    pub license: Option<String>,
    /// Repository URL required for published crates.
    pub repository: Option<String>,
    /// README file path required for published crates.
    pub readme: Option<String>,
    /// Search keywords declared by the crate.
    #[serde(default)]
    pub keywords: Vec<String>,
    /// Registry categories declared by the crate.
    #[serde(default)]
    pub categories: Vec<String>,
    /// Direct dependencies declared by the crate.
    #[serde(default)]
    pub dependencies: Vec<DependencyMeta>,
}

/// One dependency entry reported by `cargo metadata`.
#[derive(Debug, Clone, Deserialize)]
pub struct DependencyMeta {
    /// Dependency crate name.
    pub name: String,
    /// Version requirement string.
    pub req: String,
    /// Dependency kind (`None` for normal, `Some("dev")`, or `Some("build")`).
    pub kind: Option<String>,
    /// Local path when declared as a path dependency.
    pub path: Option<PathBuf>,
}

/// Returns the repository root directory derived from `CARGO_MANIFEST_DIR`.
#[must_use]
pub fn workspace_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.join("../..");
    root.canonicalize().unwrap_or(root)
}

/// Returns the effective Cargo target directory for `root`.
#[must_use]
pub fn target_dir(root: &Path) -> PathBuf {
    match env::var_os("CARGO_TARGET_DIR") {
        Some(raw) if !raw.is_empty() => {
            let path = PathBuf::from(raw);
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        }
        _ => root.join("target"),
    }
}

/// Returns the expected path to a compiled workspace binary.
#[must_use]
pub fn workspace_bin(root: &Path, name: &str, release: bool) -> PathBuf {
    let profile = if release { "release" } else { "debug" };
    target_dir(root).join(profile).join(name)
}

/// Loads typed workspace metadata via `cargo metadata --no-deps --format-version 1 --locked --offline`.
///
/// # Errors
///
/// Returns an error string when `cargo metadata` exits with a non-zero status
/// or produces JSON that does not match [`WorkspaceMetadata`].
pub fn load_workspace_metadata(root: &Path) -> Result<WorkspaceMetadata, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args([
        "metadata",
        "--no-deps",
        "--format-version",
        "1",
        "--locked",
        "--offline",
    ]);
    let stdout = run_checked(&mut cmd, "cargo metadata")?;
    serde_json::from_str(&stdout).map_err(|err| format!("failed to parse cargo metadata: {err}"))
}

/// Runs `cargo tree` for `package` and returns the deduplicated set of package
/// names printed in the tree.
///
/// # Errors
///
/// Returns an error string when `cargo tree` fails to execute or exits with a
/// non-zero status.
pub fn cargo_tree_packages(
    root: &Path,
    package: &str,
    edges: &str,
    all_features: bool,
    target_all: bool,
) -> Result<BTreeSet<String>, String> {
    let tree = cargo_tree(root, package, edges, all_features, target_all)?;
    Ok(tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect())
}

/// Returns all normal and build dependencies across features and targets.
/// Preserves each version so that a second copy cannot hide an older one.
pub(crate) fn release_tree(
    root: &Path,
    package: &str,
) -> Result<BTreeSet<(String, String)>, String> {
    let tree = cargo_tree(root, package, "normal,build", true, true)?;
    parse_release_tree(package, &tree)
}

/// Requires a package name and version on every row, including the root.
/// Cargo can append paths and duplicate markers after the version.
fn parse_release_tree(package: &str, tree: &str) -> Result<BTreeSet<(String, String)>, String> {
    let mut packages = BTreeSet::new();
    for line in tree.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        let version = fields
            .next()
            .and_then(|field| field.strip_prefix('v'))
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("cargo tree -p {package} omitted the version of {name}"))?;
        packages.insert((name.to_owned(), version.to_owned()));
    }
    if !packages.iter().any(|(name, _)| name == package) {
        return Err(format!("cargo tree returned no entry for {package}"));
    }
    Ok(packages)
}

/// Reads the locked graph offline with one row per dependency or feature.
fn cargo_tree(
    root: &Path,
    package: &str,
    edges: &str,
    all_features: bool,
    target_all: bool,
) -> Result<String, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root).args(["tree", "-p", package]);
    if all_features {
        cmd.arg("--all-features");
    }
    cmd.args([
        "--edges",
        edges,
        "--prefix",
        "none",
        "--locked",
        "--offline",
    ]);
    if target_all {
        cmd.args(["--target", "all"]);
    }
    cmd.args(["--format", "{p}"]);
    run_checked(&mut cmd, &format!("cargo tree -p {package}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_tree_preserves_distinct_versions_and_ignores_path_suffixes() {
        let tree =
            "server v0.1.0 (/path with spaces)\nrsa v0.10.0\nrsa v0.9.10 (*)\nrsa v0.10.0 (*)";
        assert_eq!(
            parse_release_tree("server", tree).unwrap(),
            BTreeSet::from([
                ("server".to_owned(), "0.1.0".to_owned()),
                ("rsa".to_owned(), "0.10.0".to_owned()),
                ("rsa".to_owned(), "0.9.10".to_owned()),
            ])
        );
    }

    #[test]
    fn release_tree_rejects_missing_roots_and_versions() {
        for tree in [
            "",
            "rsa v0.10.0",
            "server v0.1.0\nrsa",
            "server v0.1.0\nrsa v",
        ] {
            assert!(parse_release_tree("server", tree).is_err());
        }
    }
}
