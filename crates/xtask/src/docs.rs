//! Living documentation, ADR integrity, Red Hat style, planning-leak, and
//! undercover hygiene gate (`cargo xtask docs`).
//!
//! This module parses CommonMark structure once per file using bounded linear
//! scanners with zero regular-expression dependencies and enforces five rule
//! sets:
//! 1. Relative links, GitHub links into this repository on `main`, GFM
//!    heading anchors, and ADR audience isolation.
//! 2. Architecture Decision Record sequential numbering, index bijection,
//!    `Supersedes` integrity, and four-section template conformance across all
//!    records.
//! 3. Deterministic Red Hat Technical Writing Style Guide rules (allowing
//!    standard Keep a Changelog headings in `CHANGELOG.md`).
//! 4. Planning-leak guards (`milestone`, `sprint`, and `phase <N>`) in living
//!    documentation outside `docs/adr/` and `CHANGELOG.md`.
//! 5. Undercover zero-attribution hygiene across living docs, `scripts/` (when
//!    present), and `crates/xtask/src/**/*.rs`.
//!
//! # Security Invariant
//!
//! Every scanner advances strictly forward over bytes or Unicode scalars with
//! zero backtracking. Relative links undergo lexical normalization before
//! touching the filesystem and `canonicalize()` containment verification
//! afterwards so neither non-existent `..` paths nor symlinks can escape the
//! repository root.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

const IGNORE_MARKER: &str = "check-docs: ignore-line";
const EXCLUDED_DIRS: &[&str] = &[".git", "target", ".direnv", ".pi", "node_modules"];
const REQUIRED_ADR_H2S: &[&str] = &[
    "Decision Context",
    "Chosen Decision",
    "Considered Alternatives",
    "Expected Consequences",
];

const CONTRACTIONS: &[&str] = &[
    "don't",
    "doesn't",
    "didn't",
    "can't",
    "couldn't",
    "won't",
    "wouldn't",
    "shouldn't",
    "isn't",
    "aren't",
    "wasn't",
    "weren't",
    "haven't",
    "hasn't",
    "hadn't",
    "it's",
    "that's",
    "there's",
    "here's",
    "what's",
    "who's",
    "you're",
    "we're",
    "they're",
    "i'm",
    "let's",
    "you'll",
    "we'll",
    "they'll",
    "it'll",
    "you've",
    "we've",
    "they've",
];

/// Forbidden attribution actor names, kept separate from phrase prefixes so
/// this source file passes its own undercover scan cleanly.
const ATTRIBUTION_ACTORS: &[&str] = &[
    "ai",
    "assistant",
    "claude",
    "gpt",
    "chatgpt",
    "gemini",
    "copilot",
    "anthropic",
    "openai",
    "codex",
    "cursor",
    "llm",
];

const CO_AUTHORED_PREFIX: &str = "co-authored-by:";
const GENERATED_WORD: &str = "generated";
const WRITTEN_WORD: &str = "written";

/// One rule violation tied to a repository-relative path and 1-based line
/// number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    /// Repository-relative POSIX path.
    pub relpath: String,
    /// 1-based line number.
    pub line: usize,
    /// Human-readable violation message.
    pub message: String,
}

impl Diagnostic {
    /// Renders this diagnostic in the repository gate format.
    #[must_use]
    pub fn format(&self) -> String {
        format!(
            "check-docs: FAILED: {}:{}: {}",
            self.relpath, self.line, self.message
        )
    }
}

/// One ATX heading parsed from a Markdown file.
#[derive(Debug, Clone)]
struct Heading {
    line: usize,
    level: usize,
    raw_text: String,
}

/// One inline Markdown link or image span within a single line.
#[derive(Debug, Clone)]
struct LinkSpan {
    start: usize,
    end: usize,
    label: String,
    target: String,
}

/// One Markdown line annotated with CommonMark block context.
#[derive(Debug, Clone)]
struct ParsedLine {
    line: usize,
    raw: String,
    in_code_block: bool,
    is_blockquote: bool,
    ignored: bool,
    heading: Option<Heading>,
}

/// Parsed structural view of a Markdown file shared across all checks.
#[derive(Debug, Clone)]
struct ParsedDocument {
    relpath: String,
    lines: Vec<ParsedLine>,
    headings: Vec<Heading>,
    slugs: BTreeSet<String>,
}

/// Runs all documentation checks against `root`.
///
/// # Errors
///
/// Returns an error string listing every diagnostic when one or more checks
/// fail.
pub fn run(root: &Path) -> Result<(), String> {
    let (living_count, adr_count, diagnostics) = verify_repository(root)?;
    if diagnostics.is_empty() {
        println!(
            "check-docs: ok: verified {living_count} Markdown files, including {adr_count} architecture decision records"
        );
        return Ok(());
    }
    let rendered = diagnostics
        .iter()
        .map(Diagnostic::format)
        .collect::<Vec<_>>()
        .join("\n");
    Err(rendered)
}

/// Executes all documentation verification checks against `root` and returns
/// `(living_doc_count, adr_count, sorted_diagnostics)`.
///
/// # Errors
///
/// Returns an error string when filesystem traversal fails.
pub fn verify_repository(root: &Path) -> Result<(usize, usize, Vec<Diagnostic>), String> {
    let discovered = discover_files(root)?;
    let mut doc_cache: HashMap<PathBuf, ParsedDocument> = HashMap::new();
    let mut living_docs = Vec::with_capacity(discovered.living.len());

    for path in discovered.living {
        let rel = to_rel_posix(root, &path);
        let text = read_lossy(&path)?;
        let parsed = scan_markdown(&rel, &text);
        let key = path.canonicalize().unwrap_or_else(|_| path.clone());
        doc_cache.insert(key, parsed.clone());
        living_docs.push(parsed);
    }

    let mut diags = Vec::new();
    diags.extend(check_links(root, &living_docs, &mut doc_cache)?);
    diags.extend(check_adrs(root, &discovered.adrs, &mut doc_cache)?);
    diags.extend(check_prose(&living_docs));
    diags.extend(check_planning_leaks(&living_docs));
    diags.extend(check_undercover(root, &living_docs, &discovered.code_scan)?);
    diags.sort();
    Ok((living_docs.len(), discovered.adrs.len(), diags))
}

fn read_lossy(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn to_rel_posix(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn path_has_excluded_dir(root: &Path, path: &Path) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components().any(|c| match c {
        Component::Normal(os) => os
            .to_str()
            .is_some_and(|name| EXCLUDED_DIRS.contains(&name)),
        _ => false,
    })
}

fn walk_files(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| format!("failed to read dir {}: {err}", dir.display()))?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path_has_excluded_dir(root, &path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            walk_files(&path, root, out)?;
        } else if meta.file_type().is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Partitioned file lists discovered under the repository root.
struct DiscoveredFiles {
    living: Vec<PathBuf>,
    adrs: Vec<PathBuf>,
    code_scan: Vec<PathBuf>,
}

/// Discovers living Markdown files, all ADR files, and script / xtask Rust
/// source files scanned for undercover attribution hygiene.
fn discover_files(root: &Path) -> Result<DiscoveredFiles, String> {
    let mut living = BTreeSet::new();
    let mut adrs = BTreeSet::new();
    let mut scan_files = BTreeSet::new();

    // Top-level *.md files.
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("md") {
                living.insert(path);
            }
        }
    }

    // Include the pages readers enter through a crate or a deployment.
    for subtree in ["crates", "deploy", "docs", "examples"] {
        let base = root.join(subtree);
        let mut found = Vec::new();
        walk_files(&base, root, &mut found)?;
        for md_file in found {
            if md_file.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let rel = to_rel_posix(root, &md_file);
            let parts: Vec<&str> = rel.split('/').collect();
            if parts.len() == 3
                && parts[0] == "docs"
                && parts[1] == "adr"
                && parse_adr_id(parts[2]).is_some()
            {
                adrs.insert(md_file.clone());
            }
            living.insert(md_file);
        }
    }

    // scripts/ if present (excluding legacy scripts/lib/check_docs.py).
    let scripts_dir = root.join("scripts");
    if scripts_dir.is_dir() {
        let mut found = Vec::new();
        walk_files(&scripts_dir, root, &mut found)?;
        for file in found {
            let rel = to_rel_posix(root, &file);
            if rel == "scripts/lib/check_docs.py" {
                continue;
            }
            scan_files.insert(file);
        }
    }

    // crates/xtask/src/**/*.rs (zero self-exclusion!).
    let xtask_src = root.join("crates/xtask/src");
    if xtask_src.is_dir() {
        let mut found = Vec::new();
        walk_files(&xtask_src, root, &mut found)?;
        for file in found {
            if file.extension().and_then(|e| e.to_str()) == Some("rs") {
                scan_files.insert(file);
            }
        }
    }

    Ok(DiscoveredFiles {
        living: living.into_iter().collect(),
        adrs: adrs.into_iter().collect(),
        code_scan: scan_files.into_iter().collect(),
    })
}

/// Parses an ADR filename matching `NNNN-<non-empty>.md`.
pub(crate) fn parse_adr_id(filename: &str) -> Option<u32> {
    let stem = filename.strip_suffix(".md")?;
    let bytes = stem.as_bytes();
    if bytes.len() < 6 {
        return None;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit) || bytes[4] != b'-' {
        return None;
    }
    stem[0..4].parse::<u32>().ok()
}

fn find_matching_backticks(text: &str, start: usize, count: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut idx = start;
    while idx < n {
        if bytes[idx] == b'`' {
            let mut end = idx;
            while end < n && bytes[end] == b'`' {
                end += 1;
            }
            if end - idx == count {
                return Some(end);
            }
            idx = end;
        } else {
            idx += 1;
        }
    }
    None
}

fn find_bracket_close(text: &str, open_idx: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut depth: usize = 0;
    let mut idx = open_idx;
    while idx < n {
        let ch = bytes[idx];
        if ch == b'\\' && idx + 1 < n {
            idx += 2;
            continue;
        }
        if ch == b'`' {
            let mut end = idx;
            while end < n && bytes[end] == b'`' {
                end += 1;
            }
            idx = find_matching_backticks(text, end, end - idx).unwrap_or(end);
            continue;
        }
        if ch == b'[' {
            depth += 1;
        } else if ch == b']' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
        idx += 1;
    }
    None
}

fn parse_link_destination(text: &str, start: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut idx = start;
    while idx < n && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    if idx >= n {
        return None;
    }
    let dest = if bytes[idx] == b'<' {
        idx += 1;
        let dest_start = idx;
        while idx < n && bytes[idx] != b'>' {
            idx += if bytes[idx] == b'\\' && idx + 1 < n {
                2
            } else {
                1
            };
        }
        if idx >= n {
            return None;
        }
        let d = text[dest_start..idx].trim().to_owned();
        idx += 1;
        d
    } else {
        let dest_start = idx;
        let mut paren_depth: usize = 0;
        while idx < n {
            let ch = bytes[idx];
            if ch == b'\\' && idx + 1 < n {
                idx += 2;
                continue;
            }
            if ch == b'(' {
                paren_depth += 1;
            } else if ch == b')' {
                if paren_depth == 0 {
                    break;
                }
                paren_depth -= 1;
            } else if matches!(ch, b' ' | b'\t') {
                break;
            }
            idx += 1;
        }
        text[dest_start..idx].trim().to_owned()
    };

    while idx < n && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    if idx < n && matches!(bytes[idx], b'"' | b'\'') {
        let quote = bytes[idx];
        idx += 1;
        while idx < n && bytes[idx] != quote {
            idx += if bytes[idx] == b'\\' && idx + 1 < n {
                2
            } else {
                1
            };
        }
        if idx >= n {
            return None;
        }
        idx += 1;
        while idx < n && matches!(bytes[idx], b' ' | b'\t') {
            idx += 1;
        }
    }
    if idx < n && bytes[idx] == b')' {
        Some((dest, idx + 1))
    } else {
        None
    }
}

fn iter_inline_links(text: &str) -> Vec<LinkSpan> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut spans = Vec::new();
    let mut idx = 0;
    while idx < n {
        let ch = bytes[idx];
        if ch == b'\\' && idx + 1 < n {
            idx += 2;
            continue;
        }
        if ch == b'`' {
            let mut end = idx;
            while end < n && bytes[end] == b'`' {
                end += 1;
            }
            idx = find_matching_backticks(text, end, end - idx).unwrap_or(end);
            continue;
        }
        if ch == b'[' {
            let is_image =
                idx > 0 && bytes[idx - 1] == b'!' && !(idx > 1 && bytes[idx - 2] == b'\\');
            if let Some(label_end) = find_bracket_close(text, idx)
                && label_end + 1 < n
                && bytes[label_end + 1] == b'('
                && let Some((dest, after_close)) = parse_link_destination(text, label_end + 2)
            {
                let span_start = if is_image { idx - 1 } else { idx };
                spans.push(LinkSpan {
                    start: span_start,
                    end: after_close,
                    label: text[idx + 1..label_end].to_owned(),
                    target: dest,
                });
                idx = after_close;
                continue;
            }
        }
        idx += 1;
    }
    spans
}

fn strip_inline_code(text: &str) -> String {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut idx = 0;
    while idx < n {
        if bytes[idx] == b'\\' && idx + 1 < n && bytes[idx + 1] == b'`' {
            out.push_str("\\`");
            idx += 2;
            continue;
        }
        if bytes[idx] == b'`' {
            let mut end = idx;
            while end < n && bytes[end] == b'`' {
                end += 1;
            }
            if let Some(close) = find_matching_backticks(text, end, end - idx) {
                out.push(' ');
                idx = close;
            } else {
                out.push_str(&text[idx..end]);
                idx = end;
            }
            continue;
        }
        let ch = text[idx..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn replace_links_with_labels(text: &str) -> String {
    let spans = iter_inline_links(text);
    if spans.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for span in spans {
        out.push_str(&text[cursor..span.start]);
        out.push_str(&span.label);
        cursor = span.end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn strip_html_comments(text: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 4..];
        if let Some(end) = after_open.find("-->") {
            out.push_str(replacement);
            rest = &after_open[end + 3..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_html_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('>')
            && end > 0
        {
            rest = &after[end + 1..];
        } else {
            out.push('<');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn strip_word_boundary_underscores(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(text.len());
    for i in 0..n {
        if chars[i] == '_' {
            let prev_word = i > 0 && is_word_char(chars[i - 1]);
            let next_word = i + 1 < n && is_word_char(chars[i + 1]);
            if (!prev_word && next_word) || (prev_word && !next_word) {
                continue;
            }
        }
        out.push(chars[i]);
    }
    out
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn strip_heading_formatting(raw_text: &str) -> String {
    let text = strip_html_tags(&replace_links_with_labels(raw_text));
    let text = text.replace('`', "").replace("**", "").replace("~~", "");
    let text = strip_word_boundary_underscores(&text);
    text.replace('*', "").trim().to_owned()
}

/// Computes the base GitHub-Flavored Markdown anchor slug for a heading.
pub(crate) fn slugify_gfm(raw_text: &str) -> String {
    let cleaned = strip_heading_formatting(raw_text).to_lowercase();
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        if ch.is_ascii() && (ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '-' | '_')) {
            out.push(if ch == ' ' { '-' } else { ch });
        }
    }
    out
}

fn trim_closing_hashes(content: &str) -> String {
    let stripped = content.trim_end_matches([' ', '\t']);
    let without_hashes = stripped.trim_end_matches('#');
    if without_hashes.is_empty() {
        return String::new();
    }
    if without_hashes.len() < stripped.len()
        && without_hashes
            .as_bytes()
            .last()
            .is_some_and(|&b| b == b' ' || b == b'\t')
    {
        return without_hashes.trim_end_matches([' ', '\t']).to_owned();
    }
    stripped.to_owned()
}

fn parse_fence_open(line: &str) -> Option<(u8, usize)> {
    let trimmed = line.trim_start_matches(' ');
    let leading_spaces = line.len() - trimmed.len();
    if leading_spaces > 3 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let first = *bytes.first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let mut len = 0;
    while len < bytes.len() && bytes[len] == first {
        len += 1;
    }
    if len < 3 {
        return None;
    }
    let info = &trimmed[len..];
    if first == b'`' && info.contains('`') {
        return None;
    }
    Some((first, len))
}

fn is_fence_close(line: &str, fence_char: u8, fence_len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    let leading_spaces = line.len() - trimmed.len();
    if leading_spaces > 3 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut count = 0;
    while count < bytes.len() && bytes[count] == fence_char {
        count += 1;
    }
    count >= fence_len && trimmed[count..].trim_matches([' ', '\t']).is_empty()
}

fn is_blockquote_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches(' ');
    line.len() - trimmed.len() <= 3 && trimmed.starts_with('>')
}

fn parse_atx_heading(line: &str) -> Option<(usize, String)> {
    let trimmed = line.trim_start_matches(' ');
    let leading_spaces = line.len() - trimmed.len();
    if leading_spaces > 3 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut level = 0;
    while level < bytes.len() && level < 6 && bytes[level] == b'#' {
        level += 1;
    }
    if level == 0 {
        return None;
    }
    let rest = &trimmed[level..];
    if !rest.is_empty() && !matches!(rest.as_bytes()[0], b' ' | b'\t') {
        return None;
    }
    let content = rest.trim_matches([' ', '\t']);
    Some((level, trim_closing_hashes(content)))
}

fn scan_markdown(relpath: &str, text: &str) -> ParsedDocument {
    let mut parsed_lines = Vec::new();
    let mut headings = Vec::new();
    let mut slugs = BTreeSet::new();
    let mut slug_counts: HashMap<String, usize> = HashMap::new();
    let mut fence: Option<(u8, usize)> = None;

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let ignored = raw.contains(IGNORE_MARKER);

        if let Some((f_char, f_len)) = fence {
            parsed_lines.push(ParsedLine {
                line: lineno,
                raw: raw.to_owned(),
                in_code_block: true,
                is_blockquote: false,
                ignored,
                heading: None,
            });
            if is_fence_close(raw, f_char, f_len) {
                fence = None;
            }
            continue;
        }

        if let Some((f_char, f_len)) = parse_fence_open(raw) {
            fence = Some((f_char, f_len));
            parsed_lines.push(ParsedLine {
                line: lineno,
                raw: raw.to_owned(),
                in_code_block: true,
                is_blockquote: false,
                ignored,
                heading: None,
            });
            continue;
        }

        let is_blockquote = is_blockquote_line(raw);
        let mut heading = None;
        if !is_blockquote && let Some((level, raw_content)) = parse_atx_heading(raw) {
            let base_slug = slugify_gfm(&raw_content);
            let seen = *slug_counts.get(&base_slug).unwrap_or(&0);
            let slug = if seen == 0 {
                base_slug.clone()
            } else {
                format!("{base_slug}-{seen}")
            };
            slug_counts.insert(base_slug, seen + 1);
            slugs.insert(slug);
            let h = Heading {
                line: lineno,
                level,
                raw_text: raw_content,
            };
            headings.push(h.clone());
            heading = Some(h);
        }

        parsed_lines.push(ParsedLine {
            line: lineno,
            raw: raw.to_owned(),
            in_code_block: false,
            is_blockquote,
            ignored,
            heading,
        });
    }

    ParsedDocument {
        relpath: relpath.to_owned(),
        lines: parsed_lines,
        headings,
        slugs,
    }
}

fn has_url_scheme(target: &str) -> bool {
    let bytes = target.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    for &b in &bytes[1..] {
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')) {
            return false;
        }
    }
    false
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Lexically normalizes a relative or root-relative link target against
/// `doc_relpath`, returning `None` when `..` escapes above the repository root.
fn normalize_lexical_target(doc_relpath: &str, path_part: &str) -> Option<PathBuf> {
    let mut stack: Vec<String> = Vec::new();
    let target = if let Some(stripped) = path_part.strip_prefix('/') {
        stripped
    } else {
        if let Some((parent, _)) = doc_relpath.rsplit_once('/') {
            for seg in parent.split('/') {
                if !seg.is_empty() {
                    stack.push(seg.to_owned());
                }
            }
        }
        path_part
    };

    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            normal => stack.push(normal.to_owned()),
        }
    }
    let mut out = PathBuf::new();
    for seg in stack {
        out.push(seg);
    }
    Some(out)
}

fn is_adr_link_allowed(relpath: &str) -> bool {
    matches!(
        relpath,
        "CONTRIBUTING.md" | "AGENTS.md" | "docs/README.md" | "docs/reference/dependencies.md"
    ) || relpath.starts_with("docs/architecture/")
        || relpath.starts_with("docs/adr/")
}

/// Resolve package README links to `main` against the current checkout.
/// Leave other revisions and external sites out of the offline check.
fn local_target(target: &str) -> Option<&str> {
    if !has_url_scheme(target) {
        return Some(target);
    }
    let path = target.strip_prefix(env!("CARGO_PKG_REPOSITORY"))?;
    path.strip_prefix("/blob/main")
        .or_else(|| path.strip_prefix("/tree/main"))
        .filter(|path| path.starts_with('/'))
}

fn check_links(
    root: &Path,
    living_docs: &[ParsedDocument],
    doc_cache: &mut HashMap<PathBuf, ParsedDocument>,
) -> Result<Vec<Diagnostic>, String> {
    let mut diags = Vec::new();
    let canon_root = root
        .canonicalize()
        .map_err(|err| format!("failed to canonicalize {}: {err}", root.display()))?;

    for doc in living_docs {
        for pline in &doc.lines {
            if pline.in_code_block || pline.ignored {
                continue;
            }
            for link in iter_inline_links(&pline.raw) {
                let Some(target) = local_target(link.target.trim()) else {
                    continue;
                };
                if target.is_empty() {
                    continue;
                }
                let (raw_path, has_hash, raw_fragment) = match target.split_once('#') {
                    Some((p, f)) => (p, true, f),
                    None => (target, false, ""),
                };
                let path_no_query = raw_path.split_once('?').map_or(raw_path, |(p, _)| p);
                let path_part = percent_decode(path_no_query);
                let fragment = if has_hash {
                    percent_decode(raw_fragment)
                } else {
                    String::new()
                };

                if path_part.is_empty() {
                    if fragment.is_empty() {
                        diags.push(Diagnostic {
                            relpath: doc.relpath.clone(),
                            line: pline.line,
                            message: "empty Markdown anchor link '#'".to_owned(),
                        });
                    } else if !doc.slugs.contains(&fragment.to_lowercase()) {
                        diags.push(Diagnostic {
                            relpath: doc.relpath.clone(),
                            line: pline.line,
                            message: format!("broken same-file anchor '#{fragment}'"),
                        });
                    }
                    continue;
                }

                // Lexical normalization BEFORE checking disk existence so
                // non-existent `../../outside.md` is caught as a root escape.
                let Some(norm_rel) = normalize_lexical_target(&doc.relpath, &path_part) else {
                    diags.push(Diagnostic {
                        relpath: doc.relpath.clone(),
                        line: pline.line,
                        message: format!("relative link '{target}' escapes the repository root"),
                    });
                    continue;
                };

                if norm_rel.starts_with("docs/adr") && !is_adr_link_allowed(&doc.relpath) {
                    diags.push(Diagnostic {
                        relpath: doc.relpath.clone(),
                        line: pline.line,
                        message: format!(
                            "ADR link '{target}' is forbidden in '{}' (audience isolation)",
                            doc.relpath
                        ),
                    });
                }

                let candidate = root.join(&norm_rel);
                if !candidate.exists() {
                    diags.push(Diagnostic {
                        relpath: doc.relpath.clone(),
                        line: pline.line,
                        message: format!("broken relative link target '{target}'"),
                    });
                    continue;
                }

                // Symlink containment check via canonicalize().
                let canon_candidate = match candidate.canonicalize() {
                    Ok(p) => p,
                    Err(_) => {
                        diags.push(Diagnostic {
                            relpath: doc.relpath.clone(),
                            line: pline.line,
                            message: format!("broken relative link target '{target}'"),
                        });
                        continue;
                    }
                };
                if !canon_candidate.starts_with(&canon_root) {
                    diags.push(Diagnostic {
                        relpath: doc.relpath.clone(),
                        line: pline.line,
                        message: format!("relative link '{target}' escapes the repository root"),
                    });
                    continue;
                }

                if has_hash {
                    if fragment.is_empty() {
                        diags.push(Diagnostic {
                            relpath: doc.relpath.clone(),
                            line: pline.line,
                            message: format!("empty heading anchor in link '{target}'"),
                        });
                    } else if canon_candidate.is_file()
                        && canon_candidate
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("md"))
                    {
                        if !doc_cache.contains_key(&canon_candidate) {
                            let rel = to_rel_posix(&canon_root, &canon_candidate);
                            let text = read_lossy(&canon_candidate)?;
                            doc_cache.insert(canon_candidate.clone(), scan_markdown(&rel, &text));
                        }
                        let target_doc = &doc_cache[&canon_candidate];
                        if !target_doc.slugs.contains(&fragment.to_lowercase()) {
                            diags.push(Diagnostic {
                                relpath: doc.relpath.clone(),
                                line: pline.line,
                                message: format!(
                                    "broken heading anchor '#{fragment}' in '{path_part}'"
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(diags)
}

fn strip_step_prefix(text: &str) -> &str {
    let lower = text.to_ascii_lowercase();
    if !lower.starts_with("step") {
        return text;
    }
    let bytes = text.as_bytes();
    let mut i = 4;
    if i >= bytes.len() || !bytes[i].is_ascii_whitespace() {
        return text;
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let digit_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digit_start {
        return text;
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b':' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        return &text[i..];
    }
    text
}

fn strip_adr_num_prefix(text: &str) -> &str {
    let bytes = text.as_bytes();
    if bytes.len() >= 5 && bytes[0..4].iter().all(u8::is_ascii_digit) {
        let mut i = 4;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
        }
        if i < bytes.len() && bytes[i].is_ascii_whitespace() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            return &text[i..];
        }
    }
    text
}

pub(crate) fn heading_word_count(text: &str) -> usize {
    let stripped = strip_heading_formatting(text);
    let no_step = strip_step_prefix(&stripped);
    let cleaned = strip_adr_num_prefix(no_step);
    cleaned
        .split_whitespace()
        .filter(|tok| tok.chars().any(char::is_alphanumeric))
        .count()
}

fn find_superseded_by_ids(text: &str) -> Vec<u32> {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = "superseded by ";
    let mut ids = Vec::new();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find(needle) {
        let start = pos + rel;
        let left_ok = start == 0 || !is_ascii_word_byte(bytes[start - 1]);
        let num_start = start + needle.len();
        if left_ok
            && num_start + 4 <= bytes.len()
            && bytes[num_start..num_start + 4]
                .iter()
                .all(u8::is_ascii_digit)
        {
            let after = num_start + 4;
            let right_ok = after == bytes.len() || !is_ascii_word_byte(bytes[after]);
            if right_ok && let Ok(id) = lower[num_start..after].parse::<u32>() {
                ids.push(id);
            }
        }
        pos = start + 1;
    }
    ids
}

fn find_four_digit_ids(text: &str) -> Vec<u32> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut ids = Vec::new();
    let mut i = 0;
    while i + 4 <= n {
        if bytes[i..i + 4].iter().all(u8::is_ascii_digit) {
            let left_ok = i == 0 || !is_ascii_word_byte(bytes[i - 1]);
            let right_ok = i + 4 == n || !is_ascii_word_byte(bytes[i + 4]);
            if left_ok
                && right_ok
                && let Ok(id) = text[i..i + 4].parse::<u32>()
            {
                ids.push(id);
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    ids
}

fn check_adrs(
    root: &Path,
    adr_files: &[PathBuf],
    doc_cache: &mut HashMap<PathBuf, ParsedDocument>,
) -> Result<Vec<Diagnostic>, String> {
    let mut diags = Vec::new();
    let adr_dir = root.join("docs/adr");
    if !adr_dir.is_dir() {
        return Ok(diags);
    }

    let mut by_id: BTreeMap<u32, Vec<PathBuf>> = BTreeMap::new();
    for adr_file in adr_files {
        if let Some(name) = adr_file.file_name().and_then(|s| s.to_str())
            && let Some(id) = parse_adr_id(name)
        {
            by_id.entry(id).or_default().push(adr_file.clone());
        }
    }

    // Check for extra non-matching .md files in docs/adr/.
    let mut extra_mds: Vec<PathBuf> = fs::read_dir(&adr_dir)
        .map_err(|err| format!("failed to read {}: {err}", adr_dir.display()))?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("md"))
        .collect();
    extra_mds.sort();
    for extra in extra_mds {
        if let Some(name) = extra.file_name().and_then(|s| s.to_str())
            && name != "README.md"
            && parse_adr_id(name).is_none()
        {
            diags.push(Diagnostic {
                relpath: to_rel_posix(root, &extra),
                line: 1,
                message: "ADR filename must match NNNN-short-title.md".to_owned(),
            });
        }
    }

    for (&adr_id, paths) in &by_id {
        if paths.len() > 1 {
            let names = paths
                .iter()
                .filter_map(|p| p.file_name().and_then(|s| s.to_str()))
                .collect::<Vec<_>>()
                .join(", ");
            diags.push(Diagnostic {
                relpath: to_rel_posix(root, &paths[0]),
                line: 1,
                message: format!("duplicate ADR identifier {adr_id:04}: {names}"),
            });
        }
    }

    if let Some(&max_id) = by_id.keys().next_back() {
        for expected in 1..=max_id {
            if !by_id.contains_key(&expected) {
                diags.push(Diagnostic {
                    relpath: "docs/adr/README.md".to_owned(),
                    line: 1,
                    message: format!("missing sequential ADR identifier {expected:04}"),
                });
            }
        }
    }

    let valid_ids: BTreeSet<u32> = by_id.keys().copied().collect();
    let disk_filenames: BTreeSet<String> = adr_files
        .iter()
        .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_owned))
        .collect();
    let readme_path = adr_dir.join("README.md");

    if readme_path.is_file() {
        let key = readme_path
            .canonicalize()
            .unwrap_or_else(|_| readme_path.clone());
        if !doc_cache.contains_key(&key) {
            let text = read_lossy(&readme_path)?;
            doc_cache.insert(key.clone(), scan_markdown("docs/adr/README.md", &text));
        }
        let readme_doc = doc_cache[&key].clone();
        let mut indexed_counts: BTreeMap<String, usize> = BTreeMap::new();
        for pline in &readme_doc.lines {
            if pline.in_code_block || pline.ignored {
                continue;
            }
            for link in iter_inline_links(&pline.raw) {
                let target_no_hash = link
                    .target
                    .split_once('#')
                    .map_or(link.target.as_str(), |(p, _)| p);
                if let Some(target_file) = Path::new(target_no_hash)
                    .file_name()
                    .and_then(|s| s.to_str())
                    && parse_adr_id(target_file).is_some()
                {
                    let count = indexed_counts.entry(target_file.to_owned()).or_insert(0);
                    *count += 1;
                    if *count > 1 {
                        diags.push(Diagnostic {
                            relpath: "docs/adr/README.md".to_owned(),
                            line: pline.line,
                            message: format!("duplicate ADR index entry for '{target_file}'"),
                        });
                    }
                }
            }
            for ref_id in find_superseded_by_ids(&strip_inline_code(&pline.raw)) {
                if !valid_ids.contains(&ref_id) {
                    diags.push(Diagnostic {
                        relpath: "docs/adr/README.md".to_owned(),
                        line: pline.line,
                        message: format!("'Superseded by {ref_id:04}' references a missing ADR"),
                    });
                }
            }
        }
        let indexed_set: BTreeSet<String> = indexed_counts.keys().cloned().collect();
        for missing in disk_filenames.difference(&indexed_set) {
            diags.push(Diagnostic {
                relpath: "docs/adr/README.md".to_owned(),
                line: 1,
                message: format!("ADR file '{missing}' is missing from docs/adr/README.md index"),
            });
        }
        for orphan in indexed_set.difference(&disk_filenames) {
            diags.push(Diagnostic {
                relpath: "docs/adr/README.md".to_owned(),
                line: 1,
                message: format!("indexed ADR '{orphan}' does not exist on disk"),
            });
        }
    } else if !adr_files.is_empty() {
        diags.push(Diagnostic {
            relpath: "docs/adr/README.md".to_owned(),
            line: 1,
            message: "docs/adr/README.md index is missing".to_owned(),
        });
    }

    for adr_file in adr_files {
        let Some(name) = adr_file.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(adr_id) = parse_adr_id(name) else {
            continue;
        };
        let key = adr_file.canonicalize().unwrap_or_else(|_| adr_file.clone());
        if !doc_cache.contains_key(&key) {
            let rel = to_rel_posix(root, adr_file);
            let text = read_lossy(adr_file)?;
            doc_cache.insert(key.clone(), scan_markdown(&rel, &text));
        }
        let doc = &doc_cache[&key];
        diags.extend(check_single_adr(doc, adr_id, &valid_ids));
    }

    Ok(diags)
}

fn check_single_adr(
    doc: &ParsedDocument,
    adr_id: u32,
    valid_ids: &BTreeSet<u32>,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let mut has_status = false;
    let mut has_supersedes = false;

    for pline in &doc.lines {
        if pline.in_code_block || pline.ignored {
            continue;
        }
        let stripped = pline.raw.trim();
        if let Some(rest) = stripped.strip_prefix("**Status:**")
            && !rest.trim().is_empty()
        {
            has_status = true;
        }
        if let Some(rest) = stripped.strip_prefix("**Supersedes:**") {
            let value = rest.trim();
            if !value.is_empty() {
                has_supersedes = true;
            }
            if value.trim_end_matches('.').eq_ignore_ascii_case("none") {
                continue;
            }
            let ref_ids = find_four_digit_ids(value);
            if ref_ids.is_empty() {
                diags.push(Diagnostic {
                    relpath: doc.relpath.clone(),
                    line: pline.line,
                    message: format!(
                        "Supersedes metadata '{value}' must be 'none' or name existing ADR IDs"
                    ),
                });
                continue;
            }
            for ref_id in ref_ids {
                if ref_id == adr_id {
                    diags.push(Diagnostic {
                        relpath: doc.relpath.clone(),
                        line: pline.line,
                        message: format!("ADR {adr_id:04} cannot supersede itself"),
                    });
                } else if !valid_ids.contains(&ref_id) {
                    diags.push(Diagnostic {
                        relpath: doc.relpath.clone(),
                        line: pline.line,
                        message: format!("Supersedes references missing ADR {ref_id:04}"),
                    });
                }
            }
        }
    }

    let prefix = format!("{adr_id:04}");
    let h1s: Vec<&Heading> = doc.headings.iter().filter(|h| h.level == 1).collect();
    if h1s.is_empty() {
        diags.push(Diagnostic {
            relpath: doc.relpath.clone(),
            line: 1,
            message: format!("ADR must start with '# {prefix} <Short Title>'"),
        });
    } else {
        let h1 = h1s[0];
        let matched_title = h1.raw_text.strip_prefix(&prefix).and_then(|rest| {
            let after_spaces = rest.trim_start_matches(' ');
            if after_spaces.len() < rest.len() && !after_spaces.is_empty() {
                Some(after_spaces)
            } else {
                None
            }
        });
        match matched_title {
            None => diags.push(Diagnostic {
                relpath: doc.relpath.clone(),
                line: h1.line,
                message: format!("ADR H1 heading must match '# {prefix} <Short Title>'"),
            }),
            Some(title) if heading_word_count(title) < 2 => diags.push(Diagnostic {
                relpath: doc.relpath.clone(),
                line: h1.line,
                message: "ADR H1 title must contain at least two words after the number".to_owned(),
            }),
            Some(_) => {}
        }
    }

    if !has_status {
        diags.push(Diagnostic {
            relpath: doc.relpath.clone(),
            line: 1,
            message: "ADR must include '**Status:**' metadata".to_owned(),
        });
    }
    if !has_supersedes {
        diags.push(Diagnostic {
            relpath: doc.relpath.clone(),
            line: 1,
            message: "ADR must include '**Supersedes:**' metadata".to_owned(),
        });
    }

    let h2s: Vec<&str> = doc
        .headings
        .iter()
        .filter(|h| h.level == 2)
        .map(|h| h.raw_text.as_str())
        .collect();
    if h2s.as_slice() != REQUIRED_ADR_H2S {
        let expected = REQUIRED_ADR_H2S
            .iter()
            .map(|name| format!("'## {name}'"))
            .collect::<Vec<_>>()
            .join(", ");
        diags.push(Diagnostic {
            relpath: doc.relpath.clone(),
            line: 1,
            message: format!("ADR must contain the exact H2 sections in order: {expected}"),
        });
    }
    diags
}

fn strip_double_quoted_spans(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i] == '"'
            && let Some(close) = chars[i + 1..].iter().position(|&c| c == '"')
        {
            out.push(' ');
            i = i + 1 + close + 1;
            continue;
        } else if chars[i] == '\u{201c}'
            && let Some(close) = chars[i + 1..].iter().position(|&c| c == '\u{201d}')
        {
            out.push(' ');
            i = i + 1 + close + 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_latin_abbreviations(prose: &str) -> Vec<String> {
    let lower = prose.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut matches = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let left_ok = i == 0 || !is_ascii_word_byte(bytes[i - 1]);
        if left_ok {
            let mut matched_len = 0;
            for pat in ["e.g.", "i.e.", "etc."] {
                if lower[i..].starts_with(pat) {
                    let after = i + pat.len();
                    let right_ok = after == bytes.len() || !is_ascii_word_byte(bytes[after]);
                    if right_ok {
                        matched_len = pat.len();
                        break;
                    }
                }
            }
            if matched_len > 0 {
                matches.push(prose[i..i + matched_len].to_owned());
                i += matched_len;
                continue;
            }
        }
        let ch = prose[i..].chars().next().expect("valid utf-8 boundary");
        i += ch.len_utf8();
    }
    matches
}

fn has_optional_plural(prose: &str) -> bool {
    let lower = prose.to_ascii_lowercase();
    lower.contains("(s)")
}

fn has_sentence_exclamation(prose: &str) -> bool {
    let chars: Vec<char> = prose.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch == '!' {
            let next = chars.get(idx + 1).copied();
            if next.is_none_or(|c| {
                c.is_whitespace() || matches!(c, ')' | ']' | '\'' | '"' | '.' | ';' | ',')
            }) {
                return true;
            }
        }
    }
    false
}

fn is_contraction_boundary(ch: char) -> bool {
    !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '\'' | '\u{2019}'))
}

fn find_contractions(prose: &str) -> Vec<String> {
    let chars: Vec<char> = prose.chars().collect();
    let n = chars.len();
    let mut found = Vec::new();
    let mut i = 0;
    while i < n {
        let left_ok = i == 0 || is_contraction_boundary(chars[i - 1]);
        if left_ok {
            let mut matched_len = 0;
            for &word in CONTRACTIONS {
                let wlen = word.len();
                if i + wlen <= n {
                    let mut ok = true;
                    for (offset, wb) in word.bytes().enumerate() {
                        let c = chars[i + offset];
                        if wb == b'\'' {
                            if c != '\'' && c != '\u{2019}' {
                                ok = false;
                                break;
                            }
                        } else if !c.is_ascii() || c.to_ascii_lowercase() as u8 != wb {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        let right_ok = i + wlen == n || is_contraction_boundary(chars[i + wlen]);
                        if right_ok {
                            matched_len = wlen;
                            break;
                        }
                    }
                }
            }
            if matched_len > 0 {
                let text: String = chars[i..i + matched_len].iter().collect();
                found.push(text);
                i += matched_len;
                continue;
            }
        }
        i += 1;
    }
    found
}

/// Only the initial README title can consist of the product or crate name.
fn is_name_title(doc: &ParsedDocument, heading: &Heading) -> bool {
    if heading.level != 1 || doc.headings.first().is_none_or(|h| h.line != heading.line) {
        return false;
    }
    if doc.relpath == "README.md" {
        return heading.raw_text == "Persica";
    }
    doc.relpath
        .strip_prefix("crates/")
        .and_then(|path| path.strip_suffix("/README.md"))
        .is_some_and(|name| !name.contains('/') && name == heading.raw_text)
}

fn check_prose(living_docs: &[ParsedDocument]) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    for doc in living_docs {
        let is_changelog = doc.relpath == "CHANGELOG.md";
        let mut pending_heading: Option<usize> = None;
        for pline in &doc.lines {
            if pline.in_code_block {
                pending_heading = None;
                continue;
            }
            if let Some(ref heading) = pline.heading {
                if !is_changelog {
                    if let Some(prev_line) = pending_heading
                        && !pline.ignored
                    {
                        diags.push(Diagnostic {
                            relpath: doc.relpath.clone(),
                            line: pline.line,
                            message: format!(
                                "consecutive heading without intervening content after line {prev_line}"
                            ),
                        });
                    }
                    if !pline.ignored
                        && heading_word_count(&heading.raw_text) < 2
                        && !is_name_title(doc, heading)
                    {
                        diags.push(Diagnostic {
                            relpath: doc.relpath.clone(),
                            line: pline.line,
                            message: format!(
                                "single-word heading '{}' violates style rules",
                                heading.raw_text
                            ),
                        });
                    }
                }
                pending_heading = Some(heading.line);
            } else if !strip_html_comments(&pline.raw, "").trim().is_empty() {
                pending_heading = None;
            }

            if pline.ignored || pline.is_blockquote {
                continue;
            }

            let code_stripped = strip_inline_code(&strip_html_comments(&pline.raw, " "));
            if code_stripped.contains('\u{2014}') {
                diags.push(Diagnostic {
                    relpath: doc.relpath.clone(),
                    line: pline.line,
                    message: "em dash character is forbidden in living documentation".to_owned(),
                });
            }

            let prose = strip_double_quoted_spans(&replace_links_with_labels(&code_stripped));
            for abbrev in find_latin_abbreviations(&prose) {
                diags.push(Diagnostic {
                    relpath: doc.relpath.clone(),
                    line: pline.line,
                    message: format!("Latin abbreviation '{abbrev}' is forbidden in prose"),
                });
            }
            if has_optional_plural(&prose) {
                diags.push(Diagnostic {
                    relpath: doc.relpath.clone(),
                    line: pline.line,
                    message: "optional plural '(s)' is forbidden in prose".to_owned(),
                });
            }
            if has_sentence_exclamation(&prose) {
                diags.push(Diagnostic {
                    relpath: doc.relpath.clone(),
                    line: pline.line,
                    message: "sentence-ending exclamation point is forbidden in prose".to_owned(),
                });
            }
            for contraction in find_contractions(&prose) {
                diags.push(Diagnostic {
                    relpath: doc.relpath.clone(),
                    line: pline.line,
                    message: format!("contraction '{contraction}' is forbidden in prose"),
                });
            }
        }
    }
    diags
}

/// Checks living documentation outside `docs/adr/` and `CHANGELOG.md` for
/// leaked internal planning vocabulary (`milestone`, `sprint`, `phase <N>`).
fn check_planning_leaks(living_docs: &[ParsedDocument]) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    for doc in living_docs {
        if doc.relpath.starts_with("docs/adr/") || doc.relpath == "CHANGELOG.md" {
            continue;
        }
        for pline in &doc.lines {
            if pline.in_code_block || pline.ignored || pline.is_blockquote {
                continue;
            }
            let code_stripped = strip_inline_code(&strip_html_comments(&pline.raw, " "));
            let prose = strip_double_quoted_spans(&replace_links_with_labels(&code_stripped));
            let lower = prose.to_ascii_lowercase();
            let tokens = tokenize_ascii_words(&lower);
            for (i, &(word, end_pos)) in tokens.iter().enumerate() {
                if matches!(word, "milestone" | "milestones" | "sprint" | "sprints") {
                    diags.push(Diagnostic {
                        relpath: doc.relpath.clone(),
                        line: pline.line,
                        message: format!(
                            "planning leak '{word}' is forbidden in living documentation"
                        ),
                    });
                } else if word == "phase"
                    && let Some(&(next_word, next_end)) = tokens.get(i + 1)
                    && !next_word.is_empty()
                    && next_word.bytes().all(|b| b.is_ascii_digit())
                    && only_ws_between(&lower, end_pos, next_end - next_word.len())
                {
                    diags.push(Diagnostic {
                        relpath: doc.relpath.clone(),
                        line: pline.line,
                        message: format!(
                            "planning leak 'phase {next_word}' is forbidden in living documentation"
                        ),
                    });
                }
            }
        }
    }
    diags
}

fn contains_actor_word(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for actor in ATTRIBUTION_ACTORS {
        let mut pos = 0;
        while let Some(rel) = lower[pos..].find(actor) {
            let start = pos + rel;
            let end = start + actor.len();
            let left_ok = start == 0 || !is_ascii_word_byte(bytes[start - 1]);
            let right_ok = end == bytes.len() || !is_ascii_word_byte(bytes[end]);
            if left_ok && right_ok {
                return true;
            }
            pos = start + 1;
        }
    }
    false
}

/// Checks one line for forbidden attribution phrases in linear time.
fn has_forbidden_attribution(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let bytes = lower.as_bytes();

    // Pattern 1: \bco-authored-by:.*\b<actor>\b
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find(CO_AUTHORED_PREFIX) {
        let start = pos + rel;
        let left_ok = start == 0 || !is_ascii_word_byte(bytes[start - 1]);
        if left_ok && contains_actor_word(&lower[start + CO_AUTHORED_PREFIX.len()..]) {
            return true;
        }
        pos = start + 1;
    }

    // Pattern 2: \b(generated\s+(with|by)|written\s+by)\s+(an?\s+)?<actor>\b
    let tokens = tokenize_ascii_words(&lower);
    let len = tokens.len();
    for i in 0..len {
        let (word, end_pos) = tokens[i];
        let matched_lead = if word == GENERATED_WORD {
            i + 1 < len
                && matches!(tokens[i + 1].0, "with" | "by")
                && only_ws_between(&lower, end_pos, tokens[i + 1].1 - tokens[i + 1].0.len())
        } else if word == WRITTEN_WORD {
            i + 1 < len
                && tokens[i + 1].0 == "by"
                && only_ws_between(&lower, end_pos, tokens[i + 1].1 - tokens[i + 1].0.len())
        } else {
            false
        };
        if !matched_lead {
            continue;
        }
        let mut next_idx = i + 2;
        let mut prev_end = tokens[i + 1].1;
        if next_idx < len
            && matches!(tokens[next_idx].0, "a" | "an")
            && only_ws_between(
                &lower,
                prev_end,
                tokens[next_idx].1 - tokens[next_idx].0.len(),
            )
        {
            prev_end = tokens[next_idx].1;
            next_idx += 1;
        }
        if next_idx < len
            && ATTRIBUTION_ACTORS.contains(&tokens[next_idx].0)
            && only_ws_between(
                &lower,
                prev_end,
                tokens[next_idx].1 - tokens[next_idx].0.len(),
            )
        {
            return true;
        }
    }
    false
}

/// Returns `(word, end_byte_offset)` pairs for ASCII identifier tokens.
fn tokenize_ascii_words(lower: &str) -> Vec<(&str, usize)> {
    let bytes = lower.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if is_ascii_word_byte(bytes[i]) {
            let start = i;
            while i < n && is_ascii_word_byte(bytes[i]) {
                i += 1;
            }
            out.push((&lower[start..i], i));
        } else {
            i += 1;
        }
    }
    out
}

fn only_ws_between(text: &str, start: usize, end: usize) -> bool {
    start < end && text[start..end].bytes().all(|b| b.is_ascii_whitespace())
}

fn check_undercover(
    root: &Path,
    living_docs: &[ParsedDocument],
    code_scan_files: &[PathBuf],
) -> Result<Vec<Diagnostic>, String> {
    let mut diags = Vec::new();
    for doc in living_docs {
        let mut in_policy = false;
        let mut policy_level = 0usize;
        for pline in &doc.lines {
            if doc.relpath == "AGENTS.md"
                && let Some(ref heading) = pline.heading
            {
                if heading
                    .raw_text
                    .to_lowercase()
                    .contains("undercover policy")
                {
                    in_policy = true;
                    policy_level = heading.level;
                } else if in_policy && heading.level <= policy_level {
                    in_policy = false;
                }
            }
            if in_policy || pline.ignored {
                continue;
            }
            if has_forbidden_attribution(&pline.raw) {
                diags.push(Diagnostic {
                    relpath: doc.relpath.clone(),
                    line: pline.line,
                    message: "forbidden attribution phrase violates undercover policy".to_owned(),
                });
            }
        }
    }

    for path in code_scan_files {
        let rel = to_rel_posix(root, path);
        let text = read_lossy(path)?;
        for (idx, line) in text.lines().enumerate() {
            if line.contains(IGNORE_MARKER) {
                continue;
            }
            if has_forbidden_attribution(line) {
                diags.push(Diagnostic {
                    relpath: rel.clone(),
                    line: idx + 1,
                    message: "forbidden attribution phrase violates undercover policy".to_owned(),
                });
            }
        }
    }
    Ok(diags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::TempWorkDir;

    // Keep attribution test pieces on separate lines so this file passes its
    // own undercover scan with zero self-exclusion.
    const TEST_CO_AUTHOR: &str = "Co-authored-by: ";
    const TEST_GEN_WITH: &str = "Generated with ";
    const TEST_WRITTEN_BY: &str = "Written by an ";
    const TEST_ACTOR_ONE: &str = "Claude";
    const TEST_ACTOR_TWO: &str = "GPT Assistant";
    const TEST_ACTOR_THREE: &str = "LLM";

    fn write_fixture(root: &Path, relpath: &str, content: &str) {
        let target = root.join(relpath);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create fixture parent");
        }
        fs::write(&target, content).expect("write fixture");
    }

    fn assert_has(diags: &[Diagnostic], relpath: &str, needle: &str) {
        if diags
            .iter()
            .any(|d| d.relpath == relpath && d.message.contains(needle))
        {
            return;
        }
        let found = diags
            .iter()
            .map(Diagnostic::format)
            .collect::<Vec<_>>()
            .join("\n");
        panic!("expected '{needle}' in {relpath}; got:\n{found}");
    }

    #[test]
    fn package_and_deployment_readmes_have_checked_links() {
        let work = TempWorkDir::new("docs-entry-points").expect("temp dir");
        let root = work.path();
        let repo = env!("CARGO_PKG_REPOSITORY");
        write_fixture(root, "README.md", "# Persica\n\nText.\n\n## First Steps\n");
        write_fixture(
            root,
            "crates/sample/README.md",
            &format!(
                "# sample\n\n[Project]({repo}/blob/main/README.md#first-steps)\n\
                 [Source]({repo}/tree/main/crates/sample)\n\
                 [Release]({repo}/blob/v1/old.md)\n\
                 [Removed section]({repo}/blob/main/README.md#removed)\n\
                 [Missing directory]({repo}/tree/main/crates/missing)\n"
            ),
        );
        write_fixture(
            root,
            "deploy/compose/README.md",
            "# Compose Guide\n\n[Missing page](missing.md)\n",
        );
        let (count, _, diags) = verify_repository(root).expect("verify");
        assert_eq!(count, 3);
        assert_has(
            &diags,
            "crates/sample/README.md",
            "broken heading anchor '#removed'",
        );
        assert_has(&diags, "crates/sample/README.md", "crates/missing");
        assert_has(&diags, "deploy/compose/README.md", "missing.md");
        assert_eq!(diags.len(), 3, "{diags:#?}");
    }

    #[test]
    fn single_word_titles_are_limited_to_product_and_crate_names() {
        let docs = [
            scan_markdown("README.md", "# Persica\n\nText.\n\n## Persica\n"),
            scan_markdown("crates/sample/README.md", "# sample\n"),
            scan_markdown("crates/second/README.md", "# sample\n"),
            scan_markdown("docs/README.md", "# Persica\n"),
        ];
        let diags = check_prose(&docs);
        assert_eq!(diags.len(), 3, "{diags:#?}");
        assert_eq!(diags[0].line, 5);
        assert_has(&diags, "crates/second/README.md", "single-word heading");
        assert_has(&diags, "docs/README.md", "single-word heading");
    }

    #[test]
    fn passing_repository_fixture_passes_all_rules() {
        let work = TempWorkDir::new("docs-pass").expect("temp dir");
        let root = work.path();

        write_fixture(
            root,
            "README.md",
            "# Project Overview\n\n\
             This client's issuer's adapter's doc links to [Guide](docs/guide.md#usage-notes-1).\n\
             Avoid banned patterns like \"e.g.\", \"don't\", \"i.e.\", and \"(s)\" in prose.\n\
             Curly quoted patterns \u{201c}e.g.\u{201d} and \u{201c}don\u{2019}t\u{201d} are ignored too.\n\
             Inline code `e.g. don't \u{2014} foo(s) Wait! milestone sprint phase 2` is ignored.\n\
             ![Diagram](docs/guide.md)\n\n\
             > Quoted text like e.g. don't \u{2014} Wait! milestone does not fail prose checks.\n\n\
             ```markdown\n\
             # Single\n\
             ## Consecutive\n\
             Don't use e.g. or \u{2014} or item(s) or milestone!\n\
             ```\n\n\
             ~~~text\n\
             Tilde fences also ignore don't and e.g.!\n\
             ~~~\n",
        );
        write_fixture(
            root,
            "docs/guide.md",
            "# Operator Guide\n\n\
             Read both sections below.\n\n\
             ## Usage Notes\n\n\
             First usage section.\n\n\
             ## Usage Notes\n\n\
             Second usage section creates the -1 GFM anchor.\n\n\
             ## C# Client Guide\n\n\
             Verify C# headings keep two-plus word counts and GFM slugs.\n\n\
             Ignore a historical milestone note. <!-- check-docs: ignore-line -->\n",
        );
        write_fixture(
            root,
            "CHANGELOG.md",
            "# Changelog\n\n\
             All notable changes to this project are documented in this file.\n\n\
             ## [Unreleased]\n\n\
             ### Added\n\n\
             - Initial release note mentioning milestone 1 and phase 2 cleanly.\n",
        );
        write_fixture(
            root,
            "docs/architecture/overview.md",
            "# System Overview\n\n\
             See [ADR 0002](../adr/0002-adopt-gate.md#chosen-decision).\n",
        );

        let rows = [
            "| [0001](0001-initial-rule.md) | Initial rule | Superseded by 0002 |",
            "| [0002](0002-adopt-gate.md) | Adopt gate | Accepted |",
        ];
        write_fixture(
            root,
            "docs/adr/README.md",
            &format!(
                "# Architecture Decision Records\n\nIndex below.\n\n## Existing Decisions\n\n{}\n",
                rows.join("\n")
            ),
        );
        write_fixture(
            root,
            "docs/adr/0001-initial-rule.md",
            "# 0001 Initial Rule\n\n\
             **Status:** accepted\n\
             **Supersedes:** none\n\n\
             ## Decision Context\n\n\
             The project needs baseline verification.\n\n\
             ## Chosen Decision\n\n\
             Check documentation links manually.\n\n\
             ## Considered Alternatives\n\n\
             Skipping review allowed broken links.\n\n\
             ## Expected Consequences\n\n\
             Manual checks are slow and error prone.\n",
        );
        write_fixture(
            root,
            "docs/adr/0002-adopt-gate.md",
            "# 0002 Adopt Automated Gate\n\n\
             **Status:** accepted on 2026-11-25\n\
             **Supersedes:** 0001\n\n\
             ## Decision Context\n\n\
             Documentation drifted without automated checks.\n\n\
             ## Chosen Decision\n\n\
             Run one deterministic checker locally.\n\n\
             ## Considered Alternatives\n\n\
             Manual review missed broken links.\n\n\
             ## Expected Consequences\n\n\
             Contributors fix broken links before merging changes.\n",
        );
        let policy_line = format!("Never add {TEST_CO_AUTHOR}{TEST_ACTOR_ONE}.");
        write_fixture(
            root,
            "AGENTS.md",
            &format!(
                "# Contributor Guide\n\nSee [ADR Index](docs/adr/README.md).\n\n\
                 ### Undercover Policy and Zero AI Attribution\n\n\
                 {policy_line}\n"
            ),
        );

        let (living_n, adr_n, diags) = verify_repository(root).expect("verify");
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:#?}");
        assert_eq!(living_n, 8);
        assert_eq!(adr_n, 2);
    }

    #[test]
    fn failing_repository_fixture_catches_all_rules_and_edge_cases() {
        let work = TempWorkDir::new("docs-fail").expect("temp dir");
        let root = work.path();

        let bad_footer = format!("Bad footer: {TEST_GEN_WITH}{TEST_ACTOR_ONE}");
        let bad_script_line = format!("#!/bin/sh\n# {TEST_CO_AUTHOR}{TEST_ACTOR_TWO}\n");
        let bad_xtask_line = format!("// {TEST_WRITTEN_BY}{TEST_ACTOR_THREE}\n");

        write_fixture(
            root,
            "README.md",
            &format!(
                "# Bad\n\
                 ## Consecutive Heading\n\n\
                 Broken [file](missing.md) and [anchor](README.md#nonexistent).\n\
                 Escape [outside](../../does-not-exist.md) lexically.\n\
                 Forbidden [ADR](docs/adr/README.md) link in root readme.\n\
                 This line has an em dash \u{2014} here.\n\
                 Do not use e.g. unquoted in prose.\n\
                 Avoid item(s) in prose.\n\
                 Never end a sentence like this!\n\
                 We don't allow contractions or curly don\u{2019}t either.\n\
                 Delivered in milestone 4 during sprint 2 and Phase 3.\n\
                 {bad_footer}\n"
            ),
        );
        write_fixture(
            root,
            "docs/how-to/deploy.md",
            "# Deploy Guide\n\nSee [Decision](../adr/0001-broken.md).\n",
        );
        write_fixture(
            root,
            "CHANGELOG.md",
            "# Changelog\n\n## [Unreleased]\n\n### Added\n\n\
             - Bad entry \u{2014} with [ADR](docs/adr/README.md).\n",
        );

        let rows = [
            "| [0001](0001-broken.md) | Broken | Superseded by 0999 |",
            "| [0003](0003-gap.md) | Gap | Accepted |",
        ];
        write_fixture(
            root,
            "docs/adr/README.md",
            &format!(
                "# Architecture Decision Records\n\n## Existing Decisions\n\n{}\n",
                rows.join("\n")
            ),
        );
        write_fixture(
            root,
            "docs/adr/0001-broken.md",
            "# 0001. Wrong\n\n**Supersedes:** 0888\n\n## Decision Context\n\nIncomplete record.\n",
        );
        write_fixture(
            root,
            "docs/adr/0003-gap.md",
            "# 0003 Gap Record\n\n\
             **Status:** accepted\n\
             **Supersedes:** none\n\n\
             ## Decision Context\n\n\
             Gap at 0002.\n\n\
             ## Chosen Decision\n\n\
             Detect missing numbers.\n\n\
             ## Considered Alternatives\n\n\
             None considered.\n\n\
             ## Expected Consequences\n\n\
             Verification fails on gaps.\n",
        );
        write_fixture(
            root,
            "docs/adr/0004-unindexed.md",
            "# 0004 Unindexed Record\n\n\
             **Status:** accepted\n\
             **Supersedes:** none\n\n\
             ## Decision Context\n\n\
             Missing from index.\n\n\
             ## Chosen Decision\n\n\
             Detect unindexed files.\n\n\
             ## Considered Alternatives\n\n\
             None considered.\n\n\
             ## Expected Consequences\n\n\
             Index stays synchronized.\n",
        );
        write_fixture(root, "scripts/helper.sh", &bad_script_line);
        write_fixture(root, "crates/xtask/src/helper.rs", &bad_xtask_line);

        let (_, _, diags) = verify_repository(root).expect("verify");

        for (rel, needle) in [
            ("README.md", "single-word heading"),
            ("README.md", "consecutive heading"),
            ("README.md", "broken relative link"),
            ("README.md", "broken heading anchor"),
            ("README.md", "escapes the repository root"),
            ("README.md", "audience isolation"),
            ("docs/how-to/deploy.md", "audience isolation"),
            ("CHANGELOG.md", "audience isolation"),
            ("CHANGELOG.md", "em dash"),
            ("README.md", "em dash"),
            ("README.md", "Latin abbreviation"),
            ("README.md", "optional plural"),
            ("README.md", "exclamation point"),
            ("README.md", "contraction"),
            ("README.md", "planning leak 'milestone'"),
            ("README.md", "planning leak 'sprint'"),
            ("README.md", "planning leak 'phase 3'"),
            ("README.md", "undercover policy"),
            ("scripts/helper.sh", "undercover policy"),
            ("crates/xtask/src/helper.rs", "undercover policy"),
            (
                "docs/adr/README.md",
                "missing sequential ADR identifier 0002",
            ),
            ("docs/adr/README.md", "missing from docs/adr/README.md"),
            ("docs/adr/README.md", "Superseded by 0999"),
            (
                "docs/adr/0001-broken.md",
                "Supersedes references missing ADR 0888",
            ),
            ("docs/adr/0001-broken.md", "ADR H1 heading"),
            ("docs/adr/0001-broken.md", "**Status:**"),
            ("docs/adr/0001-broken.md", "exact H2 sections"),
        ] {
            assert_has(&diags, rel, needle);
        }
    }

    #[test]
    fn heading_word_count_and_slug_handle_csharp_edge_case() {
        assert_eq!(heading_word_count("C# Client Guide"), 3);
        assert_eq!(heading_word_count("Learning C#"), 2);
        assert_eq!(slugify_gfm("C# Client Guide"), "c-client-guide");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escaping_repo_root_is_rejected() {
        use std::os::unix::fs::symlink;

        let outside = TempWorkDir::new("docs-outside").expect("outside dir");
        let outside_file = outside
            .write_file("secret.md", b"# Outside File\n", 0o600)
            .expect("write outside");
        let repo = TempWorkDir::new("docs-symlink").expect("repo dir");
        let link_path = repo.path().join("docs/escape.md");
        fs::create_dir_all(link_path.parent().expect("parent")).expect("mkdir");
        symlink(&outside_file, &link_path).expect("symlink");
        write_fixture(
            repo.path(),
            "README.md",
            "# Root Doc\n\nSee [Escape](docs/escape.md).\n",
        );

        let (_, _, diags) = verify_repository(repo.path()).expect("verify");
        assert_has(&diags, "README.md", "escapes the repository root");
    }
}
