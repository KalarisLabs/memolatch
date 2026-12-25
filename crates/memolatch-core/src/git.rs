//! Zero-subprocess `.git` `commondir` + normalized `origin` remote + Unicode-NFC
//! canonical project identity, worktree `HEAD` resolution, hashing, atomic file
//! writes, and path-traversal guards.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::error::{MemolatchError, Result};
use crate::types::ProjectIdentity;

const MAX_GIT_META_BYTES: u64 = 1024 * 1024; // 1 MiB safety bound for .git metadata reads
const MAX_BLAKE3_FILE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB safety bound for blake3_file
const MAX_GIT_REF_LEN: usize = 256;
const MAX_SYMREF_DEPTH: usize = 5;
const RENAME_BACKOFF_MS: [u64; 5] = [10, 20, 40, 80, 150];
const MAX_SLUG_LEN: usize = 64;

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolves the canonical [`ProjectIdentity`] for `start_dir` purely from
/// filesystem metadata and `.git` files, with zero `git` subprocess spawns.
///
/// Unifies linked git worktrees (T3 Code, Paseo, Claude Code, Codex, OpenHands,
/// DSH, Oh-My-Pi) via `.git` `gitdir:` + `commondir`, normalizes the `origin`
/// remote URL, and canonicalizes paths to Unicode NFC so macOS APFS NFD/NFC
/// differences never split a project across multiple vault directories.
pub fn resolve_project(start_dir: &Path) -> Result<ProjectIdentity> {
    let fs_start = resolve_fs_start_dir(start_dir)?;

    if let Some(repo) = discover_git_repo(&fs_start)? {
        let remote_raw = read_origin_remote_url(&repo.common_dir)?;
        let remote_normalized = remote_raw.as_deref().and_then(normalize_remote_url);

        let nfc_primary_root = normalize_nfc_path(&repo.primary_root);
        let nfc_common_dir = normalize_nfc_path(&repo.common_dir);

        let project_id = compute_project_id(remote_normalized.as_deref(), &nfc_primary_root);
        let slug = derive_slug(remote_normalized.as_deref(), &nfc_primary_root);
        let (worktree_branch, worktree_head_sha) =
            read_worktree_head(&repo.git_dir, &repo.common_dir)?;

        return Ok(ProjectIdentity {
            project_id,
            slug,
            primary_root: nfc_primary_root,
            common_dir: Some(nfc_common_dir),
            remote_normalized,
            worktree_branch,
            worktree_head_sha,
            is_git_repo: true,
        });
    }

    let nfc_root = normalize_nfc_path(&fs_start);
    let project_id = compute_project_id(None, &nfc_root);
    let slug = derive_slug(None, &nfc_root);

    Ok(ProjectIdentity {
        project_id,
        slug,
        primary_root: nfc_root,
        common_dir: None,
        remote_normalized: None,
        worktree_branch: None,
        worktree_head_sha: None,
        is_git_repo: false,
    })
}

/// Canonicalizes `p` (when present on disk), applies Unicode NFC normalization,
/// strips Windows verbatim `\\?\` prefixes, lowercases Windows drive letters,
/// and normalizes path separators to `/`.
pub fn normalize_nfc_path(p: &Path) -> PathBuf {
    let candidate = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    PathBuf::from(normalize_nfc_path_str(&candidate.to_string_lossy()))
}

/// Normalizes a Git remote URL (HTTPS, HTTP, SSH, SCP-style `git@host:org/repo`,
/// `git://`, or `file://`) into a canonical lowercase identifier with credentials,
/// scheme, default ports, and trailing `.git` stripped.
///
/// Examples:
/// - `https://user:tok@github.com/KalarisLabs/memolatch.git` -> `github.com/kalarislabs/memolatch`
/// - `git@github.com:KalarisLabs/memolatch.git` -> `github.com/kalarislabs/memolatch`
/// - `ssh://git@github.com:22/KalarisLabs/memolatch.git` -> `github.com/kalarislabs/memolatch`
pub fn normalize_remote_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (scheme, after_scheme) = match trimmed.find("://") {
        Some(idx) => {
            let sch = trimmed[..idx].to_ascii_lowercase();
            (Some(sch), &trimmed[idx + 3..])
        }
        None => (None, trimmed),
    };

    let without_creds = strip_remote_credentials(after_scheme, scheme.is_some());
    let without_default_port = strip_default_port(without_creds, scheme.as_deref());

    let mut normalized = String::with_capacity(without_default_port.len());
    let mut prev_slash = false;
    for ch in without_default_port.nfc() {
        let mapped = match ch {
            ':' | '\\' => '/',
            other => other,
        };
        if mapped == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
            normalized.push('/');
        } else {
            prev_slash = false;
            for lower in mapped.to_lowercase() {
                normalized.push(lower);
            }
        }
    }

    let mut s = normalized.as_str().trim_matches('/');
    if let Some(stripped) = s.strip_suffix(".git") {
        s = stripped.trim_end_matches('/');
    }

    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

/// Sanitizes a repository or directory name into a clean, cross-OS,
/// Obsidian-safe lowercase folder slug (`[a-z0-9_-]`).
pub fn sanitize_slug(raw: &str) -> String {
    let nfc: String = raw.nfc().collect();
    let trimmed = nfc.trim();
    let base = trimmed
        .strip_suffix(".git")
        .or_else(|| trimmed.strip_suffix(".GIT"))
        .unwrap_or(trimmed);

    let mut out = String::with_capacity(base.len().min(MAX_SLUG_LEN));
    let mut last_dash = false;

    for ch in base.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' {
            out.push(lower);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= MAX_SLUG_LEN {
            break;
        }
    }

    let clean = out.trim_matches(|c| c == '-' || c == '_');
    if clean.is_empty() {
        return String::from("project");
    }

    if is_windows_reserved_name(clean) {
        format!("proj-{clean}")
    } else {
        clean.to_owned()
    }
}

/// Produces a deterministic collision-free project slug `<slug>-<project_id[..6]>`
/// when two distinct repositories share the same basename.
pub fn disambiguate_slug(base: &str, project_id: &str) -> String {
    let clean_base = sanitize_slug(base);
    let suffix: String = project_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(6)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if suffix.is_empty() {
        clean_base
    } else {
        format!("{clean_base}-{suffix}")
    }
}

/// Computes the lower-hex BLAKE3 digest of a file on disk using streaming I/O
/// bounded to 64 MiB.
pub fn blake3_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    if let Ok(meta) = file.metadata()
        && meta.len() > MAX_BLAKE3_FILE_BYTES
    {
        return Err(MemolatchError::InvalidInput(format!(
            "file '{}' exceeds 64 MiB safety limit for hashing",
            path.display()
        )));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total_read: u64 = 0;
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        total_read = total_read.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if total_read > MAX_BLAKE3_FILE_BYTES {
            return Err(MemolatchError::InvalidInput(format!(
                "file '{}' exceeds 64 MiB safety limit for hashing",
                path.display()
            )));
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Computes the lower-hex BLAKE3 digest of an in-memory byte slice.
pub fn blake3_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Computes the standard lower-hex SHA-256 digest of an in-memory byte slice.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Atomically writes `content` to `path` via a unique sibling temporary file,
/// `sync_all()`, and rename with 5-attempt exponential backoff
/// (`[10, 20, 40, 80, 150]` ms) for Windows antivirus / Obsidian sharing locks.
pub fn atomic_write_file(path: &Path, content: &[u8]) -> Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    create_dir_all_secure(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            MemolatchError::InvalidInput(format!(
                "cannot atomically write path without a file name: {}",
                path.display()
            ))
        })?;

    let pid = std::process::id();
    let (tmp_path, mut tmp_file) = create_unique_sibling_temp(parent, file_name, pid)?;

    let write_result = (|| -> io::Result<()> {
        tmp_file.write_all(content)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    // Close the file handle before rename (required on Windows).
    drop(tmp_file);

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(MemolatchError::Io(err));
    }

    let mut attempt = 0usize;
    loop {
        match fs::rename(&tmp_path, path) {
            Ok(()) => return Ok(()),
            Err(err) if is_retryable_rename_error(&err) && attempt < RENAME_BACKOFF_MS.len() => {
                thread::sleep(Duration::from_millis(RENAME_BACKOFF_MS[attempt]));
                attempt += 1;
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(MemolatchError::Io(err));
            }
        }
    }
}

/// Verifies that `candidate` (relative to `root` or absolute) resolves strictly
/// inside `root`, rejecting any `..` traversal segments, NUL bytes, or symlink
/// escapes outside `root`.
pub fn ensure_within_root(root: &Path, candidate: &Path) -> Result<PathBuf> {
    if candidate.to_string_lossy().contains('\0') {
        return Err(MemolatchError::PathTraversal(
            "candidate path contains NUL byte".to_owned(),
        ));
    }

    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(MemolatchError::PathTraversal(format!(
                "parent directory traversal '..' rejected in '{}'",
                candidate.display()
            )));
        }
    }

    let canonical_root = canonicalize_existing_prefix(root)?;

    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canonical_root.join(candidate)
    };

    let resolved = canonicalize_existing_prefix(&joined)?;

    if !resolved.starts_with(&canonical_root) {
        return Err(MemolatchError::PathTraversal(format!(
            "'{}' escapes root '{}'",
            candidate.display(),
            canonical_root.display()
        )));
    }

    Ok(resolved)
}

#[derive(Debug, Clone)]
struct DiscoveredGitRepo {
    primary_root: PathBuf,
    git_dir: PathBuf,
    common_dir: PathBuf,
}

fn resolve_fs_start_dir(start_dir: &Path) -> Result<PathBuf> {
    let abs = if start_dir.is_absolute() {
        start_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(start_dir)
    };

    let resolved = fs::canonicalize(&abs).unwrap_or(abs);
    if let Ok(meta) = fs::metadata(&resolved)
        && meta.is_file()
        && let Some(parent) = resolved.parent()
    {
        return Ok(parent.to_path_buf());
    }
    Ok(resolved)
}

fn discover_git_repo(fs_start: &Path) -> Result<Option<DiscoveredGitRepo>> {
    let mut current = Some(fs_start);

    while let Some(dir) = current {
        let dot_git = dir.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Ok(sym_meta) if sym_meta.file_type().is_symlink() => {
                return Err(MemolatchError::PathTraversal(format!(
                    "symlinked .git entry rejected at '{}'",
                    dot_git.display()
                )));
            }
            Ok(meta) if meta.is_dir() => {
                let git_dir = fs::canonicalize(&dot_git).unwrap_or(dot_git);
                let common_dir = resolve_common_dir(&git_dir)?;
                let primary_root = derive_primary_root(dir, &git_dir, &common_dir);
                return Ok(Some(DiscoveredGitRepo {
                    primary_root,
                    git_dir,
                    common_dir,
                }));
            }
            Ok(meta) if meta.is_file() => {
                let raw = read_bounded_utf8(&dot_git)?;
                let Some(gitdir_val) = parse_gitdir_pointer(&raw) else {
                    return Err(MemolatchError::Config(format!(
                        "malformed .git file at '{}': missing 'gitdir:' directive",
                        dot_git.display()
                    )));
                };

                validate_git_pointer_str(gitdir_val, "gitdir")?;
                let git_dir_raw = resolve_relative_path(dir, Path::new(gitdir_val));
                reject_symlink_target(&git_dir_raw, "gitdir")?;
                let git_dir = fs::canonicalize(&git_dir_raw).unwrap_or(git_dir_raw);
                let common_dir = resolve_common_dir(&git_dir)?;
                let primary_root = derive_primary_root(dir, &git_dir, &common_dir);

                return Ok(Some(DiscoveredGitRepo {
                    primary_root,
                    git_dir,
                    common_dir,
                }));
            }
            Ok(_) | Err(_) => {}
        }

        current = dir.parent();
    }

    Ok(None)
}

fn parse_gitdir_pointer(contents: &str) -> Option<&str> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gitdir:") {
            let target = rest.trim();
            if !target.is_empty() {
                return Some(target);
            }
        }
    }
    None
}

fn resolve_common_dir(git_dir: &Path) -> Result<PathBuf> {
    let commondir_file = git_dir.join("commondir");
    if let Ok(sym_meta) = fs::symlink_metadata(&commondir_file) {
        if sym_meta.file_type().is_symlink() {
            return Err(MemolatchError::PathTraversal(format!(
                "symlinked commondir file rejected at '{}'",
                commondir_file.display()
            )));
        }
        if sym_meta.is_file() {
            let raw = read_bounded_utf8(&commondir_file)?;
            let target = raw.trim();
            if !target.is_empty() {
                validate_git_pointer_str(target, "commondir")?;
                let resolved = resolve_relative_path(git_dir, Path::new(target));
                reject_symlink_target(&resolved, "commondir")?;
                return Ok(fs::canonicalize(&resolved).unwrap_or(resolved));
            }
        }
    }
    Ok(git_dir.to_path_buf())
}

fn validate_git_pointer_str(raw: &str, label: &str) -> Result<()> {
    if raw.contains('\0') {
        return Err(MemolatchError::PathTraversal(format!(
            "git {label} pointer contains NUL byte"
        )));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(MemolatchError::PathTraversal(format!(
            "UNC/device path rejected in git {label} pointer: '{raw}'"
        )));
    }
    Ok(())
}

fn reject_symlink_target(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(MemolatchError::PathTraversal(format!(
            "symlinked git {label} target rejected: '{}'",
            path.display()
        )));
    }
    Ok(())
}

fn derive_primary_root(worktree_dir: &Path, git_dir: &Path, common_dir: &Path) -> PathBuf {
    if common_dir != git_dir {
        if common_dir.file_name().and_then(|n| n.to_str()) == Some(".git")
            && let Some(parent) = common_dir.parent()
        {
            return fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        }
        return common_dir.to_path_buf();
    }
    fs::canonicalize(worktree_dir).unwrap_or_else(|_| worktree_dir.to_path_buf())
}

fn resolve_relative_path(base: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    }
}

fn read_origin_remote_url(common_dir: &Path) -> Result<Option<String>> {
    let config_path = common_dir.join("config");
    let Ok(meta) = fs::metadata(&config_path) else {
        return Ok(None);
    };
    if !meta.is_file() {
        return Ok(None);
    }

    let contents = read_bounded_utf8(&config_path)?;
    Ok(parse_origin_url_from_git_config(&contents))
}

fn parse_origin_url_from_git_config(contents: &str) -> Option<String> {
    let mut in_origin = false;
    let mut origin_url: Option<String> = None;

    for raw_line in contents.lines() {
        let line = strip_git_config_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            in_origin = is_remote_origin_header(&line[1..line.len() - 1]);
            continue;
        }

        if in_origin
            && let Some((key, val)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("url")
        {
            let cleaned = unquote_git_config_value(val.trim());
            if !cleaned.is_empty() {
                origin_url = Some(cleaned);
            }
        }
    }

    origin_url
}

fn strip_git_config_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' | ';' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn is_remote_origin_header(header_inner: &str) -> bool {
    let trimmed = header_inner.trim();
    let Some(first_quote) = trimmed.find('"') else {
        return false;
    };
    let section = trimmed[..first_quote].trim();
    if !section.eq_ignore_ascii_case("remote") {
        return false;
    }
    let rest = &trimmed[first_quote + 1..];
    let Some(end_quote) = rest.rfind('"') else {
        return false;
    };
    let subsection = &rest[..end_quote];
    let trailing = rest[end_quote + 1..].trim();
    subsection == "origin" && trailing.is_empty()
}

fn unquote_git_config_value(val: &str) -> String {
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        let inner = &val[1..val.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\'
                && let Some(next) = chars.next()
            {
                out.push(next);
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        val.to_owned()
    }
}

fn read_worktree_head(
    git_dir: &Path,
    common_dir: &Path,
) -> Result<(Option<String>, Option<String>)> {
    let head_path = git_dir.join("HEAD");
    let Ok(meta) = fs::metadata(&head_path) else {
        return Ok((None, None));
    };
    if !meta.is_file() {
        return Ok((None, None));
    }

    let raw_head = read_bounded_utf8(&head_path)?;
    let trimmed = raw_head.trim();
    if trimmed.is_empty() {
        return Ok((None, None));
    }

    if let Some(ref_target) = trimmed.strip_prefix("ref:") {
        let ref_name = ref_target.trim();
        if !is_safe_git_ref_name(ref_name) {
            return Ok((None, None));
        }
        let branch = ref_name
            .strip_prefix("refs/heads/")
            .unwrap_or(ref_name)
            .to_owned();
        let sha = resolve_ref_sha(git_dir, common_dir, ref_name, 0)?;
        return Ok(((!branch.is_empty()).then_some(branch), sha));
    }

    if is_hex_sha(trimmed) {
        return Ok((None, Some(trimmed.to_ascii_lowercase())));
    }

    Ok((None, None))
}

fn resolve_ref_sha(
    git_dir: &Path,
    common_dir: &Path,
    ref_name: &str,
    depth: usize,
) -> Result<Option<String>> {
    if depth >= MAX_SYMREF_DEPTH || !is_safe_git_ref_name(ref_name) {
        return Ok(None);
    }

    for base in [git_dir, common_dir] {
        let ref_file = base.join(ref_name);
        if let Ok(meta) = fs::metadata(&ref_file)
            && meta.is_file()
        {
            let contents = read_bounded_utf8(&ref_file)?;
            let trimmed = contents.trim();
            if let Some(nested) = trimmed.strip_prefix("ref:") {
                return resolve_ref_sha(git_dir, common_dir, nested.trim(), depth + 1);
            }
            if is_hex_sha(trimmed) {
                return Ok(Some(trimmed.to_ascii_lowercase()));
            }
        }
    }

    let packed_path = common_dir.join("packed-refs");
    if let Ok(meta) = fs::metadata(&packed_path)
        && meta.is_file()
    {
        let contents = read_bounded_utf8(&packed_path)?;
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            if let (Some(sha), Some(target)) = (parts.next(), parts.next())
                && target == ref_name
                && is_hex_sha(sha)
            {
                return Ok(Some(sha.to_ascii_lowercase()));
            }
        }
    }

    Ok(None)
}

fn is_safe_git_ref_name(ref_name: &str) -> bool {
    if ref_name.len() > MAX_GIT_REF_LEN || !is_safe_git_ref_path(ref_name) {
        return false;
    }
    !ref_name
        .chars()
        .any(|c| c.is_control() || c == '`' || c == '\r' || c == '\n')
}

fn is_safe_git_ref_path(ref_name: &str) -> bool {
    if ref_name.is_empty()
        || ref_name.starts_with('/')
        || ref_name.contains('\\')
        || ref_name.contains('\0')
    {
        return false;
    }
    !ref_name.split('/').any(|seg| seg.is_empty() || seg == "..")
}

fn is_hex_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn compute_project_id(remote_normalized: Option<&str>, nfc_primary_root: &Path) -> String {
    let material = if let Some(remote) = remote_normalized {
        format!("remote:{remote}")
    } else {
        let norm_str = normalize_nfc_path_str(&nfc_primary_root.to_string_lossy());
        format!("path:{norm_str}")
    };
    let digest = blake3_bytes(material.as_bytes());
    digest.chars().take(12).collect()
}

fn derive_slug(remote_normalized: Option<&str>, nfc_primary_root: &Path) -> String {
    if let Some(remote) = remote_normalized
        && let Some(last) = remote.rsplit('/').find(|seg| !seg.is_empty())
    {
        return sanitize_slug(last);
    }

    let basename = nfc_primary_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("project");
    sanitize_slug(basename)
}

fn normalize_nfc_path_str(raw: &str) -> String {
    let nfc: String = raw.nfc().collect();

    // Strip Windows verbatim prefixes (`\\?\UNC\...`, `\\?\...`, or forward-slash forms).
    let stripped = if let Some(unc) = nfc
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| nfc.strip_prefix("//?/UNC/"))
    {
        format!("//{unc}")
    } else if let Some(rest) = nfc
        .strip_prefix(r"\\?\")
        .or_else(|| nfc.strip_prefix("//?/"))
    {
        rest.to_owned()
    } else {
        nfc
    };

    let mut slashed = stripped.replace('\\', "/");

    // Lowercase Windows drive letter (`C:/...` -> `c:/...`).
    let bytes = slashed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let lower_drive = (bytes[0] as char).to_ascii_lowercase();
        let mut rebuilt = String::with_capacity(slashed.len());
        rebuilt.push(lower_drive);
        rebuilt.push_str(&slashed[1..]);
        slashed = rebuilt;
    }

    // Trim trailing slash unless root `/` or Windows drive root `c:/`.
    while slashed.len() > 1 && slashed.ends_with('/') {
        let is_drive_root = slashed.len() == 3
            && slashed.as_bytes()[0].is_ascii_alphabetic()
            && slashed.as_bytes()[1] == b':';
        if is_drive_root {
            break;
        }
        slashed.pop();
    }

    slashed
}

fn strip_remote_credentials(after_scheme: &str, had_scheme: bool) -> &str {
    let boundary = if had_scheme {
        after_scheme.find('/')
    } else {
        after_scheme.find(['/', ':'])
    };
    let authority = match boundary {
        Some(idx) => &after_scheme[..idx],
        None => after_scheme,
    };
    if let Some(at_pos) = authority.rfind('@') {
        &after_scheme[at_pos + 1..]
    } else {
        after_scheme
    }
}

fn strip_default_port<'a>(input: &'a str, scheme: Option<&str>) -> std::borrow::Cow<'a, str> {
    let Some(sch) = scheme else {
        return std::borrow::Cow::Borrowed(input);
    };
    let default_port = match sch {
        "ssh" => "22",
        "https" => "443",
        "http" => "80",
        "git" => "9418",
        _ => return std::borrow::Cow::Borrowed(input),
    };

    let Some(slash_idx) = input.find('/') else {
        return std::borrow::Cow::Borrowed(input);
    };
    let authority = &input[..slash_idx];
    let rest = &input[slash_idx..];

    if let Some((host, port)) = authority.rsplit_once(':')
        && port == default_port
        && !host.is_empty()
    {
        return std::borrow::Cow::Owned(format!("{host}{rest}"));
    }

    std::borrow::Cow::Borrowed(input)
}

fn is_windows_reserved_name(slug: &str) -> bool {
    matches!(
        slug,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn read_bounded_utf8(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let mut limited = file.take(MAX_GIT_META_BYTES + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_GIT_META_BYTES {
        return Err(MemolatchError::Config(format!(
            "git metadata file '{}' exceeds 1 MiB safety limit",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|err| {
        MemolatchError::Config(format!(
            "git metadata file '{}' is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

/// Creates directory `path` and all missing parents with `0o700` permissions on Unix.
pub(crate) fn create_dir_all_secure(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// Returns an [`OpenOptions`] pre-configured with `0o600` creation mode on Unix.
pub(crate) fn open_options_secure() -> OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.mode(0o600);
        opts
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
    }
}

/// Enforces `0o600` permissions on an existing non-symlink file on Unix.
pub(crate) fn set_file_mode_0600(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path)
            && !meta.file_type().is_symlink()
        {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn create_unique_sibling_temp(parent: &Path, file_name: &str, pid: u32) -> Result<(PathBuf, File)> {
    for _ in 0..64 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}");
        let tmp_path = parent.join(tmp_name);
        match open_options_secure()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(MemolatchError::Io(err)),
        }
    }

    Err(MemolatchError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique sibling temporary file after 64 attempts",
    )))
}

fn is_retryable_rename_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    // Windows ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32),
    // and ERROR_LOCK_VIOLATION (33).
    matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

fn canonicalize_existing_prefix(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    if let Ok(canon) = fs::canonicalize(&abs) {
        return Ok(canon);
    }

    // Walk upward until we hit an existing ancestor; reject broken symlinks explicitly.
    let mut missing_suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = abs.as_path();

    loop {
        if let Ok(sym_meta) = fs::symlink_metadata(cursor) {
            if sym_meta.file_type().is_symlink() {
                // Canonicalization failed for a symlink itself -> dangling/broken symlink.
                return Err(MemolatchError::PathTraversal(format!(
                    "broken or unresolvable symlink rejected: '{}'",
                    cursor.display()
                )));
            }
            let mut base = fs::canonicalize(cursor)?;
            for seg in missing_suffix.into_iter().rev() {
                base.push(seg);
            }
            return Ok(base);
        }

        match (cursor.file_name(), cursor.parent()) {
            (Some(name), Some(parent)) => {
                missing_suffix.push(name.to_os_string());
                cursor = parent;
            }
            _ => {
                return Err(MemolatchError::PathTraversal(format!(
                    "unable to resolve path root for '{}'",
                    path.display()
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_rename_errors_include_windows_lock_and_sharing_violations() {
        assert!(is_retryable_rename_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied",
        )));
        assert!(is_retryable_rename_error(&io::Error::from_raw_os_error(5)));
        assert!(is_retryable_rename_error(&io::Error::from_raw_os_error(32)));
        assert!(is_retryable_rename_error(&io::Error::from_raw_os_error(33)));
        assert!(!is_retryable_rename_error(&io::Error::new(
            io::ErrorKind::NotFound,
            "not found",
        )));
    }
}
