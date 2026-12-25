use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Normalize a string to Unicode NFC (prevents macOS APFS NFD vs NFC duplicate projects).
pub fn normalize_nfc(input: &str) -> String {
    input.nfc().collect()
}

/// Resolve the MemoLatch vault root (`MEMOLATCH_VAULT` override or `~/.memolatch`).
pub fn vault_root() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("MEMOLATCH_VAULT") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(normalize_nfc(trimmed)));
        }
    }
    let home = dirs::home_dir().context("Could not determine home directory")?;
    Ok(home.join(".memolatch"))
}

/// Resolve the universal Agent Skills directory (`~/.agents/skills/memolatch`).
pub fn universal_skill_dir() -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not determine home directory")?;
    Ok(home.join(".agents").join("skills").join("memolatch"))
}

/// Resolve the git commonDir directly on disk without spawning a `git` subprocess.
/// Works for both standard repositories and linked `git worktree` checkouts.
pub fn resolve_git_common_dir(start: &Path) -> Option<PathBuf> {
    let mut current = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    if current.is_file() {
        current = current.parent()?.to_path_buf();
    }

    loop {
        let dot_git = current.join(".git");
        if dot_git.is_dir() {
            return Some(fs::canonicalize(&dot_git).unwrap_or(dot_git));
        }
        if dot_git.is_file() {
            if let Ok(contents) = fs::read_to_string(&dot_git) {
                for line in contents.lines() {
                    if let Some(raw_gitdir) = line.strip_prefix("gitdir:") {
                        let gitdir_trimmed = raw_gitdir.trim();
                        let gitdir_path = if Path::new(gitdir_trimmed).is_absolute() {
                            PathBuf::from(gitdir_trimmed)
                        } else {
                            current.join(gitdir_trimmed)
                        };
                        let gitdir_canon =
                            fs::canonicalize(&gitdir_path).unwrap_or(gitdir_path);

                        // If this is a linked worktree, `<gitdir>/commondir` points to the shared .git dir.
                        let commondir_file = gitdir_canon.join("commondir");
                        if commondir_file.is_file() {
                            if let Ok(common_rel) = fs::read_to_string(&commondir_file) {
                                let common_trimmed = common_rel.trim();
                                let common_path = if Path::new(common_trimmed).is_absolute() {
                                    PathBuf::from(common_trimmed)
                                } else {
                                    gitdir_canon.join(common_trimmed)
                                };
                                return Some(
                                    fs::canonicalize(&common_path).unwrap_or(common_path),
                                );
                            }
                        }
                        return Some(gitdir_canon);
                    }
                }
            }
        }

        if !current.pop() {
            return None;
        }
    }
}

/// Resolve a clean, NFC-normalized project slug for a working directory or git repository.
/// Worktrees of the same repo map to the exact same slug via `commonDir`.
pub fn resolve_project_slug(path: &Path) -> String {
    let base_dir = if let Some(common_git) = resolve_git_common_dir(path) {
        // Parent of `.git` is the canonical repository root (or the bare repo dir name).
        if common_git
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n == ".git")
            .unwrap_or(false)
        {
            common_git
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or(common_git)
        } else {
            common_git
        }
    } else {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    };

    let raw_name = base_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("default-project");
    let nfc = normalize_nfc(raw_name);
    let trimmed = nfc.trim_end_matches(".git");
    slugify(trimmed)
}

/// Read the current git HEAD commit SHA directly from `.git` without spawning `git`.
pub fn read_git_head_sha(path: &Path) -> Option<String> {
    let common_dir = resolve_git_common_dir(path)?;
    // For worktrees, HEAD lives in the worktree's own gitdir if present, else common_dir.
    let head_path = find_local_git_dir(path)
        .map(|d| d.join("HEAD"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| common_dir.join("HEAD"));

    let head = fs::read_to_string(&head_path).ok()?;
    let head = head.trim();
    if let Some(ref_path) = head.strip_prefix("ref:") {
        let ref_rel = ref_path.trim();
        let loose_ref = common_dir.join(ref_rel);
        if let Ok(sha) = fs::read_to_string(&loose_ref) {
            return Some(sha.trim().to_string());
        }
        // Fallback to packed-refs
        let packed = common_dir.join("packed-refs");
        if let Ok(contents) = fs::read_to_string(&packed) {
            for line in contents.lines() {
                if line.starts_with('#') || line.starts_with('^') {
                    continue;
                }
                let mut parts = line.split_whitespace();
                if let (Some(sha), Some(r)) = (parts.next(), parts.next()) {
                    if r == ref_rel {
                        return Some(sha.to_string());
                    }
                }
            }
        }
        None
    } else if head.len() >= 7 && head.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(head.to_string())
    } else {
        None
    }
}

fn find_local_git_dir(start: &Path) -> Option<PathBuf> {
    let mut current = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    loop {
        let dot_git = current.join(".git");
        if dot_git.is_dir() {
            return Some(dot_git);
        }
        if dot_git.is_file() {
            if let Ok(contents) = fs::read_to_string(&dot_git) {
                for line in contents.lines() {
                    if let Some(raw_gitdir) = line.strip_prefix("gitdir:") {
                        let p = Path::new(raw_gitdir.trim());
                        let full = if p.is_absolute() {
                            p.to_path_buf()
                        } else {
                            current.join(p)
                        };
                        return Some(fs::canonicalize(&full).unwrap_or(full));
                    }
                }
            }
        }
        if !current.pop() {
            return None;
        }
    }
}

pub fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "default-project".to_string()
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn normalizes_nfd_and_nfc_to_same_slug() {
        // "café" in NFC vs NFD (e + combining acute accent)
        let nfc = "caf\u{00e9}-app";
        let nfd = "cafe\u{0301}-app";
        assert_eq!(slugify(&normalize_nfc(nfc)), slugify(&normalize_nfc(nfd)));
    }

    #[test]
    fn unifies_git_worktree_via_commondir() {
        let tmp = TempDir::new().unwrap();
        let main_repo = tmp.path().join("acme-payments");
        let main_git = main_repo.join(".git");
        let wt_git = main_git.join("worktrees").join("feature-branch");
        let wt_dir = tmp.path().join("acme-payments-wt");

        fs::create_dir_all(&wt_git).unwrap();
        fs::create_dir_all(&wt_dir).unwrap();
        fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        fs::write(
            wt_dir.join(".git"),
            format!("gitdir: {}\n", wt_git.display()),
        )
        .unwrap();

        let slug_main = resolve_project_slug(&main_repo);
        let slug_wt = resolve_project_slug(&wt_dir);
        assert_eq!(slug_main, "acme-payments");
        assert_eq!(slug_wt, "acme-payments");
    }
}
