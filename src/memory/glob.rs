//! Pure-Rust zero-dependency file/directory glob matcher for `EvidenceType::Structural` and
//! `EvidenceType::Empirical` watched code paths (e.g. `src/store/**`, `src/sql/*.rs`, `*.toml`).
//!
//! Supports:
//! - `*`   matches zero or more non-`/` characters within a path segment
//! - `**`  matches zero or more path segments (including nested directories and zero segments)
//! - `?`   matches any single non-`/` character
//! - Normalizes leading `./`, leading `/`, and `\` separators cleanly.

/// Normalize a relative repo path or glob pattern for deterministic matching.
pub fn normalize_rel_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    while let Some(rest) = s.strip_prefix('/') {
        s = rest.to_string();
    }
    // Trim trailing slash only when it's not the root, turning directory prefix `src/store/`
    // into `src/store/**` when called via `glob_match`.
    s
}

/// Return true if repository-relative `path` matches `pattern`.
///
/// Convenience: a trailing directory slash like `"src/store/"` automatically matches all files
/// inside `src/store/**`!
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let mut norm_pat = normalize_rel_path(pattern);
    let norm_path = normalize_rel_path(path);
    if norm_pat.is_empty() || norm_path.is_empty() {
        return false;
    }
    if norm_pat.ends_with('/') {
        norm_pat.push_str("**");
    }
    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    match_segments(&pat_segs, &path_segs)
}

/// Return true if `path` matches ANY glob in `globs`.
pub fn matches_any_glob(globs: &[String], path: &str) -> Option<String> {
    for g in globs {
        if glob_match(g, path) {
            return Some(g.clone());
        }
    }
    None
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    // Iterative DP / two-pointer backtracking for `**` across segments (worst-case O(P * S), tiny).
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si: usize = 0;

    while si < path.len() {
        if pi < pat.len() && pat[pi] == "**" {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if pi < pat.len() && match_segment(pat[pi], path[si]) {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            star_si += 1;
            si = star_si;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == "**" {
        pi += 1;
    }
    pi == pat.len()
}

fn match_segment(pat: &str, seg: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let s: Vec<char> = seg.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si: usize = 0;

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            star_si += 1;
            si = star_si;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_files_directories_and_nested_wildcards() {
        assert!(glob_match("src/store/**", "src/store/wal.rs"));
        assert!(glob_match("src/store/**", "src/store/nested/prolly.rs"));
        assert!(glob_match("src/store/", "src/store/wal.rs"));
        assert!(!glob_match("src/store/**", "src/sql/parser.rs"));

        assert!(glob_match("src/sql/*.rs", "src/sql/exec.rs"));
        assert!(!glob_match("src/sql/*.rs", "src/sql/nested/exec.rs"));

        assert!(glob_match("src/**/*.rs", "src/lib.rs"));
        assert!(glob_match("src/**/*.rs", "src/memory/recall.rs"));
        assert!(!glob_match("src/**/*.rs", "tests/v5.rs"));

        assert!(glob_match("./docs/policy-?.md", "docs/policy-1.md"));
        assert!(!glob_match("./docs/policy-?.md", "docs/policy-12.md"));
    }
}
