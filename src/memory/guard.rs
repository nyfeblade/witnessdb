//! Pre-Write Secrets & PII Leak Guard + `.witnessignore` Matcher.
//!
//! WitnessDB is built for **agent engineering memory** (architecture, code invariants, tests,
//! policies, handoffs) — NOT regulated customer PII (until/unless an audited AEAD + external KMS
//! replaces the built-in zero-dependency envelope cipher).
//!
//! Before any quote, source, or session note hits disk:
//! 1. [`IgnoreMatcher`] checks `.witnessignore` (plus strict built-in defaults covering `.env*`,
//!    private keys, credentials, secret directories, and lockfiles) and refuses to store quotes
//!    or sources from ignored paths.
//! 2. [`redact_secrets`] runs a fast, zero-dependency pattern redactor catching private key
//!    headers, common API tokens (`sk-...`, `ghp_...`, `AKIA...`, `AIza...`, `xoxb-...`, etc.),
//!    `Bearer` tokens, JWTs, DB/service URLs with embedded passwords, and `SECRET=...` assignments,
//!    emitting explicit warnings whenever content is redacted or blocked.

use std::fs;
use std::path::Path;

use crate::memory::glob::{glob_match, normalize_rel_path};

/// Built-in default ignore patterns always active even when no `.witnessignore` file exists.
pub const DEFAULT_IGNORE_PATTERNS: &[&str] = &[
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.kdbx",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "**/id_rsa",
    "**/id_ed25519",
    "*.secret",
    "*.secrets",
    "*credentials*",
    "**/*credentials*",
    "secrets.*",
    "**/secrets/**",
    ".aws/**",
    "**/.aws/**",
    ".ssh/**",
    "**/.ssh/**",
    ".npmrc",
    "**/.npmrc",
    ".netrc",
    "**/.netrc",
    ".pypirc",
    "**/.pypirc",
    "Cargo.lock",
    "**/Cargo.lock",
    "package-lock.json",
    "**/package-lock.json",
    "yarn.lock",
    "**/yarn.lock",
    "pnpm-lock.yaml",
    "**/pnpm-lock.yaml",
    "poetry.lock",
    "**/poetry.lock",
    "Gemfile.lock",
    "**/Gemfile.lock",
    "go.sum",
    "**/go.sum",
];

/// `.witnessignore` + built-in secret/lockfile path matcher.
#[derive(Clone, Debug)]
pub struct IgnoreMatcher {
    patterns: Vec<String>,
}

impl Default for IgnoreMatcher {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl IgnoreMatcher {
    pub fn with_defaults() -> Self {
        Self {
            patterns: DEFAULT_IGNORE_PATTERNS
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// Load defaults plus any `.witnessignore` found in `search_dir` (or its parent).
    pub fn load_for_dir(search_dir: Option<&Path>) -> Self {
        let mut matcher = Self::with_defaults();
        let mut candidates = Vec::new();
        if let Some(dir) = search_dir {
            candidates.push(dir.join(".witnessignore"));
            if let Some(parent) = dir.parent() {
                if !parent.as_os_str().is_empty() {
                    candidates.push(parent.join(".witnessignore"));
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join(".witnessignore"));
        }
        for path in candidates {
            if path.is_file() {
                if let Ok(text) = fs::read_to_string(&path) {
                    matcher.add_rules_from_str(&text);
                }
            }
        }
        matcher
    }

    pub fn add_rules_from_str(&mut self, text: &str) {
        for raw in text.lines() {
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let pat = t.trim_start_matches("./").to_string();
            if !pat.is_empty() && !self.patterns.contains(&pat) {
                self.patterns.push(pat);
            }
        }
    }

    /// Check if `raw_path` (a file path or `repo:<path>@<commit>` ref) matches any ignore rule.
    /// Returns the first matching pattern if blocked.
    pub fn matched_pattern(&self, raw_path: &str) -> Option<&str> {
        let stripped = extract_path_from_ref(raw_path);
        let norm = normalize_rel_path(stripped);
        let file_name = Path::new(&norm)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&norm);

        for pat in &self.patterns {
            let p_norm = normalize_rel_path(pat);
            // Match either full relative path, basename, or directory prefix (`dir/` -> `dir/**`).
            if glob_match(&p_norm, &norm) || glob_match(&p_norm, file_name) {
                return Some(pat.as_str());
            }
            if pat.ends_with('/') {
                let dir_glob = format!("{}**", p_norm);
                if glob_match(&dir_glob, &norm) {
                    return Some(pat.as_str());
                }
            }
        }
        None
    }

    pub fn is_ignored(&self, raw_path: &str) -> bool {
        self.matched_pattern(raw_path).is_some()
    }
}

fn extract_path_from_ref(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("repo:") {
        if let Some(at) = rest.rfind('@') {
            return &rest[..at];
        }
        return rest;
    }
    trimmed
}

/// Result of pre-write secret/token scanning & redaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactionResult {
    pub sanitized: String,
    pub findings: Vec<String>,
    pub had_secrets: bool,
}

/// Scan and redact sensitive secrets/tokens before any string is persisted to WitnessDB.
pub fn redact_secrets(input: &str) -> RedactionResult {
    if input.is_empty() {
        return RedactionResult {
            sanitized: String::new(),
            findings: Vec::new(),
            had_secrets: false,
        };
    }

    let mut text = input.to_string();
    let mut findings: Vec<String> = Vec::new();

    // 1. PEM Private Key blocks (`-----BEGIN ... PRIVATE KEY-----`)
    text = redact_private_key_blocks(&text, &mut findings);

    // 2. Database / service URLs with embedded credentials (`scheme://user:password@host`)
    text = redact_urls_with_passwords(&text, &mut findings);

    // 3. Bearer tokens (`Bearer <token>`)
    text = redact_bearer_tokens(&text, &mut findings);

    // 4. Known high-confidence API key / token prefixes & JWTs
    text = redact_known_token_prefixes(&text, &mut findings);

    // 5. Key=Value secret assignments (`API_KEY=...`, `DB_PASSWORD=...`, etc.)
    text = redact_secret_kv_assignments(&text, &mut findings);

    // 6. Plain-English prose credentials (`The editor password is ...`, `admin password: ...`, etc.)
    text = redact_prose_secrets(&text, &mut findings);

    let had_secrets = !findings.is_empty();
    RedactionResult {
        sanitized: text,
        findings,
        had_secrets,
    }
}

fn redact_private_key_blocks(input: &str, findings: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[start..];
        let Some(header_end) = after_begin.find("-----") else {
            break;
        };
        let header_line_end = after_begin[header_end + 5..]
            .find("-----")
            .map(|p| header_end + 5 + p + 5);
        let Some(hdr_end) = header_line_end else {
            out.push_str(&rest[..start + 11]);
            rest = &rest[start + 11..];
            continue;
        };
        let header = &after_begin[..hdr_end];
        if !header.contains("PRIVATE KEY") {
            out.push_str(&rest[..start + hdr_end]);
            rest = &rest[start + hdr_end..];
            continue;
        }
        out.push_str(&rest[..start]);
        out.push_str("[REDACTED_PRIVATE_KEY]");
        findings.push("redacted private key block".to_string());
        if let Some(end_marker) = after_begin[hdr_end..].find("-----END ") {
            let tail = &after_begin[hdr_end + end_marker..];
            if let Some(nl) = tail.find('\n') {
                rest = &tail[nl + 1..];
            } else {
                rest = "";
            }
        } else {
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn redact_urls_with_passwords(input: &str, findings: &mut Vec<String>) -> String {
    let schemes = [
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb+srv://",
        "mongodb://",
        "redis://",
        "rediss://",
        "amqp://",
        "amqps://",
        "https://",
        "http://",
    ];
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    let bytes = input.as_bytes();

    while idx < input.len() {
        let slice = &input[idx..];
        let matched_scheme = schemes.iter().find(|&&sch| {
            slice.len() >= sch.len() && slice[..sch.len()].eq_ignore_ascii_case(sch)
        });
        if let Some(&sch) = matched_scheme {
            // Find end of URL token (whitespace or quote/bracket)
            let mut end = idx + sch.len();
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b')' | b']' | b'>' | b',')
            {
                end += 1;
            }
            let url = &input[idx..end];
            let authority_plus = &url[sch.len()..];
            let authority = authority_plus.split('/').next().unwrap_or("");
            if let Some(at_pos) = authority.rfind('@') {
                let userinfo = &authority[..at_pos];
                if let Some(colon_pos) = userinfo.find(':') {
                    let user = &userinfo[..colon_pos];
                    let pass = &userinfo[colon_pos + 1..];
                    if !pass.is_empty() && !pass.contains("REDACTED") {
                        let host_and_path = &authority_plus[at_pos..];
                        out.push_str(&url[..sch.len()]);
                        out.push_str(user);
                        out.push_str(":[REDACTED_PASSWORD]");
                        out.push_str(host_and_path);
                        findings.push(format!("redacted password in {} URL", sch.trim_end_matches("://")));
                        idx = end;
                        continue;
                    }
                }
            }
            out.push_str(url);
            idx = end;
        } else {
            let ch = slice.chars().next().unwrap();
            out.push(ch);
            idx += ch.len_utf8();
        }
    }
    out
}

fn redact_bearer_tokens(input: &str, findings: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    let bytes = input.as_bytes();
    while idx < input.len() {
        let slice = &input[idx..];
        if slice.len() > 7 && slice[..7].eq_ignore_ascii_case("bearer ") {
            let tok_start = idx + 7;
            let mut tok_end = tok_start;
            while tok_end < bytes.len()
                && (bytes[tok_end].is_ascii_alphanumeric()
                    || matches!(bytes[tok_end], b'-' | b'_' | b'.' | b'+' | b'/' | b'='))
            {
                tok_end += 1;
            }
            let tok = &input[tok_start..tok_end];
            if tok.len() >= 16 && !tok.contains("REDACTED") && !is_placeholder(tok) {
                out.push_str(&input[idx..tok_start]);
                out.push_str("[REDACTED_BEARER_TOKEN]");
                findings.push("redacted Bearer token".to_string());
                idx = tok_end;
                continue;
            }
        }
        let ch = slice.chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn redact_known_token_prefixes(input: &str, findings: &mut Vec<String>) -> String {
    let prefixes: &[(&str, usize, &str)] = &[
        ("sk-ant-", 20, "Anthropic API key"),
        ("sk-proj-", 20, "OpenAI API key"),
        ("sk_live_", 18, "Stripe live key"),
        ("sk_test_", 18, "Stripe test key"),
        ("rk_live_", 18, "Stripe restricted key"),
        ("sk-", 24, "API secret key"),
        ("ghp_", 24, "GitHub personal access token"),
        ("gho_", 24, "GitHub OAuth token"),
        ("ghu_", 24, "GitHub user token"),
        ("ghs_", 24, "GitHub server token"),
        ("github_pat_", 24, "GitHub fine-grained PAT"),
        ("AKIA", 20, "AWS access key ID"),
        ("ASIA", 20, "AWS temporary access key"),
        ("AIza", 32, "Google API key"),
        ("xoxb-", 20, "Slack bot token"),
        ("xoxp-", 20, "Slack user token"),
        ("xoxa-", 20, "Slack app token"),
        ("xoxs-", 20, "Slack session token"),
        ("glpat-", 20, "GitLab PAT"),
        ("hf_", 20, "HuggingFace token"),
        ("npm_", 20, "npm access token"),
        ("SG.", 24, "SendGrid API key"),
    ];

    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    let bytes = input.as_bytes();

    while idx < input.len() {
        let prev_ok = idx == 0
            || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        if prev_ok {
            let slice = &input[idx..];
            // JWT pattern: `eyJ<base64>.eyJ<base64>.<sig>`
            if slice.starts_with("eyJ") {
                let mut end = idx;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'-' | b'_' | b'.'))
                {
                    end += 1;
                }
                let tok = &input[idx..end];
                let parts: Vec<&str> = tok.split('.').collect();
                if parts.len() == 3 && parts[0].len() >= 10 && parts[1].len() >= 10 && parts[2].len() >= 8 {
                    out.push_str("[REDACTED_JWT]");
                    findings.push("redacted JWT token".to_string());
                    idx = end;
                    continue;
                }
            }

            let mut matched = None;
            for &(pref, min_len, label) in prefixes {
                if slice.starts_with(pref) {
                    let mut end = idx;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric()
                            || matches!(bytes[end], b'-' | b'_' | b'.'))
                    {
                        end += 1;
                    }
                    let tok = &input[idx..end];
                    let has_digit_or_mixed = tok[pref.len()..].chars().any(|c| c.is_ascii_digit())
                        || pref == "AIza"
                        || pref == "SG.";
                    if tok.len() >= min_len && has_digit_or_mixed && !is_placeholder(tok) {
                        matched = Some((end, label));
                        break;
                    }
                }
            }
            if let Some((end, label)) = matched {
                out.push_str("[REDACTED_SECRET]");
                findings.push(format!("redacted {}", label));
                idx = end;
                continue;
            }
        }

        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn redact_secret_kv_assignments(input: &str, findings: &mut Vec<String>) -> String {
    let secret_key_tokens = [
        "API_KEY",
        "SECRET_KEY",
        "ACCESS_TOKEN",
        "AUTH_TOKEN",
        "PRIVATE_KEY",
        "CLIENT_SECRET",
        "DB_PASSWORD",
        "DATABASE_PASSWORD",
        "PASSWORD",
    ];
    let mut out_lines = Vec::new();
    for line in input.split_inclusive('\n') {
        let has_nl = line.ends_with('\n');
        let body = if has_nl { &line[..line.len() - 1] } else { line };
        let mut replaced = None;
        if let Some(eq_pos) = body.find('=') {
            let lhs = body[..eq_pos].trim();
            let rhs_raw = body[eq_pos + 1..].trim();
            let key_ident = lhs.split_whitespace().last().unwrap_or("");
            let key_up = key_ident.to_ascii_uppercase();
            if secret_key_tokens.iter().any(|k| key_up.ends_with(k)) {
                let unquoted = rhs_raw.trim_matches(|c| c == '"' || c == '\'');
                if unquoted.len() >= 12
                    && !unquoted.contains("REDACTED")
                    && !is_placeholder(unquoted)
                    && !unquoted.starts_with('$')
                    && !unquoted.contains(' ')
                {
                    let mut rebuilt = String::new();
                    rebuilt.push_str(&body[..eq_pos + 1]);
                    rebuilt.push_str("[REDACTED_SECRET]");
                    if has_nl {
                        rebuilt.push('\n');
                    }
                    findings.push(format!("redacted {} assignment", key_ident));
                    replaced = Some(rebuilt);
                }
            }
        }
        out_lines.push(replaced.unwrap_or_else(|| line.to_string()));
    }
    out_lines.concat()
}

fn redact_prose_secrets(input: &str, findings: &mut Vec<String>) -> String {
    const PROSE_LABELS: &[&str] = &[
        "password",
        "passwd",
        "passcode",
        "passphrase",
        "api key",
        "api_key",
        "secret key",
        "secret_key",
        "access token",
        "auth token",
        "private key",
        "client secret",
        "login pin",
    ];
    // Architecture/documentation words that legitimately follow "password is ..." without being a literal secret.
    const NON_SECRET_WORDS: &[&str] = &[
        "a", "an", "the", "not", "never", "always", "required", "optional", "stored", "hashed",
        "encrypted", "salted", "validated", "verified", "checked", "missing", "unset", "empty",
        "null", "none", "rotated", "expired", "disabled", "enabled", "managed", "configured",
        "redacted", "used", "needed", "handled", "loaded", "passed", "read", "injected",
        "provided", "generated", "kept", "saved", "held", "protected", "masked", "hidden",
        "in", "from", "via", "using", "with", "on", "at", "by", "for", "of", "to",
    ];

    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    let bytes = input.as_bytes();

    while idx < input.len() {
        let prev_ok = idx == 0
            || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        if prev_ok {
            let slice = &input[idx..];
            let matched_lbl = PROSE_LABELS.iter().find(|&&lbl| {
                slice.len() > lbl.len()
                    && slice[..lbl.len()].eq_ignore_ascii_case(lbl)
                    && !slice.as_bytes()[lbl.len()].is_ascii_alphanumeric()
            });
            if let Some(&lbl) = matched_lbl {
                let after_lbl_idx = idx + lbl.len();
                let after_lbl = &input[after_lbl_idx..];
                // Match connector: `:`, `=`, ` is `, ` is set to `, ` = `
                let mut conn_len = 0usize;
                let ws_trim = after_lbl.len() - after_lbl.trim_start_matches(' ').len();
                let rest = &after_lbl[ws_trim..];
                if rest.starts_with(':') || rest.starts_with('=') {
                    let after_sep = &rest[1..];
                    let ws2 = after_sep.len() - after_sep.trim_start_matches(' ').len();
                    conn_len = ws_trim + 1 + ws2;
                } else if rest.len() >= 3 && rest[..2].eq_ignore_ascii_case("is") && rest.as_bytes()[2].is_ascii_whitespace() {
                    let after_is = &rest[2..];
                    let ws2 = after_is.len() - after_is.trim_start_matches(' ').len();
                    let rest2 = &after_is[ws2..];
                    if rest2.len() >= 7
                        && rest2[..6].eq_ignore_ascii_case("set to")
                        && rest2.as_bytes()[6].is_ascii_whitespace()
                    {
                        let after_set = &rest2[6..];
                        let ws3 = after_set.len() - after_set.trim_start_matches(' ').len();
                        conn_len = ws_trim + 2 + ws2 + 6 + ws3;
                    } else {
                        conn_len = ws_trim + 2 + ws2;
                    }
                }

                if conn_len > 0 {
                    let val_start = after_lbl_idx + conn_len;
                    let val_slice = &input[val_start..];
                    if !val_slice.is_empty() && !val_slice.starts_with("[REDACTED") {
                        let (val_end, raw_val, was_quoted) =
                            extract_prose_secret_token(input, val_start);
                        let clean_low = raw_val
                            .trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ')' | ']' | '"'| '\'' | '`'))
                            .to_ascii_lowercase();
                        let looks_like_env_var = raw_val.starts_with('$')
                            || raw_val.starts_with("ENV[")
                            || raw_val.starts_with("env.");
                        let is_safe_word = !was_quoted
                            && (clean_low.len() < 3
                                || NON_SECRET_WORDS.contains(&clean_low.as_str())
                                || is_placeholder(&clean_low)
                                || looks_like_env_var);
                        if val_end > val_start && !is_safe_word {
                            out.push_str(&input[idx..val_start]);
                            let tag = if lbl.contains("password")
                                || lbl.contains("pass")
                                || lbl.contains("pin")
                            {
                                "[REDACTED_PASSWORD]"
                            } else {
                                "[REDACTED_SECRET]"
                            };
                            out.push_str(tag);
                            findings.push(format!("redacted plaintext {} in prose", lbl));
                            idx = val_end;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn extract_prose_secret_token(input: &str, start: usize) -> (usize, &str, bool) {
    let slice = &input[start..];
    let bytes = input.as_bytes();
    if let Some(q) = slice.chars().next().filter(|&c| matches!(c, '"' | '\'' | '`')) {
        let qlen = q.len_utf8();
        if let Some(close_rel) = slice[qlen..].find(q) {
            let end = start + qlen + close_rel + qlen;
            return (end, &input[start + qlen..start + qlen + close_rel], true);
        }
    }
    let mut end = start;
    while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
        end += 1;
    }
    // Preserve trailing sentence punctuation (`.`, `,`, `;`, `)`) outside the redacted token.
    while end > start && matches!(bytes[end - 1], b'.' | b',' | b';' | b')' | b']') {
        end -= 1;
    }
    (end, &input[start..end], false)
}

fn is_placeholder(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("example")
        || low.contains("placeholder")
        || low.contains("your_")
        || low.contains("changeme")
        || low.contains("xxxx")
        || low.contains("dummy")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witnessignore_blocks_env_keys_credentials_lockfiles_and_custom_rules() {
        let mut m = IgnoreMatcher::with_defaults();
        m.add_rules_from_str("# custom\nconfig/prod-secrets/*.yaml\n");
        assert!(m.is_ignored(".env"));
        assert!(m.is_ignored(".env.production"));
        assert!(m.is_ignored("deploy/server.pem"));
        assert!(m.is_ignored("repo:secrets/stripe.key@abc123"));
        assert!(m.is_ignored("Cargo.lock"));
        assert!(m.is_ignored("package-lock.json"));
        assert!(m.is_ignored("config/prod-secrets/db.yaml"));
        assert!(!m.is_ignored("docs/refund-policy.md"));
        assert!(!m.is_ignored("src/store/wal.rs"));
    }

    #[test]
    fn prewrite_redactor_scrubs_keys_bearer_jwt_db_urls_and_pem_blocks() {
        let raw = "Connect postgres://admin:s3cr3tP4ss!@db.internal:5432/prod\n\
                   Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123456789xyz\n\
                   OPENAI_API_KEY=sk-proj-1234567890abcdefghij123456\n\
                   -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n";
        let res = redact_secrets(raw);
        assert!(res.had_secrets);
        assert!(!res.sanitized.contains("s3cr3tP4ss!"));
        assert!(!res.sanitized.contains("sk-proj-1234567890"));
        assert!(!res.sanitized.contains("MIIEpAIBAAKCAQEA"));
        assert!(res.sanitized.contains("[REDACTED_PASSWORD]"));
        assert!(res.sanitized.contains("[REDACTED_BEARER_TOKEN]"));
        assert!(res.sanitized.contains("[REDACTED_SECRET]"));
        assert!(res.sanitized.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(res.findings.len() >= 4);

        let prose = redact_secrets("The editor password is SuperSecret42! And admin password is 'hunter2'.");
        assert!(prose.had_secrets);
        assert!(!prose.sanitized.contains("SuperSecret42"));
        assert!(!prose.sanitized.contains("hunter2"));
        assert!(prose.sanitized.contains("[REDACTED_PASSWORD]"));

        let safe_doc = redact_secrets("The editor password is stored in 1Password and hashed with Argon2.");
        assert!(!safe_doc.had_secrets, "architecture prose should not false-positive: {:?}", safe_doc);
    }
}
