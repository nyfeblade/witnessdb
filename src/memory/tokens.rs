//! Fast, zero-dependency, deterministic token estimator for strict token-budgeted recall.
//!
//! Single-pass `O(len)` estimator approximating BPE cl100k/o200k tokenization closely across
//! prose, JSON/SQL identifiers, camelCase, snake_case, punctuation, and Unicode without external
//! crates or heap allocations.

/// Estimate the token count of `text` deterministically in `O(len)` time and `O(1)` memory.
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = 0usize;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            tokens += 1;
            i += 1;
        } else if b == b' ' || b == b'\t' || b == b'\r' {
            // Single space before a token folds into the following BPE token; runs of 4+ spaces
            // (indentation) count as 1 token per 4 spaces.
            let start = i;
            while i < len && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\r') {
                i += 1;
            }
            let ws = i - start;
            if ws >= 4 {
                tokens += ws / 4;
            }
        } else if b.is_ascii_alphanumeric() {
            // Scan an alphanumeric word, breaking on camelCase or letter<->digit boundaries
            // so identifiers like `refundPolicyV2` estimate accurately (~3-4 chars/token).
            let mut seg_len = 0usize;
            let mut prev_lower = false;
            let mut prev_digit = false;
            while i < len && bytes[i].is_ascii_alphanumeric() {
                let c = bytes[i];
                let is_upper = c.is_ascii_uppercase();
                let is_digit = c.is_ascii_digit();
                if seg_len > 0 && ((prev_lower && is_upper) || (prev_digit != is_digit)) {
                    tokens += (seg_len + 3) / 4;
                    seg_len = 0;
                }
                seg_len += 1;
                prev_lower = c.is_ascii_lowercase();
                prev_digit = is_digit;
                i += 1;
            }
            if seg_len > 0 {
                tokens += (seg_len + 3) / 4;
            }
        } else if b < 0x80 {
            // ASCII punctuation/operators: recognize common 2-3 char operators as 1 token.
            if i + 2 < len && &bytes[i..i + 3] == b"..." {
                tokens += 1;
                i += 3;
            } else if i + 1 < len {
                let pair = &bytes[i..i + 2];
                if matches!(pair, b"->" | b"::" | b"==" | b"!=" | b"<=" | b">=" | b"=>") {
                    tokens += 1;
                    i += 2;
                    continue;
                }
                tokens += 1;
                i += 1;
            } else {
                tokens += 1;
                i += 1;
            }
        } else {
            // Non-ASCII UTF-8 scalar: conservatively count 1 token per character.
            let ch_len = text[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            tokens += 1;
            i += ch_len;
        }
    }

    tokens
}

/// Truncate `text` cleanly on a UTF-8 character boundary so `estimate_tokens(out) <= max_tokens`.
pub fn truncate_to_token_budget(text: &str, max_tokens: usize) -> String {
    if max_tokens == 0 || text.is_empty() {
        return String::new();
    }
    if estimate_tokens(text) <= max_tokens {
        return text.to_string();
    }
    // Binary search on char-boundary byte offsets for exact maximal prefix fitting `max_tokens - 1`
    // (leaving 1 token for the ellipsis "...").
    let target = max_tokens.saturating_sub(1);
    let boundaries: Vec<usize> = text.char_indices().map(|(idx, _)| idx).collect();
    if boundaries.is_empty() || target == 0 {
        return "...".to_string();
    }
    let mut lo = 0usize;
    let mut hi = boundaries.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let end = if mid == boundaries.len() {
            text.len()
        } else {
            boundaries[mid]
        };
        if estimate_tokens(&text[..end]) <= target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let best_idx = lo.saturating_sub(1);
    let cut = if best_idx >= boundaries.len() {
        text.len()
    } else {
        boundaries[best_idx]
    };
    let prefix = text[..cut].trim_end();
    if prefix.is_empty() {
        "...".to_string()
    } else {
        let candidate = format!("{}...", prefix);
        if estimate_tokens(&candidate) <= max_tokens {
            candidate
        } else {
            prefix.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_estimator_is_deterministic_and_strictly_bounded() {
        assert_eq!(estimate_tokens(""), 0);
        let sample = "Enterprise customers are eligible for a refund within 30 days. -> A-0001";
        let t1 = estimate_tokens(sample);
        let t2 = estimate_tokens(sample);
        assert_eq!(t1, t2);
        assert!(t1 >= 10 && t1 <= 25, "unexpected token estimate: {}", t1);

        for cap in [1usize, 3, 5, 8, 12, 20, 100] {
            let cut = truncate_to_token_budget(sample, cap);
            assert!(
                estimate_tokens(&cut) <= cap,
                "truncated '{}' exceeded cap {} (got {})",
                cut,
                cap,
                estimate_tokens(&cut)
            );
        }
    }
}
