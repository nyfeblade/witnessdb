//! Lexer for WQL (Witness Query Language).

#[derive(Clone, Debug, PartialEq)]
pub enum Token {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    Dot,
    Comma,
    Eq,
    EqEq,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Star,
    Eof,
}

pub fn tokenize_wql(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut tokens = Vec::new();

    while pos < bytes.len() {
        let b = bytes[pos];
        if b.is_ascii_whitespace() || b == b';' {
            pos += 1;
            continue;
        }
        // Line comment `-- ...`
        if b == b'-' && pos + 1 < bytes.len() && bytes[pos + 1] == b'-' {
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        match b {
            b'.' => {
                tokens.push(Token::Dot);
                pos += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                pos += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                pos += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                pos += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                pos += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                pos += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                pos += 1;
            }
            b'=' => {
                if pos + 1 < bytes.len() && bytes[pos + 1] == b'=' {
                    tokens.push(Token::EqEq);
                    pos += 2;
                } else {
                    tokens.push(Token::Eq);
                    pos += 1;
                }
            }
            b'"' | b'\'' => {
                let quote = b;
                pos += 1;
                let mut s = String::new();
                let mut closed = false;
                while pos < bytes.len() {
                    let c = bytes[pos];
                    if c == b'\\' && pos + 1 < bytes.len() {
                        pos += 1;
                        match bytes[pos] {
                            b'n' => s.push('\n'),
                            b't' => s.push('\t'),
                            b'"' => s.push('"'),
                            b'\'' => s.push('\''),
                            b'\\' => s.push('\\'),
                            other => s.push(other as char),
                        }
                        pos += 1;
                    } else if c == quote {
                        pos += 1;
                        closed = true;
                        break;
                    } else {
                        let ch = input[pos..].chars().next().unwrap();
                        s.push(ch);
                        pos += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err("unterminated string literal in WQL".to_string());
                }
                tokens.push(Token::Str(s));
            }
            b'-' | b'0'..=b'9' => {
                // Distinguish numbers from hyphenated dates like 2026-09-01 (ident/date token).
                let start = pos;
                if b == b'-' {
                    pos += 1;
                }
                let mut dots = 0usize;
                let mut hyphens = 0usize;
                while pos < bytes.len() {
                    let c = bytes[pos];
                    if c.is_ascii_digit() {
                        pos += 1;
                    } else if c == b'.' && dots == 0 && hyphens == 0 {
                        dots += 1;
                        pos += 1;
                    } else if c == b'-' {
                        hyphens += 1;
                        pos += 1;
                    } else {
                        break;
                    }
                }
                let slice = &input[start..pos];
                if hyphens >= 2 && slice.len() == 10 {
                    // YYYY-MM-DD literal
                    tokens.push(Token::Str(slice.to_string()));
                } else if dots > 0 {
                    let f = slice
                        .parse::<f64>()
                        .map_err(|_| format!("invalid float '{}' in WQL", slice))?;
                    tokens.push(Token::Float(f));
                } else if slice == "-" {
                    return Err("unexpected '-' in WQL".to_string());
                } else {
                    let n = slice
                        .parse::<i64>()
                        .map_err(|_| format!("invalid integer '{}' in WQL", slice))?;
                    tokens.push(Token::Int(n));
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = pos;
                while pos < bytes.len() {
                    let ch = bytes[pos];
                    if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-' || ch == b':' {
                        pos += 1;
                    } else {
                        break;
                    }
                }
                tokens.push(Token::Ident(input[start..pos].to_string()));
            }
            other => {
                return Err(format!(
                    "unexpected character '{}' at offset {} in WQL",
                    other as char, pos
                ));
            }
        }
    }
    tokens.push(Token::Eof);
    Ok(tokens)
}
