//! SQL Lexer supporting PostgreSQL syntax plus WitnessDB operators (`<->`, `!=`, `<>`, `<=`, `>=`).

#[derive(Clone, Debug, PartialEq)]
pub enum SqlTok {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    Comma,
    Dot,
    Semi,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Star,
    Plus,
    Minus,
    Slash,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    VecDist, // `<->`
    Eof,
}

pub fn tokenize_sql(input: &str) -> Result<Vec<SqlTok>, String> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut out = Vec::new();

    while pos < bytes.len() {
        let b = bytes[pos];
        if b.is_ascii_whitespace() {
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
        // Vector distance `<->`
        if b == b'<' && pos + 2 < bytes.len() && bytes[pos + 1] == b'-' && bytes[pos + 2] == b'>' {
            out.push(SqlTok::VecDist);
            pos += 3;
            continue;
        }
        match b {
            b',' => {
                out.push(SqlTok::Comma);
                pos += 1;
            }
            b'.' => {
                out.push(SqlTok::Dot);
                pos += 1;
            }
            b';' => {
                out.push(SqlTok::Semi);
                pos += 1;
            }
            b'(' => {
                out.push(SqlTok::LParen);
                pos += 1;
            }
            b')' => {
                out.push(SqlTok::RParen);
                pos += 1;
            }
            b'[' => {
                out.push(SqlTok::LBracket);
                pos += 1;
            }
            b']' => {
                out.push(SqlTok::RBracket);
                pos += 1;
            }
            b'*' => {
                out.push(SqlTok::Star);
                pos += 1;
            }
            b'+' => {
                out.push(SqlTok::Plus);
                pos += 1;
            }
            b'/' => {
                out.push(SqlTok::Slash);
                pos += 1;
            }
            b'=' => {
                out.push(SqlTok::Eq);
                pos += 1;
            }
            b'!' if pos + 1 < bytes.len() && bytes[pos + 1] == b'=' => {
                out.push(SqlTok::Neq);
                pos += 2;
            }
            b'<' => {
                if pos + 1 < bytes.len() && bytes[pos + 1] == b'=' {
                    out.push(SqlTok::Le);
                    pos += 2;
                } else if pos + 1 < bytes.len() && bytes[pos + 1] == b'>' {
                    out.push(SqlTok::Neq);
                    pos += 2;
                } else {
                    out.push(SqlTok::Lt);
                    pos += 1;
                }
            }
            b'>' => {
                if pos + 1 < bytes.len() && bytes[pos + 1] == b'=' {
                    out.push(SqlTok::Ge);
                    pos += 2;
                } else {
                    out.push(SqlTok::Gt);
                    pos += 1;
                }
            }
            b'\'' => {
                pos += 1;
                let mut s = String::new();
                let mut closed = false;
                while pos < bytes.len() {
                    if bytes[pos] == b'\'' {
                        if pos + 1 < bytes.len() && bytes[pos + 1] == b'\'' {
                            s.push('\'');
                            pos += 2;
                        } else {
                            pos += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        let ch = input[pos..].chars().next().unwrap();
                        s.push(ch);
                        pos += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err("unterminated SQL string literal".to_string());
                }
                out.push(SqlTok::Str(s));
            }
            b'"' => {
                // Double-quoted SQL identifier
                pos += 1;
                let mut s = String::new();
                let mut closed = false;
                while pos < bytes.len() {
                    if bytes[pos] == b'"' {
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
                    return Err("unterminated double-quoted SQL identifier".to_string());
                }
                out.push(SqlTok::Ident(s));
            }
            b'-' => {
                // Negative number only if immediately followed by digit and previous token cannot be a value
                let prev_is_val = matches!(
                    out.last(),
                    Some(SqlTok::Ident(_) | SqlTok::Int(_) | SqlTok::Float(_) | SqlTok::RParen)
                );
                if !prev_is_val && pos + 1 < bytes.len() && bytes[pos + 1].is_ascii_digit() {
                    let (tok, next_pos) = scan_number(input, pos)?;
                    out.push(tok);
                    pos = next_pos;
                } else {
                    out.push(SqlTok::Minus);
                    pos += 1;
                }
            }
            b'0'..=b'9' => {
                let (tok, next_pos) = scan_number(input, pos)?;
                out.push(tok);
                pos = next_pos;
            }
            c if c.is_ascii_alphabetic() || c == b'_' || c == b'$' => {
                let start = pos;
                while pos < bytes.len() {
                    let ch = bytes[pos];
                    if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'$' {
                        pos += 1;
                    } else {
                        break;
                    }
                }
                out.push(SqlTok::Ident(input[start..pos].to_string()));
            }
            other => {
                return Err(format!(
                    "unexpected character '{}' in SQL at offset {}",
                    other as char, pos
                ));
            }
        }
    }

    out.push(SqlTok::Eof);
    Ok(out)
}

fn scan_number(input: &str, start: usize) -> Result<(SqlTok, usize), String> {
    let bytes = input.as_bytes();
    let mut pos = start;
    if bytes[pos] == b'-' {
        pos += 1;
    }
    let mut is_float = false;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    if pos < bytes.len() && bytes[pos] == b'.' {
        is_float = true;
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
    }
    let slice = &input[start..pos];
    if is_float {
        let f = slice
            .parse::<f64>()
            .map_err(|_| format!("invalid float '{}'", slice))?;
        Ok((SqlTok::Float(f), pos))
    } else {
        let n = slice
            .parse::<i64>()
            .map_err(|_| format!("invalid int '{}'", slice))?;
        Ok((SqlTok::Int(n), pos))
    }
}
