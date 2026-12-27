//! Analyse lexicale de SPL.

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    Ident(String),
    Str(String),
    Num(f64),
    Pipe,
    LParen,
    RParen,
    Comma,
    Op(String),
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub tok: Tok,
    pub pos: usize,
}

pub fn lex(input: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '|' {
            out.push(Token { tok: Tok::Pipe, pos: i });
            i += 1;
            continue;
        }
        if c == '(' {
            out.push(Token { tok: Tok::LParen, pos: i });
            i += 1;
            continue;
        }
        if c == ')' {
            out.push(Token { tok: Tok::RParen, pos: i });
            i += 1;
            continue;
        }
        if c == ',' {
            out.push(Token { tok: Tok::Comma, pos: i });
            i += 1;
            continue;
        }
        if c == '\'' || c == '"' {
            let quote = c;
            let start = i;
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' && i + 1 < chars.len() {
                    s.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if ch == quote {
                    closed = true;
                    i += 1;
                    break;
                }
                s.push(ch);
                i += 1;
            }
            if !closed {
                return Err(format!("chaîne non terminée à la position {start}"));
            }
            out.push(Token { tok: Tok::Str(s), pos: start });
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            let mut s = String::new();
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                s.push(chars[i]);
                i += 1;
            }
            let v: f64 = s.parse().map_err(|_| format!("nombre invalide « {s} »"))?;
            out.push(Token { tok: Tok::Num(v), pos: start });
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let start = i;
            let mut s = String::new();
            while i < chars.len()
                && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '.' || chars[i] == ':')
            {
                s.push(chars[i]);
                i += 1;
            }
            out.push(Token { tok: Tok::Ident(s), pos: start });
            continue;
        }
        // Opérateurs
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        if matches!(two.as_str(), "!=" | ">=" | "<=" | "==" | "<>") {
            let op = if two == "<>" { "!=" } else { two.as_str() };
            out.push(Token { tok: Tok::Op(op.to_string()), pos: i });
            i += 2;
            continue;
        }
        if "=<>+-*/%".contains(c) {
            out.push(Token { tok: Tok::Op(c.to_string()), pos: i });
            i += 1;
            continue;
        }
        return Err(format!("caractère inattendu « {c} » à la position {i}"));
    }
    out.push(Token { tok: Tok::Eof, pos: chars.len() });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_pipeline() {
        let toks = lex("search index=main | stats count by host").unwrap();
        assert!(matches!(toks[0].tok, Tok::Ident(ref s) if s == "search"));
        assert!(toks.iter().any(|t| matches!(t.tok, Tok::Pipe)));
    }

    #[test]
    fn lexes_quoted_strings() {
        let toks = lex("| eval x=\"a b\"").unwrap();
        assert!(toks.iter().any(|t| matches!(&t.tok, Tok::Str(s) if s == "a b")));
    }
}
