//! Tokenizer for the compact wire format.
//!
//! The grammar is deliberately small:
//!
//! ```text
//! stream := token*
//! token  := word | number | punct | newline
//! ```

/// One lexical token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Word(String),
    Number(i64),
    Punct(char),
    Newline,
}

/// A parsed stream plus its source fingerprint.
#[derive(Debug, Clone)]
pub struct TokenStream {
    tokens: Vec<Token>,
    source_len: usize,
}

impl TokenStream {
    pub fn from_tokens(tokens: Vec<Token>) -> Self {
        let source_len = tokens
            .iter()
            .map(|t| match t {
                Token::Word(w) => w.len(),
                Token::Number(n) => n.to_string().len(),
                Token::Punct(c) => c.len_utf8(),
                Token::Newline => 1,
            })
            .sum();
        Self { tokens, source_len }
    }

    pub fn tokens(&self) -> impl Iterator<Item = &Token> {
        self.tokens.iter()
    }

    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Stable, allocation-light fingerprint used as a cache key.
    pub fn fingerprint(&self) -> String {
        let mut hash = 0xcbf29ce484222325u64;
        for token in &self.tokens {
            let bytes: Vec<u8> = match token {
                Token::Word(w) => w.as_bytes().to_vec(),
                Token::Number(n) => n.to_string().into_bytes(),
                Token::Punct(c) => c.to_string().into_bytes(),
                Token::Newline => vec![b'\n'],
            };
            for b in bytes {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x100000001b3);
            }
        }
        format!("{hash:016x}-{}", self.source_len)
    }
}

/// Parses `input` into a [`TokenStream`], returning the byte offset of the
/// first malformed token on failure.
pub fn parse(input: &str) -> Result<TokenStream, usize> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                tokens.push(Token::Newline);
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let raw = &input[start..i];
                match raw.parse::<i64>() {
                    Ok(n) => tokens.push(Token::Number(n)),
                    Err(_) => return Err(start),
                }
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                tokens.push(Token::Word(input[start..i].to_string()));
            }
            _ => {
                let ch = input[i..].chars().next().ok_or(i)?;
                if ch.is_whitespace() {
                    i += ch.len_utf8();
                } else {
                    tokens.push(Token::Punct(ch));
                    i += ch.len_utf8();
                }
            }
        }
    }
    Ok(TokenStream::from_tokens(tokens))
}

/// Splits a stream into lines, keeping the trailing newline flag.
pub fn lines(stream: &TokenStream) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut current = String::new();
    for token in stream.tokens() {
        match token {
            Token::Newline => {
                out.push((std::mem::take(&mut current), true));
            }
            Token::Word(w) => {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(w);
            }
            Token::Number(n) => {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(&n.to_string());
            }
            Token::Punct(c) => current.push(*c),
        }
    }
    if !current.is_empty() {
        out.push((current, false));
    }
    out
}
