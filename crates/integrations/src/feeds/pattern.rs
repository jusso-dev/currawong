//! STIX patterns, as far as one value can stand for a whole pattern: equality
//! on a domain, URL, address or SHA-256, joined by `OR`.
//!
//! Any other operator makes the parser refuse the pattern. In
//! `[url:value = 'https://cdn.example/lib.js' AND file:size = 7]` neither half
//! is an indicator, and using one would block innocent mail. An `OR` arm we
//! cannot use (an MD5 next to the SHA-256, or a network range) is left out,
//! because each arm of an `OR` stands on its own.
use super::indicator::Indicator;

/// Longer patterns are refused unread.
const MAX_PATTERN: usize = 256 * 1024;
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternError {
    /// Valid or not, it uses something other than equality and `OR`, or
    /// names nothing we look at.
    Unsupported,
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Open,
    Close,
    ListOpen,
    ListClose,
    Colon,
    Dot,
    Star,
    Equals,
    Or,
    Word(String),
    /// Single quoted: a value, or a step in a path.
    Text(String),
    /// Double quoted: some publishers write `hashes."SHA-256"`.
    Name(String),
    /// `AND`, `!=`, `WITHIN`...: understood well enough to refuse.
    Operator,
}

/// The indicators `pattern` lists, at least one.
pub fn parse(pattern: &str) -> Result<Vec<Indicator>, PatternError> {
    if pattern.len() > MAX_PATTERN {
        return Err(PatternError::Unsupported);
    }
    let tokens = tokens(pattern).ok_or(PatternError::Malformed)?;
    if tokens.contains(&Token::Operator) {
        return Err(PatternError::Unsupported);
    }
    let mut parser = Parser {
        tokens: &tokens,
        found: Vec::new(),
    };
    parser.observations(0).ok_or(PatternError::Malformed)?;
    if !parser.tokens.is_empty() {
        return Err(PatternError::Malformed);
    }
    if parser.found.is_empty() {
        return Err(PatternError::Unsupported);
    }
    Ok(parser.found)
}

fn tokens(pattern: &str) -> Option<Vec<Token>> {
    let mut out = Vec::new();
    let mut rest = pattern.trim_start();
    while let Some(first) = rest.chars().next() {
        let mut taken = first.len_utf8();
        out.push(match first {
            '(' => Token::Open,
            ')' => Token::Close,
            '[' => Token::ListOpen,
            ']' => Token::ListClose,
            ':' => Token::Colon,
            '.' => Token::Dot,
            '*' => Token::Star,
            '=' => {
                // STIX 2.0 also allowed `==`.
                taken += usize::from(rest[1..].starts_with('='));
                Token::Equals
            }
            // A comma only appears in the set after `IN`.
            '!' | '<' | '>' | ',' => Token::Operator,
            '\'' | '"' => {
                let (text, len) = quoted(&rest[1..], first)?;
                taken += len;
                if first == '"' {
                    Token::Name(text)
                } else {
                    Token::Text(text)
                }
            }
            c if word_char(c) => {
                taken = rest.find(|c| !word_char(c)).unwrap_or(rest.len());
                word(&rest[..taken])
            }
            _ => return None,
        });
        rest = rest[taken..].trim_start();
    }
    Some(out)
}

fn word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_')
}

fn word(text: &str) -> Token {
    const OPERATORS: [&str; 13] = [
        "AND",
        "NOT",
        "FOLLOWEDBY",
        "IN",
        "LIKE",
        "MATCHES",
        "ISSUBSET",
        "ISSUPERSET",
        "EXISTS",
        "WITHIN",
        "REPEATS",
        "START",
        "STOP",
    ];
    if text.eq_ignore_ascii_case("OR") {
        Token::Or
    } else if OPERATORS.iter().any(|op| text.eq_ignore_ascii_case(op)) {
        Token::Operator
    } else {
        Token::Word(text.into())
    }
}

/// The text up to `quote`, with `\` escapes undone, and how many bytes it
/// took including the closing quote.
fn quoted(text: &str, quote: char) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => out.push(chars.next()?.1),
            c if c == quote => return Some((out, at + 1)),
            c => out.push(c),
        }
    }
    None
}

struct Parser<'a> {
    tokens: &'a [Token],
    found: Vec<Indicator>,
}

impl Parser<'_> {
    fn take(&mut self, token: &Token) -> Option<()> {
        self.tokens = self.tokens.strip_prefix(std::slice::from_ref(token))?;
        Some(())
    }

    fn next(&mut self) -> Option<&Token> {
        let (first, rest) = self.tokens.split_first()?;
        self.tokens = rest;
        Some(first)
    }

    /// `[...]`, or observations in parentheses, joined by `OR`.
    fn observations(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        loop {
            if self.take(&Token::Open).is_some() {
                self.observations(depth + 1)?;
                self.take(&Token::Close)?;
            } else {
                self.take(&Token::ListOpen)?;
                self.comparisons(depth + 1)?;
                self.take(&Token::ListClose)?;
            }
            if self.take(&Token::Or).is_none() {
                return Some(());
            }
        }
    }

    /// `path = 'value'`, or comparisons in parentheses, joined by `OR`.
    fn comparisons(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        loop {
            if self.take(&Token::Open).is_some() {
                self.comparisons(depth + 1)?;
                self.take(&Token::Close)?;
            } else {
                self.comparison()?;
            }
            if self.take(&Token::Or).is_none() {
                return Some(());
            }
        }
    }

    fn comparison(&mut self) -> Option<()> {
        let Token::Word(object) = self.next()?.clone() else {
            return None;
        };
        self.take(&Token::Colon)?;
        let mut path = vec![self.step()?];
        loop {
            match self.next()? {
                Token::Dot => path.push(self.step()?),
                // `refs[*]`: a list index, never on a property we look at.
                Token::ListOpen => {
                    if !matches!(self.next()?, Token::Star | Token::Word(_)) {
                        return None;
                    }
                    self.take(&Token::ListClose)?;
                    path.push("[]".into());
                }
                Token::Equals => break,
                _ => return None,
            }
        }
        let value = match self.next()? {
            Token::Text(value) => value.clone(),
            // A number, a boolean, or a typed literal such as `t'2026-...'`.
            Token::Word(_) => {
                if matches!(self.tokens.first(), Some(Token::Text(_))) {
                    self.next();
                }
                // `1.5`
                if self.take(&Token::Dot).is_some() {
                    self.next()?;
                }
                return Some(());
            }
            _ => return None,
        };
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        let indicator = match (object.as_str(), path.as_slice()) {
            ("domain-name", ["value"]) => Indicator::domain(&value),
            ("url", ["value"]) => Indicator::url(&value),
            ("ipv4-addr" | "ipv6-addr", ["value"]) => Indicator::address(&value),
            ("file", ["hashes", name])
                if name.eq_ignore_ascii_case("SHA-256") || name.eq_ignore_ascii_case("SHA256") =>
            {
                Indicator::sha256(&value)
            }
            _ => None,
        };
        self.found.extend(indicator);
        Some(())
    }

    fn step(&mut self) -> Option<String> {
        match self.next()? {
            Token::Word(name) | Token::Text(name) | Token::Name(name) => Some(name.clone()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(pattern: &str) -> Vec<String> {
        parse(pattern)
            .unwrap_or_else(|err| panic!("{pattern}: {err:?}"))
            .into_iter()
            .map(|found| format!("{}:{}", found.kind.as_str(), found.value))
            .collect()
    }

    #[test]
    fn feeds_pattern_reads_equality_joined_by_or() {
        let hash = "a".repeat(64);
        for (pattern, expected) in [
            (
                "[domain-name:value = 'Evil.example']".to_string(),
                vec!["domain:evil.example".to_string()],
            ),
            (
                "[url:value='http://evil.example/a\\'b']".into(),
                vec!["url:evil.example/a'b".into()],
            ),
            (
                "[ipv4-addr:value = '203.0.113.9' OR ipv6-addr:value = '2001:db8::9']".into(),
                vec!["ipv4:203.0.113.9".into(), "ipv6:2001:db8::9".into()],
            ),
            (
                "([domain-name:value = 'a.example'] OR [(domain-name:value = 'b.example')])".into(),
                vec!["domain:a.example".into(), "domain:b.example".into()],
            ),
            (
                format!("[file:hashes.'SHA-256' = '{hash}']"),
                vec![format!("sha256:{hash}")],
            ),
            (
                format!("[file:hashes.\"SHA-256\" == '{hash}']"),
                vec![format!("sha256:{hash}")],
            ),
            // Each arm of an OR stands alone, so the ones we do not look at
            // are left out.
            (
                format!(
                    "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e' OR \
                     file:hashes.SHA256 = '{hash}' OR file:size = 25]"
                ),
                vec![format!("sha256:{hash}")],
            ),
            (
                "[ipv4-addr:value = '203.0.113.0/24' OR ipv4-addr:value = '203.0.113.9/32']".into(),
                vec!["ipv4:203.0.113.9".into()],
            ),
            // An operator word inside a value is just text.
            (
                "[url:value = 'https://evil.example/a AND b']".into(),
                vec!["url:evil.example/a%20AND%20b".into()],
            ),
        ] {
            assert_eq!(values(&pattern), expected, "{pattern}");
        }
    }

    #[test]
    fn feeds_pattern_with_another_operator_gives_nothing() {
        for pattern in [
            "[domain-name:value = 'a.example' AND url:value = 'http://b.example/x']",
            "[domain-name:value = 'a.example' OR domain-name:value = 'b.example' AND file:size = 1]",
            "[domain-name:value = 'a.example'] AND [domain-name:value = 'b.example']",
            "[domain-name:value = 'a.example'] FOLLOWEDBY [domain-name:value = 'b.example']",
            "[domain-name:value = 'a.example' OR NOT domain-name:value = 'b.example']",
            "[NOT domain-name:value = 'a.example']",
            "[domain-name:value != 'a.example']",
            "[domain-name:value LIKE '%.example']",
            "[domain-name:value MATCHES '.*']",
            "[domain-name:value IN ('a.example', 'b.example')]",
            "[ipv4-addr:value ISSUBSET '203.0.113.0/24']",
            "[EXISTS url:value]",
            "[domain-name:value = 'a.example'] WITHIN 5 SECONDS",
            "[domain-name:value = 'a.example'] REPEATS 5 TIMES",
            "[domain-name:value = 'a.example'] START t'2026-01-01T00:00:00Z' STOP t'2026-02-01T00:00:00Z'",
            // Nothing we look at.
            "[file:name = 'invoice.exe']",
            "[email-message:to_refs[*].value = 'a@b.example']",
            "[domain-name:value = 'not a domain']",
            "[ipv4-addr:value = '203.0.113.0/24']",
            "[file:hashes.'SHA-256' = 'abc']",
            "[domain-name:value = 'a.example' and file:size = 1]",
        ] {
            assert_eq!(parse(pattern), Err(PatternError::Unsupported), "{pattern}");
        }
    }

    #[test]
    fn feeds_pattern_refuses_malformed_text() {
        for pattern in [
            "",
            "[",
            "[]",
            "domain-name:value = 'a.example'",
            "[domain-name:value = 'a.example'",
            "[domain-name:value = 'a.example]",
            "[domain-name:value = 'a.example'] trailing",
            "[domain-name:value = 'a.example' domain-name:value = 'b.example']",
            "[domain-name:value 'a.example']",
        ] {
            assert_eq!(parse(pattern), Err(PatternError::Malformed), "{pattern}");
        }
        let deep = format!(
            "{}[url:value = 'http://a.example/']{}",
            "(".repeat(100_000),
            ")".repeat(100_000)
        );
        assert_eq!(parse(&deep), Err(PatternError::Malformed));
    }
}
