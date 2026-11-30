//! Position-annotated JSON — the minimal parser behind state.json's
//! `state.json: line N: ...` diagnostics.
//!
//! Scope is exactly what state.json needs: objects (order-preserving,
//! duplicate keys rejected — stricter than `serde_json`, which silently
//! keeps the last duplicate), arrays, strings with the standard escape
//! set (including `\uXXXX`), numbers, booleans and null. Every node
//! carries the line of its first token; object entries also carry the
//! key's line, so unknown-field errors point at the key and bad-value
//! errors at the value. Integers that are negative, fractional or beyond
//! u64 still parse (into [`Num::Other`]) so accessors reject them the
//! same way `serde_json::Value::as_u64` would. Leading-zero integer parts
//! (`01`) are rejected, as `serde_json` does.

/// One `key: value` pair; `key_line` is the line of the key token.
#[derive(Debug, Clone)]
pub struct Entry {
    pub key: String,
    pub key_line: usize,
    pub val: Node,
}

impl Entry {
    /// Find the entry with this key.
    pub fn find<'a>(entries: &'a [Entry], key: &str) -> Option<&'a Entry> {
        entries.iter().find(|e| e.key == key)
    }
}

/// A JSON number: only non-negative integers within u64 keep their value
/// ([`Node::as_u64`] mirrors `serde_json::Value::as_u64`).
#[derive(Debug, Clone, PartialEq)]
pub enum Num {
    U64(u64),
    Other,
}

/// A parsed JSON value with the line its first token sits on (1-based).
#[derive(Debug, Clone)]
pub struct Node {
    pub line: usize,
    pub value: PValue,
}

#[derive(Debug, Clone)]
pub enum PValue {
    Null,
    Bool(bool),
    Num(Num),
    Str(String),
    Arr(Vec<Node>),
    Obj(Vec<Entry>),
}

impl Node {
    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            PValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match &self.value {
            PValue::Num(Num::U64(n)) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match &self.value {
            PValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Node]> {
        match &self.value {
            PValue::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&[Entry]> {
        match &self.value {
            PValue::Obj(o) => Some(o.as_slice()),
            _ => None,
        }
    }
}

/// Parse a whole document. Errors carry the line: `line N: <msg>`.
pub fn parse(text: &str) -> Result<Node, String> {
    let mut p = Parser {
        bytes: text.as_bytes(),
        idx: 0,
        line: 1,
    };
    p.skip_ws();
    let node = p.parse_value()?;
    p.skip_ws();
    if p.idx < p.bytes.len() {
        return Err(p.err_here("unexpected trailing characters after the JSON value"));
    }
    Ok(node)
}

struct Parser<'a> {
    bytes: &'a [u8],
    idx: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn err_here(&self, msg: &str) -> String {
        format!("line {}: {}", self.line, msg)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.idx).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.idx += 1;
        if b == b'\n' {
            self.line += 1;
        }
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            let _ = self.bump();
        }
    }

    /// Expect one literal byte or fail at the current position.
    fn expect(&mut self, c: u8, what: &str) -> Result<(), String> {
        if self.peek() == Some(c) {
            let _ = self.bump();
            Ok(())
        } else {
            Err(self.err_here(&format!("expected {what}")))
        }
    }

    fn parse_value(&mut self) -> Result<Node, String> {
        let line = self.line;
        let value = match self.peek() {
            Some(b'{') => self.parse_object()?,
            Some(b'[') => self.parse_array()?,
            Some(b'"') => PValue::Str(self.parse_string()?),
            Some(b't') => self.parse_literal("true", PValue::Bool(true))?,
            Some(b'f') => self.parse_literal("false", PValue::Bool(false))?,
            Some(b'n') => self.parse_literal("null", PValue::Null)?,
            Some(c) if c == b'-' || c.is_ascii_digit() => self.parse_number()?,
            _ => return Err(self.err_here("expected a JSON value")),
        };
        Ok(Node { line, value })
    }

    fn parse_literal(&mut self, word: &str, value: PValue) -> Result<PValue, String> {
        if self.bytes[self.idx..].starts_with(word.as_bytes()) {
            for _ in 0..word.len() {
                let _ = self.bump();
            }
            Ok(value)
        } else {
            Err(self.err_here(&format!("expected '{word}'")))
        }
    }

    fn parse_object(&mut self) -> Result<PValue, String> {
        let _ = self.bump(); // '{'
        let mut entries: Vec<Entry> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            let _ = self.bump();
            return Ok(PValue::Obj(entries));
        }
        loop {
            self.skip_ws();
            let key_line = self.line;
            if self.peek() != Some(b'"') {
                return Err(self.err_here("expected a string object key"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect(b':', "':' after object key")?;
            self.skip_ws();
            let val = self.parse_value()?;
            if entries.iter().any(|e| e.key == key) {
                return Err(self.err_here(&format!("duplicate object key '{key}'")));
            }
            entries.push(Entry { key, key_line, val });
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    let _ = self.bump();
                }
                Some(b'}') => {
                    let _ = self.bump();
                    return Ok(PValue::Obj(entries));
                }
                _ => return Err(self.err_here("expected ',' or '}' in object")),
            }
        }
    }

    fn parse_array(&mut self) -> Result<PValue, String> {
        let _ = self.bump(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            let _ = self.bump();
            return Ok(PValue::Arr(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    let _ = self.bump();
                }
                Some(b']') => {
                    let _ = self.bump();
                    return Ok(PValue::Arr(items));
                }
                _ => return Err(self.err_here("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let _ = self.bump(); // opening '"'
        let mut out = String::new();
        loop {
            let Some(b) = self.bump() else {
                return Err(self.err_here("unterminated string"));
            };
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.bump() else {
                        return Err(self.err_here("unterminated escape"));
                    };
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.parse_u16_escape()?;
                            // Surrogate pair handling: a high surrogate must be
                            // followed by \uXXXX low surrogate; anything else
                            // composes via replacement-free paths or errors.
                            let ch = if (0xD800..0xDC00).contains(&cp) {
                                self.expect(b'\\', "low surrogate after high surrogate")?;
                                self.expect(b'u', "low surrogate after high surrogate")?;
                                let low = self.parse_u16_escape()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err(self.err_here("invalid low surrogate in pair"));
                                }
                                let c = 0x10000
                                    + ((cp - 0xD800) as u32) * 0x400
                                    + (low - 0xDC00) as u32;
                                char::from_u32(c)
                                    .ok_or_else(|| self.err_here("invalid surrogate pair"))?
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return Err(self.err_here("unexpected low surrogate"));
                            } else {
                                char::from_u32(cp as u32)
                                    .ok_or_else(|| self.err_here("invalid unicode escape"))?
                            };
                            out.push(ch);
                        }
                        other => {
                            return Err(
                                self.err_here(&format!("unknown escape '\\{}'", other as char))
                            );
                        }
                    }
                }
                _ => {
                    // Re-assemble UTF-8: bytes were split by the scanner, so
                    // collect the raw sequence and decode it.
                    if b < 0x80 {
                        out.push(b as char);
                    } else {
                        let len = match b {
                            0xC0..=0xDF => 2,
                            0xE0..=0xEF => 3,
                            0xF0..=0xF7 => 4,
                            _ => return Err(self.err_here("invalid UTF-8 in string")),
                        };
                        let mut buf = vec![b];
                        for _ in 1..len {
                            match self.bump() {
                                Some(c) if (0x80..0xC0).contains(&c) => buf.push(c),
                                _ => return Err(self.err_here("invalid UTF-8 sequence in string")),
                            }
                        }
                        match std::str::from_utf8(&buf) {
                            Ok(s) => out.push_str(s),
                            Err(_) => return Err(self.err_here("invalid UTF-8 sequence in string")),
                        }
                    }
                }
            }
        }
    }

    fn parse_u16_escape(&mut self) -> Result<u16, String> {
        let mut v: u16 = 0;
        for _ in 0..4 {
            let Some(h) = self.bump() else {
                return Err(self.err_here("unterminated \\u escape"));
            };
            let d = (h as char)
                .to_digit(16)
                .ok_or_else(|| self.err_here("invalid hex digit in \\u escape"))?;
            v = v * 16 + d as u16;
        }
        Ok(v)
    }

    fn parse_number(&mut self) -> Result<PValue, String> {
        let start = self.idx;
        let negative = self.peek() == Some(b'-');
        if negative {
            let _ = self.bump();
        }
        // Integer part: 0 alone, or [1-9][0-9]*
        match self.peek() {
            Some(b'0') => {
                let _ = self.bump();
                // JSON (like serde_json) forbids leading zeros: `0` may not
                // be followed by another digit, so "01" is invalid rather
                // than a silent 1.
                if matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    return Err(self.err_here("invalid number: leading zero"));
                }
            }
            Some(c) if c.is_ascii_digit() => {
                while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                    let _ = self.bump();
                }
            }
            _ => return Err(self.err_here("invalid number")),
        }
        let mut plain = !negative; // still a candidate non-negative integer
        if self.peek() == Some(b'.') {
            plain = false;
            let _ = self.bump();
            let mut digits = 0;
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                let _ = self.bump();
                digits += 1;
            }
            if digits == 0 {
                return Err(self.err_here("invalid number: no digits after '.'"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            plain = false;
            let _ = self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                let _ = self.bump();
            }
            let mut digits = 0;
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                let _ = self.bump();
                digits += 1;
            }
            if digits == 0 {
                return Err(self.err_here("invalid number: no digits in exponent"));
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.idx])
            .map_err(|_| self.err_here("invalid number"))?;
        if plain && let Ok(v) = text.parse::<u64>() {
            return Ok(PValue::Num(Num::U64(v)));
        }
        // Digits beyond u64: parses as a number, but not a u64.
        Ok(PValue::Num(Num::Other))
    }
}

#[cfg(test)]
mod posjson_tests {
    use super::*;

    #[test]
    fn parses_scalars_objects_arrays_with_lines() {
        let n = parse("{\n  \"a\": 1,\n  \"b\": [true, null, \"x\"]\n}").unwrap();
        let obj = n.as_obj().unwrap();
        assert_eq!(n.line, 1);
        let a = Entry::find(obj, "a").unwrap();
        assert_eq!(a.key_line, 2);
        assert_eq!(a.val.as_u64(), Some(1));
        assert_eq!(a.val.line, 2);
        let b = Entry::find(obj, "b").unwrap();
        assert_eq!(b.key_line, 3);
        let arr = b.val.as_arr().unwrap();
        assert_eq!(arr[0].as_bool(), Some(true));
        assert!(matches!(arr[1].value, PValue::Null));
        assert_eq!(arr[2].as_str(), Some("x"));
    }

    #[test]
    fn line_numbers_count_values_on_later_lines() {
        let n = parse("{\n  \"a\": {\n    \"b\": 7\n  }\n}").unwrap();
        let a = Entry::find(n.as_obj().unwrap(), "a").unwrap();
        let b = Entry::find(a.val.as_obj().unwrap(), "b").unwrap();
        assert_eq!(b.key_line, 3);
        assert_eq!(b.val.line, 3);
        assert_eq!(b.val.as_u64(), Some(7));
    }

    #[test]
    fn numbers_keep_u64_semantics() {
        let n = parse("[0, 42, -1, 1.5, 1e3, 18446744073709551615, 18446744073709551616]").unwrap();
        let arr = n.as_arr().unwrap();
        assert_eq!(arr[0].as_u64(), Some(0));
        assert_eq!(arr[1].as_u64(), Some(42));
        assert_eq!(arr[2].as_u64(), None, "negative is not a u64");
        assert_eq!(arr[3].as_u64(), None, "float is not a u64");
        assert_eq!(arr[4].as_u64(), None, "exponent is not a u64");
        assert_eq!(arr[5].as_u64(), Some(u64::MAX));
        assert_eq!(arr[6].as_u64(), None, "beyond u64::MAX");
    }

    #[test]
    fn duplicate_keys_and_syntax_errors_carry_lines() {
        let err = parse("{\n  \"a\": 1,\n  \"a\": 2\n}").unwrap_err();
        assert!(err.starts_with("line 3:"), "{err}");
        assert!(err.contains("duplicate object key 'a'"), "{err}");
        let err = parse("{\n  \"a\": }\n}").unwrap_err();
        assert!(err.starts_with("line 2:"), "{err}");
        let err = parse("{\"a\": 1} trailing").unwrap_err();
        assert!(err.contains("trailing"), "{err}");
    }

    #[test]
    fn string_escapes_roundtrip() {
        let n = parse(r#""a\"b\\c\/d\n\tA😀""#).unwrap();
        assert_eq!(n.as_str(), Some("a\"b\\c/d\n\tA😀"));
        let err = parse(r#""\q""#).unwrap_err();
        assert!(err.contains("unknown escape"), "{err}");
        let err = parse(r#""abc"#).unwrap_err();
        assert!(err.contains("unterminated"), "{err}");
    }

    /// Regression: the integer branch of `parse_number` stopped after a
    /// leading `0` without checking what follows, so `"01"` parsed as `1` —
    /// more permissive than `serde_json`, which rejects leading zeros. A
    /// mistyped `"height": 00100` in state.json now errors like every other
    /// syntax slip in this parser instead of silently taking a value.
    #[test]
    fn leading_zero_integer_parts_are_rejected_like_serde_json() {
        for bad in ["01", "00", "-01", "-00", r#"{"height": 00100}"#] {
            let err = parse(bad).unwrap_err();
            assert!(err.contains("invalid number"), "{bad}: {err}");
        }
        // The legal zero forms keep parsing exactly as before.
        let n = parse("[0, 0.5, 0e1, 10]").unwrap();
        let arr = n.as_arr().unwrap();
        assert_eq!(arr[0].as_u64(), Some(0));
        assert!(matches!(arr[1].value, PValue::Num(Num::Other)));
        assert!(matches!(arr[2].value, PValue::Num(Num::Other)));
        assert_eq!(arr[3].as_u64(), Some(10));
    }
}
