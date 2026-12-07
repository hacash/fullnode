#[allow(dead_code)]
#[derive(Default)]
pub struct Tokenizer<'a> {
    texts: &'a [u8],
    idx: usize,
    tokens: Vec<Token>,
    /// Parallel to `tokens`: first-byte (line, col) of each token
    /// (P2-D03 T1 sidecar; `Token` is unchanged). In lockstep via `emit`.
    spans: Vec<TokenSpan>,
    /// Byte offset already accounted for in (line, col) (monotone watermark).
    water: usize,
    line: u32,
    col: u32,
    /// Byte offset of the token currently being scanned.
    tok_start: usize,
}

#[allow(dead_code)]
impl Tokenizer<'_> {
    pub fn new<'a>(texts: &'a [u8]) -> Tokenizer<'a> {
        Tokenizer {
            texts,
            line: 1,
            ..Default::default()
        }
    }

    /// Push a token and its span in lockstep. The watermark only advances to
    /// `tok_start` (token starts are monotone), so (line, col) is exact.
    fn emit(&mut self, t: Token) {
        self.sync_to(self.tok_start);
        self.tokens.push(t);
        self.spans.push(TokenSpan {
            line: self.line,
            col: self.col + 1,
            file: 0,
        });
    }

    fn sync_to(&mut self, target: usize) {
        while self.water < target && self.water < self.texts.len() {
            if self.texts[self.water] == b'\n' {
                self.line += 1;
                self.col = 0;
            } else {
                self.col += 1;
            }
            self.water += 1;
        }
    }

    /// 1-based (line, col) of byte offset `off` (pure scan; error paths only).
    fn line_col_at(&self, off: usize) -> (u32, u32) {
        let mut line = 1u32;
        let mut col = 0u32;
        for &b in &self.texts[..off.min(self.texts.len())] {
            if b == b'\n' {
                line += 1;
                col = 0;
            } else {
                col += 1;
            }
        }
        (line, col + 1)
    }

    /// `{line}:{col}: ` prefix for tokenizer error messages.
    fn pos_prefix(&self, off: usize) -> String {
        let (line, col) = self.line_col_at(off);
        format!("{line}:{col}: ")
    }

    fn parse_num_bytes_or_address(s: &str, pre: &str) -> Ret<Token> {
        if s.starts_with("0x") {
            // Ox1AE23F
            let v = s.to_owned().split_off(2);
            return Ok(match hex::decode(v) {
                Ok(d) => Bytes(d),
                _ => {
                    return Err(Error::fault(format!(
                        "{pre}hex data format invalid '{s}'"
                    )))
                }
            });
        } else if s.starts_with("0b") {
            // 0b11110000
            let e = Err(Error::fault(format!(
                "{pre}binary data '{s}' format invalid"
            )));
            let v = s.to_owned().split_off(2);
            let vl = v.len();
            if vl == 0 || !vl.is_multiple_of(8) || vl > 128 {
                return e;
            }
            let n = vl / 8;
            return Ok(match u128::from_str_radix(&v, 2) {
                Ok(d) => Bytes(d.to_be_bytes()[16 - n..].to_vec()),
                _ => return e,
            });
        } else if let Some(addr) = Self::parse_address(s) {
            // address
            return Ok(addr);
        }
        // maybe integer
        Ok(Integer(match s.parse::<u128>() {
            Ok(u) => u,
            _ => {
                return Err(Error::fault(format!(
                    "{pre}integer type parse failed for '{s}'"
                )))
            }
        }))
    }

    fn parse_address(s: &str) -> Option<Token> {
        let sl = s.len();
        if !(30..=34).contains(&sl) {
            return None;
        }
        match FieldAddress::from_readable(s) {
            Ok(a) => Some(Address(a)),
            _ => None,
        }
    }

    fn parse_hex_nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }

    fn parse_escape_byte(&self, max: usize, err_msg: &str) -> Ret<(u8, usize)> {
        let nxt = self.idx + 1;
        if nxt >= max {
            return Err(err_msg.to_string().into());
        }
        let esc = self.texts[nxt];
        let parsed = match esc {
            b'0' => (0u8, 2usize),
            b't' => (b'\t', 2),
            b'n' => (b'\n', 2),
            b'r' => (b'\r', 2),
            b'b' => (0x08, 2),
            b'f' => (0x0c, 2),
            b'v' => (0x0b, 2),
            b'\\' => (b'\\', 2),
            b'\'' => (b'\'', 2),
            b'"' => (b'"', 2),
            b'x' => {
                if nxt + 2 >= max {
                    return Err(err_msg.to_string().into());
                }
                let hi = Self::parse_hex_nibble(self.texts[nxt + 1]);
                let lo = Self::parse_hex_nibble(self.texts[nxt + 2]);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => ((hi << 4) | lo, 4),
                    _ => return Err(err_msg.to_string().into()),
                }
            }
            _ => return Err(err_msg.to_string().into()),
        };
        Ok(parsed)
    }

    pub fn parse_comments(&mut self, max: usize) -> Ret<bool> {
        let c = self.texts[self.idx] as char;
        macro_rules! gtc {
            ($n: expr) => {
                self.texts[self.idx + $n] as char
            };
        }
        match c {
            '/' => {
                // single line comments
                self.idx += 1;
                while self.idx < max && gtc!(0) != '\n' {
                    self.idx += 1;
                }
                Ok(true)
            }
            '*' => {
                // nested multiple line comments
                self.idx += 1;
                let mut depth = 1usize;
                while self.idx < max {
                    if self.idx + 1 < max && gtc!(0) == '/' && gtc!(1) == '*' {
                        self.idx += 2;
                        depth += 1;
                        continue;
                    }
                    if self.idx + 1 < max && gtc!(0) == '*' && gtc!(1) == '/' {
                        self.idx += 2;
                        depth -= 1;
                        if depth == 0 {
                            return Ok(true);
                        }
                        continue;
                    }
                    self.idx += 1;
                }
                Err(Error::fault(format!(
                    "{}unterminated block comment",
                    self.pos_prefix(self.idx.saturating_sub(1))
                )))
            }
            _ => Ok(false),
        }
    }

    pub fn parse_identifier(&mut self, max: usize, c: char) -> Rerr {
        let mut s = String::new();
        s.push(c);
        while self.idx < max {
            let c = self.texts[self.idx] as char;
            match c {
                '0'..='9' | 'a'..='z' | 'A'..='Z' | '$' | '_' => s.push(c),
                _ => break,
            }
            self.idx += 1;
        }
        let ok = Ok(());
        if let Ok(k) = KwTy::build(&s) {
            self.emit(Keyword(k));
            return ok;
        }
        self.emit(match Self::parse_address(&s) {
            Some(addr) => addr,
            _ => Identifier(s.clone()),
        });
        ok
    }

    /// §7.3.1 raw identifier: `` `name` `` — an independent token category.
    /// The content must match `[A-Za-z_][A-Za-z0-9_]*` (ASCII, non-empty, no
    /// `$`), the keyword table is never consulted and the 30–34 character
    /// address recognition never runs. An empty body, an illegal character or
    /// an unclosed backtick is a directed lexical error.
    pub fn parse_raw_identifier(&mut self, max: usize) -> Rerr {
        let (at_line, at_col) = self.line_col_at(self.tok_start);
        let err = |msg: String| -> Error {
            Error::fault(format!(
                "{at_line}:{at_col}: raw identifier format invalid: {msg} (write `name` \
                 — the backticks escape a keyword-named identifier; the name text is \
                 the identifier)"
            ))
        };
        let mut s = String::new();
        let mut first = true;
        loop {
            if self.idx >= max {
                return Err(err("not closed (missing '`')".to_string()));
            }
            let c = self.texts[self.idx] as char;
            match c {
                '`' => {
                    self.idx += 1;
                    break;
                }
                'a'..='z' | 'A'..='Z' | '_' => {
                    s.push(c);
                    first = false;
                    self.idx += 1;
                }
                '0'..='9' if !first => {
                    s.push(c);
                    self.idx += 1;
                }
                '\n' => {
                    return Err(err("not closed (missing '`')".to_string()));
                }
                other => {
                    return Err(err(format!(
                        "illegal character '{other}' (the name must match [A-Za-z_][A-Za-z0-9_]*)"
                    )));
                }
            }
        }
        if s.is_empty() {
            return Err(err("empty name (write `name`)".to_string()));
        }
        self.emit(RawIdentifier(s));
        Ok(())
    }

    pub fn parse_number(&mut self, max: usize, c: char) -> Rerr {
        let mut s = String::new();
        s.push(c);
        while self.idx < max {
            let c = self.texts[self.idx] as char;
            match c {
                '0'..='9' | 'a'..='z' | 'A'..='Z' | '_' => s.push(c),
                _ => break,
            }
            self.idx += 1;
        }

        // Check for type suffix format: number + type (e.g., 100u8, 1000_u64)
        let type_suffixes = ["u8", "u16", "u32", "u64", "u128"];
        let mut num_part = s.clone();
        let mut suffix_kw: Option<KwTy> = None;

        for suffix in &type_suffixes {
            if s.ends_with(suffix) {
                let without_suffix = &s[..s.len() - suffix.len()];
                let without_underscores: String =
                    without_suffix.chars().filter(|c| *c != '_').collect();
                if !without_underscores.is_empty() && without_underscores.parse::<u128>().is_ok() {
                    num_part = without_underscores;
                    if let Ok(kw) = KwTy::build(suffix) {
                        suffix_kw = Some(kw);
                    }
                    break;
                }
            }
        }

        // If no suffix, remove underscores from the entire string
        if suffix_kw.is_none() {
            let without_underscores: String = s.chars().filter(|c| *c != '_').collect();
            if !without_underscores.is_empty() {
                num_part = without_underscores;
            }
        }

        // C4 (plan C4-1/2/3): unit-suffix amount faces. `<mantissa><unit>`
        // with the lowercase unit spellings (`hac`/`mei` = 248, `zhu` = 240,
        // `shuo` = 232, `ai` = 224, `miao` = 216) and the exponent face
        // `<mantissa>h<N>` (N a plain decimal 0–255). The mantissa must be a
        // decimal integer judged exactly like a type suffix (underscores
        // stripped, the rest parses as u128); nothing identifier-shaped may
        // follow the unit/exponent (any trailing letter/digit/underscore
        // breaks the match and the run falls through to the plain-number
        // paths). An amount literal emits a BYTES literal: the canonical
        // `field::Amount` encoding — the same shape `unit_to_hac(unit,
        // value)` produces (`unit` + `dist` + big-endian mantissa, trailing
        // zeros canonicalized into the unit, zero as `0:0`) — with type
        // `bytes`; there is no zhu-integer conversion. An exponent outside
        // 0–255 or a mantissa beyond Amount's representable range is a
        // directed tokenize-time error quoting the source text and the
        // authority's reason. Only lowercase is accepted; a 30–34 character
        // run that reads as an address stays an address.
        if suffix_kw.is_none()
            && (s.len() < 30 || s.len() > 34 || Self::parse_address(&s).is_none())
            && let Some((mantissa, unit_exp)) = Self::match_amount_unit_face(&s)
        {
            let raw = String::from_utf8_lossy(&self.texts[self.tok_start..self.idx])
                .into_owned();
            let pre = self.pos_prefix(self.tok_start);
            let directed = |reason: String| -> Error {
                Error::fault(format!("{pre}amount literal '{raw}' is invalid: {reason}"))
            };
            let amount = field::Amount::from(&format!("{mantissa}:{unit_exp}"))
                .map_err(|e| directed(e.to_string()))?;
            self.emit(Bytes(field::Encode::encode(&amount)));
            return Ok(());
        }

        // C4 (plan C4-4): the tight-form `Int':'Int` amount literal
        // (`100:248`) is retired. The colon-hugging scan is kept purely as
        // the detector: "plain decimal digits immediately followed by a
        // hugging `':'` and more decimal digits" now answers a directed
        // error carrying the new spellings. Spaced `100 : 248` (and any
        // non-matching shape) keeps the legacy `Integer Colon Integer`
        // stream — the colon stays free for paths, map keys and the ternary
        // separator.
        if suffix_kw.is_none() && num_part.bytes().all(|b| b.is_ascii_digit())
            && let Some((unit_digits, unit_end)) = self.scan_amount_unit_after_colon(max)
        {
            let raw = String::from_utf8_lossy(&self.texts[self.tok_start..unit_end])
                .into_owned();
            let pre = self.pos_prefix(self.tok_start);
            return Err(Error::fault(format!(
                "{pre}amount literal '{raw}' is retired — the tight `value:unit` spelling is \
                 no longer accepted; write the unit-suffix form (`{num_part}hac`; hac/mei = \
                 248, zhu = 240, shuo = 232, ai = 224, miao = 216) or the exponent form \
                 `{num_part}h{unit_digits}` (`h<N>`, N 0-255)"
            )));
        }

        // Parse the number part first
        let token =
            Self::parse_num_bytes_or_address(&num_part, &self.pos_prefix(self.tok_start))?;
        match (token, suffix_kw) {
            (Integer(n), Some(kw)) => self.emit(IntegerWithSuffix(n, kw)),
            (token, Some(kw)) => {
                self.emit(token);
                self.emit(Keyword(kw));
            }
            (token, None) => self.emit(token),
        }
        Ok(())
    }

    /// T11 tight-form amount unit scan, kept as the C4 retirement detector.
    /// `self.idx` sits right after the mantissa digits. Recognizes `':'
    /// immediately followed by a decimal digit run whose closing boundary is
    /// not an identifier character or `.`; returns the unit digits and the
    /// end offset. Any deviation (`':'` absent / spaced, non-digit after the
    /// colon, identifier or `.` touching the unit's tail — `100:248u8`,
    /// `1:2abc`, `1:2.5`) returns `None` and the caller keeps the legacy
    /// token stream byte-identical.
    fn scan_amount_unit_after_colon(&self, max: usize) -> Option<(String, usize)> {
        if self.idx >= max || self.texts[self.idx] != b':' {
            return None;
        }
        let unit_start = self.idx + 1;
        if unit_start >= max || !self.texts[unit_start].is_ascii_digit() {
            return None;
        }
        let mut i = unit_start;
        while i < max && self.texts[i].is_ascii_digit() {
            i += 1;
        }
        if i < max
            && matches!(
                self.texts[i],
                b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' | b'.'
            )
        {
            return None;
        }
        Some((
            String::from_utf8_lossy(&self.texts[unit_start..i]).into_owned(),
            i,
        ))
    }

    /// C4: the amount unit faces of a scanned number run. Returns
    /// `(mantissa, unit-exponent text)` — the mantissa keeps the type-suffix
    /// judgment (underscores allowed, the stripped remainder must be a
    /// non-empty decimal integer), the exponent text is what `field::Amount`
    /// parses as the `value:unit` unit (0–255; out of range and
    /// beyond-Amount mantissas surface as the caller's directed error):
    ///
    /// - `UnitSuffix`: `<mantissa><unit>` with the lowercase unit spellings
    ///   `hac`/`mei` (248), `zhu` (240), `shuo` (232), `ai` (224), `miao`
    ///   (216). Only lowercase — `100HAC` is not a unit face. Nothing
    ///   identifier-shaped may follow the unit (a trailing letter, digit or
    ///   underscore defeats the match, e.g. `1hacu8`, `1hac_x`).
    /// - `Exponent`: `<mantissa>h<N>` with N plain decimal digits (`100h248`).
    ///   The exponent digits admit no underscores and nothing identifier-
    ///   shaped may follow (`1h2_4`, `1h240u8` are not faces).
    ///
    /// Any non-matching run answers `None` and keeps the legacy token
    /// stream. (A 30–34 character run that reads as an address never reaches
    /// here — the caller checks address recognition first.)
    fn match_amount_unit_face(s: &str) -> Option<(String, String)> {
        const UNITS: [(&str, u8); 6] = [
            ("hac", field::UNIT_MEI),
            ("mei", field::UNIT_MEI),
            ("zhu", field::UNIT_ZHU),
            ("shuo", field::UNIT_SHUO),
            ("ai", field::UNIT_AI),
            ("miao", field::UNIT_MIAO),
        ];
        let decimal_mantissa = |head: &str| -> Option<String> {
            let digits: String = head.chars().filter(|c| *c != '_').collect();
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                Some(digits)
            } else {
                None
            }
        };
        for (unit, exp) in UNITS {
            if let Some(head) = s.strip_suffix(unit)
                && let Some(mantissa) = decimal_mantissa(head)
            {
                return Some((mantissa, exp.to_string()));
            }
        }
        // Exponent face: every `h` in the run is a candidate split point;
        // the face wins only when both sides are plain decimal (the head
        // through the type-suffix judgment, the tail plain digits).
        for (hpos, ch) in s.char_indices() {
            if ch != 'h' {
                continue;
            }
            if let (Some(mantissa), Some(exponent)) = (
                decimal_mantissa(&s[..hpos]),
                s[hpos + 1..]
                    .chars()
                    .all(|c| c.is_ascii_digit())
                    .then(|| s[hpos + 1..].to_string()),
            ) && !exponent.is_empty()
            {
                return Some((mantissa, exponent));
            }
        }
        None
    }

    pub fn parse_symbol(&mut self, max: usize, c: char) -> Rerr {
        let mut s = String::new();
        s.push(c);
        while self.idx < max {
            let c = self.texts[self.idx] as char;
            match c {
                '+' | '-' | '*' | '/' | '=' | '!' | '.' | ':' | '>' | '<' | '|' | '&' | '%'
                | '^' => s.push(c),
                _ => break,
            }
            self.idx += 1;
        }
        let ok = Ok(());
        if let Ok(k) = KwTy::build(&s) {
            self.emit(Keyword(k));
            return ok;
        }
        if let Ok(o) = OpTy::build(&s) {
            self.emit(Operator(o));
            return ok;
        }
        Err(Error::fault(format!(
            "{}unsupported symbol '{}'",
            self.pos_prefix(self.tok_start),
            s
        )))
    }

    pub fn parse_bytes(&mut self, max: usize, _c: char) -> Rerr {
        let err_msg = format!(
            "{}bytes format invalid",
            self.pos_prefix(self.tok_start)
        );
        let mut s = vec![];
        let mut closed = false;
        while self.idx < max {
            let c = self.texts[self.idx] as char;
            if c == '\"' {
                closed = true;
                self.idx += 1;
                break;
            }
            if c == '\\' {
                let (byte, consumed) = self.parse_escape_byte(max, &err_msg)?;
                s.push(byte);
                self.idx += consumed;
                continue;
            }
            if !c.is_ascii() {
                return Err(err_msg.clone().into());
            }
            s.push(c as u8);
            self.idx += 1;
        }
        if !closed {
            return Err(err_msg.clone().into());
        }
        self.emit(Bytes(s));
        Ok(())
    }

    /// Single-quoted literal (D-S11 quote bisection, plan §8.9): `'k'` is
    /// the one-character form and stays the historical `Character` token (a
    /// U8 byte). A longer body is retired with a directed compile error
    /// pointing at the double-quoted string spelling (it used to tokenize as
    /// `Bytes`; both spellings produced the same bytes, so migrating is a
    /// pure re-quote). Empty `''` remains an error, and escapes follow the
    /// double-quoted rules.
    pub fn parse_char(&mut self, max: usize, _c: char) -> Rerr {
        let err_msg = format!(
            "{}char format invalid",
            self.pos_prefix(self.tok_start)
        );
        if self.idx >= max - 1 {
            return Err(err_msg.clone().into());
        }

        let mut s: Vec<u8> = Vec::new();
        loop {
            if self.idx >= max {
                return Err(err_msg.clone().into());
            }
            if self.texts[self.idx] == b'\'' {
                self.idx += 1;
                break;
            }
            if self.texts[self.idx] == b'\\' {
                let (byte, consumed) = self.parse_escape_byte(max, &err_msg)?;
                s.push(byte);
                self.idx += consumed;
                continue;
            }
            let byte = self.texts[self.idx];
            if !byte.is_ascii() {
                return Err(err_msg.clone().into());
            }
            s.push(byte);
            self.idx += 1;
        }

        if s.len() == 1 {
            self.emit(Character(s[0]));
        } else if s.len() > 1 {
            // D-S11: the multi-character form is retired — same bytes as the
            // double-quoted spelling, so the fix is a pure re-quote.
            let spelled = String::from_utf8_lossy(&s);
            return Err(Error::fault(format!(
                "{}'{}' is retired — a single-quoted literal is one character \
                 (a U8 byte, e.g. 'k'); write the string as a double-quoted \
                 \"{}\" literal (plan §8.9 D-S11)",
                self.pos_prefix(self.tok_start),
                spelled,
                spelled
            )));
        } else {
            return Err(err_msg.clone().into());
        }
        Ok(())
    }

    /// Parse with the parallel span table (P2-D03 T1). Token stream is
    /// byte-identical to [`Self::parse`]; only the sidecar differs.
    pub fn parse_with_spans(mut self) -> Ret<(Vec<Token>, Vec<TokenSpan>)> {
        // use TokenType::*;
        let max = self.texts.len();
        while self.idx < max {
            let c = self.texts[self.idx] as char;
            self.idx += 1;
            self.tok_start = self.idx - 1;
            if c == '/' && self.idx < max
                && self.parse_comments(max)? {
                    continue;
                }
            match c {
                '0'..='9' => self.parse_number(max, c)?,
                'A'..='Z' | 'a'..='z' | '$' | '_' => self.parse_identifier(max, c)?,
                '{' | '}' | '(' | ')' | '[' | ']' | '?' => self.emit(Partition(c)),
                // Comma is a soft separator token.
                // Semicolon is normalized to comma at lexical stage.
                ',' | ';' => self.emit(Partition(',')),
                '+' | '-' | '*' | '/' | '=' | '!' | '.' | ':' | '>' | '<' | '|' | '&' | '%'
                | '^' => self.parse_symbol(max, c)?,
                '"' => self.parse_bytes(max, c)?,
                '\'' => self.parse_char(max, c)?,
                '`' => self.parse_raw_identifier(max)?,
                ' ' | '\n' | '\r' | '\t' => {} // ignore
                _ => {
                    return Err(Error::fault(format!(
                        "{}unsupported char [{}]",
                        self.pos_prefix(self.tok_start),
                        c
                    )))
                }
            }
        }
        Ok((self.tokens, self.spans))
    }

    /// Spanless parse (unchanged signature/behavior for existing callers).
    pub fn parse(self) -> Ret<Vec<Token>> {
        self.parse_with_spans().map(|(tokens, _)| tokens)
    }
}
