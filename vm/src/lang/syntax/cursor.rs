use super::*;

pub(super) struct Cursor {
    tokens: Vec<Token>,
    idx: usize,
    /// P2-D03 T1 sidecar, parallel to `tokens` (may be shorter/empty when
    /// built through the spanless path). Synthesized tokens carry
    /// `TokenSpan::NONE`.
    spans: Vec<TokenSpan>,
}

impl Cursor {
    pub(super) fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            idx: 0,
            spans: Vec::new(),
        }
    }

    pub(super) fn with_spans(tokens: Vec<Token>, spans: Vec<TokenSpan>) -> Self {
        Self {
            tokens,
            idx: 0,
            spans,
        }
    }

    pub(super) fn at_end(&self) -> bool {
        self.idx >= self.tokens.len()
    }

    /// True when the CURRENT token is the last one of the stream. The
    /// auto-appended terminal `end` statement is always the last token on
    /// the body-compile path ([`super::super::fitshc`]'s
    /// `compile_body_with_macros` appends it after macro expansion), so on
    /// that path a HAND-WRITTEN `end` can never satisfy this test — the
    /// synthesized one always trails it. C2/G7 uses this to tell the
    /// compiler-appended implicit `end` (a fall-through the language now
    /// rejects for declared-return functions) from an explicit user `end`
    /// (a listed terminating path).
    pub(super) fn at_final_token(&self) -> bool {
        self.idx + 1 == self.tokens.len()
    }

    pub(super) fn pos(&self) -> usize {
        self.idx
    }

    pub(super) fn set_pos(&mut self, idx: usize) {
        self.idx = idx;
    }

    pub(super) fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.idx)
    }

    /// Token at a forward offset from the read head (0 == [`Self::peek`]).
    /// Multi-token lookahead for shape disambiguation (e.g. the §8.6
    /// `name.field` vs `name.selector(..)` dot forms); never advances.
    pub(super) fn peek_at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.idx + offset)
    }

    /// Span of the current token (with last-known fallback for EOF);
    /// `None` when no span information exists (spanless path).
    pub(super) fn span(&self) -> Option<TokenSpan> {
        if self.idx < self.spans.len() && self.spans[self.idx].known() {
            return Some(self.spans[self.idx]);
        }
        self.spans.iter().rev().find(|s| s.known()).copied()
    }

    /// `{line}:{col}: ` prefix for error messages (empty without spans).
    pub(super) fn pos_prefix(&self) -> String {
        self.span().map(|s| format!("{s}: ")).unwrap_or_default()
    }

    pub(super) fn next(&mut self) -> Ret<Token> {
        if self.idx >= self.tokens.len() {
            let pre = self.pos_prefix();
            return Err(Error::fault(format!(
                "{pre}syntax: unexpected end of token stream"
            )));
        }
        let token = self.tokens[self.idx].clone();
        self.idx += 1;
        Ok(token)
    }

    pub(super) fn rewind_one(&mut self) {
        if self.idx > 0 {
            self.idx -= 1;
        }
    }

    pub(super) fn eat_keyword(&mut self, kw: KwTy) -> bool {
        if matches!(self.peek(), Some(Token::Keyword(got)) if *got == kw) {
            self.idx += 1;
            return true;
        }
        false
    }

    pub(super) fn eat_partition(&mut self, ch: char) -> bool {
        if matches!(self.peek(), Some(Token::Partition(got)) if *got == ch) {
            self.idx += 1;
            return true;
        }
        false
    }

    pub(super) fn skip_soft_separators(&mut self) {
        while self.eat_partition(',') {}
    }

    pub(super) fn expect_keyword(&mut self, kw: KwTy, err_msg: &'static str) -> Ret<()> {
        let token = self.next()?;
        let Token::Keyword(got) = token else {
            return errf!("{}", err_msg);
        };
        if got != kw {
            return errf!("{}", err_msg);
        }
        Ok(())
    }

    pub(super) fn expect_partition(&mut self, ch: char, err_msg: &'static str) -> Ret<()> {
        let token = self.next()?;
        let Token::Partition(got) = token else {
            return errf!("{}", err_msg);
        };
        if got != ch {
            return errf!("{}", err_msg);
        }
        Ok(())
    }

    /// True when the upcoming `{`/`(`/`[` group is followed by `else`.
    /// Used so a spliced-body `if cond { return x }` without else stays a
    /// statement if (fall-through to later `return`), while `if … else …`
    /// still parses as an expression.
    pub(super) fn group_followed_by_else(&self) -> bool {
        let Some(after) = skip_balanced_group(&self.tokens, self.idx) else {
            return false;
        };
        let mut i = after;
        while matches!(self.tokens.get(i), Some(Token::Partition(','))) {
            i += 1;
        }
        matches!(self.tokens.get(i), Some(Token::Keyword(KwTy::Else)))
    }
}

fn skip_balanced_group(tokens: &[Token], at: usize) -> Option<usize> {
    let open = match tokens.get(at) {
        Some(Token::Partition(c @ ('{' | '(' | '['))) => *c,
        _ => return None,
    };
    let close = match open {
        '{' => '}',
        '(' => ')',
        '[' => ']',
        _ => return None,
    };
    let mut depth = 1usize;
    let mut i = at + 1;
    while i < tokens.len() {
        match &tokens[i] {
            Token::Partition(c) if *c == open => depth += 1,
            Token::Partition(c) if *c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}
