use super::state::MacroDef;
use crate::rt::Token::*;
use crate::rt::{Token, TokenSpan};
use std::collections::HashSet;
use sys::{Ret, errf};

const MAX_EXPANSIONS: usize = 256;

#[allow(dead_code)]
pub(super) fn expand_macros(
    tokens: Vec<Token>,
    macros: &[MacroDef],
    reserved_names: &[String],
) -> Ret<Vec<Token>> {
    expand_macros_with_spans(tokens, &[], macros, reserved_names).map(|(t, _)| t)
}

/// P2-D03 T1: expansion with the parallel span table. Expanded (substituted)
/// tokens inherit the invocation site's span; untouched tokens keep theirs.
/// The token output is byte-identical to [`expand_macros`].
pub(super) fn expand_macros_with_spans(
    tokens: Vec<Token>,
    spans: &[TokenSpan],
    macros: &[MacroDef],
    reserved_names: &[String],
) -> Ret<(Vec<Token>, Vec<TokenSpan>)> {
    let mut tokens = tokens;
    let mut occupied = HashSet::new();
    occupied.extend(reserved_names.iter().cloned());
    for token in &tokens {
        if let Identifier(name) = token {
            occupied.insert(name.clone());
        }
    }
    for def in macros {
        for token in &def.body {
            if let Identifier(name) = token {
                occupied.insert(name.clone());
            }
        }
    }
    let mut spans = spans.to_vec();
    // Pad the sidecar when the input came through the spanless path.
    if spans.len() < tokens.len() {
        spans.resize(tokens.len(), TokenSpan::NONE);
    }
    let mut expansion_id = 0usize;
    let mut expansions = 0usize;
    let mut idx = 0usize;
    while idx < tokens.len() {
        if let Some((name, args, after)) = invocation(&tokens, idx)? {
            let at = spans.get(idx).copied().unwrap_or(TokenSpan::NONE);
            let pre = if at.known() {
                format!("{at}: ")
            } else {
                String::new()
            };
            let def = macros
                .iter()
                .find(|m| m.name == name)
                .ok_or_else(|| sys::Error::fault(format!("{pre}unknown macro '{name}'")))?;
            if args.len() != def.params.len() {
                return Err(sys::Error::fault(format!(
                    "{pre}macro '{name}' expects {} arguments, got {}",
                    def.params.len(),
                    args.len()
                )));
            }
            if args
                .iter()
                .any(|arg| !matches!(arg.as_slice(), [Identifier(_)]))
            {
                return Err(sys::Error::fault(format!(
                    "{pre}macro '{name}' arguments must be variable names"
                )));
            }
            expansions += 1;
            if expansions > MAX_EXPANSIONS {
                return Err(sys::Error::fault(format!(
                    "{pre}macro expansion limit exceeded (possible recursion)"
                )));
            }
            let mut substitutions = Vec::with_capacity(args.len());
            for (param, arg) in def.params.iter().zip(args) {
                substitutions.push((param.as_str(), arg[0].clone()));
            }
            let mut replacement = def.body.clone();
            hygienize_locals(&mut replacement, expansion_id, &mut occupied);
            for token in &mut replacement {
                if let Identifier(name) = token
                    && let Some((_, value)) = substitutions.iter().find(|(param, _)| param == name)
                {
                    *token = value.clone();
                }
            }
            expansion_id += 1;
            let repl_spans = vec![at; replacement.len()];
            tokens.splice(idx..after, replacement);
            spans.splice(idx..after, repl_spans);
        } else {
            idx += 1;
        }
    }
    Ok((tokens, spans))
}

/// Parsed `macro` invocation: name, argv token groups, next index.
type MacroInvocation = (String, Vec<Vec<Token>>, usize);

fn invocation(tokens: &[Token], idx: usize) -> Ret<Option<MacroInvocation>> {
    if !matches!(tokens.get(idx), Some(Identifier(word)) if word == "macro") {
        return Ok(None);
    }
    let Some(Identifier(name)) = tokens.get(idx + 1) else {
        return Ok(None);
    };
    if !matches!(tokens.get(idx + 2), Some(Partition('('))) {
        return Ok(None);
    }
    let mut args = Vec::new();
    let mut current = Vec::new();
    let mut stack = Vec::new();
    for (offset, token) in tokens.iter().enumerate().skip(idx + 3) {
        match token {
            Partition('(' | '[' | '{') => {
                stack.push(token.clone());
                current.push(token.clone());
            }
            Partition(')' | ']' | '}') => {
                if stack.is_empty() && matches!(token, Partition(')')) {
                    if !current.is_empty() || !args.is_empty() {
                        args.push(current);
                    }
                    return Ok(Some((name.clone(), args, offset + 1)));
                }
                match (stack.pop(), token) {
                    (Some(Partition('(')), Partition(')'))
                    | (Some(Partition('[')), Partition(']'))
                    | (Some(Partition('{')), Partition('}')) => current.push(token.clone()),
                    _ => return errf!("mismatched delimiter in macro invocation"),
                }
            }
            Partition(',') if stack.is_empty() => {
                args.push(std::mem::take(&mut current));
            }
            _ => current.push(token.clone()),
        }
    }
    errf!("unterminated macro invocation '{}'", name)
}

fn hygienize_locals(tokens: &mut [Token], expansion_id: usize, occupied: &mut HashSet<String>) {
    let mut private = Vec::<String>::new();
    for idx in 0..tokens.len().saturating_sub(1) {
        if matches!(
            tokens[idx],
            Keyword(
                crate::rt::KwTy::Var
                    | crate::rt::KwTy::Let
                    | crate::rt::KwTy::Const
                    | crate::rt::KwTy::Bind
            )
        ) && let Identifier(name) = &tokens[idx + 1]
            && !name.starts_with('$')
        {
            private.push(name.clone());
        }
    }
    let mut renames = Vec::<(String, String)>::new();
    for name in private {
        if renames.iter().any(|(original, _)| original == &name) {
            continue;
        }
        let mut attempt = 0usize;
        let generated = loop {
            let suffix = if attempt == 0 {
                format!("__macro_{}", expansion_id)
            } else {
                format!("__macro_{}_{}", expansion_id, attempt)
            };
            let candidate = format!("{}{}", name, suffix);
            if occupied.insert(candidate.clone()) {
                break candidate;
            }
            attempt += 1;
        };
        renames.push((name, generated));
    }
    let mut previous_is_dot = false;
    for token in tokens.iter_mut() {
        if previous_is_dot {
            previous_is_dot = matches!(token, Keyword(crate::rt::KwTy::Dot));
            continue;
        }
        if let Identifier(name) = token
            && let Some((_, generated)) = renames.iter().find(|(original, _)| original == name)
        {
            *name = generated.clone();
        }
        previous_is_dot = matches!(token, Keyword(crate::rt::KwTy::Dot));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_local_renaming_preserves_member_names() {
        let mut tokens = vec![
            Keyword(crate::rt::KwTy::Var),
            Identifier("c".into()),
            Keyword(crate::rt::KwTy::Assign),
            Integer(1),
            Identifier("Core".into()),
            Keyword(crate::rt::KwTy::Dot),
            Identifier("c".into()),
            Partition('('),
            Partition(')'),
        ];
        let mut occupied = HashSet::from(["c".to_owned(), "Core".to_owned()]);

        hygienize_locals(&mut tokens, 4, &mut occupied);

        assert_eq!(tokens[1], Identifier("c__macro_4".into()));
        assert_eq!(tokens[6], Identifier("c".into()));
    }
}
