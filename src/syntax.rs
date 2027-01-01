//! The one entry point for parsing Python source.
use ruff_python_ast::token::{TokenKind, Tokens};
use ruff_python_ast::{ModModule, PySourceType};
use ruff_python_parser::{ParseError, ParseErrorType, Parsed, parse_unchecked_source};
use ruff_source_file::{LineColumn, LineIndex};
use ruff_text_size::{Ranged, TextRange, TextSize};
use std::borrow::Cow;

/// Ruff uses u32 byte offsets. The index also needs one-based positions to fit
/// in u32. Only EOF at the largest possible offset can exceed that range.
pub(crate) fn index_lines(source: &str) -> Option<LineIndex> {
    let len = u32::try_from(source.len()).ok()?;
    let lines = LineIndex::from_source_text(source);
    if len == u32::MAX {
        index_position(lines.line_column(len.into(), source))?;
    }
    Some(lines)
}

pub(crate) fn index_position(at: LineColumn) -> Option<(u32, u32)> {
    Some((
        u32::try_from(at.line.get()).ok()?,
        u32::try_from(at.column.get()).ok()?,
    ))
}

/// Parses a module, accepting `match` as an identifier after a semicolon.
///
/// `ruff_python_parser` 0.16 reports `x = 1; match = 2` as a compound statement
/// following a simple one, although it then parses `match` correctly as a name.
/// Ruff fixed this in 0.17.4, so the correction can go once that parser is
/// available.
///
/// The error cannot simply be dropped: the parser keeps one error per offset, so
/// it may hide a real one, as in `x = 1; match() = 3`. Instead the source is
/// parsed again with an ordinary name of the same length in those places, which
/// reports what the first parse hid and rejects real `match` statements.
pub(crate) fn parse_module(source: &str) -> Result<ModModule, ParseError> {
    let (parsed, error) = parse_module_parsed(source);
    match error {
        Some(error) => Err(error),
        None => Ok(parsed.into_syntax()),
    }
}

pub(crate) fn parse_module_parsed(source: &str) -> (Parsed<ModModule>, Option<ParseError>) {
    const KEYWORD: &str = "match";
    const ORDINARY_NAME: &str = "matc_";

    let parsed = parse_unchecked_source(source, PySourceType::Python);
    let Some(first_error) = parsed.errors().first().cloned() else {
        return (parsed, None);
    };
    let mut renamed = source.to_string();
    let mut found = false;
    for error in parsed.errors() {
        let start = usize::from(error.location.start());
        if error.error == ParseErrorType::SimpleAndCompoundStatementOnSameLine
            && source[start..].starts_with(KEYWORD)
        {
            renamed.replace_range(start..start + KEYWORD.len(), ORDINARY_NAME);
            found = true;
        }
    }
    if !found {
        return (parsed, Some(first_error));
    }
    let error = parse_unchecked_source(&renamed, PySourceType::Python)
        .errors()
        .first()
        .cloned();
    (parsed, error)
}

/// Extracts normalized source text for `range`, stripping comments and normalizing
/// cross-line whitespace and CR/CRLF line endings so single-line, multiline, commented,
/// and CRLF-encoded spellings of an expression produce identical text.
pub(crate) fn clean_source_slice<'a>(
    source: &'a str,
    tokens: &Tokens,
    range: TextRange,
) -> Cow<'a, str> {
    let start = range.start().to_usize().min(source.len());
    let end = range.end().to_usize().min(source.len());
    if start >= end {
        return Cow::Borrowed("");
    }
    let (Ok(cs), Ok(ce)) = (TextSize::try_from(start), TextSize::try_from(end)) else {
        return Cow::Borrowed(source[start..end].trim());
    };
    let clamped = TextRange::new(cs, ce);
    let raw = source[clamped].trim();
    if !raw.contains(['\r', '\n', '#']) {
        return Cow::Borrowed(raw);
    }

    let slice = tokens.as_ref();
    let first_idx = slice.partition_point(|t| t.end() <= clamped.start());
    let mut out = String::with_capacity(raw.len());
    let mut prev: Option<(TokenKind, TextSize)> = None;
    let mut skipped_trivia = false;

    for tok in &slice[first_idx..] {
        if tok.start() >= clamped.end() {
            break;
        }
        let kind = tok.kind();
        if matches!(
            kind,
            TokenKind::Comment
                | TokenKind::Newline
                | TokenKind::NonLogicalNewline
                | TokenKind::Indent
                | TokenKind::Dedent
                | TokenKind::EndOfFile
        ) {
            if prev.is_some() {
                skipped_trivia = true;
            }
            continue;
        }
        let tok_start = tok.start().max(clamped.start());
        let tok_end = tok.end().min(clamped.end());
        if tok_start >= tok_end {
            continue;
        }
        if let Some((prev_kind, prev_end)) = prev {
            let gap = if prev_end <= tok_start {
                &source[TextRange::new(prev_end, tok_start)]
            } else {
                ""
            };
            if !skipped_trivia && !gap.contains(['\r', '\n']) {
                out.push_str(gap);
            } else if needs_cross_line_space(prev_kind, kind) {
                out.push(' ');
            }
        }
        let piece = &source[TextRange::new(tok_start, tok_end)];
        if piece.contains('\r') {
            push_normalized_newlines(&mut out, piece);
        } else {
            out.push_str(piece);
        }
        prev = Some((kind, tok_end));
        skipped_trivia = false;
    }

    Cow::Owned(out)
}

fn needs_cross_line_space(prev: TokenKind, curr: TokenKind) -> bool {
    if matches!(
        prev,
        TokenKind::Lpar
            | TokenKind::Lsqb
            | TokenKind::Lbrace
            | TokenKind::Dot
            | TokenKind::Tilde
            | TokenKind::Exclamation
            | TokenKind::FStringStart
            | TokenKind::FStringMiddle
            | TokenKind::TStringStart
            | TokenKind::TStringMiddle
    ) {
        return false;
    }
    if matches!(
        curr,
        TokenKind::Rpar
            | TokenKind::Rsqb
            | TokenKind::Rbrace
            | TokenKind::Dot
            | TokenKind::Comma
            | TokenKind::Colon
            | TokenKind::Semi
            | TokenKind::Exclamation
            | TokenKind::FStringMiddle
            | TokenKind::FStringEnd
            | TokenKind::TStringMiddle
            | TokenKind::TStringEnd
    ) {
        return false;
    }
    if matches!(curr, TokenKind::Lpar | TokenKind::Lsqb)
        && matches!(
            prev,
            TokenKind::Identifier | TokenKind::Rpar | TokenKind::Rsqb
        )
    {
        return false;
    }
    true
}

fn push_normalized_newlines(out: &mut String, piece: &str) {
    let mut chars = piece.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
}

#[cfg(all(test, target_pointer_width = "64"))]
mod tests {
    use super::*;
    use ruff_source_file::OneIndexed;

    #[test]
    fn one_based_end_positions_must_fit_the_index() {
        let first = OneIndexed::from_zero_indexed(0);
        let last = OneIndexed::from_zero_indexed(u32::MAX as usize - 1);
        let past = OneIndexed::from_zero_indexed(u32::MAX as usize);
        let position = |line, column| index_position(LineColumn { line, column });
        assert_eq!(position(first, last), Some((1, u32::MAX)));
        assert_eq!(position(first, past), None);
        assert_eq!(position(past, first), None);
    }
}
