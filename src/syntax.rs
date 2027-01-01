//! The one entry point for parsing Python source.
use ruff_python_ast::{ModModule, PySourceType};
use ruff_python_parser::{ParseError, ParseErrorType, Parsed, parse_unchecked_source};
use ruff_source_file::{LineColumn, LineIndex};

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
