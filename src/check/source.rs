//! Syntax trees for checks that need expression-level facts the index does not store.
use crate::graph::ProgramIndex;
use crate::model::{ModuleShard, ParseOutcome};
use crate::workspace::is_test_path;
use rayon::prelude::*;
use ruff_python_ast::token::Tokens;
use ruff_python_ast::{ExceptHandler, Expr, Stmt};
use ruff_source_file::LineIndex;
use ruff_text_size::Ranged;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;
use xxhash_rust::xxh3::xxh3_64;

pub(super) struct Module {
    pub file: String,
    pub name: String,
    pub body: Vec<Stmt>,
    text: String,
    tokens: Tokens,
    lines: LineIndex,
}

impl Module {
    /// Normalized source text of a node (invariant to CRLF, blank lines, and comments).
    pub fn text(&self, node: &impl Ranged) -> Cow<'_, str> {
        crate::syntax::clean_source_slice(&self.text, &self.tokens, node.range())
    }

    /// One-based line and column of a node.
    pub fn position(&self, node: &impl Ranged) -> (u32, u32) {
        let at = self.lines.line_column(node.start(), &self.text);
        crate::syntax::index_position(at).expect("node starts are within the indexed source")
    }

    /// Normalized source text of a node (invariant to CRLF, blank lines, and comments).
    pub fn text_of(&self, node: &impl Ranged) -> Cow<'_, str> {
        self.text(node)
    }
}

#[derive(Default)]
pub(super) struct Sources {
    pub modules: Vec<Module>,
    /// Files that could not be analyzed, with the reason.
    pub unavailable: BTreeMap<String, String>,
}

impl Sources {
    /// Parse the indexed non-test modules whose text satisfies `relevant`.
    ///
    /// Each source must still match its indexed hash. Files that changed or cannot be
    /// read are reported as unavailable instead of being checked against a stale index.
    pub fn load(index: &ProgramIndex, relevant: impl Fn(&str) -> bool + Sync) -> Self {
        Self::load_files(index, |_| true, relevant)
    }

    /// Like `load`, but reads only the files that `selected` accepts.
    pub fn load_files(
        index: &ProgramIndex,
        selected: impl Fn(&str) -> bool + Sync,
        relevant: impl Fn(&str) -> bool + Sync,
    ) -> Self {
        let production = |shard: &ModuleShard| {
            !is_test_path(&shard.file, &shard.module_name) && selected(&shard.file)
        };
        Self::load_shards(index, production, relevant)
    }

    /// Like `load`, but reads the modules that `selected` accepts, tests included.
    pub fn load_shards(
        index: &ProgramIndex,
        selected: impl Fn(&ModuleShard) -> bool + Sync,
        relevant: impl Fn(&str) -> bool + Sync,
    ) -> Self {
        let root = Path::new(&index.meta.project_root);
        let loaded: Vec<_> = index
            .shards
            .par_iter()
            .filter(|shard| shard.outcome == ParseOutcome::Indexed && selected(shard))
            .filter_map(|shard| {
                let fail = |detail: String| Some(Err((shard.file.clone(), detail)));
                let bytes = match std::fs::read(root.join(&shard.file)) {
                    Ok(bytes) => bytes,
                    Err(error) => return fail(format!("source unavailable: {error}")),
                };
                if xxh3_64(&bytes) != shard.fingerprint {
                    return fail("source differs from index; reindex before checking".into());
                }
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if !relevant(&text) {
                    return None;
                }
                let (parsed, error) = crate::syntax::parse_module_parsed(&text);
                if let Some(error) = error {
                    return fail(format!("source parse failed: {error}"));
                }
                let tokens = parsed.tokens().clone();
                let syntax = parsed.into_syntax();
                Some(Ok(Module {
                    file: shard.file.clone(),
                    name: shard.module_name.clone(),
                    body: syntax.body.to_vec(),
                    lines: LineIndex::from_source_text(&text),
                    tokens,
                    text,
                }))
            })
            .collect();
        let mut sources = Self::default();
        for result in loaded {
            match result {
                Ok(module) => sources.modules.push(module),
                Err((file, detail)) => {
                    sources.unavailable.insert(file, detail);
                }
            }
        }
        sources
    }
}

/// `a.b.c` for a chain of plain names, otherwise `None`.
pub(super) fn dotted(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Name(name) => Some(name.id.to_string()),
        Expr::Attribute(attr) => Some(format!("{}.{}", dotted(&attr.value)?, attr.attr.id)),
        _ => None,
    }
}

/// Statement lists directly inside a compound statement of the same scope.
pub(super) fn suites(stmt: &Stmt) -> Vec<&[Stmt]> {
    match stmt {
        Stmt::If(s) => std::iter::once(&*s.body)
            .chain(s.elif_else_clauses.iter().map(|clause| &*clause.body))
            .collect(),
        Stmt::For(s) => vec![&s.body, &s.orelse],
        Stmt::While(s) => vec![&s.body, &s.orelse],
        Stmt::With(s) => vec![&s.body],
        Stmt::Match(s) => s.cases.iter().map(|case| &*case.body).collect(),
        Stmt::Try(s) => {
            let mut suites: Vec<&[Stmt]> = vec![&s.body];
            for ExceptHandler::ExceptHandler(handler) in &s.handlers {
                suites.push(&handler.body);
            }
            suites.extend([&*s.orelse, &*s.finalbody]);
            suites
        }
        _ => Vec::new(),
    }
}
