use crate::graph::ProgramIndex;
use crate::model::*;
use crate::snapshot::write_file_atomically;
use crate::syntax::parse_module;
use ruff_python_ast::visitor::{Visitor, walk_expr};
use ruff_python_ast::{Expr, ExprCall, ModModule, Stmt};
use ruff_text_size::Ranged;
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub byte_start: usize,
    pub byte_end: usize,
    pub replacement: String,
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileMorphChange {
    pub file: String,
    pub edit_count: usize,
    pub descriptions: Vec<String>,
    pub unified_diff: String,
    #[serde(skip)]
    pub new_content: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MorphReport {
    pub dry_run: bool,
    pub files_changed: usize,
    pub total_edits: usize,
    pub changes: Vec<FileMorphChange>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MorphRulesFile {
    pub rules: Vec<MorphRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MorphRule {
    pub id: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Target callee qualified name or short name (e.g. `"subprocess.run"`, `"pkg.api.legacy_fetch"`).
    pub match_callee: String,
    /// Optional condition: caller's immediate execution context (`"async"`, `"sync"`, `"module_init"`).
    #[serde(default)]
    pub when_caller_execution_context: Option<String>,
    /// Optional condition: true if the caller is an `async def` or transitively reachable from an `async def`.
    #[serde(default)]
    pub when_reachable_from_async: Option<bool>,
    /// Action kind: `"wrap_asyncio_to_thread"`, `"replace_callee"`, `"wrap_arguments_in_constructor"`, `"template"`.
    pub action: String,
    #[serde(default)]
    pub replacement_callee: Option<String>,
    #[serde(default)]
    pub wrapper_class: Option<String>,
    #[serde(default)]
    pub unpack_dict_arg: Option<bool>,
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub ensure_import: Option<String>,
}

/// Runs declarative cross-module codemod rules (`pyrex morph --rules-json <file>`) conditioned on `megascope` facts.
pub fn run_declarative_rules(
    index: &ProgramIndex,
    project_root: &Path,
    rules: &[MorphRule],
    dry_run: bool,
) -> Result<MorphReport, String> {
    crate::cache::verify_source_fingerprints(index, project_root)?;
    // Precompute the set of entities reachable from any `async def` coroutine
    let reachable_from_async = compute_entities_reachable_from_async(index);

    let mut edits_by_file: BTreeMap<String, Vec<TextEdit>> = BTreeMap::new();
    let mut imports_to_add_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut source_cache: BTreeMap<String, String> = BTreeMap::new();
    let mut parsed_cache: BTreeMap<String, ModModule> = BTreeMap::new();

    let mut load_file = |rel_file: &str| -> Result<String, String> {
        if let Some(s) = source_cache.get(rel_file) {
            return Ok(s.clone());
        }
        let abs = project_root.join(rel_file);
        let content = fs::read_to_string(&abs)
            .map_err(|e| format!("Failed to read '{}': {e}", abs.display()))?;
        let expected = index
            .meta
            .modules
            .iter()
            .find(|module| module.file == rel_file)
            .ok_or_else(|| format!("Source '{rel_file}' is not in the index"))?;
        if xxhash_rust::xxh3::xxh3_64(content.as_bytes()) != expected.fingerprint {
            return Err(format!(
                "Stale index: '{rel_file}' changed while planning; no files were written"
            ));
        }
        source_cache.insert(rel_file.to_string(), content.clone());
        Ok(content)
    };

    for edge in &index.calls {
        if edge.kind == CallEdgeKind::HigherOrderCallback {
            continue;
        }
        for rule in rules {
            if !callee_matches_rule(edge, &rule.match_callee) {
                continue;
            }
            if let Some(req_ctx) = &rule.when_caller_execution_context {
                let actual_ctx = match edge.execution_context {
                    ExecutionContext::Async => "async",
                    ExecutionContext::Sync => "sync",
                    ExecutionContext::StaticMethod => "staticmethod",
                    ExecutionContext::ClassMethod => "classmethod",
                    ExecutionContext::ModuleInit => "module_init",
                    ExecutionContext::ThreadSpawn => "thread_spawn",
                    ExecutionContext::PackagedTask => "packaged_task",
                    ExecutionContext::Invoke => "invoke",
                };
                if actual_ctx != req_ctx {
                    continue;
                }
            }
            if let Some(req_async_reach) = rule.when_reachable_from_async {
                let is_reach = reachable_from_async.contains(&edge.caller);
                if is_reach != req_async_reach {
                    continue;
                }
            }

            let src = load_file(&edge.file)?;
            if !parsed_cache.contains_key(&edge.file) {
                if let Ok(parsed) = parse_module(&src) {
                    parsed_cache.insert(edge.file.clone(), parsed);
                }
            }
            let call_start = edge.byte_start as usize;
            let call_end = (edge.byte_end as usize).min(src.len());
            if call_start >= call_end {
                continue;
            }
            let Some(call_ast) = parsed_cache
                .get(&edge.file)
                .and_then(|m| find_call_expr_at(m, call_start, call_end))
            else {
                continue;
            };
            let args_range = call_ast.arguments.range();
            let open_paren = args_range.start().to_usize();
            let close_paren = args_range.end().to_usize().saturating_sub(1);
            if open_paren < call_start
                || close_paren >= call_end
                || open_paren > close_paren
                || src.as_bytes().get(open_paren) != Some(&b'(')
                || src.as_bytes().get(close_paren) != Some(&b')')
            {
                continue;
            }
            let call_slice = &src[call_start..call_end];
            let callee_raw_span = &src[call_start..open_paren];
            let callee_s = callee_raw_span.trim();
            if callee_s.is_empty() {
                continue;
            }
            let args_s = &src[open_paren + 1..close_paren];
            let has_args =
                !call_ast.arguments.args.is_empty() || !call_ast.arguments.keywords.is_empty();

            match rule.action.as_str() {
                "wrap_asyncio_to_thread" => {
                    if edge.execution_context != ExecutionContext::Async {
                        return Err(format!(
                            "Rule '{}' would create an unawaited coroutine in synchronous function '{}'; offload at the async boundary instead",
                            rule.id, edge.caller
                        ));
                    }
                    let bare_gen = call_ast.arguments.args.len() == 1
                        && call_ast.arguments.keywords.is_empty()
                        && matches!(
                            &call_ast.arguments.args[0],
                            Expr::Generator(g) if !g.parenthesized
                        );
                    let wrapped = if !has_args {
                        format!("asyncio.to_thread({callee_s})")
                    } else if bare_gen {
                        format!("asyncio.to_thread({callee_s}, ({args_s}))")
                    } else {
                        format!("asyncio.to_thread({callee_s}, {args_s})")
                    };
                    let replacement =
                        if edge.execution_context == ExecutionContext::Async && !edge.is_awaited {
                            format!("await {wrapped}")
                        } else {
                            wrapped
                        };
                    edits_by_file
                        .entry(edge.file.clone())
                        .or_default()
                        .push(TextEdit {
                            byte_start: call_start,
                            byte_end: call_end,
                            replacement,
                            description: format!(
                                "[{}] Wrap blocking call '{}' in asyncio.to_thread",
                                rule.id, edge.callee
                            ),
                        });
                    imports_to_add_by_file
                        .entry(edge.file.clone())
                        .or_default()
                        .insert(
                            rule.ensure_import
                                .clone()
                                .unwrap_or_else(|| "import asyncio".to_string()),
                        );
                }
                "replace_callee" => {
                    let Some(new_callee) = &rule.replacement_callee else {
                        return Err(format!(
                            "Rule '{}' with action 'replace_callee' requires 'replacement_callee'",
                            rule.id
                        ));
                    };
                    let trimmed_len = callee_raw_span.trim_end().len();
                    let trailing = &callee_raw_span[trimmed_len..];
                    let c_end = if trailing.contains('\\') || trailing.contains('#') {
                        open_paren
                    } else {
                        call_start + trimmed_len
                    };
                    edits_by_file
                        .entry(edge.file.clone())
                        .or_default()
                        .push(TextEdit {
                            byte_start: call_start,
                            byte_end: c_end,
                            replacement: new_callee.clone(),
                            description: format!(
                                "[{}] Replace callee '{}' -> '{}'",
                                rule.id, edge.callee_raw, new_callee
                            ),
                        });
                    if let Some(imp) = &rule.ensure_import {
                        imports_to_add_by_file
                            .entry(edge.file.clone())
                            .or_default()
                            .insert(imp.clone());
                    }
                }
                "wrap_arguments_in_constructor" => {
                    let new_callee = rule.replacement_callee.as_deref().unwrap_or(callee_s);
                    let Some(wrapper_cls) = &rule.wrapper_class else {
                        return Err(format!(
                            "Rule '{}' with action 'wrap_arguments_in_constructor' requires 'wrapper_class'",
                            rule.id
                        ));
                    };
                    let unpack = rule.unpack_dict_arg.unwrap_or(false);
                    let inner_args = format_constructor_inner_args(&src, call_ast, args_s, unpack);
                    let replacement = format!("{new_callee}({wrapper_cls}({inner_args}))");
                    edits_by_file
                        .entry(edge.file.clone())
                        .or_default()
                        .push(TextEdit {
                            byte_start: call_start,
                            byte_end: call_end,
                            replacement,
                            description: format!(
                                "[{}] Migrate '{}' to '{}({}(...))'",
                                rule.id, edge.callee_raw, new_callee, wrapper_cls
                            ),
                        });
                    if let Some(imp) = &rule.ensure_import {
                        imports_to_add_by_file
                            .entry(edge.file.clone())
                            .or_default()
                            .insert(imp.clone());
                    }
                }
                "template" => {
                    let Some(tmpl) = &rule.template else {
                        return Err(format!(
                            "Rule '{}' with action 'template' requires 'template'",
                            rule.id
                        ));
                    };
                    let replacement = expand_morph_template(tmpl, call_slice, callee_s, args_s);
                    edits_by_file
                        .entry(edge.file.clone())
                        .or_default()
                        .push(TextEdit {
                            byte_start: call_start,
                            byte_end: call_end,
                            replacement,
                            description: format!(
                                "[{}] Apply template rewrite to '{}'",
                                rule.id, edge.callee
                            ),
                        });
                    if let Some(imp) = &rule.ensure_import {
                        imports_to_add_by_file
                            .entry(edge.file.clone())
                            .or_default()
                            .insert(imp.clone());
                    }
                }
                other => {
                    return Err(format!(
                        "Unknown morph rule action '{other}' in rule '{}'",
                        rule.id
                    ));
                }
            }
        }
    }

    for (file, stmts) in imports_to_add_by_file {
        let src = load_file(&file)?;
        if !parsed_cache.contains_key(&file) {
            if let Ok(parsed) = parse_module(&src) {
                parsed_cache.insert(file.clone(), parsed);
            }
        }
        let parsed = parsed_cache.get(&file);
        let mut needed = Vec::new();
        for st in stmts {
            if !has_top_level_import(&src, parsed, &st) {
                needed.push(st);
            }
        }
        if !needed.is_empty() {
            let (insert_offset, block) = plan_import_insertion(&src, parsed, &needed);
            edits_by_file.entry(file).or_default().push(TextEdit {
                byte_start: insert_offset,
                byte_end: insert_offset,
                replacement: block,
                description: format!("Add required import(s): {}", needed.join("; ")),
            });
        }
    }

    apply_edits_and_build_report(&source_cache, edits_by_file, project_root, dry_run)
}

fn callee_matches_rule(edge: &CallEdge, pattern: &str) -> bool {
    edge.callee == pattern
        || edge.callee_raw == pattern
        || edge.callee.ends_with(&format!(".{pattern}"))
}

fn compute_entities_reachable_from_async(index: &ProgramIndex) -> BTreeSet<String> {
    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();
    for ent in &index.entities {
        if ent.kind.is_async() || ent.execution_context == ExecutionContext::Async {
            if reachable.insert(ent.qualified_name.clone()) {
                queue.push_back(ent.qualified_name.clone());
            }
        }
    }
    while let Some(cur) = queue.pop_front() {
        for edge in index.effective_callees(&cur) {
            if edge.kind == CallEdgeKind::HigherOrderCallback {
                continue;
            }
            if index.entity_by_qname.contains_key(&edge.callee)
                && reachable.insert(edge.callee.clone())
            {
                queue.push_back(edge.callee);
            }
        }
    }
    reachable
}

fn find_call_expr_at(module: &ModModule, byte_start: usize, byte_end: usize) -> Option<&ExprCall> {
    struct CallFinder<'a> {
        start: usize,
        end: usize,
        found: Option<&'a ExprCall>,
    }
    impl<'a> Visitor<'a> for CallFinder<'a> {
        fn visit_expr(&mut self, expr: &'a Expr) {
            if self.found.is_some() {
                return;
            }
            if let Expr::Call(call) = expr {
                if call.range().start().to_usize() == self.start
                    && call.range().end().to_usize() == self.end
                {
                    self.found = Some(call);
                    return;
                }
            }
            walk_expr(self, expr);
        }
    }
    let mut finder = CallFinder {
        start: byte_start,
        end: byte_end,
        found: None,
    };
    finder.visit_body(&module.body);
    finder.found
}

fn format_constructor_inner_args(
    src: &str,
    call_ast: &ExprCall,
    args_s: &str,
    unpack: bool,
) -> String {
    if call_ast.arguments.args.is_empty() && call_ast.arguments.keywords.is_empty() {
        return String::new();
    }
    if unpack
        && call_ast.arguments.args.len() == 1
        && call_ast.arguments.keywords.is_empty()
        && !call_ast.arguments.args[0].is_starred_expr()
    {
        let arg0 = &call_ast.arguments.args[0];
        let a_start = arg0.range().start().to_usize();
        let a_end = arg0.range().end().to_usize();
        let arg0_s = &src[a_start..a_end];
        let needs_parens = !matches!(
            arg0,
            Expr::Name(_) | Expr::Attribute(_) | Expr::Subscript(_) | Expr::Call(_) | Expr::Dict(_)
        );
        let unpacked = if needs_parens {
            format!("**({arg0_s})")
        } else {
            format!("**{arg0_s}")
        };
        if args_s.contains('#') {
            let inner_base = call_ast.arguments.range().start().to_usize() + 1;
            let rel_start = a_start - inner_base;
            let rel_end = a_end - inner_base;
            return format!("{}{unpacked}{}", &args_s[..rel_start], &args_s[rel_end..]);
        }
        return unpacked;
    }
    if args_s.contains('#') {
        args_s.to_string()
    } else {
        args_s.trim().to_string()
    }
}

fn expand_morph_template(tmpl: &str, call_slice: &str, callee_s: &str, args_s: &str) -> String {
    let mut out = String::with_capacity(tmpl.len() + call_slice.len());
    let mut rest = tmpl;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("{call}") {
            out.push_str(call_slice);
            rest = after;
        } else if let Some(after) = rest.strip_prefix("{callee}") {
            out.push_str(callee_s);
            rest = after;
        } else if let Some(after) = rest.strip_prefix("{args}") {
            out.push_str(args_s);
            rest = after;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

fn has_top_level_import(source: &str, module: Option<&ModModule>, statement: &str) -> bool {
    module.is_some_and(|module| {
        module.body.iter().any(|stmt| {
            matches!(stmt, Stmt::Import(_) | Stmt::ImportFrom(_))
                && source[stmt.range().start().to_usize()..stmt.range().end().to_usize()].trim()
                    == statement
        })
    })
}

/// Plans the byte offset and formatted import block at the top of a Python module right after any
/// UTF-8 BOM, shebang, encoding comment, module docstring, or `from __future__ import ...` statements.
fn plan_import_insertion(
    source: &str,
    module: Option<&ModModule>,
    needed: &[String],
) -> (usize, String) {
    let bom_len = if source.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let mut insert_after = bom_len;
    for line in source[bom_len..].split_inclusive('\n').take(2) {
        if line.starts_with("#!")
            || (line.trim_start().starts_with('#')
                && (line.contains("coding:") || line.contains("coding=")))
        {
            insert_after += line.len();
        } else {
            break;
        }
    }
    if let Some(module) = module {
        let mut last_preamble_end = None;
        let mut first_rest_start = None;
        for (idx, stmt) in module.body.iter().enumerate() {
            // Skip leading module docstring
            if idx == 0 {
                if let Stmt::Expr(e) = stmt {
                    if matches!(&*e.value, Expr::StringLiteral(_)) {
                        let end = stmt.range().end().to_usize();
                        last_preamble_end = Some(end);
                        insert_after = advance_past_line_end(source, end);
                        continue;
                    }
                }
            }
            // Skip `from __future__ import ...`
            if let Stmt::ImportFrom(imp) = stmt {
                if imp.module.as_ref().map(|m| m.id.as_str()) == Some("__future__") {
                    let end = stmt.range().end().to_usize();
                    last_preamble_end = Some(end);
                    insert_after = advance_past_line_end(source, end);
                    continue;
                }
            }
            first_rest_start = Some(stmt.range().start().to_usize());
            break;
        }
        if let (Some(p_end), Some(r_start)) = (last_preamble_end, first_rest_start) {
            if p_end <= r_start
                && shares_semicolon_logical_line(&source[p_end..r_start])
                && needed.iter().all(|s| !s.contains(['\n', '\r']))
            {
                return (r_start, format!("{}; ", needed.join("; ")));
            }
        }
    }
    let mut block = needed.join("\n") + "\n";
    if insert_after > bom_len && !source[..insert_after].ends_with(['\n', '\r']) {
        block.insert(0, '\n');
    }
    (insert_after, block)
}

fn shares_semicolon_logical_line(gap: &str) -> bool {
    gap.contains(';')
        && !gap
            .replace("\\\r\n", "")
            .replace("\\\n", "")
            .replace("\\\r", "")
            .contains(['\n', '\r'])
}

fn advance_past_line_end(source: &str, mut offset: usize) -> usize {
    let bytes = source.as_bytes();
    while offset < bytes.len() && bytes[offset] != b'\n' {
        offset += 1;
    }
    if offset < bytes.len() && bytes[offset] == b'\n' {
        offset += 1;
    }
    offset
}

fn apply_edits_and_build_report(
    source_cache: &BTreeMap<String, String>,
    edits_by_file: BTreeMap<String, Vec<TextEdit>>,
    project_root: &Path,
    dry_run: bool,
) -> Result<MorphReport, String> {
    let mut changes = Vec::new();
    let mut total_edits = 0usize;

    for (file, mut edits) in edits_by_file {
        if edits.is_empty() {
            continue;
        }
        let Some(orig) = source_cache.get(&file) else {
            continue;
        };

        // Sort edits by (byte_start, byte_end) and deduplicate identical edits
        edits.sort_by(|a, b| {
            a.byte_start
                .cmp(&b.byte_start)
                .then_with(|| a.byte_end.cmp(&b.byte_end))
                .then_with(|| a.replacement.cmp(&b.replacement))
        });
        edits.dedup_by(|a, b| {
            a.byte_start == b.byte_start
                && a.byte_end == b.byte_end
                && a.replacement == b.replacement
        });

        // Filter out any edit strictly contained inside a larger deletion edit (e.g. an import or call inside a deleted span)
        let mut non_overlapping: Vec<TextEdit> = Vec::with_capacity(edits.len());
        for edit in edits {
            if let Some(prev) = non_overlapping.last() {
                if edit.byte_start < prev.byte_end {
                    // If `prev` is a zero-width insertion at `edit.byte_start`, allow it!
                    if prev.byte_start == prev.byte_end && prev.byte_end == edit.byte_start {
                        non_overlapping.push(edit);
                        continue;
                    }
                    // If `edit` is inside a larger deletion span `prev`, skip `edit`
                    if edit.byte_end <= prev.byte_end && prev.replacement.is_empty() {
                        continue;
                    }
                    return Err(format!(
                        "Conflicting overlapping CST edits in '{}' at byte offsets {}..{} and {}..{}",
                        file, prev.byte_start, prev.byte_end, edit.byte_start, edit.byte_end
                    ));
                }
            }
            non_overlapping.push(edit);
        }

        let mut new_content = orig.clone();
        let mut descriptions = Vec::new();
        for edit in non_overlapping.iter().rev() {
            new_content.replace_range(edit.byte_start..edit.byte_end, &edit.replacement);
        }
        for edit in &non_overlapping {
            descriptions.push(edit.description.clone());
        }

        if &new_content == orig {
            continue;
        }

        parse_module(&new_content).map_err(|error| {
            format!("Rule produced invalid Python in '{file}': {error}; no files were written")
        })?;
        let diff = TextDiff::from_lines(orig.as_str(), new_content.as_str())
            .unified_diff()
            .header(&format!("a/{file}"), &format!("b/{file}"))
            .to_string();

        let edit_count = non_overlapping.len();
        total_edits += edit_count;
        changes.push(FileMorphChange {
            file,
            edit_count,
            descriptions,
            unified_diff: diff,
            new_content,
        });
    }

    if !dry_run {
        // Recheck the complete plan immediately before applying any file.
        for (file, original) in source_cache {
            let current = fs::read_to_string(project_root.join(file))
                .map_err(|e| format!("Cannot recheck '{file}': {e}"))?;
            if current != *original {
                return Err(format!(
                    "Source '{file}' changed while planning; no files were written"
                ));
            }
        }
        for change in &changes {
            let abs = project_root.join(&change.file);
            write_file_atomically(&abs, change.new_content.as_bytes())?;
        }
    }

    Ok(MorphReport {
        dry_run,
        files_changed: changes.len(),
        total_edits,
        changes,
    })
}
