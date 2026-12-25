//! `import-side-effects`: modules that load an unspecified `.env` file when imported.
use crate::check::evidence::{EvidenceStep, call_path, compact_path};
use crate::check::imports::{find_effect, runs_on_import};
use crate::check::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::{CallEdge, CallEdgeKind, EdgeConfidence, EntityKind, ImportEdge};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
    entry_points: &[String],
) -> Vec<Finding> {
    let loaded = loaded_by_others(index, entry_points);
    let classify = |call: &CallEdge| searches_for_env_file(call).then_some("implicit_dotenv_load");
    // Calling an async function without awaiting it does not run its body.
    let runs = |call: &CallEdge| {
        let callee = index.entity_by_qname.get(&call.callee);
        let is_async = callee.is_some_and(|&id| {
            matches!(
                index.entities[id].kind,
                EntityKind::AsyncFunction | EntityKind::AsyncMethod
            )
        });
        runs_on_import(call, index) && (call.is_awaited || !is_async)
    };
    let mut findings = Vec::new();
    for module in index
        .entities
        .iter()
        .filter(|entity| entity.kind == EntityKind::Module)
    {
        // A script may load its own `.env`; a module must not do it to its importers.
        let Some(importer) = loaded.get(module.module.as_str()) else {
            continue;
        };
        let edges = index.callees_by_caller.get(&module.qualified_name);
        for &edge in edges.into_iter().flatten() {
            let call = &index.calls[edge];
            if matches!(
                call.kind,
                CallEdgeKind::Decorator | CallEdgeKind::HigherOrderCallback
            ) || !runs(call)
            {
                continue;
            }
            let Some((kind, callee, chain)) = find_effect(call, index, &classify, &runs, false)
            else {
                continue;
            };
            let path = if chain.len() <= 1 {
                callee.clone()
            } else {
                compact_path(&call_path(&chain))
            };
            let mut finding = Finding::new(
                "import-side-effects",
                kind,
                severity,
                &call.file,
                call.line,
                call.column,
                &module.qualified_name,
                vec![module.qualified_name.clone(), callee],
                format!(
                    "Module '{}' loads whichever .env file is found above it when it is imported (path: {path})",
                    module.module
                ),
                None,
            )
            .with_evidence(&chain);
            if let Some(import) = importer {
                finding.evidence.insert(
                    0,
                    EvidenceStep {
                        caller: import.importer_module.clone(),
                        callee: module.module.clone(),
                        file: import.file.clone(),
                        line: import.line,
                        column: import.column,
                        confidence: EdgeConfidence::Proven,
                    },
                );
            }
            findings.push(finding);
        }
    }
    findings
}

/// Without a path or stream, python-dotenv searches upwards for a `.env` file.
fn searches_for_env_file(call: &CallEdge) -> bool {
    matches!(
        call.callee.as_str(),
        "dotenv.load_dotenv" | "dotenv.main.load_dotenv"
    ) && !call.arg_constants.iter().any(|(name, value)| {
        matches!(name.as_str(), "0" | "1" | "dotenv_path" | "stream" | "**")
            && value.as_deref() != Some("None")
    })
}

/// Modules that run on behalf of other code, with an import that loads them: those
/// imported by a module that is not a test, those named by an entry point such as a
/// console script (no import), and the packages that contain either.
pub(super) fn loaded_by_others<'a>(
    index: &'a ProgramIndex,
    entry_points: &[String],
) -> BTreeMap<String, Option<&'a ImportEdge>> {
    let mut loaded = BTreeMap::new();
    let mut add = |name: &str, import: Option<&'a ImportEdge>| {
        let packages = std::iter::successors(Some(name), |name| Some(name.rsplit_once('.')?.0));
        for name in packages {
            // A package that imports its own parts does not load itself.
            if import.is_none_or(|import| import.importer_module != name) {
                loaded.entry(name.to_string()).or_insert(import);
            }
        }
    };
    for import in &index.imports {
        if import.is_type_checking
            || crate::workspace::is_test_path(&import.file, &import.importer_module)
        {
            continue;
        }
        if let Some(symbol) = &import.imported_symbol {
            add(&format!("{}.{symbol}", import.target_module), Some(import));
        }
        add(&import.target_module, Some(import));
    }
    let entries = || {
        index
            .meta
            .configured_entry_points
            .iter()
            .chain(entry_points)
    };
    // `module.<module>` names a file that is run directly.
    let scripts: BTreeSet<&str> = entries()
        .filter_map(|entry| entry.strip_suffix(".<module>"))
        .collect();
    for entry in entries() {
        let module = entry
            .split_once(':')
            .or_else(|| entry.rsplit_once('.'))
            .map_or(entry.as_str(), |(module, _)| module);
        if !scripts.contains(module) {
            add(entry.split(':').next().unwrap_or(entry), None);
        }
    }
    loaded
}
