//! `import-side-effects`: modules that switch off Pillow's image size limit when imported.
use super::dotenv::loaded_by_others;
use super::source::Sources;
use super::syntax::{Program, Scope};
use super::{CheckSeverity, Finding, evidence::EvidenceStep};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{Expr, Stmt};
use std::collections::BTreeMap;

const LIMIT: &str = "PIL.Image.MAX_IMAGE_PIXELS";

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
    entry_points: &[String],
) -> (Vec<Finding>, BTreeMap<String, String>) {
    // Modules that import Pillow may pass its names on.
    let sources = Sources::load(index, |text| {
        text.contains("PIL") || text.contains("MAX_IMAGE_PIXELS")
    });
    if sources.modules.is_empty() {
        return (Vec::new(), sources.unavailable);
    }
    let program = Program::new(index, &sources);
    let loaded = loaded_by_others(index, entry_points);
    let mut findings = Vec::new();
    for module in &sources.modules {
        // A script may choose its own limit; a module must not do it to its importers.
        let Some(importer) = loaded.get(&module.name) else {
            continue;
        };
        let scope = Scope {
            module,
            function: None,
        };
        let is_limit = |target: &Expr| program.resolve(scope, target).as_deref() == Some(LIMIT);
        let mut last = None;
        assigned_attributes(&module.body, &mut |target, value| {
            if is_limit(target) {
                last = Some((target, value));
            }
        });
        let Some((target, value)) = last else {
            continue;
        };
        if !value.is_none_literal_expr() {
            continue;
        }
        let (line, column) = module.position(target);
        let entity = format!("{}.<module>", module.name);
        let mut finding = Finding::new(
            "import-side-effects",
            "image_limit_disabled",
            severity,
            &module.file,
            line,
            column,
            &entity,
            vec![entity.clone(), LIMIT.to_string()],
            format!(
                "Module '{}' turns off Pillow's image size limit for the whole process when it is imported",
                module.name
            ),
            None,
        );
        finding.evidence.extend(importer.map(|import| EvidenceStep {
            caller: import.importer_module.clone(),
            callee: module.name.clone(),
            file: import.file.clone(),
            line: import.line,
            column: import.column,
            confidence: EdgeConfidence::Proven,
        }));
        findings.push(finding);
    }
    (findings, sources.unavailable)
}

/// `object.name = value` statements that run on import if nothing is raised. Statements
/// under `if` may be an explicit choice of the user.
fn assigned_attributes<'a>(body: &'a [Stmt], visit: &mut dyn FnMut(&'a Expr, &'a Expr)) {
    for stmt in body {
        match stmt {
            Stmt::Assign(assign) => {
                let targets = assign.targets.iter().filter(|t| t.is_attribute_expr());
                targets.for_each(|target| visit(target, &assign.value));
            }
            Stmt::AnnAssign(assign) if assign.target.is_attribute_expr() => {
                if let Some(value) = &assign.value {
                    visit(&assign.target, value);
                }
            }
            Stmt::With(with) => assigned_attributes(&with.body, visit),
            Stmt::Try(attempt) => {
                for suite in [&attempt.body, &attempt.orelse, &attempt.finalbody] {
                    assigned_attributes(suite, visit);
                }
            }
            _ => {}
        }
    }
}
