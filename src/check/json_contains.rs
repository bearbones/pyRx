//! `json-column-contains`: a containment query on a column type that only compares text.
use super::source::Sources;
use super::syntax::{Class, Program, Scope, argument, assignments, expressions};
use super::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EntityKind;
use ruff_python_ast::{Expr, ExprAttribute, ExprCall, Stmt};
use std::collections::BTreeMap;

const CHECK: &str = "json-column-contains";

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let uses = |name: &str| {
        let targets = |shard: &crate::model::ModuleShard| {
            let mut targets = shard.imports.iter().map(|import| &import.target_module);
            targets.any(|target| target.split('.').next() == Some(name))
        };
        index.shards.iter().any(targets)
    };
    if !PACKAGES.iter().any(|package| uses(package)) && !uses("flask_sqlalchemy") {
        return Default::default();
    }
    let sources = Sources::load(index, |_| true);
    let program = Program::new(index, &sources);
    let mut findings = Vec::new();
    let scopes = program
        .scopes()
        .map(|scope| (scope, scope.name(), scope.body()));
    // Class bodies are not scopes of their own.
    let classes = program.classes.iter().map(|(name, class)| {
        let scope = Scope {
            module: class.module,
            function: None,
        };
        (scope, name.clone(), &*class.def.body)
    });
    for (scope, name, body) in scopes.chain(classes) {
        for expr in expressions(body) {
            let Some((call, column)) = containment(expr) else {
                continue;
            };
            let on_self = matches!(&*column.value, Expr::Name(name)
                if matches!(name.id.as_str(), "self" | "cls"));
            let class = match on_self {
                true => scope.function.and_then(|function| function.class.clone()),
                false => program.resolve(scope, &column.value),
            };
            let Some(class) = class else { continue };
            let Some(owner) = json_column_owner(&program, &class, &column.attr) else {
                continue;
            };
            let (line, col) = scope.module.position(call);
            findings.push(Finding::new(
                CHECK,
                "text_match",
                severity,
                &scope.module.file,
                line,
                col,
                &name,
                vec![
                    name.clone(),
                    class,
                    owner.clone(),
                    format!("{owner}.{}", column.attr),
                ],
                format!(
                    "'{name}' tests '{owner}.{}' for a contained value, but the column type is JSON; only JSONB supports that, and contains() compares the text here",
                    column.attr
                ),
                None,
            ));
        }
    }
    (findings, sources.unavailable)
}

/// Packages that export the SQLAlchemy column types.
const PACKAGES: [&str; 2] = ["sqlalchemy", "sqlmodel"];

/// The call and column of `Class.column.contains({...})`. Only a dict or list shows
/// that the caller means containment; a string may be a deliberate text search.
fn containment(expr: &Expr) -> Option<(&ExprCall, &ExprAttribute)> {
    let call = expr.as_call_expr()?;
    let method = call.func.as_attribute_expr()?;
    let argument = argument(call, 0, "other")?;
    let is_document = matches!(
        argument,
        Expr::Dict(_) | Expr::List(_) | Expr::DictComp(_) | Expr::ListComp(_)
    );
    let column = method.value.as_attribute_expr()?;
    (method.attr.as_str() == "contains" && is_document).then_some((call, column))
}

/// The class that declares `column` for `class`, if it is JSON. Declarations in several
/// bases must agree, as the index does not keep Python's exact lookup order of the bases.
fn json_column_owner(program: &Program, class: &str, column: &str) -> Option<String> {
    let mut owners = program.ancestors(class);
    let is_method =
        |stmt: &Stmt| matches!(stmt, Stmt::FunctionDef(def) if def.name.as_str() == column);
    owners.retain(|owner| {
        program.classes.get(owner).is_some_and(|class| {
            let assigned = assignments(&class.def.body);
            assigned.iter().any(|(name, _)| *name == column) || class.def.body.iter().any(is_method)
        })
    });
    if owners.first().is_some_and(|owner| owner == class) {
        owners.truncate(1);
    }
    let is_json = owners.iter().all(|owner| {
        let Class { def, module } = &program.classes[owner];
        let scope = Scope {
            module,
            function: None,
        };
        let id = program.index.entity_by_qname.get(owner);
        let is_class = id.is_some_and(|&id| program.index.entities[id].kind == EntityKind::Class);
        let declared = assignments(&def.body).into_iter();
        let mut declared = declared.filter(|(name, _)| *name == column);
        // The type of a `declared_attr` method is not followed.
        let is_method = def.body.iter().any(is_method);
        is_class && !is_method && declared.all(|(_, value)| is_json_column(program, scope, value))
    });
    owners.into_iter().next().filter(|_| is_json)
}

/// Whether `value` is `Column(JSON)` or an equivalent declaration.
fn is_json_column(program: &Program, scope: Scope, value: &Expr) -> bool {
    let Expr::Call(call) = value else {
        return false;
    };
    // The type or constructor that `expr` names, if SQLAlchemy exports it.
    let exported = |expr: &Expr| {
        if let Expr::Attribute(attribute) = expr
            && is_flask_sqlalchemy(program, scope, &attribute.value)
        {
            return Some(attribute.attr.to_string());
        }
        let name = program.resolve(scope, expr)?;
        let (package, _) = name.split_once('.')?;
        let (_, last) = name.rsplit_once('.')?;
        PACKAGES.contains(&package).then(|| last.to_string())
    };
    let keyword = |name| call.arguments.find_keyword(name).map(|k| &k.value);
    let is_json = |ty: &Expr| {
        let ty = match ty {
            Expr::Call(call) => &call.func,
            ty => ty,
        };
        exported(ty).is_some_and(|name| name == "JSON")
    };
    match exported(&call.func).as_deref() {
        Some("Column" | "mapped_column") => {
            let positional = call.arguments.args.iter().take(2);
            positional.chain(keyword("type_")).any(is_json)
        }
        Some("Field") => {
            keyword("sa_type").is_some_and(is_json)
                || keyword("sa_column").is_some_and(|c| is_json_column(program, scope, c))
        }
        _ => false,
    }
}

/// Whether `expr` names an object such as `db = SQLAlchemy()` of Flask-SQLAlchemy, whose
/// attributes include the exports of SQLAlchemy.
fn is_flask_sqlalchemy(program: &Program, scope: Scope, expr: &Expr) -> bool {
    let object = program.resolve(scope, expr);
    let values = object.and_then(|name| program.constant(&name));
    values.into_iter().flatten().any(|(value, module)| {
        let Expr::Call(call) = value else {
            return false;
        };
        let scope = Scope {
            module,
            function: None,
        };
        let class = program.resolve(scope, &call.func);
        let classes = class.map(|class| program.ancestors(&class));
        let mut classes = classes.into_iter().flatten();
        classes.any(|class| class.starts_with("flask_sqlalchemy."))
    })
}
