//! Names and definitions of the whole project, resolved on its syntax trees.
use super::source::{Module, Sources, suites};
use crate::graph::ProgramIndex;
use crate::names::Bindings;
use crate::workspace::resolve_relative_import;
use ruff_python_ast::visitor::source_order::{self, SourceOrderVisitor};
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{
    AnyNodeRef, ExceptHandler, Expr, ExprCall, ExprName, Stmt, StmtClassDef, StmtFunctionDef,
};
use ruff_text_size::Ranged;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

/// A module body or function body in which names are looked up.
#[derive(Clone, Copy)]
pub(super) struct Scope<'a> {
    pub module: &'a Module,
    pub function: Option<&'a Function<'a>>,
}

impl<'a> Scope<'a> {
    pub fn body(&self) -> &'a [Stmt] {
        match self.function {
            Some(function) => &function.def.body,
            None => &self.module.body,
        }
    }

    pub fn name(&self) -> String {
        match self.function {
            Some(function) => function.qname.clone(),
            None => format!("{}.<module>", self.module.name),
        }
    }
}

pub(super) struct Function<'a> {
    pub qname: String,
    /// Qualified name of the class whose body defines this method.
    pub class: Option<String>,
    /// Qualified name of the function whose body defines this closure.
    pub parent: Option<String>,
    pub def: &'a StmtFunctionDef,
    pub module: &'a Module,
    /// Values assigned to each local name. A name that is bound without a single
    /// value (loop target, unpacking, `with ... as`, parameter) has no entries.
    locals: BTreeMap<&'a str, Vec<&'a Expr>>,
    imports: Imports,
}

impl<'a> Function<'a> {
    /// Scope of the function body.
    pub fn scope(&'a self) -> Scope<'a> {
        Scope {
            module: self.module,
            function: Some(self),
        }
    }

    /// Scope in which the `def` statement runs, not counting a class body.
    pub fn enclosing(&self, program: &'a Program<'a>) -> Scope<'a> {
        Scope {
            module: self.module,
            function: self.parent.as_ref().and_then(|p| program.functions.get(p)),
        }
    }

    /// The argument expression that a call passes for each named parameter.
    pub fn bind<'e>(&self, call: &'e ExprCall) -> Vec<(&'a str, &'e Expr)> {
        self.bind_from(call, 0)
    }

    /// Like `bind`, for a call that passes this function's arguments after `skipped`
    /// positional arguments of its own: `submit(function, argument)`.
    pub fn bind_from<'e>(&self, call: &'e ExprCall, skipped: usize) -> Vec<(&'a str, &'e Expr)> {
        let is_static = self.def.decorator_list.iter().any(|decorator| {
            matches!(&decorator.expression, Expr::Name(name) if name.id.as_str() == "staticmethod")
        });
        let receiver = usize::from(self.class.is_some() && !is_static);
        let def = self.def;
        let params = &def.parameters;
        let positional = params.posonlyargs.iter().chain(&params.args).skip(receiver);
        let args = call.arguments.args.iter().skip(skipped);
        let mut bound: Vec<_> = positional
            .map(|param| param.parameter.name.as_str())
            .zip(args.take_while(|arg| !arg.is_starred_expr()))
            .collect();
        for param in params.iter_non_variadic_params() {
            let name = param.parameter.name.as_str();
            bound.extend(keyword(call, name).map(|value| (name, value)));
        }
        bound
    }

    /// Whether `name` is a parameter or local variable of this function.
    pub fn binds(&self, name: &str) -> bool {
        self.locals.contains_key(name)
    }
}

pub(super) struct Class<'a> {
    pub def: &'a StmtClassDef,
    pub module: &'a Module,
}

/// Definitions and names of the whole project, by qualified name.
pub(super) struct Program<'a> {
    pub index: &'a ProgramIndex,
    modules: &'a [Module],
    /// The first definition of each function, as in the index.
    pub functions: BTreeMap<String, Function<'a>>,
    /// Functions with more than one definition.
    pub redefined: BTreeSet<String>,
    /// Import bindings at module level, by module name.
    imports: BTreeMap<&'a str, Imports>,
    /// Module-level names bound in more than one way, such as a function that is later
    /// replaced by an assignment. They do not resolve.
    ambiguous: BTreeSet<String>,
    /// Class bodies, by qualified name. The first definition is kept.
    pub classes: BTreeMap<String, Class<'a>>,
    /// Names defined by `def` or `class` at module level.
    definitions: BTreeSet<String>,
    /// Module-level assignments.
    constants: BTreeMap<String, Vec<(&'a Expr, &'a Module)>>,
    /// The classes that Python searches for the attributes of each class.
    orders: OnceCell<BTreeMap<String, Vec<String>>>,
}

impl<'a> Program<'a> {
    pub fn new(index: &'a ProgramIndex, sources: &'a Sources) -> Self {
        let mut program = Self {
            index,
            modules: &sources.modules,
            functions: BTreeMap::new(),
            redefined: BTreeSet::new(),
            imports: BTreeMap::new(),
            classes: BTreeMap::new(),
            ambiguous: BTreeSet::new(),
            definitions: BTreeSet::new(),
            constants: BTreeMap::new(),
            orders: OnceCell::new(),
        };
        for module in &sources.modules {
            let (imports, conflicting) = imports(module, &module.body);
            let qualified = |name: &str| format!("{}.{name}", module.name);
            program
                .ambiguous
                .extend(conflicting.iter().map(|name| qualified(name)));
            program.imports.insert(&module.name, imports);
            program.define(module, &module.body, &module.name, None, None);
            for (name, value) in assignments(&module.body) {
                program
                    .constants
                    .entry(format!("{}.{name}", module.name))
                    .or_default()
                    .push((value, module));
            }
        }
        // A `None` placeholder for a missing import is not another definition.
        let replaced = program.constants.iter().filter(|(name, values)| {
            values
                .iter()
                .any(|(value, _)| !value.is_none_literal_expr())
                && (program.definitions.contains(*name) || program.is_imported(name))
        });
        let replaced: Vec<_> = replaced.map(|(name, _)| name.clone()).collect();
        let both = program.definitions.iter();
        let both = both.filter(|name| program.is_imported(name)).cloned();
        let both: Vec<_> = both.collect();
        program.ambiguous.extend(replaced.into_iter().chain(both));
        program
    }

    fn define(
        &mut self,
        module: &'a Module,
        body: &'a [Stmt],
        prefix: &str,
        class: Option<&str>,
        parent: Option<&str>,
    ) {
        for_each_stmt(body, &mut |stmt| match stmt {
            Stmt::FunctionDef(def) => {
                let qname = format!("{prefix}.{}", def.name.id);
                self.define(module, &def.body, &qname, None, Some(&qname));
                if class.is_none() && parent.is_none() {
                    self.definitions.insert(qname.clone());
                }
                let (locals, globals) = local_bindings(def);
                for (name, value) in globals {
                    self.constants
                        .entry(format!("{}.{name}", module.name))
                        .or_default()
                        .push((value, module));
                }
                if self.functions.contains_key(&qname) {
                    self.redefined.insert(qname);
                    return;
                }
                self.functions.insert(
                    qname.clone(),
                    Function {
                        qname,
                        class: class.map(str::to_string),
                        parent: parent.map(str::to_string),
                        def,
                        module,
                        locals,
                        imports: imports(module, &def.body).0,
                    },
                );
            }
            Stmt::ClassDef(def) => {
                let qname = format!("{prefix}.{}", def.name.id);
                self.define(module, &def.body, &qname, Some(&qname), parent);
                if class.is_none() && parent.is_none() {
                    self.definitions.insert(qname.clone());
                }
                self.classes.entry(qname).or_insert(Class { def, module });
            }
            _ => {}
        });
    }

    /// A class and its transitive bases, project and external, in the order in which Python
    /// looks for their attributes. Unlike the free function, it also names bases written as
    /// `package.module.Class`.
    pub fn ancestors(&'a self, class: &str) -> Vec<String> {
        let orders = self.orders.get_or_init(|| {
            let bases = self.classes.keys();
            resolution_orders(&bases.map(|name| (name.clone(), self.bases(name))).collect())
        });
        let order = orders.get(class).cloned();
        order.unwrap_or_else(|| vec![class.to_string()])
    }

    fn bases(&'a self, class: &str) -> Vec<String> {
        let Some(Class { def, module }) = self.classes.get(class) else {
            return Vec::new();
        };
        let scope = Scope {
            module,
            function: None,
        };
        let mut found = Vec::new();
        for base in def.bases() {
            // `Base[Parameter]`
            let base = match base {
                Expr::Subscript(item) => &item.value,
                other => other,
            };
            let base = self.resolve(scope, base);
            found.extend(base.filter(|base| !found.contains(base)));
        }
        found
    }

    /// Values returned by a function, `None` for a bare `return`.
    pub fn returned(&self, function: &Function<'a>) -> Vec<Option<&'a Expr>> {
        let mut found = Vec::new();
        for_each_stmt(&function.def.body, &mut |stmt| {
            if let Stmt::Return(ret) = stmt {
                found.push(ret.value.as_deref());
            }
        });
        found
    }

    /// Values that `name` may have where it is read. Assignments later in a loop are left
    /// out.
    pub fn reaching(&'a self, scope: Scope<'a>, name: &ExprName) -> Vec<&'a Expr> {
        let Some((values, at)) = self.local_values(scope, name.id.as_str()) else {
            return Vec::new();
        };
        let is_own = at.function.map(|f| &f.qname) == scope.function.map(|f| &f.qname);
        let replaced = scope.function.and_then(|at| last_overwrite(at, name));
        let reaches = |value: &&&Expr| {
            value.end() <= name.start() && replaced.is_none_or(|stmt| value.start() >= stmt.start())
        };
        let values = values.iter().filter(|value| !is_own || reaches(value));
        values.copied().collect()
    }

    /// Every module body and function body.
    pub fn scopes(&'a self) -> impl Iterator<Item = Scope<'a>> {
        let modules = self.modules.iter().map(|module| Scope {
            module,
            function: None,
        });
        modules.chain(self.functions.values().map(Function::scope))
    }

    /// The project function or method that a call runs, if it can be named.
    pub fn callee(&'a self, scope: Scope<'a>, call: &ExprCall) -> Option<&'a Function<'a>> {
        self.function(scope, &call.func)
    }

    /// The project function, or method of `self`, that an expression names.
    pub fn function(&'a self, scope: Scope<'a>, expr: &Expr) -> Option<&'a Function<'a>> {
        if let Expr::Attribute(method) = expr {
            let on_self = matches!(&*method.value, Expr::Name(object)
                if matches!(object.id.as_str(), "self" | "cls"));
            if on_self {
                let class = scope.function?.class.as_ref()?;
                return ancestors(self.index, class)
                    .iter()
                    .find_map(|class| self.functions.get(&format!("{class}.{}", method.attr)));
            }
        }
        self.functions.get(&self.resolve(scope, expr)?)
    }

    /// The project function that a call runs, with its arguments. A call may also hand the
    /// function to a thread: `await asyncio.to_thread(function, argument)`.
    pub fn run_by(
        &'a self,
        scope: Scope<'a>,
        call: &'a ExprCall,
    ) -> Option<(&'a Function<'a>, Vec<(&'a str, &'a Expr)>)> {
        if let Some(callee) = self.callee(scope, call) {
            return Some((callee, callee.bind(call)));
        }
        let (function, given) = self.handed_to_thread(scope, call)?;
        let callee = self.function(scope, function)?;
        Some((callee, callee.bind_from(call, given)))
    }

    /// The function that a call hands to a thread, and the position of its first argument.
    pub fn handed_to_thread(
        &'a self,
        scope: Scope<'a>,
        call: &'a ExprCall,
    ) -> Option<(&'a Expr, usize)> {
        let position = match self.resolve(scope, &call.func).as_deref() {
            Some(
                "asyncio.to_thread"
                | "anyio.to_thread.run_sync"
                | "starlette.concurrency.run_in_threadpool"
                | "fastapi.concurrency.run_in_threadpool",
            ) => 0,
            _ => match &*call.func {
                Expr::Attribute(method) if method.attr.as_str() == "submit" => 0,
                Expr::Attribute(method) if method.attr.as_str() == "run_in_executor" => 1,
                _ => return None,
            },
        };
        Some((call.arguments.args.get(position)?, position + 1))
    }

    /// Values bound to `name` in the function scopes visible from `scope`.
    /// `Some(empty)` means the name is a parameter or is bound in a way that has no
    /// single value; `None` means the lookup continues at module level.
    pub fn local_values(
        &'a self,
        scope: Scope<'a>,
        name: &str,
    ) -> Option<(&'a [&'a Expr], Scope<'a>)> {
        let mut function = scope.function;
        while let Some(current) = function {
            let here = Scope {
                module: current.module,
                function: Some(current),
            };
            if let Some(values) = current.locals.get(name) {
                return Some((values, here));
            }
            function = current.parent.as_ref().and_then(|p| self.functions.get(p));
        }
        None
    }

    /// Dotted name of `expr` with imports and re-exports followed. A name bound in an
    /// enclosing function resolves only if its one binding is an import or a nested
    /// function.
    pub fn resolve(&'a self, scope: Scope<'a>, expr: &Expr) -> Option<String> {
        match expr {
            Expr::Name(name) => {
                let id = name.id.as_str();
                let mut function = scope.function;
                while let Some(current) = function {
                    if current.binds(id) {
                        let nested = format!("{}.{id}", current.qname);
                        let is_function = current.locals[id].is_empty()
                            && self.functions.contains_key(&nested)
                            && !self.redefined.contains(&nested)
                            && !current.imports.contains_key(id);
                        return is_function.then_some(nested);
                    }
                    if let Some(target) = current.imports.get(id) {
                        return Some(self.canonical(target));
                    }
                    function = current.parent.as_ref().and_then(|p| self.functions.get(p));
                }
                let own = format!("{}.{id}", scope.module.name);
                if !self.is_bound(&own) {
                    return Some(id.to_string());
                }
                (!self.ambiguous.contains(&own)).then(|| self.canonical(&own))
            }
            Expr::Attribute(attr) => {
                let base = self.resolve(scope, &attr.value)?;
                Some(self.canonical(&format!("{base}.{}", attr.attr.id)))
            }
            _ => None,
        }
    }

    fn is_imported(&self, name: &str) -> bool {
        let Some((module, id)) = name.rsplit_once('.') else {
            return false;
        };
        let names = self.imports.get(module);
        names.is_some_and(|names| names.contains_key(id))
    }

    /// Whether a module-level name is defined, imported or assigned. Other bare
    /// names are built in.
    fn is_bound(&self, name: &str) -> bool {
        let Some((module, id)) = name.rsplit_once('.') else {
            return true;
        };
        self.definitions.contains(name)
            || self.constants.contains_key(name)
            || self
                .imports
                .get(module)
                .is_none_or(|names| names.contains_key(id))
    }

    /// Whether a function or class of this name is defined twice or bound to something
    /// else as well.
    pub fn is_replaced(&self, name: &str) -> bool {
        self.ambiguous.contains(name) || self.redefined.contains(name)
    }

    /// Values assigned to a module-level name, with the module of each assignment.
    /// `None` if the name also has a definition.
    pub fn constant(&self, name: &str) -> Option<&[(&'a Expr, &'a Module)]> {
        if self.definitions.contains(name) {
            return None;
        }
        self.constants.get(name).map(Vec::as_slice)
    }

    /// Whether `name` starts with the name of an analyzed module.
    pub fn is_project_name(&self, name: &str) -> bool {
        let dots = name.match_indices('.').map(|(at, _)| at);
        dots.chain([name.len()])
            .any(|end| self.imports.contains_key(&name[..end]))
    }

    /// Follow `from x import y` re-exports to the defining module.
    pub fn canonical(&self, name: &str) -> String {
        let mut current = name.to_string();
        let mut seen = BTreeSet::new();
        while !self.index.entity_by_qname.contains_key(&current) && seen.insert(current.clone()) {
            let Some((module, symbol)) = current.rsplit_once('.') else {
                break;
            };
            if self.ambiguous.contains(&current) || self.definitions.contains(&current) {
                break;
            }
            match self.imports.get(module).and_then(|names| names.get(symbol)) {
                Some(target) => current = target.clone(),
                None => break,
            }
        }
        current
    }
}

/// Dotted import target by the name it is bound to.
type Imports = BTreeMap<String, String>;

/// Import bindings made by the statements of one scope, and the names that are bound
/// to more than one target.
fn imports(module: &Module, body: &[Stmt]) -> (Imports, BTreeSet<String>) {
    let mut found = Imports::new();
    let mut conflicting = BTreeSet::new();
    let mut bind = |name: &str, target: String| {
        let previous = found.insert(name.to_string(), target.clone());
        if previous.is_some_and(|previous| previous != target) {
            conflicting.insert(name.to_string());
        }
    };
    for_each_stmt(body, &mut |stmt| match stmt {
        Stmt::Import(import) => {
            for alias in &import.names {
                let target = alias.name.as_str();
                // `import a.b` binds `a`, and `import a.b as c` binds the submodule.
                let (name, target) = match &alias.asname {
                    Some(name) => (name.as_str(), target),
                    None => {
                        let top = target.split('.').next().unwrap_or(target);
                        (top, top)
                    }
                };
                bind(name, target.to_string());
            }
        }
        Stmt::ImportFrom(import) => {
            let is_package_init =
                module.file == "__init__.py" || module.file.ends_with("/__init__.py");
            let suffix = import.module.as_ref().map(|name| name.as_str());
            let from = if import.level > 0 {
                resolve_relative_import(&module.name, is_package_init, import.level, suffix)
            } else {
                suffix.unwrap_or_default().to_string()
            };
            for alias in &import.names {
                let symbol = alias.name.as_str();
                let name = alias.asname.as_ref().map_or(symbol, |name| name.as_str());
                let target = if from.is_empty() {
                    symbol.to_string()
                } else {
                    format!("{from}.{symbol}")
                };
                bind(name, target);
            }
        }
        _ => {}
    });
    (found, conflicting)
}

/// Visit statements of one scope in source order, without entering nested
/// functions or classes. The definitions themselves are visited.
pub(super) fn for_each_stmt<'a>(body: &'a [Stmt], visit: &mut dyn FnMut(&'a Stmt)) {
    for stmt in body {
        visit(stmt);
        for nested in suites(stmt) {
            for_each_stmt(nested, visit);
        }
    }
}

/// The last statement that always runs before `name` is read and replaces its value. Only
/// direct assignments in the body of the function are considered.
pub(super) fn last_overwrite<'a>(function: &Function<'a>, name: &ExprName) -> Option<&'a Stmt> {
    function.def.body.iter().rfind(|stmt| {
        let target = match stmt {
            Stmt::Assign(assign) => assign.targets.first(),
            Stmt::AnnAssign(assign) if assign.value.is_some() => Some(&*assign.target),
            _ => None,
        };
        stmt.end() <= name.start()
            && matches!(target, Some(Expr::Name(target)) if target.id == name.id)
    })
}

/// `name = value` bindings of one scope, including annotated and walrus forms.
pub(super) fn assignments(body: &[Stmt]) -> Vec<(&str, &Expr)> {
    let mut found = Vec::new();
    for_each_stmt(body, &mut |stmt| match stmt {
        Stmt::Assign(assign) => {
            for target in &assign.targets {
                if let Expr::Name(name) = target {
                    found.push((name.id.as_str(), &*assign.value));
                }
            }
        }
        Stmt::AnnAssign(assign) => {
            if let (Expr::Name(name), Some(value)) = (&*assign.target, &assign.value) {
                found.push((name.id.as_str(), &**value));
            }
        }
        _ => {}
    });
    for expr in expressions(body) {
        if let Expr::Named(named) = expr {
            if let Expr::Name(name) = &*named.target {
                found.push((name.id.as_str(), &*named.value));
            }
        }
    }
    found
}

type Assigned<'a> = Vec<(&'a str, &'a Expr)>;

/// Local bindings of a function, and the values it assigns to `global` names.
fn local_bindings(def: &StmtFunctionDef) -> (BTreeMap<&str, Vec<&Expr>>, Assigned<'_>) {
    let names = Bindings::of(&def.body);
    let params = def.parameters.iter().map(|param| param.name().as_str());
    let mut locals: BTreeMap<&str, Vec<&Expr>> = params
        .chain(names.assigned)
        .map(|name| (name, Vec::new()))
        .collect();
    let mut globals = Vec::new();
    for (name, value) in assignments(&def.body) {
        if names.globals.contains(name) {
            globals.push((name, value));
        } else {
            locals.entry(name).or_default().push(value);
        }
    }
    locals.retain(|name, _| !names.globals.contains(name) && !names.nonlocals.contains(name));
    (locals, globals)
}

/// Every call evaluated by the statements of one scope, in source order.
pub(super) fn calls<'a>(scope: Scope<'a>) -> Vec<&'a ExprCall> {
    let mut calls: Vec<_> = expressions(scope.body())
        .into_iter()
        .filter_map(Expr::as_call_expr)
        .collect();
    calls.sort_by_key(|call| call.start());
    calls
}

/// Collects expressions without entering nested functions or classes.
struct Collect<'a>(Vec<&'a Expr>);
impl<'a> Visitor<'a> for Collect<'a> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if !matches!(stmt, Stmt::FunctionDef(_) | Stmt::ClassDef(_)) {
            walk_stmt(self, stmt);
        }
    }
    fn visit_expr(&mut self, expr: &'a Expr) {
        self.0.push(expr);
        walk_expr(self, expr);
    }
}

/// Every expression evaluated by the statements of one scope, outermost first.
/// Lambda bodies are included; nested functions and classes are not.
pub(super) fn expressions(body: &[Stmt]) -> Vec<&Expr> {
    let mut collect = Collect(Vec::new());
    for stmt in body {
        collect.visit_stmt(stmt);
    }
    collect.0
}

/// `expr` and every expression inside it, outermost first.
pub(super) fn subexpressions(expr: &Expr) -> Vec<&Expr> {
    let mut collect = Collect(Vec::new());
    collect.visit_expr(expr);
    collect.0
}

/// Whether `name` is read or written anywhere below `node`, nested scopes included.
pub(super) fn mentions<'a>(node: impl Into<AnyNodeRef<'a>>, name: &str) -> bool {
    struct Find<'n>(&'n str, bool);
    impl<'a> SourceOrderVisitor<'a> for Find<'_> {
        fn visit_expr(&mut self, expr: &'a Expr) {
            self.1 |= matches!(expr, Expr::Name(id) if id.id.as_str() == self.0);
            source_order::walk_expr(self, expr);
        }
    }
    // The visitor is shown the children of `node` only.
    let node = node.into();
    let is_name = matches!(node, AnyNodeRef::ExprName(id) if id.id.as_str() == name);
    let mut find = Find(name, is_name);
    node.visit_source_order(&mut find);
    find.1
}

/// Whether a function attribute such as `__name__` gives no way to run the function.
pub(super) fn is_metadata(attribute: &str) -> bool {
    attribute.starts_with("__")
        && !matches!(
            attribute,
            "__call__" | "__get__" | "__func__" | "__wrapped__"
        )
}

/// Uses of a callable name inside one function.
#[derive(Default)]
pub(super) struct CallableUses<'a> {
    pub calls: Vec<CallUse<'a>>,
    /// The name is also read in a way that may let something else call it.
    pub uses_otherwise: bool,
}

pub(super) struct CallUse<'a> {
    pub awaited: bool,
    /// `except` clauses of the `try` bodies around the call, innermost first.
    pub handlers: Vec<&'a [ExceptHandler]>,
}

/// Find every use of `name` in a function body and the handlers active at each call.
pub(super) fn calls_with_handlers<'a>(body: &'a [Stmt], name: &'a str) -> CallableUses<'a> {
    struct Find<'a> {
        name: &'a str,
        active: Vec<&'a [ExceptHandler]>,
        found: CallableUses<'a>,
    }
    impl<'a> Find<'a> {
        fn call(&mut self, call: &'a ExprCall, awaited: bool) -> bool {
            let Expr::Name(callee) = &*call.func else {
                return false;
            };
            if callee.id.as_str() != self.name {
                return false;
            }
            self.found.calls.push(CallUse {
                awaited,
                handlers: self.active.iter().rev().copied().collect(),
            });
            self.visit_arguments(&call.arguments);
            true
        }
    }
    impl<'a> Visitor<'a> for Find<'a> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            match stmt {
                Stmt::Try(s) => {
                    self.active.push(&s.handlers);
                    self.visit_body(&s.body);
                    self.active.pop();
                    for handler in &s.handlers {
                        self.visit_except_handler(handler);
                    }
                    self.visit_body(&s.orelse);
                    self.visit_body(&s.finalbody);
                }
                Stmt::FunctionDef(_) | Stmt::ClassDef(_) => {
                    // A nested definition may run the callable at any later time.
                    self.found.uses_otherwise |= mentions(stmt, self.name);
                }
                _ => walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, expr: &'a Expr) {
            match expr {
                Expr::Await(awaited) => {
                    if let Expr::Call(call) = &*awaited.value {
                        if self.call(call, true) {
                            return;
                        }
                    }
                    walk_expr(self, expr);
                }
                Expr::Call(call) if self.call(call, false) => {}
                // Only the first iterable is evaluated before the generator is returned.
                Expr::Generator(generator) => {
                    let outer = generator.generators.first().map(|first| &first.iter);
                    let inner = generator
                        .generators
                        .iter()
                        .skip(1)
                        .map(|clause| &clause.iter);
                    let tests = generator.generators.iter().flat_map(|clause| &clause.ifs);
                    let deferred = inner.chain(tests).chain([&*generator.elt]);
                    self.found.uses_otherwise |=
                        deferred.into_iter().any(|expr| mentions(expr, self.name));
                    if let Some(outer) = outer {
                        self.visit_expr(outer);
                    }
                }
                // Reading metadata such as `fn.__name__` does not run it.
                Expr::Attribute(attr) if attr.value.is_name_expr() && is_metadata(&attr.attr) => {}
                Expr::Name(read) if read.id.as_str() == self.name => {
                    self.found.uses_otherwise = true;
                }
                Expr::Lambda(_) => {
                    self.found.uses_otherwise |= mentions(expr, self.name);
                }
                _ => walk_expr(self, expr),
            }
        }
    }
    let mut find = Find {
        name,
        active: Vec::new(),
        found: CallableUses::default(),
    };
    find.visit_body(body);
    find.found
}

/// The order in which Python searches each class and its bases. If the bases of a class
/// contradict each other, the nearest ones come first.
fn resolution_orders(bases: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
    let mut orders: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for class in bases.keys() {
        let mut stack = vec![class];
        let mut open = BTreeSet::from([class]);
        while let Some(&class) = stack.last() {
            let direct = bases.get(class).map_or(&[][..], Vec::as_slice);
            let mut unknown = direct.iter().filter(|base| !orders.contains_key(*base));
            if let Some(base) = unknown.find(|base| !open.contains(base)) {
                stack.push(base);
                open.insert(base);
                continue;
            }
            if !orders.contains_key(class) {
                let order = linearize(class, direct, &orders);
                let order = order.unwrap_or_else(|| nearest_first(class, bases));
                orders.insert(class.clone(), order);
            }
            stack.pop();
        }
    }
    orders
}

/// The C3 linearization of a class, given those of its bases.
fn linearize(
    class: &str,
    direct: &[String],
    orders: &BTreeMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    let inherited = direct.iter().map(|base| orders.get(base));
    let mut pending: Vec<&[String]> = inherited
        .map(|order| order.map(Vec::as_slice))
        .collect::<Option<_>>()?;
    let mut order = vec![class.to_string()];
    if let [only] = &pending[..] {
        order.extend_from_slice(only);
        return Some(order);
    }
    pending.push(direct);
    loop {
        pending.retain(|list| !list.is_empty());
        if pending.is_empty() {
            return Some(order);
        }
        let mut heads = pending.iter().map(|list| &list[0]);
        let next = heads.find(|head| !pending.iter().any(|list| list[1..].contains(head)))?;
        for list in &mut pending {
            if list[0] == *next {
                *list = &list[1..];
            }
        }
        order.push(next.clone());
    }
}

fn nearest_first(class: &str, bases: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut found = vec![class.to_string()];
    let mut next = 0;
    while next < found.len() {
        for base in bases.get(&found[next]).into_iter().flatten() {
            if !found.contains(base) {
                found.push(base.clone());
            }
        }
        next += 1;
    }
    found
}

/// A class and its transitive bases, project and external, nearest first.
pub(super) fn ancestors(index: &ProgramIndex, class: &str) -> Vec<String> {
    let mut found = vec![class.to_string()];
    let mut next = 0;
    while next < found.len() {
        if let Some(&id) = index.entity_by_qname.get(&found[next]) {
            for base in &index.entities[id].bases {
                if !found.contains(base) {
                    found.push(base.clone());
                }
            }
        }
        next += 1;
    }
    found
}

/// Positional argument `position`, or the keyword argument `keyword`.
pub(super) fn argument<'a>(call: &'a ExprCall, position: usize, keyword: &str) -> Option<&'a Expr> {
    let args = &call.arguments.args;
    let positional = args
        .get(position)
        .filter(|_| !args[..=position].iter().any(Expr::is_starred_expr));
    positional.or_else(|| self::keyword(call, keyword))
}

pub(super) fn keyword<'a>(call: &'a ExprCall, name: &str) -> Option<&'a Expr> {
    let mut keywords = call.arguments.keywords.iter();
    keywords
        .find(|kw| kw.arg.as_ref().is_some_and(|arg| arg.as_str() == name))
        .map(|kw| &kw.value)
}

pub(super) fn string_literal(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::StringLiteral(literal) => Some(literal.value.to_str()),
        _ => None,
    }
}
