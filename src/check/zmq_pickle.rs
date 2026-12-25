//! `zmq-pickle-receive`: `recv_pyobj()` on a socket that other hosts can reach.
use crate::check::evidence::EvidenceStep;
use crate::check::source::Sources;
use crate::check::syntax::{Program, ancestors, expressions, for_each_stmt, subexpressions};
use crate::check::{CheckSeverity, Finding};
use crate::graph::ProgramIndex;
use crate::model::EdgeConfidence;
use ruff_python_ast::{Expr, ExprCall, FStringPartRef, Operator, Stmt};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

pub(super) fn check(
    index: &ProgramIndex,
    severity: CheckSeverity,
) -> (Vec<Finding>, BTreeMap<String, String>) {
    let imports_zmq: BTreeSet<&str> = index
        .shards
        .iter()
        .filter(|shard| {
            let mut targets = shard.imports.iter().map(|import| &import.target_module);
            targets.any(|target| target == "zmq" || target.starts_with("zmq."))
        })
        .map(|shard| shard.file.as_str())
        .collect();
    if imports_zmq.is_empty() {
        return Default::default();
    }
    let mut sources = Sources::load(index, |text| {
        text.contains("recv_pyobj") || text.contains("tcp://")
    });
    // Load the modules between a receiver and the class that opens its socket.
    loop {
        let mut files: BTreeSet<&str> = sources.modules.iter().map(|m| m.file.as_str()).collect();
        let loaded = files.len();
        files.extend(modules_of_bases(index, &sources));
        if files.len() == loaded {
            break;
        }
        let next = Sources::load_files(index, |file| files.contains(file), |_| true);
        let is_larger = next.modules.len() > loaded;
        let unavailable = std::mem::replace(&mut sources, next).unavailable;
        sources.unavailable.extend(unavailable);
        if !is_larger {
            break;
        }
    }
    let program = Program::new(index, &sources);
    let mut receives = Vec::new();
    // Network addresses with their scopes, by file.
    let mut networked = BTreeMap::new();
    for module in &sources.modules {
        let mut uses = Uses::default();
        uses.scope(&module.body, &module.name, None);
        receives.extend(uses.receives.into_iter().map(|receive| (module, receive)));
        if imports_zmq.contains(module.file.as_str()) && !uses.addresses.is_empty() {
            networked.insert(module.file.as_str(), (module, uses.addresses));
        }
    }

    let mut findings = Vec::new();
    for (module, (scope, class, call)) in receives {
        // The socket may be opened by a base class in another module.
        let bases = class.iter().flat_map(|class| program.ancestors(class));
        let bases = bases.flat_map(|class| ancestors(index, &class));
        let bases = bases.filter_map(|base| index.entity_by_qname.get(&base));
        let files: BTreeSet<&str> = std::iter::once(module.file.as_str())
            .chain(bases.map(|&id| index.entities[id].file.as_str()))
            .collect();
        let addresses: Vec<_> = files
            .iter()
            .filter_map(|name| networked.get(name))
            .flat_map(|(module, addresses)| addresses.iter().map(move |a| (*module, a)))
            .collect();
        if addresses.is_empty() {
            continue;
        }
        let (line, column) = module.position(call);
        let opened: BTreeSet<_> = addresses.iter().map(|(_, (scope, _))| scope).collect();
        let mut entities = vec![scope.clone()];
        entities.extend(class);
        entities.extend(opened.into_iter().cloned());
        let mut finding = Finding::new(
            "zmq-pickle-receive",
            "network_unpickle",
            severity,
            &module.file,
            line,
            column,
            &scope,
            entities,
            format!(
                "'{scope}' calls recv_pyobj() on a TCP socket; unpickling a message runs code chosen by its sender"
            ),
            None,
        );
        // A patch that changes an address is relevant wherever the address is.
        finding.evidence = addresses
            .iter()
            .map(|(module, (opener, address))| {
                let (line, column) = module.position(*address);
                EvidenceStep {
                    caller: opener.clone(),
                    callee: scope.clone(),
                    file: module.file.clone(),
                    line,
                    column,
                    confidence: EdgeConfidence::Plausible,
                }
            })
            .collect();
        findings.push(finding);
    }
    (findings, sources.unavailable)
}

/// Files of the modules that define or re-export a base class of a receiver.
fn modules_of_bases<'i>(index: &'i ProgramIndex, sources: &Sources) -> BTreeSet<&'i str> {
    let program = Program::new(index, sources);
    let mut found = BTreeSet::new();
    for module in &sources.modules {
        let mut uses = Uses::default();
        uses.scope(&module.body, &module.name, None);
        let classes = uses
            .receives
            .iter()
            .filter_map(|(_, class, _)| class.as_ref());
        for base in classes.flat_map(|class| program.ancestors(class)) {
            let mut name = base.as_str();
            while let Some((module, _)) = name.rsplit_once('.') {
                let shard = index
                    .shards
                    .iter()
                    .find(|shard| shard.module_name == module);
                if let Some(shard) = shard {
                    found.insert(shard.file.as_str());
                    break;
                }
                name = module;
            }
        }
    }
    found
}

#[derive(Default)]
struct Uses<'a> {
    /// `recv_pyobj()` calls with their enclosing scope and class.
    receives: Vec<(String, Option<String>, &'a ExprCall)>,
    /// Network addresses with their enclosing scope.
    addresses: Vec<(String, &'a Expr)>,
}

impl<'a> Uses<'a> {
    fn scope(&mut self, body: &'a [Stmt], scope: &str, class: Option<&str>) {
        for expr in expressions(body) {
            self.expression(expr, scope, class);
        }
        for_each_stmt(body, &mut |stmt| match stmt {
            Stmt::FunctionDef(def) => {
                let scope = format!("{scope}.{}", def.name);
                let decorators = def.decorator_list.iter().map(|d| &d.expression);
                let defaults = def.parameters.iter().filter_map(|p| p.default());
                for expr in decorators.chain(defaults).flat_map(subexpressions) {
                    self.expression(expr, &scope, class);
                }
                self.scope(&def.body, &scope, class);
            }
            Stmt::ClassDef(def) => {
                let name = format!("{scope}.{}", def.name);
                let decorators = def.decorator_list.iter().map(|d| &d.expression);
                let keywords = def.keywords().iter().map(|keyword| &keyword.value);
                let header = decorators.chain(def.bases()).chain(keywords);
                for expr in header.flat_map(subexpressions) {
                    self.expression(expr, &name, Some(&name));
                }
                self.scope(&def.body, &name, Some(&name));
            }
            _ => {}
        });
    }

    fn expression(&mut self, expr: &'a Expr, scope: &str, class: Option<&str>) {
        if let Expr::Call(call) = expr
            && matches!(&*call.func, Expr::Attribute(a) if a.attr.as_str() == "recv_pyobj")
        {
            let class = class.map(str::to_string);
            self.receives.push((scope.to_string(), class, call));
        }
        if is_network_address(expr) {
            self.addresses.push((scope.to_string(), expr));
        }
    }
}

/// The text of a string expression up to its first value. `{` stands for the value, as
/// it can continue the name of a host.
fn prefix(expr: &Expr) -> String {
    match expr {
        Expr::StringLiteral(text) => text.value.to_str().to_string(),
        Expr::BytesLiteral(text) => {
            let bytes: Vec<u8> = text.value.bytes().collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        Expr::FString(text) => {
            let mut found = String::new();
            for part in &text.value {
                let elements = match part {
                    FStringPartRef::Literal(literal) => {
                        found.push_str(literal);
                        continue;
                    }
                    FStringPartRef::FString(text) => &text.elements,
                };
                for element in elements {
                    let Some(literal) = element.as_literal() else {
                        return found + "{";
                    };
                    found.push_str(&literal.value);
                }
            }
            found
        }
        Expr::BinOp(sum) if sum.op == Operator::Add => {
            let left = prefix(&sum.left);
            match left.ends_with('{') {
                true => left,
                false => left + &prefix(&sum.right),
            }
        }
        _ => "{".to_string(),
    }
}

/// Whether `expr` is a string that starts as a TCP address other than a loopback one.
fn is_network_address(expr: &Expr) -> bool {
    let start = prefix(expr);
    let Some(address) = start.strip_prefix("tcp://") else {
        return false;
    };
    // `tcp://source:port;destination:port`
    let address = address.rsplit(';').next().unwrap_or(address);
    // `tcp://:::5555` is port 5555 on all IPv6 interfaces.
    let ipv6 = address.rsplit_once(':').map(|(host, _)| host);
    let ipv6 = ipv6.filter(|host| host.parse::<Ipv6Addr>().is_ok());
    let host = ipv6.or_else(|| match address.strip_prefix('[') {
        Some(address) => address.split(']').next(),
        None => address.split([':', '/']).next(),
    });
    let host = host.unwrap_or_default();
    // `"tcp://"` alone may be a test of the transport.
    if host.is_empty() {
        return false;
    }
    let ip = host.parse().map(|ip: IpAddr| ip.to_canonical());
    !ip.is_ok_and(|ip| ip.is_loopback()) && !host.eq_ignore_ascii_case("localhost")
}
