//! `awaitable-truth-test`: conditions on coroutines that were never awaited.
use pyrx::check::{ResolvedCheckConfig, run_checks};
use pyrx::workspace::SourceSelectionOptions;
use std::fs;

const POLICY: &str = "\
class Policy:
    async def allows(self, name):
        return name in self.names

    async def items(self):
        yield 1

    @classmethod
    async def open(cls, name):
        return True

    def plain(self, name):
        return name in self.names

async def lookup(name):
    return None

@run_in_loop
async def wrapped(name):
    return None
async def find(name):
    return None

find, first = print, find

class Twice:
    async def allows(self, name):
        return True

class Twice:
    def allows(self, name):
        return True

class Patched:
    async def ready(self):
        return True

Patched.ready = print

class Instance:
    def __init__(self):
        self.allows = print
";

const FACADE: &str = "\
from policy import lookup

lookup = run_in_loop(lookup)

class Sync:
    allows = print

class Policy:
    def allows(self, name):
        return True

class Rules:
    async def allows(self, name):
        return True

Rules = Policy
";

/// Lines of `app.py` reported when `body` is the body of a method of a `Policy` subclass.
fn reported(body: &str) -> Vec<u32> {
    let source = format!(
        "from policy import Policy, lookup, wrapped\n\n\nclass Site(Policy):\n    async def install(self, name, other=None):\n{}\n",
        body.lines()
            .map(|line| format!("        {line}\n"))
            .collect::<String>()
    );
    lines(&[("policy.py", POLICY), ("app.py", &source)])
}

fn lines(files: &[(&str, &str)]) -> Vec<u32> {
    let dir = tempfile::tempdir().unwrap();
    for (path, source) in files {
        fs::write(dir.path().join(path), source).unwrap();
    }
    let options = SourceSelectionOptions {
        project_root: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let index = pyrx::bake_program_index(&options, Vec::new(), 1).unwrap();
    let config =
        ResolvedCheckConfig::load_and_resolve(dir.path(), None, Some("awaitable-truth-test"))
            .unwrap();
    let report = run_checks(&index, &config, None, None);
    report.findings.iter().map(|f| f.line).collect()
}

#[test]
fn an_unawaited_call_in_a_condition_is_reported() {
    for body in [
        "if not self.allows(name):\n    return 1",
        "if self.allows(name):\n    return 1",
        "if other and self.allows(name):\n    return 1",
        "if (other or not self.allows(name)):\n    return 1",
        "while lookup(name):\n    pass",
        "assert self.allows(name), 'no'",
        "return 1 if lookup(name) else 2",
        "return lookup(name) or 'default'",
        "return [n for n in name if self.allows(n)]",
        "return bool(self.allows(name))",
        "return bool(other and self.allows(name))",
        "found = lookup(name)\nfound or self.plain(name)",
        "if (found := lookup(name)) is not None and found:\n    return 1",
        "async def load():\n    pass\nif load():\n    return 1",
        "if (found := other and lookup(name)):\n    return 1",
        "if (found := lookup(name) if other else False):\n    return 1",
        "found: bool\nfound = lookup(name)\nif found:\n    return 1",
        "found = lookup(name)\nif found or other:\n    return 1",
        "def later(allowed=not lookup(name)):\n    return allowed",
        "if self.items():\n    return 1",
        "if super().allows(name):\n    return 1",
        "return await (lookup(name) if self.allows(name) else lookup(other))",
        "return await (self.allows(name) and lookup(name))",
        "if (found := self.allows(name)):\n    return 1",
        "if (lookup(name) if other else name):\n    return 1",
        "async def fetch():\n    return None\nif fetch():\n    return 1",
        "from policy import lookup as find\nif find(name):\n    return 1",
        "match name:\n    case str() if lookup(name):\n        return 1",
    ] {
        assert_eq!(reported(body).len(), 1, "{body}");
    }
    assert_eq!(
        reported("found = lookup(name)\nif not found:\n    return 1"),
        [6]
    );
    let used =
        "found = lookup(name)\nif found is None or not found:\n    return 1\nother = found.id";
    assert_eq!(reported(used), [6]);
}

#[test]
fn awaited_or_forwarded_coroutines_are_accepted() {
    for body in [
        "if not await self.allows(name):\n    return 1",
        "if self.plain(name):\n    return 1",
        "if wrapped(name):\n    return 1",
        "if unknown(name):\n    return 1",
        "return other and self.allows(name)",
        "found = await lookup(name)\nif found:\n    return 1",
        "found = lookup(name)\nfound = await found\nif found:\n    return 1",
        "found = lookup(name) if other else None\nif found:\n    await found",
        "found = lookup(name)\nif found:\n    await found",
        "found = lookup(name)\nif found:\n    gather(found)",
        "found = lookup(name)\nif found:\n    return found",
        "found = lookup(name)\nif found:\n    self.pending = [found]",
        "found = lookup(name)\nif found:\n    found.close()",
        "found = lookup(name)\nreturn await (found or other)",
        "return await ((lookup(name) if other else None) or self.plain(name))",
        "found = self.items() if other else None\nif found:\n    await found.aclose()",
        "if lookup(name).close():\n    return 1",
        "if (found := lookup(name)):\n    return await found",
        "found = kept = lookup(name)\nif found:\n    return await kept",
        "self.save(found := lookup(name))\nif found:\n    return 1",
        "found = lookup(name)\nasync def use():\n    return await found\nif found:\n    return use",
        "found = lookup(name)\nmatch name:\n    case [found]:\n        if found:\n            return 1",
        "found = lookup(name)\nreturn filter(lambda found: not found, name)",
        "found = lookup(name)\nreturn [found for found in name if found]",
        "other = lookup(name)\nif other:\n    return 1",
        "for found in name:\n    if found:\n        return 1\nfound = lookup(name)",
        "if self.allows(name) is None:\n    return 1",
    ] {
        assert!(reported(body).is_empty(), "{body}");
    }
}

#[test]
fn every_implementation_must_be_async() {
    let app = "from policy import Policy\n\n\ndef check(name):\n    rules = Policy()\n    if rules.allows(name):\n        return 1\n";
    assert_eq!(lines(&[("policy.py", POLICY), ("app.py", app)]), [6]);
    let typed = "from policy import Policy\n\n\ndef check(rules: Policy, name):\n    if rules.allows(name):\n        return 1\n";
    assert_eq!(lines(&[("policy.py", POLICY), ("app.py", typed)]), [5]);
    let sync = "from policy import Policy\n\n\nclass Open(Policy):\n    def allows(self, name):\n        return True\n";
    let files = [("policy.py", POLICY), ("app.py", app), ("open.py", sync)];
    assert!(lines(&files).is_empty());
}

#[test]
fn replaced_names_are_not_the_async_function() {
    for app in [
        "from policy import lookup\n\ndef check(lookup, name):\n    return not lookup(name)\n",
        "from policy import lookup\n\ndef check(name):\n    lookup = name.find\n    return not lookup(name)\n",
        "from policy import lookup\n\ndef outer(lookup):\n    def check(name):\n        return not lookup(name)\n    return check\n",
        "from policy import lookup\nlookup = run_in_loop(lookup)\n\ndef check(name):\n    return not lookup(name)\n",
        "from policy import lookup\nfrom asyncio import run as bool\n\ndef check(name):\n    return bool(lookup(name))\n",
        "from other import lookup\n\ndef first():\n    from policy import lookup\n    return lookup\n\ndef check(name):\n    return not lookup(name)\n",
        "from policy import Policy\n\ndef check(rules: Policy, other, name):\n    rules = other\n    return not rules.allows(name)\n",
        "from policy import Policy\n\ndef check(other, name):\n    rules = Policy()\n    rules = other\n    return not rules.allows(name)\n",
        "from policy import lookup\n\ndef disable():\n    global lookup\n    lookup = print\n\ndef check(name):\n    return not lookup(name)\n",
        "from policy import Policy\n\ndef check(Policy, name):\n    return not Policy().allows(name)\n",
        "def ready():\n    return False\n\nclass Worker:\n    async def ready(self):\n        pass\n\n    def check(self):\n        return not ready()\n",
        "class Worker:\n    async def ready(self):\n        pass\n\n    ready = print\n\n    def check(self):\n        return not self.ready()\n",
        "def check(policy, name):\n    return not policy.lookup(name)\n",
        "import policy\n\ndef check(policy, name):\n    return not policy.Policy.allows(name)\n",
        "from policy import find\n\ndef check(name):\n    return not find(name)\n",
        "from policy import Patched\n\ndef check(name):\n    return not Patched().ready(name)\n",
        "def check(name, old):\n    if old:\n        from policy import Sync as Rules\n    else:\n        from policy import Policy as Rules\n    return not Rules().allows(name)\n",
        "from policy import Twice\n\ndef check(name):\n    return not Twice().allows(name)\n",
        "from policy import Instance\n\nclass Site(Instance):\n    async def allows(self, name):\n        return True\n\n    def check(self, name):\n        return not self.allows(name)\n",
        "from policy import Rules\n\nclass Site(Rules):\n    async def ready(self):\n        return True\n\n    @staticmethod\n    def check(cls):\n        return not cls.ready()\n",
        "from policy import lookup\n\ndef check(name):\n    return not lookup(name)\n\ndef check(name):\n    return True\n",
        "from facade import Rules\n\ndef check(name):\n    return not Rules().allows(name)\n",
        "from policy import Policy\n\nclass Site(Policy):\n    def check(self, cls, name):\n        return not cls.allows(name)\n",
        "from policy import Policy\n\nclass Site(Policy):\n    def check(self, name):\n        def nested(self):\n            return not self.allows(name)\n        return nested\n",
        "from asyncio import run\nfrom policy import lookup\n\ndef check(name, bool=run):\n    bool(found := lookup(name))\n    return not found\n",
        "from facade import Policy\n\ndef other():\n    from policy import Policy\n    return Policy\n\ndef check(name):\n    return not Policy().allows(name)\n",
        "from policy import Policy\n\nclass Open(Policy):\n    def __init__(self):\n        self.allows = print\n\n    def check(self, name):\n        return not self.allows(name)\n",
        "import policy\n\npolicy.lookup = print\n\ndef check(name):\n    return not policy.lookup(name)\n",
        "async def lookup():\n    pass\n\nclass Check:\n    lookup = print\n    if lookup():\n        pass\n",
        "from policy import Policy\n\nclass Base:\n    def allows(self, name):\n        pass\n\nclass Middle(Base):\n    async def allows(self, name):\n        pass\n\nclass Child(Middle):\n    def check(self, name):\n        return not super(Middle, self).allows(name)\n",
        "from policy import lookup\n\ndef check(tests):\n    return [lookup for lookup in tests if lookup()]\n",
        "from policy import lookup\n\ndef check(test):\n    return (lambda lookup: not lookup())(test)\n",
        "from policy import Policy as rules\n\ndef check(rules, name):\n    return not rules.allows(name)\n",
        "from policy import Policy\n\ndef check(name):\n    rules = Policy()\n    rules.allows = print\n    return not rules.allows(name)\n",
        "def override(function):\n    return print\n\n@override\nasync def lookup(name):\n    pass\n\ndef check(name):\n    return not lookup(name)\n",
        "def check(name):\n    async def lookup():\n        pass\n    def disable():\n        nonlocal lookup\n        lookup = print\n    disable()\n    return not lookup()\n",
        "def check(Policy, name):\n    rules = Policy()\n    return not rules.allows(name)\n",
        "from facade import lookup\n\ndef check(name):\n    return not lookup(name)\n",
        "from facade import Sync\nfrom policy import Policy\n\nclass Both(Sync, Policy):\n    def check(self, name):\n        return not self.allows(name)\n",
        "from policy import lookup\n\ndef forward(bool, name):\n    return bool(lookup(name))\n",
    ] {
        assert!(
            lines(&[
                ("policy.py", POLICY),
                ("facade.py", FACADE),
                ("app.py", app)
            ])
            .is_empty(),
            "{app}"
        );
    }
    let method = "from policy import lookup\n\n\nclass Site:\n    lookup = 3\n\n    def check(self, name):\n        return not lookup(name)\n";
    assert_eq!(lines(&[("policy.py", POLICY), ("app.py", method)]), [8]);
}

#[test]
fn the_function_must_reach_the_caller_unchanged() {
    let app = "from policy import Policy, lookup\n\n\ndef check(rules: Policy, name):\n    if lookup(name):\n        return rules.allows(name) and 1\n";
    assert_eq!(lines(&[("policy.py", POLICY), ("app.py", app)]), [5, 6]);
    let wrapped = format!("{POLICY}\nlookup = run_in_loop(lookup)\n");
    assert_eq!(lines(&[("policy.py", &wrapped), ("app.py", app)]), [6]);
    let mixin = "from policy import Policy\n\n\nclass Sync:\n    def allows(self, name):\n        return True\n\n\nclass Both(Sync, Policy):\n    pass\n";
    let assigned = "from policy import Policy\n\n\nclass Open(Policy):\n    allows = print\n";
    for other in [mixin, assigned] {
        let files = [("policy.py", POLICY), ("app.py", app), ("both.py", other)];
        assert_eq!(lines(&files), [5], "{other}");
    }
    let configured = format!("{POLICY}\ndef configure():\n    global lookup\n    lookup = print\n");
    assert_eq!(lines(&[("policy.py", &configured), ("app.py", app)]), [6]);
    // `Policy` comes first, so `Sync.allows` is never called.
    let shadowed = mixin.replace("(Sync, Policy)", "(Policy, Sync)");
    let files = [
        ("policy.py", POLICY),
        ("app.py", app),
        ("both.py", &*shadowed),
    ];
    assert_eq!(lines(&files), [5, 6]);
    let created = "from policy import Policy\n\n\nasync def IsOpen():\n    return False\n\n\ndef check(name):\n    if IsOpen():\n        return not Policy().allows(name)\n";
    assert_eq!(
        lines(&[("policy.py", POLICY), ("app.py", created)]),
        [9, 10]
    );
}

#[test]
fn every_call_is_judged_in_its_own_scope() {
    let app = "async def first():\n    pass\n\n\nasync def second():\n    pass\n\n\ndef either(name):\n    found = first() if name else second()\n    if found:\n        return 1\n\n\ndef local():\n    def first():\n        return 1\n    return not first()\n";
    assert_eq!(lines(&[("app.py", app)]), [10, 10]);
}

#[test]
fn the_class_of_the_object_is_read_from_the_code() {
    for check in [
        "def check(rules: Policy, name):\n    return not rules.allows(name)\n",
        "def check(name):\n    rules = Policy()\n    return not rules.allows(name)\n",
        "def check(rules: Policy, name):\n    return [n for n in name if rules.allows(n)]\n",
        "class Site(Policy):\n    pass\n\ndef check(name):\n    return not Site.open(name)\n",
        "async def lookup():\n    pass\n\ndef check():\n    return bool(found := lookup())\n",
        "async def lookup():\n    pass\n\ndef check(site):\n    site.lookup = False\n    return not lookup()\n",
    ] {
        let app = format!("from policy import Policy\n\n\n{check}");
        assert_eq!(
            lines(&[("policy.py", POLICY), ("app.py", &app)]).len(),
            1,
            "{check}"
        );
    }
}
