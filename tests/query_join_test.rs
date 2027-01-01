//! `unescaped-query-join`: pairs joined with `&` whose values are not escaped.
use pyrx::check::{ResolvedCheckConfig, run_checks};
use pyrx::workspace::SourceSelectionOptions;
use std::fs;

fn reported(source: &str) -> Vec<u32> {
    reported_after(source, None)
}

fn reported_after(source: &str, patch: Option<&str>) -> Vec<u32> {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("scope.py"), source).unwrap();
    let options = SourceSelectionOptions {
        project_root: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let index = pyrx::bake_program_index(&options, Vec::new(), 1).unwrap();
    let config =
        ResolvedCheckConfig::load_and_resolve(dir.path(), None, Some("unescaped-query-join"))
            .unwrap();
    let report = run_checks(&index, &config, None, patch);
    report.findings.iter().map(|finding| finding.line).collect()
}

#[test]
fn raw_values_are_reported() {
    let appended = "def scope(filters):\n    parts = []\n    for key in ['run', 'user']:\n        value = filters.get(key)\n        if value:\n            parts.append(f'{key}={value}')\n    return '&'.join(parts)\n";
    assert_eq!(reported(appended), [7]);
    let stripped =
        "def build(user):\n    user = user.strip()\n    return '&'.join([f'user={user}'])\n";
    assert_eq!(reported(stripped), [3]);
    for joined in [
        "'&'.join(f'{k}={v}' for k, v in pairs.items())",
        "'&'.join([k + '=' + v for k, v in pairs.items()])",
        "'&'.join(['%s=%s' % (k, v) for k, v in pairs.items()])",
        "'&'.join(sorted(f'{k}={v}' for k, v in pairs.items()))",
        "'&'.join(['mode=1', f'user={user}'])",
        "'&'.join([f'user={self.user}', 'mode=1'])",
        "'&'.join([f'user={user!s}'])",
        "'&'.join(['user=' f'{user}'])",
        "'&'.join([f'user={user:s}'])",
        "'&'.join([f'user={user}' if pairs else 'mode=1'])",
        "'&'.join(['v%d=%s' % (1, user)])",
        "'&'.join(['user=%s%%25' % user])",
        "'&'.join(f'{k}={v}' for k in pairs if (v := pairs.get(k)))",
        "{k: '&'.join(['a=1', f'user={v}']) for k, v in pairs.items()}",
    ] {
        let source = format!("def build(self, pairs, user):\n    return {joined}\n");
        assert_eq!(reported(&source), [2], "{joined}");
    }
}

#[test]
fn escaped_numeric_and_constant_values_are_accepted() {
    for joined in [
        "'&'.join(f'{k}={quote(v)}' for k, v in pairs.items())",
        "'&'.join(f'{k}={self.escape(v)}' for k, v in pairs.items())",
        "'&'.join(f'{k}={v!r}' for k, v in pairs.items())",
        "'&'.join([f'page={page}', f'size={size}', f'pk={self.pk}'])",
        "'&'.join([f'sig={self.digest}', f'secret={secret_hex}'])",
        "'&'.join(['a=1', 'b=2'])",
        "'&'.join([f'delay={names * 1000}', f'part={names % 7}', f'ratio={names / 2 + 1}'])",
        "'&'.join(names)",
        "'&'.join([f'part={names:03d}'])",
        "'&'.join(['100%%=%d' % names])",
        "'&'.join(f'{k}={v}' for k, v in [('a', 'one'), ('b', quote(names))])",
        "'&'.join(['%d=%s' % (names, quote(names))])",
        "', '.join(f'{k}={v}' for k, v in pairs.items())",
    ] {
        let source = format!(
            "def build(self, pairs, page: int, size: int | None, names, secret_hex):\n    return {joined}\n"
        );
        assert!(reported(&source).is_empty(), "{joined}");
    }
    let unpacked = "def build():\n    secret, digest = make_codes()\n    return '&'.join([f'digest={digest}'])\n";
    assert!(reported(unpacked).is_empty());
    let cycle = "def build():\n    first = second\n    second = first\n    return '&'.join([f'user={first}'])\n";
    assert!(reported(cycle).is_empty());
    let escaped = "def build(user):\n    user = user.replace('%', '%25').replace('&', '%26')\n    return '&'.join([f'user={user}'])\n";
    assert!(reported(escaped).is_empty());
}

#[test]
fn a_local_table_is_judged_by_its_values() {
    let table = |value: &str| {
        format!(
            "def build(user):\n    pairs = {{'mode': 'fast'}}\n    pairs['user'] = {value}\n    return '&'.join(f'{{k}}={{v}}' for k, v in pairs.items())\n"
        )
    };
    assert_eq!(reported(&table("user")), [4]);
    assert!(reported(&table("quote(user)")).is_empty());
    assert!(reported(&table("'me'")).is_empty());
}

#[test]
fn the_documented_example_is_reported() {
    let example = "def session_key(filters):\n    parts = []\n    for name in ('agent_id', 'run_id'):\n        if value := filters.get(name):\n            parts.append(f'{name}={value}')\n    return '&'.join(parts)\n";
    assert_eq!(reported(example), [6]);
}

#[test]
fn values_are_those_at_the_place_of_use() {
    let body = |body: &str| format!("def build(user, pairs):\n    {body}\n    return text\n");
    let escaped_later = body("text = '&'.join([f'user={user}'])\n    user = quote(user)");
    assert_eq!(reported(&escaped_later), [2]);
    let added_later =
        body("parts = ['a=1']\n    text = '&'.join(parts)\n    parts.append(f'user={user}')");
    assert!(reported(&added_later).is_empty());
    let escaped_first =
        body("user = pairs['user']\n    user = quote(user)\n    text = '&'.join([f'user={user}'])");
    assert!(reported(&escaped_first).is_empty());
    let escaped_after_use = body(
        "parts = []\n    parts.append(f'user={user}')\n    user = quote(user)\n    text = '&'.join(parts)",
    );
    assert_eq!(reported(&escaped_after_use), [5]);
    let sometimes =
        body("if pairs:\n        user = quote(user)\n    text = '&'.join([f'user={user}'])");
    assert_eq!(reported(&sometimes), [4]);
    let shared_names = body(
        "text = '&'.join(f'{k}={v}' for k, v in pairs.items())\n    text += '&'.join(f'{k}={v}' for k, v in {'mode': 'fast'}.items())",
    );
    assert_eq!(reported(&shared_names), [2]);
}

#[test]
fn local_values_are_followed() {
    let loop_value = "def build(pairs):\n    parts = []\n    for k, v in pairs.items():\n        v = v.strip()\n        parts.append(f'{k}={v}')\n    return '&'.join(parts)\n";
    assert_eq!(reported(loop_value), [6]);
    let updated = "def build(user):\n    pairs = {}\n    pairs.update({'user': user})\n    return '&'.join(f'{k}={v}' for k, v in pairs.items())\n";
    assert_eq!(reported(updated), [4]);
    let keyword = updated.replace("{'user': user}", "user=user");
    assert_eq!(reported(&keyword), [4]);
    let table = "def build(user):\n    parts = []\n    for k, v in {'user': user}.items():\n        v = v.strip()\n        parts.append(f'{k}={v}')\n    return '&'.join(parts)\n";
    assert_eq!(reported(table), [6]);
    assert!(reported(&table.replace(": user}", ": quote(user)}")).is_empty());
    let constants =
        "def build():\n    return '&'.join([f'mode={mode}' for mode in ('fast', 'slow')])\n";
    assert!(reported(constants).is_empty());
    let lambda = "build = lambda user: '&'.join([f'user={user}'])\n";
    assert_eq!(reported(lambda), [1]);
    let number =
        "def build(request):\n    n: int = request['n']\n    return '&'.join([f'n={n}'])\n";
    assert!(reported(number).is_empty());
}

#[test]
fn long_chains_of_names_are_followed() {
    let aliases: String = (1..20_000)
        .map(|n| format!("    a{n} = a{}\n", n - 1))
        .collect();
    let source = format!("def build(a0):\n{aliases}    return '&'.join([f'a={{a19999}}'])\n");
    assert_eq!(reported(&source), [20_001]);
}

#[test]
fn replaced_values_are_forgotten() {
    let list = "def build(user):\n    parts = []\n    parts.append(f'user={user}')\n    parts = [f'user={quote(user)}']\n    return '&'.join(parts)\n";
    assert!(reported(list).is_empty());
    let table = "def build(user):\n    pairs = {'user': user}\n    pairs['user'] = quote(user)\n    return '&'.join(f'{k}={v}' for k, v in pairs.items())\n";
    assert!(reported(table).is_empty());
    assert_eq!(reported(&table.replace("['user'] =", "['other'] =")), [4]);
    let sometimes = table.replace("    pairs['user']", "    if user:\n        pairs['user']");
    assert_eq!(reported(&sometimes), [5]);
}

#[test]
fn a_numeric_annotation_covers_one_scope() {
    let source =
        "def build(pairs, v: int):\n    return '&'.join(f'{k}={v}' for k, v in pairs.items())\n";
    assert_eq!(reported(source), [2]);
}

#[test]
fn values_assigned_on_every_path_replace_earlier_ones() {
    let source = |other: &str| {
        format!(
            "def build(user, known):\n    if known:\n        user = quote(user)\n    else:\n        {other}\n    return '&'.join([f'user={{user}}'])\n"
        )
    };
    assert!(reported(&source("user = 'anonymous'")).is_empty());
    assert!(reported(&source("raise ValueError(user)")).is_empty());
    assert_eq!(reported(&source("print(user)")), [6]);
    let sibling = "def build(user, known):\n    if known:\n        user = quote(user)\n    else:\n        return '&'.join([f'user={user}'])\n";
    assert_eq!(reported(sibling), [5]);
    let exclusive = "def build(user, known):\n    text = 'me'\n    if known:\n        text = user\n    else:\n        return '&'.join([f'user={text}'])\n";
    assert!(reported(exclusive).is_empty());
    let returned = "def build(user, known):\n    text = 'me'\n    if known:\n        text = user\n        return text\n    return '&'.join([f'user={text}'])\n";
    assert!(reported(returned).is_empty());
    let table = "def build(user, known):\n    pairs = {}\n    pairs['user'] = 'guest'\n    if known:\n        pairs = {'user': user}\n    return '&'.join(f'{k}={v}' for k, v in pairs.items())\n";
    assert_eq!(reported(table), [6]);
}

#[test]
fn visible_collections_are_judged_by_their_values() {
    let body = |setup: &str, iterated: &str| {
        let source = format!(
            "def build(user, data):\n    {setup}\n    return '&'.join(f'{{k}}={{v}}' for k, v in {iterated})\n"
        );
        let end = u32::try_from(source.lines().count()).unwrap();
        let found = reported(&source);
        assert!(found.is_empty() || found == [end]);
        !found.is_empty()
    };
    for (setup, iterated) in [
        ("pairs = {}\n    pairs.update(user=VALUE)", "pairs.items()"),
        (
            "pairs = {}\n    pairs.update({'user': VALUE})",
            "pairs.items()",
        ),
        (
            "pairs = {'a': 1}\n    pairs.setdefault('user', VALUE)",
            "pairs.items()",
        ),
        ("pairs = {k: VALUE for k in data}", "pairs.items()"),
        ("pairs = [('user', VALUE)]", "pairs"),
        ("pairs = []\n    pairs.append(('user', VALUE))", "pairs"),
        ("pairs = []\n    pairs += [('user', VALUE)]", "pairs"),
        ("pairs = {'user': VALUE}", "sorted(pairs.items())"),
        ("pairs = [(k, VALUE) for k in data]", "pairs"),
    ] {
        assert!(body(&setup.replace("VALUE", "user"), iterated), "{setup}");
        assert!(
            !body(&setup.replace("VALUE", "quote(user)"), iterated),
            "{setup}"
        );
    }
    assert!(body(
        "pairs = [('a', 'b')]\n    pairs.extend(data)",
        "pairs"
    ));
    assert!(body("pairs = [('a', 'b')]\n    pairs += data", "pairs"));
    assert!(!body(
        "pairs = {'user': user}\n    pairs.clear()",
        "pairs.items()"
    ));
    let own_name = "def build(value):\n    return '&'.join(f'{k}={value}' for k, value in [('user', value)])\n";
    assert_eq!(reported(own_name), [2]);
    let cleared = "def build(user):\n    parts = []\n    parts.append(f'user={user}')\n    parts.clear()\n    parts.append('mode=fast')\n    return '&'.join(parts)\n";
    assert!(reported(cleared).is_empty());
}

#[test]
fn a_patch_that_changes_the_value_is_reported() {
    let source = "from settings import user\n\nparts = []\nparts.append(f'user={user.name}')\n\ntext = '&'.join(parts)\n";
    let patch = |line: u32| {
        format!("--- a/scope.py\n+++ b/scope.py\n@@ -{line},1 +{line},1 @@\n-old\n+new\n")
    };
    assert_eq!(reported_after(source, Some(&patch(4))), [6]);
    let assigned = "import settings\n\nuser = settings.user\nparts = [f'user={user}', f'b={settings.b}']\n\ntext = '&'.join(parts)\n";
    assert_eq!(reported_after(assigned, Some(&patch(3))), [6]);
    assert!(reported_after(source, Some(&patch(1))).is_empty());
}

#[test]
fn added_values_are_followed() {
    for change in [
        "parts.extend([f'user={user}'])",
        "parts += [f'user={user}']",
        "parts.insert(0, f'user={user}')",
    ] {
        let source = format!(
            "def build(user):\n    parts = ['a=1']\n    {change}\n    return '&'.join(parts)\n"
        );
        assert_eq!(reported(&source), [4], "{change}");
    }
    let text = "def build(user):\n    name = 'the '\n    name += user\n    return '&'.join([f'user={name}'])\n";
    assert_eq!(reported(text), [4]);
}
