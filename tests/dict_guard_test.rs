//! `dict-contract-mismatch` must treat a subscript as required only when nothing on the path
//! to it establishes that the key exists.
use pyrx::check::{ResolvedCheckConfig, run_checks};
use pyrx::workspace::SourceSelectionOptions;
use std::fs;

/// Keys reported as required when a caller passes `{"other": 1}` to `read(data)`.
fn required_keys(module: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("pyproject.toml"), "[project]\nname='app'\n").unwrap();
    fs::write(dir.path().join("example.py"), module).unwrap();
    fs::write(
        dir.path().join("caller.py"),
        "from example import read\n\ndef main():\n    return read({\"other\": 1})\n",
    )
    .unwrap();
    let options = SourceSelectionOptions {
        project_root: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let index = pyrx::bake_program_index(&options, Vec::new(), 1).unwrap();
    let config =
        ResolvedCheckConfig::load_and_resolve(dir.path(), None, Some("dict-contract-mismatch"))
            .unwrap();
    let mut keys: Vec<String> = run_checks(&index, &config, None, None)
        .findings
        .iter()
        .map(|f| f.entities[2].clone())
        .collect();
    keys.sort();
    keys
}

fn body(lines: &str) -> String {
    let indented: String = lines.lines().map(|l| format!("    {l}\n")).collect();
    format!("def read(data, flag=False, rows=()):\n{indented}")
}

#[track_caller]
fn assert_guarded(lines: &str) {
    let keys = required_keys(&body(lines));
    assert!(keys.is_empty(), "reported {keys:?} for:\n{lines}");
}

#[track_caller]
fn assert_required(lines: &str) {
    assert_eq!(required_keys(&body(lines)), ["key"], "for:\n{lines}");
}

#[test]
fn short_circuit_guards_protect_later_operands() {
    assert_guarded("if 'key' in data and data['key']:\n    return True");
    assert_guarded("return 'key' not in data or data['key'] == 1");
    assert_guarded("return flag and 'key' in data and (flag or data['key'])");
    assert_guarded("return not ('key' not in data or flag) and data['key']");
    assert_guarded("return [r for r in rows if 'key' in data if data['key'] == r]");
    assert_guarded("return [data['key'] for r in rows if 'key' in data]");
}

#[test]
fn conditions_that_do_not_establish_the_key_still_report() {
    assert_required("return data['key']");
    assert_required("return 'other' in data and data['key']");
    assert_required("return 'key' in data or data['key']");
    assert_required("return data['key'] and 'key' in data");
    assert_required("if 'key' in data or flag:\n    return data['key']");
    assert_required("if 'key' not in data and flag:\n    return None\nreturn data['key']");
    assert_required("if 'key' in data:\n    pass\nreturn data['key']");
    assert_required("if data.get('key') is None:\n    return data['key']");
    assert_required("if data.get('key', 1):\n    return data['key']");
    assert_required("if flag:\n    assert 'key' in data\nreturn data['key']");
    assert_required(
        "for row in rows:\n    if 'key' not in data:\n        break\nreturn data['key']",
    );
}

#[test]
fn early_exits_and_branch_joins() {
    assert_guarded("if 'key' not in data:\n    return None\nreturn data['key']");
    assert_guarded("if 'key' not in data or flag:\n    return None\nreturn data['key']");
    assert_guarded(
        "if flag:\n    pass\nelif 'key' not in data:\n    pass\nelse:\n    return data['key']",
    );
    assert_guarded("if flag:\n    return 0\nelse:\n    assert 'key' in data\nreturn data['key']");
    assert_guarded(
        "if 'key' not in data:\n    raise ValueError\nelif flag:\n    pass\nreturn data['key']",
    );
    assert_required(
        "if flag:\n    pass\nelif 'key' not in data:\n    return 0\nreturn data['key']",
    );
    assert_guarded(
        "try:\n    if 'key' not in data:\n        return 0\nexcept TypeError:\n    raise\nreturn data['key']",
    );
    assert_guarded("try:\n    pass\nfinally:\n    assert 'key' in data\nreturn data['key']");
    assert_guarded("try:\n    pass\nfinally:\n    data = make()\nreturn data['key']");
    assert_required(
        "try:\n    if 'key' not in data:\n        raise ValueError\nexcept ValueError:\n    pass\nreturn data['key']",
    );
}

#[test]
fn helpers_that_always_raise_end_the_path() {
    let source = |helper: &str| {
        format!(
            "{helper}\n{}",
            body("if 'key' not in data:\n    fail('missing')\nreturn data['key']")
        )
    };
    assert!(required_keys(&source("def fail(message):\n    raise ValueError(message)")).is_empty());
    assert!(required_keys(&source("def fail(message) -> NoReturn:\n    abort()")).is_empty());
    assert_eq!(
        required_keys(&source(
            "def fail(message):\n    if message:\n        raise ValueError"
        )),
        ["key"]
    );
    assert_eq!(
        required_keys(&source(
            "def fail(message):\n    x = yield\n    raise ValueError"
        )),
        ["key"]
    );
    let handler = format!(
        "def fail():\n    raise ValueError\n{}",
        body("try:\n    return data['key']\nexcept KeyError:\n    fail()")
    );
    assert_eq!(required_keys(&handler), ["key"]);
}

#[test]
fn paired_keys_are_related() {
    let paired = "if ('left' in data) != ('key' in data):\n    raise ValueError\n";
    assert_guarded(&format!(
        "{paired}if 'left' in data:\n    return data['key']"
    ));
    assert_required(&format!("{paired}if flag:\n    return data['key']"));
    assert_guarded(
        "if ('key' in data) != ('use' in rows):\n    raise ValueError\nif 'use' in rows:\n    return data['key']",
    );
    assert_guarded("if ('key' in data) == True:\n    return data['key']");
    assert_guarded(
        "if 'left' in data and 'key' not in data:\n    raise ValueError\nif 'left' in data:\n    return data['key']",
    );
    assert_required(
        "if 'key' in data and 'left' not in data:\n    raise ValueError\nif 'left' in data:\n    return data['key']",
    );
}

#[test]
fn key_sets_and_get_lookups() {
    assert_guarded("if not {'left', 'key'} <= data.keys():\n    return 0\nreturn data['key']");
    assert_guarded("if {'left', 'key'} - set(data):\n    return 0\nreturn data['key']");
    assert_guarded("if all(k in data for k in ('left', 'key')):\n    return data['key']");
    assert_guarded("if {'key'}.issubset(data):\n    return data['key']");
    assert_required("if set(data) <= {'left', 'key'}:\n    return data['key']");
    assert_guarded("if data.get('key'):\n    return data['key']");
    assert_guarded("if data.get('key') is None:\n    return 0\nreturn data['key']");
    assert_guarded("if data.get('key') == 'x':\n    return data['key']");
    assert_guarded("if isinstance(data.get('key'), str):\n    return data['key']");
    assert_guarded("if len(data.get('key')):\n    return data['key']");
    assert_required("if str(data.get('key')):\n    return data['key']");
    assert_guarded("if len(data.get('key')) != 2:\n    return 0\nreturn data['key']");
    assert_required(
        "if bool(data.get('key')) != bool(data.get('left')):\n    return 0\nreturn data['key']",
    );
}

#[test]
fn setdefault_stores_the_key_where_it_runs() {
    assert_guarded("data.setdefault('key', 1)\nreturn data['key']");
    assert_guarded(
        "if flag:\n    data.setdefault('key', 1)\nelse:\n    data.setdefault('key', 2)\nreturn data['key']",
    );
    assert_required("if flag:\n    data.setdefault('key', 1)\nreturn data['key']");
    assert_required("data.setdefault('key', data['key'])");
}

#[test]
fn key_error_handlers_make_a_key_optional() {
    assert_guarded("try:\n    return data['key']\nexcept KeyError:\n    return None");
    assert_required("try:\n    return data['key']\nexcept KeyError:\n    raise ValueError");
    assert_required("try:\n    return data['key']\nexcept ValueError:\n    return None");
    assert_required("try:\n    pass\nexcept KeyError:\n    return data['key']");
    assert_required(
        "try:\n    return data['key']\nexcept KeyError:\n    raise\nexcept LookupError:\n    return None",
    );
    let call_result = |handler: &str| {
        format!(
            "def other():\n    return {{'x': 1}}\n{}",
            body(&format!(
                "try:\n    return other()['key']\nexcept {handler}:\n    return None"
            ))
        )
    };
    assert!(required_keys(&call_result("KeyError")).is_empty());
    assert_eq!(required_keys(&call_result("ValueError")), ["key"]);
    let suppressed = body("with suppress(KeyError):\n    return data['key']");
    let suppressed = format!("from contextlib import suppress\n{suppressed}");
    assert!(required_keys(&suppressed).is_empty());
}

#[test]
fn rebinding_a_name_drops_its_facts() {
    // `other` returns a dict without the key, and the guard was about the old value.
    let source = format!(
        "def other():\n    return {{'x': 1}}\n{}",
        body("if 'key' in data:\n    data = other()\n    return data['key']")
    );
    assert_eq!(required_keys(&source), ["key"]);
    assert_guarded("if 'key' not in data:\n    return 0\ndata = dict(data)\nreturn data['key']");
    assert_guarded("data = make()\nreturn data['key']");
    assert_required("data: dict\nreturn data['key']");
    assert_required("data = data if data is not None else {}\nreturn data['key']");
    let replaced = format!(
        "def other(value):\n    return {{'x': 1}}\n{}",
        body("if 'key' not in data:\n    return 0\ndata = other(data)\nreturn data['key']")
    );
    assert_eq!(required_keys(&replaced), ["key"]);
}

#[test]
fn branches_start_from_the_same_binding() {
    assert_guarded(
        "if 'key' not in data:\n    data = make()\nelse:\n    return data['key']\nreturn data['key']",
    );
    assert_guarded("if 'key' not in data:\n    data = make()\nreturn data['key']");
    assert_required("if flag:\n    data = make()\nreturn data['key']");
    assert_guarded("if flag:\n    data = make()\nelse:\n    data = {}\nreturn data['key']");
    assert_required("for data in rows:\n    pass\nreturn data['key']");
    assert_guarded("for data in rows:\n    return data['key']");
}

#[test]
fn nested_equivalences_stay_small() {
    let nested = (0..40).fold("('k' in data)".to_string(), |inner, i| {
        format!("({inner} != ('k{i}' in data))")
    });
    assert_required(&format!("if {nested}:\n    return data['key']"));
}

#[test]
fn asserts_do_not_leak_out_of_their_function() {
    let source = format!(
        "def earlier(data):\n    assert 'key' in data\n{}",
        body("return data['key']")
    );
    assert_eq!(required_keys(&source), ["key"]);
}
