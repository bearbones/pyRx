use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use pyrx::graph::ProgramIndex;
use pyrx::indexer::index_module;
use pyrx::morph::{MorphRule, run_declarative_rules};
use pyrx::workspace::{SourceSelectionOptions, select_sources};

fn create_temp_workspace(name: &str) -> PathBuf {
    // Tests run in parallel, and a clock can return the same time to two of them.
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pyrex_test_{}_{}_{}",
        name,
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_morph_declarative_rules_conditioned_on_megascope_facts() {
    let root = create_temp_workspace("morph_rules");
    let pkg = root.join("src").join("app");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(root.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();
    fs::write(pkg.join("__init__.py"), "").unwrap();

    fs::write(
        pkg.join("worker.py"),
        r#"import subprocess

def sync_runner(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)

async def async_runner(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)
"#,
    )
    .unwrap();

    let sel = SourceSelectionOptions {
        project_root: Some(root.clone()),
        ..Default::default()
    };
    let (ws, modules) = select_sources(&sel).unwrap();
    let shards: Vec<_> = modules.iter().map(|m| index_module(m, &ws)).collect();
    let idx = ProgramIndex::from_shards(
        shards,
        ws.project_root.to_string_lossy().to_string(),
        ws.entry_points.clone(),
        Vec::new(),
    );

    let rules = vec![MorphRule {
        id: "async-subprocess-to-thread".to_string(),
        description: Some(
            "Wrap blocking subprocess.run in asyncio.to_thread inside async def".to_string(),
        ),
        match_callee: "subprocess.run".to_string(),
        when_caller_execution_context: Some("async".to_string()),
        when_reachable_from_async: None,
        action: "wrap_asyncio_to_thread".to_string(),
        replacement_callee: None,
        wrapper_class: None,
        unpack_dict_arg: None,
        template: None,
        ensure_import: Some("import asyncio".to_string()),
    }];

    let report = run_declarative_rules(&idx, &root, &rules, false).unwrap();
    assert_eq!(report.files_changed, 1);

    let updated = fs::read_to_string(pkg.join("worker.py")).unwrap();
    assert!(
        updated.contains("import asyncio"),
        "Expected 'import asyncio' to be added, got:\n{updated}"
    );
    assert!(
        updated.contains("await asyncio.to_thread(subprocess.run, cmd, check=True)"),
        "Expected async call site to be wrapped in await asyncio.to_thread(...), got:\n{updated}"
    );
    // And verify the synchronous caller was NOT wrapped!
    assert!(
        updated.contains(
            "def sync_runner(cmd: list[str]) -> None:\n    subprocess.run(cmd, check=True)"
        ),
        "Synchronous caller must remain untouched, got:\n{updated}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_morph_preserves_ast_call_spans_multiline_comments_and_headers() {
    let root = create_temp_workspace("morph_ast_spans");
    let pkg = root.join("src").join("app");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(root.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();
    fs::write(pkg.join("__init__.py"), "").unwrap();

    // 1. Chained receiver with parentheses, subscript parens, bare generator arg, and UTF-8 BOM + shebang
    fs::write(
        pkg.join("chained.py"),
        concat!(
            "\u{feff}#!/usr/bin/env python3\n",
            "def get_client():\n    return None\n",
            "clients = {}\n",
            "def target(*a, **kw):\n    return 1\n",
            "def old_api(*a, **kw):\n    return 1\n",
            "def pass_callback():\n    return list(map(target, [1, 2]))\n",
            "async def run_async():\n",
            "    a = get_client().target(1)\n",
            "    b = target(x for x in [1, 2])\n",
            "    c = clients['a(b)'].old_api(2)\n",
            "    return a, b, c\n",
        ),
    )
    .unwrap();

    // 2. Semicolon after __future__ import + multiline call with trailing inline comment + template literal braces
    fs::write(
        pkg.join("multiline.py"),
        concat!(
            "from __future__ import annotations; INITIAL = (\n    1\n)\n",
            "def legacy(*a, **kw):\n    return 1\n",
            "def unpack_api(*a, **kw):\n    return 1\n",
            "def fmt_call(msg: str):\n    return msg\n",
            "async def run_multiline(d: dict, fallback: dict):\n",
            "    first = legacy(\n        1,  # keep trailing comment 🔥\n    )\n",
            "    second = fmt_call(\"{args}\")\n",
            "    third = unpack_api(d or fallback)\n",
            "    fourth = unpack_api()\n",
            "    return first, second, third, fourth\n",
        ),
    )
    .unwrap();

    let sel = SourceSelectionOptions {
        project_root: Some(root.clone()),
        no_cache: true,
        ..Default::default()
    };
    let idx = pyrx::bake_program_index(&sel, Vec::new(), 1).unwrap();

    let rules = vec![
        MorphRule {
            id: "offload-target".to_string(),
            description: None,
            match_callee: "target".to_string(),
            when_caller_execution_context: Some("async".to_string()),
            when_reachable_from_async: None,
            action: "wrap_asyncio_to_thread".to_string(),
            replacement_callee: None,
            wrapper_class: None,
            unpack_dict_arg: None,
            template: None,
            ensure_import: Some("import asyncio".to_string()),
        },
        MorphRule {
            id: "wrap-legacy-ctor".to_string(),
            description: None,
            match_callee: "legacy".to_string(),
            when_caller_execution_context: Some("async".to_string()),
            when_reachable_from_async: None,
            action: "wrap_arguments_in_constructor".to_string(),
            replacement_callee: Some("modern_legacy".to_string()),
            wrapper_class: Some("Request".to_string()),
            unpack_dict_arg: Some(false),
            template: None,
            ensure_import: Some("import sys".to_string()),
        },
        MorphRule {
            id: "replace-old-api".to_string(),
            description: None,
            match_callee: "old_api".to_string(),
            when_caller_execution_context: Some("async".to_string()),
            when_reachable_from_async: None,
            action: "replace_callee".to_string(),
            replacement_callee: Some("new_api".to_string()),
            wrapper_class: None,
            unpack_dict_arg: None,
            template: None,
            ensure_import: None,
        },
        MorphRule {
            id: "unpack-ctor".to_string(),
            description: None,
            match_callee: "unpack_api".to_string(),
            when_caller_execution_context: Some("async".to_string()),
            when_reachable_from_async: None,
            action: "wrap_arguments_in_constructor".to_string(),
            replacement_callee: Some("modern_unpack".to_string()),
            wrapper_class: Some("Payload".to_string()),
            unpack_dict_arg: Some(true),
            template: None,
            ensure_import: None,
        },
        MorphRule {
            id: "wrap-fmt-template".to_string(),
            description: None,
            match_callee: "fmt_call".to_string(),
            when_caller_execution_context: Some("async".to_string()),
            when_reachable_from_async: None,
            action: "template".to_string(),
            replacement_callee: None,
            wrapper_class: None,
            unpack_dict_arg: None,
            template: Some("traced({call})".to_string()),
            ensure_import: None,
        },
    ];

    let report = run_declarative_rules(&idx, &root, &rules, false).unwrap();
    assert_eq!(report.files_changed, 2);

    let chained = fs::read_to_string(pkg.join("chained.py")).unwrap();
    assert!(
        chained.starts_with("\u{feff}#!/usr/bin/env python3\nimport asyncio\n"),
        "BOM and shebang must remain at the start of file, got:\n{chained}"
    );
    assert!(
        chained.contains("await asyncio.to_thread(get_client().target, 1)"),
        "Chained call receiver must stay part of callee, got:\n{chained}"
    );
    assert!(
        chained.contains("await asyncio.to_thread(target, (x for x in [1, 2]))"),
        "Bare generator argument must be parenthesized when offloaded, got:\n{chained}"
    );
    assert!(
        chained.contains("list(map(target, [1, 2]))"),
        "Higher-order callback reference must not be rewritten as a call, got:\n{chained}"
    );
    assert!(
        chained.contains("c = new_api(2)"),
        "Subscript receiver containing parens must replace full callee span, got:\n{chained}"
    );

    let multiline = fs::read_to_string(pkg.join("multiline.py")).unwrap();
    assert!(
        multiline.contains("from __future__ import annotations; import sys; INITIAL = ("),
        "Import after semicolon __future__ header must preserve multiline statement, got:\n{multiline}"
    );
    assert!(
        multiline
            .contains("modern_legacy(Request(\n        1,  # keep trailing comment 🔥\n    ))"),
        "Inline comment inside multiline arguments must not comment out closing parens, got:\n{multiline}"
    );
    assert!(
        multiline.contains("traced(fmt_call(\"{args}\"))"),
        "Template placeholder expansion must be single-pass and preserve literal braces in args, got:\n{multiline}"
    );
    assert!(
        multiline.contains("modern_unpack(Payload(**(d or fallback)))"),
        "Unpacked boolean expression argument must be parenthesized, got:\n{multiline}"
    );
    assert!(
        multiline.contains("modern_unpack(Payload())"),
        "Empty call with unpack_dict_arg must not emit bare '**', got:\n{multiline}"
    );

    let _ = fs::remove_dir_all(&root);
}
