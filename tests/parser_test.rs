//! Syntax the indexer must accept, and syntax it must keep rejecting.
use pyrx::{
    bake_program_index, graph::ProgramIndex, model::ParseOutcome, workspace::SourceSelectionOptions,
};
use std::fs;

fn index(source: &str) -> ProgramIndex {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("sample.py"), source).unwrap();
    bake_program_index(
        &SourceSelectionOptions {
            project_root: Some(root.path().into()),
            no_cache: true,
            ..Default::default()
        },
        vec![],
        1,
    )
    .unwrap()
}

fn outcome(source: &str) -> ParseOutcome {
    index(source).meta.modules[0].outcome
}

#[test]
fn soft_keywords_are_identifiers_after_a_semicolon() {
    for source in [
        "def f():\n    rings = []; match = {}\n    return match\n",
        "def f():\n    x = 1; case = 2; type = 3; _ = 4\n    return case\n",
        "x = 1; match: int = 2\n",
        "match = [0]; match[0] = 1; match.append(2)\n",
        "import re; match = re.match('a', 'a'); print(match)\n",
        "if x: y = 1; match = 2\n",
    ] {
        assert_eq!(outcome(source), ParseOutcome::Indexed, "{source}");
    }
}

#[test]
fn match_statements_are_still_recognized() {
    let statement = "match value:\n    case 1:\n        print(value)\n";
    let indexed = index(&format!("value = 1; match = 2\n{statement}"));
    assert_eq!(indexed.meta.modules[0].outcome, ParseOutcome::Indexed);
    assert!(indexed.calls.iter().any(|edge| edge.callee == "print"));
    // A compound statement cannot follow a semicolon, so this is not the identifier form.
    assert_eq!(
        outcome(&format!("value = 1; {statement}")),
        ParseOutcome::Failed
    );
}

#[test]
fn accepted_identifiers_do_not_hide_other_errors() {
    for source in [
        "x = 1; match = 2\ny = (\n",
        "x = 1; match() = 3\n",
        "x = 1; match = 2; match + 1 = 3\n",
    ] {
        assert_eq!(outcome(source), ParseOutcome::Failed, "{source}");
    }
}

#[test]
fn pep810_lazy_imports_preserve_utf8_spans_semicolons_and_multiline_strings() {
    // 1. Non-ASCII module identifier and semicolon + UTF-8 call on the same line
    let src1 =
        "lazy import αβγ\nlazy import os; f('🔥')\nlazy from os import path; g('café', '🔥')\n";
    let idx1 = index(src1);
    assert_eq!(idx1.meta.modules[0].outcome, ParseOutcome::Indexed);
    for target in ["αβγ", "os"] {
        assert!(
            idx1.imports
                .iter()
                .any(|imp| imp.target_module == target && imp.is_lazy),
            "expected lazy import for {target}"
        );
    }
    for (callee, expected_slice) in [("f", "f('🔥')"), ("g", "g('café', '🔥')")] {
        let edge = idx1
            .calls
            .iter()
            .find(|e| e.callee_raw == callee)
            .unwrap_or_else(|| panic!("missing call {callee}"));
        assert_eq!(
            &src1[edge.byte_start as usize..edge.byte_end as usize],
            expected_slice
        );
    }

    // 2. Mixed lazy and eager imports sharing a semicolon line
    let src2 = "lazy import torch; import tensorflow\nx = 1; lazy import pandas\n";
    let idx2 = index(src2);
    assert_eq!(idx2.meta.modules[0].outcome, ParseOutcome::Indexed);
    let is_lazy_for = |m: &str| {
        idx2.imports
            .iter()
            .find(|i| i.target_module == m)
            .unwrap()
            .is_lazy
    };
    assert!(is_lazy_for("torch"));
    assert!(!is_lazy_for("tensorflow"));
    assert!(is_lazy_for("pandas"));

    // 3. Multiline string literal containing a line starting with `lazy import ` + UTF-8 call
    let src3 = "def f(v):\n    return v\ns = \"\"\"\nlazy import torch\"\"\" + f('🔥')\n";
    let idx3 = index(src3);
    assert_eq!(idx3.meta.modules[0].outcome, ParseOutcome::Indexed);
    assert!(
        idx3.imports.is_empty(),
        "multiline string content must not be indexed as an import: {:?}",
        idx3.imports
    );
    let edge = idx3.calls.iter().find(|e| e.callee_raw == "f").unwrap();
    assert_eq!(
        &src3[edge.byte_start as usize..edge.byte_end as usize],
        "f('🔥')"
    );
}
