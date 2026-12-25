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
