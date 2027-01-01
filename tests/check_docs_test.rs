//! Run the Python shown on each check page, without importing its dependencies.
use pyrx::check::{
    ALL_CHECKS, CheckRunReport, ResolvedCheckConfig, render_text_report, run_checks,
};
use pyrx::workspace::SourceSelectionOptions;
use std::{collections::BTreeMap, fs, path::Path};

fn analyze(check: &str, source: &str) -> CheckRunReport {
    // A heading like "# pkg/alpha.py (production module)" starts a new file.
    let root = tempfile::tempdir().unwrap();
    let mut files = BTreeMap::<&str, String>::new();
    let mut file = "app.py";
    let mut marked = Vec::new();
    for line in source.lines() {
        if let Some(path) = line
            .strip_prefix("# ")
            .and_then(|s| s.split_whitespace().next())
            && path.ends_with(".py")
        {
            file = path;
            continue;
        }
        let code = files.entry(file).or_default();
        code.push_str(line);
        code.push('\n');
        if line.contains("# reported") || line.contains("# Flagged:") {
            marked.push((file, code.lines().count()));
        }
    }
    for (name, code) in &files {
        assert!(
            Path::new(name)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        );
        let path = root.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, code).unwrap();
    }
    let options = SourceSelectionOptions {
        project_root: Some(root.path().into()),
        no_cache: true,
        ..Default::default()
    };
    let index = pyrx::bake_program_index(&options, vec![], 1).unwrap();
    let config = ResolvedCheckConfig::load_and_resolve(root.path(), None, Some(check)).unwrap();
    let report = run_checks(&index, &config, None, None);
    assert_eq!(
        report.summary.analyzed,
        files.len(),
        "{check}: {:?}",
        report.modules
    );
    for (path, line) in marked {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.file == path && f.line as usize == line),
            "{check}: expected a finding at {path}:{line}, got {:?}",
            report.findings
        );
    }
    report
}

// Some Fixed blocks replace just one line, method or module in the example.
fn apply_fix(check: &str, example: &str, fix: &str) -> String {
    let start = match check {
        "drf-queryset-bypass" | "signing-key-fallback" => {
            let line = example.lines().find(|s| s.contains("# reported")).unwrap();
            return example.replace(line, fix.trim_end());
        }
        "unused-parameter" => {
            let (_, callers) = example.split_once("# pkg/caller_a.py").unwrap();
            let mut code = format!("# pkg/alpha.py\n{fix}\n# pkg/caller_a.py{callers}");
            if !fix.contains("_legacy_flag") {
                code = code.replace(", False)", ")");
            }
            return code;
        }
        "awaitable-truth-test" => "        if not ",
        "blocking-in-async" => "from pkg.alpha import",
        "json-column-contains" => "def find_user(",
        "request-path-traversal" => "@app.post(",
        "ssrf-dns-rebinding" => "def fetch(",
        "unbounded-receive-buffer" => "    def data_received(",
        "zmq-pickle-receive" => "    def receive(",
        _ => return fix.to_owned(),
    };
    let (prefix, _) = example.split_once(start).unwrap();
    if check == "awaitable-truth-test" {
        return format!(
            "{prefix}        {}",
            fix.lines().collect::<Vec<_>>().join("\n        ")
        );
    }
    format!("{prefix}{fix}")
}

fn python_blocks(section: &str) -> impl Iterator<Item = &str> {
    section
        .split("```python\n")
        .skip(1)
        .map(|s| s.split_once("```").unwrap().0)
}

#[test]
fn check_page_examples() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/checks");
    for check in ALL_CHECKS {
        let name = check.name;
        let page = fs::read_to_string(docs.join(format!("{name}.md"))).unwrap();
        let (_, section) = page
            .split_once("## Example\n")
            .unwrap_or_else(|| panic!("{name}: missing Example"));
        let example = python_blocks(section.split("\n##").next().unwrap())
            .next()
            .unwrap_or_else(|| panic!("{name}: missing Python block"));
        let report = analyze(name, example);
        let found = &report.findings;
        assert!(!found.is_empty(), "{name}: example produced no finding");
        assert!(
            found
                .iter()
                .all(|f| f.check == name && f.severity == check.default_severity),
            "{name}"
        );
        if let Some((_, output)) = section.split_once("```text\n") {
            let (expected, _) = output.split_once("```").unwrap();
            assert_eq!(render_text_report(&report), expected, "{name}");
        }
        if let Some((_, fixed)) = section.split_once("### Fixed\n") {
            let fixed = fixed.split("\n## ").next().unwrap();
            let fixes: Vec<_> = python_blocks(fixed).collect();
            assert!(!fixes.is_empty(), "{name}: missing Fixed code");
            for fix in fixes {
                let remaining = analyze(name, &apply_fix(name, example, fix)).findings;
                assert!(
                    remaining.is_empty(),
                    "{name}: fixed example produced {remaining:?}"
                );
            }
        }
    }
}
