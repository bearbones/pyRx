//! `import-side-effects` and implicit `.env` loading.
use pyrx::check::{ResolvedCheckConfig, run_checks};
use pyrx::workspace::SourceSelectionOptions;
use std::fs;

/// Modules reported for loading an unspecified `.env` file.
fn reported(files: &[(&str, &str)]) -> Vec<String> {
    let mut found = findings(files);
    found.retain(|(kind, _)| kind == "implicit_dotenv_load");
    found.into_iter().map(|(_, file)| file).collect()
}

fn kinds(files: &[(&str, &str)]) -> Vec<String> {
    findings(files).into_iter().map(|(kind, _)| kind).collect()
}

/// Kind and file of every `import-side-effects` finding.
fn findings(files: &[(&str, &str)]) -> Vec<(String, String)> {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("pyproject.toml"),
        "[project]\nname='app'\n[project.scripts]\napp='cli:main'\n",
    )
    .unwrap();
    for (path, source) in files {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, source).unwrap();
    }
    let options = SourceSelectionOptions {
        project_root: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let index = pyrx::bake_program_index(&options, Vec::new(), 1).unwrap();
    let config =
        ResolvedCheckConfig::load_and_resolve(dir.path(), None, Some("import-side-effects"))
            .unwrap();
    run_checks(&index, &config, None, None)
        .findings
        .iter()
        .map(|f| (f.kind.clone(), f.file.clone()))
        .collect()
}

const IMPORTER: (&str, &str) = ("app.py", "from settings import KEY\n");

fn settings(load: &str) -> String {
    format!("import dotenv\nfrom dotenv import load_dotenv\n\n{load}\n\nKEY = 1\n")
}

#[test]
fn implicit_search_in_an_imported_module_is_reported() {
    for load in [
        "load_dotenv()",
        "load_dotenv(override=True)",
        "load_dotenv(None)",
        "dotenv.load_dotenv(dotenv_path=None)",
        "try:\n    load_dotenv()\nexcept OSError:\n    pass",
        "def setup():\n    load_dotenv()\n\nsetup()",
    ] {
        assert_eq!(
            reported(&[IMPORTER, ("settings.py", &settings(load))]),
            ["settings.py"],
            "{load}"
        );
    }
}

#[test]
fn explicit_or_deferred_loading_is_accepted() {
    for load in [
        "load_dotenv('/etc/app/.env')",
        "load_dotenv(dotenv_path=HERE / '.env')",
        "load_dotenv(stream=HANDLE)",
        "load_dotenv(**OPTIONS)",
        "def setup():\n    load_dotenv()",
        "if __name__ == '__main__':\n    load_dotenv()",
        "def load_dotenv():\n    return None\n\nload_dotenv()",
    ] {
        let files = [IMPORTER, ("settings.py", &*settings(load))];
        assert!(reported(&files).is_empty(), "{load}");
    }
}

#[test]
fn only_modules_loaded_by_other_code_are_reported() {
    let source = settings("load_dotenv()");
    assert!(reported(&[("settings.py", &source)]).is_empty());
    let test_importer = ("tests/test_app.py", "from settings import KEY\n");
    assert!(reported(&[("settings.py", &source), test_importer]).is_empty());
    assert_eq!(reported(&[("cli.py", &source)]), ["cli.py"]);
    let package_importer = ("app.py", "from pkg import settings\n");
    let files = [
        ("pkg/__init__.py", ""),
        ("pkg/settings.py", &*source),
        package_importer,
    ];
    assert_eq!(reported(&files), ["pkg/settings.py"]);
}

#[test]
fn importing_a_submodule_loads_its_package() {
    let source = settings("load_dotenv()");
    let files = [
        ("pkg/__init__.py", &*source),
        ("pkg/part.py", "VALUE = 1\n"),
        ("app.py", "from pkg.part import VALUE\n"),
    ];
    assert_eq!(reported(&files), ["pkg/__init__.py"]);
    let relative = [
        ("pkg/__init__.py", &*source),
        ("pkg/part.py", "VALUE = 1\n"),
        ("pkg/other.py", "from .part import VALUE\n"),
    ];
    assert_eq!(reported(&relative), ["pkg/__init__.py"]);
}

#[test]
fn an_accepted_load_does_not_hide_a_later_effect() {
    let source = "import subprocess\nfrom dotenv import load_dotenv\n\n\
        def setup():\n    load_dotenv()\n    subprocess.run(['true'])\n\nsetup()\n";
    assert_eq!(kinds(&[("script.py", source)]), ["subprocess_execution"]);
}
