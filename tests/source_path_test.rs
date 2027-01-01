use pyrx::workspace::{SourceSelectionOptions, WorkspaceConfig, select_sources};
use std::{fs, path::Path, process::Command};

fn write(root: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

/// Not in the default directory for temporary files, which can be inside a checkout: a
/// project marker above the files would become the root.
fn package() -> tempfile::TempDir {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    write(
        root.path(),
        &[
            ("scanner/__init__.py", ""),
            ("scanner/cli.py", "def main():\n    pass\n"),
            ("scanner/sub/__init__.py", ""),
            ("scanner/sub/deep.py", "from ..cli import main\n"),
            ("plain/tool.py", "x = 1\n"),
        ],
    );
    root
}

/// The file and module name of each analyzed module.
fn check(directory: &Path, args: &[&str]) -> Vec<(String, String)> {
    let output = Command::new(env!("CARGO_BIN_EXE_pyrx"))
        .args(["check", "--no-cache", "--format", "json"])
        .args(args)
        .current_dir(directory)
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {errors}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let modules = report["modules"].as_array().unwrap().iter();
    modules
        .map(|module| {
            assert_eq!(module["status"], "analyzed", "{args:?}: {module}");
            let text = |key: &str| module[key].as_str().unwrap().to_string();
            (text("file"), text("module"))
        })
        .collect()
}

fn module(file: &str, name: &str) -> Vec<(String, String)> {
    vec![(file.into(), name.into())]
}

#[test]
fn a_source_file_is_found_and_named_from_any_directory() {
    let root = package();
    let root = root.path();
    let cli = module("scanner/cli.py", "scanner.cli");
    let deep = module("scanner/sub/deep.py", "scanner.sub.deep");

    assert_eq!(check(root, &["--source", "scanner/cli.py"]), cli);
    assert_eq!(check(root, &["--source", "./scanner/cli.py"]), cli);
    assert_eq!(check(root, &["--source", "scanner/sub/deep.py"]), deep);
    assert_eq!(check(&root.join("scanner"), &["--source", "cli.py"]), cli);
    assert_eq!(
        check(&root.join("plain"), &["--source", "../scanner/cli.py"]),
        cli
    );

    let absolute = |file: &str| root.join(file).to_str().unwrap().to_string();
    assert_eq!(check(root, &["--source", &absolute("scanner/cli.py")]), cli);
    let nested = absolute("scanner/sub/deep.py");
    assert_eq!(check(Path::new("/"), &["--source", &nested]), deep);

    // Not in a package.
    let tool = module("tool.py", "tool");
    assert_eq!(check(root, &["--source", "plain/tool.py"]), tool);
}

#[test]
fn several_sources_and_directories_keep_their_package_names() {
    let root = package();
    let root = root.path();
    let sources = [
        "--source",
        "scanner/sub/deep.py",
        "--source",
        "scanner/cli.py",
    ];
    let names = |modules: Vec<(String, String)>| -> Vec<String> {
        modules.into_iter().map(|(_, name)| name).collect()
    };
    assert_eq!(
        names(check(root, &sources)),
        ["scanner.cli", "scanner.sub.deep"]
    );

    // Without a common package, names start at the directory that contains all sources.
    let mixed = ["scanner/cli.py", "plain/tool.py", "scanner/sub/deep.py"];
    for first in 0..mixed.len() {
        let mut args = Vec::new();
        for index in 0..mixed.len() {
            args.extend(["--source", mixed[(first + index) % mixed.len()]]);
        }
        let found = names(check(root, &args));
        assert_eq!(found, ["plain.tool", "scanner.cli", "scanner.sub.deep"]);
    }

    let all = ["scanner", "scanner.cli", "scanner.sub", "scanner.sub.deep"];
    assert_eq!(names(check(root, &["--source", "scanner"])), all);
    assert_eq!(names(check(root, &["--source", "scanner/sub"])), all[2..]);
    for (directory, source) in [("scanner", "."), ("scanner/sub", "..")] {
        let found = names(check(&root.join(directory), &["--source", source]));
        assert_eq!(found, all, "{source}");
    }
}

#[test]
fn a_relative_source_does_not_depend_on_the_project_root() {
    let root = package();
    let root = root.path();
    // The root is above the working directory, given or found by its marker.
    let explicit = ["--project-root", "..", "--source", "sub/deep.py"];
    let deep = module("scanner/sub/deep.py", "scanner.sub.deep");
    assert_eq!(check(&root.join("scanner"), &explicit), deep);

    let below = ["--project-root", "scanner", "--source", "scanner/cli.py"];
    assert_eq!(check(root, &below), module("cli.py", "cli"));

    // Checks that read the source again must find a file outside the root.
    let outside = ["--project-root", "plain", "--checks", "stalled-read-loop"];
    let outside = [&outside[..], &["--source", "scanner/cli.py"]].concat();
    assert_eq!(
        check(root, &outside),
        module("../scanner/cli.py", "scanner.cli")
    );

    write(root, &[("pyproject.toml", "[project]\nname = 'x'\n")]);
    let found = check(&root.join("scanner"), &["--source", "sub/deep.py"]);
    assert_eq!(found, deep);
    let tool = check(&root.join("plain"), &["--source", "tool.py"]);
    assert_eq!(tool, module("plain/tool.py", "plain.tool"));
}

#[test]
fn discovery_from_an_unmarked_file_uses_its_directory() {
    let root = package();
    let config = WorkspaceConfig::discover(&root.path().join("plain/tool.py"));
    let expected = root.path().join("plain").canonicalize().unwrap();
    assert_eq!(config.project_root, expected);

    // An empty `.git` directory is not a repository.
    fs::create_dir(root.path().join(".git")).unwrap();
    let config = WorkspaceConfig::discover(&root.path().join("plain/tool.py"));
    assert_eq!(config.project_root, expected);

    // A repository, and a linked worktree.
    let repository = root.path().canonicalize().unwrap();
    write(root.path(), &[(".git/HEAD", "ref: refs/heads/main\n")]);
    let config = WorkspaceConfig::discover(&root.path().join("plain/tool.py"));
    assert_eq!(config.project_root, repository);
    write(root.path(), &[("plain/.git", "gitdir: elsewhere\n")]);
    let config = WorkspaceConfig::discover(&root.path().join("plain/tool.py"));
    assert_eq!(config.project_root, expected);

    // The tests run in the root of this repository.
    let config = WorkspaceConfig::discover(Path::new("Cargo.toml"));
    let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    assert_eq!(config.project_root, expected);
}

#[test]
fn skills_outside_the_selected_directories_are_ignored() {
    let root = package();
    let skill = |name: &str| {
        let (text, script) = (format!("{name}/SKILL.md"), format!("{name}/scripts/run.py"));
        write(root.path(), &[(&text, ""), (&script, "")]);
    };
    skill("unrelated");
    skill("plain");
    let sources = ["plain/tool.py", "scanner/cli.py"].map(|source| root.path().join(source));
    let options = SourceSelectionOptions {
        sources: sources.to_vec(),
        ..Default::default()
    };
    let (config, _) = select_sources(&options).unwrap();
    let expected = ["plain.scripts.run.<module>", "plain.scripts.run.main"];
    assert_eq!(config.entry_points, expected);
}

#[test]
fn bare_file_name_finds_the_check_config_of_a_parent_directory() {
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let root = root.path();
    write(
        root,
        &[
            (".git/HEAD", "ref: refs/heads/main\n"),
            (".pyrx.toml", "disable = ['broad-catch-swallow']\n"),
            (
                "pkg/mod.py",
                "def run():\n    try:\n        return 2\n    except Exception:\n        return 0\n",
            ),
        ],
    );
    for (directory, source) in [
        (root.to_path_buf(), "pkg/mod.py"),
        (root.join("pkg"), "mod.py"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_pyrx"))
            .args(["check", "--no-cache", "--format", "json", source])
            .current_dir(directory)
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["findings"].as_array().unwrap().len(), 0, "{source}");
    }
}
