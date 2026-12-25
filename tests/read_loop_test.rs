use pyrx::{
    bake_program_index,
    check::{Finding, ResolvedCheckConfig, run_checks},
    workspace::SourceSelectionOptions,
};
use std::fs;

fn report(source: &str, stale: bool) -> pyrx::check::CheckRunReport {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("app.py");
    fs::write(&file, source).unwrap();
    let options = SourceSelectionOptions {
        project_root: Some(root.path().into()),
        no_cache: true,
        ..Default::default()
    };
    let index = bake_program_index(&options, vec![], 1).unwrap();
    if stale {
        fs::write(&file, format!("{source}\n")).unwrap();
    }
    let config =
        ResolvedCheckConfig::load_and_resolve(root.path(), None, Some("-all,stalled-read-loop"))
            .unwrap();
    run_checks(&index, &config, None, None)
}

/// Findings for a function `run(f, sock, n, out)` with this body.
fn findings(body: &str) -> Vec<Finding> {
    let body: String = body.lines().map(|line| format!("    {line}\n")).collect();
    report(
        &format!("from other import IMPORTED\nEOF = b''\ndef run(f, sock, n, out):\n{body}"),
        false,
    )
    .findings
}

fn assert_stalls(body: &str) {
    let found = findings(body);
    assert_eq!(found.len(), 1, "expected a finding:\n{body}");
    assert_eq!(found[0].kind, "eof_ignored", "{body}");
}

fn assert_silent(body: &str) {
    let found = findings(body);
    assert!(found.is_empty(), "unexpected {found:?}:\n{body}");
}

#[test]
fn loops_that_ignore_the_end_of_input_are_reported() {
    for body in [
        "data = b''\nwhile len(data) < n:\n    data += sock.recv(n - len(data))",
        "data = b''\nwhile len(data) < n:\n    data = data + sock.recv(4096)",
        "data = b''\nwhile not data.endswith(b'\\n'):\n    data += f.read(1)",
        "data = b''\nwhile b'\\r\\n' not in data:\n    chunk = sock.recv(10)\n    data += chunk",
        "data = b''\nwhile data.find(b'\\r\\n') == -1:\n    data += sock.recv(10)",
        "c = f.read(1)\nwhile c != b'\\0':\n    out.write(c)\n    c = f.read(1)",
        "left = n\nwhile left > 0:\n    chunk = f.read(min(left, 512))\n    out.write(chunk)\n    left -= len(chunk)",
        "chunks = []\nwhile len(b''.join(chunks)) < n:\n    chunks.append(sock.recv(512))",
        "data = b''\nwhile len(data) < n:\n    chunk = sock.recv(512)\n    if not chunk:\n        continue\n    data += chunk",
        "while True:\n    line = f.readline()\n    if line.startswith('END'):\n        break\n    out.write(line)",
        "while True:\n    try:\n        value = int(f.readline())\n        break\n    except ValueError:\n        print('not a number')",
        "import json\nwhile True:\n    try:\n        message = json.loads(f.readline())\n    except json.JSONDecodeError:\n        continue\n    return message",
        "while (line := f.readline()) != 'END\\n':\n    print(line)",
        "data = b''\nwhile len(data) == 0:\n    data = f.read(1)",
        "while True:\n    try:\n        return int(f.readline())\n    except ValueError:\n        continue",
        // A counter that nothing tests does not stop the loop.
        "count = 0\nwhile True:\n    line = f.readline()\n    count += 1\n    if line == 'END\\n':\n        break",
        "a = b = c = d = e = g = h = 'x'\nwhile True:\n    a = b; b = c; c = d; d = e; e = g; g = h\n    h = f.readline()\n    if a == 'END':\n        break",
        "data = b''\nwhile len(data) < n:\n    data += f.read(n=n - len(data))",
    ] {
        assert_stalls(body);
    }
}

#[test]
fn loops_that_leave_at_the_end_of_input_are_silent() {
    for body in [
        "data = b''\nwhile len(data) < n:\n    chunk = sock.recv(n - len(data))\n    if not chunk:\n        raise EOFError\n    data += chunk",
        "while True:\n    chunk = f.read(512)\n    if len(chunk) == 0:\n        break\n    out.write(chunk)",
        "while True:\n    chunk = f.read(512)\n    out.write(chunk)\n    if len(chunk) < 512:\n        break",
        "while True:\n    chunk = f.read(n)\n    out.write(chunk)\n    if len(chunk) != n:\n        return",
        "while chunk := f.read(512):\n    out.write(chunk)",
        "chunk = f.read(512)\nwhile chunk:\n    out.write(chunk)\n    chunk = f.read(512)",
        "while True:\n    line = f.readline()\n    if line in ('', '\\n'):\n        break",
        "while True:\n    line = f.readline()\n    if not line.strip():\n        return",
        "while True:\n    kind = f.read(1)[0]\n    print(kind)",
        "while True:\n    size = int(f.readline())\n    print(size)",
        "while True:\n    line = f.readline()\n    if line == b'' or line == b'\\n':\n        break",
        "tries = 0\nwhile tries < 10:\n    f.read(1)\n    tries += 1",
        "while True:\n    line = f.readline()\n    out[int(line)] = True",
        // No progress is tested through a saved length or position.
        "data = b''\nwhile len(data) < n:\n    before = len(data)\n    data += f.read(n - before)\n    if len(data) == before:\n        break",
        "while True:\n    before = f.tell()\n    f.read(1)\n    if f.tell() == before:\n        break",
        "while True:\n    chunk = f.read(1)\n    if chunk == EOF:\n        break",
        "while True:\n    chunk = f.read(1)\n    if chunk == IMPORTED:\n        break",
        // The empty value raises an exception.
        "while True:\n    print(f'{int(f.readline())}')",
        "while True:\n    line = f.readline()\n    record = {'value': int(line)}",
        "while True:\n    key, *values = f.readline().split()",
        "while True:\n    print(min(f.read(1)))",
        "while True:\n    line = f.readline() or None\n    if line is None:\n        break",
        // An index that moves past the end raises.
        "i = 0\nwhile True:\n    out.write(n[i])\n    i += 1\n    f.read(1)",
    ] {
        assert_silent(body);
    }
}

#[test]
fn loops_whose_end_is_decided_elsewhere_are_silent() {
    for body in [
        // Something else may stop the loop, wait, or raise.
        "while f.active:\n    out.write(f.stream.read(1))",
        "import time\nwhile True:\n    line = f.readline()\n    if not line:\n        time.sleep(1)\n        continue\n    print(line)",
        "while True:\n    handle(f.readline())",
        "data = b''\ntry:\n    while len(data) < n:\n        data += f.read(1)\nexcept EOFError:\n    pass",
        // A serial port returns nothing on a timeout.
        "data = b''\nwhile len(data) < n:\n    data += f.serial.read(1)",
        // Not the signature of a stream method.
        "data = b''\nwhile len(data) < n:\n    data += sock.recv(True, count=n - len(data))",
        "data = b''\nwhile len(data) < n:\n    data += sock.recv()",
        // The reader reports its end in another way.
        "while True:\n    item = f.read(1)\n    if item is None:\n        break",
        // Another value may equal the empty read.
        "while True:\n    line = f.readline()\n    if line == out.sentinel:\n        break",
        // Each iteration waits for a request.
        "while True:\n    size = out.get()\n    if size is None:\n        break\n    print(f.read(size))",
        // The two conditions cannot both keep the loop running.
        "data = b''\nwhile len(data) < n:\n    data += f.read(n - len(data))\n    if n > len(data):\n        raise EOFError",
        "data = b''\nwhile len(data) < n:\n    data += f.read(1)\n    if not len(data) >= n:\n        return",
    ] {
        assert_silent(body);
    }
}

#[test]
fn rereading_the_end_after_a_backward_seek_is_reported() {
    let line = "line = f.read(20)\nwhile line[0] in b'\\r\\n':\n    f.seek(-20 + 1, 1)\n    line = f.read(20)";
    let found = findings(line);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, "seek_reread");
    assert_eq!((found[0].line, found[0].column), (5, 5));

    assert_silent(&format!(
        "{line}\n    if len(line) != 20:\n        raise ValueError"
    ));
    // Only 19 bytes remain, so the index raises.
    assert_silent(&line.replace("line[0]", "line[19]"));
    // Reading moves the position.
    assert_silent(
        "while True:\n    f.seek(-1, 1)\n    before = f.tell()\n    f.read(1)\n    if f.tell() != before:\n        break",
    );
    // `chunk` is empty in the first iteration at the end and holds the last byte afterwards.
    let settles_late = findings("while True:\n    chunk = f.read(1)\n    f.seek(-1, 1)");
    assert_eq!(settles_late.len(), 1);
    assert_eq!(settles_late[0].kind, "seek_reread");
    // Walking backwards makes progress.
    assert_silent("c = f.read(1)\nwhile c in b' \\n':\n    f.seek(-2, 1)\n    c = f.read(1)");
}

#[test]
fn a_source_changed_after_indexing_is_reported_as_unanalyzed() {
    let source = "def run(f):\n    while True:\n        f.read(1)\n";
    assert_eq!(report(source, false).findings.len(), 1);
    let stale = report(source, true);
    assert!(stale.findings.is_empty());
    assert_eq!(stale.modules[0].status, "failed");
}

#[test]
fn a_merged_index_does_not_depend_on_the_order_of_its_inputs() {
    let root = tempfile::tempdir().unwrap();
    let pyrx = |args: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_pyrx"))
            .args(args)
            .current_dir(root.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    for name in ["a", "b"] {
        fs::create_dir(root.path().join(name)).unwrap();
        fs::write(root.path().join(name).join(format!("{name}.py")), "x = 1\n").unwrap();
        // Both roots have a different module with this name.
        let shared = format!("def {name}(): pass\n");
        fs::write(root.path().join(name).join("app.py"), shared).unwrap();
        let index = format!("{name}.pyrx");
        pyrx(&[
            "megascope",
            "index",
            "--project-root",
            name,
            "--index",
            &index,
        ]);
    }
    for [first, second, output] in [
        ["a.pyrx", "b.pyrx", "ab.pyrx"],
        ["b.pyrx", "a.pyrx", "ba.pyrx"],
    ] {
        pyrx(&[
            "megascope",
            "merge",
            "--input",
            first,
            "--input",
            second,
            "--output",
            output,
        ]);
    }
    assert_eq!(
        fs::read(root.path().join("ab.pyrx")).unwrap(),
        fs::read(root.path().join("ba.pyrx")).unwrap()
    );
}
