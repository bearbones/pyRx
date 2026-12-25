use pyrx::{
    bake_program_index,
    check::{Finding, ResolvedCheckConfig, run_checks},
    workspace::SourceSelectionOptions,
};
use std::{fs, path::Path};

fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for (name, source) in files {
        fs::write(root.path().join(name), source).unwrap();
    }
    root
}

fn check(root: &Path, patch: Option<&str>) -> Vec<Finding> {
    let options = SourceSelectionOptions {
        project_root: Some(root.into()),
        no_cache: true,
        ..Default::default()
    };
    let index = bake_program_index(&options, vec![], 1).unwrap();
    let checks = Some("-all,unbounded-receive-buffer");
    let config = ResolvedCheckConfig::load_and_resolve(root, None, checks).unwrap();
    run_checks(&index, &config, None, patch).findings
}

fn findings(files: &[(&str, &str)]) -> Vec<Finding> {
    check(project(files).path(), None)
}

/// A protocol with this callback body and these other class members.
fn protocol(initial: &str, body: &str, members: &str) -> String {
    let indent = |text: &str, by: &str| -> String {
        text.lines().map(|line| format!("{by}{line}\n")).collect()
    };
    format!(
        "import asyncio\nclass Peer(asyncio.Protocol):\n    def connection_made(self, transport):\n        self.transport = transport\n        self.buffer = {initial}\n    def data_received(self, data):\n{}{}",
        indent(body, "        "),
        indent(members, "    "),
    )
}

fn assert_reported(initial: &str, body: &str) {
    let found = findings(&[("app.py", &protocol(initial, body, ""))]);
    assert_eq!(found.len(), 1, "expected a finding:\n{body}");
    assert_eq!(found[0].kind, "no_limit");
    assert_eq!(found[0].scope, "app.Peer.data_received");
    assert_eq!(found[0].entities, ["app.Peer", "self.buffer"]);
}

fn assert_silent(initial: &str, body: &str, members: &str) {
    let found = findings(&[("app.py", &protocol(initial, body, members))]);
    assert!(found.is_empty(), "unexpected {found:?}:\n{body}\n{members}");
}

#[test]
fn received_data_kept_without_a_limit_is_reported() {
    for (initial, body) in [
        ("b''", "self.buffer += data"),
        ("b''", "self.buffer = self.buffer + data"),
        ("''", "self.buffer += data.decode()"),
        ("''", "text = data.decode()\nself.buffer += text"),
        ("bytearray()", "self.buffer.extend(data)"),
        ("[]", "self.buffer.append(data)"),
        ("io.BytesIO(b'')", "self.buffer.write(data)"),
        (
            "b''",
            "self.buffer += data\nwhile b'\\n' in self.buffer:\n    line, self.buffer = self.buffer.split(b'\\n', 1)\n    self.line(line)",
        ),
        (
            "b''",
            "lines = (self.buffer + data).split(b'\\n')\nself.buffer += data",
        ),
        // The rest of a local copy is stored.
        (
            "b''",
            "joined = self.buffer + data\nwhile b'\\n' in joined:\n    line, joined = joined.split(b'\\n', 1)\nself.buffer = joined",
        ),
        // The pause is for another branch.
        (
            "b''",
            "if self.ready:\n    if self.feed(data):\n        self.transport.pause_reading()\nelse:\n    self.buffer += data",
        ),
        // Only one of the branches pauses.
        (
            "b''",
            "if self.ready:\n    self.buffer += data\n    self.transport.pause_reading()\nelse:\n    self.buffer += data",
        ),
        // An incomplete line stays in the buffer.
        (
            "bytearray()",
            "self.buffer.extend(data)\nif b'\\n' not in self.buffer:\n    return\nself.feed(self.buffer)\nself.buffer.clear()",
        ),
        (
            "bytearray()",
            "self.buffer.extend(data)\ndel self.buffer[:1]",
        ),
        ("b''", "self.buffer += data\nprint(len(self.other))"),
        (
            "b''",
            "if self.is_paused():\n    self.log()\nself.buffer += data",
        ),
        ("b''", "chunk: bytes = data\nself.buffer += chunk"),
        (
            "b''",
            "joined = self.buffer + data\nself.buffer = b''\nself.feed()\nself.buffer = joined",
        ),
        (
            "b''",
            "if self.ready:\n    self.transport.pause_reading()\n    return\nself.buffer += data",
        ),
        (
            "bytearray()",
            "try:\n    self.buffer += data\n    self.feed()\nexcept ValueError:\n    self.buffer.clear()",
        ),
        ("b''", "self.buffer = data + self.buffer"),
        ("b''", "self.buffer = self.buffer + data + b'\\n'"),
        ("deque(maxlen=None)", "self.buffer.append(data)"),
        // `break` skips the `else` suite.
        (
            "bytearray()",
            "self.buffer.extend(data)\nwhile self.scan():\n    if self.partial():\n        break\nelse:\n    self.buffer.clear()",
        ),
        ("b''", "self.buffer += data\nlogger.info('%d', len(data))"),
        ("io.BytesIO()", "return self.buffer.write(data)"),
        ("io.BytesIO()", "written = self.buffer.write(data)"),
        (
            "b''",
            "self.buffer += data\ntry:\n    if self.partial():\n        raise ValueError\nexcept ValueError:\n    return",
        ),
        (
            "b''",
            "self.offset += len(self.prefix)\nif self.offset > 9:\n    self.log()\nself.buffer += data",
        ),
        ("b''", "self.buffer += data\nself.file.close()"),
        // An attribute with a similar name is not a call that closes.
        (
            "b''",
            "if self.force_close:\n    return\nself.buffer += data",
        ),
    ] {
        assert_reported(initial, body);
    }
    // The nested class measures its own buffer.
    let members = "class Other:\n    def size(self):\n        return len(self.buffer)";
    let nested = protocol("b''", "self.buffer += data", members);
    assert_eq!(findings(&[("app.py", &nested)]).len(), 1);
    let twisted = "from twisted.internet.protocol import Protocol\nclass Body(Protocol):\n    data = b''\n    def dataReceived(self, chunk):\n        self.data += chunk\n";
    assert_eq!(findings(&[("app.py", twisted)]).len(), 1);
}

#[test]
fn limited_and_consumed_buffers_are_silent() {
    for (initial, body, members) in [
        (
            "b''",
            "self.buffer += data\nif len(self.buffer) > 4096:\n    self.fail()",
            "",
        ),
        (
            "b''",
            "self.buffer += data\nself.process()",
            "def process(self):\n    if len(self.buffer) > 4096:\n        self.fail()",
        ),
        (
            "[]",
            "self.buffer.append(data)\nif sum(map(len, self.buffer)) > 4096:\n    self.fail()",
            "",
        ),
        (
            "[]",
            "self.size += len(data)\nif self.size > 4096:\n    self.fail()\nself.buffer.append(data)",
            "",
        ),
        (
            "io.BytesIO()",
            "self.buffer.write(data)\nif self.buffer.tell() > 4096:\n    self.fail()",
            "",
        ),
        (
            "b''",
            "joined = self.buffer + data\nif len(joined) > 4096:\n    self.fail()\nself.buffer = joined",
            "",
        ),
        (
            "b''",
            "if self.ready:\n    self.feed(data)\nelse:\n    self.buffer += data\n    self.transport.pause_reading()",
            "",
        ),
        (
            "b''",
            "self.buffer += data\ntry:\n    self.parse(self.buffer)\nexcept ValueError:\n    self.transport.close()",
            "",
        ),
        (
            "b''",
            "self.buffer += data\nif not self.valid():\n    raise ValueError",
            "",
        ),
        (
            "b''",
            "self.buffer += data\nself.feed(self.buffer)\nself.buffer = b''",
            "",
        ),
        (
            "bytearray()",
            "self.buffer += data\nself.feed()\nself.buffer.clear()",
            "",
        ),
        (
            "deque()",
            "self.buffer.append(data)\nself.wake()",
            "def consume(self):\n    while self.buffer:\n        self.feed(self.buffer.popleft())",
        ),
        (
            "bytearray()",
            "self.buffer += data\nself.feed()\ndel self.buffer[:]",
            "",
        ),
        (
            "bytearray()",
            "self.buffer += data\nif self.ready:\n    self.buffer.clear()\nelse:\n    self.buffer = self.buffer[-4096:]",
            "",
        ),
        (
            "bytearray()",
            "self.buffer = bytearray()\nself.buffer.extend(data)",
            "",
        ),
        (
            "bytearray()",
            "self.buffer += data\ndel self.buffer[:-4096]",
            "",
        ),
        (
            "[]",
            "self.size = self.size + len(data)\nif self.size > 4096:\n    return\nself.buffer.append(data)",
            "",
        ),
        (
            "bytearray()",
            "try:\n    self.buffer += data\n    return self.feed()\nfinally:\n    self.buffer.clear()",
            "",
        ),
        (
            "b''",
            "joined = self.buffer + data\njoined = joined[-4096:]\nself.buffer = joined",
            "",
        ),
        (
            "b''",
            "self.buffer += data\nself.feed()\nself.buffer = data",
            "",
        ),
        (
            "bytearray()",
            "self.buffer += data\nself.buffer[:] = self.buffer[-4096:]",
            "",
        ),
        (
            "bytearray()",
            "self.buffer += data\nself.buffer[:] = b''",
            "",
        ),
        (
            "bytearray()",
            "self.buffer += data\nmatch self.state:\n    case 1:\n        self.buffer.clear()\n    case _:\n        del self.buffer[4:]",
            "",
        ),
        ("deque(maxlen=5)", "self.buffer.append(data)", ""),
        (
            "b''",
            "self.buffer += data\nself.buffer = self.buffer[-4096:]",
            "",
        ),
        (
            "b''",
            "joined = self.buffer + data\nself.buffer = joined[-LIMIT:]",
            "",
        ),
        // Not a buffer that this class owns.
        (
            "open('log', 'wb')",
            "self.buffer.write(data)",
            "def other(self):\n    buffer = b''",
        ),
        ("open('log', 'wb')", "self.buffer.write(data)", ""),
        ("Parser()", "self.buffer.append(data)", ""),
        // Only the newest data is kept.
        ("b''", "self.buffer = data", ""),
        ("0", "self.buffer += len(data)", ""),
    ] {
        assert_silent(initial, body, members);
    }
    // Not a transport protocol.
    let handler = "class Handler:\n    def __init__(self):\n        self.data = b''\n    def data_received(self, data):\n        self.data += data\n";
    assert!(findings(&[("app.py", handler)]).is_empty());
    let typing = format!(
        "from typing import Protocol\n{}",
        handler.replace("Handler", "Handler(Protocol)")
    );
    assert!(findings(&[("app.py", &typing)]).is_empty());
    let named = handler.replace("Handler", "HandlerProtocol");
    assert!(findings(&[("app.py", &named)]).is_empty());
}

#[test]
fn limits_in_related_classes_of_other_modules_count() {
    let base = "import asyncio\nclass Base(asyncio.Protocol):\n    def __init__(self):\n        self.buffer = b''\n    def check(self):\n        pass\n";
    let child = "from base import Base\nclass Peer(Base):\n    def data_received(self, data):\n        self.buffer += data\n        self.check()\n";
    let found = findings(&[("base.py", base), ("app.py", child)]);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].file.as_str(), found[0].line), ("app.py", 4));

    let limited = base.replace("pass", "if len(self.buffer) > 4096: self.stop()");
    assert!(findings(&[("base.py", &limited), ("app.py", child)]).is_empty());
}

#[test]
fn a_patch_to_a_base_class_reports_the_callback_that_depends_on_it() {
    let base = "import asyncio\nclass Base(asyncio.Protocol):\n    def __init__(self):\n        self.buffer = b''\n\nclass Other:\n    pass\n";
    let child = "from base import Base\nclass Peer(Base):\n    def data_received(self, data):\n        self.buffer += data\n";
    let root = project(&[("base.py", base), ("app.py", child)]);
    let patch =
        |line: u32| format!("--- a/base.py\n+++ b/base.py\n@@ -{line},0 +{line},1 @@\n+changed\n");
    let count = |patch: &str| check(root.path(), Some(patch)).len();
    assert_eq!(count(&patch(4)), 1);
    assert_eq!(count(&patch(7)), 0);
}
