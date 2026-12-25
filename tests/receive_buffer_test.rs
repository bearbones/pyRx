use pyrx::{
    bake_program_index,
    check::{Finding, ResolvedCheckConfig, run_checks},
    workspace::SourceSelectionOptions,
};
use std::fs;

fn findings(files: &[(&str, &str)]) -> Vec<Finding> {
    let root = tempfile::tempdir().unwrap();
    for (name, source) in files {
        fs::write(root.path().join(name), source).unwrap();
    }
    let options = SourceSelectionOptions {
        project_root: Some(root.path().into()),
        no_cache: true,
        ..Default::default()
    };
    let index = bake_program_index(&options, vec![], 1).unwrap();
    let config = ResolvedCheckConfig::load_and_resolve(
        root.path(),
        None,
        Some("-all,unbounded-receive-buffer"),
    )
    .unwrap();
    run_checks(&index, &config, None, None).findings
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
        // An attribute with a similar name is not a call that closes.
        (
            "b''",
            "if self.force_close:\n    return\nself.buffer += data",
        ),
    ] {
        assert_reported(initial, body);
    }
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
        // Not a buffer that this class owns.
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
