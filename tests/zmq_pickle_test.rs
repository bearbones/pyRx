//! `zmq-pickle-receive`: pickled messages on sockets other hosts can reach.
use pyrx::check::{ResolvedCheckConfig, run_checks};
use pyrx::workspace::SourceSelectionOptions;
use std::fs;

fn reported(files: &[(&str, &str)]) -> Vec<(String, u32)> {
    reported_after(files, None)
}

fn reported_after(files: &[(&str, &str)], patch: Option<&str>) -> Vec<(String, u32)> {
    let dir = tempfile::tempdir().unwrap();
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
        ResolvedCheckConfig::load_and_resolve(dir.path(), None, Some("zmq-pickle-receive"))
            .unwrap();
    let report = run_checks(&index, &config, None, patch);
    let found = report.findings.iter();
    found.map(|f| (f.file.clone(), f.line)).collect()
}

fn peer(address: &str, receive: &str) -> String {
    format!(
        "import zmq\n\n\nclass Peer:\n    def __init__(self, host):\n        self.socket = zmq.Context().socket(zmq.PULL)\n        self.socket.bind({address})\n\n    def receive(self):\n        return {receive}\n"
    )
}

#[test]
fn unpickling_from_a_network_socket_is_reported() {
    for address in [
        "f'tcp://{host}:5555'",
        "'tcp://*:5555'",
        "'tcp://' + host",
        "'tcp://localhost.example.org:5555'",
        "f'tcp://localhost{host}:5555'",
        "b'tcp://worker.example:5555'",
        "'tcp://:::5555'",
        "'tcp://[::]:5555'",
        "'tcp://' f'{host}:5555'",
        "'tcp://' + host + ':5555'",
        "'tcp://%s:5555' % host",
        "'tcp://' + 'localhost' + '.example.org:5555'",
    ] {
        let source = peer(address, "self.socket.recv_pyobj()");
        assert_eq!(
            reported(&[("peer.py", &source)]),
            [("peer.py".into(), 10)],
            "{address}"
        );
    }
}

#[test]
fn local_transports_and_other_decoders_are_accepted() {
    for address in [
        "'ipc:///tmp/peer.sock'",
        "f'inproc://{host}'",
        "'tcp://127.0.0.1:5555'",
        "f'tcp://localhost:{host}'",
        "'tcp://[::1]:5555'",
        "'tcp://[::ffff:127.0.0.1]:5555'",
        "'tcp://LOCALHOST:5555'",
        "'tcp://::1:5555'",
        "'tcp://0.0.0.0:0;127.0.0.1:5555'",
        "'tcp://' + '127.0.0.1:5555'",
        "host if host.startswith('tcp://') else None",
        "host",
    ] {
        let source = peer(address, "self.socket.recv_pyobj()");
        assert!(reported(&[("peer.py", &source)]).is_empty(), "{address}");
    }
    let json = peer("'tcp://*:5555'", "self.socket.recv_json()");
    assert!(reported(&[("peer.py", &json)]).is_empty());
    let other = "class Queue:\n    url = 'tcp://*:5555'\n\n    def get(self):\n        return self.socket.recv_pyobj()\n";
    assert!(reported(&[("queue_client.py", other)]).is_empty());
    let source = peer("'tcp://*:5555'", "self.socket.recv_pyobj()");
    assert!(reported(&[("tests/test_peer.py", &source)]).is_empty());
}

#[test]
fn a_socket_opened_by_a_base_class_is_found() {
    let base = peer("'tcp://*:5555'", "None");
    let child = "from peer import Peer\n\n\nclass Child(Peer):\n    def read(self):\n        return self.socket.recv_pyobj()\n";
    let files = [("peer.py", &*base), ("child.py", child)];
    assert_eq!(reported(&files), [("child.py".into(), 6)]);
    let qualified = child
        .replace("from peer import Peer", "import peer")
        .replace("(Peer)", "(peer.Peer)");
    let files = [("peer.py", &*base), ("child.py", &*qualified)];
    assert_eq!(reported(&files), [("child.py".into(), 6)]);
    let middle = "import peer\n\n\nclass Middle(peer.Peer):\n    pass\n";
    let grandchild = child
        .replace("from peer import Peer", "from middle import Middle")
        .replace("(Peer)", "(Middle)");
    let files = [
        ("peer.py", &*base),
        ("middle.py", middle),
        ("child.py", &*grandchild),
    ];
    assert_eq!(reported(&files), [("child.py".into(), 6)]);
    let api = "from peer import Peer as Base\n";
    let exported = child
        .replace("from peer import Peer", "import api")
        .replace("(Peer)", "(api.Base)");
    let files = [
        ("peer.py", &*base),
        ("api.py", api),
        ("child.py", &*exported),
    ];
    assert_eq!(reported(&files), [("child.py".into(), 6)]);
    let unrelated = child.replace("(Peer)", "");
    let files = [("peer.py", &*base), ("child.py", &*unrelated)];
    assert!(reported(&files).is_empty());
}

#[test]
fn a_patch_that_opens_the_socket_to_the_network_is_reported() {
    let source = peer("'tcp://*:5555'", "self.socket.recv_pyobj()");
    let patch = |line: u32| {
        format!("--- a/peer.py\n+++ b/peer.py\n@@ -{line},1 +{line},1 @@\n-old\n+new\n")
    };
    let files = [("peer.py", &*source)];
    let found = |line| reported_after(&files, Some(&patch(line)));
    assert_eq!(found(7), [("peer.py".into(), 10)]);
    assert!(found(1).is_empty());

    let constant = "import zmq\n\nADDRESS = 'tcp://*:5555'\n\n\ndef receive(socket):\n    return socket.recv_pyobj()\n";
    let files = [("peer.py", constant)];
    assert_eq!(
        reported_after(&files, Some(&patch(3))),
        [("peer.py".into(), 7)]
    );

    let child = "from peer import Peer\n\n\nclass Child(Peer):\n    limit = 1\n\n    def read(self):\n        return self.socket.recv_pyobj()\n";
    let base = peer("'tcp://*:5555'", "None");
    let files = [
        ("base/__init__.py", ""),
        ("base/peer.py", &*base),
        ("peer.py", &child.replace("from peer", "from base.peer")),
    ];
    assert_eq!(
        reported_after(&files, Some(&patch(4))),
        [("peer.py".into(), 8)]
    );

    // The module of the subclass has an address of its own.
    let child = "import zmq\nfrom peer import Peer\n\nSTATUS = 'tcp://*:7777'\n\n\nclass Child(Peer):\n    def read(self):\n        return self.socket.recv_pyobj()\n";
    let base = peer("'tcp://*:5555'", "None");
    let files = [("peer.py", &*base), ("child.py", child)];
    assert_eq!(
        reported_after(&files, Some(&patch(7))),
        [("child.py".into(), 9)]
    );
}

#[test]
fn options_defaults_and_rebound_imports_are_read() {
    let option = "import click\nimport zmq as z\n\n@click.option('--endpoint', default='tcp://*:5555')\ndef main(endpoint):\n    socket = z.Context().socket(z.PULL)\n    socket.bind(endpoint)\n    return socket.recv_pyobj()\n\ndef pack(data):\n    import zlib as z\n    return z.compress(data)\n";
    assert_eq!(reported(&[("main.py", option)]), [("main.py".into(), 8)]);
}
