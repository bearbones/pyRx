//! `ssrf-dns-rebinding`: a URL is checked by address and then looked up again.
use pyrx::{
    bake_program_index,
    check::{Finding, ResolvedCheckConfig, run_checks},
    workspace::SourceSelectionOptions,
};
use std::fs;

fn findings(files: &[(&str, &str)]) -> Vec<Finding> {
    let root = tempfile::tempdir().unwrap();
    for (file, contents) in files {
        let path = root.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
    let options = SourceSelectionOptions {
        project_root: Some(root.path().into()),
        no_cache: true,
        ..Default::default()
    };
    let index = bake_program_index(&options, vec![], 1).unwrap();
    let mut config = ResolvedCheckConfig::default();
    config.apply_spec_tokens(["ssrf-dns-rebinding"]).unwrap();
    let report = run_checks(&index, &config, None, None);
    assert_eq!(report.summary.failed, 0, "{files:?}");
    report.findings
}

const GUARD: &str = "
import ipaddress
import socket
from urllib.parse import urlparse

def is_blocked(address):
    return ipaddress.ip_address(address).is_private

def check_url(url):
    host = urlparse(url).hostname
    for info in socket.getaddrinfo(host, None):
        if is_blocked(info[4][0]):
            raise ValueError('private address')
";

/// Findings for a module that imports the guard above.
fn with_guard(source: &str) -> Vec<Finding> {
    findings(&[("guard.py", GUARD), ("app.py", source)])
}

#[test]
fn a_request_after_the_check_is_reported_with_both_lines() {
    let found = with_guard(
        "
import requests
from guard import check_url

def fetch(url):
    check_url(url)
    return requests.get(url, timeout=5)
",
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!((found[0].file.as_str(), found[0].line), ("app.py", 7));
    assert!(found[0].message.contains("requests.get()"));
    assert!(found[0].message.contains("'guard.check_url'"));
    let lines: Vec<_> = found[0].evidence.iter().map(|step| step.line).collect();
    assert_eq!(lines, [6, 11, 7]);
}

#[test]
fn one_check_followed_by_several_requests_is_one_finding() {
    let found = with_guard(
        "
import requests
from guard import check_url

def fetch(url, internal):
    check_url(url)
    if internal:
        return requests.get(url)
    return requests.post(url)
",
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].evidence.len(), 4);
    assert!(found[0].message.contains("as does 1 later request"));
}

#[test]
fn a_guard_without_a_lookup_or_an_address_test_does_not_count() {
    let request = "
import requests
from guard import check_url

def fetch(url):
    check_url(url)
    return requests.get(url)
";
    let by_name = "
from urllib.parse import urlparse
def check_url(url):
    if urlparse(url).hostname not in {'example.org'}:
        raise ValueError('unknown host')
";
    let reachable = "
import socket
from urllib.parse import urlparse
def check_url(url):
    socket.getaddrinfo(urlparse(url).hostname, None)
";
    for guard in [by_name, reachable] {
        assert!(findings(&[("guard.py", guard), ("app.py", request)]).is_empty());
    }
    let networks = "
import ipaddress
import socket
from urllib.parse import urlparse
BLOCKED = [ipaddress.ip_network('10.0.0.0/8')]
def check_url(url):
    address = ipaddress.ip_address(socket.gethostbyname(urlparse(url).hostname))
    if any(address in network for network in BLOCKED):
        raise ValueError('private address')
";
    assert_eq!(
        findings(&[("guard.py", networks), ("app.py", request)]).len(),
        1
    );
}

#[test]
fn the_request_must_go_to_the_checked_url_after_the_check() {
    for body in [
        "check_url(url)\n    return requests.get(other)",
        "requests.get(url)\n    check_url(url)",
        "return requests.get(url)",
        "check_url(url)",
        "check_url(url)\n    return requests.get(url, proxies=PROXIES)",
    ] {
        let source = format!(
            "
import requests
from guard import check_url
PROXIES = {{'https': 'http://egress:3128'}}

def fetch(url, other):
    {body}
"
        );
        assert!(with_guard(&source).is_empty(), "{body}");
    }
    let derived = "
import requests
from guard import check_url

def fetch(base):
    check_url(base)
    url = f'{base}/status'
    return requests.get(url)
";
    assert_eq!(with_guard(derived).len(), 1);
}

#[test]
fn sessions_are_reported_unless_they_connect_in_their_own_way() {
    let cases = [
        ("requests.Session()", 1),
        ("httpx.Client()", 1),
        ("httpx.Client(transport=Pinned())", 0),
        ("httpx.Client(**options())", 0),
        ("make_session()", 1),
        ("make_pinned_session()", 0),
        ("unknown_session()", 0),
    ];
    for (session, expected) in cases {
        let source = format!(
            "
import httpx
import requests
from requests.adapters import HTTPAdapter
from guard import check_url
from transports import Pinned, PinnedAdapter, options, unknown_session

def make_session():
    session = requests.Session()
    session.mount('https://', HTTPAdapter(max_retries=3))
    return session

def make_pinned_session():
    session = requests.Session()
    session.mount('https://', PinnedAdapter())
    return session

def fetch(url):
    check_url(url)
    session = {session}
    return session.get(url)
"
        );
        assert_eq!(with_guard(&source).len(), expected, "{session}");
    }
}

#[test]
fn asynchronous_sessions_opened_by_with_are_followed() {
    let source = "
import aiohttp
from guard import check_url

async def fetch(url):
    check_url(url)
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as response:
            return await response.text()
";
    assert_eq!(with_guard(source).len(), 1);
    let pinned = source.replace("ClientSession()", "ClientSession(connector=pinned(url))");
    assert!(with_guard(&pinned).is_empty());
}

#[test]
fn a_shared_session_passed_as_an_argument_is_followed() {
    let source = "
import requests
from concurrent.futures import ThreadPoolExecutor
from guard import check_url

POOL = ThreadPoolExecutor()
_session = None

def shared():
    global _session
    if _session is None:
        _session = requests.Session()
    return _session

def send(url, session):
    check_url(url)
    return session.post(url)

def test_delivery(url):
    session = shared()
    return send(url, session=session)

def deliver(url):
    session = shared()
    POOL.submit(send, url, session)
";
    assert_eq!(with_guard(source).len(), 1);
    // One caller passes a session that is not known to look names up itself.
    let mixed = format!("{source}\ndef other(url, pinned):\n    return send(url, pinned)\n");
    assert!(with_guard(&mixed).is_empty());
}

#[test]
fn helpers_that_check_or_send_are_followed_across_modules() {
    let http = "
import requests
def download(address):
    return requests.get(address).content
";
    let source = "
import asyncio
from guard import check_url
from http_helpers import download

def ensure_public(target):
    check_url(target)

async def fetch(url):
    await asyncio.to_thread(ensure_public, url)
    return download(url)
";
    let files = [
        ("guard.py", GUARD),
        ("http_helpers.py", http),
        ("app.py", source),
    ];
    let found = findings(&files);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].line, 11);
    assert!(found[0].message.contains("'http_helpers.download'"));
}

#[test]
fn urllib_handlers_that_open_the_connection_themselves_are_silent() {
    let source = "
import http.client
import urllib.request
from guard import check_url

class PinnedHandler(urllib.request.HTTPHandler):
    def http_open(self, request):
        return self.do_open(http.client.HTTPConnection, request)

class Redirects(urllib.request.HTTPRedirectHandler):
    pass

def fetch(url):
    check_url(url)
    opener = urllib.request.build_opener(PinnedHandler())
    return opener.open(url)
";
    assert!(with_guard(source).is_empty());
    let redirects = source.replace("build_opener(PinnedHandler())", "build_opener(Redirects())");
    assert_eq!(with_guard(&redirects).len(), 1);
}

#[test]
fn replacing_the_resolver_pins_the_address() {
    let source = "
import socket
import requests
from guard import check_url

def pin(host, address):
    socket.getaddrinfo = lambda *args, **kwargs: [(2, 1, 6, '', (address, 443))]

def fetch(url):
    check_url(url)
    pin('example.org', '93.184.216.34')
    return requests.get(url)
";
    assert!(with_guard(source).is_empty());
}

#[test]
fn a_permanent_replacement_of_the_resolver_covers_every_request() {
    let source = "
import socket
import requests
from guard import check_url

def fetch(url):
    check_url(url)
    return requests.get(url)
";
    let permanent = "
def install():
    original = socket.getaddrinfo
    def checked(*args):
        return check_all(original(*args))
    socket.getaddrinfo = checked
";
    let temporary = format!("{permanent}    run()\n    socket.getaddrinfo = original\n");
    assert_eq!(with_guard(source).len(), 1);
    assert_eq!(with_guard(&format!("{source}{permanent}")).len(), 0);
    assert_eq!(with_guard(&format!("{source}{temporary}")).len(), 1);
}

/// Findings in the body of `fetch(url, other, data)`.
fn in_fetch(body: &str) -> usize {
    let body = body.replace('\n', "\n    ");
    let source = format!(
        "
import aiohttp
import asyncio
import socket
import ipaddress
from typing import cast
import requests
from urllib.parse import urlparse as parse
from guard import check_url
from clients import SESSION, PINNED

def lookup(url):
    return socket.gethostbyname(parse(url).hostname)

def pinned(url):
    check_url(url)
    url = url.replace(parse(url).hostname, lookup(url))
    return url

def checked(policy, url):
    check_url(url)
    return url

async def fetch(url, other, data):
    {body}
"
    );
    let clients = "
import requests
from pinning import Adapter
SESSION = requests.Session()
PINNED = requests.Session()
PINNED.mount('https://', Adapter())
";
    let files = [
        ("guard.py", GUARD),
        ("clients.py", clients),
        ("app.py", &source),
    ];
    findings(&files).len()
}

#[test]
fn a_check_inside_the_requesting_function_counts() {
    let check = "address = socket.gethostbyname(parse(url).hostname)
if ipaddress.ip_address(address).is_private:
    raise ValueError()
";
    for (request, expected) in [
        ("requests.get(url)", 1),
        ("requests.get(other)", 0),
        ("requests.get(url.replace(parse(url).hostname, address))", 0),
        ("requests.get(f'https://{address}/')", 0),
        (
            "url = url.replace(parse(url).hostname, address)\nrequests.get(url)",
            0,
        ),
        ("url = url.rstrip('/')\nrequests.get(url)", 1),
    ] {
        assert_eq!(
            in_fetch(&format!("{check}{request}")),
            expected,
            "{request}"
        );
    }
}

#[test]
fn requests_are_matched_to_the_check_that_precedes_them() {
    for (body, expected) in [
        ("requests.get(url)\ncheck_url(url)", 0),
        ("check_url(url)\nrequests.get(url)\nrequests.get(url)", 1),
        (
            "check_url(url)\nrequests.get(url)\ncheck_url(url)\nrequests.get(url)",
            2,
        ),
        ("check_url(data['url'])\nrequests.get(data['url'])", 1),
        ("check_url(data['url'])\nrequests.get(data['backup'])", 0),
        (
            "check_url(url)\nawait asyncio.to_thread(requests.get, url)",
            1,
        ),
        ("check_url(url)\nSESSION.get(url)", 1),
        ("check_url(url)\nPINNED.get(url)", 0),
        ("check_url(url)\nSESSION.get(url, proxies=data)", 0),
        ("check_url(url)\naiohttp.request('GET', url)", 1),
        (
            "check_url(url)\naiohttp.request('GET', url, connector=data)",
            0,
        ),
        ("check_url(url)\nrequests.get(cast(str, url))", 1),
        (
            "check_url(url)\nurl = 'https://192.0.2.1/'\nrequests.get(url)",
            0,
        ),
        ("requests.get(checked(other, url=url))", 1),
        ("check_url(url)\nurl = other\nrequests.get(url)", 0),
        (
            "if data:\n    check_url(url)\n    return\nrequests.get(url)",
            0,
        ),
        (
            "if data:\n    check_url(url)\nelse:\n    requests.get(url)",
            0,
        ),
        ("if data:\n    check_url(url)\nrequests.get(url)", 1),
        (
            "host = parse(url).hostname\ncheck_url(url)\nrequests.get('https://' + host)",
            1,
        ),
        ("requests.get(pinned(url))", 0),
        (
            "if ipaddress.ip_address(lookup(url)).is_private:\n    raise ValueError()\nrequests.get(url)",
            1,
        ),
    ] {
        assert_eq!(in_fetch(body), expected, "{body}");
    }
}

#[test]
fn a_helper_is_reported_for_the_parameter_it_does_not_check() {
    let source = "
import requests
from guard import check_url

def helper(x, y):
    check_url(y)
    requests.get(x)

def pair(x, y):
    requests.get(x)
    requests.get(y)

def one(url, other):
    check_url(url)
    helper(url, other)

def two(url, other):
    check_url(url)
    pair(other, url)
";
    let found = with_guard(source);
    let lines = Vec::from_iter(found.iter().map(|finding| finding.line));
    assert_eq!(lines, [15, 19]);
}

#[test]
fn evidence_follows_the_calls_to_the_lookup_and_the_request() {
    let source = "
import requests
from guard import check_url

def validate(url):
    check_url(url)

def send(url):
    return requests.get(url)

def fetch(url):
    validate(url)
    return send(url)
";
    let found = with_guard(source);
    let steps = found[0].evidence.iter();
    let steps = Vec::from_iter(steps.map(|step| (step.file.as_str(), step.line)));
    let expected = [
        ("app.py", 12),
        ("app.py", 6),
        ("guard.py", 11),
        ("app.py", 13),
        ("app.py", 9),
    ];
    assert_eq!(steps, expected);
}

#[test]
fn a_method_of_another_object_is_not_the_resolver() {
    let source = "
import requests
from guard import check_url

def stub(loop):
    loop.getaddrinfo = None

def fetch(url):
    check_url(url)
    return requests.get(url)
";
    assert_eq!(with_guard(source).len(), 1);
}

#[test]
fn a_helper_may_do_only_the_lookup() {
    let source = "
import ipaddress
import socket
import requests

def addresses(host):
    return socket.gethostbyname_ex(host)[2]

def validate(host):
    if any(ipaddress.ip_address(a).is_private for a in addresses(host)):
        raise ValueError()

def fetch(host):
    validate(host)
    return requests.get(f'https://{host}/')
";
    let found = findings(&[("app.py", source)]);
    let lines = found[0].evidence.iter().map(|step| step.line);
    assert_eq!(Vec::from_iter(lines), [14, 10, 7, 15]);
}

#[test]
fn a_resolver_restored_by_a_context_manager_covers_only_its_body() {
    let source = "
import socket
import requests
from guard import check_url

class Pinned:
    def __enter__(self):
        self.original = socket.getaddrinfo
        socket.getaddrinfo = self.lookup
    def __exit__(self, *args):
        socket.getaddrinfo = self.original

def fetch(url):
    check_url(url)
    return requests.get(url)
";
    assert_eq!(with_guard(source).len(), 1);
}

#[test]
fn a_client_passed_to_a_helper_keeps_the_place_of_the_request() {
    let source = "
import requests
from guard import check_url

def send(session, url):
    return session.get(url)

def fetch(url):
    check_url(url)
    return send(requests.Session(), url)

def internal(session):
    return send(session, 'http://localhost/')
";
    let found = with_guard(source);
    let lines = found[0].evidence.iter().map(|step| step.line);
    assert_eq!(Vec::from_iter(lines), [9, 11, 10, 6]);
    let mounted = source.replace(
        "    return session.get(url)",
        "    session.mount('https://', PinnedAdapter())\n    return session.get(url)",
    );
    assert_eq!(with_guard(&mounted).len(), 0);
}

#[test]
fn a_property_of_another_object_does_not_check_the_address() {
    let source = "
import socket
import requests

def fetch(url, repo):
    socket.gethostbyname(url)
    if repo.is_private:
        return None
    return requests.get(url)
";
    assert_eq!(findings(&[("fetch.py", source)]).len(), 0);
    let with_addresses = source.replace("import socket", "import ipaddress\nimport socket");
    assert_eq!(findings(&[("fetch.py", &with_addresses)]).len(), 1);
}
