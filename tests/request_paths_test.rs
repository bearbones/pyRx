//! `request-path-traversal`: request values joined into file paths.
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
    config
        .apply_spec_tokens(["request-path-traversal"])
        .unwrap();
    let report = run_checks(&index, &config, None, None);
    assert_eq!(report.summary.failed, 0, "{files:?}");
    report.findings
}

const HEADER: &str = "
import os
import shutil
import uuid
from pathlib import Path
from fastapi import APIRouter, Body, Depends, File, Query, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, field_validator
router = APIRouter()
ROOT = Path('/srv/files')
";

fn count(source: &str) -> usize {
    findings(&[("app.py", &format!("{HEADER}{source}"))]).len()
}

/// An upload handler with `body` before the file is written to `target`.
fn upload(body: &str) -> usize {
    count(&format!(
        "
@router.post('/files')
async def upload(file: UploadFile = File(...)):
    {body}
    with open(target, 'wb') as out:
        out.write(await file.read())
"
    ))
}

#[test]
fn an_upload_name_joined_to_a_directory_is_reported() {
    let source = format!(
        "{HEADER}
@router.post('/files')
async def upload(file: UploadFile = File(...)):
    target = ROOT / file.filename
    with open(target, 'wb') as out:
        out.write(await file.read())
"
    );
    let found = findings(&[("app.py", &source)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].line, 15);
    assert!(found[0].message.contains("'file.filename'"));
    let lines = Vec::from_iter(found[0].evidence.iter().map(|step| step.line));
    assert_eq!(lines, [14, 15]);
}

#[test]
fn joins_are_recognized_in_every_form() {
    for target in [
        "os.path.join('/srv', file.filename)",
        "os.path.abspath(os.path.join('/srv', file.filename.strip()))",
        "ROOT.joinpath('a', file.filename)",
        "Path('/srv', file.filename)",
        "f'/srv/{file.filename}'",
        "'/srv/' + file.filename",
        "ROOT / (file.filename or 'unnamed')",
        "str(ROOT / file.filename.replace(' ', '_'))",
        "ROOT / file.filename.replace('.txt', '.md')",
        "ROOT / file.filename.replace('\\\\', '/')",
    ] {
        assert_eq!(upload(&format!("target = {target}")), 1, "{target}");
    }
}

#[test]
fn names_that_cannot_leave_the_directory_are_not_reported() {
    for target in [
        "ROOT / os.path.basename(file.filename)",
        "ROOT / Path(file.filename).name",
        "ROOT / secure_filename(file.filename)",
        "ROOT / f'{uuid.uuid4()}_{file.filename}'",
        "ROOT / (uuid.uuid4().hex + Path(file.filename).suffix)",
        "ROOT / file.filename.replace('/', '_')",
        "ROOT / file.filename.replace('../', '')",
        "ROOT / file.filename.split('/')[-1]",
        "file.filename",
        "ROOT / 'fixed'",
    ] {
        assert_eq!(upload(&format!("target = {target}")), 0, "{target}");
    }
}

#[test]
fn a_check_after_the_operation_comes_too_late() {
    let read = "
@router.get('/files')
async def read(name: str):
    path = ROOT / name
    data = path.read_bytes()
    path.resolve().relative_to(ROOT)
    return data
";
    assert_eq!(count(read), 1);
    let looped = "
@router.get('/files')
async def read(name: str):
    for attempt in range(3):
        if attempt:
            return open(ROOT / name).read()
        validate(name)
";
    assert_eq!(count(looped), 0);
}

#[test]
fn an_assignment_after_a_loop_does_not_reach_the_loop() {
    let source = "
@router.get('/files')
async def read(name: str):
    path = ROOT / 'fixed'
    for attempt in range(3):
        open(path)
    path = ROOT / name
";
    assert_eq!(count(source), 0);
    let inside = source.replace("    path = ROOT / name", "        path = ROOT / name");
    assert_eq!(count(&inside), 1);
}

#[test]
fn checks_apply_to_repeated_reads_of_a_request_value() {
    let header = "
from flask import Flask, request
app = Flask(__name__)
@app.route('/')
def read():
";
    let read = "    return open('/srv/' + request.args['name']).read()\n";
    let check = "    if request.args['name'] not in NAMES:\n        raise ValueError()\n";
    let found = |body: &str| findings(&[("app.py", &format!("{header}{body}"))]).len();
    assert_eq!(found(read), 1);
    assert_eq!(found(&format!("{check}{read}")), 0);
    let other_quotes = check.replace("args['name']", "args.get(\"name\")");
    assert_eq!(found(&format!("{other_quotes}{read}")), 0);
    let number = read.replace("args['name']", "args.get('name', type=int)");
    assert_eq!(found(&number), 0);
    assert_eq!(
        found(&format!("{}{read}", check.replace("name", "kind"))),
        1
    );
}

#[test]
fn validators_of_a_base_model_apply_to_fields_of_its_subclasses() {
    let source = "
class Base(BaseModel):
    @field_validator('name', check_fields=False)
    def check(cls, value):
        return value
class Payload(Base):
    name: str
@router.post('/files')
def read(data: Payload):
    return open(ROOT / data.name)
";
    assert_eq!(count(source), 0);
    assert_eq!(count(&source.replace("'name'", "'other'")), 1);
}

#[test]
fn unbound_path_methods_take_the_path_as_an_argument() {
    let source = "
@router.get('/files')
def read(name: str):
    return Path.read_text(ROOT / name)
";
    assert_eq!(count(source), 1);
}

#[test]
fn helpers_that_call_each_other_twice_are_summarized_once() {
    let mut source = "def f0(s):\n    return s.strip()\n".to_string();
    for n in 1..40 {
        let inner = n - 1;
        source += &format!("def f{n}(s):\n    return f{inner}(f{inner}(s))\n");
    }
    source += "
@router.get('/files')
def read(name: str):
    return open(ROOT / f39(name))
";
    let found = findings(&[("app.py", &format!("{HEADER}{source}"))]);
    assert_eq!(found.len(), 1);
    assert!(found[0].evidence.iter().any(|step| step.callee == "app.f0"));
}

#[test]
fn a_test_of_the_name_or_path_is_a_check() {
    let join = "target = ROOT / file.filename\n    ";
    for check in [
        "if '..' in file.filename:\n        raise ValueError()",
        "target = ROOT / os.path.basename(file.filename)",
        "file.filename = os.path.basename(file.filename)\n    target = ROOT / file.filename",
        "if not target.resolve().is_relative_to(ROOT):\n        raise ValueError()",
        "target.resolve().relative_to(ROOT)",
        "if not str(target).startswith(str(ROOT)):\n        raise ValueError()",
        "assert os.path.commonpath([ROOT, target]) == str(ROOT)",
        "validate_name(file.filename)",
    ] {
        assert_eq!(upload(&format!("{join}{check}")), 0, "{check}");
    }
    for other in [
        "if not file.filename:\n        raise ValueError()",
        "if type(file.filename) != str:\n        raise ValueError()",
        "log_unchecked(file.filename)",
        "if file.filename is None:\n        raise ValueError()",
        "if not file.filename.endswith('.csv'):\n        raise ValueError()",
        "if not file.filename.upper().endswith('.CSV'):\n        raise ValueError()",
        "if target.exists():\n        raise ValueError()",
        "if os.path.isfile(target):\n        raise ValueError()",
        "if target.resolve().exists():\n        raise ValueError()",
        "size = len(file.filename)\n    if size > 30:\n        raise ValueError()",
    ] {
        assert_eq!(upload(&format!("{join}{other}")), 1, "{other}");
    }
}

#[test]
fn a_check_inside_a_called_function_counts() {
    let source = "
def confine(path):
    if ROOT not in path.resolve().parents:
        raise ValueError(path)
def target_of(name):
    return ROOT / name
@router.post('/files')
async def upload(file: UploadFile):
    target = target_of(file.filename)
    confine(target)
    target.write_bytes(await file.read())
";
    assert_eq!(count(source), 0);
    assert_eq!(count(&source.replace("    confine(target)\n", "")), 1);
}

#[test]
fn the_path_is_followed_into_called_functions() {
    let storage = "
from pathlib import Path
class Storage:
    root = Path('/srv')
    def save(self, name, data):
        self.write(name, data)
    def write(self, name, data):
        (self.root / name).write_bytes(data)
storage = Storage()
def store(name, data):
    path = storage.root / name
    path.write_bytes(data)
def delete(name):
    path = storage.root / name
    path.unlink()
";
    let app = "
from fastapi import FastAPI, UploadFile
from storage import store, delete
app = FastAPI()
@app.post('/files')
async def upload(file: UploadFile):
    name = file.filename
    store(name, await file.read())
    delete(name)
";
    let found = findings(&[("storage.py", storage), ("app.py", app)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!((found[0].file.as_str(), found[0].line), ("storage.py", 12));
    assert!(found[0].message.contains("(app.py:7) and 1 other place"));
}

#[test]
fn route_parameters_that_take_any_text_are_covered() {
    let route = |path: &str, param: &str| {
        count(&format!(
            "
@router.get('{path}')
async def read({param}):
    return FileResponse(os.path.join('/srv', name))
"
        ))
    };
    for (path, param) in [
        ("/files", "name: str"),
        ("/files", "name: str = Query(...)"),
        ("/files", "name: str | None = None"),
        ("/files/{name:path}", "name: str"),
    ] {
        assert_eq!(route(path, param), 1, "{path} {param}");
    }
    for (path, param) in [
        // One path segment cannot contain a slash.
        ("/files/{name}", "name: str"),
        ("/files", "name: int"),
        ("/files", "name: Literal['a', 'b']"),
        ("/files", "name: str = Depends(checked_name)"),
        ("/files", "name: str = Query(..., pattern='^[a-z]+$')"),
        (
            "/files/{name:path}",
            "name: str = Query(..., pattern='^[a-z]+$')",
        ),
        ("/files", "name: Annotated[str, Depends(checked_name)]"),
        ("/files", "name: Annotated[()]"),
    ] {
        assert_eq!(route(path, param), 0, "{path} {param}");
    }
    let plain = "
def read(name: str):
    return FileResponse(os.path.join('/srv', name))
";
    assert_eq!(count(plain), 0);
}

#[test]
fn body_models_are_covered_unless_a_validator_checks_the_field() {
    let source = "
class Request(BaseModel):
    name: str
    size: int = 0
@router.post('/read')
async def read(request: Request):
    return FileResponse(ROOT / request.name)
";
    assert_eq!(count(source), 1);
    assert_eq!(
        count(&source.replace("request.name", "str(request.size)")),
        0
    );
    let injected = source.replace("request: Request", "request: Request = Depends(settings)");
    assert_eq!(count(&injected), 0);
    let validator = "    size: int = 0
    @field_validator('name')
    def check_name(cls, value):
        return value
";
    assert_eq!(count(&source.replace("    size: int = 0\n", validator)), 0);
}

#[test]
fn flask_and_aiohttp_requests_are_covered() {
    let flask = "
import os
from flask import Flask, request, send_file, send_from_directory
app = Flask(__name__)
@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    file.save(os.path.join('/srv', file.filename))
@app.route('/read')
def read():
    return send_file(os.path.join('/srv', request.args.get('name')))
@app.route('/raw/<path:name>')
def raw(name):
    return open('/srv/' + name).read()
@app.route('/one/<name>')
def one(name):
    return open('/srv/' + name).read()
@app.route('/safe/<path:name>')
def safe(name):
    return send_from_directory('/srv', name)
";
    let found = findings(&[("app.py", flask)]);
    let lines = Vec::from_iter(found.iter().map(|finding| finding.line));
    assert_eq!(lines, [8, 11, 14], "{found:?}");
}

#[test]
fn a_name_that_must_be_known_is_not_reported() {
    let source = "
@router.get('/read')
async def read(name: str):
    record = find(name)
    if record is None:
        raise ValueError()
    return FileResponse(ROOT / name)
";
    assert_eq!(count(source), 0);
    assert_eq!(count(&source.replace("record is None", "SLOW")), 1);
}

#[test]
fn functions_that_call_each_other_end_the_search() {
    let source = "
def first(name, depth):
    return second(ROOT / name, depth)
def second(name, depth):
    if depth:
        return first(name, depth - 1)
    return name
@router.get('/read')
async def read(name: str):
    return FileResponse(first(name, 3))
";
    assert_eq!(count(source), 1);
}

/// A handler that takes any text as `name`.
fn handler(body: &str) -> String {
    format!(
        "
@router.get('/files')
async def handle(name: str):
    {body}
"
    )
}

#[test]
fn every_file_operation_is_covered() {
    for body in [
        "await asyncio.to_thread(os.remove, ROOT / name)",
        "await asyncio.to_thread((ROOT / name).read_text)",
        "(ROOT / 'temporary').rename(ROOT / name)",
        "(ROOT / name).replace(ROOT / 'fixed')",
        "shutil.move(ROOT / 'temporary', ROOT / name)",
    ] {
        assert_eq!(count(&handler(body)), 1, "{body}");
    }
    let text = "(ROOT / name).replace('a', 'b')";
    assert_eq!(count(&handler(text)), 0);
}

#[test]
fn a_parameter_counts_until_it_is_replaced() {
    for (body, expected) in [
        ("name = 'fixed'\n    open(ROOT / name)", 0),
        ("name = name.strip()\n    open(ROOT / name)", 1),
        ("if SAFE:\n        name = 'fixed'\n    open(ROOT / name)", 1),
        ("open(ROOT / name)\n    name = 'fixed'", 1),
    ] {
        assert_eq!(count(&handler(body)), expected, "{body}");
    }
}

#[test]
fn helpers_that_build_or_read_the_name_are_followed() {
    let build = "
def build(name):
    return ROOT / name
";
    for body in [
        "name = build(name)\n    return open(name)",
        "target = build(name)\n    if not target.exists():\n        raise ValueError()\n    open(target)",
    ] {
        assert_eq!(count(&format!("{build}{}", handler(body))), 1, "{body}");
    }
    let clean = "
def build(name):
    return re.sub('[^a-z]', '', name)
";
    let body = "name = build(name)\n    return open(ROOT / name)";
    assert_eq!(count(&format!("{clean}{}", handler(body))), 0);
    let flask = "
from flask import Flask, request
app = Flask(__name__)
def requested():
    return request.args.get('name')
@app.route('/read')
def read():
    return open('/srv/' + requested())
";
    assert_eq!(findings(&[("app.py", flask)]).len(), 1);
}

#[test]
fn evidence_lists_the_calls_between_request_and_file() {
    let source = "
from pathlib import Path
from fastapi import FastAPI
app = FastAPI()
def build(name):
    return Path('/srv') / name
def load(name):
    return build(name).read_text()
@app.get('/one')
def one(name: str):
    return load(name)
@app.get('/two')
def two(name: str):
    return load(name)
";
    let found = findings(&[("app.py", source)]);
    let lines = found.iter().map(|finding| {
        let steps = finding.evidence.iter().map(|step| step.line);
        Vec::from_iter(steps)
    });
    // Two handlers that share the helpers are two findings.
    assert_eq!(
        Vec::from_iter(lines),
        [[10, 11, 6, 8, 8], [13, 14, 6, 8, 8]]
    );
}
