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
        "ROOT / file.filename.split('/')[-1]",
        "file.filename",
        "ROOT / 'fixed'",
    ] {
        assert_eq!(upload(&format!("target = {target}")), 0, "{target}");
    }
}

#[test]
fn a_test_of_the_name_or_path_is_a_check() {
    let join = "target = ROOT / file.filename\n    ";
    for check in [
        "if '..' in file.filename:\n        raise ValueError()",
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
        "if file.filename is None:\n        raise ValueError()",
        "if not file.filename.endswith('.csv'):\n        raise ValueError()",
        "if target.exists():\n        raise ValueError()",
        "if os.path.isfile(target):\n        raise ValueError()",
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
