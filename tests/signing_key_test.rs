//! `signing-key-fallback`: string defaults that reach signing APIs.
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
    config.apply_spec_tokens(["signing-key-fallback"]).unwrap();
    let report = run_checks(&index, &config, None, None);
    assert_eq!(report.summary.failed, 0, "{files:?}");
    report.findings
}
fn count(source: &str) -> usize {
    findings(&[("app.py", source)]).len()
}

const JWT: &str = "
import os
import jwt
SECRET = os.getenv('JWT_SECRET', 'super_secret')
def issue(user):
    return jwt.encode({'sub': user}, SECRET, algorithm='HS256')
";

#[test]
fn a_default_is_reported_where_it_is_written_with_every_use() {
    let settings = "import os\nSECRET = os.environ.get('JWT_SECRET', 'super_secret')\n";
    let app = "
import jwt
from settings import SECRET as KEY
def issue(user):
    return jwt.encode({'sub': user}, KEY, algorithm='HS256')
def read(token):
    return jwt.decode(token, KEY, algorithms=['HS256'])
";
    let found = findings(&[("settings.py", settings), ("app.py", app)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!((found[0].file.as_str(), found[0].line), ("settings.py", 2));
    assert!(found[0].message.contains("'JWT_SECRET'"));
    assert!(
        found[0]
            .message
            .contains("jwt.encode() (app.py:5) and 1 other place")
    );
    assert_eq!(found[0].evidence.len(), 2);
}

#[test]
fn a_key_without_a_usable_default_is_not_reported() {
    assert_eq!(count(JWT), 1);
    for key in [
        "os.environ['JWT_SECRET']",
        "os.getenv('JWT_SECRET')",
        "os.getenv('JWT_SECRET', '')",
        "os.getenv('JWT_SECRET') or secrets.token_hex(32)",
        "load_key()",
    ] {
        let source = JWT.replace("os.getenv('JWT_SECRET', 'super_secret')", key);
        assert_eq!(count(&source), 0, "{key}");
    }
}

#[test]
fn a_default_that_is_refused_at_startup_is_not_reported() {
    let refused = "if SECRET == 'super_secret':\n    raise RuntimeError('set JWT_SECRET')\n";
    assert_eq!(count(&format!("{JWT}{refused}")), 0);
    let listed = "
WEAK = {'super_secret', 'changeme'}
if SECRET in WEAK:
    raise RuntimeError('set JWT_SECRET')
";
    assert_eq!(count(&format!("{JWT}{listed}")), 0);
    // A warning does not stop the server.
    let warned = "if SECRET == 'super_secret':\n    print('set JWT_SECRET')\n";
    assert_eq!(count(&format!("{JWT}{warned}")), 1);
}

#[test]
fn a_default_that_signs_nothing_is_not_reported() {
    let source = "
import os
import requests
TOKEN = os.getenv('API_TOKEN', 'anonymous')
def fetch(url):
    return requests.get(url, headers={'Authorization': TOKEN})
";
    assert_eq!(count(source), 0);
}

#[test]
fn tests_and_local_settings_may_carry_throwaway_keys() {
    for file in [
        "tests/helpers.py",
        "settings/local.py",
        "examples/server.py",
        "docs_src/app.py",
    ] {
        assert_eq!(findings(&[(file, JWT)]).len(), 0, "{file}");
    }
    assert_eq!(findings(&[("server/locale.py", JWT)]).len(), 1);
}

#[test]
fn local_and_function_returned_keys_are_followed() {
    let source = "
import os
import hmac
def key():
    value = os.environ.get('WEBHOOK_KEY') or 'dev-key'
    return value.encode()
def sign(body):
    return hmac.new(key(), body, 'sha256').hexdigest()
";
    assert_eq!(count(source), 1);
    // A parameter hides the module constant of the same name.
    let hidden = "
import os
import hmac
KEY = os.environ.get('WEBHOOK_KEY', 'dev-key')
def sign(KEY, body):
    return hmac.new(KEY, body, 'sha256').hexdigest()
";
    assert_eq!(count(hidden), 0);
}

#[test]
fn a_default_may_follow_the_read_in_another_place() {
    let source = "
import os
import hmac
def configured():
    return os.environ.get('WEBHOOK_KEY')
KEY = configured() or 'dev-key'
def sign(body):
    return hmac.new(KEY.encode(), body, 'sha256').hexdigest()
";
    let found = findings(&[("app.py", source)]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].line, 6);
    // The literal comes first, so the variable is never used.
    let constant = source.replace("configured() or 'dev-key'", "'dev-key' or configured()");
    assert_eq!(count(&constant), 0);
}

#[test]
fn keys_defined_through_each_other_end_the_search() {
    let source = "
import hmac
def first():
    return second()
def second():
    return first()
def sign(body):
    return hmac.new(first(), body, 'sha256').hexdigest()
";
    assert_eq!(count(source), 0);
}

#[test]
fn framework_settings_that_sign_sessions_are_covered() {
    let flask = "
import os
from flask import Flask
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'you-will-never-guess')
";
    assert_eq!(count(flask), 1);
    assert_eq!(count(&flask.replace("Flask(__name__)", "dict()")), 0);
    let django = "
import os
SECRET_KEY = os.getenv('SECRET_KEY', 'django-insecure-abc')
INSTALLED_APPS = ['django.contrib.auth']
";
    assert_eq!(count(django), 1);
    assert_eq!(count(&django.replace("INSTALLED_APPS", "OTHER")), 0);
    let starlette = "
import os
from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=os.getenv('SESSION_KEY', 'session'))
";
    assert_eq!(count(starlette), 1);
}

#[test]
fn flask_configuration_objects_are_followed() {
    let config = "
import os
class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'you-will-never-guess'
class Production(Config):
    DEBUG = False
";
    let app = "
from flask import Flask
from config import Config, Production
def create_app(settings=Production):
    app = Flask(__name__)
    app.config.from_object(settings)
    return app
";
    let found = findings(&[("config.py", config), ("app.py", app)]);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].file.as_str(), found[0].line), ("config.py", 4));
    for argument in ["Config", "'config.Production'"] {
        let app = app.replace("from_object(settings)", &format!("from_object({argument})"));
        assert_eq!(
            findings(&[("config.py", config), ("app.py", &app)]).len(),
            1
        );
    }
    let settings = "import os\nSECRET_KEY = os.getenv('SECRET_KEY', 'guess')\n";
    let by_name = app.replace("from_object(settings)", "from_object('settings')");
    let files = [
        ("config.py", config),
        ("settings.py", settings),
        ("app.py", &*by_name),
    ];
    assert_eq!(findings(&files)[0].file, "settings.py");
    // Nothing loads the class.
    let unused = app.replace("app.config.from_object(settings)", "pass");
    assert_eq!(
        findings(&[("config.py", config), ("app.py", &unused)]).len(),
        0
    );
}

#[test]
fn pydantic_settings_fields_are_environment_reads() {
    let source = "
import jwt
from pydantic_settings import BaseSettings
class Settings(BaseSettings):
    secret_key: str = 'change-this'
settings = Settings()
def issue(user):
    return jwt.encode({'sub': user}, settings.secret_key, algorithm='HS256')
";
    let found = findings(&[("app.py", source)]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].line, 5, "reported at the field: {found:?}");
    assert_eq!(count(&source.replace(" = 'change-this'", "")), 0);
}

#[test]
fn fastapi_users_token_secrets_are_covered() {
    let source = "
import os
from fastapi_users import BaseUserManager
from fastapi_users.authentication import JWTStrategy
class UserManager(BaseUserManager):
    reset_password_token_secret = os.getenv('RESET_SECRET', 'super_secret')
def strategy():
    return JWTStrategy(os.getenv('JWT_SECRET', 'super_secret'), lifetime_seconds=3600)
";
    assert_eq!(count(source), 2);
}
