//! `signing-key-fallback`: string defaults that reach signing APIs.
use pyrx::{
    bake_program_index,
    check::{Finding, ResolvedCheckConfig, run_checks},
    workspace::SourceSelectionOptions,
};
use std::collections::BTreeSet;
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
class UserManager(BaseUserManager[User, str]):
    reset_password_token_secret = os.getenv('RESET_SECRET', 'super_secret')
def strategy():
    return JWTStrategy(os.getenv('JWT_SECRET', 'super_secret'), lifetime_seconds=3600)
";
    assert_eq!(count(source), 2);
}

#[test]
fn a_comparison_only_excuses_the_key_that_it_refuses() {
    for unrelated in [
        "if SECRET is None:\n    raise RuntimeError()\n",
        "if MODE == 'super_secret':\n    raise RuntimeError()\n",
        "if SECRET == 'super_secret':\n    MODE = 'unsafe'\n",
        "if SECRET != 'super_secret':\n    raise RuntimeError()\n",
        "if not (SECRET == 'super_secret'):\n    raise RuntimeError()\n",
        "def check(value):\n    if value == 'super_secret':\n        raise RuntimeError()\ncheck(MODE)\n",
        "def check(value):\n    if value == 'super_secret':\n        value = 'other'\ncheck(SECRET)\n",
    ] {
        assert_eq!(count(&format!("{JWT}{unrelated}")), 1, "{unrelated}");
    }
    for refused in [
        "if SECRET != 'super_secret':\n    pass\nelse:\n    raise RuntimeError()\n",
        "if not SECRET:\n    pass\nelif SECRET == 'super_secret':\n    raise RuntimeError()\n",
        "if MODE == 'production' and SECRET == 'super_secret':\n    raise RuntimeError()\n",
        "def check(value):\n    if value == 'super_secret':\n        raise RuntimeError()\ncheck(SECRET)\n",
    ] {
        assert_eq!(count(&format!("{JWT}{refused}")), 0, "{refused}");
    }
}

#[test]
fn an_early_return_protects_its_own_function() {
    let guard = "def issue(user):\n    if SECRET == 'super_secret':\n        return None\n";
    assert_eq!(count(&JWT.replace("def issue(user):\n", guard)), 0);
    let elsewhere = format!("{JWT}{}", guard.replace("issue", "other"));
    assert_eq!(count(&elsewhere), 1);
    let signs = guard.replace(
        "return None",
        "return jwt.encode({}, SECRET, algorithm='HS256')",
    );
    assert_eq!(count(&JWT.replace("def issue(user):\n", &signs)), 1);
}

#[test]
fn an_awaited_function_is_followed() {
    let source = "
import os
import jwt
async def key():
    return os.getenv('K', 'text')
async def issue(user):
    return jwt.encode({'sub': user}, await key(), algorithm='HS256')
";
    assert_eq!(count(source), 1);
}

#[test]
fn a_comparison_in_another_module_must_name_the_same_key() {
    let other = "SECRET = 'ok'\nif SECRET == 'super_secret':\n    raise RuntimeError()\n";
    assert_eq!(findings(&[("app.py", JWT), ("other.py", other)]).len(), 1);
    for main in [
        "import app\nif app.SECRET == 'super_secret':\n    raise RuntimeError()\n",
        "from app import SECRET as KEY\nif KEY == 'super_secret':\n    raise RuntimeError()\n",
    ] {
        assert_eq!(findings(&[("app.py", JWT), ("main.py", main)]).len(), 0);
        let example = [("app.py", JWT), ("examples/main.py", main)];
        assert_eq!(findings(&example).len(), 1);
    }
}

#[test]
fn every_reachable_default_is_reported() {
    let source = JWT.replace(
        "os.getenv('JWT_SECRET', 'super_secret')",
        "os.getenv('A', 'first') if NEW else os.getenv('B', 'second')",
    );
    let found = findings(&[("app.py", &source)]);
    assert_eq!(found.len(), 2, "{found:?}");
}

#[test]
fn only_values_that_reach_the_key_count() {
    for (key, expected) in [
        ("os.getenv('K', 'text')\nSECRET = os.environ['REAL_KEY']", 0),
        (
            "os.getenv('K', 'text')\nif NEW:\n    SECRET = os.environ['REAL_KEY']",
            1,
        ),
        ("os.getenv('K') or secrets.token_hex(32) or 'text'", 0),
        ("'fixed' or os.getenv('K', 'text')", 0),
        ("os.getenv('K') or load() or 'text'", 1),
        ("os.getenv(key='K', default='text')", 1),
        ("os.getenv('K')\nSECRET = SECRET or 'text'", 1),
        ("os.environ['K'] or 'text'", 0),
        ("os.getenv('K', secrets.token_hex(32)) or 'text'", 0),
    ] {
        let source = JWT.replace("os.getenv('JWT_SECRET', 'super_secret')", key);
        assert_eq!(count(&source), expected, "{key}");
    }
    let later = "
import os
import jwt
def issue(user):
    key = os.environ['REAL_KEY']
    token = jwt.encode({'sub': user}, key)
    key = os.getenv('K', 'text')
    return token, key
";
    assert_eq!(count(later), 0);
}

#[test]
fn evidence_covers_the_whole_path_of_the_key() {
    let source = "
import os
import jwt
SECRET = os.getenv('JWT_SECRET', 'super_secret')
class Tokens:
    def key(self):
        return SECRET
    def issue(self, user):
        return jwt.encode({'sub': user}, self.key())
";
    let found = findings(&[("app.py", source)]);
    let lines = Vec::from_iter(found[0].evidence.iter().map(|step| step.line));
    assert_eq!((found[0].line, lines), (4, vec![7, 9]));
    assert_eq!(found[0].evidence[1].callee, "jwt.encode()");

    let settings = "import os\nSECRET_KEY = os.getenv('K', 'text')\n";
    let app = "
from flask import Flask
app = Flask(__name__)
app.config.from_object('settings')
";
    let found = findings(&[("settings.py", settings), ("app.py", app)]);
    let last = found[0].evidence.last().unwrap();
    assert_eq!((last.file.as_str(), last.line), ("app.py", 4));
}

#[test]
fn verification_without_a_shared_secret_is_not_reported() {
    let decode = |options: &str| {
        let call = format!("jwt.decode(user, SECRET, {options})");
        count(&JWT.replace(
            "jwt.encode({'sub': user}, SECRET, algorithm='HS256')",
            &call,
        ))
    };
    assert_eq!(decode("algorithms=['HS256']"), 1);
    assert_eq!(decode("algorithms=ALGORITHMS"), 1);
    assert_eq!(decode("algorithms=['RS256', 'ES256']"), 0);
    assert_eq!(decode("options={'verify_signature': False}"), 0);
    assert_eq!(decode("['HS256'], {'verify_signature': False}"), 0);
}

#[test]
fn signing_in_factories_and_class_bodies_is_covered() {
    let source = "
import os
from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
def create_app():
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key=os.getenv('K', 'text'))
    return app
";
    assert_eq!(count(source), 1);
    let source = "
import os
from itsdangerous import Signer
class Links:
    KEY = os.getenv('K', 'text')
    signer = Signer(KEY)
";
    assert_eq!(count(source), 1);
}

#[test]
fn settings_fields_name_their_variable_and_yield_to_arguments() {
    let settings = |fields: &str, made: &str| {
        let source = format!(
            "
import os
import jwt
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
class Settings(BaseSettings):
    {fields}
settings = {made}
def issue(user):
    return jwt.encode({{'sub': user}}, settings.secret)
"
        );
        let found = findings(&[("app.py", &source)]);
        found.first().map(|finding| finding.message.clone())
    };
    let prefixed = "model_config = SettingsConfigDict(env_prefix='APP_')\n    secret: str = 'text'";
    let message = settings(prefixed, "Settings()").unwrap();
    assert!(message.contains("'APP_SECRET'"), "{message}");
    let aliased = "secret: str = Field('text', validation_alias='SIGNING_KEY')";
    let message = settings(aliased, "Settings()").unwrap();
    assert!(message.contains("'SIGNING_KEY'"), "{message}");
    let given = "Settings(secret=os.environ['REAL_KEY'])";
    assert_eq!(settings("secret: str = 'text'", given), None);
}

#[test]
fn annotated_assignments_count() {
    let source = "
import os
import jwt
class Tokens:
    def __init__(self):
        self.secret: str = os.getenv('K', 'text')
    def issue(self, user):
        return jwt.encode({'sub': user}, self.secret)
";
    assert_eq!(count(source), 1);
    let django = "
import os
INSTALLED_APPS = []
SECRET_KEY: str = os.getenv('K', 'text')
";
    assert_eq!(findings(&[("settings.py", django)]).len(), 1);
}

#[test]
fn variables_that_share_a_default_are_reported_together() {
    let source = JWT.replace(
        "os.getenv('JWT_SECRET', 'super_secret')",
        "os.getenv('A') or os.getenv('B') or 'text'",
    );
    let found = findings(&[("app.py", &source)]);
    assert_eq!(found.len(), 1, "{found:?}");
    let message = &found[0].message;
    assert!(message.contains("When 'A' and 'B' are unset"), "{message}");
    assert!(!message.contains("other place"), "{message}");
    let source = "
import os
import jwt
A = os.getenv('A')
B = os.getenv('B')
def issue(user):
    return jwt.encode({'sub': user}, A or B or 'text')
";
    let found = findings(&[("app.py", source)]);
    let lines = BTreeSet::from_iter(found[0].evidence.iter().map(|step| step.line));
    assert_eq!(lines, BTreeSet::from([4, 5, 7]));
}

#[test]
fn attributes_and_settings_that_are_replaced_are_not_reported() {
    let class = |init: &str| {
        count(&format!(
            "
import os
import jwt
class Tokens:
    secret = None
    def __init__(self):
        self.secret = os.getenv('K', 'text')
        {init}
    def issue(self, user):
        return jwt.encode({{'sub': user}}, self.secret)
"
        ))
    };
    assert_eq!(class("pass"), 1);
    assert_eq!(class("self.secret = os.environ['REAL_KEY']"), 0);
    let django = "
import os
INSTALLED_APPS = []
SECRET_KEY = os.getenv('K', 'text')
SECRET_KEY = os.environ['REAL_KEY']
";
    assert_eq!(findings(&[("settings.py", django)]).len(), 0);
    let flask = "
import os
from flask import Flask
app = Flask(__name__)
app.secret_key = os.getenv('K', 'text')
app.config['SECRET_KEY'] = os.environ['REAL_KEY']
";
    assert_eq!(count(flask), 0);
}

#[test]
fn modules_with_the_same_name_keep_their_own_positions() {
    let short = "KEY = None #é\n";
    let long = "import os\n# A longer file than the other one.\nKEY = os.getenv('K', 'text')\n";
    let app = "
import jwt
import settings
def issue(user):
    return jwt.encode({'sub': user}, settings.KEY)
";
    let files = [
        ("settings.py", short),
        ("src/settings.py", long),
        ("app.py", app),
    ];
    let found = findings(&files);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        (found[0].file.as_str(), found[0].line),
        ("src/settings.py", 3)
    );
}
