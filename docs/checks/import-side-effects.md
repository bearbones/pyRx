# `import-side-effects`

- **Category**: `imports` (Category E — Import Graph & Module Hygiene)
- **Default**: Enabled (`on`)
- **Default Severity**: `warning`

## What It Detects

Detects module top-level (`<module>`) statements outside `if __name__ == "__main__":` guards that directly or transitively execute impure side effects at `import` time:
- Running subprocesses (`subprocess.run`, `subprocess.Popen`, `os.system`)
- Performing network requests (`requests.get`, `httpx.get`, `urllib.request.urlopen`)
- Writing or deleting files/directories (`Path.write_text`, `os.remove`, `shutil.rmtree`)
- Loading an unspecified `.env` file (`dotenv.load_dotenv()` without a path or stream)
- Turning off Pillow's image size limit (`PIL.Image.MAX_IMAGE_PIXELS = None`)
- Spawning background threads or processes (`threading.Thread.start`, `multiprocessing.Process.start`)

Import-time side effects slow down CLI startup, break `pytest` collection hermeticity, and can fail when a module is imported solely for type introspection or discovery.

`load_dotenv()` without arguments searches the directory of the calling file and every directory above it, then changes the environment of the whole process. Importing the module can therefore pick up a `.env` file that its user never named, such as one in an untrusted checkout, and redirect API clients or change credentials. The call is reported only in modules that other code loads: those imported by a module that is not a test, those named by a configured entry point such as a console script, and the packages that contain either. A standalone script may load its own `.env`. A call that passes any other path expression is not reported, even if the path may be `None` at run time or comes from `find_dotenv()`. Neither is a module that is loaded only by name at run time, for example by an application server, or a call written in a class body or as `dotenv.main.load_dotenv()` after `import dotenv.main`.

`PIL.Image.MAX_IMAGE_PIXELS` is one setting for the whole process. A module that sets it to `None` removes the protection against decompression bombs, small files that decode to huge images, from every other user of Pillow, including code that decodes uploads. The assignment is reported in the same modules as `load_dotenv()`, if it is the last one that runs when no exception is raised. A finite limit is not reported, nor is an assignment under `if` or inside a function.

## Example

```python
# pkg/plugin.py
import subprocess

# Executed immediately whenever pkg.plugin is imported!
GIT_SHA = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
```

### Fixed

Defer the side effect into an explicit function or `@functools.lru_cache` accessor called at runtime:

```python
from functools import lru_cache
import subprocess

@lru_cache(maxsize=1)
def get_git_sha() -> str:
    return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
```

For `.env` files, load an explicit path from the program's entry function:

```python
def main(env_file: Path | None = None) -> None:
    if env_file is not None:
        load_dotenv(env_file)
```

For large images that the program trusts, raise the limit to a finite number, or set it in the program's entry function.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.import-side-effects]
severity = "warning"
fail = true
```

Inline suppression: `# pyrx: ignore[import-side-effects]`
