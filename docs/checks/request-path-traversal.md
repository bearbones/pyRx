# `request-path-traversal`

- **Category**: `security` (Category F — Trust Boundaries)
- **Default**: Disabled (`off`); enable with `--checks request-path-traversal` or `all`
- **Default Severity**: `error`

## What It Detects

Reports a file operation whose path is joined from text that the client sends, when nothing tests that text or the resulting path. A name with `../`, or an absolute path, then reaches files outside the intended directory. The filename of an upload is the usual case: web frameworks pass it on as the client wrote it.

The path is traced back from the file operation through joins, assignments, helper functions and their callers in other modules, also when the operation runs through `asyncio.to_thread` or an executor. The finding is placed on the first file operation, and its evidence starts at the request value.

Request values:

- `filename` of a FastAPI or Starlette `UploadFile` and of a Werkzeug `FileStorage`
- `str` parameters of route handlers that come from the query, a form or the body, and route parameters declared with a `path` converter
- `str` fields of Pydantic models that a route handler receives
- Values of `request.args`, `form`, `values`, `json`, `query` and similar in Flask, Quart, Starlette and aiohttp

File operations are `open`, `aiofiles.open`, the functions of `os` and `shutil` that read, write, move or delete, the methods of `pathlib.Path`, `FileStorage.save`, `send_file` and `FileResponse`.

## Example

```python
from fastapi import FastAPI, HTTPException, UploadFile

app = FastAPI()

@app.post("/files")
async def upload(file: UploadFile):
    target = UPLOADS / file.filename
    target.write_bytes(await file.read())   # reported
```

### Fixed

```python
@app.post("/files")
async def upload(file: UploadFile):
    target = (UPLOADS / file.filename).resolve()
    if not target.is_relative_to(UPLOADS.resolve()):
        raise HTTPException(400)
    target.write_bytes(await file.read())
```

`Path(file.filename).name`, `os.path.basename` and `werkzeug.utils.secure_filename` also remove the directories.

## What It Leaves Out

The check favors precision. It does not judge whether a test is sufficient; any of these silences it for the name or path concerned:

- A comparison or membership test, or a call in a condition, other than tests of existence, type, length or suffix.
- `relative_to`, `is_relative_to`, `commonpath`, `UUID`, and functions whose name says that they validate, check or sanitize.
- A lookup that ends the function if it finds nothing, as in `if not find(name): raise`.
- Passing the name to a function that does one of these.

It also leaves out:

- Paths that are not joined to anything: a program that opens exactly the path it is given has no directory to leave.
- Route parameters that match a single path segment, because they cannot contain a slash.
- Text that follows other text inside one path component, as in `f"{root}/user_{name}"`.
- Fields with a `pattern` or a Pydantic validator.
- Names that come from archives, remote servers or command line arguments.

The check reads the sources again and verifies them against the index, as
[`stalled-read-loop`](stalled-read-loop.md) does: files that changed are reported as
failed, and the sources must be present under the project root of the index.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.request-path-traversal]
enabled = true
severity = "error"
fail = true
```

Inline suppression: `# pyrx: ignore[request-path-traversal]`
