# `stalled-read-loop`

- **Category**: `async` (Category D — Async, Concurrency & Resource Lifetimes)
- **Default**: Disabled (`off`); enable with `--checks stalled-read-loop` or `all`
- **Default Severity**: `warning`

## What It Detects

Detects `while` loops over a file, socket or stream that never end once the stream has no
more data.

At the end of input, `read()`, `readline()` and `recv()` return an empty value immediately
instead of waiting. A loop that waits for more data without testing for the empty value
then runs forever and uses a full CPU core. A truncated file or a peer that disconnects
early is enough to cause this.

| Kind | Meaning |
| :--- | :--- |
| `eof_ignored` | Reads return an empty value, and nothing in the loop then exits or changes its condition. |
| `seek_reread` | The loop seeks backwards and reads again. Near the end of the input the read is short, so every iteration returns the same data. |

## Example

```python
def receive(sock, size):
    data = b""
    while len(data) < size:          # never ends if the peer disconnects
        data += sock.recv(size - len(data))
    return data
```

### Fixed

```python
def receive(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connection closed before all data arrived")
        data += chunk
    return data
```

## Backward Seek Example

A `seek_reread` example is
[CVE-2026-113794](https://github.com/py-pdf/pypdf/security/advisories/GHSA-39mj-jf6j-2qj3) in `pypdf`:

```python
while line[0] in b"\r\n":
    stream.seek(-20 + 1, 1)
    line = stream.read(20)       # 19 bytes remain at the end of the file, every time
```

The fix checks `len(line) != 20` after the read.

## How It Decides

The check runs each loop symbolically in the state where the stream has ended. A loop is
reported only if its complete state repeats after an iteration without a `break`, `return`,
exception, or false condition. Exceptions that the empty value itself causes, such as
`int("")` or `b""[0]`, are followed into the handlers of the loop.

A loop is not reported when the analysis does not know what happens in it:

- It calls a function that is not modeled, including `time.sleep()`, which usually means
  the loop follows a growing file.
- Its condition depends only on values the loop does not change, such as a stop flag.
- It handles an exception that signals the end of input, such as `EOFError` or
  `asyncio.IncompleteReadError`.
- The object read is named as a serial port, bus or queue, whose empty reads do not mean the
  end of input, or the call does not have the signature of a stream method.

The type of the object is not known. A class of the project whose `read(n)` raises at the
end of input, instead of returning an empty value, can cause a false finding.

`for` loops and test code are not checked. No finding is not proof that a loop ends.

The check reads the source again and verifies it against the index. A file that changed
after indexing is reported as failed (exit code 3 unless `--allow-parse-failures` is used).
The sources must therefore be present under the project root of the index. This is not the
case for the other roots of an index merged from several roots, or in a sandboxed Buck2
action, which receives only the index. Disable the check there with
`--checks all,-stalled-read-loop`.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.stalled-read-loop]
severity = "error"
```

Inline suppression: `# pyrx: ignore[stalled-read-loop]`
