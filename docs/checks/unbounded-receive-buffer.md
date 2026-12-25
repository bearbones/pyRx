# `unbounded-receive-buffer`

- **Category**: `async` (Category D — Async, Concurrency & Resource Lifetimes)
- **Default**: Disabled (`off`); enable with `--checks unbounded-receive-buffer` or `all`
- **Default Severity**: `warning`

## What It Detects

Detects `data_received` (asyncio) and `dataReceived` (Twisted) callbacks that add the
received data to an attribute, in a class that never limits the length of that attribute.

The event loop calls the callback again whenever the peer sends more data. A peer that
never completes its message, for example by sending a line without a newline, makes the
attribute grow until the process runs out of memory. A limit on one chunk does not help.

| Kind | Meaning |
| :--- | :--- |
| `no_limit` | Received data is added to an attribute, and nothing limits its length. |

## Example

```python
class LineProtocol(asyncio.Protocol):
    def __init__(self):
        self.buffer = b""

    def data_received(self, data):
        self.buffer += data
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            self.line_received(line)
```

### Fixed

```python
    def data_received(self, data):
        self.buffer += data
        while b"\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\n", 1)
            self.line_received(line)
        if len(self.buffer) > MAX_LINE:
            self.transport.close()
```

When the data must be kept until another task is ready for it, call
`transport.pause_reading()` (Twisted: `transport.pauseProducing()`) at a limit, and resume
after the data is used. `aiohttp` was changed in this way for
[CVE-2026-128129](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-pw86-h8fm-j323).

## How It Decides

The check covers classes with a base class whose name ends with `Protocol`. The attribute
must be set to an empty text, bytes, list or in-memory file somewhere in the class, its
base classes or its subclasses.

A callback is not reported if one of these is true:

- The length of the attribute is measured anywhere in these classes, for example with
  `len()`, or a count of the received bytes is compared.
- Another method takes items out of the attribute with `pop()` or `popleft()`.
- The callback pauses reading, closes the connection or raises an exception in the same
  call. A pause in another branch of the callback does not count.
- The callback always leaves the attribute empty or cuts it to a constant length.
- The attribute is a `deque` with a `maxlen`.

These rules prefer silence: a class that measures the length for another reason is not
reported.

The check cannot see a limit that follows from the message format, such as a 16-bit length
field, or from a parser that discards invalid data. It also does not know whether the peer
is trusted. Data collected by a helper object or function is not followed.

Test code is not checked. The check reads the source again and verifies it against the
index; see [`stalled-read-loop`](stalled-read-loop.md) for what that requires.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.unbounded-receive-buffer]
severity = "error"
```

Inline suppression: `# pyrx: ignore[unbounded-receive-buffer]`
