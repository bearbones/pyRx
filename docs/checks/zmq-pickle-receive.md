# `zmq-pickle-receive`

- **Category**: `reachability` (Category B — Whole-Program Reachability & Dead Subgraphs)
- **Default**: Disabled (`off`)
- **Default Severity**: `error`

## What It Detects

Detects `recv_pyobj()` calls on ZeroMQ sockets that other hosts can reach. PyZMQ unpickles the message inside that call, and unpickling can run code chosen by whoever sent it. Checking the type of the returned object is too late.

A call is reported when a module that imports `zmq` contains a `tcp://` address that is not a loopback address. That may be the module of the call, or the module of a base class of the enclosing class, because the socket is often opened there. With `--patch-file`, a change to an address or to the function that contains it is enough to report the call.

## Example

```python
import zmq

class Peer:
    def __init__(self, host: str, port: int) -> None:
        self.socket = zmq.Context.instance().socket(zmq.PULL)
        self.socket.bind(f"tcp://{host}:{port}")

    def receive(self) -> Request:
        message = self.socket.recv_pyobj()
        if not isinstance(message, Request):  # the message has already run
            raise TypeError(type(message))
        return message
```

### Fixed

```python
    def receive(self) -> Request:
        return Request.model_validate(self.socket.recv_json())
```

The sender must use `send_json()` as well.

## Limits

- Sockets that use only `ipc://`, `inproc://` or loopback addresses are not reported, nor are modules whose address comes from elsewhere, such as a constructor argument.
- The address is matched to the module, not to the individual socket. In a module that uses both transports, a receive on a local socket is reported too.
- `pickle.loads(socket.recv())` is not reported.
- Test modules are skipped.
- PyZMQ's CURVE authentication is not recognized. Suppress the finding if only authenticated peers can connect.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.zmq-pickle-receive]
enabled = true
severity = "error"
fail = true
```

Inline suppression: `# pyrx: ignore[zmq-pickle-receive]`
