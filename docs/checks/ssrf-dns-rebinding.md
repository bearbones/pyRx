# `ssrf-dns-rebinding`

- **Category**: `security` (Category F — Trust Boundaries)
- **Default**: Disabled (`off`); enable with `--checks ssrf-dns-rebinding` or `all`
- **Default Severity**: `warning`

## What It Detects

Reports a URL whose host is resolved and checked, and that is then given to an HTTP client that resolves the host again. The check rejects private addresses to prevent server-side request forgery, but it covers only the answer of the first lookup. Whoever controls the DNS records of the host can return a public address to the check and `127.0.0.1` or a cloud metadata address to the client (DNS rebinding).

A function counts as a check when a parameter reaches `getaddrinfo` or `gethostbyname` and the function, or one that it calls, also classifies an address: it reads `is_private`, `is_global` or a similar property in a module that imports `ipaddress`, or tests membership in a list of networks. The check may also be written in the function that sends the request. The check and the request may both be made through helpers in other modules, and through `asyncio.to_thread` or an executor.

Clients that look names up themselves:

- `requests`, `httpx` and `aiohttp` functions, and `urllib.request.urlopen`
- `requests.Session`, `httpx.Client`, `httpx.AsyncClient`, `aiohttp.ClientSession` and `urllib.request.build_opener`, also when a factory returns them, a module-level variable holds them or every caller passes them as an argument

## Example

```python
import ipaddress
import socket
from urllib.parse import urlparse

import requests

def check_address(address: str) -> None:
    if not ipaddress.ip_address(address).is_global:
        raise ValueError("non-public address")

def check_url(url: str) -> None:
    host = urlparse(url).hostname
    for info in socket.getaddrinfo(host, None):
        check_address(info[4][0])

def fetch(url: str) -> bytes:
    check_url(url)
    return requests.get(url).content   # reported: resolves the host again
```

### Fixed

Connect to an address that was checked. With `aiohttp`, for example, a resolver can apply the check to the addresses that the connection uses:

```python
import aiohttp

class PublicResolver(aiohttp.ThreadedResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        found = await super().resolve(host, port, family)
        for address in found:
            check_address(address["host"])
        return found

async def fetch(url: str) -> bytes:
    check_url(url)              # a URL with a literal address does not use the resolver
    connector = aiohttp.TCPConnector(resolver=PublicResolver())
    async with aiohttp.ClientSession(connector=connector) as session:
        async with session.get(url, allow_redirects=False) as response:
            return await response.read()
```

With `requests`, mount an adapter that connects to the checked address; with `httpx`, pass a `transport`. A proxy that filters outgoing connections also removes the problem.

## What It Leaves Out

- Clients with a `connector`, `transport`, `mounts` or proxy argument, sessions with a mounted adapter other than `HTTPAdapter`, and openers with an HTTP handler defined in the project. The check does not verify that they are correct.
- Code that replaces `socket.getaddrinfo` around the request. If the project assigns the function only once, the replacement is never undone, and the check reports nothing.
- A client that cannot be traced to its constructor, and a check made in a different function than the request, such as a middleware.
- Redirects. A client that follows them can reach a private address without DNS rebinding.

Each check of a URL is reported once, at the first request that follows it. The evidence lists the calls that lead to the lookup and to each request. A project that restricts the host by name after the address check, or runs where the network blocks private addresses, is still reported.

The check reads the sources again and verifies them against the index, as
[`stalled-read-loop`](stalled-read-loop.md) does: files that changed are reported as
failed, and the sources must be present under the project root of the index.

## Configuration & Suppression

```toml
# .pyrx.toml
[rules.ssrf-dns-rebinding]
severity = "error"
```

Inline suppression: `# pyrx: ignore[ssrf-dns-rebinding]`
