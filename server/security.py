"""
Protections for a trainer that runs on the learner's own machine.

A local web app is reachable by every page open in the learner's browser, so
"it only listens on 127.0.0.1" is not enough on its own:

  * HostCheckMiddleware refuses requests whose Host header is not one this
    server was started for. That defeats DNS rebinding, where a hostile site
    re-points its own name at 127.0.0.1 to talk to local services.
  * It also refuses state-changing requests that come from another origin
    (Origin / Sec-Fetch-Site), so another site cannot submit answers or reset
    progress through the learner's browser.
  * SecurityHeadersMiddleware sets a strict Content-Security-Policy.
  * BodyLimitMiddleware caps request bodies before they are parsed.
  * An optional access token (required for any non-loopback bind) gates /api.
"""
from __future__ import annotations

import hmac
import time
from collections import defaultdict, deque
from threading import Lock

from starlette.responses import JSONResponse

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; "
       "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'; object-src 'none'")
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _header(scope, name: bytes) -> str | None:
    for key, value in scope.get("headers") or []:
        if key == name:
            return value.decode("latin-1")
    return None


async def _reject(scope, receive, send, status: int, detail: str):
    await JSONResponse({"detail": detail}, status_code=status)(scope, receive, send)


class HostCheckMiddleware:
    def __init__(self, app, allowed_hosts: set[str], allowed_origins: set[str]):
        self.app = app
        self.hosts = {h.lower() for h in allowed_hosts}
        self.origins = {o.lower().rstrip("/") for o in allowed_origins}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        host = (_header(scope, b"host") or "").lower()
        if host not in self.hosts:
            await _reject(scope, receive, send, 421, "This server does not answer for that host name")
            return
        if scope["method"] not in _SAFE_METHODS:
            origin = _header(scope, b"origin")
            site = _header(scope, b"sec-fetch-site")
            if origin is not None and origin.lower().rstrip("/") not in self.origins:
                await _reject(scope, receive, send, 403, "Cross-origin requests are not accepted")
                return
            if origin is None and site not in (None, "same-origin", "none"):
                await _reject(scope, receive, send, 403, "Cross-origin requests are not accepted")
                return
            ctype = (_header(scope, b"content-type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                # A plain HTML form cannot send JSON, so this also blocks the
                # cross-site form post that needs no preflight.
                await _reject(scope, receive, send, 415, "Send application/json")
                return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    def __init__(self, app, hsts: bool = False):
        self.app, self.hsts = app, hsts

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        api = scope.get("path", "").startswith("/api/")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", [])
                           if k.lower() not in (b"server",)]
                extra = {
                    b"content-security-policy": CSP,
                    b"x-content-type-options": "nosniff",
                    b"x-frame-options": "DENY",
                    b"referrer-policy": "no-referrer",
                    b"permissions-policy": "geolocation=(), microphone=(), camera=()",
                    b"cross-origin-opener-policy": "same-origin",
                    b"cross-origin-resource-policy": "same-origin",
                }
                if api:
                    extra[b"cache-control"] = "no-store"
                if self.hsts:
                    extra[b"strict-transport-security"] = "max-age=31536000; includeSubDomains"
                present = {k.lower() for k, _ in headers}
                headers += [(k, v.encode()) for k, v in extra.items()
                            if k not in present or k == b"cache-control"]
                message = dict(message, headers=headers)
            await send(message)

        await self.app(scope, receive, send_with_headers)


class BodyLimitMiddleware:
    """Refuse bodies over the cap, and bodies whose size is not declared."""

    def __init__(self, app, max_bytes: int):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in _SAFE_METHODS:
            await self.app(scope, receive, send)
            return
        declared = _header(scope, b"content-length")
        if declared is None:
            await _reject(scope, receive, send, 411, "Content-Length is required")
            return
        try:
            size = int(declared)
        except ValueError:
            await _reject(scope, receive, send, 400, "Invalid Content-Length")
            return
        if size < 0 or size > self.max_bytes:
            await _reject(scope, receive, send, 413, "Request body too large")
            return
        seen = 0

        async def counted():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > size:        # more than declared: stop reading
                    return {"type": "http.disconnect"}
            return message

        await self.app(scope, counted, send)


class RateLimiter:
    """Sliding window per key, in process."""

    def __init__(self, limit: int, window_seconds: float, max_keys: int = 5000):
        self.limit, self.window, self.max_keys = limit, window_seconds, max_keys
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            if len(self._hits) > self.max_keys:
                for k in [k for k, q in self._hits.items() if not q or q[-1] <= now - self.window]:
                    del self._hits[k]
            q = self._hits[key]
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


def token_matches(expected: str, authorization: str | None) -> bool:
    if not authorization or not authorization.lower().startswith("bearer "):
        return False
    return hmac.compare_digest(authorization[7:].strip().encode(), expected.encode())
