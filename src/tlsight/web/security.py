"""Request guards, security headers and the access log for every route (CLAUDE.md).

TRUSTED_HOSTS is enforced by Flask itself (app.config). Here: the `X-Requested-By` header and
a JSON body on state-changing requests, body size limits, security headers, no-store on API
responses, one access log line per request, and JSON errors for the API.
"""

from __future__ import annotations

import logging
import sqlite3
import time

from flask import Flask, Response, g, request
from flask.typing import ResponseReturnValue
from werkzeug.exceptions import HTTPException

from tlsight.common import ipc
from tlsight.common.logs import ACCESS_LOGGER
from tlsight.web.views import error

log = logging.getLogger("tlsight.web")
access_log = logging.getLogger(ACCESS_LOGGER)

REQUESTED_BY_HEADER = "X-Requested-By"
REQUESTED_BY_VALUE = "tlsight"
STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# Views whose body may carry a custom CA file: up to 32 KiB instead of 4 KiB.
LARGE_BODY_VIEWS = frozenset({"actions.add_endpoint", "actions.set_endpoint_ca"})

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
# The UI uses no powerful browser features. Clipboard writes need none of these.
PERMISSIONS_POLICY = (
    "accelerometer=(), autoplay=(), camera=(), display-capture=(), fullscreen=(), "
    "geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), "
    "publickey-credentials-get=(), screen-wake-lock=(), usb=(), xr-spatial-tracking=()"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",  # all resources are same-origin
    "Permissions-Policy": PERMISSIONS_POLICY,
}


def log_safe(value: str | None, limit: int = 200) -> str:
    """A client-supplied value for the access log, on one line: control characters (line
    breaks included) and quotes are escaped, so a request cannot forge or split log lines."""
    if value is None:
        return "-"
    text = value[:limit].replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")
    text = text.replace('"', '\\"')
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)


def install(app: Flask) -> None:
    """Register the guards, headers, access log and error handlers on the app."""

    @app.before_request
    def start_timer() -> None:
        g.started = time.monotonic()
        if request.endpoint in LARGE_BODY_VIEWS:
            request.max_content_length = ipc.MAX_LARGE_FILE_BYTES

    @app.before_request
    def require_header() -> tuple[Response, int] | None:
        if request.method in STATE_CHANGING:
            if request.headers.get(REQUESTED_BY_HEADER) != REQUESTED_BY_VALUE:
                log.warning(
                    "event=request_refused reason=missing_header method=%s path=%s",
                    request.method,
                    request.path,
                )
                return error(f"{REQUESTED_BY_HEADER} header required", 403)
            if request.content_length and not request.is_json:
                return error("Content-Type must be application/json", 415)
        return None

    @app.after_request
    def security_headers(response: Response) -> Response:
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.path.startswith("/api/") or request.path in ("/metrics", "/health"):
            response.headers["Cache-Control"] = "no-store"
        # Path only (no query string); the client is edge, X-Forwarded-For has the browser.
        access_log.info(
            'client=%s method=%s path="%s" status=%s bytes=%s duration_ms=%s',
            log_safe(request.headers.get("X-Forwarded-For", request.remote_addr), 100),
            log_safe(request.method, 10),
            log_safe(request.path),
            response.status_code,
            response.calculate_content_length() if not response.is_streamed else "-",
            int((time.monotonic() - g.get("started", time.monotonic())) * 1000),
        )
        return response

    @app.errorhandler(ipc.RequestRejected)
    def rejected(exc: ipc.RequestRejected) -> tuple[Response, int]:
        return error(str(exc), 400)

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException) -> ResponseReturnValue:
        if request.path.startswith("/api/"):
            return error(exc.description or exc.name, exc.code or 500)
        return exc.get_response()

    @app.errorhandler(sqlite3.OperationalError)
    def db_unavailable(exc: sqlite3.OperationalError) -> tuple[Response, int]:
        log.warning("event=db_unavailable error=%r", str(exc))
        return error("database is not available yet", 503)
