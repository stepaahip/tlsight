"""State-changing routes. Each one checks the shape of the JSON body and writes a request
file for the worker (`202 {"request_id"}`); the worker validates every field again and does
the work (architecture, "Request files"). The UI polls GET /api/requests/<id>.
"""

from __future__ import annotations

import logging
from typing import Any

from flask import Blueprint, Response, jsonify, request

from tlsight.common import ipc
from tlsight.common.clock import utc_now
from tlsight.web.views import error, state

log = logging.getLogger("tlsight.web")

bp = Blueprint("actions", __name__, url_prefix="/api")

DEFAULT_PORT = 443


def _body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ipc.RequestRejected("body must be a JSON object")
    return data


def _ids_body(*extra: str) -> dict[str, Any]:
    """A bulk action body; the UI sends larger selections in chunks of ipc.MAX_BULK_IDS."""
    data = _body()
    if set(data) != {"endpoint_ids", *extra}:
        fields = ", ".join(f'"{name}": ...' for name in ("endpoint_ids", *extra))
        raise ipc.RequestRejected(f"body must be {{{fields}}}")
    return data


def _target_params(body: dict[str, Any]) -> dict[str, Any]:
    """Host/port/connect_ip from a JSON body: trimmed strings, empty connect_ip → None.

    Types are checked by `ipc.validate_params`; the target policy is the worker's job.
    """
    host = body.get("host")
    connect_ip = body.get("connect_ip")
    if isinstance(host, str):
        host = host.strip()
    if isinstance(connect_ip, str):
        connect_ip = connect_ip.strip() or None
    params = {"host": host, "port": body.get("port", DEFAULT_PORT), "connect_ip": connect_ip}
    unknown = sorted(set(body) - set(params))
    if unknown:
        raise ipc.RequestRejected(f"unknown fields: {', '.join(unknown)}")
    return params


def submit(action: str, params: dict[str, Any]) -> tuple[Response, int]:
    config = state().config
    try:
        request_id = ipc.submit(
            config.ipc_dir, action, params, now=utc_now(), max_pending=config.max_pending_requests
        )
    except ipc.QueueFull:
        log.warning("event=request_queue_full action=%s", action)
        return error("too many pending requests, try again shortly", 429)
    except FileNotFoundError:
        return error("worker is not ready (request directory missing)", 503)
    log.info("event=request_submitted id=%s action=%s", request_id, action)
    return jsonify({"request_id": request_id}), 202


# -- one endpoint ---------------------------------------------------------------------------


@bp.post("/endpoints")
def add_endpoint() -> tuple[Response, int]:
    # Optional ca_b64: a custom CA set with the endpoint, before its first check.
    # The body limit is 32 KiB for this view (security.LARGE_BODY_VIEWS).
    data = _body()
    ca_b64 = data.pop("ca_b64", None)
    params = _target_params(data)
    if ca_b64 is not None:
        params["ca_b64"] = ca_b64
    return submit("add_endpoint", params)


@bp.patch("/endpoints/<int:endpoint_id>")
def update_endpoint(endpoint_id: int) -> tuple[Response, int]:
    data = _body()
    if set(data) == {"enabled"}:
        return submit("update_endpoint", {"endpoint_id": endpoint_id, "enabled": data["enabled"]})
    if set(data) == {"connect_ip"}:
        # Empty or null removes the connect IP: the host is resolved by DNS again.
        ip = data["connect_ip"]
        if isinstance(ip, str):
            ip = ip.strip() or None
        return submit("set_connect_ip", {"endpoint_id": endpoint_id, "connect_ip": ip})
    raise ipc.RequestRejected('body must be {"enabled": true|false} or {"connect_ip": "IP"|null}')


@bp.delete("/endpoints/<int:endpoint_id>")
def delete_endpoint(endpoint_id: int) -> tuple[Response, int]:
    return submit("delete_endpoint", {"endpoint_id": endpoint_id})


@bp.post("/endpoints/<int:endpoint_id>/check")
def check_endpoint(endpoint_id: int) -> tuple[Response, int]:
    return submit("check_endpoint", {"endpoint_id": endpoint_id})


@bp.post("/endpoints/<int:endpoint_id>/ca")
def set_endpoint_ca(endpoint_id: int) -> tuple[Response, int]:
    # The body limit is 32 KiB for this view (security.LARGE_BODY_VIEWS).
    data = _body()
    if set(data) != {"data_b64"}:
        raise ipc.RequestRejected('body must be {"data_b64": "<base64 of a PEM or DER file>"}')
    return submit("set_endpoint_ca", {"endpoint_id": endpoint_id, "data_b64": data["data_b64"]})


@bp.delete("/endpoints/<int:endpoint_id>/ca")
def clear_endpoint_ca(endpoint_id: int) -> tuple[Response, int]:
    return submit("clear_endpoint_ca", {"endpoint_id": endpoint_id})


# -- many endpoints -------------------------------------------------------------------------


@bp.post("/endpoints/import")
def import_endpoints() -> tuple[Response, int]:
    # The UI parses the CSV file and sends it in chunks of at most ipc.MAX_IMPORT_ROWS
    # rows; each chunk is one request file.
    data = _body()
    if set(data) != {"rows"} or not isinstance(data["rows"], list):
        raise ipc.RequestRejected('body must be {"rows": [...]}')
    rows = [_target_params(r if isinstance(r, dict) else {}) for r in data["rows"]]
    return submit("import_endpoints", {"rows": rows})


@bp.post("/endpoints/check")
def check_endpoints() -> tuple[Response, int]:
    return submit("check_endpoints", {"endpoint_ids": _ids_body()["endpoint_ids"]})


@bp.post("/endpoints/check-all")
def check_all() -> tuple[Response, int]:
    return submit("check_all", {})


@bp.post("/endpoints/enabled")
def update_endpoints() -> tuple[Response, int]:
    data = _ids_body("enabled")
    return submit(
        "update_endpoints", {"endpoint_ids": data["endpoint_ids"], "enabled": data["enabled"]}
    )


@bp.post("/endpoints/delete")
def delete_endpoints() -> tuple[Response, int]:
    return submit("delete_endpoints", {"endpoint_ids": _ids_body()["endpoint_ids"]})


# -- other ----------------------------------------------------------------------------------


@bp.post("/check")
def adhoc_check() -> tuple[Response, int]:
    return submit("adhoc_check", _target_params(_body()))


@bp.post("/settings")
def set_settings() -> tuple[Response, int]:
    # {"values": {KEY: "value" | null}}: null resets KEY to its .env value.
    data = _body()
    if set(data) != {"values"}:
        raise ipc.RequestRejected('body must be {"values": {"KEY": "value" | null}}')
    return submit("set_settings", {"values": data["values"]})


@bp.post("/test-email")
def test_email() -> tuple[Response, int]:
    return submit("send_test_email", {})
