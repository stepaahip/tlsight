"""Read API: endpoints, check history, logs and the results of worker requests."""

from __future__ import annotations

import logging

from flask import Blueprint, Response, jsonify, request

from tlsight.common import ipc
from tlsight.common.clock import utc_now
from tlsight.common.db import connect_ro
from tlsight.web import logview, queries
from tlsight.web.views import error, state

log = logging.getLogger("tlsight.web")

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.get("/endpoints")
def list_endpoints() -> Response:
    with connect_ro(state().config.db_path) as conn:
        rows = queries.endpoints(conn, utc_now())
        status = queries.worker_status(conn)
    return jsonify({"endpoints": rows, "worker": status})


@bp.get("/endpoints/<int:endpoint_id>")
def endpoint_detail(endpoint_id: int) -> Response | tuple[Response, int]:
    """The endpoint and its latest check (or `?check=<id>`, a check from its history)."""
    check_id = request.args.get("check", type=int)
    now = utc_now()
    with connect_ro(state().config.db_path) as conn:
        ep = queries.endpoint(conn, endpoint_id)
        if ep is None:
            return error("endpoint not found", 404)
        wanted = check_id or ep["latest_check_id"]
        detail = queries.check_detail(conn, endpoint_id, wanted, now) if wanted else None
        if check_id and detail is None:
            return error("check not found for this endpoint", 404)
        status = queries.worker_status(conn, now)
    return jsonify({"endpoint": ep, "check": detail, "worker": status})


@bp.get("/endpoints/<int:endpoint_id>/checks")
def endpoint_checks(endpoint_id: int) -> Response | tuple[Response, int]:
    limit = request.args.get("limit", 50, type=int)
    before = request.args.get("before", None, type=int)
    if not 1 <= limit <= queries.MAX_HISTORY_LIMIT:
        return error(f"limit must be 1-{queries.MAX_HISTORY_LIMIT}", 400)
    with connect_ro(state().config.db_path) as conn:
        if queries.endpoint(conn, endpoint_id) is None:
            return error("endpoint not found", 404)
        rows = queries.checks(conn, endpoint_id, utc_now(), limit=limit + 1, before=before)
    return jsonify({"checks": rows[:limit], "more": len(rows) > limit})


@bp.get("/logs")
def logs() -> Response | tuple[Response, int]:
    config = state().config
    sources = logview.sources(config.log.dir, config.worker_log_dir)
    name = request.args.get("source", "worker")
    limit = request.args.get("limit", logview.DEFAULT_LIMIT, type=int)
    if name not in sources:
        return error(f"source must be one of: {', '.join(sources)}", 400)
    if not 1 <= limit <= logview.MAX_LIMIT:
        return error(f"limit must be 1-{logview.MAX_LIMIT}", 400)
    try:
        result = logview.read(sources[name], limit)
    except OSError as exc:
        log.warning("event=log_read_failed source=%s error=%r", name, exc.strerror)
        return error("the log file cannot be read", 503)
    return jsonify({"source": name, **result})


@bp.get("/requests/<request_id>")
def request_result(request_id: str) -> Response | tuple[Response, int]:
    if not ipc.is_request_id(request_id):
        return error("invalid request id", 400)
    result = ipc.take_result(state().config.ipc_dir, request_id)
    if result is None:
        return jsonify({"status": "pending"}), 202
    return jsonify(result)
