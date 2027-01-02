"""HTML pages, health check, Prometheus metrics and the favicon."""

from __future__ import annotations

from pathlib import Path

from flask import (
    Blueprint,
    Response,
    abort,
    jsonify,
    render_template,
    send_from_directory,
)

from tlsight.common.clock import utc_now
from tlsight.common.db import connect_ro
from tlsight.web import csvfile, logview, metrics, queries, settings_view
from tlsight.web.views import state

bp = Blueprint("pages", __name__)
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


@bp.get("/")
def index() -> str:
    return render_template(
        "index.html",
        import_max_rows=csvfile.IMPORT_MAX_ROWS,
        import_max_kib=csvfile.IMPORT_MAX_BYTES // 1024,
    )


@bp.get("/endpoints/<int:endpoint_id>")
def endpoint_page(endpoint_id: int) -> str:
    with connect_ro(state().config.db_path) as conn:
        ep = queries.endpoint(conn, endpoint_id)
    if ep is None:
        abort(404)
    return render_template("endpoint.html", endpoint_id=endpoint_id)


@bp.get("/settings")
def settings_page() -> str:
    with connect_ro(state().config.db_path) as conn:
        data = queries.settings(conn)
        status = queries.worker_status(conn) or {}
    return render_template(
        "settings.html",
        last_backup=status.get("last_backup_at"),
        sections=settings_view.sections(data) if data else None,
        smtp=(data or {}).get("smtp") or {},
        email_state=settings_view.email_state((data or {}).get("email_alerts")),
        email_on=(data or {}).get("email_alerts") == "on",
        error=(data or {}).get("error"),
    )


@bp.get("/logs")
def logs_page() -> str:
    return render_template("logs.html", levels=logview.LEVELS, limit=logview.DEFAULT_LIMIT)


@bp.get("/about")
def about() -> str:
    with connect_ro(state().config.db_path) as conn:
        status = queries.worker_status(conn)
    email = status.get("email_alerts") if status else None
    return render_template("about.html", email_alerts=email)


@bp.get("/health")
def health() -> tuple[Response, int]:
    with connect_ro(state().config.db_path) as conn:
        conn.execute("SELECT 1 FROM worker_status LIMIT 1").fetchall()
    return jsonify({"status": "ok", "version": state().build.version}), 200


@bp.get("/metrics")
def metrics_view() -> Response:
    with connect_ro(state().config.db_path) as conn:
        rows = queries.endpoints(conn, utc_now())
        status = queries.worker_status(conn)
        alerts = queries.alert_counts(conn)
    text = metrics.render(rows, status, state().build, alerts)
    return Response(text, content_type=metrics.CONTENT_TYPE)


# Browsers ask for /favicon.ico on pages without an icon link (/metrics, JSON).
@bp.get("/favicon.ico")
def favicon() -> Response:
    return send_from_directory(STATIC_DIR, "favicon.svg", mimetype="image/svg+xml")
