"""Flask app factory. Gunicorn entry point: `tlsight.web.wsgi:app`.

Reads the database with `mode=ro` only; every action becomes a request file for the worker
(architecture, "Request files"). The routes are in `tlsight.web.views` (one Blueprint per
area), the guards and security headers for every route in `tlsight.web.security`.
"""

from __future__ import annotations

import logging
import sqlite3

from flask import Flask

from tlsight.common import ipc
from tlsight.common.clock import utc_now
from tlsight.common.config import WebConfig, load_web_config
from tlsight.common.db import connect_ro
from tlsight.common.logs import log_startup, setup_access_log, setup_logging
from tlsight.common.version import COPYRIGHT_HOLDER, FIRST_YEAR, PROJECT_URL, build_info
from tlsight.web import queries, security, settings_view
from tlsight.web.loglevel import LogLevelSync
from tlsight.web.views import WebState, actions, api, downloads, pages

log = logging.getLogger("tlsight.web")


def create_app(config: WebConfig | None = None, *, configure_logging: bool = True) -> Flask:
    config = config or load_web_config()
    build = build_info()
    if configure_logging:
        # Opened here, in the Gunicorn worker process (one writer per log file).
        setup_logging(config.log, "app.log")
        setup_access_log(config.log, "access.log")
        log_startup(log, "web", build)

    # No cookies or sessions to steal. Cross-site requests are blocked by the required
    # X-Requested-By header and JSON body on every state-changing route, plus TRUSTED_HOSTS.
    app = Flask(__name__, template_folder="templates", static_folder="static")  # NOSONAR
    app.config.update(
        TRUSTED_HOSTS=list(config.trusted_hosts),
        MAX_CONTENT_LENGTH=ipc.MAX_FILE_BYTES,
        JSON_SORT_KEYS=False,
        SEND_FILE_MAX_AGE_DEFAULT=0,
    )
    app.extensions["tlsight"] = WebState(config, build)

    # LOG_LEVEL from the Settings page; only where this app owns the logging setup.
    if configure_logging:
        level_sync = LogLevelSync(config.db_path)
        app.before_request(level_sync.maybe_apply)

    security.install(app)
    for blueprint in (pages.bp, api.bp, downloads.bp, actions.bp):
        app.register_blueprint(blueprint)

    def page_theme() -> str:
        """Theme from the Settings page; "system" until the worker reports one."""
        try:
            with connect_ro(config.db_path) as conn:
                return settings_view.theme(queries.settings(conn))
        except sqlite3.Error:
            return "system"

    @app.context_processor
    def footer_values() -> dict[str, str]:
        year = utc_now().year
        years = str(FIRST_YEAR) if year <= FIRST_YEAR else f"{FIRST_YEAR}\u2013{year}"  # en dash
        return {
            "app_version": build.display(),
            "app_commit": build.commit or "",
            "project_url": PROJECT_URL,
            "copyright": f"© {years} {COPYRIGHT_HOLDER}",
            "theme": page_theme(),
        }

    return app
