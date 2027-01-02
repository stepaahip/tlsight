"""Route groups (Flask Blueprints) of the web app and what they share.

pages      HTML pages, /health, /metrics, /favicon.ico
api        read API: endpoints, checks, logs, request results
downloads  certificate, chain, custom CA and CSV files
actions    state-changing routes: each one writes a request file for the worker

The app's configuration and build info are in `app.extensions` (see `state()`); views never
write the database (it is opened with `mode=ro`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from flask import Response, current_app, jsonify

from tlsight.common.config import WebConfig
from tlsight.common.version import BuildInfo


@dataclass(frozen=True, slots=True)
class WebState:
    config: WebConfig
    build: BuildInfo


def state() -> WebState:
    """The running app's configuration and build info."""
    value: WebState = current_app.extensions["tlsight"]
    return value


def error(message: str, status: int, **extra: Any) -> tuple[Response, int]:
    return jsonify({"error": message, **extra}), status
