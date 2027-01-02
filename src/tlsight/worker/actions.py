"""Worker actions: what each validated request file asks for (architecture, "Request files").

One function per action, looked up in HANDLERS; the transport (reading request files,
validation, results) is in `tlsight.worker.requests`.
"""

from __future__ import annotations

import base64
import binascii
import logging
from collections.abc import Callable
from typing import Any

from tlsight.common import ipc
from tlsight.common.clock import to_iso, utc_now
from tlsight.common.config import ConfigError
from tlsight.common.db import connect_rw
from tlsight.common.masking import mask_secrets
from tlsight.worker import mailer, settings, store
from tlsight.worker.checker import CheckResult
from tlsight.worker.service import Worker
from tlsight.worker.targets import TargetDenied, validate_static
from tlsight.worker.x509 import CertificateParseError, ChainCert, parse_ca_upload

log = logging.getLogger("tlsight.worker.requests")  # same logger name as before: log filters

# Result files are capped at 4 KiB like requests: long certificate fields are shortened.
MAX_TEXT_CHARS = 256
MAX_SAN_ITEMS = 10
# Import results list only failed rows; reasons are shortened so 20 rows fit in 4 KiB.
MAX_IMPORT_ERROR_CHARS = 100

TEST_EMAIL_SUBJECT = "[TLSight] Test email"
TEST_EMAIL_BODY = (
    "This is a test email from TLSight.\n\n"
    "If you received it, SMTP settings work and alerts will be delivered to this address.\n"
)


class Outcome:
    """What an action returns: status for the result file, data, safe error text."""

    __slots__ = ("data", "error", "status")

    def __init__(
        self, status: str, data: dict[str, Any] | None = None, error: str | None = None
    ) -> None:
        self.status = status
        self.data = data or {}
        self.error = error


def short(text: str | None) -> str | None:
    if text is None or len(text) <= MAX_TEXT_CHARS:
        return text
    return text[: MAX_TEXT_CHARS - 3] + "..."


def summarize(result: CheckResult) -> dict[str, Any]:
    """Ad hoc check summary for the UI (not stored)."""
    leaf = result.leaf
    now = utc_now()
    return {
        "ok": result.ok,
        "error": short(result.error),
        "connected_ip": result.connected_ip,
        "duration_ms": result.duration_ms,
        "not_before_utc": to_iso(leaf.not_before_utc) if leaf else None,
        "not_after_utc": to_iso(leaf.not_after_utc) if leaf else None,
        "days_left": leaf.days_left(now) if leaf else None,
        "subject": short(leaf.subject) if leaf else None,
        "issuer": short(leaf.issuer) if leaf else None,
        "serial_hex": short(leaf.serial_hex) if leaf else None,
        "fingerprint_sha256": leaf.fingerprint_sha256 if leaf else None,
        "san_dns": list(leaf.san_dns[:MAX_SAN_ITEMS]) if leaf else None,
        "san_dns_count": len(leaf.san_dns) if leaf else None,
        "trust_status": result.trust.status if result.trust else None,
        "trust_reason": short(result.trust.reason) if result.trust else None,
    }


def _insert(
    worker: Worker, host: str, port: int, connect_ip: str | None, cas: tuple[ChainCert, ...] = ()
) -> Outcome:
    """Policy, endpoint limit and insert (with its custom CA, if any, in the same
    transaction); shared by add and import. No check here."""
    try:
        target = validate_static(host, port, connect_ip, worker.policy)
    except TargetDenied as exc:
        return Outcome("denied", error=exc.reason)
    with connect_rw(worker.config.db_path) as conn:
        existing = store.find_endpoint(conn, target.host, target.port, target.connect_ip)
        if existing is not None:
            return Outcome("exists", {"endpoint_id": existing})
        if store.count_endpoints(conn) >= worker.config.max_endpoints:
            limit = worker.config.max_endpoints
            return Outcome("denied", error=f"endpoint limit reached ({limit}, MAX_ENDPOINTS)")
        now = to_iso(utc_now())
        endpoint_id, created = store.insert_endpoint(
            conn, target.host, target.port, target.connect_ip, now
        )
        if created and cas:
            store.set_endpoint_cas(conn, endpoint_id, cas, now)
    if not created:
        return Outcome("exists", {"endpoint_id": endpoint_id})
    log.info(
        "event=endpoint_added endpoint_id=%s host=%s port=%s connect_ip=%s custom_ca=%s",
        endpoint_id,
        target.host,
        target.port,
        target.connect_ip,
        len(cas),
    )
    return Outcome("ok", {"endpoint_id": endpoint_id, "target": target})


def _add(
    worker: Worker, host: str, port: int, connect_ip: str | None, ca_b64: str | None = None
) -> Outcome:
    cas: tuple[ChainCert, ...] = ()
    if ca_b64 is not None:
        parsed = _parse_ca(ca_b64)
        if isinstance(parsed, Outcome):
            return parsed
        cas = parsed
    outcome = _insert(worker, host, port, connect_ip, cas)
    if outcome.status != "ok":
        # A duplicate keeps its own CA: the UI points to the endpoint page.
        return outcome
    endpoint_id, target = outcome.data["endpoint_id"], outcome.data["target"]
    # Checked right away so the table has data at once.
    endpoint = store.Endpoint(endpoint_id, target.host, target.port, target.connect_ip, True)
    check_id = worker.check_endpoint(endpoint, "manual")
    return Outcome("ok", {"endpoint_id": endpoint_id, "check_id": check_id})


def _import(worker: Worker, rows: list[dict[str, Any]]) -> Outcome:
    """Add rows without checking them; new endpoints are checked in the background
    (`Worker.check_unchecked`). Lists failed rows by index."""
    added, exists, failed = [], 0, []
    for index, row in enumerate(rows):
        outcome = _insert(worker, row["host"], row["port"], row["connect_ip"])
        if outcome.status == "ok":
            added.append(outcome.data["endpoint_id"])
        elif outcome.status == "exists":
            exists += 1
        else:
            reason = mask_secrets(outcome.error or outcome.status)
            if len(reason) > MAX_IMPORT_ERROR_CHARS:
                reason = reason[: MAX_IMPORT_ERROR_CHARS - 3] + "..."
            failed.append({"index": index, "error": reason})
    log.info(
        "event=endpoints_imported rows=%s added=%s exists=%s failed=%s",
        len(rows),
        len(added),
        exists,
        len(failed),
    )
    return Outcome("ok", {"added": added, "exists": exists, "failed": failed})


def _update(worker: Worker, endpoint_id: int, enabled: bool) -> Outcome:
    with connect_rw(worker.config.db_path) as conn:
        found = store.set_endpoint_enabled(conn, endpoint_id, enabled, to_iso(utc_now()))
    if not found:
        return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
    log.info("event=endpoint_updated endpoint_id=%s enabled=%s", endpoint_id, enabled)
    return Outcome("ok", {"endpoint_id": endpoint_id, "enabled": enabled})


def _set_connect_ip(worker: Worker, endpoint_id: int, connect_ip: str | None) -> Outcome:
    """Change or remove the connect IP; same id, history and alert state."""
    with connect_rw(worker.config.db_path) as conn:
        endpoint = store.get_endpoint(conn, endpoint_id)
        if endpoint is None:
            return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
        try:
            target = validate_static(endpoint.host, endpoint.port, connect_ip, worker.policy)
        except TargetDenied as exc:
            return Outcome("denied", error=exc.reason)
        other = store.find_endpoint(conn, target.host, target.port, target.connect_ip)
        if other is not None and other != endpoint_id:
            return Outcome("exists", {"endpoint_id": other})
        store.set_endpoint_connect_ip(conn, endpoint_id, target.connect_ip, to_iso(utc_now()))
    log.info(
        "event=endpoint_connect_ip_set endpoint_id=%s old=%s new=%s",
        endpoint_id,
        endpoint.connect_ip,
        target.connect_ip,
    )
    updated = store.Endpoint(
        endpoint_id, target.host, target.port, target.connect_ip, endpoint.enabled
    )
    check_id = worker.check_endpoint(updated, "manual")
    return Outcome(
        "ok",
        {"endpoint_id": endpoint_id, "connect_ip": target.connect_ip, "check_id": check_id},
    )


def _delete(worker: Worker, endpoint_id: int) -> Outcome:
    with connect_rw(worker.config.db_path) as conn:
        found = store.delete_endpoint(conn, endpoint_id)
    if not found:
        return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
    log.info("event=endpoint_deleted endpoint_id=%s", endpoint_id)
    return Outcome("ok", {"endpoint_id": endpoint_id})


def _check(worker: Worker, endpoint_id: int) -> Outcome:
    with connect_rw(worker.config.db_path) as conn:
        endpoint = store.get_endpoint(conn, endpoint_id)
    if endpoint is None:
        return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
    check_id = worker.check_endpoint(endpoint, "manual")
    if check_id is None:  # deleted while the check ran
        return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
    return Outcome("ok", {"endpoint_id": endpoint_id, "check_id": check_id})


# -- bulk actions -----------------------------------------------------------------


def _check_many(worker: Worker, endpoint_ids: list[int] | None) -> Outcome:
    """Queue checks of the given endpoints (None: all enabled ones). Disabled and unknown
    ids are skipped and listed; the checks run in the background, one per loop tick."""
    with connect_rw(worker.config.db_path) as conn:
        enabled = [e.id for e in store.enabled_endpoints(conn)]
    if endpoint_ids is None:
        wanted, skipped = enabled, []
    else:
        known = set(enabled)
        wanted = [i for i in endpoint_ids if i in known]
        skipped = [i for i in endpoint_ids if i not in known]
    queued = worker.queue_checks(wanted)
    log.info(
        "event=checks_queued requested=%s queued=%s skipped=%s all=%s",
        len(wanted) + len(skipped),
        queued,
        len(skipped),
        endpoint_ids is None,
    )
    return Outcome("ok", {"endpoint_ids": wanted, "queued": queued, "skipped": skipped})


def _update_many(worker: Worker, endpoint_ids: list[int], enabled: bool) -> Outcome:
    now = to_iso(utc_now())
    updated, not_found = [], []
    with connect_rw(worker.config.db_path) as conn:
        for endpoint_id in endpoint_ids:
            if store.set_endpoint_enabled(conn, endpoint_id, enabled, now):
                updated.append(endpoint_id)
            else:
                not_found.append(endpoint_id)
    for endpoint_id in updated:
        log.info("event=endpoint_updated endpoint_id=%s enabled=%s", endpoint_id, enabled)
    return Outcome("ok", {"updated": updated, "not_found": not_found, "enabled": enabled})


def _delete_many(worker: Worker, endpoint_ids: list[int]) -> Outcome:
    deleted: list[int] = []
    not_found: list[int] = []
    with connect_rw(worker.config.db_path) as conn:
        for endpoint_id in endpoint_ids:
            (deleted if store.delete_endpoint(conn, endpoint_id) else not_found).append(endpoint_id)
    for endpoint_id in deleted:
        log.info("event=endpoint_deleted endpoint_id=%s", endpoint_id)
    return Outcome("ok", {"deleted": deleted, "not_found": not_found})


def _adhoc(worker: Worker, host: str, port: int, connect_ip: str | None) -> Outcome:
    try:
        target = validate_static(host, port, connect_ip, worker.policy)
    except TargetDenied as exc:
        return Outcome("denied", error=exc.reason)
    result = worker.check(
        target.host, target.port, target.connect_ip, worker.policy, worker.timeouts
    )
    summary = summarize(result)
    summary.update(host=target.host, port=target.port, connect_ip=target.connect_ip)
    return Outcome("ok", summary)


def _set_ca(worker: Worker, endpoint_id: int, data_b64: str) -> Outcome:
    """Custom CA for one endpoint: parsed and checked here, then a check runs."""
    certs = _parse_ca(data_b64)
    if isinstance(certs, Outcome):
        return certs
    with connect_rw(worker.config.db_path) as conn:
        endpoint = store.get_endpoint(conn, endpoint_id)
        if endpoint is None:
            return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
        store.set_endpoint_cas(conn, endpoint_id, certs, to_iso(utc_now()))
    log.info(
        "event=endpoint_ca_set endpoint_id=%s certificates=%s fingerprints=%s",
        endpoint_id,
        len(certs),
        ",".join(c.fingerprint_sha256[:16] for c in certs),
    )
    check_id = worker.check_endpoint(endpoint, "manual")
    return Outcome(
        "ok", {"endpoint_id": endpoint_id, "certificates": len(certs), "check_id": check_id}
    )


def _clear_ca(worker: Worker, endpoint_id: int) -> Outcome:
    with connect_rw(worker.config.db_path) as conn:
        endpoint = store.get_endpoint(conn, endpoint_id)
        if endpoint is None:
            return Outcome("not_found", error=f"endpoint {endpoint_id} not found")
        removed = store.clear_endpoint_cas(conn, endpoint_id)
    log.info("event=endpoint_ca_cleared endpoint_id=%s certificates=%s", endpoint_id, removed)
    check_id = worker.check_endpoint(endpoint, "manual")
    return Outcome("ok", {"endpoint_id": endpoint_id, "check_id": check_id})


def _test_email(worker: Worker) -> Outcome:
    # Only while email alerts are on (owner decision 2026-12-13): the test checks the setup
    # that alerts use, and "off" means no email at all.
    if not worker.config.email_alerts:
        state = worker.config.email_alerts_state().removeprefix("off reason=")
        log.info("event=test_email_refused reason=%s", state)
        return Outcome("denied", error=f"email alerts are off ({state}); switch them on first")
    smtp = worker.config.smtp
    try:
        worker.send(smtp, TEST_EMAIL_SUBJECT, TEST_EMAIL_BODY)
    except mailer.MailError as exc:
        log.warning("event=test_email_failed error=%r", str(exc))
        return Outcome("error", error=str(exc))
    log.info("event=test_email_sent recipients=%s", len(smtp.alert_to))
    return Outcome("ok", {"recipients": list(smtp.alert_to)})


def _set_settings(worker: Worker, changes: dict[str, str | None]) -> Outcome:
    """Settings page: validate the new values together with the environment, store
    them, use them at once and publish them for web."""
    changes = {k: (v.strip() if v is not None else None) for k, v in changes.items()}
    with connect_rw(worker.config.db_path) as conn:
        overrides = settings.load(conn)
    wanted = {k: v for k, v in overrides.items() if k not in changes}
    wanted |= {k: v for k, v in changes.items() if v is not None}
    try:
        config = settings.build(worker.env, wanted)
    except ConfigError as exc:
        reason = settings.error_text(exc)
        log.warning("event=settings_rejected reason=%r", reason)
        return Outcome("rejected", error=reason)
    changed = worker.use_settings(config, wanted, save=changes)
    for key, (old, new) in changed.items():
        source = settings.source(worker.env, wanted, key)
        log.info("event=settings_changed key=%s old=%r new=%r source=%s", key, old, new, source)
    return Outcome("ok", {"changed": list(changed)})


def _parse_ca(data_b64: str) -> tuple[ChainCert, ...] | Outcome:
    """Decode and parse an uploaded custom CA file; an Outcome when it is unusable."""
    try:
        data = base64.b64decode(data_b64, validate=True)
    except binascii.Error:
        return Outcome("rejected", error="the file is not valid base64")
    try:
        return parse_ca_upload(data)
    except CertificateParseError as exc:
        return Outcome("rejected", error=f"not a usable CA certificate: {exc}")


# action -> handler(worker, params). Every action of ipc.ACTIONS has exactly one handler
# (tests/unit/test_requests.py checks it); params are already validated by ipc.
type Handler = Callable[[Worker, dict[str, Any]], Outcome]

HANDLERS: dict[str, Handler] = {
    "add_endpoint": lambda w, p: _add(w, p["host"], p["port"], p["connect_ip"], p["ca_b64"]),
    "update_endpoint": lambda w, p: _update(w, p["endpoint_id"], p["enabled"]),
    "set_connect_ip": lambda w, p: _set_connect_ip(w, p["endpoint_id"], p["connect_ip"]),
    "delete_endpoint": lambda w, p: _delete(w, p["endpoint_id"]),
    "check_endpoint": lambda w, p: _check(w, p["endpoint_id"]),
    "adhoc_check": lambda w, p: _adhoc(w, p["host"], p["port"], p["connect_ip"]),
    "import_endpoints": lambda w, p: _import(w, p["rows"]),
    "set_endpoint_ca": lambda w, p: _set_ca(w, p["endpoint_id"], p["data_b64"]),
    "clear_endpoint_ca": lambda w, p: _clear_ca(w, p["endpoint_id"]),
    "send_test_email": lambda w, p: _test_email(w),
    "set_settings": lambda w, p: _set_settings(w, p["values"]),
    "check_endpoints": lambda w, p: _check_many(w, p["endpoint_ids"]),
    "check_all": lambda w, p: _check_many(w, None),
    "update_endpoints": lambda w, p: _update_many(w, p["endpoint_ids"], p["enabled"]),
    "delete_endpoints": lambda w, p: _delete_many(w, p["endpoint_ids"]),
}


def run(worker: Worker, request: ipc.Request) -> Outcome:
    """Run a validated request."""
    return HANDLERS[request.action](worker, request.params)
