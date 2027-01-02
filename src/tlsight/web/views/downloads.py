"""File downloads: certificates, chains, custom CAs and the CSV export."""

from __future__ import annotations

from flask import Blueprint, Response, abort

from tlsight.common.clock import utc_now
from tlsight.common.db import connect_ro
from tlsight.web import certfiles, csvfile, queries
from tlsight.web.views import state

bp = Blueprint("downloads", __name__)


def _attachment(data: bytes | str, name: str, mimetype: str) -> Response:
    return Response(
        data,
        mimetype=mimetype,
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@bp.get("/endpoints/<int:endpoint_id>/checks/<int:check_id>/certs/<fingerprint>.<ext>")
def certificate(endpoint_id: int, check_id: int, fingerprint: str, ext: str) -> Response:
    if ext not in ("pem", "cer") or not certfiles.FINGERPRINT_RE.fullmatch(fingerprint):
        abort(404)
    with connect_ro(state().config.db_path) as conn:
        ep = queries.endpoint(conn, endpoint_id)
        der = queries.certificate_der(conn, endpoint_id, check_id, fingerprint)
        detail = queries.check_detail(conn, endpoint_id, check_id, utc_now()) if der else None
    if ep is None or der is None or detail is None:
        abort(404)
    positions = [
        c["position"]
        for kind in queries.CHAIN_KINDS
        for c in detail["chains"][kind]
        if c["fingerprint_sha256"] == fingerprint
    ]
    name = certfiles.cert_name(ep["host"], min(positions, default=0), fingerprint)
    if ext == "pem":
        return _attachment(certfiles.pem(der), f"{name}.pem", "application/x-pem-file")
    return _attachment(der, f"{name}.cer", "application/pkix-cert")


@bp.get("/endpoints/<int:endpoint_id>/checks/<int:check_id>/chain/<kind>.<ext>")
def chain(endpoint_id: int, check_id: int, kind: str, ext: str) -> Response:
    if kind not in queries.CHAIN_KINDS or ext not in ("pem", "p7b", "zip"):
        abort(404)
    with connect_ro(state().config.db_path) as conn:
        ep = queries.endpoint(conn, endpoint_id)
        found = ep and queries.check_detail(conn, endpoint_id, check_id, utc_now())
        ders = queries.chain_der(conn, check_id, kind) if found else []
        p7b = queries.chain_p7b(conn, check_id, kind) if found else None
    if not ders or ep is None:
        abort(404)
    base = f"{certfiles.safe_name(ep['host'])}-{kind}"
    if ext == "pem":
        data = b"".join(certfiles.pem(der) for _, der in ders)
        return _attachment(data, f"{base}-fullchain.pem", "application/x-pem-file")
    if ext == "p7b":
        if p7b is None:
            abort(404)
        return _attachment(p7b, f"{base}.p7b", "application/x-pkcs7-certificates")
    data = certfiles.chain_zip(ep["host"], kind, ders, p7b, utc_now())
    return _attachment(data, f"{base}.zip", "application/zip")


@bp.get("/endpoints/<int:endpoint_id>/ca/<fingerprint>.pem")
def custom_ca(endpoint_id: int, fingerprint: str) -> Response:
    if not certfiles.FINGERPRINT_RE.fullmatch(fingerprint):
        abort(404)
    with connect_ro(state().config.db_path) as conn:
        ep = queries.endpoint(conn, endpoint_id)
        der = queries.custom_ca_der(conn, endpoint_id, fingerprint) if ep else None
    if ep is None or der is None:
        abort(404)
    name = f"{certfiles.safe_name(ep['host'])}-custom-ca-{fingerprint[:8]}.pem"
    return _attachment(certfiles.pem(der), name, "application/x-pem-file")


@bp.get("/api/endpoints/export.csv")
def export_endpoints() -> Response:
    with connect_ro(state().config.db_path) as conn:
        rows = queries.export_rows(conn)
    name = f"tlsight-endpoints-{utc_now():%Y%m%d}.csv"
    return _attachment(csvfile.export(rows), name, "text/csv")
