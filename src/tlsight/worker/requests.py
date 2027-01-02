"""Worker side of the request-file protocol (architecture, "Request files").

Each pass: delete expired results and stale `.tmp` files, take the oldest request files (at
most MAX_PENDING_REQUESTS, extra files are dropped), and for each one: open without following
links, size ≤ 4 KiB, delete it, validate strictly (`common.ipc`), run the action
(`tlsight.worker.actions`, which also applies the target policy), write the result. Everything
rejected is logged with a safe reason; when the file name is a valid id, a `rejected` result is
written so the UI does not wait for a timeout.
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path

from tlsight.common import ipc
from tlsight.common.clock import utc_now
from tlsight.common.config import WorkerConfig
from tlsight.common.masking import mask_secrets
from tlsight.worker import actions
from tlsight.worker.actions import Outcome, short
from tlsight.worker.service import Worker

log = logging.getLogger("tlsight.worker.requests")


class RequestProcessor:
    def __init__(
        self,
        worker: Worker,
        *,
        stop: threading.Event | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.worker = worker
        self.stop = stop or threading.Event()
        self.clock = clock  # wall clock, compared with file mtimes
        ipc.ensure_dirs(self.config.ipc_dir)

    @property
    def config(self) -> WorkerConfig:
        """The worker's current configuration (read-only: Worker.reconfigure changes it)."""
        return self.worker.config

    # -- pass ----------------------------------------------------------------------------

    def process(self) -> int:
        """One pass over the request directory. Returns the number of requests handled."""
        self._cleanup()
        files = self._request_files()
        limit = self.config.max_pending_requests
        for extra in files[limit:]:
            self._drop(extra, "queue full")
        handled = 0
        for path in files[:limit]:
            if self.stop.is_set():
                break
            self._handle(path)
            handled += 1
        return handled

    def _request_files(self) -> list[Path]:
        entries = []
        for path in ipc.requests_dir(self.config.ipc_dir).glob("*.json"):
            with contextlib.suppress(FileNotFoundError):
                entries.append((path.lstat().st_mtime, path.name, path))
        return [path for _, _, path in sorted(entries)]

    def _cleanup(self) -> None:
        now = self.clock()
        stale = [
            (ipc.results_dir(self.config.ipc_dir), "*", self.config.result_ttl_seconds),
            (ipc.requests_dir(self.config.ipc_dir), "*.tmp", self.config.request_ttl_seconds),
        ]
        for directory, pattern, ttl in stale:
            for path in directory.glob(pattern):
                with contextlib.suppress(FileNotFoundError):
                    if now - path.lstat().st_mtime > ttl:
                        path.unlink()
                        log.info("event=ipc_file_expired file=%s/%s", directory.name, path.name)
        # Anything else in requests/ (not *.json, not *.tmp) is not ours: drop it.
        for path in ipc.requests_dir(self.config.ipc_dir).iterdir():
            if not (path.name.endswith(".json") or path.name.endswith(".tmp")):
                self._drop(path, "unexpected file name")

    def _drop(self, path: Path, reason: str) -> None:
        file_id = path.name.removesuffix(".json")
        _remove(path)
        log.warning("event=request_rejected file=%r reason=%r", path.name[:80], reason)
        if ipc.is_request_id(file_id) and path.name.endswith(".json"):
            self._write(file_id, None, Outcome("rejected", error=reason))

    # -- one request ---------------------------------------------------------------------

    def _handle(self, path: Path) -> None:
        file_id = path.name.removesuffix(".json")
        if not ipc.is_request_id(file_id):
            self._drop(path, "file name is not a UUID4")
            return
        try:
            # Up to 32 KiB here; validate_request then applies 4 KiB to every action but
            # set_endpoint_ca.
            data = ipc.read_limited(path, ipc.MAX_LARGE_FILE_BYTES)
        except ipc.RequestRejected as exc:
            self._drop(path, str(exc))
            return
        finally:
            # Delete before running: a request that crashes the worker is not retried forever.
            _remove(path)
        try:
            request = ipc.validate_request(
                data, file_id, now=utc_now(), ttl_seconds=self.config.request_ttl_seconds
            )
        except ipc.RequestRejected as exc:
            log.warning("event=request_rejected id=%s reason=%r", file_id, str(exc))
            self._write(file_id, None, Outcome("rejected", error=str(exc)))
            return

        started = time.monotonic()
        try:
            outcome = actions.run(self.worker, request)
        except Exception:
            log.exception("event=request_failed id=%s action=%s", request.id, request.action)
            outcome = Outcome("error", error="internal error, see the worker log")
        log.info(
            "event=request_done id=%s action=%s status=%s duration_ms=%s error=%r",
            request.id,
            request.action,
            outcome.status,
            int((time.monotonic() - started) * 1000),
            outcome.error,
        )
        self._write(request.id, request.action, outcome)

    def _write(self, request_id: str, action: str | None, outcome: Outcome) -> None:
        try:
            ipc.write_result(
                self.config.ipc_dir,
                request_id,
                action,
                outcome.status,
                now=utc_now(),
                data=outcome.data,
                error=short(mask_secrets(outcome.error) if outcome.error else None),
            )
        except (OSError, ValueError) as exc:
            log.error("event=result_write_failed id=%s error=%r", request_id, str(exc))


def _remove(path: Path) -> None:
    """Delete a file, or an empty directory someone put in the queue; never raises."""
    try:
        if path.is_dir() and not path.is_symlink():
            path.rmdir()
        else:
            path.unlink()
    except OSError as exc:
        if not isinstance(exc, FileNotFoundError):
            log.error("event=ipc_remove_failed file=%r error=%r", path.name[:80], exc.strerror)
