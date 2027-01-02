"""Scheduled database backups (BACKUP_INTERVAL_HOURS, BACKUP_KEEP).

The schedule follows the wall clock and the newest scheduled copy in the backup folder, so a
restart neither resets it nor makes an extra copy. The first copy after start is written at
once when the newest one is older than the interval. A failed copy is retried after
RETRY_AFTER, not on every tick. The time of the newest copy goes to `worker_status` for the
metrics and the UI.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from tlsight.common.clock import to_iso, utc_now
from tlsight.common.config import WorkerConfig
from tlsight.common.db import connect_rw
from tlsight.worker import store
from tlsight.worker.migrate import AUTO_LABEL, backup, latest_backup_time

log = logging.getLogger("tlsight.worker")

RETRY_AFTER = timedelta(hours=1)


@dataclass(slots=True)
class BackupSchedule:
    db_path: str
    clock: Callable[[], datetime] = utc_now
    last: datetime | None = field(init=False, default=None)
    retry_at: datetime | None = field(init=False, default=None)
    _loaded: bool = field(init=False, default=False)

    def _load(self) -> None:
        self.last = latest_backup_time(self.db_path, AUTO_LABEL)
        self._publish()
        self._loaded = True

    def _publish(self) -> None:
        with connect_rw(self.db_path) as conn:
            store.record_backup(conn, to_iso(self.last) if self.last else None)

    def run_if_due(self, config: WorkerConfig) -> Path | None:
        """Write a scheduled copy when one is due; returns its path."""
        if not self._loaded:
            self._load()
        if config.backup_interval_hours == 0:
            return None
        now = self.clock()
        if self.retry_at is not None and now < self.retry_at:
            return None
        if self.last is not None and now - self.last < timedelta(
            hours=config.backup_interval_hours
        ):
            return None
        try:
            path = backup(self.db_path, AUTO_LABEL, keep=config.backup_keep)
        except (OSError, sqlite3.Error) as exc:
            self.retry_at = now + RETRY_AFTER
            log.error("event=backup_failed error=%r retry_at=%s", str(exc), to_iso(self.retry_at))
            return None
        self.retry_at = None
        self.last = now
        self._publish()
        log.info("event=backup_written file=%s keep=%s", path.name, config.backup_keep)
        return path
