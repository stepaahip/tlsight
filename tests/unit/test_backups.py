import logging
import os
from datetime import UTC, datetime, timedelta

import pytest

from tlsight.common.config import WorkerConfig
from tlsight.common.db import connect_ro, connect_rw
from tlsight.worker import backups, store
from tlsight.worker.backups import RETRY_AFTER, BackupSchedule
from tlsight.worker.migrate import migrate

START = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)


class Clock:
    def __init__(self, now=START):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "app.db")
    migrate(path)
    with connect_rw(path) as conn:
        store.record_start(conn, "2027-01-01T00:00:00Z", "1.2.0", None)
    return path


def _auto_copies(tmp_path):
    folder = tmp_path / "backups"
    return sorted(p.name for p in folder.glob("app-*-auto*.db")) if folder.exists() else []


def _published(db):
    with connect_ro(db) as conn:
        return conn.execute("SELECT last_backup_at FROM worker_status").fetchone()[0]


def test_first_copy_at_start_then_every_interval(db, tmp_path, caplog):
    clock = Clock()
    schedule = BackupSchedule(db, clock=clock)
    config = WorkerConfig(db_path=db, backup_interval_hours=24)

    with caplog.at_level(logging.INFO, logger="tlsight.worker"):
        assert schedule.run_if_due(config) is not None
    assert "event=backup_written" in caplog.text
    assert _published(db) == "2027-01-01T12:00:00Z"

    clock.now += timedelta(hours=23, minutes=59)
    assert schedule.run_if_due(config) is None
    clock.now += timedelta(minutes=1)
    assert schedule.run_if_due(config) is not None
    assert len(_auto_copies(tmp_path)) == 2


def test_restart_continues_the_schedule_from_the_newest_copy(db, tmp_path):
    config = WorkerConfig(db_path=db, backup_interval_hours=24)
    first = BackupSchedule(db).run_if_due(config)
    written = datetime.fromtimestamp(first.stat().st_mtime, UTC)

    # A restart an hour later: the copy is recent, no new one.
    restarted = BackupSchedule(db, clock=Clock(written + timedelta(hours=1)))
    assert restarted.run_if_due(config) is None
    assert _published(db) is not None

    # A restart after a long stop: the copy is old, a new one at once.
    os.utime(first, (first.stat().st_atime, (written - timedelta(days=3)).timestamp()))
    late = BackupSchedule(db, clock=Clock(written + timedelta(hours=1)))
    assert late.run_if_due(config) is not None
    assert len(_auto_copies(tmp_path)) == 2


def test_zero_interval_turns_backups_off(db, tmp_path):
    schedule = BackupSchedule(db, clock=Clock())

    assert schedule.run_if_due(WorkerConfig(db_path=db, backup_interval_hours=0)) is None
    assert _auto_copies(tmp_path) == []
    assert _published(db) is None  # unknown, not 0


def test_keep_limits_the_scheduled_copies(db, tmp_path):
    clock = Clock()
    schedule = BackupSchedule(db, clock=clock)
    config = WorkerConfig(db_path=db, backup_interval_hours=1, backup_keep=3)

    for _ in range(5):
        assert schedule.run_if_due(config) is not None
        clock.now += timedelta(hours=1)

    assert len(_auto_copies(tmp_path)) == 3


def test_a_failed_copy_is_retried_later_not_every_tick(db, monkeypatch, caplog):
    clock = Clock()
    schedule = BackupSchedule(db, clock=clock)
    config = WorkerConfig(db_path=db)
    calls = []

    def broken(*args, **kwargs):
        calls.append(clock.now)
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(backups, "backup", broken)
    with caplog.at_level(logging.ERROR, logger="tlsight.worker"):
        assert schedule.run_if_due(config) is None
    assert "event=backup_failed" in caplog.text

    clock.now += RETRY_AFTER - timedelta(seconds=1)
    schedule.run_if_due(config)
    clock.now += timedelta(seconds=1)
    schedule.run_if_due(config)

    assert calls == [START, START + RETRY_AFTER]
    assert _published(db) is None
