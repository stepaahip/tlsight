-- 006_backups: time of the newest scheduled backup, for the metrics and the UI. The worker
-- reads it from the backup folder at start. NULL: no scheduled backup yet.

ALTER TABLE worker_status ADD COLUMN last_backup_at TEXT NULL;
