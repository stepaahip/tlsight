# 0003. SQLite with one writer

Status: Accepted

## Context

TLSight is a small self-hosted service: tens to a few hundred endpoints, one check cycle every
few hours, one user. It needs durable storage for endpoints, check history, certificates and
alert state. A database server would be another container to run, secure, back up and upgrade,
with credentials to manage.

web must read the data but must not be able to change it, even if it is compromised.

## Decision

SQLite in the `data` volume. The worker is the only writer and runs the migrations. web mounts
the volume read-only and opens the database with `mode=ro`.

The journal mode is `DELETE`, not `WAL`. A WAL reader needs write access to the `-shm` file,
which a read-only mount does not allow.

## Consequences

- No database server, no database credentials. A backup is a file copy.
- The read-only guarantee for web comes from the mount and the open mode, not from application
  code.
- Writes are serialized through one process, which is enough at this scale. Readers may wait
  on a write lock, so connections use a busy timeout.
- Schema changes go through numbered migrations with checksums. The worker backs up the
  database before it applies them.
- Scaling out to several worker processes or hosts would need a different database. That is
  not a goal.
