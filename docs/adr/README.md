# Architecture decision records

Short records of decisions that shape TLSight and are easy to undo by accident. Each record says
what problem the decision solves, what was chosen, and what it costs. Read the related record
before changing one of these areas. If a decision changes, add a new record that replaces the
old one and mark the old one as replaced. Do not rewrite an accepted record.

These records are for contributors. [docs/architecture.md](../architecture.md) describes the
current design for users.

| Record | Decision |
|---|---|
| [0001](0001-request-files.md) | web asks the worker for actions through request files, not an HTTP API |
| [0002](0002-two-handshakes.md) | Two TLS handshakes: one reads the certificate, one decides trust |
| [0003](0003-sqlite.md) | SQLite with one writer and read-only readers |
| [0004](0004-resolve-on-every-check.md) | The target policy resolves and validates the host on every check |

## Format

```markdown
# NNNN. Title

Status: Accepted | Replaced by NNNN

## Context
The problem and the forces behind it.

## Decision
What was chosen.

## Consequences
What becomes easier, what becomes harder, and what must stay true.
```
