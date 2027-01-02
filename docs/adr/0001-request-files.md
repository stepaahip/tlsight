# 0001. Request files instead of an HTTP API between web and worker

Status: Accepted

## Context

web faces the browser and is the most likely part to be attacked. The worker holds everything
worth taking: outbound network access, write access to the database and the SMTP password.
web still has to ask the worker to add endpoints, run checks, change settings and send a test
email.

An HTTP API on the worker would give web a network path to the worker. Any bug in that API, in
its framework or in its parser would then be reachable from a compromised web container. The
worker would also need a listening socket, a server framework and its dependencies.

## Decision

web writes one small JSON file per action to the shared `ipc` volume. The worker polls the
volume, validates every field of every file and writes a result file that web reads back.

Validation is strict and lives only in the worker: size limit, UUID4 request ID, an action from
a fixed list, exact types (an `int` is never a `bool`), no unknown keys, a TTL and a queue limit.
Everything else is refused and logged.

## Consequences

- The worker has no listening socket. web and worker share no network.
- The only input the worker takes from web is a file it can inspect before acting on it.
- Actions are asynchronous. The worker looks for new files every second, and the UI polls
  `GET /api/requests/<id>` for the result.
- A new action needs an entry in `ipc.ACTIONS`, a validator and a handler in
  `worker/actions.py`. A test checks that every action has exactly one handler.
- The `ipc` volume is the only shared writable place between the two containers. Do not add a
  second channel.
