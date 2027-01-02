# 0004. Resolve and validate the target on every check

Status: Accepted

## Context

Users enter host names, and the worker connects to them from inside the deployment. Without
limits this is server-side request forgery: a host name can point at the cloud metadata address,
at loopback, at the private network or at TLSight's own containers.

Validating the host only when it is added is not enough. DNS answers change. A name that was
public when it was added can later resolve to an internal address. A resolver can also give a
different answer on a second lookup than on the first one (DNS rebinding).

## Decision

The target policy runs in the worker on every check:

- The host name is resolved once per check. Every resolved address must pass the policy, or the
  whole check is refused.
- The check connects to an address from that same answer. The name is never resolved a second
  time for the connection. SNI still carries the host name.
- Loopback, link-local, multicast and reserved addresses are always refused. Private networks
  are refused unless listed in `ALLOWED_PRIVATE_NETWORKS`. TLSight's own subnets can never be
  allowed. Only ports from `ALLOWED_PORTS` are used.
- A refused check is stored as a failed check with the reason.

## Consequences

- A DNS change cannot turn an existing endpoint into an internal request.
- Every check costs one DNS lookup.
- A host with one bad address among good ones fails as a whole. This is deliberate: it is not
  safe to guess which address the operator meant.
- Any new way to open a connection (another protocol, a STARTTLS check) must go through the same
  policy and connect to the validated address.
