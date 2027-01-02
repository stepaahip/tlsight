# 0002. Two TLS handshakes per check

Status: Accepted

## Context

A certificate monitor must show certificates that are already broken: expired, self-signed,
issued for another name or signed by an unknown CA. A verifying handshake fails on exactly these
certificates, so it cannot read them.

A handshake without verification (`CERT_NONE`) reads any certificate, but proves nothing about
it. Showing its result as trusted would hide the problems the monitor exists to find.

## Decision

Every check makes two handshakes to the same validated address with the same SNI:

1. Without verification, to read the certificate and the chain the server sends.
2. With verification of the chain and the host name, against the system CA store or only the
   endpoint's custom CA. Its result alone is the trust status: `trusted`, `untrusted`,
   `hostname_mismatch` or `error`.

The chain as sent and the verified chain are stored and labelled separately.

## Consequences

- Expired and untrusted certificates are still shown with their details.
- Each check opens two connections, which doubles the handshake load on the target.
- `error` in the second handshake means "unknown". It is not reported as untrusted, and the
  `ssl_cert_trusted` metric is absent for it.
- Code must never take trust from the first handshake or present its chain as verified.
