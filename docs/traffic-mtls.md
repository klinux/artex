# Client certificates for mutual TLS targets

A target that requires mutual TLS (mTLS) asks the client for a certificate during the TLS handshake. The recording proxy intercepts TLS, so it opens its own connection to the target, and until now it presented no certificate: the target refused the handshake. A client certificate cannot be relayed through an interception proxy, because only the holder of the private key can complete the handshake.

ARTEX solves this by holding the certificate on the server side. The operator registers a client certificate for one host of a task. When a connection of that task reaches the host through the recording proxy and the host asks for a certificate, the proxy presents it on its own upstream connection. The agent talks to the proxy as for any other host (`curl https://api.target/...`, no `--cert`), and never sees the private key.

## Registering a certificate

There are two ways to register a certificate: the operator through the API (below), and the agent through a tool during a test.

### By the operator

```
POST   /api/tasks/{id}/client-certs        {"host", "cert_pem", "key_pem", "note"}
GET    /api/tasks/{id}/client-certs
DELETE /api/tasks/{id}/client-certs/{cid}
```

- `host` is one exact name or IP address, without a wildcard, port, scheme or path. A second upload for the same host replaces the first.
- `cert_pem` is the PEM certificate, leaf first, optionally followed by its intermediates. `key_pem` is the matching private key, unencrypted PEM (PKCS#1, PKCS#8 or SEC 1).
- The upload is refused when the key does not match the certificate, the key is encrypted, or the certificate is expired or not yet valid.
- The private key is encrypted at rest (`task_client_certs.key_pem`, the same AES-256-GCM scheme as the other secrets) and is write-only: no route returns it. The list returns the host, the SHA-256 fingerprint of the leaf, subject, issuer, expiry, note, who uploaded it and when.
- Every upload and removal is logged with the operator (`[client-cert]`), and every handshake that presents a certificate is logged with the task, the host and the fingerprint (`[traffic] presenting a client certificate`).

## When a certificate is presented

All of the following must hold:

- **Traffic capture is on.** With capture off the proxy only forwards, without intercepting TLS, so the client does its own handshake.
- **Per-task isolation is `audit` or `on`.** The proxy tells which task a connection belongs to from the owner of the client socket (`traffic/attribution.go`). With isolation `off` every agent runs under the same user, nothing can be attributed, and no certificate is presented. Connections that are not one task's (`untasked`, `unattributed`, `unknown`, or a conversation) never get a certificate either, so a task can never present another task's certificate.
- **The connection goes through the HTTP recording proxy.** The SOCKS5 and transparent listeners do not intercept TLS.
- **The target asks for a certificate**, and the task has one registered for the host the client named (SNI, or the request host when the client sent no SNI).

In `on` mode the task gate admits the target before the proxy connects to it, so a certificate only ever goes to a target the task may reach. In `audit` mode the gate only logs, so the certificate goes to the registered host whenever the task reaches it.

The proxy presents a certificate only on upstream connections that belong to exactly one client connection: the connection of an intercepted tunnel, and the per-connection client used when a rewrite rule sends a request to another host. Pooled connections are never shared between tasks.

The certificate is chosen by the address the proxy dialed — the admitted `CONNECT` destination — not by the client's SNI, so a client cannot make the proxy present host B's certificate to host A by sending `CONNECT A` with SNI `B`.

A failed lookup (for example a database error) aborts the handshake with the target instead of silently continuing without a certificate.

## Changing or removing a certificate

A new upload or a delete takes effect on the next TLS handshake. An already-open TLS/HTTP-2 connection keeps the certificate it handshook with until it closes, so a target may still see the old certificate on a connection that is already up. Nothing forces those connections shut; for an immediate change, the operator can wait for the keep-alive connections to idle out.

## Registration by an agent

A worker that obtains a client certificate during the test — from an enrolment flow, or a leaked key pair — registers it itself with the `register_client_cert` tool (host, `cert_pem`, `key_pem`, optional note). `list_client_certs` shows the hosts that already have one. Both tools are bound to the `worker` agent by default.

- The host is the tool call's declared target, so the task's target gate decides it like any other new target: a host the task may not reach is blocked or held for approval before anything is stored.
- The same validation as the operator path applies (pair matches, key unencrypted, certificate valid, only CERTIFICATE blocks in the certificate field). The key is stored encrypted and the tool never returns it; the agents are told not to copy it into findings, facts or notes. The `key_pem` argument is blanked before the call is written to any durable record — the activity log, the worker trace, the interception requests and decisions with their audit, the JSONL transcript, and the `llm_records` request/response bodies (the structured bodies are field-redacted; a raw provider body that carries the call is stored as a marker). Only the in-memory call that runs keeps the key.
- `source` records who registered an entry (`user` for the operator, `agent` for the tool). An agent's registration never replaces an entry the operator registered for the host; the operator's upload does replace an agent's.
