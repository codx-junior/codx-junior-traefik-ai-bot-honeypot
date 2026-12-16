# Callback collector

A dependency-free Node.js service that verifies signed canary tokens and
records callbacks. See [../docs/INTEGRATION.md](../docs/INTEGRATION.md) for the
token protocol and deployment topology.

```bash
CANARY_SIGNING_SECRET='<at least 16 bytes>' \
CANARY_ADMIN_TOKEN='<private admin token>' \
CANARY_LOG='./var/callbacks.jsonl' \
node server.mjs
```

- `GET /healthz` — public health check.
- `GET /hit/<token>` — 204 for a valid signed token, 404 otherwise.
- `GET /admin/events` — recent events; requires `Authorization: Bearer
  <CANARY_ADMIN_TOKEN>`.

Events are held in a bounded in-memory ring and optionally appended as JSONL.
The service does not rate limit itself; put it behind the Traefik rate limit
and keep the admin endpoint private.

Tests:

```bash
node --test test/*.test.mjs
```
