# Local demo

Run the prototype with a local Traefik and a callback collector:

```bash
cd codx-junior-traefik-ai-bot-honeypot/examples/local
docker compose up -d
./demo.sh
docker compose logs --no-log-prefix collector
docker compose down
```

The route setup mirrors the `codx-cloud-engine` edge:

- `routes/engine.yaml` is a normal Host router to an internal backend. Treat
  it as engine-owned and overwritable.
- `routes/agent-canary.yaml` adds a higher-priority trap router for only the
  dangerous paths, plus the callback route. This is the "overlay" pattern for
  testing in codx-junior-cloud without changing generated routes.
- The trap router uses `noop@internal` as its service because the plugin must
  answer before any service is reached.

`demo.sh` checks that `/` still reaches the backend, requests `/.env`, prints
the decoy, follows the signed callback URL printed in that response, and
reads the collector's admin view.

The demo serves Traefik on `127.0.0.1:18080` and the collector admin API on
`127.0.0.1:18790`. The callback hostname is `canary.localhost`; `demo.sh`
resolves it to loopback with `curl --resolve`. Replace it with a real,
TLS-terminated canary hostname in any shared or production environment.

`traefik-static.yaml` turns on `accessLog.addInternals`; the trap router uses
`noop@internal`, and that setting is what makes the initial trap hits visible
in the Traefik access log. The live codx-junior-cloud edge already has this
setting enabled.
