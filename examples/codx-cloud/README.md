# codx-junior-cloud overlay

These files are the start of a trial deployment on the codx-junior-cloud edge:

- `traefik-static.snippet.yaml` adds the local plugin declaration.
- `agent-canary.routes.yaml` is an independent file-provider document with a
  higher-priority trap router for an existing internal server host, plus the
  callback router, collector service and rate limit.

The full runbook - plugin mount, static-config edit, collector startup, test
commands and rollback - is in [../../docs/CLOUD.md](../../docs/CLOUD.md).

The example targets `website.vm.codx-junior.ai`. Change that host to a
non-critical tenant before copying it into a live route directory.
