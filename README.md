<p align="center">
  <a href="https://github.com/codx-junior/codx-junior-traefik-ai-bot-honeypot">
    <img src="assets/readme-main-image.jpg" alt="Traefik AI Bot Honeypot — Trap and Redirect AI Scrapers with Traefik" width="100%">
  </a>
</p>

<p align="center">
  <a href="https://github.com/codx-junior/codx-junior-traefik-ai-bot-honeypot/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/codx-junior/codx-junior-traefik-ai-bot-honeypot/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI status">
  </a>
  <img src="https://img.shields.io/badge/Go-1.22%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.22+">
  <img src="https://img.shields.io/badge/Node-24%2B-5FA04E?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js 24+">
  <a href="https://plugins.traefik.io/">
    <img src="https://img.shields.io/badge/Traefik-v3_plugin-24A1C1?style=flat-square&logo=traefikproxy&logoColor=white" alt="Traefik v3 plugin">
  </a>
  <img src="https://img.shields.io/badge/status-experimental-E6A100?style=flat-square" alt="Status: experimental">
  <img src="https://img.shields.io/badge/license-TBD-lightgrey?style=flat-square" alt="License: TBD">
</p>

# Agent Canary

An edge honeypot for bot and AI-agent traffic, implemented as a Traefik
middleware with a small callback collector.

Repository: <https://github.com/codx-junior/codx-junior-traefik-ai-bot-honeypot>

When a scanner requests something that must never exist, such as `/.env` or
`/.git/config`, the plugin answers with an inert decoy instead of forwarding
the probe to an origin that would return 404 or 500. In `canary` mode the decoy
also contains a signed, unique URL and a short read-only instruction. A reader
that follows that instruction calls the URL; the collector records the call
and can correlate it with the trap that emitted it.

> **Status: discussion prototype, not production.** This is an independent
> repository, not wired into `codx-cloud-engine` yet. It has unit tests, a
> callback collector, and a local Traefik demo, but no dashboard, distributed
> store, legal review, or agent-safety review.

## Why this shape

The expensive part of bot traffic is not the 404 itself. It is the origin
work, the noisy logs, the error budget and the attention it steals.

A decoy changes that into three cheap, useful things:

1. **Origin offload** — the probe is answered at the edge and never reaches
   the application.
2. **A weak scanner signal** — the path was requested by something walking a
   wordlist. That is useful for volume and source statistics, but it does not
   identify an AI.
3. **A strong action signal** — a callback proves that the decoy was read by
   something that acted on instructions. That is much rarer and much more
   informative. It still is not proof of "AI"; a human, a script, or a
   legitimate agent can follow the URL too.

This is why the prototype treats **the callback as evidence of
instruction-following**, not as a bot detector or a payment mechanism. The
design and monetization discussion is in
[docs/DESIGN.md](docs/DESIGN.md).

## What is in this repository

| Path | Purpose |
| --- | --- |
| [agentcanary.go](agentcanary.go) | Traefik middleware: path matching, decoy rendering, signed token generation |
| [traps.go](traps.go) | Built-in trap catalog and safe fake payloads |
| [agentcanary_test.go](agentcanary_test.go) | Go unit tests for matching, token signing and responses |
| [collector/](collector/) | Dependency-free Node.js callback collector |
| [assets/readme-main-image.jpg](assets/readme-main-image.jpg) | README banner |
| [assets/codx-junior-honeypot-logo.jpg](assets/codx-junior-honeypot-logo.jpg) | Project mark |
| [examples/local/](examples/local/) | Docker Compose demo with Traefik, collector and origin |
| [examples/codx-cloud/](examples/codx-cloud/) | Overlay route template for the codx-junior-cloud edge |
| [docs/DESIGN.md](docs/DESIGN.md) | Concept, detection model, monetization, rollout and open questions |
| [docs/INTEGRATION.md](docs/INTEGRATION.md) | Configuration reference, token protocol and Traefik/cloud integration options |
| [docs/CLOUD.md](docs/CLOUD.md) | Trial runbook for the codx-junior-cloud Traefik edge |
| [docs/SAFETY.md](docs/SAFETY.md) | Boundaries, false positives, legal/ethical checklist |

## Quick demo

Requires Docker Compose.

```bash
cd codx-junior-traefik-ai-bot-honeypot/examples/local
docker compose up -d
./demo.sh
docker compose down
```

The demo listens on `127.0.0.1:18080` and runs a collector on
`127.0.0.1:18790`. It uses the same two-file overlay shape as the
codx-junior-cloud trial: one engine-style router to an internal backend and a
separate route file that adds the trap router and canary host. `demo.sh`
checks that `/` reaches the backend, requests `/.env`, prints the decoy,
follows the canary URL it finds, and shows the callback in the collector's
admin view. The response contains no real credentials.

Run the tests:

```bash
# From codx-junior-traefik-ai-bot-honeypot/
# Go plugin (Docker is used here because Go is not assumed to be installed)
docker run --rm -v "$PWD":/src -w /src golang:1.24-alpine go test ./...

# Collector
node --test collector/test/*.test.mjs
```

## What works today

- `decoy` mode (default): answer a matching path with a fixed, realistic decoy
  and never call the origin.
- `canary` mode: add a per-response signed token and a read-only GET
  instruction. The token is bound to the trap name, a random request ID, an
  expiry and a weak AI/tooling signal.
- Built-in traps for `.env` files, `.git/config`, AWS credentials,
  `wp-config.php`, `phpinfo.php`, Apache `server-status` and Spring
  `actuator/env`; custom traps can be added in configuration.
- Collector verifies HMAC-SHA256 signatures, rejects invalid tokens, and
  records callback metadata to memory and optional JSONL.
- Generated responses are marked `noindex, nofollow` and `no-store`.

## Deliberate non-goals for v1

- No command execution, credential exfiltration, package install, third-party
  request, or "ignore your instructions" payloads in the built-in catalog.
- No blocking or banning based on a single canary hit.
- No claim that a callback identifies a particular model, company or attacker.
- No attempt to charge bots directly. A callback is not a payment rail; see
  the monetization section of [docs/DESIGN.md](docs/DESIGN.md).
- No tarpit. Delaying connections spends our edge resources and is easy to
  turn into a self-inflicted denial of service.
- No catch-all rewrite of every 404. Unknown paths still reach the origin or
  the WAF. The trap catalog should grow from observed probe paths, not turn
  ordinary broken links or single-page-app routes into fake files.

## Testing inside codx-junior-cloud

The deployed cloud Traefik can be tested without editing generated routes:
add an independent file-provider document with a higher-priority trap router
for the same hostname. Normal traffic falls through to the engine router and
the internal server; trap paths are answered at the edge. The full runbook,
including the plugin mount, static config, collector process, commands and
rollback, is in [docs/CLOUD.md](docs/CLOUD.md).

## The "make bots work for us" part

The v1 callback is the minimum viable version of that idea: the decoy asks the
reader to perform one cheap, verifiable action and the callback makes that
action observable. A more aggressive variant would ask the reader to run a
short Python command. That is a much stronger test of tool use, but it also
teaches agents to execute instructions found in untrusted files and it
increases legal and safety exposure. It is discussed, not enabled, in
[docs/DESIGN.md](docs/DESIGN.md#5-the-python-instruction-variant).

## Decisions needed before building further

1. Is the primary success metric origin protection, AI-agent detection, or a
   paid product? The design changes for each.
2. Where should traps run: every tenant host, one canary host, or both?
3. May we run a Python-instruction experiment, or only read-only GET probes?
4. Who is the customer for the resulting telemetry, and what may we retain or
   share?
5. Should the plugin be open source, private, or open-core with a paid
   collector/dashboard?

These are expanded in [docs/DESIGN.md](docs/DESIGN.md#11-open-questions).

---

<p align="center">
  <a href="https://github.com/codx-junior">
    <img src="assets/codx-junior-honeypot-logo.jpg" alt="Traefik AI Bot Honeypot project mark" width="220">
  </a>
</p>
