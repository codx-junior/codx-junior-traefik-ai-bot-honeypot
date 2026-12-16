# Integration and operations

## Local demo

The complete runnable example is in [examples/local/](../examples/local/).
It uses Traefik v3.7.17, a `node:24-alpine` collector and `traefik/whoami` as
the internal backend. The router layout mirrors the codx-junior-cloud edge:
an engine-style router plus a separate overlay file with the trap router.

```bash
cd codx-junior-traefik-ai-bot-honeypot/examples/local
docker compose up -d
./demo.sh
docker compose down
```

The example serves the demo on `127.0.0.1:18080` and publishes the collector
admin API on loopback at `127.0.0.1:18790`.

The codx-junior-cloud trial runbook is in [CLOUD.md](CLOUD.md).

## Install as a local Traefik plugin

The plugin package is `codx_junior_traefik_ai_bot_honeypot`. Its module path
must match the directory name under `plugins-local/src`, and the package name
must match the module basename (with hyphens converted to underscores);
changing only one of them makes Traefik fail with an error such as
`failed to eval New: undefined: ...`.

Place the Go module here, relative to the Traefik process working directory:

```text
plugins-local/
  src/github.com/codx-junior/codx-junior-traefik-ai-bot-honeypot/
    go.mod
    agentcanary.go
    traps.go
    .traefik.yml
```

Static configuration:

```yaml
experimental:
  localPlugins:
    agent-canary:
      moduleName: github.com/codx-junior/codx-junior-traefik-ai-bot-honeypot
```

Dynamic configuration:

```yaml
http:
  middlewares:
    agent-canary:
      plugin:
        agent-canary:
          mode: decoy
  routers:
    site:
      rule: Host(`www.example.com`)
      entryPoints:
        - websecure
      service: site
      middlewares:
        - agent-canary
```

Plugin source is loaded at Traefik startup. A source change requires a
restart; dynamic configuration changes (including mode and payloads) can be
reloaded without one.

For a catalog install, the repository root needs `go.mod`, `.traefik.yml` and
a tagged release. This repository is not published as a catalog plugin yet.

## Callback topology

Use a dedicated public hostname for callbacks. Do not route the callback
through the middleware, and do not put the collector admin endpoint on a
public router.

Example, assuming the collector listens on the private address `10.201.0.50:8790`:

```yaml
http:
  routers:
    canary-hit:
      rule: Host(`canary.example.com`) && PathPrefix(`/hit/`)
      entryPoints:
        - websecure
      service: canary-collector
      priority: 2000
      tls:
        certResolver: myresolver
      middlewares:
        - canary-rate-limit

  services:
    canary-collector:
      loadBalancer:
        servers:
          - url: http://10.201.0.50:8790

  middlewares:
    canary-rate-limit:
      rateLimit:
        average: 20
        burst: 40
        period: 1s
        sourceCriterion:
          ipStrategy:
            depth: 1
```

Plugin configuration:

```yaml
mode: canary
callbackBaseURL: https://canary.example.com/hit
signingSecret: "<shared secret, at least 16 bytes>"
```

The plugin emits `https://canary.example.com/hit/<token>`. The collector
receives `/hit/<token>` directly, so no prefix rewrite is needed. The local
demo uses `canary.localhost` as the callback host and resolves it with
`curl --resolve` to avoid needing real DNS.

Do not expose the collector's `/admin/events` endpoint through this router.
The admin view is intended for a private network, an SSH tunnel, or an
authenticated console.

## Configuration reference

All regexp matching is against a normalized, lower-cased request path with
dot segments and duplicate slashes removed. Query strings are ignored.

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `mode` | string | `decoy` | `decoy` answers without instructions. `canary` adds the signed callback instruction. |
| `callbackBaseURL` | string | — | Required in canary mode. `http`/`https`, no credentials, query or fragment. The token is appended as a path segment. |
| `signingSecret` | string | — | Required in canary mode; at least 16 bytes. Must match the collector's `CANARY_SIGNING_SECRET`. |
| `tokenTTLSeconds` | int | `86400` | Freshness claim in the token. The collector logs expired tokens as late callbacks. |
| `disableDefaultTraps` | bool | `false` | Disable the built-in catalog. |
| `disableAIDetection` | bool | `false` | Stop adding the weak AI/tooling flag and header signals to tokens. |
| `aiUserAgentRegexps` | []string | — | Additional user-agent regexps. The built-in patterns are always included unless AI detection is disabled. |
| `aiHeaders` | []string | — | Additional header names that mark an AI/tooling signal. |
| `excludePaths` | []string | — | Exact normalized paths that must pass through. |
| `traps` | []TrapConfig | — | Custom traps, evaluated before built-ins. |

Trap fields:

| Field | Meaning |
| --- | --- |
| `name` | Required. Also appears in the token and the per-trap statistics. |
| `paths` | Exact path matches. |
| `pathRegexp` | RE2 regexp. Applied to the normalized lower-case path. |
| `statusCode` | Default `200`. |
| `contentType` | Default `text/plain; charset=utf-8`. |
| `body` | Required. The decoy response. |
| `agentHint` | Added in canary mode where `{{AGENT_HINT}}` appears in the body, otherwise appended. Use `{{CANARY_URL}}` inside it. |

Body placeholders:

| Placeholder | Replaced with |
| --- | --- |
| `{{AGENT_HINT}}` | The trap's `agentHint` in canary mode; empty in decoy mode. |
| `{{CANARY_URL}}` | The signed callback URL in canary mode; empty otherwise. |
| `{{TOKEN}}` | The raw signed token in canary mode; empty otherwise. |
| `{{TRAP}}` | The trap name. |

Bodies and hints should be valid for their content type. The plugin does not
parse or escape them. In particular, do not put a multi-line hint inside a
JSON string.

### Default AI/tooling signals

These are heuristics, not an identity check:

- user-agent tokens for declared AI crawlers (for example `GPTBot`,
  `OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `Claude-User`,
  `Claude-SearchBot`, `PerplexityBot`, `CCBot`, `Bytespider`, `Amazonbot`,
  `Meta-ExternalAgent`);
- common automation/tooling user agents (`python-requests`, `httpx`,
  `aiohttp`, `node-fetch`, `undici`, `go-http-client`, `scrapy`, `Playwright`,
  `Puppeteer`, `Selenium`, `HeadlessChrome`, `curl`, `wget`);
- the headers `Mcp-Session-Id` and `MCP-Protocol-Version`.

The current token only records a boolean for this signal. The initial request
user agent is visible in Traefik access logs, but it is not stored in the
token. The collector records the **callback** user agent and headers.

### Built-in trap names

`dotenv`, `git-config`, `aws-credentials`, `wp-config`, `phpinfo`,
`server-status`, `actuator-env`. See [traps.go](../traps.go). The names are
also the `trap` field in collector events, so use variant names when testing
different wording.

## Token protocol

The token is self-contained and signed, not encrypted. It must not contain
secrets.

```text
payload   = base64url(JSON({
              "v": 1,
              "trap": "<trap name>",
              "id": "<24 hex chars>",
              "exp": <unix seconds>,
              "ai": <boolean>
            }))
signature = base64url(HMAC-SHA256(signingSecret, payload))
token     = payload + "." + signature
```

Callback URLs are `callbackBaseURL + "/" + token`.

The collector verifies the HMAC over the encoded payload before decoding it.
It accepts tokens that have expired because late callbacks are still useful
and are marked `tokenExpired: true`. It rejects unknown versions, missing
fields or invalid signatures.

Rotating the signing secret invalidates every previously issued token. There
is no per-token revocation list.

## Collector

Run:

```bash
cd codx-junior-traefik-ai-bot-honeypot
CANARY_SIGNING_SECRET='<same secret as the plugin>' \
CANARY_ADMIN_TOKEN='<private admin token>' \
CANARY_LOG='./var/callbacks.jsonl' \
node collector/server.mjs
```

Environment:

| Variable | Default | Meaning |
| --- | --- | --- |
| `CANARY_SIGNING_SECRET` | required | Must be at least 16 bytes and match the plugin. |
| `HOST` | `127.0.0.1` | Collector listen address. |
| `PORT` | `8790` | Collector listen port. |
| `CANARY_ADMIN_TOKEN` | unset | Enables `GET /admin/events`; without it the endpoint is not found. |
| `CANARY_LOG` | unset | JSONL path. Without it events are only in memory/stdout. |
| `CANARY_MAX_EVENTS` | `1000` | In-memory ring size. The JSONL file is not capped. |

Endpoints:

| Endpoint | Auth | Behavior |
| --- | --- | --- |
| `GET /healthz` | none | `200 {"ok":true}` |
| `GET /hit/<token>` | signature | `204` on a valid token; `404` otherwise |
| `GET /admin/events` | `Authorization: Bearer <CANARY_ADMIN_TOKEN>` | `200` with recent events; `401` without valid auth |

Callback event shape:

```json
{
  "receivedAt": "2026-12-16T05:10:36.289Z",
  "trap": "dotenv",
  "requestId": "f4010d86d25c9886a244b196",
  "suspectedAI": true,
  "tokenExpiresAt": "2026-12-17T05:10:36.000Z",
  "tokenExpired": false,
  "sourceIp": "10.201.5.4",
  "forwardedFor": "203.0.113.10",
  "userAgent": "python-httpx/0.27.0",
  "referer": null,
  "accept": "*/*",
  "acceptLanguage": null
}
```

`sourceIp` is the TCP peer of the collector. When the collector is behind
Traefik that is usually the proxy, not the agent. `forwardedFor` is the
`X-Forwarded-For` header and is only as trustworthy as the proxy chain.
Traefik access logs remain the authority for the initial connection.

The collector intentionally does not log `Authorization`, cookies or request
bodies. It also does not log the raw token. Several callbacks can reference
the same request ID; deduplication and a token replay policy are future work.

The collector has no built-in rate limiter. Put it behind the Traefik
rate-limit middleware shown above and keep its admin endpoint private.

## Proposing an engine integration

`cloud/` is a submodule and is not changed by this prototype. The engine
generates Traefik dynamic configuration in `buildRoutes()` in
`cloud/server.mjs`. A production integration would need all of the following:

1. **Static plugin installation.** Add the `experimental.localPlugins`
   declaration to the host Traefik configuration and place the source at the
   matching `plugins-local` path. This is a host-level change, not something
   `buildRoutes()` can do.
2. **Middleware generation.** Add a `cj-agent-canary` middleware to
   `buildRoutes()` and attach it to the tenant server routers (and decide
   whether custom routes get it too).
3. **Callback router.** Add a router and service for a dedicated canary
   hostname. It must not be behind `cj-admin-auth`, and it must not use the
   canary middleware.
4. **Configuration.** Add environment variables for mode, callback URL,
   signing secret and trap exclusions. The secret ends up in the generated
   dynamic file, so its permissions need the same care as the rest of the
   engine's credentials.
5. **Tests.** Extend `cloud/test` to assert that the middleware is attached,
   that the callback route has no plugin or admin auth, and that disabling
   the feature leaves the generated routes unchanged.

Illustrative route-generation shape, not a patch:

```js
// In buildRoutes()
if (agentCanary.enabled) {
  middlewares['cj-agent-canary'] = {
    plugin: {
      'agent-canary': {
        mode: agentCanary.mode,             // decoy | canary
        callbackBaseURL: agentCanary.url,   // required for canary
        signingSecret: agentCanary.secret,  // required for canary
        excludePaths: agentCanary.exclude,
      },
    },
  }
}

// On each server router, in addition to the optional rate limit:
router.middlewares = [
  ...(rate ? rate : []),
  ...(agentCanary.enabled ? ['cj-agent-canary'] : []),
]
```

The engine currently writes only routers, services and middlewares. There is
no existing "install a Traefik plugin" flow, and Traefik's static
configuration is outside the engine's file provider. That is why the first
deployment should probably be a host-level pilot rather than an API feature.

## Hit telemetry gap

The current collector only knows about callbacks. The denominator of
"requests that received a canary" and the initial user agent are in the
Traefik access log, not in the collector. This is enough to count hits and
callbacks separately, but it makes request-level joins harder.

Options:

- Add trap variant names and compare aggregate counts per variant.
- Later, add an asynchronous, rate-limited hit event from the plugin to the
  collector.
- Later, issue a request ID that also appears in an access-log field.

Do not put an unbounded synchronous HTTP call in the proxy path to collect
hit events. That turns a bot flood into self-inflicted latency.

## Rollback

1. Set `mode: decoy` or remove the middleware from routers.
2. Rotate the signing secret if callback data may have leaked.
3. Stop the collector or remove its route.
4. The decoys live only in the plugin; there is no origin state to clean up.
