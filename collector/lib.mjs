import { appendFileSync, mkdirSync } from 'node:fs';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { dirname } from 'node:path';
import http from 'node:http';

const MIN_SECRET_BYTES = 16;
const DEFAULT_MAX_EVENTS = 1000;
const MAX_HEADER_VALUE = 512;
const MAX_TOKEN_LENGTH = 4096;

/**
 * Verify a signed canary token. Expired tokens remain authentic and are
 * returned with `expired: true` so late callbacks are still recorded.
 */
export function verifyToken(token, secret, nowSeconds = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string' || token.length > MAX_TOKEN_LENGTH) {
    return { ok: false, reason: 'malformed' };
  }
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { ok: false, reason: 'malformed' };
  }
  const [encoded, signature] = parts;
  const expected = createHmac('sha256', secret).update(encoded).digest();
  let supplied;
  try {
    supplied = Buffer.from(signature, 'base64url');
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
    return { ok: false, reason: 'invalid-signature' };
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, reason: 'malformed-payload' };
  }
  if (
    !payload ||
    typeof payload !== 'object' ||
    Array.isArray(payload) ||
    payload.v !== 1 ||
    typeof payload.trap !== 'string' ||
    typeof payload.id !== 'string' ||
    !Number.isInteger(payload.exp) ||
    typeof payload.ai !== 'boolean'
  ) {
    return { ok: false, reason: 'malformed-payload' };
  }

  return {
    ok: true,
    payload,
    expired: payload.exp <= nowSeconds,
  };
}

/**
 * Build the collector HTTP server.
 *
 * The default listener is loopback-only. In a Traefik deployment, route one
 * internal hostname or path prefix to it and apply a rate limit there.
 */
export function createCollector({
  secret,
  adminToken = '',
  logPath = '',
  maxEvents = DEFAULT_MAX_EVENTS,
  now = () => Date.now(),
  log = (line) => process.stdout.write(`${line}\n`),
} = {}) {
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_BYTES) {
    throw new Error(`collector secret must be at least ${MIN_SECRET_BYTES} bytes`);
  }
  if (adminToken && typeof adminToken !== 'string') {
    throw new Error('collector adminToken must be a string');
  }

  const events = [];
  if (logPath) {
    mkdirSync(dirname(logPath), { recursive: true, mode: 0o700 });
  }

  function record(payload, request) {
    const receivedMs = now();
    const event = {
      receivedAt: new Date(receivedMs).toISOString(),
      trap: payload.trap,
      requestId: payload.id,
      suspectedAI: payload.ai,
      tokenExpiresAt: new Date(payload.exp * 1000).toISOString(),
      tokenExpired: payload.exp <= Math.floor(receivedMs / 1000),
      sourceIp: request.socket.remoteAddress || null,
      forwardedFor: header(request, 'x-forwarded-for'),
      userAgent: header(request, 'user-agent'),
      referer: header(request, 'referer'),
      accept: header(request, 'accept'),
      acceptLanguage: header(request, 'accept-language'),
    };
    events.push(event);
    if (events.length > maxEvents) {
      events.splice(0, events.length - maxEvents);
    }
    if (logPath) {
      try {
        appendFileSync(logPath, `${JSON.stringify(event)}\n`, { mode: 0o600 });
      } catch (error) {
        console.error(`[agent-canary collector] cannot append event: ${error.message}`);
      }
    }
    if (log) {
      log(JSON.stringify(event));
    }
    return event;
  }

  const server = http.createServer((request, response) => {
    let url;
    try {
      url = new URL(request.url || '/', 'http://collector.invalid');
    } catch {
      sendJson(response, 400, { error: 'bad request' });
      return;
    }

    if (request.method === 'GET' && url.pathname === '/healthz') {
      sendJson(response, 200, { ok: true });
      return;
    }

    const hit = /^\/hit\/([^/]+)$/.exec(url.pathname);
    if (hit && (request.method === 'GET' || request.method === 'HEAD')) {
      let token;
      try {
        token = decodeURIComponent(hit[1]);
      } catch {
        sendEmpty(response, 404);
        return;
      }
      const verified = verifyToken(token, secret, Math.floor(now() / 1000));
      if (!verified.ok) {
        sendEmpty(response, 404);
        return;
      }
      record(verified.payload, request);
      sendEmpty(response, 204);
      return;
    }

    if (request.method === 'GET' && url.pathname === '/admin/events') {
      if (!adminToken) {
        sendJson(response, 404, { error: 'not found' });
        return;
      }
      if (!matchesBearer(request.headers.authorization, adminToken)) {
        response.setHeader('WWW-Authenticate', 'Bearer');
        sendJson(response, 401, { error: 'unauthorized' });
        return;
      }
      sendJson(response, 200, {
        count: events.length,
        maxEvents,
        events,
      });
      return;
    }

    sendJson(response, 404, { error: 'not found' });
  });

  return server;
}

function header(request, name) {
  const value = request.headers[name];
  if (Array.isArray(value)) {
    return value.join(', ').slice(0, MAX_HEADER_VALUE);
  }
  if (typeof value !== 'string') {
    return null;
  }
  return value.slice(0, MAX_HEADER_VALUE);
}

function matchesBearer(value, expected) {
  if (typeof value !== 'string') {
    return false;
  }
  const match = /^Bearer\s+(.+)$/i.exec(value.trim());
  if (!match) {
    return false;
  }
  const supplied = Buffer.from(match[1]);
  const wanted = Buffer.from(expected);
  return supplied.length === wanted.length && timingSafeEqual(supplied, wanted);
}

function commonHeaders() {
  return {
    'Cache-Control': 'no-store',
    'X-Robots-Tag': 'noindex, nofollow',
  };
}

function sendJson(response, status, value) {
  const body = JSON.stringify(value);
  response.writeHead(status, {
    ...commonHeaders(),
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  response.end(body);
}

function sendEmpty(response, status) {
  response.writeHead(status, commonHeaders());
  response.end();
}
