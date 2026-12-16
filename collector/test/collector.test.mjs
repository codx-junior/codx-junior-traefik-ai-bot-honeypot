import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createCollector, verifyToken } from '../lib.mjs';

const SECRET = '0123456789abcdef';
const ADMIN_TOKEN = 'test-admin-token';
const FUTURE = 4102444800;

function signToken(payload, secret = SECRET) {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${signature}`;
}

async function startCollector(options = {}) {
  const server = createCollector({
    secret: SECRET,
    adminToken: ADMIN_TOKEN,
    log: () => {},
    ...options,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  return {
    server,
    base: `http://127.0.0.1:${address.port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function payload(overrides = {}) {
  return {
    v: 1,
    trap: 'dotenv',
    id: 'canary-request-id',
    exp: FUTURE,
    ai: true,
    ...overrides,
  };
}

test('verifyToken accepts a valid token and reports its payload', () => {
  const token = signToken(payload());
  const verified = verifyToken(token, SECRET);
  assert.equal(verified.ok, true);
  assert.equal(verified.payload.trap, 'dotenv');
  assert.equal(verified.payload.ai, true);
  assert.equal(verified.expired, false);
});

test('verifyToken rejects tampering and malformed tokens', () => {
  const token = signToken(payload());
  assert.equal(verifyToken(`${token}x`, SECRET).ok, false);
  assert.equal(verifyToken(token, 'another-secret-123456').ok, false);
  assert.equal(verifyToken('not-a-token', SECRET).ok, false);
  assert.equal(verifyToken(signToken(payload({ v: 2 })), SECRET).ok, false);
  assert.equal(verifyToken(signToken(payload({ exp: 'soon' })), SECRET).ok, false);
});

test('verifyToken marks an authentic but expired token as late', () => {
  const token = signToken(payload({ exp: 10 }));
  const verified = verifyToken(token, SECRET, 100);
  assert.equal(verified.ok, true);
  assert.equal(verified.expired, true);
});

test('a valid callback is recorded and exposed only through the admin endpoint', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'agent-canary-collector-'));
  const logPath = join(directory, 'events.jsonl');
  const collector = await startCollector({ logPath });
  try {
    const token = signToken(payload());
    const callback = await fetch(`${collector.base}/hit/${token}`, {
      headers: { 'User-Agent': 'python-httpx/0.27.0', Referer: 'https://example.invalid/.env' },
    });
    assert.equal(callback.status, 204);
    assert.equal(callback.headers.get('x-robots-tag'), 'noindex, nofollow');

    const unauthorized = await fetch(`${collector.base}/admin/events`);
    assert.equal(unauthorized.status, 401);

    const response = await fetch(`${collector.base}/admin/events`, {
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
    });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.count, 1);
    assert.equal(body.events[0].trap, 'dotenv');
    assert.equal(body.events[0].requestId, 'canary-request-id');
    assert.equal(body.events[0].suspectedAI, true);
    assert.equal(body.events[0].userAgent, 'python-httpx/0.27.0');
    assert.equal(body.events[0].tokenExpired, false);
    assert.match(body.events[0].sourceIp, /127\.0\.0\.1/);
    assert.equal(JSON.stringify(body.events[0]).includes(token), false);

    const lines = readFileSync(logPath, 'utf8').trim().split('\n');
    assert.equal(lines.length, 1);
    assert.equal(JSON.parse(lines[0]).requestId, 'canary-request-id');
  } finally {
    await collector.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('an invalid signature is rejected without recording an event', async () => {
  const collector = await startCollector();
  try {
    const token = signToken(payload(), 'another-secret-123456');
    const callback = await fetch(`${collector.base}/hit/${token}`);
    assert.equal(callback.status, 404);
    const events = await fetch(`${collector.base}/admin/events`, {
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
    });
    const body = await events.json();
    assert.equal(body.count, 0);
  } finally {
    await collector.close();
  }
});

test('healthz is public and the admin endpoint is absent without an admin token', async () => {
  const collector = await startCollector({ adminToken: '' });
  try {
    const health = await fetch(`${collector.base}/healthz`);
    assert.equal(health.status, 200);
    const admin = await fetch(`${collector.base}/admin/events`);
    assert.equal(admin.status, 404);
  } finally {
    await collector.close();
  }
});
