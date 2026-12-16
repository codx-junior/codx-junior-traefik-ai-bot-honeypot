import { createCollector } from './lib.mjs';

const secret = process.env.CANARY_SIGNING_SECRET || '';
if (secret.length < 16) {
  console.error('CANARY_SIGNING_SECRET must be set to at least 16 bytes');
  process.exit(1);
}

const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT || 8790);
const maxEvents = Number(process.env.CANARY_MAX_EVENTS || 1000);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error('PORT must be a TCP port between 1 and 65535');
  process.exit(1);
}
if (!Number.isInteger(maxEvents) || maxEvents < 1) {
  console.error('CANARY_MAX_EVENTS must be a positive integer');
  process.exit(1);
}

const server = createCollector({
  secret,
  adminToken: process.env.CANARY_ADMIN_TOKEN || '',
  logPath: process.env.CANARY_LOG || '',
  maxEvents,
});

server.listen(port, host, () => {
  console.log(`[agent-canary collector] listening on http://${host}:${port}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}
