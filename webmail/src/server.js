'use strict';
const logger = require('./logger');
const store = require('./db');
const { createApp } = require('./app');

const port = Number(process.env.PORT || 3000);
const sessionSecret = process.env.SESSION_SECRET;
if (!sessionSecret || sessionSecret.length < 32) {
  logger.fatal('SESSION_SECRET absent ou trop court (32 caractères minimum)');
  process.exit(1);
}

const db = store.open(process.env.DB_FILE || './data/securemail.db');
store.seed(db);

const app = createApp({ db, sessionSecret, internalToken: process.env.INTERNAL_API_TOKEN });
const server = app.listen(port, () => {
  logger.info({ event: 'startup', port, version: process.env.APP_VERSION || 'dev' }, `SecureMail démarré sur le port ${port}`);
});

function shutdown(signal) {
  logger.info({ event: 'shutdown', signal }, 'Arrêt en cours');
  server.close(async () => {
    db.close();
    const sdk = require('./tracing');
    if (sdk && typeof sdk.shutdown === 'function') await sdk.shutdown().catch(() => {});
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
