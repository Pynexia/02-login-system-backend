import app from './app.js';
import { env } from './config/env.js';
import { sequelize } from './models/index.js';
import { assertJwtKeysReady } from './utils/jwt.util.js';

let server;
let shuttingDown = false;

async function start() {
  assertJwtKeysReady();
  await sequelize.authenticate();
  await sequelize.sync();

  server = app.listen(env.PORT, () => {
    console.log(`Login System API listening on port ${env.PORT}`);
  });
}

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`${signal} received, shutting down gracefully`);

  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await sequelize.close();
  process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

start().catch((error) => {
  console.error('Failed to start server:', error);
  process.exit(1);
});
