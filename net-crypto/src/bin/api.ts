process.env.SERVICE_NAME ??= 'api';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { buildApi } from '../api/server.js';
import { fatal, onStop } from './runtime.js';

try {
  const cfg = loadConfig.api();
  const db = createPool(cfg.DATABASE_URL);
  const app = await buildApi(cfg, db);
  onStop(async () => {
    await app.close();
    await db.end();
  });
  await app.listen({ port: cfg.PORT, host: cfg.HOST });
} catch (e) {
  fatal(e);
}
