process.env.SERVICE_NAME ??= 'dispatcher';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { dispatchOnce } from '../workers/dispatcher.js';
import { logger } from '../logger.js';
import { fatal, loop, onStop } from './runtime.js';

try {
  const cfg = loadConfig.dispatcher();
  const db = createPool(cfg.DATABASE_URL, 4);
  onStop(() => db.end());
  const deps = {
    db,
    maxAttempts: cfg.WEBHOOK_MAX_ATTEMPTS,
    timeoutMs: cfg.WEBHOOK_TIMEOUT_MS,
    log: logger,
  };
  logger.info('dispatcher started');
  await loop('dispatcher', 1000, async () => {
    const r = await dispatchOnce(deps);
    return r.delivered + r.failed > 0;
  });
} catch (e) {
  fatal(e);
}
