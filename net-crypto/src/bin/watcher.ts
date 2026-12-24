process.env.SERVICE_NAME ??= 'watcher';
import { loadConfig } from '../config.js';
import { createPool, LOCKS, tryAdvisoryLock } from '../db.js';
import { TronClient } from '../tron/client.js';
import { createScreener } from '../aml.js';
import { watchOnce } from '../workers/watcher.js';
import { logger } from '../logger.js';
import { fatal, loop, onStop } from './runtime.js';

try {
  const cfg = loadConfig.watcher();
  const db = createPool(cfg.DATABASE_URL, 4);
  const release = await tryAdvisoryLock(db, LOCKS.watcher);
  if (!release) throw new Error('another watcher instance holds the lock');
  onStop(async () => {
    await release();
    await db.end();
  });
  const deps = {
    db,
    chain: new TronClient(cfg.TRON_FULL_HOST, cfg.TRONGRID_API_KEY),
    usdtContract: cfg.USDT_CONTRACT,
    screener: createScreener(cfg.AML_MODE, cfg.AML_DENYLIST),
    log: logger,
    retiredDays: cfg.WATCH_RETIRED_DAYS,
  };
  logger.info({ contract: cfg.USDT_CONTRACT }, 'watcher started');
  await loop('watcher', cfg.WATCHER_POLL_MS, async () => {
    const r = await watchOnce(deps);
    if (r.found) logger.info(r, 'watcher pass');
  });
} catch (e) {
  fatal(e);
}
