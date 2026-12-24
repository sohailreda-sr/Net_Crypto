/**
 * All-in-one process for a POC / small deployment (e.g. one Render web service):
 * runs migrations, then the API, the watcher and the callback dispatcher together.
 * For production at scale, run api / watcher / dispatcher as separate services instead.
 */
process.env.SERVICE_NAME ??= 'net-crypto';
import { loadConfig } from '../config.js';
import { createPool, LOCKS, migrate, tryAdvisoryLock } from '../db.js';
import { buildApi } from '../api/server.js';
import { TronClient } from '../tron/client.js';
import { createScreener } from '../aml.js';
import { watchOnce } from '../workers/watcher.js';
import { dispatchOnce } from '../workers/dispatcher.js';
import { logger } from '../logger.js';
import { fatal, loop, onStop } from './runtime.js';

try {
  const api = loadConfig.api();
  const watcher = loadConfig.watcher();
  const dispatcher = loadConfig.dispatcher();
  const db = createPool(api.DATABASE_URL, 10);

  const applied = await migrate(db);
  logger.info({ applied }, applied.length ? 'migrations applied' : 'database up to date');

  const app = await buildApi(api, db);
  onStop(async () => {
    await app.close();
    await db.end();
  });
  await app.listen({ port: api.PORT, host: api.HOST });

  // Watcher: only one instance may run (advisory lock); if another holds it, skip.
  const release = await tryAdvisoryLock(db, LOCKS.watcher);
  if (release) {
    onStop(release);
    const deps = {
      db,
      chain: new TronClient(watcher.TRON_FULL_HOST, watcher.TRONGRID_API_KEY),
      usdtContract: watcher.USDT_CONTRACT,
      screener: createScreener(watcher.AML_MODE, watcher.AML_DENYLIST),
      log: logger,
      retiredDays: watcher.WATCH_RETIRED_DAYS,
    };
    void loop('watcher', watcher.WATCHER_POLL_MS, async () => {
      const r = await watchOnce(deps);
      if (r.found) logger.info(r, 'watcher pass');
    });
  } else {
    logger.warn('another watcher holds the lock; this instance serves the API only');
  }

  const dDeps = { db, maxAttempts: dispatcher.WEBHOOK_MAX_ATTEMPTS, timeoutMs: dispatcher.WEBHOOK_TIMEOUT_MS, log: logger };
  void loop('dispatcher', 1000, async () => {
    const r = await dispatchOnce(dDeps);
    return r.delivered + r.failed > 0;
  });
  logger.info({ tron: watcher.TRON_FULL_HOST, usdt: watcher.USDT_CONTRACT }, 'net crypto running (api + watcher + dispatcher)');
} catch (e) {
  fatal(e);
}
