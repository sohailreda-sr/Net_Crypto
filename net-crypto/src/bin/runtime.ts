import { logger } from '../logger.js';
import { sleep } from '../tron/client.js';

let stopping = false;
const stopHandlers: (() => Promise<void> | void)[] = [];

export function onStop(fn: () => Promise<void> | void) {
  stopHandlers.push(fn);
}

export function isStopping() {
  return stopping;
}

async function shutdown(sig: string) {
  if (stopping) return;
  stopping = true;
  logger.info({ sig }, 'shutting down');
  for (const h of stopHandlers.reverse()) await Promise.resolve(h()).catch((e) => logger.error(e));
  setTimeout(() => process.exit(0), 200).unref();
}
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
process.on('unhandledRejection', (e) => logger.error({ err: e }, 'unhandledRejection'));

/** Run `tick` forever with the given idle interval; errors are logged and retried with backoff. */
export async function loop(name: string, intervalMs: number, tick: () => Promise<boolean | void>) {
  let failures = 0;
  while (!stopping) {
    try {
      const busy = await tick();
      failures = 0;
      if (!busy) await sleep(intervalMs);
    } catch (e) {
      failures++;
      logger.error({ err: e, worker: name, failures }, 'worker tick failed');
      await sleep(Math.min(intervalMs * 2 ** Math.min(failures, 6), 5 * 60_000));
    }
  }
}

export function fatal(e: unknown): never {
  logger.fatal({ err: e }, 'fatal');
  process.exit(1);
}
