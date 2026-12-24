import pg from 'pg';
import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

// BIGINT -> string by default; we convert explicitly with BigInt() where needed.
export type Db = pg.Pool;
export type Tx = pg.PoolClient;

export function createPool(databaseUrl: string, max = 10): Db {
  const pool = new pg.Pool({
    connectionString: databaseUrl,
    max,
    idleTimeoutMillis: 30_000,
    // Never wait forever: a blocked lock or runaway query fails fast and is retried.
    options: '-c lock_timeout=5000 -c statement_timeout=30000 -c idle_in_transaction_session_timeout=60000',
  });
  // An idle client can be dropped (DB restart, failover). Without this handler the
  // process would crash; the pool replaces the client on next use.
  pool.on('error', (err) => {
    process.emitWarning(`postgres idle client error: ${err.message}`);
  });
  return pool;
}

/** Postgres errors that mean "try the whole transaction again": deadlock, serialization, lock timeout. */
const RETRYABLE = new Set(['40P01', '40001', '55P03']);

/**
 * Run `fn` in a transaction. On deadlock / serialization failure / lock timeout the whole
 * transaction is rolled back (nothing half-written) and retried with jitter, up to 5 times.
 * All writes inside are idempotent, so a retry can never double-book.
 */
export async function withTx<T>(db: Db, fn: (tx: Tx) => Promise<T>, attempts = 5): Promise<T> {
  for (let i = 1; ; i++) {
    const client = await db.connect();
    try {
      await client.query('BEGIN');
      const out = await fn(client);
      await client.query('COMMIT');
      return out;
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      const code = (err as { code?: string }).code;
      if (code && RETRYABLE.has(code) && i < attempts) {
        await new Promise((r) => setTimeout(r, 50 * 2 ** i + Math.random() * 100));
        continue;
      }
      throw err;
    } finally {
      client.release();
    }
  }
}

/**
 * Hold a session-level advisory lock for a singleton worker. Returns a release
 * function, or null if another instance already holds it.
 */
export async function tryAdvisoryLock(db: Db, key: number): Promise<(() => Promise<void>) | null> {
  const client = await db.connect();
  const { rows } = await client.query<{ ok: boolean }>('SELECT pg_try_advisory_lock($1) AS ok', [key]);
  if (!rows[0].ok) {
    client.release();
    return null;
  }
  return async () => {
    await client.query('SELECT pg_advisory_unlock($1)', [key]).catch(() => {});
    client.release();
  };
}

export const LOCKS = {
  watcher: 710001,
  migrate: 710099,
} as const;

export async function migrate(db: Db, dir?: string): Promise<string[]> {
  const migrationsDir =
    dir ?? path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'migrations');
  const client = await db.connect();
  const applied: string[] = [];
  try {
    await client.query('SELECT pg_advisory_lock($1)', [LOCKS.migrate]);
    await client.query(
      'CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())',
    );
    const done = new Set(
      (await client.query<{ name: string }>('SELECT name FROM schema_migrations')).rows.map((r) => r.name),
    );
    const files = (await readdir(migrationsDir)).filter((f) => f.endsWith('.sql')).sort();
    for (const f of files) {
      if (done.has(f)) continue;
      const sql = await readFile(path.join(migrationsDir, f), 'utf8');
      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [f]);
        await client.query('COMMIT');
        applied.push(f);
      } catch (e) {
        await client.query('ROLLBACK');
        throw new Error(`migration ${f} failed: ${(e as Error).message}`);
      }
    }
  } finally {
    await client.query('SELECT pg_advisory_unlock($1)', [LOCKS.migrate]).catch(() => {});
    client.release();
  }
  return applied;
}

export async function kvGet(db: Db | Tx, key: string): Promise<string | null> {
  const { rows } = await db.query<{ value: string }>('SELECT value FROM kv WHERE key = $1', [key]);
  return rows[0]?.value ?? null;
}

export async function kvSet(db: Db | Tx, key: string, value: string): Promise<void> {
  await db.query(
    `INSERT INTO kv (key, value) VALUES ($1, $2)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [key, value],
  );
}
