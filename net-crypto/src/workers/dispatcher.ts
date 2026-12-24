import type { Db } from '../db.js';
import { retryDelayMs, signWebhook } from '../webhooks.js';
import type { Logger } from '../logger.js';

export interface DispatcherDeps {
  db: Db;
  maxAttempts: number;
  timeoutMs: number;
  log: Logger;
  fetchImpl?: typeof fetch;
}

/**
 * Deliver due callbacks to each merchant's webhook URL, signed with that merchant's secret.
 * Rows are claimed with a short lease (SKIP LOCKED), so several dispatchers can run and no
 * DB transaction is held during HTTP calls. 2xx = delivered; anything else is retried with
 * exponential backoff. After the last attempt the transaction shows as 'failed'.
 */
export async function dispatchOnce(deps: DispatcherDeps, batch = 20): Promise<{ delivered: number; failed: number }> {
  const doFetch = deps.fetchImpl ?? fetch;
  const leaseMs = deps.timeoutMs * 3 + 30_000;
  const { rows } = await deps.db.query<{
    id: string;
    event_type: string;
    transaction_id: string | null;
    payload: unknown;
    attempts: number;
    webhook_url: string | null;
    webhook_secret: string;
  }>(
    `WITH due AS (
       UPDATE webhook_events SET next_attempt_at = now() + ($2::text || ' milliseconds')::interval
        WHERE id IN (SELECT id FROM webhook_events
                      WHERE status = 'pending' AND next_attempt_at <= now()
                      ORDER BY next_attempt_at LIMIT $1 FOR UPDATE SKIP LOCKED)
        RETURNING id, merchant_id, event_type, transaction_id, payload, attempts)
     SELECT d.*, m.webhook_url, m.webhook_secret FROM due d JOIN merchants m ON m.id = d.merchant_id`,
    [batch, String(leaseMs)],
  );

  let delivered = 0;
  let failed = 0;
  for (const ev of rows) {
    // Superseded: a newer callback for the same transaction is queued; skip the stale one.
    if (ev.transaction_id) {
      const newer = await deps.db.query(
        `SELECT 1 FROM webhook_events WHERE transaction_id = $1 AND id <> $2 AND status = 'pending'
            AND created_at > (SELECT created_at FROM webhook_events WHERE id = $2)`,
        [ev.transaction_id, ev.id],
      );
      if (newer.rowCount) {
        await deps.db.query(`UPDATE webhook_events SET status = 'skipped', last_error = 'superseded' WHERE id = $1`, [ev.id]);
        continue;
      }
    }
    if (!ev.webhook_url) {
      await deps.db.query(`UPDATE webhook_events SET status = 'skipped', last_error = 'no webhook URL configured' WHERE id = $1`, [
        ev.id,
      ]);
      if (ev.transaction_id) await setTxnCallback(deps.db, ev.transaction_id, 'skipped');
      continue;
    }

    const body = JSON.stringify(ev.payload);
    const ts = Math.floor(Date.now() / 1000);
    let error: string | null = null;
    let code: number | null = null;
    try {
      const res = await doFetch(ev.webhook_url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'NetCrypto-Webhooks/1.0',
          'x-netcrypto-event-id': ev.id,
          'x-netcrypto-event': ev.event_type,
          'x-netcrypto-timestamp': String(ts),
          'x-netcrypto-signature': signWebhook(ev.webhook_secret, ts, body),
        },
        body,
        redirect: 'manual',
        signal: AbortSignal.timeout(deps.timeoutMs),
      });
      code = res.status;
      if (!res.ok) error = `HTTP ${res.status}: ${(await res.text().catch(() => '')).slice(0, 200)}`;
    } catch (e) {
      error = (e as Error).message;
    }
    const attempts = ev.attempts + 1;
    if (!error) {
      delivered++;
      await deps.db.query(
        `UPDATE webhook_events SET status = 'delivered', attempts = $2, last_status_code = $3, delivered_at = now(), last_error = NULL WHERE id = $1`,
        [ev.id, attempts, code],
      );
      if (ev.transaction_id) await setTxnCallback(deps.db, ev.transaction_id, 'delivered');
    } else if (attempts >= deps.maxAttempts) {
      failed++;
      deps.log.error({ eventId: ev.id, error }, 'callback permanently failed');
      await deps.db.query(
        `UPDATE webhook_events SET status = 'failed', attempts = $2, last_status_code = $3, last_error = $4 WHERE id = $1`,
        [ev.id, attempts, code, error],
      );
      if (ev.transaction_id) await setTxnCallback(deps.db, ev.transaction_id, 'failed');
    } else {
      deps.log.warn({ eventId: ev.id, attempts, error }, 'callback failed, will retry');
      await deps.db.query(
        `UPDATE webhook_events SET attempts = $2, last_status_code = $3, last_error = $4,
                next_attempt_at = now() + ($5::text || ' milliseconds')::interval WHERE id = $1`,
        [ev.id, attempts, code, error, String(retryDelayMs(attempts))],
      );
    }
  }
  return { delivered, failed };
}

async function setTxnCallback(db: Db, id: string, s: 'delivered' | 'failed' | 'skipped') {
  await db.query(`UPDATE transactions SET callback_status = $2, updated_at = now() WHERE id = $1`, [id, s]);
}

/** Send a signed test event to a merchant's endpoint right away (dashboard "Send test"). */
export async function sendTestWebhook(
  url: string,
  secret: string,
  merchantId: string,
  timeoutMs = 10_000,
  fetchImpl: typeof fetch = fetch,
): Promise<{ ok: boolean; status: number | null; error: string | null; ms: number }> {
  const body = JSON.stringify({ event: 'test', merchant_id: merchantId, sent_at: new Date().toISOString() });
  const ts = Math.floor(Date.now() / 1000);
  const start = Date.now();
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'NetCrypto-Webhooks/1.0',
        'x-netcrypto-event': 'test',
        'x-netcrypto-timestamp': String(ts),
        'x-netcrypto-signature': signWebhook(secret, ts, body),
      },
      body,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
    return { ok: res.ok, status: res.status, error: res.ok ? null : `HTTP ${res.status}`, ms: Date.now() - start };
  } catch (e) {
    return { ok: false, status: null, error: (e as Error).message, ms: Date.now() - start };
  }
}
