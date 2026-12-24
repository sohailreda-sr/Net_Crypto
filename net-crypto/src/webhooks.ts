import { createHmac, timingSafeEqual } from 'node:crypto';
import type { Tx } from './db.js';
import { newId } from './ids.js';
import { fromMicro } from './money.js';

export type TxnStatus = 'success' | 'pending' | 'unidentified' | 'below_minimum' | 'blocked';
export type DisplayStatus = TxnStatus | 'failed';

export interface TxnRow {
  id: string;
  merchant_id: string;
  user_id: string | null;
  address: string;
  tx_hash: string;
  log_index: number;
  from_address: string;
  amount_micro: string;
  block_number: string | number;
  block_time: Date | string;
  status: TxnStatus;
  reason: string | null;
  matched_by: string | null;
  claimed_by: string | null;
  credit_source: string | null;
  callback_status: string;
  completed_at: Date | string | null;
  created_at: Date | string;
  updated_at: Date | string;
  note?: string | null;
  aml_result?: unknown;
}

/** 'failed' = credited, but the merchant's callback endpoint never acknowledged it. */
export function displayStatus(t: Pick<TxnRow, 'status' | 'callback_status'>): DisplayStatus {
  return t.callback_status === 'failed' ? 'failed' : t.status;
}

/** Public shape of a transaction — API, dashboard and callbacks. */
export function transactionView(t: TxnRow) {
  return {
    transaction_id: t.id,
    merchant_id: t.merchant_id,
    user_id: t.user_id,
    status: displayStatus(t),
    reason: t.reason,
    amount: fromMicro(t.amount_micro),
    currency: 'USDT',
    network: 'TRC20',
    tx_hash: t.tx_hash,
    from_address: t.from_address,
    to_address: t.address,
    matched_by: t.matched_by,
    claimed_by: t.claimed_by,
    block_number: Number(t.block_number),
    received_at: new Date(t.block_time).toISOString(),
    completed_at: t.completed_at ? new Date(t.completed_at).toISOString() : null,
    updated_at: new Date(t.updated_at).toISOString(),
  };
}

/** Callback body. Credit the user only when status === 'success' (once per transaction_id). */
export function callbackPayload(t: TxnRow) {
  return {
    event: 'transaction.updated',
    transaction_id: t.id,
    merchant_id: t.merchant_id,
    user_id: t.user_id,
    status: t.status,
    reason: t.reason,
    amount: fromMicro(t.amount_micro),
    currency: 'USDT',
    network: 'TRC20',
    tx_hash: t.tx_hash,
    from_address: t.from_address,
    created_at: new Date(t.created_at).toISOString(),
    updated_at: new Date(t.updated_at).toISOString(),
  };
}

/** Statuses the merchant is told about. pending/unidentified are internal until resolved. */
export const CALLBACK_STATUSES = new Set<TxnStatus>(['success', 'below_minimum', 'blocked']);

export async function enqueueCallback(tx: Tx, t: TxnRow): Promise<string | null> {
  if (!t.user_id || !CALLBACK_STATUSES.has(t.status)) return null;
  const id = newId('evt');
  await tx.query(
    `INSERT INTO webhook_events (id, merchant_id, event_type, transaction_id, payload)
     VALUES ($1, $2, 'transaction.updated', $3, $4)`,
    [id, t.merchant_id, t.id, JSON.stringify(callbackPayload(t))],
  );
  await tx.query(`UPDATE transactions SET callback_status = 'pending' WHERE id = $1`, [t.id]);
  return id;
}

/**
 * Signature scheme (verify on the merchant side):
 *   X-NetCrypto-Timestamp: unix seconds
 *   X-NetCrypto-Signature: v1=<hex HMAC-SHA256(secret, `${timestamp}.${rawBody}`)>
 */
export function signWebhook(secret: string, timestamp: number, rawBody: string): string {
  return 'v1=' + createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
}

export function verifyWebhook(
  secret: string,
  timestamp: string | undefined,
  signature: string | undefined,
  rawBody: string,
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (!timestamp || !signature) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > toleranceSec) return false;
  const expected = Buffer.from(signWebhook(secret, ts, rawBody));
  const got = Buffer.from(signature);
  return expected.length === got.length && timingSafeEqual(expected, got);
}

export function retryDelayMs(attempts: number): number {
  return Math.min(10_000 * 2 ** Math.max(0, attempts - 1), 3_600_000);
}
