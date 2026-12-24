import type { Db } from '../db.js';
import { kvGet, kvSet } from '../db.js';
import type { ChainReader } from '../tron/client.js';
import { extractTransfers } from '../tron/transfers.js';
import { ingestTransfer } from '../transactions.js';
import { promoteReceiving } from '../merchants.js';
import type { AmlScreener } from '../aml.js';
import type { Logger } from '../logger.js';

export interface WatcherDeps {
  db: Db;
  chain: ChainReader;
  usdtContract: string;
  screener: AmlScreener;
  log: Logger;
  retiredDays: number;
}

/** Re-read this much history each pass, so nothing at a page/time boundary is missed (ingest is idempotent). */
const OVERLAP_MS = 10 * 60 * 1000;

/**
 * One pass: for every receiving address being watched (active ones + those retired in the last
 * `retiredDays`), fetch confirmed incoming USDT transfers since its cursor, re-verify each one
 * from the solidified tx info, and ingest it. Returns how many new payments were recorded.
 */
export async function watchOnce(deps: WatcherDeps): Promise<{ addresses: number; found: number }> {
  const { db, chain, log } = deps;
  await promoteReceiving(db);
  const { rows } = await db.query<{ address: string; merchant_id: string; active_from: Date }>(
    `SELECT address, merchant_id, active_from FROM receiving_addresses
      WHERE active_to IS NULL OR active_to > now() - ($1::text || ' days')::interval`,
    [String(deps.retiredDays)],
  );
  let found = 0;
  for (const r of rows) {
    const key = `watch:${r.address}`;
    const cursor = Number((await kvGet(db, key)) ?? new Date(r.active_from).getTime());
    const since = Math.max(0, cursor - OVERLAP_MS);
    const items = await chain.listIncomingTrc20(r.address, deps.usdtContract, since);
    let maxTs = cursor;
    for (const it of items) {
      maxTs = Math.max(maxTs, it.timestamp);
      const known = await db.query('SELECT 1 FROM transactions WHERE tx_hash = $1 LIMIT 1', [it.txId]);
      if (known.rowCount) continue;
      const info = await chain.getSolidTxInfo(it.txId);
      if (!info) continue; // not solid yet — picked up next pass thanks to the overlap
      for (const t of extractTransfers(info, deps.usdtContract)) {
        if (t.to !== r.address) continue;
        const res = await ingestTransfer(db, t, { usdtContract: deps.usdtContract, screener: deps.screener });
        if (res.inserted) {
          found++;
          log.info({ merchant: r.merchant_id, transactionId: res.transactionId, status: res.status, tx: t.txId, amount: t.amount.toString() }, 'payment recorded');
        }
      }
    }
    await kvSet(db, key, String(maxTs));
  }
  await kvSet(db, 'watcher.last_run', new Date().toISOString());
  return { addresses: rows.length, found };
}
