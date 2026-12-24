import type { Db, Tx } from './db.js';
import { withTx } from './db.js';
import { enqueueCallback, type TxnRow, type TxnStatus } from './webhooks.js';
import { newId } from './ids.js';
import { extractTransfers, type Trc20Transfer } from './tron/transfers.js';
import type { AmlResult, AmlScreener } from './aml.js';
import type { ChainReader } from './tron/client.js';
import { fromMicro } from './money.js';

export class HttpError extends Error {
  constructor(
    public statusCode: number,
    message: string,
    public code?: string,
  ) {
    super(message);
  }
}

export const TX_HASH_RE = /^[0-9a-f]{64}$/;

interface MerchantRules {
  id: string;
  status: string;
  min_deposit_micro: string;
  max_per_tx_micro: string | null;
  auto_credit: boolean;
}

async function merchantRules(tx: Tx | Db, merchantId: string): Promise<MerchantRules> {
  const { rows } = await tx.query<MerchantRules>(
    'SELECT id, status, min_deposit_micro, max_per_tx_micro, auto_credit FROM merchants WHERE id = $1',
    [merchantId],
  );
  if (!rows[0]) throw new HttpError(404, 'merchant not found');
  return rows[0];
}

/** Which user owned `sender` (as a registered wallet) at `at`? Only registrations made BEFORE the payment count. */
export async function walletOwnerAt(db: Tx | Db, merchantId: string, sender: string, at: Date | string): Promise<string | null> {
  const { rows } = await db.query<{ user_id: string }>(
    `SELECT user_id FROM user_wallets
      WHERE merchant_id = $1 AND address = $2 AND created_at <= $3 AND (removed_at IS NULL OR removed_at > $3)
      ORDER BY created_at DESC LIMIT 1`,
    [merchantId, sender, at],
  );
  return rows[0]?.user_id ?? null;
}

/**
 * Hour/day/month amount and count limits (calendar periods, UTC), for the whole merchant and
 * per customer. Returns the first limit this payment would break, e.g. "limit:customer:day:amount".
 */
async function breachedLimit(tx: Tx, merchantId: string, userId: string, amount: bigint): Promise<string | null> {
  const { rows } = await tx.query<{ scope: 'merchant' | 'customer'; period: string; max_amount_micro: string | null; max_count: number | null }>(
    `SELECT scope, period, max_amount_micro, max_count FROM merchant_limits
      WHERE merchant_id = $1 AND (max_amount_micro IS NOT NULL OR max_count IS NOT NULL)
      ORDER BY CASE period WHEN 'hour' THEN 1 WHEN 'day' THEN 2 ELSE 3 END, scope`,
    [merchantId],
  );
  for (const l of rows) {
    const { rows: u } = await tx.query<{ total: string; n: number }>(
      `SELECT COALESCE(SUM(amount_micro), 0)::text AS total, COUNT(*)::int AS n
         FROM transactions
        WHERE merchant_id = $1 AND status = 'success'
          AND completed_at >= date_trunc($2, now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
          AND ($3::text IS NULL OR user_id = $3)`,
      [merchantId, l.period, l.scope === 'customer' ? userId : null],
    );
    if (l.max_amount_micro && BigInt(u[0].total) + amount > BigInt(l.max_amount_micro)) return `limit:${l.scope}:${l.period}:amount`;
    if (l.max_count && u[0].n + 1 > l.max_count) return `limit:${l.scope}:${l.period}:count`;
  }
  return null;
}

/** The credit decision for a payment that is matched to a user. */
async function decide(
  tx: Tx,
  m: MerchantRules,
  userId: string,
  amount: bigint,
  aml: AmlResult | null,
): Promise<{ status: TxnStatus; reason: string | null }> {
  if (m.status !== 'active') return { status: 'blocked', reason: 'merchant_suspended' };
  if (amount < BigInt(m.min_deposit_micro)) return { status: 'below_minimum', reason: `minimum ${fromMicro(m.min_deposit_micro)} USDT` };
  if (m.max_per_tx_micro && amount > BigInt(m.max_per_tx_micro)) return { status: 'blocked', reason: 'limit:per_transaction' };
  if (aml?.decision === 'review') return { status: 'blocked', reason: `aml:${aml.provider}` };
  const limit = await breachedLimit(tx, m.id, userId, amount);
  return limit ? { status: 'blocked', reason: limit } : { status: 'success', reason: null };
}

export interface IngestOptions {
  usdtContract: string;
  screener: AmlScreener;
}

export interface IngestResult {
  inserted: boolean;
  transactionId?: string;
  status?: TxnStatus;
  reason?: string | null;
}

/**
 * Record one confirmed USDT transfer into a merchant's receiving address. Idempotent on (tx_hash, log_index).
 *   sender not a registered wallet (at payment time)  -> unidentified (waits for a claim review / assignment)
 *   registered, under the minimum                     -> below_minimum
 *   registered, merchant auto-credits                 -> success or blocked (limits, AML, max per tx)
 *   registered, merchant waits for the TxID           -> pending
 */
export async function ingestTransfer(db: Db, t: Trc20Transfer, opts: IngestOptions): Promise<IngestResult> {
  if (t.token !== opts.usdtContract) return { inserted: false };
  const rcv = await db.query<{ merchant_id: string }>('SELECT merchant_id FROM receiving_addresses WHERE address = $1', [t.to]);
  const merchantId = rcv.rows[0]?.merchant_id;
  if (!merchantId) return { inserted: false };
  const dup = await db.query('SELECT 1 FROM transactions WHERE tx_hash = $1 AND log_index = $2', [t.txId, t.logIndex]);
  if (dup.rowCount) return { inserted: false };

  // Screening may call an external provider: do it outside the DB transaction.
  const aml = await opts.screener.screen({ from: t.from, to: t.to, amountMicro: t.amount, txId: t.txId });

  return withTx(db, async (tx) => {
    await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`limits/${merchantId}`]);
    const m = await merchantRules(tx, merchantId);
    const owner = await walletOwnerAt(tx, merchantId, t.from, t.blockTime);
    let status: TxnStatus;
    let reason: string | null = null;
    if (!owner) {
      status = 'unidentified';
      reason = 'sender_not_registered';
    } else if (t.amount < BigInt(m.min_deposit_micro)) {
      status = 'below_minimum';
      reason = `minimum ${fromMicro(m.min_deposit_micro)} USDT`;
    } else if (m.auto_credit) {
      ({ status, reason } = await decide(tx, m, owner, t.amount, aml));
    } else {
      status = 'pending';
      reason = 'awaiting_claim';
    }
    const id = newId('txn');
    const ins = await tx.query<TxnRow>(
      `INSERT INTO transactions (id, merchant_id, user_id, address, tx_hash, log_index, from_address, amount_micro,
                                 block_number, block_time, status, reason, matched_by, credit_source, aml_result, completed_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15, CASE WHEN $11 = 'success' THEN now() END)
       ON CONFLICT (tx_hash, log_index) DO NOTHING RETURNING *`,
      [
        id, merchantId, owner, t.to, t.txId, t.logIndex, t.from, t.amount.toString(), t.blockNumber, t.blockTime,
        status, reason, owner ? 'wallet' : null, status === 'success' ? 'auto' : null, JSON.stringify(aml),
      ],
    );
    if (!ins.rows.length) return { inserted: false };
    await enqueueCallback(tx, ins.rows[0]);
    return { inserted: true, transactionId: id, status, reason };
  });
}

/** Lock a transaction row and apply the credit decision for `userId`. */
async function creditLocked(
  tx: Tx,
  t: TxnRow,
  userId: string,
  source: 'claim' | 'merchant_release' | 'merchant_assign' | 'ops_release',
  matchedBy: 'wallet' | 'claim' | 'assign',
  note: string | null,
): Promise<TxnRow> {
  await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`limits/${t.merchant_id}`]);
  const m = await merchantRules(tx, t.merchant_id);
  const d = await decide(tx, m, userId, BigInt(t.amount_micro), (t.aml_result as AmlResult | null) ?? null);
  const upd = await tx.query<TxnRow>(
    `UPDATE transactions SET user_id = $2, status = $3, reason = $4, matched_by = $5,
            credit_source = CASE WHEN $3 = 'success' THEN $6 ELSE credit_source END,
            completed_at = CASE WHEN $3 = 'success' THEN now() ELSE completed_at END,
            note = COALESCE($7, note), updated_at = now()
      WHERE id = $1 RETURNING *`,
    [t.id, userId, d.status, d.reason, matchedBy, source, note],
  );
  await enqueueCallback(tx, upd.rows[0]);
  return upd.rows[0];
}

export type ClaimResult = 'processed' | 'not_confirmed' | 'under_review' | 'rejected';

export interface ClaimOutcome {
  result: ClaimResult;
  reason: string | null;
  message: string;
  transaction: TxnRow | null;
}

const MESSAGES: Record<string, string> = {
  processed: 'Payment verified.',
  not_confirmed: 'The transaction is not confirmed yet. Try again in about a minute.',
  not_found: 'No transaction with this ID exists on the TRON network.',
  failed_on_chain: 'This transaction failed on the blockchain; no USDT was transferred.',
  not_usdt: 'This transaction did not send USDT (TRC20).',
  wrong_recipient: 'This transaction was not sent to our receiving address.',
  belongs_to_another_user: 'This payment was sent from a wallet registered to another account.',
  sender_not_registered: 'The sending wallet was not registered to your account before this payment. It has been sent for review.',
  under_review: 'This payment is under review.',
};

/**
 * A user pastes a TxID. Verify it on-chain and credit it if — and only if — it was sent from a
 * wallet that was registered to this user before the payment. Anything else goes to review.
 */
export async function claimTransaction(
  db: Db,
  chain: ChainReader,
  input: { merchantId: string; userId: string; txHash: string; usdtContract: string; screener: AmlScreener; perHourLimit: number },
): Promise<ClaimOutcome> {
  const txHash = input.txHash.trim().toLowerCase().replace(/^0x/, '');
  if (!TX_HASH_RE.test(txHash)) throw new HttpError(400, 'tx_hash must be 64 hexadecimal characters', 'invalid_tx_hash');

  const recent = await db.query<{ n: number }>(
    `SELECT COUNT(*)::int n FROM claims WHERE merchant_id = $1 AND user_id = $2 AND created_at > now() - interval '1 hour'`,
    [input.merchantId, input.userId],
  );
  if (recent.rows[0].n >= input.perHourLimit) throw new HttpError(429, 'Too many claims. Try again later.', 'rate_limited');

  const record = async (result: ClaimResult, reason: string | null, txn: TxnRow | null): Promise<ClaimOutcome> => {
    await db.query(`INSERT INTO claims (merchant_id, user_id, tx_hash, result, reason, transaction_id) VALUES ($1,$2,$3,$4,$5,$6)`, [
      input.merchantId, input.userId, txHash, result, reason, txn?.id ?? null,
    ]);
    return { result, reason, message: MESSAGES[reason ?? result] ?? MESSAGES[result], transaction: txn };
  };

  // 1. Known already? Otherwise verify on-chain and record it.
  let rows = (await db.query<TxnRow>('SELECT * FROM transactions WHERE tx_hash = $1 AND merchant_id = $2 ORDER BY log_index', [txHash, input.merchantId])).rows;
  if (!rows.length) {
    const info = await chain.getSolidTxInfo(txHash);
    if (!info) {
      const exists = await chain.txExists(txHash);
      return record(exists ? 'not_confirmed' : 'rejected', exists ? null : 'not_found', null);
    }
    if (info.result === 'FAILED' || (info.receipt?.result && info.receipt.result !== 'SUCCESS')) return record('rejected', 'failed_on_chain', null);
    const all = extractTransfers(info);
    const mine = await db.query<{ address: string }>('SELECT address FROM receiving_addresses WHERE merchant_id = $1', [input.merchantId]);
    const mineSet = new Set(mine.rows.map((r) => r.address));
    const toUs = all.filter((t) => mineSet.has(t.to));
    if (!toUs.length) return record('rejected', 'wrong_recipient', null);
    const usdt = toUs.filter((t) => t.token === input.usdtContract);
    if (!usdt.length) return record('rejected', 'not_usdt', null);
    for (const t of usdt) await ingestTransfer(db, t, { usdtContract: input.usdtContract, screener: input.screener });
    rows = (await db.query<TxnRow>('SELECT * FROM transactions WHERE tx_hash = $1 AND merchant_id = $2 ORDER BY log_index', [txHash, input.merchantId])).rows;
    if (!rows.length) return record('rejected', 'wrong_recipient', null);
  }

  // 2. Resolve each transfer in the tx (normally exactly one), under a row lock.
  let outcome: { result: ClaimResult; reason: string | null; txn: TxnRow } | null = null;
  for (const r of rows) {
    const o = await withTx(db, async (tx) => {
      const t = (await tx.query<TxnRow>('SELECT * FROM transactions WHERE id = $1 FOR UPDATE', [r.id])).rows[0];
      if (t.user_id && t.user_id !== input.userId) return { result: 'rejected' as const, reason: 'belongs_to_another_user', txn: t };
      if (t.status === 'unidentified') {
        // Registered after the fact? Still not good enough — protects against copying TxIDs from Tronscan.
        const upd = await tx.query<TxnRow>(
          `UPDATE transactions SET claimed_by = COALESCE(claimed_by, $2), updated_at = now() WHERE id = $1 RETURNING *`,
          [t.id, input.userId],
        );
        return { result: 'under_review' as const, reason: 'sender_not_registered', txn: upd.rows[0] };
      }
      if (t.status === 'pending') return { result: 'processed' as const, reason: null, txn: await creditLocked(tx, t, input.userId, 'claim', 'claim', null) };
      return { result: 'processed' as const, reason: null, txn: t }; // already decided: idempotent
    });
    if (!outcome || o.result === 'processed') outcome = o;
  }
  if (outcome!.reason === 'belongs_to_another_user') {
    await audit(db, { merchantId: input.merchantId, actorType: 'api', actor: input.userId, action: 'claim.conflict', target: outcome!.txn.id });
  }
  return record(outcome!.result, outcome!.reason, outcome!.txn);
}

/**
 * Merchant / ops actions on a held or unmatched payment.
 *  - release: below_minimum or blocked -> success (merchants can't release AML holds)
 *  - credit:  pending -> credit now without waiting for the user's TxID
 *  - assign:  unidentified -> credit to a user (optionally linking the sender wallet to that user)
 */
export async function resolveTransaction(
  db: Db,
  input: {
    action: 'release' | 'credit' | 'assign';
    transactionId: string;
    merchantId?: string;
    actorType: 'merchant_user' | 'ops';
    actor: string;
    reason: string;
    userId?: string;
    linkWallet?: boolean;
    ip?: string;
  },
): Promise<{ txn: TxnRow; walletLinked: boolean; walletNote?: string }> {
  return withTx(db, async (tx) => {
    const t = (await tx.query<TxnRow>('SELECT * FROM transactions WHERE id = $1 FOR UPDATE', [input.transactionId])).rows[0];
    if (!t || (input.merchantId && t.merchant_id !== input.merchantId)) throw new HttpError(404, 'transaction not found');
    let walletLinked = false;
    let walletNote: string | undefined;
    let out: TxnRow;
    const src = input.actorType === 'ops' ? 'ops_release' : null;

    if (input.action === 'release') {
      if (t.status !== 'below_minimum' && t.status !== 'blocked') throw new HttpError(409, `only below_minimum or blocked payments can be released (this one is ${t.status})`);
      if (input.actorType === 'merchant_user' && t.reason?.startsWith('aml:')) throw new HttpError(403, 'compliance holds can only be released by Net Crypto operations');
      const upd = await tx.query<TxnRow>(
        `UPDATE transactions SET status = 'success', reason = NULL, credit_source = $2, completed_at = now(), updated_at = now(), note = $3
          WHERE id = $1 RETURNING *`,
        [t.id, src ?? 'merchant_release', `released (was ${t.reason ?? t.status}): ${input.reason}`],
      );
      out = upd.rows[0];
      await enqueueCallback(tx, out);
    } else if (input.action === 'credit') {
      if (t.status !== 'pending') throw new HttpError(409, `only pending payments can be credited directly (this one is ${t.status})`);
      out = await creditLocked(tx, t, t.user_id!, (src as 'ops_release') ?? 'merchant_release', 'wallet', `credited without TxID: ${input.reason}`);
    } else {
      if (t.status !== 'unidentified') throw new HttpError(409, `only unidentified payments can be assigned (this one is ${t.status})`);
      if (!input.userId) throw new HttpError(400, 'user_id is required');
      out = await creditLocked(tx, t, input.userId, (src as 'ops_release') ?? 'merchant_assign', 'assign', `assigned to ${input.userId}: ${input.reason}`);
      if (input.linkWallet) {
        const owner = await tx.query<{ user_id: string }>(
          'SELECT user_id FROM user_wallets WHERE merchant_id = $1 AND address = $2 AND removed_at IS NULL',
          [t.merchant_id, t.from_address],
        );
        if (owner.rows[0] && owner.rows[0].user_id !== input.userId) walletNote = 'wallet already registered to another user — not linked';
        else if (!owner.rows[0]) {
          await tx.query(`INSERT INTO user_wallets (merchant_id, user_id, address, source, label) VALUES ($1,$2,$3,'assign','Linked from assigned payment')`, [
            t.merchant_id, input.userId, t.from_address,
          ]);
          walletLinked = true;
        }
      }
    }
    await audit(tx, {
      merchantId: t.merchant_id,
      actorType: input.actorType,
      actor: input.actor,
      action: `transaction.${input.action}`,
      target: t.id,
      details: { reason: input.reason, previous_status: t.status, previous_reason: t.reason, user_id: input.userId, wallet_linked: walletLinked },
      ip: input.ip,
    });
    return { txn: out, walletLinked, walletNote };
  });
}

/** Queue the current state of a transaction to the merchant again. */
export async function resendCallback(db: Db, transactionId: string, merchantId: string, actor: string): Promise<void> {
  await withTx(db, async (tx) => {
    const t = (await tx.query<TxnRow>('SELECT * FROM transactions WHERE id = $1 AND merchant_id = $2 FOR UPDATE', [transactionId, merchantId])).rows[0];
    if (!t) throw new HttpError(404, 'transaction not found');
    if (!(await enqueueCallback(tx, t))) throw new HttpError(409, `no callback for ${t.status} payments`);
    await audit(tx, { merchantId, actorType: 'merchant_user', actor, action: 'callback.resend', target: t.id });
  });
}

export async function audit(
  db: Tx | Db,
  e: {
    merchantId?: string | null;
    actorType: 'merchant_user' | 'ops' | 'system' | 'api';
    actor: string;
    action: string;
    target?: string | null;
    details?: unknown;
    ip?: string;
  },
) {
  await db.query(
    `INSERT INTO audit_log (merchant_id, actor_type, actor, action, target, details, ip) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [e.merchantId ?? null, e.actorType, e.actor, e.action, e.target ?? null, e.details === undefined ? null : JSON.stringify(e.details), e.ip ?? null],
  );
}
