import { isIP } from 'node:net';
import type { Db, Tx } from './db.js';
import { withTx } from './db.js';
import { newMerchantId } from './ids.js';
import { hashPassword, newWebhookSecret, randomToken } from './auth/crypto.js';
import { HttpError, audit } from './transactions.js';
import { isValidAddress } from './tron/address.js';
import { fromMicro, toMicro } from './money.js';

export interface MerchantRow {
  id: string;
  name: string;
  status: 'active' | 'suspended';
  min_deposit_micro: string;
  max_per_tx_micro: string | null;
  auto_credit: boolean;
  max_wallets_per_user: number;
  webhook_url: string | null;
  webhook_secret: string;
  receiving_address: string | null;
  receiving_address_pending: string | null;
  receiving_pending_effective_at: Date | null;
  created_at: Date;
}

/** Create a merchant with its owner login. Returns a one-time temporary password. */
export async function createMerchant(
  db: Db,
  input: { name: string; ownerEmail: string; ownerName?: string; actor: string },
): Promise<{ merchant_id: string; email: string; temporary_password: string }> {
  const temporary = `Nc-${randomToken(12)}9a`;
  const hash = await hashPassword(temporary);
  return withTx(db, async (tx) => {
    let id = '';
    for (let i = 0; i < 20; i++) {
      const candidate = newMerchantId();
      const taken = await tx.query('SELECT 1 FROM merchants WHERE id = $1', [candidate]);
      if (!taken.rowCount) {
        id = candidate;
        break;
      }
    }
    if (!id) throw new Error('could not allocate a merchant id');
    await tx.query(`INSERT INTO merchants (id, name, webhook_secret) VALUES ($1, $2, $3)`, [id, input.name, newWebhookSecret()]);
    const email = input.ownerEmail.trim().toLowerCase();
    const dup = await tx.query('SELECT 1 FROM merchant_users WHERE email = $1', [email]);
    if (dup.rowCount) throw new HttpError(409, 'a user with this email already exists');
    await tx.query(`INSERT INTO merchant_users (merchant_id, email, name, password_hash) VALUES ($1, $2, $3, $4)`, [
      id,
      email,
      input.ownerName ?? null,
      hash,
    ]);
    await audit(tx, { merchantId: id, actorType: 'ops', actor: input.actor, action: 'merchant.create', target: id });
    return { merchant_id: id, email, temporary_password: temporary };
  });
}

/**
 * Apply receiving-wallet changes whose delay has passed (one merchant, or all when omitted).
 * The old address stays in receiving_addresses (active_to set) so late payments are still matched.
 */
export async function promoteReceiving(db: Db, merchantId?: string): Promise<number> {
  const due = await db.query<{ id: string }>(
    `SELECT id FROM merchants WHERE receiving_address_pending IS NOT NULL AND receiving_pending_effective_at <= now()
        ${merchantId ? 'AND id = $1' : ''}`,
    merchantId ? [merchantId] : [],
  );
  for (const { id } of due.rows) {
    await withTx(db, async (tx) => {
      const m = (await tx.query<MerchantRow>('SELECT * FROM merchants WHERE id = $1 FOR UPDATE', [id])).rows[0];
      if (!m.receiving_address_pending || new Date(m.receiving_pending_effective_at!) > new Date()) return;
      await activateReceiving(tx, m.id, m.receiving_address_pending, m.receiving_address);
      await tx.query(
        `UPDATE merchants SET receiving_address = receiving_address_pending, receiving_address_pending = NULL,
                receiving_pending_effective_at = NULL WHERE id = $1`,
        [m.id],
      );
      await audit(tx, { merchantId: m.id, actorType: 'system', actor: 'scheduler', action: 'receiving.activated', details: { address: m.receiving_address_pending } });
    });
  }
  return due.rowCount ?? 0;
}

async function activateReceiving(tx: Tx, merchantId: string, address: string, previous: string | null) {
  if (previous) await tx.query('UPDATE receiving_addresses SET active_to = now() WHERE address = $1 AND active_to IS NULL', [previous]);
  const r = await tx.query(
    `INSERT INTO receiving_addresses (address, merchant_id) VALUES ($1, $2)
     ON CONFLICT (address) DO UPDATE SET active_to = NULL, active_from = now() WHERE receiving_addresses.merchant_id = $2`,
    [address, merchantId],
  );
  if (!r.rowCount) throw new HttpError(409, 'This address is used by another merchant');
}

export async function getMerchant(db: Db, merchantId: string): Promise<MerchantRow> {
  await promoteReceiving(db, merchantId);
  const { rows } = await db.query<MerchantRow>('SELECT * FROM merchants WHERE id = $1', [merchantId]);
  if (!rows[0]) throw new HttpError(404, 'merchant not found');
  return rows[0];
}

export function receivingView(m: MerchantRow) {
  return {
    address: m.receiving_address,
    pending: m.receiving_address_pending
      ? { address: m.receiving_address_pending, effective_at: new Date(m.receiving_pending_effective_at!).toISOString() }
      : null,
  };
}

/**
 * Set the merchant's receiving wallet (their own wallet — Net Crypto never holds keys).
 * The first one is active at once. Any change waits `delayHours` (cancellable) so a stolen
 * dashboard login can't silently redirect payments.
 */
export async function requestReceivingChange(
  db: Db,
  input: { merchantId: string; address: string; delayHours: number; actor: string; ip?: string },
) {
  const address = input.address.trim();
  if (!isValidAddress(address)) throw new HttpError(400, 'Not a valid TRON (T…) address');
  return withTx(db, async (tx) => {
    const m = (await tx.query<MerchantRow>('SELECT * FROM merchants WHERE id = $1 FOR UPDATE', [input.merchantId])).rows[0];
    if (m.receiving_address === address) throw new HttpError(400, 'This is already your receiving wallet');
    const other = await tx.query('SELECT 1 FROM receiving_addresses WHERE address = $1 AND merchant_id <> $2', [address, m.id]);
    if (other.rowCount) throw new HttpError(409, 'This address is used by another merchant');
    const userWallet = await tx.query('SELECT 1 FROM user_wallets WHERE address = $1 AND removed_at IS NULL', [address]);
    if (userWallet.rowCount) throw new HttpError(409, "This address is registered as a customer's sending wallet");
    if (!m.receiving_address && !m.receiving_address_pending) {
      await activateReceiving(tx, m.id, address, null);
      await tx.query('UPDATE merchants SET receiving_address = $2 WHERE id = $1', [m.id, address]);
      await audit(tx, { merchantId: m.id, actorType: 'merchant_user', actor: input.actor, action: 'receiving.set', details: { address }, ip: input.ip });
      return { immediate: true };
    }
    await tx.query(
      `UPDATE merchants SET receiving_address_pending = $2,
              receiving_pending_effective_at = now() + ($3::text || ' hours')::interval WHERE id = $1`,
      [m.id, address, String(input.delayHours)],
    );
    await audit(tx, {
      merchantId: m.id, actorType: 'merchant_user', actor: input.actor, action: 'receiving.change_requested',
      details: { from: m.receiving_address, to: address, delay_hours: input.delayHours }, ip: input.ip,
    });
    return { immediate: false };
  });
}

export async function cancelReceivingChange(db: Db, merchantId: string, actor: string, ip?: string) {
  const r = await db.query(
    `UPDATE merchants SET receiving_address_pending = NULL, receiving_pending_effective_at = NULL
      WHERE id = $1 AND receiving_address_pending IS NOT NULL AND receiving_pending_effective_at > now()`,
    [merchantId],
  );
  if (!r.rowCount) throw new HttpError(409, 'No pending wallet change');
  await audit(db, { merchantId, actorType: 'merchant_user', actor, action: 'receiving.change_cancelled', ip });
}

// ---- rules & limits ---------------------------------------------------------

export const PERIODS = ['hour', 'day', 'month'] as const;
export const SCOPES = ['merchant', 'customer'] as const;

export async function getRules(db: Db, merchantId: string) {
  const m = await getMerchant(db, merchantId);
  const { rows } = await db.query<{ scope: string; period: string; max_amount_micro: string | null; max_count: number | null }>(
    'SELECT scope, period, max_amount_micro, max_count FROM merchant_limits WHERE merchant_id = $1',
    [merchantId],
  );
  const find = (s: string, p: string) => rows.find((r) => r.scope === s && r.period === p);
  return {
    min_deposit: fromMicro(m.min_deposit_micro),
    max_per_transaction: m.max_per_tx_micro ? fromMicro(m.max_per_tx_micro) : null,
    auto_credit: m.auto_credit,
    max_wallets_per_user: m.max_wallets_per_user,
    limits: SCOPES.flatMap((scope) =>
      PERIODS.map((period) => {
        const r = find(scope, period);
        return { scope, period, max_amount: r?.max_amount_micro ? fromMicro(r.max_amount_micro) : null, max_count: r?.max_count ?? null };
      }),
    ),
  };
}

export interface RulesInput {
  min_deposit: string;
  max_per_transaction: string | null;
  auto_credit: boolean;
  max_wallets_per_user: number;
  limits: { scope: (typeof SCOPES)[number]; period: (typeof PERIODS)[number]; max_amount: string | null; max_count: number | null }[];
}

export async function setRules(db: Db, merchantId: string, input: RulesInput, platformMinMicro: bigint, actor: string, ip?: string) {
  const min = toMicro(input.min_deposit);
  if (min < platformMinMicro) throw new HttpError(400, `Minimum deposit can't be below ${fromMicro(platformMinMicro)} USDT`);
  const maxTx = input.max_per_transaction ? toMicro(input.max_per_transaction) : null;
  if (maxTx !== null && maxTx < min) throw new HttpError(400, 'Max per transaction must be at least the minimum deposit');
  const before = await getRules(db, merchantId);
  await withTx(db, async (tx) => {
    await tx.query(
      'UPDATE merchants SET min_deposit_micro = $2, max_per_tx_micro = $3, auto_credit = $4, max_wallets_per_user = $5 WHERE id = $1',
      [merchantId, min.toString(), maxTx?.toString() ?? null, input.auto_credit, input.max_wallets_per_user],
    );
    await tx.query('DELETE FROM merchant_limits WHERE merchant_id = $1', [merchantId]);
    for (const l of input.limits) {
      const amt = l.max_amount ? toMicro(l.max_amount) : null;
      if (amt === null && !l.max_count) continue;
      await tx.query(`INSERT INTO merchant_limits (merchant_id, scope, period, max_amount_micro, max_count) VALUES ($1,$2,$3,$4,$5)`, [
        merchantId, l.scope, l.period, amt?.toString() ?? null, l.max_count ?? null,
      ]);
    }
    await audit(tx, { merchantId, actorType: 'merchant_user', actor, action: 'rules.update', details: { before, after: input }, ip });
  });
  return getRules(db, merchantId);
}

// ---- webhook URL ------------------------------------------------------------

/** Merchant callback URLs must be public HTTPS endpoints (no internal hosts). */
export function webhookUrlProblem(raw: string, allowHttp: boolean): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return 'Not a valid URL';
  }
  if (u.protocol !== 'https:' && !(allowHttp && u.protocol === 'http:')) return 'Use an https:// URL';
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!allowHttp) {
    if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal') || !host.includes('.')) {
      return 'Use a public hostname';
    }
    if (isIP(host)) {
      const priv =
        /^(10\.|127\.|169\.254\.|192\.168\.|0\.)/.test(host) ||
        /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
        /^(::1|fc|fd|fe80)/.test(host);
      if (priv) return 'Private network addresses are not allowed';
    }
  }
  if (u.username || u.password) return 'Credentials in the URL are not allowed';
  return null;
}
