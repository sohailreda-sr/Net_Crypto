import type { Db } from './db.js';
import { withTx } from './db.js';
import { HttpError, audit } from './transactions.js';
import { isValidAddress } from './tron/address.js';
import type { ChainReader } from './tron/client.js';

export interface WalletRow {
  id: string;
  merchant_id: string;
  user_id: string;
  address: string;
  label: string | null;
  source: string;
  created_at: Date;
  removed_at: Date | null;
}

export const walletView = (w: WalletRow) => ({
  address: w.address,
  label: w.label,
  registered_at: new Date(w.created_at).toISOString(),
  source: w.source,
});

export function parseExchangeList(csv: string): Set<string> {
  return new Set(
    csv
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

/**
 * Register a wallet a user will pay FROM. Rules:
 *  - valid TRON address, not a smart contract, not a known exchange/custodial hot wallet
 *  - not any merchant's receiving address
 *  - one owner per merchant: another user's wallet is refused (and logged as a conflict)
 *  - at most `max_wallets_per_user` active wallets per user
 * Only payments sent AFTER registration are matched to the user.
 */
export async function registerWallet(
  db: Db,
  chain: ChainReader,
  input: {
    merchantId: string;
    userId: string;
    address: string;
    label?: string | null;
    source: 'api' | 'dashboard';
    exchanges: Set<string>;
    actor: string;
    actorType: 'api' | 'merchant_user';
  },
): Promise<{ wallet: WalletRow; created: boolean }> {
  const address = input.address.trim();
  if (!isValidAddress(address)) throw new HttpError(422, 'Not a valid TRON address', 'invalid_address');
  if (input.exchanges.has(address)) {
    throw new HttpError(422, 'Exchange wallets cannot be registered. Use a personal wallet you control.', 'exchange_wallet');
  }
  const rcv = await db.query('SELECT 1 FROM receiving_addresses WHERE address = $1', [address]);
  if (rcv.rowCount) throw new HttpError(422, 'This is a merchant receiving address, not a personal wallet.', 'receiving_address');

  let type: Awaited<ReturnType<ChainReader['getAccountType']>>;
  try {
    type = await chain.getAccountType(address);
  } catch {
    throw new HttpError(503, 'Could not verify the wallet on the TRON network. Try again.', 'chain_unavailable');
  }
  if (type === 'Contract') throw new HttpError(422, 'Smart-contract addresses cannot be registered.', 'contract_address');

  const outcome = await withTx(db, async (tx) => {
    // Serialize registrations of the same address and of the same user.
    await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`wallet/${input.merchantId}/${address}`]);
    await tx.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`wallets-of/${input.merchantId}/${input.userId}`]);
    const m = (await tx.query<{ max_wallets_per_user: number }>('SELECT max_wallets_per_user FROM merchants WHERE id = $1', [input.merchantId])).rows[0];
    const existing = (
      await tx.query<WalletRow>('SELECT * FROM user_wallets WHERE merchant_id = $1 AND address = $2 AND removed_at IS NULL', [input.merchantId, address])
    ).rows[0];
    if (existing) {
      if (existing.user_id === input.userId) return { wallet: existing, created: false };
      return { conflictWith: existing.user_id };
    }
    const n = (await tx.query<{ n: number }>(
      'SELECT COUNT(*)::int n FROM user_wallets WHERE merchant_id = $1 AND user_id = $2 AND removed_at IS NULL',
      [input.merchantId, input.userId],
    )).rows[0].n;
    if (n >= m.max_wallets_per_user) {
      throw new HttpError(409, `A user can register at most ${m.max_wallets_per_user} wallets. Remove one first.`, 'too_many_wallets');
    }
    const ins = await tx.query<WalletRow>(
      `INSERT INTO user_wallets (merchant_id, user_id, address, label, source) VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [input.merchantId, input.userId, address, input.label ?? null, input.source],
    );
    await audit(tx, { merchantId: input.merchantId, actorType: input.actorType, actor: input.actor, action: 'wallet.register', target: address, details: { user_id: input.userId } });
    return { wallet: ins.rows[0], created: true };
  });
  if ('conflictWith' in outcome) {
    // Recorded outside the refused transaction so the abuse signal is kept.
    await db.query('INSERT INTO wallet_conflicts (merchant_id, user_id, address, owner_user) VALUES ($1,$2,$3,$4)', [
      input.merchantId, input.userId, address, outcome.conflictWith,
    ]);
    await audit(db, { merchantId: input.merchantId, actorType: input.actorType, actor: input.actor, action: 'wallet.conflict', target: address, details: { user_id: input.userId } });
    throw new HttpError(409, 'This wallet is already registered to another account.', 'wallet_taken');
  }
  return outcome;
}

export async function listWallets(db: Db, merchantId: string, userId: string): Promise<WalletRow[]> {
  const { rows } = await db.query<WalletRow>(
    'SELECT * FROM user_wallets WHERE merchant_id = $1 AND user_id = $2 AND removed_at IS NULL ORDER BY created_at',
    [merchantId, userId],
  );
  return rows;
}

/** Remove a wallet. Payments sent after removal are no longer matched to the user. */
export async function removeWallet(
  db: Db,
  input: { merchantId: string; userId: string; address: string; actor: string; actorType: 'api' | 'merchant_user' },
): Promise<void> {
  const r = await db.query(
    `UPDATE user_wallets SET removed_at = now() WHERE merchant_id = $1 AND user_id = $2 AND address = $3 AND removed_at IS NULL`,
    [input.merchantId, input.userId, input.address],
  );
  if (!r.rowCount) throw new HttpError(404, 'wallet not found for this user', 'not_found');
  await audit(db, { merchantId: input.merchantId, actorType: input.actorType, actor: input.actor, action: 'wallet.remove', target: input.address, details: { user_id: input.userId } });
}
