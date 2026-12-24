import type { FastifyInstance, FastifyRequest } from 'fastify';
import QRCode from 'qrcode';
import { z } from 'zod';
import type { ApiContext } from './server.js';
import { sha256hex } from '../auth/crypto.js';
import { HttpError, claimTransaction } from '../transactions.js';
import { transactionView, type TxnRow } from '../webhooks.js';
import { fromMicro } from '../money.js';
import { TXN_ID_RE } from '../ids.js';
import { getMerchant } from '../merchants.js';
import { listWallets, registerWallet, removeWallet, walletView } from '../wallets.js';

export const USER_ID = z.string().min(1).max(128).regex(/^[A-Za-z0-9_.:@-]+$/, 'has invalid characters');
export const STATUS_FILTER = z.enum(['success', 'pending', 'unidentified', 'below_minimum', 'blocked', 'failed']);

/** SQL condition for a public status (failed = callback never acknowledged). */
export function statusSql(status: z.infer<typeof STATUS_FILTER>, argIndex: number): { sql: string; arg: string } {
  if (status === 'failed') return { sql: `callback_status = $${argIndex}`, arg: 'failed' };
  if (status === 'success') return { sql: `status = $${argIndex} AND callback_status <> 'failed'`, arg: 'success' };
  return { sql: `status = $${argIndex}`, arg: status };
}

/**
 * Merchant integration API. Auth: `Authorization: Bearer nc_live_…` (created in the dashboard).
 *
 *   GET    /v1/deposit-address               where users send USDT (+ QR, minimum, message)
 *   POST   /v1/users/:user_id/wallets         register a wallet the user pays FROM
 *   GET    /v1/users/:user_id/wallets
 *   DELETE /v1/users/:user_id/wallets/:address
 *   POST   /v1/claims                         user pasted a TxID → verify on-chain and credit
 *   GET    /v1/transactions, /v1/transactions/:id
 */
export async function registerMerchantApi(app: FastifyInstance, ctx: ApiContext) {
  const { db } = ctx;

  app.addHook('onRequest', async (req, reply) => {
    if (!req.url.startsWith('/v1/')) return;
    const h = req.headers.authorization ?? '';
    const key = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
    if (!key.startsWith('nc_live_')) return reply.code(401).send({ error: 'missing or invalid API key' });
    const { rows } = await db.query<{ id: string; merchant_id: string; status: string; stale: boolean }>(
      `SELECT k.id, k.merchant_id, m.status, (k.last_used_at IS NULL OR k.last_used_at < now() - interval '1 minute') AS stale
         FROM api_keys k JOIN merchants m ON m.id = k.merchant_id
        WHERE k.key_hash = $1 AND k.revoked_at IS NULL`,
      [sha256hex(key)],
    );
    const k = rows[0];
    if (!k) return reply.code(401).send({ error: 'missing or invalid API key' });
    if (k.status !== 'active') return reply.code(403).send({ error: 'merchant account is suspended' });
    req.merchantId = k.merchant_id;
    req.apiKeyId = k.id;
    if (k.stale) void db.query('UPDATE api_keys SET last_used_at = now() WHERE id = $1', [k.id]).catch(() => {});
  });

  const mid = (req: FastifyRequest) => req.merchantId!;
  const actor = (req: FastifyRequest) => `api_key:${req.apiKeyId}`;

  const depositInfo = async (merchantId: string) => {
    const m = await getMerchant(db, merchantId);
    if (!m.receiving_address) throw new HttpError(409, 'The merchant has not set a receiving wallet yet', 'no_receiving_wallet');
    const min = fromMicro(m.min_deposit_micro);
    return {
      merchant_id: m.id,
      address: m.receiving_address,
      currency: 'USDT',
      network: 'TRC20',
      min_deposit: min,
      qr_png_url: '/v1/deposit-address/qr.png',
      message:
        `Send USDT on the TRON (TRC20) network only, from a wallet you registered. Minimum deposit: ${min} USDT. ` +
        `After sending, paste the transaction ID (TxID) to confirm your payment.`,
    };
  };

  app.get('/v1/deposit-address', async (req) => depositInfo(mid(req)));

  app.get('/v1/deposit-address/qr.png', async (req, reply) => {
    const { size } = z.object({ size: z.coerce.number().int().min(128).max(1024).default(320) }).parse(req.query);
    const info = await depositInfo(mid(req));
    const png = await QRCode.toBuffer(info.address, { type: 'png', width: size, margin: 2, errorCorrectionLevel: 'M' });
    return reply.header('content-type', 'image/png').header('cache-control', 'private, max-age=300').send(png);
  });

  // ---- user wallets ---------------------------------------------------------

  app.post('/v1/users/:user_id/wallets', async (req, reply) => {
    const { user_id } = z.object({ user_id: USER_ID }).parse(req.params);
    const b = z.object({ address: z.string().trim().min(30).max(40), label: z.string().trim().max(60).optional() }).parse(req.body);
    const r = await registerWallet(db, ctx.chain, {
      merchantId: mid(req), userId: user_id, address: b.address, label: b.label, source: 'api',
      exchanges: ctx.exchanges, actor: actor(req), actorType: 'api',
    });
    return reply.code(r.created ? 201 : 200).send({ user_id, ...walletView(r.wallet) });
  });

  app.get('/v1/users/:user_id/wallets', async (req) => {
    const { user_id } = z.object({ user_id: USER_ID }).parse(req.params);
    return { user_id, data: (await listWallets(db, mid(req), user_id)).map(walletView) };
  });

  app.delete('/v1/users/:user_id/wallets/:address', async (req) => {
    const p = z.object({ user_id: USER_ID, address: z.string().min(30).max(40) }).parse(req.params);
    await removeWallet(db, { merchantId: mid(req), userId: p.user_id, address: p.address, actor: actor(req), actorType: 'api' });
    return { ok: true };
  });

  // ---- claims ---------------------------------------------------------------

  /**
   * The user pasted a TxID. Responses (HTTP 200):
   *   result = processed      → see transaction.status (success / below_minimum / blocked)
   *   result = not_confirmed  → ask the user to retry in a minute
   *   result = under_review   → sent from a wallet not registered to this user before paying
   *   result = rejected       → reason: not_found | failed_on_chain | not_usdt | wrong_recipient | belongs_to_another_user
   */
  app.post('/v1/claims', async (req) => {
    const b = z.object({ user_id: USER_ID, tx_hash: z.string().trim().min(64).max(66) }).parse(req.body);
    const o = await claimTransaction(db, ctx.chain, {
      merchantId: mid(req),
      userId: b.user_id,
      txHash: b.tx_hash,
      usdtContract: ctx.usdtContract,
      screener: ctx.screener,
      perHourLimit: ctx.cfg.CLAIMS_PER_USER_PER_HOUR,
    });
    // Never reveal another user's details on a conflict.
    const safeTxn = o.transaction && o.result !== 'rejected' ? transactionView(o.transaction) : null;
    return { result: o.result, reason: o.reason, message: o.message, transaction: safeTxn };
  });

  // ---- transactions ---------------------------------------------------------

  app.get('/v1/transactions', async (req) => {
    const q = z
      .object({
        user_id: USER_ID.optional(),
        status: STATUS_FILTER.optional(),
        since: z.string().datetime().optional(),
        limit: z.coerce.number().int().min(1).max(200).default(50),
      })
      .parse(req.query);
    const where = ['merchant_id = $1'];
    const args: unknown[] = [mid(req)];
    if (q.user_id) where.push(`user_id = $${args.push(q.user_id)}`);
    if (q.status) {
      const s = statusSql(q.status, args.length + 1);
      args.push(s.arg);
      where.push(s.sql);
    }
    if (q.since) where.push(`created_at >= $${args.push(q.since)}`);
    const { rows } = await db.query<TxnRow>(
      `SELECT * FROM transactions WHERE ${where.join(' AND ')} ORDER BY created_at DESC LIMIT $${args.push(q.limit)}`,
      args,
    );
    return { data: rows.map(transactionView) };
  });

  app.get('/v1/transactions/:id', async (req) => {
    const { id } = z.object({ id: z.string().regex(TXN_ID_RE) }).parse(req.params);
    const { rows } = await db.query<TxnRow>('SELECT * FROM transactions WHERE id = $1 AND merchant_id = $2', [id, mid(req)]);
    if (!rows[0]) throw new HttpError(404, 'transaction not found');
    return transactionView(rows[0]);
  });
}
