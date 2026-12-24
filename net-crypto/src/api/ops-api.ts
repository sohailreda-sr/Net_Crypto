import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { ApiContext } from './server.js';
import { safeEqual } from '../auth/crypto.js';
import { HttpError, audit, resolveTransaction } from '../transactions.js';
import { createMerchant } from '../merchants.js';
import { transactionView, type TxnRow } from '../webhooks.js';
import { fromMicro } from '../money.js';
import { kvGet } from '../db.js';
import { MERCHANT_ID_RE, TXN_ID_RE } from '../ids.js';
import { STATUS_FILTER, USER_ID, statusSql } from './merchant-api.js';

/** Net Crypto operations console API. Auth: `Authorization: Bearer <ADMIN_TOKEN>`. */
export async function registerOpsApi(app: FastifyInstance, ctx: ApiContext) {
  const { db, cfg } = ctx;

  app.addHook('onRequest', async (req, reply) => {
    if (!req.url.startsWith('/ops/api/')) return;
    const h = req.headers.authorization ?? '';
    const token = h.startsWith('Bearer ') ? h.slice(7) : '';
    if (!safeEqual(token, cfg.ADMIN_TOKEN)) return reply.code(401).send({ error: 'unauthorized' });
  });

  const actor = z.string().trim().min(1).max(100);

  app.get('/ops/api/overview', async () => {
    const [lastRun, merchants, counts, hooks, watched, conflicts] = await Promise.all([
      kvGet(db, 'watcher.last_run'),
      db.query<{ n: number; active: number }>(`SELECT COUNT(*)::int n, COUNT(*) FILTER (WHERE status='active')::int active FROM merchants`),
      db.query<{ compliance: number; unidentified: number; unidentified_amount: string; month_vol: string }>(
        `SELECT COUNT(*) FILTER (WHERE status = 'blocked' AND reason LIKE 'aml:%')::int compliance,
                COUNT(*) FILTER (WHERE status = 'unidentified')::int unidentified,
                COALESCE(SUM(amount_micro) FILTER (WHERE status = 'unidentified'), 0)::text unidentified_amount,
                COALESCE(SUM(amount_micro) FILTER (WHERE status = 'success' AND completed_at >= date_trunc('month', now())), 0)::text AS month_vol
           FROM transactions`,
      ),
      db.query<{ pending: number; failed: number }>(
        `SELECT COUNT(*) FILTER (WHERE status='pending')::int pending, COUNT(*) FILTER (WHERE status='failed')::int failed FROM webhook_events`,
      ),
      db.query<{ n: number }>(`SELECT COUNT(*)::int n FROM receiving_addresses WHERE active_to IS NULL OR active_to > now() - interval '30 days'`),
      db.query<{ n: number }>(`SELECT COUNT(*)::int n FROM wallet_conflicts WHERE created_at > now() - interval '7 days'`),
    ]);
    const c = counts.rows[0];
    return {
      watcher_last_run: lastRun,
      watched_addresses: watched.rows[0].n,
      merchants: merchants.rows[0],
      compliance_holds: c.compliance,
      unidentified: { count: c.unidentified, amount: fromMicro(c.unidentified_amount) },
      month_volume: fromMicro(c.month_vol),
      callbacks: hooks.rows[0],
      wallet_conflicts_7d: conflicts.rows[0].n,
    };
  });

  app.get('/ops/api/merchants', async () => {
    const { rows } = await db.query(
      `SELECT m.id, m.name, m.status, m.created_at, m.receiving_address, m.receiving_address_pending, m.auto_credit,
              m.webhook_url IS NOT NULL AS has_webhook,
              (SELECT email FROM merchant_users u WHERE u.merchant_id = m.id ORDER BY id LIMIT 1) AS owner_email,
              (SELECT COALESCE(SUM(amount_micro),0)::text FROM transactions t WHERE t.merchant_id = m.id AND t.status='success'
                 AND t.completed_at >= date_trunc('month', now())) AS month_volume
         FROM merchants m ORDER BY m.created_at DESC`,
    );
    return { data: rows.map((r) => ({ ...r, month_volume: fromMicro(r.month_volume) })) };
  });

  app.post('/ops/api/merchants', async (req, reply) => {
    const b = z
      .object({ name: z.string().trim().min(2).max(100), owner_email: z.string().email(), owner_name: z.string().max(100).optional(), actor })
      .parse(req.body);
    return reply.code(201).send(await createMerchant(db, { name: b.name, ownerEmail: b.owner_email, ownerName: b.owner_name, actor: b.actor }));
  });

  app.post('/ops/api/merchants/:id/status', async (req) => {
    const { id } = z.object({ id: z.string().regex(MERCHANT_ID_RE) }).parse(req.params);
    const b = z.object({ status: z.enum(['active', 'suspended']), actor, reason: z.string().min(3).max(300) }).parse(req.body);
    const r = await db.query('UPDATE merchants SET status = $2 WHERE id = $1', [id, b.status]);
    if (!r.rowCount) throw new HttpError(404, 'merchant not found');
    if (b.status === 'suspended') await db.query('DELETE FROM sessions WHERE merchant_id = $1', [id]);
    await audit(db, { merchantId: id, actorType: 'ops', actor: b.actor, action: `merchant.${b.status}`, details: { reason: b.reason } });
    return { ok: true };
  });

  app.get('/ops/api/transactions', async (req) => {
    const q = z
      .object({
        merchant_id: z.string().regex(MERCHANT_ID_RE).optional(),
        status: STATUS_FILTER.optional(),
        compliance: z.enum(['true', '1']).optional(),
        q: z.string().trim().max(128).optional(),
        limit: z.coerce.number().int().min(1).max(500).default(100),
      })
      .parse(req.query);
    const where: string[] = [];
    const args: unknown[] = [];
    if (q.merchant_id) where.push(`merchant_id = $${args.push(q.merchant_id)}`);
    if (q.status) {
      const s = statusSql(q.status, args.length + 1);
      args.push(s.arg);
      where.push(s.sql);
    }
    if (q.compliance) where.push(`status = 'blocked' AND reason LIKE 'aml:%'`);
    if (q.q) {
      const i = args.push(q.q);
      where.push(`(id = $${i} OR tx_hash = $${i} OR user_id = $${i} OR address = $${i} OR from_address = $${i} OR claimed_by = $${i})`);
    }
    const { rows } = await db.query<TxnRow>(
      `SELECT * FROM transactions ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY created_at DESC LIMIT $${args.push(q.limit)}`,
      args,
    );
    return { data: rows.map((r) => ({ ...transactionView(r), aml: r.aml_result, note: r.note })) };
  });

  app.post('/ops/api/transactions/:id/:action', async (req) => {
    const p = z.object({ id: z.string().regex(TXN_ID_RE), action: z.enum(['release', 'credit', 'assign']) }).parse(req.params);
    const b = z.object({ reason: z.string().trim().min(3).max(500), actor, user_id: USER_ID.optional(), link_wallet: z.boolean().optional() }).parse(req.body);
    const r = await resolveTransaction(db, {
      action: p.action, transactionId: p.id, actorType: 'ops', actor: b.actor, reason: b.reason, userId: b.user_id, linkWallet: b.link_wallet,
    });
    return transactionView(r.txn);
  });

  app.get('/ops/api/callbacks', async (req) => {
    const { status } = z.object({ status: z.enum(['pending', 'delivered', 'failed', 'skipped']).optional() }).parse(req.query);
    const { rows } = await db.query(
      `SELECT id, merchant_id, transaction_id, status, attempts, last_status_code, last_error, next_attempt_at, delivered_at, created_at
         FROM webhook_events ${status ? 'WHERE status = $1' : ''} ORDER BY created_at DESC LIMIT 200`,
      status ? [status] : [],
    );
    return { data: rows };
  });

  app.post('/ops/api/callbacks/:id/retry', async (req) => {
    const { id } = z.object({ id: z.string() }).parse(req.params);
    const b = z.object({ actor }).parse(req.body);
    const r = await db.query<{ merchant_id: string }>(
      `UPDATE webhook_events SET status = 'pending', next_attempt_at = now(), attempts = 0 WHERE id = $1 AND status = 'failed' RETURNING merchant_id`,
      [id],
    );
    if (!r.rowCount) throw new HttpError(409, 'only failed callbacks can be retried');
    await audit(db, { merchantId: r.rows[0].merchant_id, actorType: 'ops', actor: b.actor, action: 'callback.retry', target: id });
    return { ok: true };
  });

  /** Users trying to register wallets that already belong to someone else — an abuse signal. */
  app.get('/ops/api/wallet-conflicts', async () => {
    const { rows } = await db.query(
      `SELECT merchant_id, user_id, address, owner_user, created_at FROM wallet_conflicts ORDER BY created_at DESC LIMIT 200`,
    );
    return { data: rows };
  });

  app.get('/ops/api/claims', async () => {
    const { rows } = await db.query(
      `SELECT merchant_id, user_id, tx_hash, result, reason, transaction_id, created_at FROM claims ORDER BY created_at DESC LIMIT 200`,
    );
    return { data: rows };
  });
}
