import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import QRCode from 'qrcode';
import { z } from 'zod';
import type { ApiContext } from './server.js';
import {
  hashPassword,
  newApiKey,
  newTotpSecret,
  newWebhookSecret,
  passwordProblem,
  randomToken,
  sha256hex,
  totpUri,
  verifyPassword,
  verifyTotp,
} from '../auth/crypto.js';
import { HttpError, audit, resolveTransaction, resendCallback } from '../transactions.js';
import {
  cancelReceivingChange,
  getMerchant,
  getRules,
  PERIODS,
  receivingView,
  requestReceivingChange,
  SCOPES,
  setRules,
  webhookUrlProblem,
} from '../merchants.js';
import { transactionView, type TxnRow } from '../webhooks.js';
import { fromMicro, toMicro } from '../money.js';
import { STATUS_FILTER, USER_ID, statusSql } from './merchant-api.js';
import { sendTestWebhook } from '../workers/dispatcher.js';
import { TXN_ID_RE } from '../ids.js';
import { listWallets, registerWallet, removeWallet, walletView } from '../wallets.js';

const COOKIE = 'nc_session';
const AMOUNT = z
  .string()
  .trim()
  .regex(/^\d+(\.\d{1,6})?$/, 'must be an amount like 100 or 99.5');

function parseCookies(header?: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

/** Very small in-memory limiter for login attempts per IP. */
const attempts = new Map<string, { n: number; reset: number }>();
function tooManyAttempts(ip: string): boolean {
  const now = Date.now();
  const a = attempts.get(ip);
  if (!a || a.reset < now) {
    attempts.set(ip, { n: 1, reset: now + 60_000 });
    return false;
  }
  a.n++;
  return a.n > 10;
}

/**
 * Net Crypto merchant dashboard API (cookie session).
 * CSRF: SameSite=Strict cookie + every non-GET request must carry `x-netcrypto-csrf: 1`.
 */
export async function registerDashboardApi(app: FastifyInstance, ctx: ApiContext) {
  const { db, cfg } = ctx;
  const PUBLIC = new Set(['/dash/api/login']);

  const setSessionCookie = (reply: FastifyReply, token: string, maxAgeSec: number) => {
    reply.header(
      'set-cookie',
      `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${cfg.COOKIE_SECURE ? '; Secure' : ''}`,
    );
  };

  app.addHook('onRequest', async (req, reply) => {
    const url = req.url.split('?')[0];
    if (!url.startsWith('/dash/api/')) return;
    if (req.method !== 'GET' && req.headers['x-netcrypto-csrf'] !== '1') {
      return reply.code(403).send({ error: 'missing CSRF header' });
    }
    if (PUBLIC.has(url)) return;
    const token = parseCookies(req.headers.cookie)[COOKIE];
    if (!token) return reply.code(401).send({ error: 'not signed in' });
    const { rows } = await db.query<{
      user_id: string;
      merchant_id: string;
      email: string;
      name: string | null;
      totp_enabled: boolean;
      status: string;
    }>(
      `SELECT s.user_id, s.merchant_id, u.email, u.name, u.totp_enabled, m.status
         FROM sessions s JOIN merchant_users u ON u.id = s.user_id JOIN merchants m ON m.id = s.merchant_id
        WHERE s.token_hash = $1 AND s.expires_at > now()`,
      [sha256hex(token)],
    );
    const s = rows[0];
    if (!s) return reply.code(401).send({ error: 'session expired' });
    if (s.status !== 'active') return reply.code(403).send({ error: 'merchant account is suspended' });
    req.merchantId = s.merchant_id;
    req.dashUser = { id: s.user_id, email: s.email, name: s.name, totp_enabled: s.totp_enabled };
  });

  const M = (req: FastifyRequest) => req.merchantId!;
  const U = (req: FastifyRequest) => req.dashUser!;

  /** Require a valid TOTP code from the signed-in user (when `required` or 2FA is on). */
  const requireTotp = async (req: FastifyRequest, code: string | undefined, required: boolean) => {
    const u = U(req);
    if (!u.totp_enabled) {
      if (required) throw new HttpError(403, 'Turn on two-factor authentication first (Settings → Security)');
      return;
    }
    const { rows } = await db.query<{ totp_secret: string }>('SELECT totp_secret FROM merchant_users WHERE id = $1', [u.id]);
    if (!code || !verifyTotp(rows[0].totp_secret, code)) throw new HttpError(401, 'Invalid 2FA code');
  };

  // ---- session ------------------------------------------------------------

  app.post('/dash/api/login', async (req, reply) => {
    const b = z
      .object({ email: z.string().email().max(200), password: z.string().min(1).max(200), totp: z.string().max(10).optional() })
      .parse(req.body);
    if (tooManyAttempts(req.ip)) throw new HttpError(429, 'Too many attempts, wait a minute');
    const { rows } = await db.query<{
      id: string;
      merchant_id: string;
      password_hash: string;
      totp_enabled: boolean;
      totp_secret: string | null;
      locked_until: Date | null;
      failed_logins: number;
    }>('SELECT * FROM merchant_users WHERE email = $1', [b.email.trim().toLowerCase()]);
    const u = rows[0];
    if (u?.locked_until && new Date(u.locked_until) > new Date()) throw new HttpError(423, 'Account locked for 15 minutes after failed attempts');
    const ok = u ? await verifyPassword(b.password, u.password_hash) : await verifyPassword(b.password, DUMMY_HASH).then(() => false);
    if (!u || !ok) {
      if (u) {
        await db.query(
          `UPDATE merchant_users SET failed_logins = failed_logins + 1,
                  locked_until = CASE WHEN failed_logins + 1 >= 5 THEN now() + interval '15 minutes' END
            WHERE id = $1`,
          [u.id],
        );
      }
      throw new HttpError(401, 'Wrong email or password');
    }
    if (u.totp_enabled) {
      if (!b.totp) return reply.code(401).send({ error: 'Enter your 2FA code', totp_required: true });
      if (!verifyTotp(u.totp_secret!, b.totp)) throw new HttpError(401, 'Invalid 2FA code');
    }
    const token = randomToken(32);
    const ttl = cfg.SESSION_TTL_HOURS * 3600;
    await db.query(
      `INSERT INTO sessions (token_hash, user_id, merchant_id, expires_at, ip, user_agent)
       VALUES ($1, $2, $3, now() + ($4::text || ' seconds')::interval, $5, $6)`,
      [sha256hex(token), u.id, u.merchant_id, String(ttl), req.ip, String(req.headers['user-agent'] ?? '').slice(0, 300)],
    );
    await db.query('UPDATE merchant_users SET failed_logins = 0, locked_until = NULL, last_login_at = now() WHERE id = $1', [u.id]);
    await db.query('DELETE FROM sessions WHERE expires_at < now()');
    await audit(db, { merchantId: u.merchant_id, actorType: 'merchant_user', actor: b.email, action: 'login', ip: req.ip });
    setSessionCookie(reply, token, ttl);
    return { ok: true };
  });

  app.post('/dash/api/logout', async (req, reply) => {
    const token = parseCookies(req.headers.cookie)[COOKIE];
    if (token) await db.query('DELETE FROM sessions WHERE token_hash = $1', [sha256hex(token)]);
    setSessionCookie(reply, '', 0);
    return { ok: true };
  });

  app.get('/dash/api/me', async (req) => {
    const m = await getMerchant(db, M(req));
    const n = async (sql: string) => Number((await db.query(sql, [m.id])).rows[0].n);
    return {
      user: U(req),
      merchant: { id: m.id, name: m.name, status: m.status, created_at: m.created_at, auto_credit: m.auto_credit },
      receiving: receivingView(m),
      webhook_configured: Boolean(m.webhook_url),
      api_keys: await n(`SELECT COUNT(*) n FROM api_keys WHERE merchant_id = $1 AND revoked_at IS NULL`),
      needs_attention: await n(`SELECT COUNT(*) n FROM transactions WHERE merchant_id = $1 AND status = 'unidentified'`),
    };
  });

  // ---- overview -------------------------------------------------------------

  app.get('/dash/api/overview', async (req) => {
    const { days } = z.object({ days: z.coerce.number().int().min(7).max(90).default(30) }).parse(req.query);
    const mid = M(req);
    const D = String(days);
    const [kpi, series, statusMix, open, recent, top, merchant, wallets, lastRun] = await Promise.all([
      db.query<Record<string, string | number>>(
        `SELECT
           COALESCE(SUM(amount_micro) FILTER (WHERE status='success' AND completed_at >= date_trunc('day', now())), 0)::text AS today_vol,
           COALESCE(SUM(amount_micro) FILTER (WHERE status='success' AND completed_at >= date_trunc('day', now()) - interval '1 day'
                                               AND completed_at < now() - interval '1 day'), 0)::text AS yday_vol,
           COUNT(*) FILTER (WHERE status='success' AND completed_at >= date_trunc('day', now()))::int AS today_n,
           COALESCE(SUM(amount_micro) FILTER (WHERE status='success' AND completed_at >= date_trunc('month', now())), 0)::text AS month_vol,
           COALESCE(SUM(amount_micro) FILTER (WHERE status='success' AND completed_at >= date_trunc('month', now()) - interval '1 month'
                                               AND completed_at < now() - interval '1 month'), 0)::text AS pmonth_vol,
           COUNT(*) FILTER (WHERE status='success' AND completed_at >= date_trunc('month', now()))::int AS month_n,
           COUNT(*) FILTER (WHERE created_at >= now() - ($2::text || ' days')::interval)::int AS total_n,
           COUNT(*) FILTER (WHERE status = 'success' AND created_at >= now() - ($2::text || ' days')::interval)::int AS success_n,
           COUNT(*) FILTER (WHERE created_at >= now() - ($2::text || ' days')::interval * 2 AND created_at < now() - ($2::text || ' days')::interval)::int AS ptotal_n,
           COUNT(*) FILTER (WHERE status = 'success' AND created_at >= now() - ($2::text || ' days')::interval * 2 AND created_at < now() - ($2::text || ' days')::interval)::int AS psuccess_n,
           COUNT(DISTINCT user_id) FILTER (WHERE status='success' AND created_at >= now() - ($2::text || ' days')::interval)::int AS payers,
           COALESCE(AVG(amount_micro) FILTER (WHERE status='success' AND created_at >= now() - ($2::text || ' days')::interval), 0)::bigint::text AS avg_ticket,
           COALESCE(SUM(amount_micro) FILTER (WHERE created_at >= now() - ($2::text || ' days')::interval), 0)::text AS received
         FROM transactions WHERE merchant_id = $1`,
        [mid, D],
      ),
      db.query<{ day: string; volume: string; n: number; held: number; held_vol: string }>(
        `SELECT to_char(d, 'YYYY-MM-DD') AS day,
                COALESCE(SUM(t.amount_micro) FILTER (WHERE t.status='success'), 0)::text AS volume,
                COUNT(t.id) FILTER (WHERE t.status='success')::int AS n,
                COUNT(t.id) FILTER (WHERE t.status <> 'success')::int AS held,
                COALESCE(SUM(t.amount_micro) FILTER (WHERE t.status <> 'success'), 0)::text AS held_vol
           FROM generate_series(date_trunc('day', now()) - ($2::text || ' days')::interval + interval '1 day',
                                date_trunc('day', now()), interval '1 day') d
           LEFT JOIN transactions t ON t.merchant_id = $1 AND t.created_at >= d AND t.created_at < d + interval '1 day'
          GROUP BY d ORDER BY d`,
        [mid, D],
      ),
      db.query<{ status: string; n: number; amount: string }>(
        `SELECT CASE WHEN callback_status='failed' THEN 'failed' ELSE status END AS status, COUNT(*)::int n,
                COALESCE(SUM(amount_micro), 0)::text amount
           FROM transactions WHERE merchant_id = $1 AND created_at >= now() - ($2::text || ' days')::interval GROUP BY 1`,
        [mid, D],
      ),
      db.query<{ status: string; n: number; amount: string }>(
        `SELECT status, COUNT(*)::int n, COALESCE(SUM(amount_micro),0)::text amount FROM transactions
          WHERE merchant_id = $1 AND status IN ('pending','unidentified','blocked','below_minimum') GROUP BY status`,
        [mid],
      ),
      db.query<TxnRow>(`SELECT * FROM transactions WHERE merchant_id = $1 ORDER BY created_at DESC LIMIT 10`, [mid]),
      db.query<{ user_id: string; volume: string; n: number }>(
        `SELECT user_id, SUM(amount_micro)::text volume, COUNT(*)::int n FROM transactions
          WHERE merchant_id = $1 AND status = 'success' AND created_at >= now() - ($2::text || ' days')::interval
          GROUP BY user_id ORDER BY SUM(amount_micro) DESC LIMIT 6`,
        [mid, D],
      ),
      getMerchant(db, mid),
      db.query<{ n: number; users: number }>(
        `SELECT COUNT(*)::int n, COUNT(DISTINCT user_id)::int users FROM user_wallets WHERE merchant_id = $1 AND removed_at IS NULL`,
        [mid],
      ),
      db.query<{ value: string }>(`SELECT value FROM kv WHERE key = 'watcher.last_run'`),
    ]);
    const k = kpi.rows[0];
    const n = (x: unknown) => Number(x);
    const delta = (cur: number, prev: number) => (prev > 0 ? Math.round(((cur - prev) / prev) * 1000) / 10 : null);
    const rate = (s: number, t: number) => (t ? Math.round((s / t) * 1000) / 10 : null);
    const sr = rate(n(k.success_n), n(k.total_n));
    const psr = rate(n(k.psuccess_n), n(k.ptotal_n));
    const openOf = (st: string) => {
      const r = open.rows.find((x) => x.status === st);
      return { count: r?.n ?? 0, amount: fromMicro(r?.amount ?? '0') };
    };
    const attention = { pending: openOf('pending'), unidentified: openOf('unidentified'), blocked: openOf('blocked'), below_minimum: openOf('below_minimum') };
    return {
      days,
      today: { volume: fromMicro(String(k.today_vol)), count: n(k.today_n), delta: delta(n(k.today_vol), n(k.yday_vol)) },
      month: { volume: fromMicro(String(k.month_vol)), count: n(k.month_n), delta: delta(n(k.month_vol), n(k.pmonth_vol)) },
      success_rate: sr,
      success_rate_delta: sr !== null && psr !== null ? Math.round((sr - psr) * 10) / 10 : null,
      payers: n(k.payers),
      avg_ticket: fromMicro(String(k.avg_ticket)),
      received: fromMicro(String(k.received)),
      success_count: n(k.success_n),
      total_count: n(k.total_n),
      attention,
      attention_amount: fromMicro(
        open.rows.filter((r) => r.status === 'pending' || r.status === 'unidentified').reduce((a, r) => a + BigInt(r.amount), 0n),
      ),
      receiving: { ...receivingView(merchant), auto_credit: merchant.auto_credit, wallets: wallets.rows[0].n, wallet_users: wallets.rows[0].users },
      network: { last_run: lastRun.rows[0]?.value ?? null },
      series: series.rows.map((r) => ({ day: r.day, volume: fromMicro(r.volume), count: r.n, held: r.held, held_volume: fromMicro(r.held_vol) })),
      status_mix: statusMix.rows.map((r) => ({ status: r.status, count: r.n, amount: fromMicro(r.amount) })),
      top_customers: top.rows.map((r) => ({ user_id: r.user_id, volume: fromMicro(r.volume), count: r.n })),
      recent: recent.rows.map(transactionView),
    };
  });

  // ---- preferences (configurable dashboard) ---------------------------------

  const WIDGETS = ['kpis', 'volume', 'attention', 'receiving', 'breakdown', 'recent', 'top_customers'] as const;
  const KPIS = ['today', 'month', 'success_rate', 'attention', 'payers', 'avg_ticket', 'received', 'wallets'] as const;
  const COLUMNS = ['received', 'user', 'amount', 'status', 'reason', 'tx_hash', 'from', 'matched_by', 'transaction_id', 'block', 'completed'] as const;
  const prefsSchema = z
    .object({
      overview: z
        .object({
          widgets: z.array(z.object({ id: z.enum(WIDGETS), visible: z.boolean() })).max(WIDGETS.length).optional(),
          kpis: z.array(z.enum(KPIS)).min(1).max(6).optional(),
          range: z.union([z.literal(7), z.literal(30), z.literal(90)]).optional(),
          metric: z.enum(['volume', 'count']).optional(),
        })
        .strict()
        .optional(),
      transactions: z
        .object({
          columns: z.array(z.enum(COLUMNS)).min(2).max(COLUMNS.length).optional(),
          density: z.enum(['compact', 'comfortable']).optional(),
          page_size: z.union([z.literal(10), z.literal(25), z.literal(50), z.literal(100)]).optional(),
        })
        .strict()
        .optional(),
      sidebar_collapsed: z.boolean().optional(),
    })
    .strict();

  app.get('/dash/api/preferences', async (req) => {
    const { rows } = await db.query<{ ui_prefs: unknown }>('SELECT ui_prefs FROM merchant_users WHERE id = $1', [U(req).id]);
    const parsed = prefsSchema.safeParse(rows[0]?.ui_prefs ?? {});
    return { prefs: parsed.success ? parsed.data : {}, options: { widgets: WIDGETS, kpis: KPIS, columns: COLUMNS } };
  });

  app.put('/dash/api/preferences', async (req) => {
    const prefs = prefsSchema.parse(req.body);
    await db.query('UPDATE merchant_users SET ui_prefs = $2 WHERE id = $1', [U(req).id, JSON.stringify(prefs)]);
    return { prefs };
  });

  // ---- transactions ---------------------------------------------------------

  const txFilter = z.object({
    status: STATUS_FILTER.optional(),
    q: z.string().trim().max(128).optional(),
    from: z.string().date().optional(),
    to: z.string().date().optional(),
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(200).default(25),
  });

  const buildTxWhere = (mid: string, q: z.infer<typeof txFilter>) => {
    const where = ['merchant_id = $1'];
    const args: unknown[] = [mid];
    if (q.status) {
      const s = statusSql(q.status, args.length + 1);
      args.push(s.arg);
      where.push(s.sql);
    }
    if (q.q) {
      const i = args.push(q.q);
      where.push(`(id = $${i} OR tx_hash = $${i} OR user_id = $${i} OR address = $${i} OR from_address = $${i})`);
    }
    if (q.from) where.push(`created_at >= $${args.push(q.from)}::date`);
    if (q.to) where.push(`created_at < $${args.push(q.to)}::date + interval '1 day'`);
    return { where: where.join(' AND '), args };
  };

  app.get('/dash/api/transactions', async (req) => {
    const q = txFilter.parse(req.query);
    const { where, args } = buildTxWhere(M(req), q);
    const total = await db.query<{ n: number }>(`SELECT COUNT(*)::int n FROM transactions WHERE ${where}`, args);
    const { rows } = await db.query<TxnRow>(
      `SELECT * FROM transactions WHERE ${where} ORDER BY created_at DESC, id
        LIMIT $${args.length + 1} OFFSET $${args.length + 2}`,
      [...args, q.limit, (q.page - 1) * q.limit],
    );
    return { data: rows.map(transactionView), total: total.rows[0].n, page: q.page, limit: q.limit };
  });

  app.get('/dash/api/transactions.csv', async (req, reply) => {
    const q = txFilter.parse(req.query);
    const { where, args } = buildTxWhere(M(req), q);
    const { rows } = await db.query<TxnRow>(`SELECT * FROM transactions WHERE ${where} ORDER BY created_at DESC LIMIT 50000`, args);
    const cols = ['transaction_id', 'merchant_id', 'user_id', 'status', 'reason', 'amount', 'currency', 'tx_hash', 'from_address', 'to_address', 'received_at', 'completed_at'] as const;
    const esc = (v: unknown) => {
      const s = v === null || v === undefined ? '' : String(v);
      const safe = /^[=+\-@]/.test(s) ? `'${s}` : s; // no spreadsheet formulas
      return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
    };
    const lines = [cols.join(',')].concat(
      rows.map((r) => {
        const v = transactionView(r) as Record<string, unknown>;
        return cols.map((c) => esc(v[c])).join(',');
      }),
    );
    return reply
      .header('content-type', 'text/csv; charset=utf-8')
      .header('content-disposition', `attachment; filename="net-crypto-transactions-${new Date().toISOString().slice(0, 10)}.csv"`)
      .send(lines.join('\n'));
  });

  app.get('/dash/api/transactions/:id', async (req) => {
    const { id } = z.object({ id: z.string().regex(TXN_ID_RE) }).parse(req.params);
    const { rows } = await db.query<TxnRow>('SELECT * FROM transactions WHERE id = $1 AND merchant_id = $2', [id, M(req)]);
    const t = rows[0];
    if (!t) throw new HttpError(404, 'transaction not found');
    const [hooks, claims, owner] = await Promise.all([
      db.query(
        `SELECT id, status, attempts, last_status_code, last_error, next_attempt_at, delivered_at, created_at, payload
           FROM webhook_events WHERE transaction_id = $1 ORDER BY created_at DESC`,
        [id],
      ),
      db.query(`SELECT user_id, result, reason, created_at FROM claims WHERE merchant_id = $1 AND tx_hash = $2 ORDER BY created_at DESC LIMIT 20`, [
        M(req), t.tx_hash,
      ]),
      db.query<{ user_id: string; created_at: Date }>(
        `SELECT user_id, created_at FROM user_wallets WHERE merchant_id = $1 AND address = $2 AND removed_at IS NULL`,
        [M(req), t.from_address],
      ),
    ]);
    return {
      ...transactionView(t),
      note: t.note,
      credit_source: t.credit_source,
      callback_status: t.callback_status,
      sender_registered_to: owner.rows[0] ? { user_id: owner.rows[0].user_id, since: owner.rows[0].created_at } : null,
      actions: {
        release: (t.status === 'blocked' || t.status === 'below_minimum') && !String(t.reason ?? '').startsWith('aml:'),
        credit: t.status === 'pending',
        assign: t.status === 'unidentified',
      },
      callbacks: hooks.rows,
      claims: claims.rows,
    };
  });

  const act = (action: 'release' | 'credit' | 'assign') => async (req: FastifyRequest) => {
    const { id } = z.object({ id: z.string().regex(TXN_ID_RE) }).parse(req.params);
    const b = z
      .object({ reason: z.string().trim().min(3).max(500), totp: z.string().optional(), user_id: USER_ID.optional(), link_wallet: z.boolean().optional() })
      .parse(req.body);
    await requireTotp(req, b.totp, false);
    const r = await resolveTransaction(db, {
      action, transactionId: id, merchantId: M(req), actorType: 'merchant_user', actor: U(req).email,
      reason: b.reason, userId: b.user_id, linkWallet: b.link_wallet, ip: req.ip,
    });
    return { ...transactionView(r.txn), wallet_linked: r.walletLinked, wallet_note: r.walletNote ?? null };
  };
  app.post('/dash/api/transactions/:id/release', act('release'));
  app.post('/dash/api/transactions/:id/credit', act('credit'));
  app.post('/dash/api/transactions/:id/assign', act('assign'));

  app.post('/dash/api/transactions/:id/resend-callback', async (req) => {
    const { id } = z.object({ id: z.string().regex(TXN_ID_RE) }).parse(req.params);
    await resendCallback(db, id, M(req), U(req).email);
    return { ok: true };
  });

  // ---- customers ------------------------------------------------------------

  app.get('/dash/api/customers', async (req) => {
    const q = z.object({ q: z.string().trim().max(128).optional(), page: z.coerce.number().int().min(1).default(1) }).parse(req.query);
    const args: unknown[] = [M(req)];
    const filter = q.q ? `WHERE u.user_id ILIKE $${args.push('%' + q.q + '%')} OR u.user_id IN (SELECT user_id FROM user_wallets WHERE merchant_id = $1 AND address = $${args.push(q.q)})` : '';
    const { rows } = await db.query(
      `WITH u AS (
         SELECT user_id FROM user_wallets WHERE merchant_id = $1 AND removed_at IS NULL
         UNION SELECT user_id FROM transactions WHERE merchant_id = $1 AND user_id IS NOT NULL)
       SELECT u.user_id,
              (SELECT COUNT(*)::int FROM user_wallets w WHERE w.merchant_id = $1 AND w.user_id = u.user_id AND w.removed_at IS NULL) AS wallets,
              COALESCE(SUM(t.amount_micro) FILTER (WHERE t.status='success'),0)::text AS volume,
              COUNT(t.id) FILTER (WHERE t.status='success')::int AS payments,
              COUNT(t.id) FILTER (WHERE t.status IN ('blocked','below_minimum','pending'))::int AS open,
              MAX(t.created_at) AS last_payment_at
         FROM u LEFT JOIN transactions t ON t.merchant_id = $1 AND t.user_id = u.user_id
        ${filter}
        GROUP BY u.user_id ORDER BY MAX(t.created_at) DESC NULLS LAST, u.user_id
        LIMIT 50 OFFSET $${args.push((q.page - 1) * 50)}`,
      args,
    );
    return { data: rows.map((r) => ({ ...r, volume: fromMicro(r.volume) })) };
  });

  app.get('/dash/api/customers/:user_id/wallets', async (req) => {
    const { user_id } = z.object({ user_id: USER_ID }).parse(req.params);
    const [active, history] = await Promise.all([
      listWallets(db, M(req), user_id),
      db.query(`SELECT address, label, source, created_at, removed_at FROM user_wallets WHERE merchant_id = $1 AND user_id = $2 AND removed_at IS NOT NULL ORDER BY removed_at DESC LIMIT 20`, [
        M(req), user_id,
      ]),
    ]);
    return { user_id, data: active.map(walletView), removed: history.rows };
  });

  app.post('/dash/api/customers/:user_id/wallets', async (req) => {
    const { user_id } = z.object({ user_id: USER_ID }).parse(req.params);
    const b = z.object({ address: z.string().trim().min(30).max(40), label: z.string().trim().max(60).optional(), totp: z.string().optional() }).parse(req.body);
    await requireTotp(req, b.totp, false);
    const r = await registerWallet(db, ctx.chain, {
      merchantId: M(req), userId: user_id, address: b.address, label: b.label, source: 'dashboard',
      exchanges: ctx.exchanges, actor: U(req).email, actorType: 'merchant_user',
    });
    return walletView(r.wallet);
  });

  app.delete('/dash/api/customers/:user_id/wallets/:address', async (req) => {
    const p = z.object({ user_id: USER_ID, address: z.string().min(30).max(40) }).parse(req.params);
    await removeWallet(db, { merchantId: M(req), userId: p.user_id, address: p.address, actor: U(req).email, actorType: 'merchant_user' });
    return { ok: true };
  });

  // ---- API keys -----------------------------------------------------------

  app.get('/dash/api/api-keys', async (req) => {
    const { rows } = await db.query(
      `SELECT id, name, prefix, last_used_at, revoked_at, created_at FROM api_keys WHERE merchant_id = $1 ORDER BY created_at DESC`,
      [M(req)],
    );
    return { data: rows };
  });

  app.post('/dash/api/api-keys', async (req) => {
    const b = z.object({ name: z.string().trim().min(2).max(60), totp: z.string().optional() }).parse(req.body);
    await requireTotp(req, b.totp, false);
    const active = await db.query<{ n: number }>(`SELECT COUNT(*)::int n FROM api_keys WHERE merchant_id = $1 AND revoked_at IS NULL`, [M(req)]);
    if (active.rows[0].n >= 10) throw new HttpError(409, 'Maximum 10 active keys — revoke one first');
    const k = newApiKey();
    const { rows } = await db.query(
      `INSERT INTO api_keys (merchant_id, name, prefix, key_hash, created_by) VALUES ($1,$2,$3,$4,$5) RETURNING id, name, prefix, created_at`,
      [M(req), b.name, k.prefix, k.hash, U(req).id],
    );
    await audit(db, { merchantId: M(req), actorType: 'merchant_user', actor: U(req).email, action: 'api_key.create', target: rows[0].id, ip: req.ip });
    return { ...rows[0], key: k.key };
  });

  app.delete('/dash/api/api-keys/:id', async (req) => {
    const { id } = z.object({ id: z.coerce.number().int() }).parse(req.params);
    const r = await db.query(`UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND merchant_id = $2 AND revoked_at IS NULL`, [id, M(req)]);
    if (!r.rowCount) throw new HttpError(404, 'key not found');
    await audit(db, { merchantId: M(req), actorType: 'merchant_user', actor: U(req).email, action: 'api_key.revoke', target: String(id), ip: req.ip });
    return { ok: true };
  });

  // ---- webhooks -----------------------------------------------------------

  app.get('/dash/api/webhook', async (req) => {
    const m = await getMerchant(db, M(req));
    const { rows } = await db.query(
      `SELECT e.id, e.transaction_id, e.status, e.attempts, e.last_status_code, e.last_error, e.created_at, e.delivered_at,
              e.payload->>'status' AS txn_status
         FROM webhook_events e WHERE e.merchant_id = $1 ORDER BY e.created_at DESC LIMIT 50`,
      [m.id],
    );
    return { url: m.webhook_url, secret_hint: `whsec_…${m.webhook_secret.slice(-4)}`, deliveries: rows };
  });

  app.put('/dash/api/webhook', async (req) => {
    const b = z.object({ url: z.string().trim().max(500).nullable() }).parse(req.body);
    if (b.url) {
      const problem = webhookUrlProblem(b.url, !cfg.COOKIE_SECURE);
      if (problem) throw new HttpError(400, problem);
    }
    await db.query('UPDATE merchants SET webhook_url = $2 WHERE id = $1', [M(req), b.url || null]);
    await audit(db, { merchantId: M(req), actorType: 'merchant_user', actor: U(req).email, action: 'webhook.update', details: { url: b.url }, ip: req.ip });
    return { ok: true };
  });

  app.post('/dash/api/webhook/reveal-secret', async (req) => {
    const b = z.object({ totp: z.string().optional() }).parse(req.body ?? {});
    await requireTotp(req, b.totp, false);
    const m = await getMerchant(db, M(req));
    await audit(db, { merchantId: m.id, actorType: 'merchant_user', actor: U(req).email, action: 'webhook.secret_revealed', ip: req.ip });
    return { secret: m.webhook_secret };
  });

  app.post('/dash/api/webhook/rotate-secret', async (req) => {
    const b = z.object({ totp: z.string().optional() }).parse(req.body ?? {});
    await requireTotp(req, b.totp, false);
    const secret = newWebhookSecret();
    await db.query('UPDATE merchants SET webhook_secret = $2 WHERE id = $1', [M(req), secret]);
    await audit(db, { merchantId: M(req), actorType: 'merchant_user', actor: U(req).email, action: 'webhook.secret_rotated', ip: req.ip });
    return { secret };
  });

  app.post('/dash/api/webhook/test', async (req) => {
    const m = await getMerchant(db, M(req));
    if (!m.webhook_url) throw new HttpError(400, 'Set a callback URL first');
    return sendTestWebhook(m.webhook_url, m.webhook_secret, m.id, 10_000, ctx.fetchImpl);
  });

  // ---- rules & limits -------------------------------------------------------

  app.get('/dash/api/rules', async (req) => getRules(db, M(req)));

  app.put('/dash/api/rules', async (req) => {
    const b = z
      .object({
        min_deposit: AMOUNT,
        max_per_transaction: AMOUNT.nullable(),
        auto_credit: z.boolean(),
        max_wallets_per_user: z.number().int().min(1).max(20),
        limits: z
          .array(
            z.object({
              scope: z.enum(SCOPES),
              period: z.enum(PERIODS),
              max_amount: AMOUNT.nullable(),
              max_count: z.number().int().positive().max(1_000_000).nullable(),
            }),
          )
          .max(6),
      })
      .parse(req.body);
    return setRules(db, M(req), b, toMicro(String(cfg.PLATFORM_MIN_DEPOSIT_USDT)), U(req).email, req.ip);
  });

  // ---- receiving wallet ---------------------------------------------------

  app.get('/dash/api/receiving', async (req) => {
    const m = await getMerchant(db, M(req));
    const history = await db.query(
      `SELECT r.address, r.active_from, r.active_to,
              (SELECT COUNT(*)::int FROM transactions t WHERE t.address = r.address) AS payments,
              (SELECT COALESCE(SUM(amount_micro),0)::text FROM transactions t WHERE t.address = r.address) AS received
         FROM receiving_addresses r WHERE r.merchant_id = $1 ORDER BY r.active_from DESC`,
      [m.id],
    );
    return {
      ...receivingView(m),
      delay_hours: cfg.WALLET_CHANGE_DELAY_HOURS,
      history: history.rows.map((h) => ({ ...h, received: fromMicro(h.received) })),
    };
  });

  app.get('/dash/api/receiving/qr.png', async (req, reply) => {
    const m = await getMerchant(db, M(req));
    if (!m.receiving_address) throw new HttpError(404, 'no receiving wallet');
    const png = await QRCode.toBuffer(m.receiving_address, { type: 'png', width: 280, margin: 2 });
    return reply.header('content-type', 'image/png').header('cache-control', 'no-store').send(png);
  });

  app.post('/dash/api/receiving', async (req) => {
    const b = z.object({ address: z.string().trim().min(30).max(40), totp: z.string().optional() }).parse(req.body);
    await requireTotp(req, b.totp, true);
    const r = await requestReceivingChange(db, {
      merchantId: M(req), address: b.address, delayHours: cfg.WALLET_CHANGE_DELAY_HOURS, actor: U(req).email, ip: req.ip,
    });
    return { ...r, ...receivingView(await getMerchant(db, M(req))) };
  });

  app.post('/dash/api/receiving/cancel', async (req) => {
    await cancelReceivingChange(db, M(req), U(req).email, req.ip);
    return receivingView(await getMerchant(db, M(req)));
  });

  // ---- security -------------------------------------------------------------

  app.post('/dash/api/2fa/setup', async (req) => {
    if (U(req).totp_enabled) throw new HttpError(409, '2FA is already on');
    const secret = newTotpSecret();
    await db.query('UPDATE merchant_users SET totp_secret = $2 WHERE id = $1', [U(req).id, secret]);
    const uri = totpUri(secret, U(req).email);
    return { secret, uri, qr: await QRCode.toDataURL(uri, { margin: 1, width: 220 }) };
  });

  app.post('/dash/api/2fa/enable', async (req) => {
    const b = z.object({ code: z.string() }).parse(req.body);
    const { rows } = await db.query<{ totp_secret: string | null; totp_enabled: boolean }>(
      'SELECT totp_secret, totp_enabled FROM merchant_users WHERE id = $1',
      [U(req).id],
    );
    if (rows[0].totp_enabled) throw new HttpError(409, '2FA is already on');
    if (!rows[0].totp_secret || !verifyTotp(rows[0].totp_secret, b.code)) throw new HttpError(400, 'That code is not right — check your phone clock');
    await db.query('UPDATE merchant_users SET totp_enabled = TRUE WHERE id = $1', [U(req).id]);
    await audit(db, { merchantId: M(req), actorType: 'merchant_user', actor: U(req).email, action: '2fa.enable', ip: req.ip });
    return { ok: true };
  });

  app.post('/dash/api/password', async (req) => {
    const b = z.object({ current: z.string().max(200), next: z.string().max(200) }).parse(req.body);
    const problem = passwordProblem(b.next);
    if (problem) throw new HttpError(400, problem);
    const { rows } = await db.query<{ password_hash: string }>('SELECT password_hash FROM merchant_users WHERE id = $1', [U(req).id]);
    if (!(await verifyPassword(b.current, rows[0].password_hash))) throw new HttpError(401, 'Current password is wrong');
    await db.query('UPDATE merchant_users SET password_hash = $2 WHERE id = $1', [U(req).id, await hashPassword(b.next)]);
    // Sign out other sessions
    const token = parseCookies(req.headers.cookie)[COOKIE];
    await db.query('DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2', [U(req).id, sha256hex(token ?? '')]);
    await audit(db, { merchantId: M(req), actorType: 'merchant_user', actor: U(req).email, action: 'password.change', ip: req.ip });
    return { ok: true };
  });

  app.get('/dash/api/audit', async (req) => {
    const { rows } = await db.query(
      `SELECT actor_type, actor, action, target, details, ip, created_at FROM audit_log WHERE merchant_id = $1 ORDER BY id DESC LIMIT 100`,
      [M(req)],
    );
    return { data: rows };
  });

}

// Used to keep login timing similar when the email doesn't exist.
const DUMMY_HASH = 'scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
