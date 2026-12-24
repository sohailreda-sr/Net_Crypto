import Fastify, { type FastifyInstance } from 'fastify';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createRequire } from 'node:module';
import { z } from 'zod';
import type { Db } from '../db.js';
import type { ApiConfig } from '../config.js';
import { HttpError } from '../transactions.js';
import { registerMerchantApi } from './merchant-api.js';
import { registerDashboardApi } from './dashboard-api.js';
import { registerOpsApi } from './ops-api.js';
import { TronClient, type ChainReader } from '../tron/client.js';
import { createScreener, type AmlScreener } from '../aml.js';
import { parseExchangeList } from '../wallets.js';

declare module 'fastify' {
  interface FastifyRequest {
    merchantId?: string;
    apiKeyId?: string;
    dashUser?: { id: string; email: string; name: string | null; totp_enabled: boolean };
  }
}

export interface ApiContext {
  cfg: ApiConfig;
  db: Db;
  chain: ChainReader;
  screener: AmlScreener;
  exchanges: Set<string>;
  usdtContract: string;
  fetchImpl?: typeof fetch;
}

const UI_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'src', 'ui');

const CSP = [
  "default-src 'self'",
  "img-src 'self' data:",
  "style-src 'self' 'unsafe-inline'",
  "font-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join('; ');

export async function buildApi(
  cfg: ApiConfig,
  db: Db,
  opts: { chain?: ChainReader; fetchImpl?: typeof fetch } = {},
): Promise<FastifyInstance> {
  const app = Fastify({
    logger: { level: cfg.LOG_LEVEL, redact: ['req.headers.authorization', 'req.headers.cookie'] },
    trustProxy: true,
    bodyLimit: 64 * 1024,
  });
  const ctx: ApiContext = {
    cfg,
    db,
    chain: opts.chain ?? new TronClient(cfg.TRON_FULL_HOST, cfg.TRONGRID_API_KEY),
    screener: createScreener(cfg.AML_MODE, cfg.AML_DENYLIST),
    exchanges: parseExchangeList(cfg.EXCHANGE_ADDRESSES),
    usdtContract: cfg.USDT_CONTRACT,
    fetchImpl: opts.fetchImpl,
  };

  app.addHook('onSend', async (_req, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('referrer-policy', 'no-referrer');
    return payload;
  });

  app.get('/health', async () => {
    await db.query('SELECT 1');
    return { ok: true };
  });

  const page = (file: string) => async (_req: unknown, reply: import('fastify').FastifyReply) => {
    const html = await readFile(path.join(UI_DIR, file), 'utf8');
    return reply
      .header('content-type', 'text/html; charset=utf-8')
      .header('cache-control', 'no-store')
      .header('content-security-policy', CSP)
      .header('x-frame-options', 'DENY')
      .send(html);
  };
  // Self-hosted fonts (no third-party requests from the dashboard).
  const require = createRequire(import.meta.url);
  const FONTS: Record<string, string> = {
    'inter-400.woff2': '@fontsource/inter/files/inter-latin-400-normal.woff2',
    'inter-500.woff2': '@fontsource/inter/files/inter-latin-500-normal.woff2',
    'inter-600.woff2': '@fontsource/inter/files/inter-latin-600-normal.woff2',
    'jbmono-400.woff2': '@fontsource/jetbrains-mono/files/jetbrains-mono-latin-400-normal.woff2',
    'jbmono-500.woff2': '@fontsource/jetbrains-mono/files/jetbrains-mono-latin-500-normal.woff2',
  };
  const fontCache = new Map<string, Buffer>();
  app.get('/fonts/:file', async (req, reply) => {
    const file = (req.params as { file: string }).file;
    const mod = FONTS[file];
    if (!mod) return reply.code(404).send({ error: 'not found' });
    let buf = fontCache.get(file);
    if (!buf) {
      buf = await readFile(require.resolve(mod));
      fontCache.set(file, buf);
    }
    return reply.header('content-type', 'font/woff2').header('cache-control', 'public, max-age=31536000, immutable').send(buf);
  });

  app.get('/', page('dashboard.html'));
  app.get('/ops', page('ops.html'));

  await registerMerchantApi(app, ctx);
  await registerDashboardApi(app, ctx);
  await registerOpsApi(app, ctx);

  app.setErrorHandler((err: Error & { statusCode?: number }, req, reply) => {
    if (err instanceof z.ZodError) {
      const first = err.issues[0];
      return reply
        .code(400)
        .send({ error: first ? `${first.path.join('.') || 'input'}: ${first.message}` : 'invalid request', issues: err.issues });
    }
    if (err instanceof HttpError) return reply.code(err.statusCode).send({ error: err.message, ...(err.code ? { code: err.code } : {}) });
    if (err.statusCode && err.statusCode < 500) return reply.code(err.statusCode).send({ error: err.message });
    req.log.error({ err }, 'unhandled error');
    if (process.env.NC_DEBUG_ERRORS) console.error(err);
    return reply.code(500).send({ error: 'internal error' });
  });

  return app;
}
