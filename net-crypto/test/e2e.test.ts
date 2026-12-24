import { afterAll, beforeAll, describe, expect, test } from 'vitest';
import pg from 'pg';
import { randomBytes } from 'node:crypto';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { createPool, migrate, type Db } from '../src/db.js';
import { buildApi } from '../src/api/server.js';
import { watchOnce } from '../src/workers/watcher.js';
import { dispatchOnce } from '../src/workers/dispatcher.js';
import { createScreener } from '../src/aml.js';
import { verifyWebhook } from '../src/webhooks.js';
import { totpNow, hashPassword } from '../src/auth/crypto.js';
import { promoteReceiving } from '../src/merchants.js';
import { publicKeyToAddress } from '../src/tron/address.js';
import { logger } from '../src/logger.js';
import { FakeChain } from './fake-chain.js';
import type { ApiConfig } from '../src/config.js';

const BASE_URL = process.env.TEST_DATABASE_URL ?? 'postgres://postgres@localhost:55432/postgres?host=/tmp/pg';
const DB_NAME = `nc_test_${Date.now()}`;
const USDT = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
const FAKE_TOKEN = 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7';
const ADMIN = 'b'.repeat(40);
const addr = () => publicKeyToAddress(secp256k1.getPublicKey(randomBytes(32), true));
const M = (usdt: number) => BigInt(Math.round(usdt * 1e6));

const RECEIVING = addr(); // merchant's own wallet
const NEW_RECEIVING = addr();
const W1 = addr(); // u1's personal wallet
const W2 = addr(); // u2's
const STRANGER = addr(); // unregistered sender
const LATE = addr(); // registered only after paying
const BAD = addr(); // AML denylisted
const EXCHANGE = addr();
const CONTRACT = addr();

const log = logger.child({ test: true });
log.level = 'silent';
let admin: pg.Client;
let db: Db;
let api: FastifyInstance;
let chain: FakeChain;
let merchantId = '';
let cookie = '';
let apiKey = '';
let totpSecret = '';

const dash = (method: 'GET' | 'POST' | 'PUT' | 'DELETE', url: string, payload?: unknown) =>
  api.inject({ method, url: '/dash/api' + url, headers: { cookie, ...(method === 'GET' ? {} : { 'x-netcrypto-csrf': '1' }) }, payload: payload as object });
const v1 = (method: 'GET' | 'POST' | 'DELETE', url: string, payload?: unknown, key = apiKey) =>
  api.inject({ method, url, headers: { authorization: `Bearer ${key}` }, payload: payload as object });
const ops = (method: 'GET' | 'POST', url: string, payload?: unknown) =>
  api.inject({ method, url: '/ops/api' + url, headers: { authorization: `Bearer ${ADMIN}` }, payload: payload as object });
const json = (r: LightMyRequestResponse) => r.json();
const code = () => totpNow(totpSecret);
const claim = async (user_id: string, tx_hash: string) => json(await v1('POST', '/v1/claims', { user_id, tx_hash }));
const watch = () => watchOnce({ db, chain, usdtContract: USDT, screener: createScreener('denylist', BAD), log, retiredDays: 30 });
const txn = async (hash: string) => (await db.query(`SELECT * FROM transactions WHERE tx_hash = $1`, [hash])).rows[0];
const later = () => new Promise((r) => setTimeout(r, 15));

beforeAll(async () => {
  admin = new pg.Client({ connectionString: BASE_URL });
  await admin.connect();
  await admin.query(`CREATE DATABASE ${DB_NAME}`);
  const url = new URL(BASE_URL);
  url.pathname = '/' + DB_NAME;
  db = createPool(url.toString());
  await migrate(db);
  chain = new FakeChain(USDT);
  chain.contracts.add(CONTRACT);
  const cfg = {
    NODE_ENV: 'test', LOG_LEVEL: 'silent', DATABASE_URL: url.toString(), PORT: 0, HOST: '127.0.0.1',
    TRON_FULL_HOST: 'https://api.trongrid.io', USDT_CONTRACT: USDT, AML_MODE: 'denylist', AML_DENYLIST: BAD,
    ADMIN_TOKEN: ADMIN, PLATFORM_MIN_DEPOSIT_USDT: 10, EXCHANGE_ADDRESSES: EXCHANGE, COOKIE_SECURE: false,
    SESSION_TTL_HOURS: 12, WALLET_CHANGE_DELAY_HOURS: 24, CLAIMS_PER_USER_PER_HOUR: 20,
  } as ApiConfig;
  api = await buildApi(cfg, db, { chain, fetchImpl: async () => new Response('ok', { status: 200 }) });
});

afterAll(async () => {
  await api?.close();
  await db?.end();
  await admin?.query(`DROP DATABASE IF EXISTS ${DB_NAME} WITH (FORCE)`);
  await admin?.end();
});

// ============================================================================

describe('onboarding', () => {
  test('ops creates merchant; owner signs in, turns on 2FA, creates an API key', async () => {
    const r = json(await ops('POST', '/merchants', { name: 'NetWallet', owner_email: 'owner@netwallet.co', actor: 'ops-1' }));
    expect(r.merchant_id).toMatch(/^0xMR\d{7}$/);
    merchantId = r.merchant_id;
    await db.query('UPDATE merchant_users SET password_hash = $1', [await hashPassword('Str0ng-Password!')]);
    const login = async (totp?: string) =>
      api.inject({ method: 'POST', url: '/dash/api/login', headers: { 'x-netcrypto-csrf': '1' }, payload: { email: 'owner@netwallet.co', password: 'Str0ng-Password!', totp } });
    cookie = String((await login()).headers['set-cookie']).split(';')[0];
    totpSecret = json(await dash('POST', '/2fa/setup')).secret;
    expect((await dash('POST', '/2fa/enable', { code: code() })).statusCode).toBe(200);
    expect(json(await login()).totp_required).toBe(true);
    cookie = String((await login(code())).headers['set-cookie']).split(';')[0];
    apiKey = json(await dash('POST', '/api-keys', { name: 'Backend', totp: code() })).key;
    expect(apiKey).toMatch(/^nc_live_/);
    expect((await dash('PUT', '/webhook', { url: 'https://hooks.netwallet.co/nc' })).statusCode).toBe(200);
  });

  test('deposit address needs a receiving wallet; first one applies at once (2FA)', async () => {
    expect(json(await v1('GET', '/v1/deposit-address')).code).toBe('no_receiving_wallet');
    const r = json(await dash('POST', '/receiving', { address: RECEIVING, totp: code() }));
    expect(r).toMatchObject({ immediate: true, address: RECEIVING });
    const d = json(await v1('GET', '/v1/deposit-address'));
    expect(d).toMatchObject({ merchant_id: merchantId, address: RECEIVING, currency: 'USDT', network: 'TRC20', min_deposit: '10.00' });
    expect(d.message).toContain('paste the transaction ID');
    const qr = await v1('GET', '/v1/deposit-address/qr.png');
    expect(qr.headers['content-type']).toBe('image/png');
  });
});

describe('wallet registry', () => {
  test('register, idempotent, one owner, rules', async () => {
    const a = await v1('POST', '/v1/users/u1/wallets', { address: W1, label: 'TronLink' });
    expect(a.statusCode).toBe(201);
    expect((await v1('POST', '/v1/users/u1/wallets', { address: W1 })).statusCode).toBe(200);
    const taken = await v1('POST', '/v1/users/u2/wallets', { address: W1 });
    expect(taken.statusCode).toBe(409);
    expect(json(taken).code).toBe('wallet_taken');
    expect((await db.query('SELECT COUNT(*)::int n FROM wallet_conflicts')).rows[0].n).toBe(1);
    expect(json(await v1('POST', '/v1/users/u2/wallets', { address: EXCHANGE })).code).toBe('exchange_wallet');
    expect(json(await v1('POST', '/v1/users/u2/wallets', { address: CONTRACT })).code).toBe('contract_address');
    expect(json(await v1('POST', '/v1/users/u2/wallets', { address: RECEIVING })).code).toBe('receiving_address');
    expect(json(await v1('POST', '/v1/users/u2/wallets', { address: 'Tnotreal' })).error).toBeTruthy();
    expect((await v1('POST', '/v1/users/u2/wallets', { address: W2 })).statusCode).toBe(201);
    expect((await v1('POST', '/v1/users/u4/wallets', { address: BAD })).statusCode).toBe(201);
  });

  test('max wallets per user', async () => {
    const rules = json(await dash('GET', '/rules'));
    expect(json(await dash('PUT', '/rules', { ...rules, max_wallets_per_user: 2 })).max_wallets_per_user).toBe(2);
    expect((await v1('POST', '/v1/users/u9/wallets', { address: addr() })).statusCode).toBe(201);
    expect((await v1('POST', '/v1/users/u9/wallets', { address: addr() })).statusCode).toBe(201);
    expect(json(await v1('POST', '/v1/users/u9/wallets', { address: addr() })).code).toBe('too_many_wallets');
    const list = json(await v1('GET', '/v1/users/u9/wallets')).data;
    expect((await v1('DELETE', `/v1/users/u9/wallets/${list[0].address}`)).statusCode).toBe(200);
    expect((await v1('POST', '/v1/users/u9/wallets', { address: addr() })).statusCode).toBe(201);
  });
});

describe('payments & claims (credit after TxID)', () => {
  let h1 = '';

  test('payment from a registered wallet waits for the TxID (pending), then the claim credits it', async () => {
    await later();
    h1 = chain.send(W1, RECEIVING, M(50));
    expect((await watch()).found).toBe(1);
    expect((await txn(h1)).status).toBe('pending');
    const c = await claim('u1', h1);
    expect(c.result).toBe('processed');
    expect(c.transaction).toMatchObject({ status: 'success', user_id: 'u1', amount: '50.00', matched_by: 'claim', from_address: W1 });
  });

  test('claiming twice is idempotent; another user cannot take it', async () => {
    expect((await claim('u1', h1)).result).toBe('processed');
    const other = await claim('u2', h1);
    expect(other).toMatchObject({ result: 'rejected', reason: 'belongs_to_another_user', transaction: null });
    const cbs = await db.query(`SELECT COUNT(*)::int n FROM webhook_events WHERE transaction_id = (SELECT id FROM transactions WHERE tx_hash = $1)`, [h1]);
    expect(cbs.rows[0].n).toBe(1);
  });

  test('claim works even before the watcher has seen the payment', async () => {
    const h = chain.send(W2, RECEIVING, M(15));
    const c = await claim('u2', h);
    expect(c).toMatchObject({ result: 'processed', transaction: { status: 'success', user_id: 'u2' } });
  });

  test('unregistered sender → unidentified; claim goes to review; merchant assigns and links the wallet', async () => {
    const h = chain.send(STRANGER, RECEIVING, M(30));
    await watch();
    expect((await txn(h)).status).toBe('unidentified');
    const c = await claim('u5', h);
    expect(c).toMatchObject({ result: 'under_review', reason: 'sender_not_registered' });
    const t = await txn(h);
    expect(t.claimed_by).toBe('u5');
    const r = await dash('POST', `/transactions/${t.id}/assign`, { user_id: 'u5', reason: 'verified by support', link_wallet: true, totp: code() });
    expect(r.statusCode).toBe(200);
    expect(json(r)).toMatchObject({ status: 'success', user_id: 'u5', wallet_linked: true });
    expect(json(await v1('GET', '/v1/users/u5/wallets')).data[0].address).toBe(STRANGER);
  });

  test('a wallet registered AFTER paying does not make the payment claimable (anti-theft)', async () => {
    const h = chain.send(LATE, RECEIVING, M(20));
    await later();
    expect((await v1('POST', '/v1/users/u6/wallets', { address: LATE })).statusCode).toBe(201);
    const c = await claim('u6', h);
    expect(c.result).toBe('under_review');
    expect((await txn(h)).status).toBe('unidentified');
    // ...but the next payment from that wallet is matched normally
    await later();
    const h2 = chain.send(LATE, RECEIVING, M(25));
    expect((await claim('u6', h2)).transaction.status).toBe('success');
  });

  test('on-chain checks: unconfirmed, unknown, failed, wrong token, wrong recipient, bad format', async () => {
    const unconfirmed = chain.send(W1, RECEIVING, M(11), { solid: false });
    expect((await claim('u1', unconfirmed)).result).toBe('not_confirmed');
    chain.solidify(unconfirmed);
    expect((await claim('u1', unconfirmed)).transaction.status).toBe('success');
    expect(await claim('u1', randomBytes(32).toString('hex'))).toMatchObject({ result: 'rejected', reason: 'not_found' });
    expect(await claim('u1', chain.send(W1, RECEIVING, M(40), { failed: true }))).toMatchObject({ result: 'rejected', reason: 'failed_on_chain' });
    expect(await claim('u1', chain.send(W1, RECEIVING, M(40), { token: FAKE_TOKEN }))).toMatchObject({ result: 'rejected', reason: 'not_usdt' });
    expect(await claim('u1', chain.send(W1, addr(), M(40)))).toMatchObject({ result: 'rejected', reason: 'wrong_recipient' });
    expect((await v1('POST', '/v1/claims', { user_id: 'u1', tx_hash: 'x'.repeat(64) })).statusCode).toBe(400);
  });

  test('below minimum is not credited', async () => {
    const h = chain.send(W1, RECEIVING, M(5));
    await watch();
    expect((await txn(h)).status).toBe('below_minimum');
    expect((await claim('u1', h)).transaction.status).toBe('below_minimum');
  });

  test('concurrent claims of the same payment credit exactly once', async () => {
    const h = chain.send(W2, RECEIVING, M(18));
    await watch();
    const rs = await Promise.all(Array.from({ length: 6 }, () => claim('u2', h)));
    expect(rs.every((r) => r.result === 'processed' && r.transaction.status === 'success')).toBe(true);
    const n = await db.query(`SELECT COUNT(*)::int n FROM webhook_events WHERE payload->>'tx_hash' = $1`, [h]);
    expect(n.rows[0].n).toBe(1);
  });

  test('claims are rate-limited per user', async () => {
    for (let i = 0; i < 20; i++) await claim('spammer', randomBytes(32).toString('hex'));
    const r = await v1('POST', '/v1/claims', { user_id: 'spammer', tx_hash: randomBytes(32).toString('hex') });
    expect(r.statusCode).toBe(429);
  });
});

describe('limits, AML and auto-credit', () => {
  test('daily limit blocks; merchant releases', async () => {
    const rules = json(await dash('GET', '/rules'));
    await dash('PUT', '/rules', { ...rules, limits: [{ scope: 'customer', period: 'day', max_amount: '100', max_count: null }] });
    const h = chain.send(W1, RECEIVING, M(60)); // u1 already has 50 + 11 today
    const c = await claim('u1', h);
    expect(c.transaction).toMatchObject({ status: 'blocked', reason: 'limit:customer:day:amount' });
    const r = await dash('POST', `/transactions/${c.transaction.transaction_id}/release`, { reason: 'VIP', totp: code() });
    expect(json(r).status).toBe('success');
    await dash('PUT', '/rules', { ...rules, limits: [] });
  });

  test('AML hold: merchant cannot release, ops can', async () => {
    const c = await claim('u4', chain.send(BAD, RECEIVING, M(70)));
    expect(c.transaction).toMatchObject({ status: 'blocked', reason: 'aml:denylist' });
    expect((await dash('POST', `/transactions/${c.transaction.transaction_id}/release`, { reason: 'pls', totp: code() })).statusCode).toBe(403);
    expect((await ops('POST', `/transactions/${c.transaction.transaction_id}/release`, { reason: 'cleared', actor: 'ops-1' })).statusCode).toBe(200);
  });

  test('auto-credit: registered wallet payments are credited without a TxID', async () => {
    const rules = json(await dash('GET', '/rules'));
    await dash('PUT', '/rules', { ...rules, auto_credit: true });
    const h = chain.send(W2, RECEIVING, M(12));
    await watch();
    expect((await txn(h)).status).toBe('success');
    expect((await claim('u2', h)).result).toBe('processed');
    await dash('PUT', '/rules', { ...rules, auto_credit: false });
  });

  test('merchant can credit a pending payment without waiting for the TxID', async () => {
    const h = chain.send(W2, RECEIVING, M(16));
    await watch();
    const t = await txn(h);
    expect(t.status).toBe('pending');
    expect(json(await dash('POST', `/transactions/${t.id}/credit`, { reason: 'support confirmed', totp: code() })).status).toBe('success');
  });
});

describe('callbacks', () => {
  test('signed; carry merchant_id, transaction_id, from_address; none for pending/unidentified', async () => {
    const got: { body: string; headers: Record<string, string> }[] = [];
    const ok: typeof fetch = async (_u, init) => {
      got.push({ body: String(init?.body), headers: init?.headers as Record<string, string> });
      return new Response('ok');
    };
    while ((await dispatchOnce({ db, maxAttempts: 3, timeoutMs: 1000, log, fetchImpl: ok })).delivered) {}
    const secret = (await db.query('SELECT webhook_secret FROM merchants')).rows[0].webhook_secret;
    const payloads = got.map((g) => {
      expect(verifyWebhook(secret, g.headers['x-netcrypto-timestamp'], g.headers['x-netcrypto-signature'], g.body)).toBe(true);
      return JSON.parse(g.body);
    });
    expect(payloads.length).toBeGreaterThan(5);
    expect(payloads.every((p) => p.merchant_id === merchantId && p.user_id && /^txn_/.test(p.transaction_id))).toBe(true);
    expect(payloads.some((p) => p.status === 'pending' || p.status === 'unidentified')).toBe(false);
    expect(Object.keys(payloads[0]).sort()).toEqual(
      ['amount', 'created_at', 'currency', 'event', 'from_address', 'merchant_id', 'network', 'reason', 'status', 'transaction_id', 'tx_hash', 'updated_at', 'user_id'].sort(),
    );
  });
});

describe('receiving wallet changes', () => {
  test('change waits 24h; cancellable; after it applies the old address is still watched', async () => {
    const r = json(await dash('POST', '/receiving', { address: NEW_RECEIVING, totp: code() }));
    expect(r).toMatchObject({ immediate: false, address: RECEIVING, pending: { address: NEW_RECEIVING } });
    expect(json(await v1('GET', '/v1/deposit-address')).address).toBe(RECEIVING);
    expect((await dash('POST', '/receiving/cancel')).statusCode).toBe(200);
    await dash('POST', '/receiving', { address: NEW_RECEIVING, totp: code() });
    await db.query(`UPDATE merchants SET receiving_pending_effective_at = now() - interval '1 second'`);
    await promoteReceiving(db);
    expect(json(await v1('GET', '/v1/deposit-address')).address).toBe(NEW_RECEIVING);
    const late = chain.send(W1, RECEIVING, M(13)); // someone pays the old address
    const fresh = chain.send(W1, NEW_RECEIVING, M(14));
    await watch();
    expect((await txn(late))?.status).toBe('pending');
    expect((await txn(fresh))?.status).toBe('pending');
    const hist = json(await dash('GET', '/receiving')).history;
    expect(hist.map((h: { address: string }) => h.address)).toEqual([NEW_RECEIVING, RECEIVING]);
  });
});

describe('dashboard & ops', () => {
  test('overview, customers + wallets, detail actions, CSV, prefs, audit', async () => {
    const o = json(await dash('GET', '/overview'));
    expect(o.series).toHaveLength(30);
    expect(o.attention.pending.count).toBeGreaterThan(0);
    expect(o.attention.unidentified.count).toBe(1);
    expect(o.receiving.address).toBe(NEW_RECEIVING);
    const c = json(await dash('GET', '/customers')).data;
    expect(c.find((x: { user_id: string }) => x.user_id === 'u1').wallets).toBe(1);
    expect((await dash('POST', '/customers/u7/wallets', { address: addr(), totp: code() })).statusCode).toBe(200);
    expect(json(await dash('GET', '/customers/u7/wallets')).data).toHaveLength(1);
    const pending = json(await dash('GET', '/transactions?status=pending')).data[0];
    const d = json(await dash('GET', `/transactions/${pending.transaction_id}`));
    expect(d.actions).toEqual({ release: false, credit: true, assign: false });
    expect(d.sender_registered_to.user_id).toBe('u1');
    const unid = json(await dash('GET', '/transactions?status=unidentified')).data[0];
    expect(json(await dash('GET', `/transactions/${unid.transaction_id}`)).claims[0]).toMatchObject({ user_id: 'u6', result: 'under_review' });
    expect((await dash('GET', '/transactions.csv')).body.split('\n')[0]).toContain('transaction_id');
    expect((await dash('PUT', '/preferences', { overview: { widgets: [{ id: 'attention', visible: true }], kpis: ['attention', 'wallets'] } })).statusCode).toBe(200);
    const actions = json(await dash('GET', '/audit')).data.map((x: { action: string }) => x.action);
    expect(actions).toEqual(expect.arrayContaining(['receiving.set', 'receiving.change_requested', 'transaction.assign', 'transaction.release', 'rules.update']));
  });

  test('ops overview, conflicts, claims log; suspended merchant locked out', async () => {
    const o = json(await ops('GET', '/overview'));
    expect(o.unidentified.count).toBe(1);
    expect(o.wallet_conflicts_7d).toBe(1);
    expect(json(await ops('GET', '/claims')).data.length).toBeGreaterThan(10);
    expect((await ops('POST', `/merchants/${merchantId}/status`, { status: 'suspended', actor: 'ops-1', reason: 'test' })).statusCode).toBe(200);
    expect((await v1('GET', '/v1/deposit-address')).statusCode).toBe(403);
    expect((await dash('GET', '/me')).statusCode).toBe(401);
  });
});
