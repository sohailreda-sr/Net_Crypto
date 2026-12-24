import { describe, expect, test } from 'vitest';
import { fromMicro, toMicro } from '../src/money.js';
import {
  abiWordToAddress,
  addressToAbiWord,
  base58ToHex,
  publicKeyToAddress,
  hexToBase58,
  isValidAddress,
} from '../src/tron/address.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hex } from '@scure/base';
import { extractTransfers, TRANSFER_TOPIC } from '../src/tron/transfers.js';
import { signWebhook, verifyWebhook, retryDelayMs } from '../src/webhooks.js';
import { totpNow, verifyTotp, hashPassword, verifyPassword, newApiKey, sha256hex } from '../src/auth/crypto.js';
import { webhookUrlProblem } from '../src/merchants.js';
import { newMerchantId, MERCHANT_ID_RE } from '../src/ids.js';
import { withTx } from '../src/db.js';

const USDT = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';

describe('money', () => {
  test('round trips', () => {
    expect(toMicro('10')).toBe(10_000_000n);
    expect(toMicro('37.5')).toBe(37_500_000n);
    expect(toMicro('0.000001')).toBe(1n);
    expect(fromMicro(37_500_000n)).toBe('37.50');
    expect(fromMicro(1n)).toBe('0.000001');
    expect(fromMicro('123456789')).toBe('123.456789');
    expect(() => toMicro('1.0000001')).toThrow();
    expect(() => toMicro('-1')).toThrow();
  });
});

describe('addresses', () => {
  test('USDT contract hex <-> base58', () => {
    expect(base58ToHex(USDT)).toBe('41a614f803b6fd780986a42c78ec9c7f77e6ded13c');
    expect(hexToBase58('41a614f803b6fd780986a42c78ec9c7f77e6ded13c')).toBe(USDT);
    expect(isValidAddress(USDT)).toBe(true);
    expect(isValidAddress(USDT.slice(0, -1) + 'u')).toBe(false);
  });

  test('ABI word encoding', () => {
    const w = addressToAbiWord(USDT);
    expect(w).toHaveLength(64);
    expect(abiWordToAddress(w)).toBe(USDT);
  });

  test('public key -> TRON address (known vector: private key 1)', () => {
    const pk = hex.decode('0000000000000000000000000000000000000000000000000000000000000001');
    expect(publicKeyToAddress(secp256k1.getPublicKey(pk, true))).toBe('TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC');
    expect(publicKeyToAddress(secp256k1.getPublicKey(pk, false))).toBe('TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC');
  });
});

describe('transfer extraction', () => {
  const to = 'TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC';
  const from = USDT; // any valid address
  const info = (over: object = {}) => ({
    id: 'aa'.repeat(32),
    blockNumber: 5,
    blockTimeStamp: 1_700_000_000_000,
    receipt: { result: 'SUCCESS' },
    log: [
      {
        address: base58ToHex(USDT).slice(2),
        topics: [TRANSFER_TOPIC, addressToAbiWord(from), addressToAbiWord(to)],
        data: (37_500_000n).toString(16).padStart(64, '0'),
      },
    ],
    ...over,
  });

  test('extracts a USDT transfer', () => {
    const t = extractTransfers(info(), USDT);
    expect(t).toHaveLength(1);
    expect(t[0]).toMatchObject({ to, from, token: USDT, amount: 37_500_000n, blockNumber: 5, logIndex: 0 });
  });

  test('ignores other tokens, failed txs and malformed logs', () => {
    const fake = info();
    fake.log[0].address = '11'.repeat(20);
    expect(extractTransfers(fake, USDT)).toHaveLength(0);
    // without a filter, other tokens are returned (recorded as 'error' by the gateway)
    expect(extractTransfers(fake)[0].token).toBe(hexToBase58('41' + '11'.repeat(20)));
    expect(extractTransfers(info({ receipt: { result: 'REVERT' } }), USDT)).toHaveLength(0);
    expect(extractTransfers(info({ result: 'FAILED' }), USDT)).toHaveLength(0);
    const bad = info();
    bad.log[0].topics = [TRANSFER_TOPIC];
    expect(extractTransfers(bad, USDT)).toHaveLength(0);
  });
});

describe('signatures', () => {
  test('webhook sign/verify', () => {
    const secret = 's'.repeat(40);
    const body = '{"a":1}';
    const ts = 1_700_000_000;
    const sig = signWebhook(secret, ts, body);
    expect(verifyWebhook(secret, String(ts), sig, body, 300, ts + 10)).toBe(true);
    expect(verifyWebhook(secret, String(ts), sig, body + ' ', 300, ts)).toBe(false);
    expect(verifyWebhook(secret, String(ts), sig, body, 300, ts + 1000)).toBe(false);
    expect(verifyWebhook('x'.repeat(40), String(ts), sig, body, 300, ts)).toBe(false);
  });

  test('retry backoff is capped', () => {
    expect(retryDelayMs(1)).toBe(10_000);
    expect(retryDelayMs(2)).toBe(20_000);
    expect(retryDelayMs(30)).toBe(3_600_000);
  });
});

describe('auth & ids', () => {
  test('TOTP matches RFC 6238 test vector', () => {
    // secret "12345678901234567890" (ASCII) in base32
    const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    expect(totpNow(secret, 59_000)).toBe('287082');
    expect(totpNow(secret, 1_111_111_109_000)).toBe('081804');
    expect(verifyTotp(secret, '287082', 59_000)).toBe(true);
    expect(verifyTotp(secret, '287082', 59_000 + 30_000)).toBe(true); // one step drift
    expect(verifyTotp(secret, '287082', 59_000 + 120_000)).toBe(false);
    expect(verifyTotp(secret, 'abc', 59_000)).toBe(false);
  });

  test('passwords hash and verify', async () => {
    const h = await hashPassword('Correct-Horse-9');
    expect(await verifyPassword('Correct-Horse-9', h)).toBe(true);
    expect(await verifyPassword('wrong', h)).toBe(false);
  });

  test('api keys are stored as hashes', () => {
    const k = newApiKey();
    expect(k.key.startsWith('nc_live_')).toBe(true);
    expect(k.hash).toBe(sha256hex(k.key));
    expect(k.hash).not.toContain(k.key);
  });

  test('merchant ids look like 0xMR5887653', () => {
    for (let i = 0; i < 50; i++) expect(newMerchantId()).toMatch(MERCHANT_ID_RE);
    expect('0xMR5887653').toMatch(MERCHANT_ID_RE);
  });

  test('callback URLs must be public https', () => {
    expect(webhookUrlProblem('https://api.netwallet.co/cb', false)).toBeNull();
    expect(webhookUrlProblem('http://api.netwallet.co/cb', false)).toMatch(/https/);
    expect(webhookUrlProblem('https://localhost/cb', false)).toMatch(/public/);
    expect(webhookUrlProblem('https://10.0.0.5/cb', false)).toMatch(/Private/);
    expect(webhookUrlProblem('https://192.168.1.2/cb', false)).toMatch(/Private/);
    expect(webhookUrlProblem('https://signer:8090/v1/sweep', false)).toMatch(/public/);
    expect(webhookUrlProblem('https://user:pw@api.netwallet.co/cb', false)).toMatch(/Credentials/);
  });

  test('withTx retries a deadlock and then succeeds', async () => {
    let calls = 0;
    const client = { query: async () => ({ rows: [] }), release: () => {} };
    const fakeDb = { connect: async () => client } as never;
    const out = await withTx(fakeDb, async () => {
      calls++;
      if (calls < 3) throw Object.assign(new Error('deadlock detected'), { code: '40P01' });
      return 'ok';
    });
    expect(out).toBe('ok');
    expect(calls).toBe(3);
  });

  test('withTx does not retry ordinary errors', async () => {
    let calls = 0;
    const client = { query: async () => ({ rows: [] }), release: () => {} };
    const fakeDb = { connect: async () => client } as never;
    await expect(
      withTx(fakeDb, async () => {
        calls++;
        throw Object.assign(new Error('unique violation'), { code: '23505' });
      }),
    ).rejects.toThrow('unique violation');
    expect(calls).toBe(1);
  });
});
