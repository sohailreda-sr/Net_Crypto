import { randomBytes, randomInt } from 'node:crypto';

export function newId(prefix: 'txn' | 'evt'): string {
  return `${prefix}_${randomBytes(12).toString('hex')}`;
}

/** Merchant IDs look like 0xMR5887653 (0xMR + 7 digits). */
export function newMerchantId(): string {
  return `0xMR${randomInt(1_000_000, 10_000_000)}`;
}

export const MERCHANT_ID_RE = /^0xMR[0-9]{7}$/;
export const TXN_ID_RE = /^txn_[0-9a-f]{24}$/;
