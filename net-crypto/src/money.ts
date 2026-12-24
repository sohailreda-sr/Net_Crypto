// USDT (TRC20) and TRX both use 6 decimals.
export const DECIMALS = 6;
const UNIT = 10n ** BigInt(DECIMALS);

/** "37.5" -> 37500000n. Rejects more than 6 decimals and negatives. */
export function toMicro(value: string | number): bigint {
  const s = typeof value === 'number' ? value.toFixed(DECIMALS) : value.trim();
  if (!/^\d+(\.\d+)?$/.test(s)) throw new Error(`invalid amount: ${value}`);
  const [whole, frac = ''] = s.split('.');
  if (frac.length > DECIMALS && /[1-9]/.test(frac.slice(DECIMALS))) {
    throw new Error(`too many decimals: ${value}`);
  }
  return BigInt(whole) * UNIT + BigInt((frac + '000000').slice(0, DECIMALS));
}

/** 37500000n -> "37.50" (at least 2 decimals, trailing zeros trimmed beyond that). */
export function fromMicro(micro: bigint | string | number): string {
  const v = BigInt(micro);
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / UNIT;
  let frac = (abs % UNIT).toString().padStart(DECIMALS, '0').replace(/0+$/, '');
  if (frac.length < 2) frac = frac.padEnd(2, '0');
  return `${neg ? '-' : ''}${whole}.${frac}`;
}
