import { isValidAddress } from './tron/address.js';

export interface AmlResult {
  provider: string;
  decision: 'allow' | 'review';
  reason?: string;
}

/**
 * Screening hook, called for every deposit before it is credited.
 * 'review' holds the deposit (no credit, no callback) until an admin approves it.
 *
 * Built-in: a denylist (sanctioned / known-bad sender addresses). Plug a commercial
 * screening provider in by implementing AmlScreener and wiring it in createScreener().
 */
export interface AmlScreener {
  screen(input: { from: string; to: string; amountMicro: bigint; txId: string }): Promise<AmlResult>;
}

export class NoopScreener implements AmlScreener {
  async screen(): Promise<AmlResult> {
    return { provider: 'none', decision: 'allow' };
  }
}

export class DenylistScreener implements AmlScreener {
  private list: Set<string>;
  constructor(addresses: string[]) {
    const bad = addresses.filter((a) => !isValidAddress(a));
    if (bad.length) throw new Error(`AML_DENYLIST has invalid addresses: ${bad.join(', ')}`);
    this.list = new Set(addresses);
  }
  async screen({ from }: { from: string }): Promise<AmlResult> {
    return this.list.has(from)
      ? { provider: 'denylist', decision: 'review', reason: 'sender on denylist' }
      : { provider: 'denylist', decision: 'allow' };
  }
}

export function createScreener(mode: 'none' | 'denylist', denylist: string): AmlScreener {
  if (mode === 'none') return new NoopScreener();
  const list = denylist
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return new DenylistScreener(list);
}
