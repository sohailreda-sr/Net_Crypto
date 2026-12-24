import { randomBytes } from 'node:crypto';
import { addressToAbiWord, base58ToHex } from '../src/tron/address.js';
import { TRANSFER_TOPIC } from '../src/tron/transfers.js';
import type { ChainReader, TxInfo } from '../src/tron/client.js';

/** In-memory TRON: payments are "solid" unless created with solid:false. */
export class FakeChain implements ChainReader {
  txs = new Map<string, { info: TxInfo; solid: boolean; to: string; token: string; ts: number }>();
  contracts = new Set<string>();
  calls = 0;
  private block = 68_000_000;

  constructor(public usdt: string) {}

  /** Send `amount` (micro) of `token` from → to. Returns the tx hash. */
  send(from: string, to: string, amount: bigint, opts: { token?: string; failed?: boolean; solid?: boolean; at?: number } = {}): string {
    const id = randomBytes(32).toString('hex');
    const token = opts.token ?? this.usdt;
    const ts = opts.at ?? Date.now();
    const info: TxInfo = {
      id,
      blockNumber: ++this.block,
      blockTimeStamp: ts,
      receipt: { result: opts.failed ? 'REVERT' : 'SUCCESS' },
      log: opts.failed
        ? []
        : [{ address: base58ToHex(token).slice(2), topics: [TRANSFER_TOPIC, addressToAbiWord(from), addressToAbiWord(to)], data: amount.toString(16).padStart(64, '0') }],
    };
    this.txs.set(id, { info, solid: opts.solid !== false, to, token, ts });
    return id;
  }

  solidify(id: string) {
    const t = this.txs.get(id);
    if (t) t.solid = true;
  }

  async getSolidTxInfo(txId: string) {
    this.calls++;
    const t = this.txs.get(txId);
    return t && t.solid ? t.info : null;
  }
  async txExists(txId: string) {
    return this.txs.has(txId);
  }
  async getAccountType(address: string) {
    return this.contracts.has(address) ? ('Contract' as const) : ('Normal' as const);
  }
  async listIncomingTrc20(address: string, contract: string, sinceMs?: number) {
    this.calls++;
    return [...this.txs.values()]
      .filter((t) => t.solid && t.to === address && t.token === contract && !(t.info.receipt?.result !== 'SUCCESS') && t.ts >= (sinceMs ?? 0))
      .sort((a, b) => a.ts - b.ts)
      .map((t) => ({ txId: t.info.id, timestamp: t.ts }));
  }
}
