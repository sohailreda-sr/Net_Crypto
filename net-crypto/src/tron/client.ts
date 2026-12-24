export interface TxLog {
  address: string; // contract hex WITHOUT 41 prefix
  topics: string[];
  data?: string;
}

export interface TxInfo {
  id: string;
  blockNumber?: number;
  blockTimeStamp?: number;
  fee?: number;
  contract_address?: string;
  receipt?: { result?: string };
  log?: TxLog[];
  result?: string; // 'FAILED' on failure
  resMessage?: string;
}

export class TronHttpError extends Error {
  constructor(
    message: string,
    public status: number,
  ) {
    super(message);
  }
}

/** What the gateway needs from the chain. TronClient implements it; tests use a fake. */
export interface ChainReader {
  /** Solidified (irreversible) tx info, or null if unknown / not yet solidified. */
  getSolidTxInfo(txId: string): Promise<TxInfo | null>;
  /** Does the network know this tx at all (possibly unconfirmed)? */
  txExists(txId: string): Promise<boolean>;
  /** 'Contract' for smart contracts, 'Normal' for ordinary accounts, null if the account doesn't exist yet. */
  getAccountType(address: string): Promise<'Contract' | 'Normal' | 'AssetIssue' | null>;
  /** Confirmed incoming transfers of `contract` to `address` since `sinceMs` (TronGrid index), oldest first. */
  listIncomingTrc20(address: string, contract: string, sinceMs?: number): Promise<{ txId: string; timestamp: number }[]>;
}

/** Read-only client for TronGrid / TRON node HTTP APIs. */
export class TronClient implements ChainReader {
  constructor(
    private fullHost: string,
    private apiKey?: string,
    private fetchImpl: typeof fetch = fetch,
  ) {
    this.fullHost = fullHost.replace(/\/$/, '');
  }

  private async request<T>(method: 'GET' | 'POST', path: string, body?: unknown, attempt = 0): Promise<T> {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (this.apiKey) headers['TRON-PRO-API-KEY'] = this.apiKey;
    let res: Response;
    try {
      res = await this.fetchImpl(this.fullHost + path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(20_000),
      });
    } catch (e) {
      if (attempt < 3) {
        await sleep(backoff(attempt));
        return this.request(method, path, body, attempt + 1);
      }
      throw e;
    }
    if ((res.status === 429 || res.status >= 500) && attempt < 3) {
      await sleep(backoff(attempt));
      return this.request(method, path, body, attempt + 1);
    }
    const text = await res.text();
    if (!res.ok) throw new TronHttpError(`${method} ${path} -> ${res.status}: ${text.slice(0, 300)}`, res.status);
    return (text ? JSON.parse(text) : {}) as T;
  }

  async getSolidTxInfo(txId: string): Promise<TxInfo | null> {
    const r = await this.request<TxInfo>('POST', '/walletsolidity/gettransactioninfobyid', { value: txId });
    return r && r.id ? r : null;
  }

  async txExists(txId: string): Promise<boolean> {
    const r = await this.request<{ txID?: string }>('POST', '/wallet/gettransactionbyid', { value: txId });
    return Boolean(r && r.txID);
  }

  async getAccountType(address: string): Promise<'Contract' | 'Normal' | 'AssetIssue' | null> {
    const r = await this.request<{ address?: string; type?: string }>('POST', '/wallet/getaccount', { address, visible: true });
    if (!r || !r.address) return null;
    return (r.type as 'Contract' | 'AssetIssue') ?? 'Normal';
  }

  async listIncomingTrc20(address: string, contract: string, sinceMs?: number): Promise<{ txId: string; timestamp: number }[]> {
    const out: { txId: string; timestamp: number }[] = [];
    let fingerprint: string | undefined;
    for (let page = 0; page < 20; page++) {
      const q = new URLSearchParams({
        only_confirmed: 'true',
        only_to: 'true',
        contract_address: contract,
        limit: '200',
        order_by: 'block_timestamp,asc',
      });
      if (sinceMs) q.set('min_timestamp', String(sinceMs));
      if (fingerprint) q.set('fingerprint', fingerprint);
      const r = await this.request<{ data?: { transaction_id: string; block_timestamp: number }[]; meta?: { fingerprint?: string } }>(
        'GET',
        `/v1/accounts/${address}/transactions/trc20?${q}`,
      );
      for (const d of r.data ?? []) out.push({ txId: d.transaction_id, timestamp: d.block_timestamp });
      fingerprint = r.meta?.fingerprint;
      if (!fingerprint || !r.data?.length) break;
    }
    return out;
  }
}

function backoff(attempt: number): number {
  return Math.min(500 * 2 ** attempt, 8000) + Math.floor(Math.random() * 250);
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
