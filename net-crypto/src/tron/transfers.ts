import { abiWordToAddress, base58ToHex, hexToBase58 } from './address.js';
import type { TxInfo } from './client.js';

/** keccak256("Transfer(address,address,uint256)") */
export const TRANSFER_TOPIC = 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

export interface Trc20Transfer {
  txId: string;
  logIndex: number;
  token: string; // base58 contract address
  from: string; // base58
  to: string; // base58
  amount: bigint; // token base units (micro-units for USDT)
  blockNumber: number;
  blockTime: Date;
}

/**
 * Extract successful TRC20 Transfer events from a solidified tx info.
 * Reads event logs (not calldata), so it also catches transfers made through other
 * contracts (exchanges, multisigs) and reflects the amount the token actually moved.
 * Pass `contract` to keep only one token; omit it to get every TRC20 transfer.
 */
export function extractTransfers(info: TxInfo, contract?: string): Trc20Transfer[] {
  if (!info?.id || !info.log?.length) return [];
  if (info.result === 'FAILED') return [];
  if (info.receipt?.result && info.receipt.result !== 'SUCCESS') return [];
  if (typeof info.blockNumber !== 'number' || typeof info.blockTimeStamp !== 'number') return [];

  const only = contract ? base58ToHex(contract).slice(2) : null; // logs use hex without 41
  const out: Trc20Transfer[] = [];
  info.log.forEach((log, logIndex) => {
    const addr = log.address?.toLowerCase();
    if (!addr || !/^[0-9a-f]{40}$/.test(addr)) return;
    if (only && addr !== only) return;
    // ERC721-style transfers have 4 topics; TRC20 has 3.
    if (log.topics?.length !== 3 || log.topics[0]?.toLowerCase() !== TRANSFER_TOPIC) return;
    const data = (log.data ?? '').replace(/^0x/, '');
    if (!/^[0-9a-fA-F]{64}$/.test(data)) return;
    const amount = BigInt('0x' + data);
    if (amount <= 0n) return;
    out.push({
      txId: info.id,
      logIndex,
      token: hexToBase58('41' + addr),
      from: abiWordToAddress(log.topics[1]),
      to: abiWordToAddress(log.topics[2]),
      amount,
      blockNumber: info.blockNumber!,
      blockTime: new Date(info.blockTimeStamp!),
    });
  });
  return out;
}
