import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58check, hex } from '@scure/base';
import { secp256k1 } from '@noble/curves/secp256k1.js';

const b58c = base58check(sha256);

/** 41-prefixed hex (lowercase) -> base58 T-address. */
export function hexToBase58(addrHex: string): string {
  const h = addrHex.toLowerCase().replace(/^0x/, '');
  if (!/^41[0-9a-f]{40}$/.test(h)) throw new Error(`invalid TRON hex address: ${addrHex}`);
  return b58c.encode(hex.decode(h));
}

/** base58 T-address -> 41-prefixed lowercase hex. Throws on bad checksum. */
export function base58ToHex(addr: string): string {
  const bytes = b58c.decode(addr);
  if (bytes.length !== 21 || bytes[0] !== 0x41) throw new Error(`invalid TRON address: ${addr}`);
  return hex.encode(bytes);
}

export function isValidAddress(addr: string): boolean {
  try {
    base58ToHex(addr);
    return true;
  } catch {
    return false;
  }
}

/** Uncompressed or compressed secp256k1 public key -> base58 TRON address. */
export function publicKeyToAddress(pub: Uint8Array): string {
  const point = secp256k1.Point.fromBytes(pub);
  const uncompressed = point.toBytes(false); // 65 bytes, 0x04 prefix
  const h = keccak_256(uncompressed.slice(1));
  const body = new Uint8Array(21);
  body[0] = 0x41;
  body.set(h.slice(-20), 1);
  return b58c.encode(body);
}

/** Left-pad a 41-hex address into a 32-byte ABI word (TRON encodes the 20-byte body). */
export function addressToAbiWord(addr: string): string {
  return base58ToHex(addr).slice(2).padStart(64, '0');
}

/** Decode a 32-byte topic/ABI word into a base58 address. */
export function abiWordToAddress(word: string): string {
  const w = word.toLowerCase().replace(/^0x/, '');
  return hexToBase58('41' + w.slice(-40));
}
