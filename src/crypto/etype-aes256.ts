import { hmac } from '@noble/hashes/hmac.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { ctsCbcDecrypt, ctsCbcEncrypt } from './cts';
import { dk, usageConstant } from './simplified-profile';

const CONFOUNDER_SIZE = 16;
const HMAC_SIZE = 12;

export type ETypeCipherText = {
  body: Uint8Array;
  checksum: Uint8Array;
  raw: Uint8Array;
};

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let mismatch = 0;
  for (let i = 0; i < a.length; i += 1) {
    mismatch |= a[i] ^ b[i];
  }
  return mismatch === 0;
}

/**
 * RFC 3961 simplified-profile keyed checksum, truncated to HMAC-SHA1-96.
 * This is a full-byte comparison/derivation in ordinary JavaScript; it is not
 * a platform constant-time or zeroization guarantee.
 */
export async function keyedChecksumSha196(baseKey: Uint8Array, usage: number, data: Uint8Array): Promise<Uint8Array> {
  const { ki } = await deriveKeKi(baseKey, usage);
  return hmac(sha1, ki, data).slice(0, HMAC_SIZE);
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export async function deriveKeKi(baseKey: Uint8Array, usage: number): Promise<{ ke: Uint8Array; ki: Uint8Array }> {
  const ke = await dk(baseKey, usageConstant(usage, 0xaa));
  const ki = await dk(baseKey, usageConstant(usage, 0x55));
  return { ke, ki };
}

export async function encryptAes256CtsHmacSha196(baseKey: Uint8Array, usage: number, plaintext: Uint8Array): Promise<ETypeCipherText> {
  const { ke, ki } = await deriveKeKi(baseKey, usage);
  const confounder = randomBytes(CONFOUNDER_SIZE);
  const clear = concat(confounder, plaintext);
  const body = await ctsCbcEncrypt(ke, clear);
  const checksum = hmac(sha1, ki, clear).slice(0, HMAC_SIZE);
  return { body, checksum, raw: concat(body, checksum) };
}

export async function decryptAes256CtsHmacSha196(baseKey: Uint8Array, usage: number, ciphertext: Uint8Array): Promise<Uint8Array> {
  // Minimum valid ciphertext is a confounder-only message: one 16-byte CTS
  // block plus the 12-byte tag. Anything shorter cannot be a real ciphertext.
  if (ciphertext.length < HMAC_SIZE + CONFOUNDER_SIZE) {
    throw new Error('ciphertext too short');
  }
  const body = ciphertext.slice(0, ciphertext.length - HMAC_SIZE);
  const sentMac = ciphertext.slice(ciphertext.length - HMAC_SIZE);
  const { ke, ki } = await deriveKeKi(baseKey, usage);
  const clear = await ctsCbcDecrypt(ke, body);
  const localMac = hmac(sha1, ki, clear).slice(0, HMAC_SIZE);
  if (!bytesEqual(sentMac, localMac)) {
    throw new Error('HMAC verification failed');
  }
  return clear.slice(CONFOUNDER_SIZE);
}
