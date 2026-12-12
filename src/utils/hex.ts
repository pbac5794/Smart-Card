/**
 * Hex, byte-encoding, and cryptographic utility helpers for ISO/IEC 7816-4 APDUs.
 */

export function normalizeHex(hex: string): string {
  const cleaned = hex.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (cleaned.length % 2 !== 0) {
    throw new Error(`Invalid hex string length (odd number of nibbles): "${hex}"`);
  }
  return cleaned;
}

export function formatHex(hexOrBytes: string | Uint8Array): string {
  const hex =
    typeof hexOrBytes === 'string'
      ? normalizeHex(hexOrBytes)
      : bytesToHex(hexOrBytes);
  if (hex.length === 0) return '';
  return hex.match(/.{1,2}/g)?.join(' ') ?? '';
}

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const clean = normalizeHex(hex);
  const buffer = new ArrayBuffer(clean.length / 2);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0').toUpperCase();
  }
  return out;
}

export function asciiToHex(text: string): string {
  const encoder = new TextEncoder();
  return bytesToHex(encoder.encode(text));
}

export function hexToAscii(hex: string): string {
  const bytes = hexToBytes(hex);
  const decoder = new TextDecoder();
  return decoder.decode(bytes);
}

export function uint16ToBytesBE(val: number): Uint8Array<ArrayBuffer> {
  const clamped = val & 0xffff;
  const buffer = new ArrayBuffer(2);
  const view = new DataView(buffer);
  view.setUint16(0, clamped, false);
  return new Uint8Array(buffer);
}

export function bytesToUint16BE(bytes: Uint8Array): number {
  if (bytes.length < 2) {
    throw new Error('Expected at least 2 bytes for uint16');
  }
  return ((bytes[0] << 8) | bytes[1]) >>> 0;
}

export function uint64ToBytesBE(val: number | bigint): Uint8Array<ArrayBuffer> {
  const big = typeof val === 'bigint' ? val : BigInt(Math.max(0, Math.floor(val)));
  const buffer = new ArrayBuffer(8);
  const view = new DataView(buffer);
  view.setBigUint64(0, big, false);
  return new Uint8Array(buffer);
}

export function bytesToUint64BE(bytes: Uint8Array): number {
  if (bytes.length < 8) {
    throw new Error('Expected at least 8 bytes for uint64');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, 8);
  return Number(view.getBigUint64(0, false));
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(length);
  const out = new Uint8Array(buffer);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function randomHex(byteLength: number): string {
  return bytesToHex(randomBytes(byteLength));
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const buffer = new ArrayBuffer(total);
  const out = new Uint8Array(buffer);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export function shortenHex(hex: string, prefixChars = 14, suffixChars = 10): string {
  const clean = normalizeHex(hex);
  if (clean.length <= prefixChars + suffixChars + 3) {
    return formatHex(clean);
  }
  return `${formatHex(clean.slice(0, prefixChars))} ... ${formatHex(clean.slice(-suffixChars))}`;
}
