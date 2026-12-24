import { bytesToHex, concatBytes, formatHex, hexToBytes } from './hex';

export interface PivByteFieldRow {
  field: string;
  hexValue: string;
  meaning: string;
  highlight?: 'cmd' | 'tlv' | 'hash' | 'sig' | 'sw-ok' | 'sw-err';
}

function encodeDerInteger(bytes: Uint8Array): Uint8Array {
  // Strip leading zero bytes while keeping at least 1 byte
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0x00) {
    start++;
  }
  const trimmed = bytes.subarray(start);
  // Prepend 0x00 if MSB is set so DER integer stays non-negative
  const needsPad = (trimmed[0] & 0x80) !== 0;
  const contentLen = trimmed.length + (needsPad ? 1 : 0);
  const out = new Uint8Array(2 + contentLen);
  out[0] = 0x02;
  out[1] = contentLen;
  if (needsPad) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

function decodeDerIntegerTo32Bytes(
  der: Uint8Array,
  offset: number
): { value: Uint8Array; nextOffset: number } {
  if (offset + 2 > der.length || der[offset] !== 0x02) {
    throw new Error('Invalid ASN.1 DER integer tag');
  }
  const len = der[offset + 1];
  const start = offset + 2;
  const end = start + len;
  if (end > der.length || len === 0) {
    throw new Error('Invalid ASN.1 DER integer length');
  }
  let raw = der.subarray(start, end);
  // Strip leading sign-padding zero byte if present
  if (raw.length > 32 && raw[0] === 0x00) {
    raw = raw.subarray(raw.length - 32);
  }
  if (raw.length > 32) {
    throw new Error(`DER integer exceeds 32 bytes for P-256 (${raw.length})`);
  }
  const out = new Uint8Array(32);
  out.set(raw, 32 - raw.length);
  return { value: out, nextOffset: end };
}

/**
 * Converts a 64-byte IEEE P1363 ECDSA P-256 signature (r || s) into ASN.1 DER format:
 * 30 <L> 02 <Lr> <r> 02 <Ls> <s>
 */
export function p1363ToDer(rs64: Uint8Array): Uint8Array<ArrayBuffer> {
  if (rs64.length !== 64) {
    throw new Error(`Expected 64-byte P1363 ECDSA P-256 signature, got ${rs64.length}`);
  }
  const r = encodeDerInteger(rs64.subarray(0, 32));
  const s = encodeDerInteger(rs64.subarray(32, 64));
  const seqLen = r.length + s.length;
  const buffer = new ArrayBuffer(2 + seqLen);
  const out = new Uint8Array(buffer);
  out[0] = 0x30;
  out[1] = seqLen;
  out.set(r, 2);
  out.set(s, 2 + r.length);
  return out;
}

/**
 * Converts an ASN.1 DER ECDSA P-256 signature back into 64-byte IEEE P1363 (r || s)
 * for Web Crypto `crypto.subtle.verify`.
 */
export function derToP1363(der: Uint8Array): Uint8Array<ArrayBuffer> {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error('Invalid ASN.1 DER SEQUENCE tag');
  }
  const seqLen = der[1];
  if (2 + seqLen !== der.length) {
    throw new Error('Invalid ASN.1 DER SEQUENCE length');
  }
  const rDecoded = decodeDerIntegerTo32Bytes(der, 2);
  const sDecoded = decodeDerIntegerTo32Bytes(der, rDecoded.nextOffset);
  if (sDecoded.nextOffset !== der.length) {
    throw new Error('Trailing bytes after ASN.1 DER signature');
  }
  const buffer = new ArrayBuffer(64);
  const out = new Uint8Array(buffer);
  out.set(rDecoded.value, 0);
  out.set(sDecoded.value, 32);
  return out;
}

/**
 * Builds the exact NIST SP 800-73-5 / Slide 11 GENERAL AUTHENTICATE command:
 * 00 87 11 [9E|9A] 26 | 7C 24 82 00 81 20 || h (32B) | 00
 * Total length: 44 bytes.
 */
export function buildPivGeneralAuthCommand(
  keyRef: '9E' | '9A',
  hash32: Uint8Array
): string {
  if (hash32.length !== 32) {
    throw new Error(`Expected 32-byte SHA-256 hash, got ${hash32.length}`);
  }
  const p2 = keyRef === '9A' ? 0x9a : 0x9e;
  const header = new Uint8Array([
    0x00, 0x87, 0x11, p2, 0x26,
    0x7c, 0x24,
    0x82, 0x00,
    0x81, 0x20,
  ]);
  const le = new Uint8Array([0x00]);
  return formatHex(concatBytes(header, hash32, le));
}

/**
 * Wraps a DER signature into PIV Dynamic Authentication Template TLV:
 * 7C <L1> 82 <L2> <derSig>
 */
export function wrapPivGeneralAuthResponse(derSig: Uint8Array): string {
  const innerLen = derSig.length;
  const outerLen = 2 + innerLen;
  const prefix = new Uint8Array([0x7c, outerLen, 0x82, innerLen]);
  return formatHex(concatBytes(prefix, derSig));
}

/**
 * Extracts the ASN.1 DER signature bytes from PIV response body `7C L1 82 L2 <derSig>`.
 */
export function unwrapPivGeneralAuthResponse(
  respBody: Uint8Array
): Uint8Array<ArrayBuffer> {
  if (respBody.length < 6 || respBody[0] !== 0x7c || respBody[2] !== 0x82) {
    throw new Error('Invalid PIV 7C/82 Dynamic Authentication response template');
  }
  const outerLen = respBody[1];
  const innerLen = respBody[3];
  if (outerLen !== innerLen + 2 || respBody.length !== 4 + innerLen) {
    throw new Error('Mismatched TLV lengths in PIV GENERAL AUTHENTICATE response');
  }
  return new Uint8Array(respBody.subarray(4, 4 + innerLen));
}

/**
 * Extracts the 32-byte hash `h` from command `00 87 11 [9E|9A] 26 7C 24 82 00 81 20 <h:32B> 00`.
 */
export function parsePivGeneralAuthCommand(cmdBytes: Uint8Array): {
  keyRef: '9E' | '9A';
  hash32: Uint8Array<ArrayBuffer>;
} | null {
  if (
    cmdBytes.length !== 44 ||
    cmdBytes[0] !== 0x00 ||
    cmdBytes[1] !== 0x87 ||
    cmdBytes[2] !== 0x11 ||
    (cmdBytes[3] !== 0x9e && cmdBytes[3] !== 0x9a) ||
    cmdBytes[4] !== 0x26 ||
    cmdBytes[5] !== 0x7c ||
    cmdBytes[6] !== 0x24 ||
    cmdBytes[7] !== 0x82 ||
    cmdBytes[8] !== 0x00 ||
    cmdBytes[9] !== 0x81 ||
    cmdBytes[10] !== 0x20 ||
    cmdBytes[43] !== 0x00
  ) {
    return null;
  }
  return {
    keyRef: cmdBytes[3] === 0x9a ? '9A' : '9E',
    hash32: new Uint8Array(cmdBytes.subarray(11, 43)),
  };
}

/**
 * Builds the exact 9-row Khung 1 / Slide 11 byte-level breakdown table.
 */
export function explainPivGeneralAuthApdu(
  cmdHex: string,
  resHex: string
): PivByteFieldRow[] {
  const cmd = hexToBytes(cmdHex);
  const res = hexToBytes(resHex);
  const swHex = res.length >= 2 ? formatHex(res.slice(-2)) : '—';
  const swClean = swHex.replace(/\s+/g, '');
  const respBody = res.length > 2 ? res.subarray(0, res.length - 2) : new Uint8Array(0);
  const p2Byte = cmd.length >= 4 ? bytesToHex(cmd.subarray(3, 4)) : '9E';
  const p2Meaning =
    p2Byte === '9A'
      ? 'Chọn khóa xác thực chủ thẻ PIV Auth (9A — CẦN PIN)'
      : 'Chọn khóa xác thực thẻ CAK (9E — KHÔNG cần PIN)';
  const hashHex = cmd.length >= 43 ? formatHex(cmd.subarray(11, 43)) : '—';
  const tlvPrefix = cmd.length >= 11 ? formatHex(cmd.subarray(5, 11)) : '7C 24 82 00 81 20';

  const l1 = respBody.length >= 2 ? bytesToHex(respBody.subarray(1, 2)) : '—';
  const l2 = respBody.length >= 4 ? bytesToHex(respBody.subarray(3, 4)) : '—';
  const sigPreview =
    respBody.length > 4
      ? `7C ${l1} 82 ${l2} || ${formatHex(respBody.subarray(4))}`
      : respBody.length > 0
      ? formatHex(respBody)
      : '(Không có dữ liệu đáp ứng)';

  return [
    {
      field: 'CLA',
      hexValue: cmd.length >= 1 ? bytesToHex(cmd.subarray(0, 1)) : '00',
      meaning: 'Lớp lệnh cơ bản, không nối chuỗi, không secure messaging.',
      highlight: 'cmd',
    },
    {
      field: 'INS',
      hexValue: cmd.length >= 2 ? bytesToHex(cmd.subarray(1, 2)) : '87',
      meaning: 'GENERAL AUTHENTICATE (yêu cầu chip thực hiện phép ký).',
      highlight: 'cmd',
    },
    {
      field: 'P1',
      hexValue: cmd.length >= 3 ? bytesToHex(cmd.subarray(2, 3)) : '11',
      meaning: 'Thuật toán ECDSA trên đường cong NIST P-256.',
      highlight: 'cmd',
    },
    {
      field: 'P2',
      hexValue: p2Byte,
      meaning: p2Meaning,
      highlight: 'cmd',
    },
    {
      field: 'Lc',
      hexValue: cmd.length >= 5 ? bytesToHex(cmd.subarray(4, 5)) : '26',
      meaning: 'Độ dài dữ liệu lệnh = 0x26 (38 byte).',
      highlight: 'tlv',
    },
    {
      field: 'Dữ liệu lệnh',
      hexValue: `${tlvPrefix} || ${hashHex}`,
      meaning: 'TLV 7C (36B), nhãn 82 rỗng (yêu cầu đáp ứng), nhãn 81 chứa h = SHA-256(m) (32B).',
      highlight: 'hash',
    },
    {
      field: 'Le',
      hexValue: cmd.length >= 44 ? bytesToHex(cmd.subarray(43, 44)) : '00',
      meaning: 'Yêu cầu tối đa 256 byte dữ liệu đáp ứng (APDU ngắn).',
      highlight: 'cmd',
    },
    {
      field: 'Dữ liệu đáp ứng',
      hexValue: sigPreview,
      meaning:
        respBody.length > 4
          ? `Mẫu 7C/82 chứa chữ ký σ mã hóa ASN.1 DER (${respBody.length - 4} byte).`
          : 'Thẻ từ chối ký — không trả về chữ ký.',
      highlight: 'sig',
    },
    {
      field: 'SW1 SW2',
      hexValue: swHex,
      meaning:
        swClean === '9000'
          ? 'CHỈ báo lệnh đã chạy thành công trên chip — bên xác minh VẪN PHẢI tự kiểm tra chữ ký!'
          : swClean === '6982'
          ? 'Security status not satisfied (Khóa 9A chưa xác thực PIN hoặc cấm đọc Private Key).'
          : swClean === '6983'
          ? 'Authentication method blocked (Thẻ đã bị khóa PIN).'
          : `Mã trạng thái phản hồi từ thẻ (${swHex}).`,
      highlight: swClean === '9000' ? 'sw-ok' : 'sw-err',
    },
  ];
}
