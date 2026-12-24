import {
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  formatHex,
  hexToBytes,
  randomHex,
  uint16ToBytesBE,
} from '../utils/hex';
import {
  p1363ToDer,
  parsePivGeneralAuthCommand,
  wrapPivGeneralAuthResponse,
} from '../utils/der';
import type { ChipDebugSnapshot } from './types';

interface EepromMemory {
  privateKey: CryptoKey | null;
  publicKey: CryptoKey | null;
  publicKeyHex: string | null;
  authPrivateKey9A: CryptoKey | null;
  authPublicKey9A: CryptoKey | null;
  authPublicKey9AHex: string | null;
  uidHex: string;
  pin: string;
  puk: string;
  retryCounter: number;
  isBlocked: boolean;
  atc: number;
  antiTearingTrace: string[];
}

interface RamMemory {
  isPowered: boolean;
  isPinVerified: boolean;
  sessionKeyHex: string | null;
}

export interface SmartCardChipOptions {
  /**
   * Optional diagnostic hook fired immediately AFTER EEPROM retryCounter is decremented
   * and BEFORE PIN comparison happens (used to verify Anti-Tearing ordering in tests).
   */
  onBeforePinCompare?: (eepromRetryCounter: number) => void;
}

const DEFAULT_PIN = '1234';
const DEFAULT_PUK = '12345678';
const MAX_PIN_RETRIES = 3;
// Standard ATR-like header + "SMARTCARD\0"
const CARD_ATR_BYTES = hexToBytes('3B 89 80 01 53 4D 41 52 54 43 41 52 44 00');

/**
 * Isolated hardware Smart Card simulation.
 * All EEPROM and RAM states live in ECMAScript `#` private fields so no external code
 * (including CardTerminal) can ever inspect or extract `privateKey`.
 */
export class SmartCardChip {
  #isInserted = true;
  #onBeforePinCompare?: (eepromRetryCounter: number) => void;

  #eeprom: EepromMemory = {
    privateKey: null,
    publicKey: null,
    publicKeyHex: null,
    authPrivateKey9A: null,
    authPublicKey9A: null,
    authPublicKey9AHex: null,
    uidHex: '04A29B11C05580',
    pin: DEFAULT_PIN,
    puk: DEFAULT_PUK,
    retryCounter: MAX_PIN_RETRIES,
    isBlocked: false,
    atc: 0,
    antiTearingTrace: ['Thẻ mới xuất xưởng — chưa cá thể hóa khóa ECDSA P-256.'],
  };

  #ram: RamMemory = {
    isPowered: true,
    isPinVerified: false,
    sessionKeyHex: null,
  };

  constructor(options?: SmartCardChipOptions) {
    this.#onBeforePinCompare = options?.onBeforePinCompare;
  }

  get isInserted(): boolean {
    return this.#isInserted;
  }

  /**
   * Generates a real non-extractable ECDSA P-256 key pair inside the chip EEPROM.
   */
  async personalize(): Promise<void> {
    // Key 9E (PKI-CAK: Card Authentication Key — NO PIN required)
    const keyPair9E = await globalThis.crypto.subtle.generateKey(
      {
        name: 'ECDSA',
        namedCurve: 'P-256',
      },
      false, // privateKey is strictly non-extractable
      ['sign', 'verify']
    );
    // Key 9A (PKI-AUTH: PIV Authentication Key — REQUIRES PIN in RAM)
    const keyPair9A = await globalThis.crypto.subtle.generateKey(
      {
        name: 'ECDSA',
        namedCurve: 'P-256',
      },
      false, // privateKey is strictly non-extractable
      ['sign', 'verify']
    );

    const rawPub9E = await globalThis.crypto.subtle.exportKey('raw', keyPair9E.publicKey);
    const rawPub9A = await globalThis.crypto.subtle.exportKey('raw', keyPair9A.publicKey);
    const publicKeyHex = bytesToHex(new Uint8Array(rawPub9E));
    const authPublicKey9AHex = bytesToHex(new Uint8Array(rawPub9A));

    this.#eeprom = {
      privateKey: keyPair9E.privateKey,
      publicKey: keyPair9E.publicKey,
      publicKeyHex,
      authPrivateKey9A: keyPair9A.privateKey,
      authPublicKey9A: keyPair9A.publicKey,
      authPublicKey9AHex,
      uidHex: '04A29B11C05580',
      pin: DEFAULT_PIN,
      puk: DEFAULT_PUK,
      retryCounter: MAX_PIN_RETRIES,
      isBlocked: false,
      atc: 0,
      antiTearingTrace: [
        'Cá thể hóa hoàn tất: Đã sinh cặp khóa ECDSA P-256 9E (CAK) và 9A (PKI-AUTH) non-extractable.',
        'EEPROM khởi tạo: PIN="1234", PUK="12345678", Retry=3, ATC=0.',
      ],
    };

    this.#ram = {
      isPowered: this.#isInserted,
      isPinVerified: false,
      sessionKeyHex: this.#isInserted ? randomHex(16) : null,
    };
  }

  /**
   * Simulates physical insertion of the Smart Card into the reader (VCC powered on).
   * Volatile RAM starts fresh; persistent EEPROM remains unchanged.
   */
  insertCard(): void {
    this.#isInserted = true;
    this.#ram = {
      isPowered: true,
      isPinVerified: false,
      sessionKeyHex: null,
    };
  }

  /**
   * Simulates physical removal of the Smart Card (VCC cut).
   * Volatile RAM is completely wiped while EEPROM (including retryCounter, isBlocked, ATC) persists.
   */
  removeCard(): void {
    this.#isInserted = false;
    this.#ram = {
      isPowered: false,
      isPinVerified: false,
      sessionKeyHex: null,
    };
  }

  /**
   * Processes ISO/IEC 7816-4 hex APDU commands and returns hex response + SW1 SW2.
   */
  async transmitAPDU(hexCommand: string): Promise<string> {
    if (!this.#isInserted) {
      throw new Error('Không thể truyền APDU: Thẻ đã bị rút khỏi đầu đọc.');
    }

    const bytes = hexToBytes(hexCommand);
    if (bytes.length < 4) {
      return '6F 00';
    }

    const cla = bytes[0];
    const ins = bytes[1];
    const p1 = bytes[2];
    const p2 = bytes[3];

    // Support PC/SC contactless static UID read: FF CA 00 00 00
    if (cla === 0xff && ins === 0xca && p1 === 0x00 && p2 === 0x00) {
      return `${formatHex(this.#eeprom.uidHex)} 90 00`;
    }

    if (cla !== 0x00) {
      return '6E 00'; // CLA not supported
    }

    switch (ins) {
      case 0xa4:
        return this.#handleSelectAid(bytes, p1, p2);
      case 0xca:
        return this.#handleGetData(p1, p2);
      case 0xcb:
        return this.#handleGetDataPivCert(bytes, p1, p2);
      case 0x20:
        return this.#handleVerifyPin(bytes, p1, p2);
      case 0x2c:
        return this.#handleUnblockPin(bytes, p1, p2);
      case 0x87:
        return this.#handleGeneralAuthenticate(bytes, p1, p2);
      case 0x88:
        return this.#handleInternalAuthenticate(bytes, p1, p2);
      case 0xb0:
        return this.#handleReadPrivateKey();
      default:
        return '6D 00'; // INS not supported
    }
  }

  #handleSelectAid(bytes: Uint8Array, p1: number, p2: number): string {
    if (p1 !== 0x04 || p2 !== 0x00) {
      return '6A 86';
    }
    if (bytes.length < 5) {
      return '67 00';
    }
    const lc = bytes[4];
    if (bytes.length < 5 + lc) {
      return '67 00';
    }

    // Allocate/refresh ephemeral session key in volatile RAM only when personalized
    this.#ram.isPowered = true;
    this.#ram.sessionKeyHex =
      this.#eeprom.privateKey !== null ? randomHex(16) : null;

    const flags =
      (this.#eeprom.isBlocked ? 0x01 : 0x00) |
      (this.#eeprom.privateKey !== null ? 0x02 : 0x00);

    const fciTlv = new Uint8Array([0xdf, 0x01, this.#eeprom.retryCounter & 0xff, flags]);
    const payload = concatBytes(CARD_ATR_BYTES, fciTlv);
    return `${formatHex(payload)} 90 00`;
  }

  #handleGetData(p1: number, p2: number): string {
    // 00 CA 00 00 00 -> Static UID (Slide 3 comparison)
    if (p1 === 0x00 && p2 === 0x00) {
      return `${formatHex(this.#eeprom.uidHex)} 90 00`;
    }
    // 00 CA 00 81 00 or 00 CA 00 9E 00 -> Read ICC ECDSA Public Key 9E (CAK)
    if (p1 === 0x00 && (p2 === 0x81 || p2 === 0x9e)) {
      if (!this.#eeprom.publicKeyHex) return '6A 88';
      return `${formatHex(this.#eeprom.publicKeyHex)} 90 00`;
    }
    // 00 CA 00 9A 00 -> Read ICC ECDSA Public Key 9A (PKI-AUTH)
    if (p1 === 0x00 && p2 === 0x9a) {
      if (!this.#eeprom.authPublicKey9AHex) return '6A 88';
      return `${formatHex(this.#eeprom.authPublicKey9AHex)} 90 00`;
    }
    return '6A 88';
  }

  #handleGetDataPivCert(bytes: Uint8Array, p1: number, p2: number): string {
    // 00 CB 3F FF 05 5C 03 5F C1 [01=9E cert | 05=9A cert]
    if (p1 !== 0x3f || p2 !== 0xff) return '6A 86';
    if (bytes.length < 10) return '67 00';
    const tag = bytes[9];
    if (tag === 0x01) {
      if (!this.#eeprom.publicKeyHex) return '6A 88';
      return `${formatHex(this.#eeprom.publicKeyHex)} 90 00`;
    }
    if (tag === 0x05) {
      if (!this.#eeprom.authPublicKey9AHex) return '6A 88';
      return `${formatHex(this.#eeprom.authPublicKey9AHex)} 90 00`;
    }
    return '6A 88';
  }

  async #handleGeneralAuthenticate(
    bytes: Uint8Array,
    p1: number,
    p2: number
  ): Promise<string> {
    // Exact NIST SP 800-73-5 / Slide 11:
    // 00 87 11 [9E|9A] 26 | 7C 24 82 00 81 20 || h (32B) | 00
    if (p1 !== 0x11 || (p2 !== 0x9e && p2 !== 0x9a)) {
      return '6A 86';
    }
    const parsed = parsePivGeneralAuthCommand(bytes);
    if (!parsed) {
      return '67 00';
    }
    if (!this.#eeprom.privateKey || !this.#eeprom.authPrivateKey9A) {
      return '69 85'; // Card not personalized
    }

    // Key policy difference (Slide 12 & FIPS 201-3):
    // - 9E (PKI-CAK): NO PIN required!
    // - 9A (PKI-AUTH): REQUIRES PIN verified in volatile RAM!
    if (parsed.keyRef === '9A') {
      if (this.#eeprom.isBlocked) {
        return '69 83';
      }
      if (!this.#ram.isPinVerified) {
        return '69 82';
      }
    }

    const signingKey =
      parsed.keyRef === '9A' ? this.#eeprom.authPrivateKey9A : this.#eeprom.privateKey;

    this.#eeprom.atc = (this.#eeprom.atc + 1) & 0xffff;

    const sigBuffer = await globalThis.crypto.subtle.sign(
      {
        name: 'ECDSA',
        hash: { name: 'SHA-256' },
      },
      signingKey,
      parsed.hash32
    );

    const rs64 = new Uint8Array(sigBuffer);
    const derSig = p1363ToDer(rs64);
    const tlvHex = wrapPivGeneralAuthResponse(derSig);
    return `${tlvHex} 90 00`;
  }

  #handleVerifyPin(bytes: Uint8Array, p1: number, p2: number): string {
    if (p1 !== 0x00 || (p2 !== 0x00 && p2 !== 0x80)) {
      return '6A 86';
    }
    if (bytes.length < 5) {
      return '67 00';
    }
    const lc = bytes[4];
    if (lc !== 0x04 || bytes.length !== 5 + 4) {
      return '67 00';
    }

    if (this.#eeprom.isBlocked || this.#eeprom.retryCounter <= 0) {
      this.#eeprom.isBlocked = true;
      this.#eeprom.retryCounter = 0;
      this.#ram.isPinVerified = false;
      this.#eeprom.antiTearingTrace = [
        'VERIFY PIN bị từ chối ngay lập tức: Thẻ đang bị khóa (69 83).',
      ];
      return '69 83';
    }

    const incomingPin = bytes.subarray(5, 9);
    const storedPin = new TextEncoder().encode(this.#eeprom.pin);
    const trace: string[] = [];

    // ANTI-TEARING RULE: Decrement EEPROM retryCounter BEFORE comparing PIN bytes
    const before = this.#eeprom.retryCounter;
    this.#eeprom.retryCounter = before - 1;
    trace.push(`Bước 1 (Anti-Tearing): Giảm EEPROM.retryCounter (${before} → ${this.#eeprom.retryCounter}) TRƯỚC khi so sánh PIN.`);

    this.#onBeforePinCompare?.(this.#eeprom.retryCounter);

    // Step 2: Constant-time PIN comparison
    const matched = constantTimeEqual(incomingPin, storedPin);
    trace.push(
      `Bước 2 (So sánh): Kiểm tra 4 byte PIN theo thời gian hằng → ${matched ? 'KHỚP' : 'SAI PIN'}.`
    );

    if (matched) {
      // Step 3a: Restore retryCounter and establish authenticated RAM state
      this.#eeprom.retryCounter = MAX_PIN_RETRIES;
      this.#ram.isPinVerified = true;
      this.#ram.sessionKeyHex = randomHex(16);
      trace.push(
        `Bước 3 (Hoàn tất): Khôi phục EEPROM.retryCounter = ${MAX_PIN_RETRIES}, bật RAM.isPinVerified = true, trả về 90 00.`
      );
      this.#eeprom.antiTearingTrace = trace;
      return '90 00';
    }

    // Step 3b: Mismatch — keep decremented counter; lock card if 0 reached
    this.#ram.isPinVerified = false;
    if (this.#eeprom.retryCounter <= 0) {
      this.#eeprom.retryCounter = 0;
      this.#eeprom.isBlocked = true;
      trace.push('Bước 3 (Khóa thẻ): retryCounter = 0 → Đặt EEPROM.isBlocked = true, trả về 63 C0.');
    } else {
      trace.push(
        `Bước 3 (Từ chối): Giữ nguyên retryCounter = ${this.#eeprom.retryCounter}, trả về 63 C${this.#eeprom.retryCounter}.`
      );
    }
    this.#eeprom.antiTearingTrace = trace;

    const sw2 = 0xc0 | (this.#eeprom.retryCounter & 0x0f);
    return `63 ${sw2.toString(16).padStart(2, '0').toUpperCase()}`;
  }

  #handleUnblockPin(bytes: Uint8Array, p1: number, p2: number): string {
    if (p1 !== 0x00 || (p2 !== 0x00 && p2 !== 0x80)) {
      return '6A 86';
    }
    if (bytes.length < 5) {
      return '67 00';
    }
    const lc = bytes[4];
    if (lc !== 0x08 || bytes.length !== 5 + 8) {
      return '67 00';
    }

    const incomingPuk = bytes.subarray(5, 13);
    const storedPuk = new TextEncoder().encode(this.#eeprom.puk);

    if (constantTimeEqual(incomingPuk, storedPuk)) {
      this.#eeprom.isBlocked = false;
      this.#eeprom.retryCounter = MAX_PIN_RETRIES;
      this.#ram.isPinVerified = false;
      this.#eeprom.antiTearingTrace = [
        'UNBLOCK PIN thành công: PUK hợp lệ → Mở khóa EEPROM.isBlocked = false, đặt lại retryCounter = 3.',
      ];
      return '90 00';
    }

    this.#eeprom.antiTearingTrace = [
      'UNBLOCK PIN thất bại: Mã PUK không khớp → Thẻ vẫn bị khóa (63 00).',
    ];
    return '63 00';
  }

  async #handleInternalAuthenticate(bytes: Uint8Array, p1: number, p2: number): Promise<string> {
    if (p1 !== 0x00 || p2 !== 0x00) {
      return '6A 86';
    }
    if (!this.#eeprom.privateKey) {
      return '69 85'; // Conditions of use not satisfied (not personalized)
    }
    if (this.#eeprom.isBlocked) {
      return '69 83'; // Authentication method blocked
    }
    if (!this.#ram.isPinVerified) {
      return '69 82'; // Security status not satisfied (PIN not verified in RAM)
    }
    if (bytes.length < 5) {
      return '67 00';
    }
    const lc = bytes[4];
    if ((lc !== 0x10 && lc !== 0x12) || bytes.length !== 5 + lc) {
      return '67 00';
    }

    const nonceBytes = bytes.subarray(5, 13); // 8 bytes
    const amountBytes = bytes.subarray(13, 21); // 8 bytes uint64 BE

    // Increment persistent Application Transaction Counter (ATC)
    this.#eeprom.atc = (this.#eeprom.atc + 1) & 0xffff;
    const atcBytes = uint16ToBytesBE(this.#eeprom.atc);

    // CDA Dynamic Signature Payload = Nonce (8B) || Amount (8B) || ChipATC (2B)
    const cdaPayload = concatBytes(nonceBytes, amountBytes, atcBytes);

    const signatureBuffer = await globalThis.crypto.subtle.sign(
      {
        name: 'ECDSA',
        hash: { name: 'SHA-256' },
      },
      this.#eeprom.privateKey,
      cdaPayload
    );

    const signatureBytes = new Uint8Array(signatureBuffer);
    // Response data: ChipATC (2B) || Amount (8B) || ECDSA Signature (64B)
    const responseBody = concatBytes(atcBytes, amountBytes, signatureBytes);
    return `${formatHex(responseBody)} 90 00`;
  }

  #handleReadPrivateKey(): string {
    // Hardware security policy: Private Key can NEVER be read outside the chip
    return '69 82';
  }

  /**
   * Returns a read-only visualization snapshot for the Column 3 hardware inspector UI.
   * Never exposes any CryptoKey handle or raw private key material.
   */
  getVisualizerSnapshot(): ChipDebugSnapshot {
    return {
      isInserted: this.#isInserted,
      eeprom: {
        isPersonalized: this.#eeprom.privateKey !== null,
        privateKeyLocked: true,
        privateKeyExtractable: this.#eeprom.privateKey
          ? this.#eeprom.privateKey.extractable
          : false,
        publicKeyHex: this.#eeprom.publicKeyHex,
        pinMasked: '••••',
        pukMasked: '••••••••',
        retryCounter: this.#eeprom.retryCounter,
        maxRetries: MAX_PIN_RETRIES,
        isBlocked: this.#eeprom.isBlocked,
        atc: this.#eeprom.atc,
        antiTearingTrace: [...this.#eeprom.antiTearingTrace],
      },
      ram: {
        isPowered: this.#ram.isPowered,
        isPinVerified: this.#ram.isPinVerified,
        sessionKeyHex: this.#ram.sessionKeyHex,
      },
    };
  }
}
