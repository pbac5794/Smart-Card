import {
  bytesToHex,
  bytesToUint16BE,
  bytesToUint64BE,
  concatBytes,
  formatHex,
  hexToBytes,
  uint64ToBytesBE,
} from '../utils/hex';
import type { SmartCardChip } from './SmartCardChip';
import type {
  ApduLogEntry,
  ApduStatusCategory,
  ApduTransport,
  CapturedCdaPacket,
} from './types';

type PendingAttack =
  | { type: 'NONE' }
  | { type: 'REPLAY' }
  | { type: 'TAMPER_AMOUNT'; tamperedAmount: number };

function nowTimeString(): string {
  const d = new Date();
  return d.toLocaleTimeString('vi-VN', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function decodeInstructionName(cmdBytes: Uint8Array): string {
  if (cmdBytes.length < 2) return 'UNKNOWN APDU';
  const cla = cmdBytes[0];
  const ins = cmdBytes[1];
  if (cla === 0xff && ins === 0xca) {
    return 'GET STATIC UID (FF CA)';
  }
  switch (ins) {
    case 0xa4:
      return 'SELECT AID (00 A4)';
    case 0xca:
      return 'GET DATA / PUBLIC KEY (00 CA)';
    case 0xcb:
      return 'GET DATA PIV CERT (00 CB)';
    case 0x20:
      return 'VERIFY PIN (00 20)';
    case 0x2c:
      return 'UNBLOCK PIN (00 2C)';
    case 0x87:
      return `GENERAL AUTHENTICATE (00 87 11 ${cmdBytes[3]?.toString(16).padStart(2, '0').toUpperCase() ?? '9E'})`;
    case 0x88:
      return 'INTERNAL AUTHENTICATE / CDA (00 88)';
    case 0xb0:
      return 'READ PRIVATE KEY (00 B0)';
    default:
      return `APDU (INS ${ins.toString(16).padStart(2, '0').toUpperCase()})`;
  }
}

function describeStatusWord(swHex: string): {
  category: ApduStatusCategory;
  description: string;
} {
  const clean = swHex.replace(/\s+/g, '').toUpperCase();
  if (clean === '9000') {
    return { category: 'SUCCESS', description: 'Thành công (Success)' };
  }
  if (clean.startsWith('63C')) {
    const left = parseInt(clean[3], 16);
    return {
      category: 'ERROR',
      description: `Sai PIN — Còn ${left} lượt thử`,
    };
  }
  switch (clean) {
    case '6982':
      return {
        category: 'ERROR',
        description: 'Security status not satisfied (Từ chối truy cập)',
      };
    case '6983':
      return {
        category: 'ERROR',
        description: 'Authentication method blocked (Thẻ đã bị khóa)',
      };
    case '6985':
      return {
        category: 'ERROR',
        description: 'Conditions of use not satisfied (Chưa cá thể hóa)',
      };
    case '6A88':
      return {
        category: 'ERROR',
        description: 'Referenced data not found',
      };
    case '6300':
      return {
        category: 'ERROR',
        description: 'Xác thực PUK thất bại',
      };
    default:
      return {
        category: 'ERROR',
        description: `Lỗi APDU (${formatHex(clean)})`,
      };
  }
}

/**
 * Physical ISO 7816 communication bus between CardTerminal and SmartCardChip.
 * Logs every APDU packet in real time, sniffs CDA responses for Replay testing,
 * and allows one-shot MitM attacks on the wire without touching CardTerminal internals.
 */
export class ApduChannel implements ApduTransport {
  #chip: SmartCardChip;
  #logs: ApduLogEntry[] = [];
  #nextLogId = 1;
  #capturedCda: CapturedCdaPacket | null = null;
  #pendingAttack: PendingAttack = { type: 'NONE' };
  #listeners = new Set<() => void>();

  constructor(chip: SmartCardChip) {
    this.#chip = chip;
  }

  subscribe(listener: () => void): () => void {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  #emitChange(): void {
    for (const fn of this.#listeners) {
      fn();
    }
  }

  getLogs(): ApduLogEntry[] {
    return [...this.#logs];
  }

  getCapturedCda(): CapturedCdaPacket | null {
    return this.#capturedCda;
  }

  clearLogs(): void {
    this.#logs = [];
    this.#emitChange();
  }

  resetCapturedState(): void {
    this.#capturedCda = null;
    this.#pendingAttack = { type: 'NONE' };
    this.#emitChange();
  }

  /**
   * Arms a one-shot Replay Attack for the next `00 88` (INTERNAL AUTHENTICATE) packet.
   */
  armReplayAttack(): void {
    if (!this.#capturedCda) {
      throw new Error('Chưa có gói tin CDA nào được bắt. Hãy thực hiện 1 giao dịch hợp lệ trước.');
    }
    this.#pendingAttack = { type: 'REPLAY' };
  }

  /**
   * Arms a one-shot MitM Amount Tampering Attack for the next `00 88` response.
   */
  armAmountTamperAttack(tamperedAmount: number): void {
    this.#pendingAttack = { type: 'TAMPER_AMOUNT', tamperedAmount };
  }

  /**
   * Direct Attacker Action: sends `00 B0 00 00 00` to attempt reading the card's private key.
   */
  async injectReadPrivateKeyAttack(): Promise<string> {
    return this.transmitAPDU('00 B0 00 00 00');
  }

  async transmitAPDU(hexCommand: string): Promise<string> {
    const cmdBytes = hexToBytes(hexCommand);
    const formattedCmd = formatHex(cmdBytes);
    const instructionName = decodeInstructionName(cmdBytes);

    this.#logs.push({
      id: this.#nextLogId++,
      timestamp: nowTimeString(),
      direction: 'TERMINAL_TO_CARD',
      instructionName,
      hex: formattedCmd,
      statusWord: null,
      statusDescription: null,
      statusCategory: 'COMMAND',
      isMitmIntercepted: false,
    });
    this.#emitChange();

    let rawResponse = await this.#chip.transmitAPDU(formattedCmd);
    let respBytes = hexToBytes(rawResponse);
    let isMitmIntercepted = false;
    let mitmNote: string | undefined;

    const swBytes = respBytes.slice(-2);
    const swHexClean = bytesToHex(swBytes);
    const swFormatted = formatHex(swBytes);
    const isInternalAuth = cmdBytes.length >= 2 && cmdBytes[1] === 0x88;

    if (isInternalAuth && swHexClean === '9000' && respBytes.length === 76) {
      // Command data: Nonce(8B) || Amount(8B) || ReqATC(2B)
      const cmdNonceHex = bytesToHex(cmdBytes.subarray(5, 13));
      const origAtc = bytesToUint16BE(respBytes.subarray(0, 2));
      const origAmountBytes = respBytes.subarray(2, 10);
      const origAmount = bytesToUint64BE(origAmountBytes);
      const origSignatureBytes = respBytes.subarray(10, 74);

      const attack = this.#pendingAttack;
      this.#pendingAttack = { type: 'NONE' };

      if (attack.type === 'REPLAY' && this.#capturedCda) {
        const captured = this.#capturedCda;
        const replaySigBytes = hexToBytes(captured.signatureHex);
        // Overwrite the fresh signature on the wire with the previously captured signature
        respBytes = concatBytes(
          respBytes.subarray(0, 10),
          replaySigBytes,
          swBytes
        );
        rawResponse = formatHex(respBytes);
        isMitmIntercepted = true;
        mitmNote = `REPLAY ATTACK: Kẻ tấn công đã thay thế chữ ký mới bằng chữ ký cũ bắt được từ giao dịch ATC #${captured.atc} (Nonce cũ: ${captured.nonceHex.slice(0, 8)}…).`;
      } else if (attack.type === 'TAMPER_AMOUNT') {
        const chosenTamper =
          attack.tamperedAmount === origAmount
            ? origAmount * 10 + 100000
            : Math.max(0, Math.floor(attack.tamperedAmount));
        const tamperedAmountBytes = uint64ToBytesBE(chosenTamper);

        // Alter Amount bytes on the wire AFTER the chip already signed the original amount
        respBytes = concatBytes(
          respBytes.subarray(0, 2),
          tamperedAmountBytes,
          origSignatureBytes,
          swBytes
        );
        rawResponse = formatHex(respBytes);
        isMitmIntercepted = true;
        mitmNote = `MITM TAMPERING: Thẻ đã ký cho ${origAmount.toLocaleString('vi-VN')} VNĐ, nhưng gói tin trên đường truyền bị sửa thành ${chosenTamper.toLocaleString('vi-VN')} VNĐ!`;
      } else {
        // Passive sniffer captures clean CDA packet for future Replay Attack demonstration
        this.#capturedCda = {
          nonceHex: cmdNonceHex,
          amount: origAmount,
          amountHex: bytesToHex(origAmountBytes),
          atc: origAtc,
          atcHex: bytesToHex(respBytes.subarray(0, 2)),
          signatureHex: bytesToHex(origSignatureBytes),
          capturedAt: nowTimeString(),
        };
      }
    } else if (isInternalAuth && this.#pendingAttack.type !== 'NONE') {
      // Clear armed attack if the card itself rejected the command (e.g. PIN not verified)
      this.#pendingAttack = { type: 'NONE' };
    }

    const { category, description } = describeStatusWord(swHexClean);

    this.#logs.push({
      id: this.#nextLogId++,
      timestamp: nowTimeString(),
      direction: 'CARD_TO_TERMINAL',
      instructionName,
      hex: formatHex(respBytes),
      statusWord: swFormatted,
      statusDescription: description,
      statusCategory: category,
      isMitmIntercepted,
      mitmNote,
    });
    this.#emitChange();

    return rawResponse;
  }
}
