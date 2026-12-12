import {
  asciiToHex,
  bytesToHex,
  bytesToUint16BE,
  bytesToUint64BE,
  concatBytes,
  formatHex,
  hexToBytes,
  randomBytes,
  uint16ToBytesBE,
  uint64ToBytesBE,
} from '../utils/hex';
import type {
  ApduTransport,
  CardConnectionInfo,
  PinVerifyResult,
  UnblockResult,
  VerificationResult,
} from './types';

const DEFAULT_AID = 'A0 00 00 00 04 10 10'; // Standard EMV-style AID

function nowTimeString(): string {
  return new Date().toLocaleTimeString('vi-VN', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

/**
 * POS / Card Terminal module.
 * STRICT ISOLATION: Has NO import or reference to SmartCardChip or its privateKey.
 * Communicates solely via ApduTransport.transmitAPDU(hexCommand).
 */
export class CardTerminal {
  #transport: ApduTransport;
  #cardPublicKey: CryptoKey | null = null;
  #publicKeyHex: string | null = null;
  #lastAcceptedAtc = 0;
  #connectionInfo: CardConnectionInfo = {
    connected: false,
    atrHex: '',
    isPersonalized: false,
    isBlocked: false,
    retryCounter: 3,
    publicKeyHex: null,
  };

  constructor(transport: ApduTransport) {
    this.#transport = transport;
  }

  getConnectionInfo(): CardConnectionInfo {
    return { ...this.#connectionInfo };
  }

  disconnectCard(): void {
    this.#cardPublicKey = null;
    this.#publicKeyHex = null;
    this.#lastAcceptedAtc = 0;
    this.#connectionInfo = {
      connected: false,
      atrHex: '',
      isPersonalized: false,
      isBlocked: false,
      retryCounter: 0,
      publicKeyHex: null,
    };
  }

  /**
   * Sends SELECT AID (00 A4 04 00 ...) and retrieves the card's public key via GET DATA (00 CA 00 81 00).
   */
  async connectCard(): Promise<CardConnectionInfo> {
    const aidBytes = hexToBytes(DEFAULT_AID);
    const selectApdu = formatHex(
      concatBytes(new Uint8Array([0x00, 0xa4, 0x04, 0x00, aidBytes.length]), aidBytes)
    );

    const selectRespHex = await this.#transport.transmitAPDU(selectApdu);
    const selectResp = hexToBytes(selectRespHex);
    const sw = bytesToHex(selectResp.slice(-2));

    if (sw !== '9000') {
      throw new Error(`SELECT AID thất bại với mã trạng thái ${formatHex(sw)}`);
    }

    const body = selectResp.subarray(0, selectResp.length - 2);
    // Expected FCI tail: DF 01 <retryCounter> <flags>
    let atrHex = formatHex(body);
    let retryCounter = 3;
    let isBlocked = false;
    let isPersonalized = false;

    if (body.length >= 4 && body[body.length - 4] === 0xdf && body[body.length - 3] === 0x01) {
      atrHex = formatHex(body.subarray(0, body.length - 4));
      retryCounter = body[body.length - 2];
      const flags = body[body.length - 1];
      isBlocked = (flags & 0x01) !== 0;
      isPersonalized = (flags & 0x02) !== 0;
    }

    this.#cardPublicKey = null;
    this.#publicKeyHex = null;

    if (isPersonalized) {
      const pubRespHex = await this.#transport.transmitAPDU('00 CA 00 81 00');
      const pubResp = hexToBytes(pubRespHex);
      const pubSw = bytesToHex(pubResp.slice(-2));
      if (pubSw === '9000' && pubResp.length > 2) {
        const rawPubBytes = new Uint8Array(pubResp.subarray(0, pubResp.length - 2));
        this.#cardPublicKey = await globalThis.crypto.subtle.importKey(
          'raw',
          rawPubBytes,
          { name: 'ECDSA', namedCurve: 'P-256' },
          true,
          ['verify']
        );
        this.#publicKeyHex = bytesToHex(rawPubBytes);
      }
    }

    this.#connectionInfo = {
      connected: true,
      atrHex,
      isPersonalized,
      isBlocked,
      retryCounter,
      publicKeyHex: this.#publicKeyHex,
    };

    return this.getConnectionInfo();
  }

  /**
   * Sends VERIFY PIN (00 20 00 00 04 [PIN_HEX]).
   */
  async verifyPin(pin: string): Promise<PinVerifyResult> {
    if (pin.length !== 4) {
      return {
        success: false,
        statusWord: '67 00',
        retriesLeft: null,
        isBlocked: this.#connectionInfo.isBlocked,
        message: 'Mã PIN phải gồm đúng 4 ký tự số.',
      };
    }

    const pinHex = formatHex(asciiToHex(pin));
    const apdu = `00 20 00 00 04 ${pinHex}`;
    const respHex = await this.#transport.transmitAPDU(apdu);
    const respBytes = hexToBytes(respHex);
    const swClean = bytesToHex(respBytes.slice(-2));
    const swFormatted = formatHex(swClean);

    if (swClean === '9000') {
      this.#connectionInfo.retryCounter = 3;
      this.#connectionInfo.isBlocked = false;
      return {
        success: true,
        statusWord: swFormatted,
        retriesLeft: 3,
        isBlocked: false,
        message: 'Xác thực PIN thành công (90 00). RAM thẻ đã mở trạng thái PIN Verified.',
      };
    }

    if (swClean === '6983') {
      this.#connectionInfo.retryCounter = 0;
      this.#connectionInfo.isBlocked = true;
      return {
        success: false,
        statusWord: swFormatted,
        retriesLeft: 0,
        isBlocked: true,
        message: 'Thẻ đã bị KHÓA (69 83)! Vui lòng nhập mã PUK để mở khóa.',
      };
    }

    if (swClean.startsWith('63C')) {
      const retriesLeft = parseInt(swClean[3], 16);
      const blockedNow = retriesLeft === 0;
      this.#connectionInfo.retryCounter = retriesLeft;
      this.#connectionInfo.isBlocked = blockedNow;
      return {
        success: false,
        statusWord: swFormatted,
        retriesLeft,
        isBlocked: blockedNow,
        message: blockedNow
          ? `Sai PIN lần cuối (${swFormatted}). Bộ đếm về 0 — Thẻ đã bị KHÓA!`
          : `Sai mã PIN (${swFormatted}). Còn ${retriesLeft} lần thử.`,
      };
    }

    return {
      success: false,
      statusWord: swFormatted,
      retriesLeft: null,
      isBlocked: this.#connectionInfo.isBlocked,
      message: `Lỗi xác thực PIN: ${swFormatted}`,
    };
  }

  /**
   * Sends UNBLOCK PIN (00 2C 00 00 08 [PUK_HEX]).
   */
  async unblockPin(puk: string): Promise<UnblockResult> {
    if (puk.length !== 8) {
      return {
        success: false,
        statusWord: '67 00',
        message: 'Mã PUK phải gồm đúng 8 ký tự số.',
      };
    }

    const pukHex = formatHex(asciiToHex(puk));
    const apdu = `00 2C 00 00 08 ${pukHex}`;
    const respHex = await this.#transport.transmitAPDU(apdu);
    const respBytes = hexToBytes(respHex);
    const swClean = bytesToHex(respBytes.slice(-2));
    const swFormatted = formatHex(swClean);

    if (swClean === '9000') {
      this.#connectionInfo.isBlocked = false;
      this.#connectionInfo.retryCounter = 3;
      return {
        success: true,
        statusWord: swFormatted,
        message: 'Mở khóa thẻ bằng PUK thành công (90 00). Bộ đếm PIN được đặt lại = 3.',
      };
    }

    return {
      success: false,
      statusWord: swFormatted,
      message: `Mã PUK không chính xác (${swFormatted}). Thẻ vẫn bị khóa.`,
    };
  }

  /**
   * Executes Challenge-Response CDA Transaction via INTERNAL AUTHENTICATE (00 88 00 00 ...).
   * Verifies the returned ECDSA P-256 signature against Terminal's fresh Nonce + Amount + Chip ATC.
   */
  async executeTransaction(amount: number): Promise<VerificationResult> {
    const cleanAmount = Math.max(0, Math.floor(amount));
    const nonceBytes = randomBytes(8);
    const nonceHex = bytesToHex(nonceBytes);
    const amountBytes = uint64ToBytesBE(cleanAmount);
    const reqAtcBytes = uint16ToBytesBE((this.#lastAcceptedAtc + 1) & 0xffff);

    const apduBytes = concatBytes(
      new Uint8Array([0x00, 0x88, 0x00, 0x00, 0x12]),
      nonceBytes,
      amountBytes,
      reqAtcBytes
    );

    const respHex = await this.#transport.transmitAPDU(formatHex(apduBytes));
    const respBytes = hexToBytes(respHex);
    const swClean = bytesToHex(respBytes.slice(-2));
    const swFormatted = formatHex(swClean);

    if (swClean !== '9000') {
      let reason = `Thẻ từ chối ký giao dịch (Mã lỗi ${swFormatted}).`;
      if (swClean === '6982') {
        reason = 'Thẻ từ chối (69 82): Chưa xác thực PIN trên RAM (isPinVerified = false).';
      } else if (swClean === '6983') {
        reason = 'Thẻ từ chối (69 83): Thẻ đang bị khóa do nhập sai PIN quá số lần quy định.';
      } else if (swClean === '6985') {
        reason = 'Thẻ từ chối (69 85): Thẻ chưa được cá thể hóa cặp khóa ECDSA.';
      }

      return {
        status: 'ERROR',
        title: 'GIAO DỊCH BỊ TỪ CHỐI BỞI THẺ',
        reason,
        amount: cleanAmount,
        nonceHex,
        atc: null,
        signaturePreview: null,
        statusWord: swFormatted,
        timestamp: nowTimeString(),
      };
    }

    if (!this.#cardPublicKey) {
      return {
        status: 'ERROR',
        title: 'THIẾU PUBLIC KEY TRÊN TERMINAL',
        reason: 'Đầu đọc chưa nhận được Public Key từ thẻ. Hãy kết nối/cá thể hóa thẻ lại.',
        amount: cleanAmount,
        nonceHex,
        atc: null,
        signaturePreview: null,
        statusWord: swFormatted,
        timestamp: nowTimeString(),
      };
    }

    // Parse response: [ChipATC: 2B] [Amount: 8B] [Signature: 64B] [SW1 SW2]
    const body = respBytes.subarray(0, respBytes.length - 2);
    if (body.length !== 74) {
      return {
        status: 'INVALID',
        title: 'GÓI TIN CDA KHÔNG HỢP LỆ',
        reason: `Độ dài phản hồi CDA sai định dạng (${body.length} bytes).`,
        amount: cleanAmount,
        nonceHex,
        atc: null,
        signaturePreview: null,
        statusWord: swFormatted,
        timestamp: nowTimeString(),
      };
    }

    const receivedAtcBytes = body.subarray(0, 2);
    const receivedAtc = bytesToUint16BE(receivedAtcBytes);
    const receivedAmountBytes = body.subarray(2, 10);
    const receivedAmount = bytesToUint64BE(receivedAmountBytes);
    const receivedSignatureBytes = new Uint8Array(body.subarray(10, 74));
    const sigHex = bytesToHex(receivedSignatureBytes);
    const sigPreview = `${sigHex.slice(0, 16)}…${sigHex.slice(-16)}`;

    // Reconstruct CDA signed message using Terminal's OWN fresh Nonce + wire Amount + wire ATC
    const expectedSignedData = concatBytes(
      nonceBytes,
      receivedAmountBytes,
      receivedAtcBytes
    );

    const isSignatureValid = await globalThis.crypto.subtle.verify(
      {
        name: 'ECDSA',
        hash: { name: 'SHA-256' },
      },
      this.#cardPublicKey,
      receivedSignatureBytes,
      expectedSignedData
    );

    const amountMatchesTerminal = receivedAmount === cleanAmount;

    if (!isSignatureValid) {
      const amountTampered = !amountMatchesTerminal;
      return {
        status: 'INVALID',
        title: 'GIẢ MẠO — CHỮ KÝ CDA KHÔNG HỢP LỆ',
        reason: amountTampered
          ? `PHÁT HIỆN MITM TAMPERING: Số tiền trên đường truyền (${receivedAmount.toLocaleString('vi-VN')} VNĐ) khác với Terminal (${cleanAmount.toLocaleString('vi-VN')} VNĐ) và làm sai lệch chữ ký ECDSA P-256!`
          : `PHÁT HIỆN REPLAY ATTACK / GIẢ MẠO: Chữ ký ECDSA P-256 không khớp với Challenge Nonce mới (${nonceHex}) và ATC #${receivedAtc}. Terminal chặn giao dịch!`,
        amount: receivedAmount,
        nonceHex,
        atc: receivedAtc,
        signaturePreview: sigPreview,
        statusWord: swFormatted,
        timestamp: nowTimeString(),
      };
    }

    if (!amountMatchesTerminal) {
      return {
        status: 'INVALID',
        title: 'GIẢ MẠO — SAI LỆCH SỐ TIỀN GIAO DỊCH',
        reason: `Số tiền phản hồi (${receivedAmount.toLocaleString('vi-VN')} VNĐ) không khớp yêu cầu Terminal (${cleanAmount.toLocaleString('vi-VN')} VNĐ).`,
        amount: receivedAmount,
        nonceHex,
        atc: receivedAtc,
        signaturePreview: sigPreview,
        statusWord: swFormatted,
        timestamp: nowTimeString(),
      };
    }

    this.#lastAcceptedAtc = receivedAtc;

    return {
      status: 'VALID',
      title: 'HỢP LỆ — XÁC THỰC CDA THÀNH CÔNG',
      reason: `Chữ ký ECDSA P-256 (SHA-256) khớp hoàn toàn với Nonce ${nonceHex}, Số tiền ${cleanAmount.toLocaleString('vi-VN')} VNĐ và ATC #${receivedAtc}.`,
      amount: cleanAmount,
      nonceHex,
      atc: receivedAtc,
      signaturePreview: sigPreview,
      statusWord: swFormatted,
      timestamp: nowTimeString(),
    };
  }
}
