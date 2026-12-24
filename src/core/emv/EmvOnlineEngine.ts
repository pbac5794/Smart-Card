import {
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  formatHex,
  randomBytes,
  uint16ToBytesBE,
  uint64ToBytesBE,
} from '../../utils/hex';
import type {
  ProtocolStepEvent,
  SimulationRunResult,
} from '../protocolTypes';

export type EmvScenario =
  | 'STANDARD_ONLINE'
  | 'ISSUER_POLICY_DECLINE'
  | 'CAMBRIDGE_PIN_BYPASS'
  | 'PREPLAY_WEAK_RNG';

export interface EmvRunOptions {
  amount: number;
  issuerPolicyApprove: boolean;
  sendArpc: boolean;
  checkCvmInArqc: boolean; // Bank cross-checks POS-claimed CVM against ARQC
  rngMode: 'CSPRNG' | 'WEAK_PREDICTABLE';
  scenario: EmvScenario;
}

const WEAK_UN = new Uint8Array([0x00, 0x00, 0x01, 0x00]); // Predictable RNG (Slide 19)

async function hmacSha256(
  keyBytes: Uint8Array<ArrayBuffer>,
  data: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, data);
  return new Uint8Array(sig);
}

/**
 * Contact Online EMV simulation using real Web Crypto HMAC-SHA-256 (truncated to 8-byte ARQC/ARPC).
 * Strictly separates IssuerBank (holds MK), EmvChipCard (holds #MK), and EmvPosTerminal (NO secret key).
 */
export class EmvOnlineEngine {
  #cardMasterKeyBytes: Uint8Array<ArrayBuffer>;
  #bankMasterKeyBytes: Uint8Array<ArrayBuffer>;
  #atc = 1;
  #preplayedTuple: { un: Uint8Array<ArrayBuffer>; atc: number; arqc: Uint8Array<ArrayBuffer> } | null =
    null;

  constructor() {
    const sharedMk = randomBytes(16);
    this.#cardMasterKeyBytes = new Uint8Array(sharedMk);
    this.#bankMasterKeyBytes = new Uint8Array(sharedMk);
  }

  get atc(): number {
    return this.#atc;
  }

  async #deriveSessionKey(
    mk: Uint8Array<ArrayBuffer>,
    atc: number
  ): Promise<Uint8Array<ArrayBuffer>> {
    return (await hmacSha256(mk, uint16ToBytesBE(atc))).slice(0, 16) as Uint8Array<ArrayBuffer>;
  }

  async #computeArqc(
    sk: Uint8Array<ArrayBuffer>,
    amount: number,
    un: Uint8Array,
    atc: number,
    cvmByte: number
  ): Promise<Uint8Array<ArrayBuffer>> {
    const msg = concatBytes(
      uint64ToBytesBE(amount),
      un,
      uint16ToBytesBE(atc),
      new Uint8Array([cvmByte])
    );
    return (await hmacSha256(sk, msg)).slice(0, 8) as Uint8Array<ArrayBuffer>;
  }

  async #computeArpc(
    sk: Uint8Array<ArrayBuffer>,
    arqc: Uint8Array,
    arcCodeBytes: Uint8Array
  ): Promise<Uint8Array<ArrayBuffer>> {
    const msg = concatBytes(arqc, arcCodeBytes);
    return (await hmacSha256(sk, msg)).slice(0, 8) as Uint8Array<ArrayBuffer>;
  }

  async runTransaction(opts: EmvRunOptions): Promise<SimulationRunResult> {
    const steps: ProtocolStepEvent[] = [];
    const amount = Math.max(1000, Math.floor(opts.amount));
    const isPinBypass = opts.scenario === 'CAMBRIDGE_PIN_BYPASS';
    const isPreplay = opts.scenario === 'PREPLAY_WEAK_RNG';
    const policyDecline =
      opts.scenario === 'ISSUER_POLICY_DECLINE' || !opts.issuerPolicyApprove;

    // 1. Terminal generates Unpredictable Number (UN)
    const un: Uint8Array<ArrayBuffer> =
      opts.rngMode === 'WEAK_PREDICTABLE' ? new Uint8Array(WEAK_UN) : randomBytes(4);
    const unHex = formatHex(un);

    // Pre-play preparation: attacker previously harvested ARQC for predictable UN = 00 00 01 00
    if (isPreplay && !this.#preplayedTuple) {
      const harvestAtc = 42;
      const harvestSk = await this.#deriveSessionKey(this.#cardMasterKeyBytes, harvestAtc);
      const harvestArqc = await this.#computeArqc(
        harvestSk,
        amount,
        WEAK_UN,
        harvestAtc,
        0x01
      );
      this.#preplayedTuple = {
        un: new Uint8Array(WEAK_UN),
        atc: harvestAtc,
        arqc: harvestArqc,
      };
    }

    // POS claimed CVM vs actual Card CVM (Cambridge 2010 Wedge Attack!)
    const posClaimedCvm = 0x01; // POS thinks PIN was verified
    const cardActualCvm = isPinBypass ? 0x00 : 0x01; // Wedge tells card NO PIN!

    if (isPinBypass) {
      steps.push({
        stepNumber: 1,
        from: 'ATTACKER',
        to: 'TERMINAL',
        shortLabel: 'Wedge lừa bước PIN (2010)',
        detail:
          'Thiết bị đứng giữa trả 90 00 giả cho POS (tưởng PIN đúng), nhưng báo với thẻ rằng KHÔNG dùng PIN (CVM=00).',
        apduHex: '00 20 00 80 04 [FAKE]',
        responseHex: '90 00',
        statusWord: '90 00',
        isWarning: true,
        activeChipZone: 'PIN',
      });
    } else {
      steps.push({
        stepNumber: 1,
        from: 'TERMINAL',
        to: 'CARD',
        shortLabel: `Tạo UN & gửi GENERATE AC`,
        detail: `POS (không giữ khóa!) gửi ${amount.toLocaleString('vi-VN')} ₫ và UN=${unHex} (${
          opts.rngMode === 'WEAK_PREDICTABLE' ? 'RNG yếu đoán được!' : 'CSPRNG ngẫu nhiên'
        }).`,
        apduHex: `80 AE 80 00 0D ${formatHex(uint64ToBytesBE(amount))} ${unHex} 01`,
        isWarning: opts.rngMode === 'WEAK_PREDICTABLE',
        activeChipZone: 'MAC',
      });
    }

    // 2. Card computes ARQC (or Attacker injects pre-played ARQC)
    const txAtc = isPreplay && this.#preplayedTuple ? this.#preplayedTuple.atc : ++this.#atc;
    const cardSk = await this.#deriveSessionKey(this.#cardMasterKeyBytes, txAtc);
    const arqcBytes =
      isPreplay && this.#preplayedTuple
        ? this.#preplayedTuple.arqc
        : await this.#computeArqc(cardSk, amount, un, txAtc, cardActualCvm);
    const arqcHex = formatHex(arqcBytes);

    steps.push({
      stepNumber: 2,
      from: isPreplay ? 'ATTACKER' : 'CARD',
      to: 'TERMINAL',
      shortLabel: isPreplay
        ? `Phát lại ARQC lấy trước (ATC #${txAtc})`
        : `Thẻ tính ARQC (${bytesToHex(arqcBytes).slice(0, 8)}…)`,
      detail: isPreplay
        ? `Attacker phát lại ARQC đã thu trước cho UN=00 00 01 00!`
        : `Thẻ dùng khóa phiên SK(ATC #${txAtc}) tính MAC đối xứng (KHÔNG phải chữ ký số).`,
      responseHex: `${arqcHex} 90 00`,
      statusWord: '90 00',
      isWarning: isPreplay,
      activeChipZone: 'MAC',
      formulaNote: `ARQC = HMAC(SK, Amt||UN||ATC||CVM=${cardActualCvm.toString(16).padStart(2, '0')})`,
    });

    // 3. POS forwards ARQC + transaction data to Issuer Bank
    steps.push({
      stepNumber: 3,
      from: 'TERMINAL',
      to: 'VERIFIER',
      shortLabel: 'POS chuyển tiếp lên Ngân hàng',
      detail: 'Máy POS không biết khóa bí mật nên phải chuyển nguyên ARQC cho Tổ chức phát hành kiểm tra.',
    });

    // 4. Issuer Bank verifies ARQC MAC
    const bankSk = await this.#deriveSessionKey(this.#bankMasterKeyBytes, txAtc);
    const bankExpectedCvm = opts.checkCvmInArqc ? posClaimedCvm : cardActualCvm;
    const expectedArqc = await this.#computeArqc(
      bankSk,
      amount,
      un,
      txAtc,
      bankExpectedCvm
    );
    const arqcValid = constantTimeEqual(arqcBytes, expectedArqc);

    steps.push({
      stepNumber: 4,
      from: 'VERIFIER',
      to: 'VERIFIER',
      shortLabel: arqcValid ? 'Ngân hàng kiểm tra ARQC: KHỚP' : 'ARQC KHÔNG KHỚP!',
      detail: arqcValid
        ? isPinBypass && !opts.checkCvmInArqc
          ? 'LỖ HỔNG: Ngân hàng chỉ kiểm MAC trên dữ liệu thẻ gửi mà KHÔNG đối chiếu CVM của POS → bỏ lọt lừa bước PIN!'
          : isPreplay
          ? 'LỖ HỔNG: Vì POS dùng RNG yếu sinh lại đúng UN=00 00 01 00, ARQC cũ vẫn KHỚP!'
          : 'MAC đối xứng khớp hoàn toàn — xác thực được thẻ và dữ liệu giao dịch.'
        : isPinBypass
        ? 'Phát hiện Cambridge 2010: CVM do POS báo (01) ≠ CVM trong ARQC của thẻ (00)!'
        : 'Vì POS dùng CSPRNG tạo UN mới, ARQC thu trước (pre-play) không còn khớp!',
      isError: !arqcValid,
      isWarning: arqcValid && (isPinBypass || isPreplay),
      formulaNote: arqcValid ? 'ARQC_recv == ARQC_bank' : 'ARQC_recv ≠ ARQC_bank',
    });

    // 5. Issuer Policy Decision + optional ARPC back to card
    const approved = arqcValid && !policyDecline;
    const arcCodeBytes = approved
      ? new Uint8Array([0x30, 0x30]) // "00" Approved
      : new Uint8Array([0x35, 0x31]); // "51" Declined (Insufficient funds / policy)
    const arcText = approved ? '00 (Chấp thuận)' : '51 (Từ chối hạn mức / chính sách)';

    if (arqcValid && opts.sendArpc) {
      const arpcBytes = await this.#computeArpc(bankSk, arqcBytes, arcCodeBytes);
      const cardExpectedArpc = await this.#computeArpc(cardSk, arqcBytes, arcCodeBytes);
      const arpcOk = constantTimeEqual(arpcBytes, cardExpectedArpc);
      steps.push({
        stepNumber: 5,
        from: 'VERIFIER',
        to: 'CARD',
        shortLabel: `Gửi ngược ARPC (${approved ? 'ARC 00' : 'ARC 51'})`,
        detail: arpcOk
          ? `Thẻ kiểm tra ARPC thành công → tin phản hồi đến từ Ngân hàng thật (Mã ${arcText}).`
          : 'ARPC sai!',
        apduHex: `00 82 00 00 0A ${formatHex(arpcBytes)} ${formatHex(arcCodeBytes)}`,
        statusWord: '90 00',
        activeChipZone: 'MAC',
      });
    } else {
      steps.push({
        stepNumber: 5,
        from: 'VERIFIER',
        to: 'TERMINAL',
        shortLabel: approved
          ? 'Cấp phép giao dịch (ARC 00)'
          : !arqcValid
          ? 'Từ chối giao dịch (Lỗi MAC)'
          : 'Từ chối cấp phép (ARC 51)',
        detail: !arqcValid
          ? 'Ngân hàng chặn giao dịch do ARQC không hợp lệ.'
          : policyDecline
          ? 'ARQC ĐÚNG nhưng Ngân hàng từ chối vì tài khoản hết hạn mức — KHÔNG phải lỗi xác thực thẻ!'
          : 'Giao dịch trực tuyến hoàn tất (không kèm ARPC).',
        isError: !approved,
      });
    }

    return {
      mechanism: 'EMV',
      scenarioLabel: isPinBypass
        ? 'EMV · Lừa bước PIN (Cambridge 2010)'
        : isPreplay
        ? 'EMV · Pre-play (RNG yếu)'
        : policyDecline
        ? 'EMV · ARQC đúng nhưng từ chối hạn mức'
        : 'EMV · Thanh toán trực tuyến chuẩn',
      steps,
      verdict: {
        apdu: {
          tone: 'ok',
          badge: 'APDU 90 00',
          headline: `GENERATE AC · ATC #${txAtc}`,
          detail: `UN = ${unHex}`,
        },
        crypto: arqcValid
          ? {
              tone: isPinBypass || isPreplay ? 'warn' : 'ok',
              badge: isPreplay ? 'ARQC CŨ KHỚP!' : 'ARQC HỢP LỆ',
              headline: opts.sendArpc ? 'ARQC + ARPC khớp (MAC)' : 'ARQC khớp (MAC đối xứng)',
              detail: isPinBypass
                ? 'Không phát hiện giả mạo nếu thiếu đối chiếu CVM.'
                : isPreplay
                ? 'Do UN lặp lại bởi RNG đoán trước được.'
                : 'Chứng minh thẻ có khóa phiên & dữ liệu nguyên vẹn.',
            }
          : {
              tone: 'err',
              badge: 'ARQC SAI',
              headline: 'Bằng chứng MAC thất bại',
              detail: isPinBypass
                ? 'Phát hiện sai lệch CVM (POS=01, Thẻ=00).'
                : 'CSPRNG chặn đứng gói Pre-play cũ.',
            },
        policy: approved
          ? isPinBypass || isPreplay
            ? {
                tone: 'warn',
                badge: 'DUYỆT NHẦM!',
                headline: 'Giao dịch lọt qua do lỗ hổng',
                detail: isPinBypass
                  ? 'Bật "Ngân hàng đối chiếu CVM" để chặn.'
                  : 'Đổi RNG của POS sang CSPRNG để chặn.',
              }
            : {
                tone: 'ok',
                badge: 'CẤP PHÉP (00)',
                headline: 'Ngân hàng duyệt thanh toán',
                detail: `${amount.toLocaleString('vi-VN')} ₫`,
              }
          : {
              tone: 'err',
              badge: policyDecline && arqcValid ? 'HẾT HẠN MỨC (51)' : 'TỪ CHỐI',
              headline:
                policyDecline && arqcValid
                  ? 'Từ chối theo chính sách tài khoản'
                  : 'Ngân hàng chặn giao dịch',
              detail:
                policyDecline && arqcValid
                  ? 'Lưu ý Slide 13: đây KHÔNG phải lỗi xác thực thẻ!'
                  : 'Không chấp nhận bằng chứng.',
            },
      },
      summaryNote:
        'Slide 13: EMV trực tuyến dùng MAC đối xứng (ARQC/ARPC), khác hoàn toàn chữ ký số PIV.',
    };
  }
}
