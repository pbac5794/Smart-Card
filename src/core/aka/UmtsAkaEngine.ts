import {
  bytesToHex,
  constantTimeEqual,
  formatHex,
  randomBytes,
} from '../../utils/hex';
import type {
  ProtocolStepEvent,
  SimulationRunResult,
} from '../protocolTypes';

export interface AkaWindowState {
  slotIndex: number;
  seqMsSlot: number; // SEQ_MS(i) = 100 (Slide 15)
  seqMsMax: number; // SEQ_MS max = 105 (Slide 15)
  delta: number; // Δ = 8 (Slide 15)
  ageLimit: number; // L = 6 (Slide 15)
}

export interface AkaRunOptions {
  candidateSeq: number;
  tamperMac: boolean;
}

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

function encodeSeqTag(label: string, seq: number, rand: Uint8Array): Uint8Array<ArrayBuffer> {
  const enc = new TextEncoder().encode(`${label}:${seq}:`);
  const out = new Uint8Array(new ArrayBuffer(enc.length + rand.length));
  out.set(enc, 0);
  out.set(rand, enc.length);
  return out;
}

/**
 * UMTS USIM AKA Engine matching Slides 14–15 and Report section 3.5 exact formulas & numbers:
 * Initial array state: SEQ_MS(i) = 100, SEQ_MS = 105, Δ = 8, L = 6.
 * ServingNetwork NEVER receives long-term key K!
 */
export class UmtsAkaEngine {
  #homeKeyK: Uint8Array<ArrayBuffer>;
  #usimKeyK: Uint8Array<ArrayBuffer>;
  #state: AkaWindowState = {
    slotIndex: 0,
    seqMsSlot: 100,
    seqMsMax: 105,
    delta: 8,
    ageLimit: 6,
  };

  constructor() {
    const k = randomBytes(16);
    this.#homeKeyK = new Uint8Array(k);
    this.#usimKeyK = new Uint8Array(k);
  }

  getWindowState(): AkaWindowState {
    return { ...this.#state };
  }

  resetWindowState(): AkaWindowState {
    this.#state = {
      slotIndex: 0,
      seqMsSlot: 100,
      seqMsMax: 105,
      delta: 8,
      ageLimit: 6,
    };
    return this.getWindowState();
  }

  async runAka(opts: AkaRunOptions): Promise<SimulationRunResult> {
    const steps: ProtocolStepEvent[] = [];
    const seq = Math.max(0, Math.floor(opts.candidateSeq));
    const rand = randomBytes(16);
    const randHex = bytesToHex(rand);

    // Step 1: Home Network (holds K) generates (RAND, AUTN, XRES, CK, IK)
    const macHome = (await hmacSha256(this.#homeKeyK, encodeSeqTag('f1', seq, rand))).slice(0, 8);
    const xres = (await hmacSha256(this.#homeKeyK, encodeSeqTag('f2', 0, rand))).slice(0, 8);
    const ck = (await hmacSha256(this.#homeKeyK, encodeSeqTag('f3', 0, rand))).slice(0, 16);
    const ik = (await hmacSha256(this.#homeKeyK, encodeSeqTag('f4', 0, rand))).slice(0, 16);

    const macOnWire = new Uint8Array(macHome);
    if (opts.tamperMac) {
      macOnWire[0] ^= 0xff; // Flip bits to break MAC check (Check 1)
    }

    steps.push({
      stepNumber: 1,
      from: 'VERIFIER',
      to: 'TERMINAL',
      shortLabel: 'Mạng nhà cấp vector xác thực',
      detail: `Mạng nhà (giữ K) tạo bộ (RAND, AUTN[SEQ=${seq}], XRES, CK, IK) gửi cho Mạng phục vụ (KHÔNG gửi K!).`,
      formulaNote: `RAND=${randHex.slice(0, 10)}…, SEQ=${seq}`,
    });

    // Step 2: Serving Network forwards RAND + AUTN to USIM
    const authCmd = `00 88 00 81 22 10 ${formatHex(rand.subarray(0, 6))}… 10 [AUTN:${formatHex(macOnWire.subarray(0, 4))}…]`;
    steps.push({
      stepNumber: 2,
      from: opts.tamperMac ? 'ATTACKER' : 'TERMINAL',
      to: 'CARD',
      shortLabel: opts.tamperMac
        ? 'Sửa MAC trong AUTN → USIM'
        : `Gửi RAND & AUTN (SEQ=${seq})`,
      detail: opts.tamperMac
        ? 'Kẻ tấn công làm sai lệch trường MAC trong gói AUTN trước khi chuyển tới USIM.'
        : 'Mạng phục vụ chuyển RAND và AUTN xuống thẻ USIM.',
      apduHex: authCmd,
      isWarning: opts.tamperMac,
      activeChipZone: 'MAC',
    });

    // Step 3a: USIM Check 1 — Verify MAC = XMAC
    const xmac = (await hmacSha256(this.#usimKeyK, encodeSeqTag('f1', seq, rand))).slice(0, 8);
    const macOk = constantTimeEqual(xmac, macOnWire);

    if (!macOk) {
      steps.push({
        stepNumber: 3,
        from: 'CARD',
        to: 'TERMINAL',
        shortLabel: 'Kiểm tra 1: MAC SAI → DỪNG',
        detail: 'XMAC = f1_K(SQN || RAND || AMF) ≠ MAC. Dữ liệu không đến từ mạng nhà — dừng ngay lượt xác thực!',
        responseHex: '98 62',
        statusWord: '98 62',
        isError: true,
        activeChipZone: 'BLOCKED',
        formulaNote: 'XMAC ≠ MAC (Lỗi xác thực mạng)',
      });
      return {
        mechanism: 'AKA',
        scenarioLabel: 'UMTS AKA · Lỗi MAC (Sai nguồn)',
        steps,
        verdict: {
          apdu: {
            tone: 'err',
            badge: 'APDU 98 62',
            headline: 'USIM báo lỗi xác thực mạng',
            detail: 'Khác hoàn toàn với lỗi đồng bộ SQN.',
          },
          crypto: {
            tone: 'err',
            badge: 'XMAC ≠ MAC',
            headline: 'Kiểm tra ① thất bại',
            detail: 'Chưa xét đến số thứ tự SQN.',
          },
          policy: {
            tone: 'err',
            badge: 'TỪ CHỐI',
            headline: 'Ngừng kết nối ngay',
            detail: 'Không sinh RES, CK hay IK.',
          },
        },
        summaryNote: 'Slide 15: MAC đúng chứng minh nguồn mạng nhà; lỗi MAC là dừng ngay.',
      };
    }

    // Step 3b: USIM Check 2 — Verify SQN freshness (Formula 4: seqMsSlot < SEQ <= seqMsMax + Δ AND seqMsMax - SEQ < L)
    const { seqMsSlot, seqMsMax, delta, ageLimit } = this.#state;
    const lowerOk = seq > seqMsSlot;
    const upperOk = seq <= seqMsMax + delta;
    const ageOk = seqMsMax - seq < ageLimit;
    const sqnOk = lowerOk && upperOk && ageOk;

    if (!sqnOk) {
      let reason = '';
      if (!lowerOk) {
        reason = `SEQ=${seq} ≤ SEQ_MS(i)=${seqMsSlot} (giá trị đã dùng / lặp lại AUTN cũ!).`;
      } else if (!upperOk) {
        reason = `SEQ=${seq} > SEQ_MS + Δ = ${seqMsMax + delta} (bước nhảy quá lớn).`;
      } else {
        reason = `SEQ_MS - SEQ = ${seqMsMax - seq} ≥ L (${ageLimit}) (quá cũ).`;
      }

      steps.push({
        stepNumber: 3,
        from: 'CARD',
        to: 'TERMINAL',
        shortLabel: `MAC ĐÚNG · SQN=${seq} LỖI ĐỒNG BỘ`,
        detail: `Kiểm tra ① MAC đạt, nhưng Kiểm tra ② thất bại: ${reason} Gửi báo lỗi đồng bộ (AUTS) về mạng nhà.`,
        responseHex: 'DC 0E [AUTS] 90 00',
        statusWord: '90 00',
        isWarning: true,
        activeChipZone: 'SQN',
        formulaNote: `${seqMsSlot} < ${seq} ≤ ${seqMsMax + delta}, ${seqMsMax}-${seq} < ${ageLimit} → FALSE`,
      });

      return {
        mechanism: 'AKA',
        scenarioLabel: `UMTS AKA · SEQ=${seq} Lỗi đồng bộ`,
        steps,
        verdict: {
          apdu: {
            tone: 'ok',
            badge: 'APDU 90 00 (AUTS)',
            headline: 'USIM trả gói đồng bộ AUTS',
            detail: 'Báo lỗi đồng bộ về mạng nhà.',
          },
          crypto: {
            tone: 'warn',
            badge: 'MAC ĐÚNG · SQN SAI',
            headline: `Phát hiện SEQ=${seq} không mới`,
            detail: reason,
          },
          policy: {
            tone: 'err',
            badge: 'YÊU CẦU RESYNC',
            headline: 'Chưa chấp nhận lượt xác thực',
            detail: 'Phân biệt rõ lỗi đồng bộ với lỗi MAC (Slide 15).',
          },
        },
        summaryNote:
          'Slide 15: Chỉ kiểm tra MAC thì kẻ tấn công phát lại được AUTN cũ!',
      };
    }

    // Update SQN array state
    this.#state.seqMsSlot = seq;
    if (seq > this.#state.seqMsMax) {
      this.#state.seqMsMax = seq;
    }

    // Step 4: USIM computes RES, CK, IK
    const res = (await hmacSha256(this.#usimKeyK, encodeSeqTag('f2', 0, rand))).slice(0, 8);
    steps.push({
      stepNumber: 3,
      from: 'CARD',
      to: 'CARD',
      shortLabel: `MAC ĐÚNG & SQN=${seq} ĐẠT`,
      detail: `${seqMsSlot} < ${seq} ≤ ${seqMsMax + delta} và ${seqMsMax} − ${seq} = ${
        seqMsMax - seq
      } < ${ageLimit} → Cập nhật ô SEQ_MS(i)=${seq}, tính RES/CK/IK.`,
      activeChipZone: 'SQN',
      formulaNote: `${seqMsSlot} < ${seq} ≤ ${seqMsMax + delta} ✓`,
    });

    steps.push({
      stepNumber: 4,
      from: 'CARD',
      to: 'TERMINAL',
      shortLabel: `Trả RES (${bytesToHex(res).slice(0, 8)}…)`,
      detail: 'USIM trả đáp ứng RES cho Mạng phục vụ (giữ bí mật khóa K trong thẻ).',
      responseHex: `DB 08 ${formatHex(res)} 90 00`,
      statusWord: '90 00',
    });

    // Step 5: Serving Network verifies RES === XRES (without knowing K!)
    const resMatch = constantTimeEqual(res, xres);
    steps.push({
      stepNumber: 5,
      from: 'TERMINAL',
      to: 'TERMINAL',
      shortLabel: resMatch ? 'So sánh: RES = XRES ✓' : 'RES ≠ XRES',
      detail: `Mạng phục vụ xác nhận thuê bao thành công mà KHÔNG cần biết khóa K! Thiết lập CK=${bytesToHex(ck).slice(0, 8)}…, IK=${bytesToHex(ik).slice(0, 8)}….`,
      isError: !resMatch,
      formulaNote: 'RES = XRES → Dùng CK (mã hóa) & IK (toàn vẹn)',
    });

    return {
      mechanism: 'AKA',
      scenarioLabel: `UMTS AKA · SEQ=${seq} Chấp nhận`,
      steps,
      verdict: {
        apdu: {
          tone: 'ok',
          badge: 'APDU 90 00',
          headline: 'Trao đổi AKA hoàn tất',
          detail: `SEQ_MS(i) đã cập nhật lên ${this.#state.seqMsSlot}`,
        },
        crypto: {
          tone: 'ok',
          badge: 'MAC + SQN + RES ✓',
          headline: 'Xác thực hai phía thành công',
          detail: `CK=${bytesToHex(ck).slice(0, 8)}… | IK=${bytesToHex(ik).slice(0, 8)}…`,
        },
        policy: {
          tone: 'ok',
          badge: 'KẾT NỐI AN TOÀN',
          headline: 'Mạng phục vụ tin thuê bao',
          detail: 'Không lộ khóa K; lưu ý AUTN do mạng nhà tạo (Slide 14).',
        },
      },
      summaryNote:
        seq < seqMsMax
          ? `SEQ=${seq} vẫn được nhận dù nhỏ hơn mức cao nhất ${seqMsMax} vì lớn hơn ô ${seqMsSlot}!`
          : 'AKA vừa xác thực hai phía vừa thiết lập cặp khóa phiên CK, IK.',
    };
  }
}
