import {
  buildPivGeneralAuthCommand,
  derToP1363,
  explainPivGeneralAuthApdu,
  unwrapPivGeneralAuthResponse,
} from '../../utils/der';
import { bytesToHex, formatHex, hexToBytes, randomBytes } from '../../utils/hex';
import type {
  ProtocolStepEvent,
  SimulationRunResult,
} from '../protocolTypes';
import type { ApduTransport } from '../types';

export type PivKeyRef = '9E' | '9A';
export type PivCertState = 'VALID' | 'EXPIRED' | 'REVOKED_AT_CA';
export type PivAttackMode = 'NONE' | 'STATIC_UID_CLONE' | 'REPLAY' | 'RELAY_NFC' | 'READ_KEY';

export interface PivScenarioOptions {
  keyRef: PivKeyRef;
  certState: PivCertState;
  localCrlSynced: boolean; // false models 18-hour stale revocation cache lag (Slide 8 & 10)
  employeeAuthorized: boolean; // false models department transfer / revoked room ACL (Slide 12)
  distanceBoundEnabled: boolean; // true blocks NFC Relay via RTT measurement (Slide 19)
  attack: PivAttackMode;
}

export class PivSystem {
  #transport: ApduTransport;
  #lastCapturedDerSigHex: string | null = null;
  #lastCapturedKeyRef: PivKeyRef | null = null;

  constructor(transport: ApduTransport) {
    this.#transport = transport;
  }

  get hasCapturedSignature(): boolean {
    return this.#lastCapturedDerSigHex !== null;
  }

  resetCapturedSignature(): void {
    this.#lastCapturedDerSigHex = null;
    this.#lastCapturedKeyRef = null;
  }

  async runAccessCheck(opts: PivScenarioOptions): Promise<SimulationRunResult> {
    const steps: ProtocolStepEvent[] = [];

    // Special Contrast Case: Read Private Key (00 B0 00 00 00 -> 69 82)
    if (opts.attack === 'READ_KEY') {
      const cmdHex = '00 B0 00 00 00';
      const respHex = await this.#transport.transmitAPDU(cmdHex);
      const sw = formatHex(hexToBytes(respHex).slice(-2));
      steps.push({
        stepNumber: 1,
        from: 'ATTACKER',
        to: 'CARD',
        shortLabel: 'Thử đọc Private Key',
        detail: `Kẻ tấn công gửi lệnh ${cmdHex} yêu cầu xuất khóa riêng ${opts.keyRef} ra khỏi chip.`,
        apduHex: cmdHex,
        responseHex: respHex,
        statusWord: sw,
        isError: true,
        activeChipZone: 'BLOCKED',
      });
      return {
        mechanism: 'PIV',
        scenarioLabel: 'Đọc trộm Private Key (00 B0)',
        steps,
        verdict: {
          apdu: {
            tone: 'err',
            badge: `APDU ${sw}`,
            headline: 'Thẻ từ chối đọc khóa',
            detail: 'Security status not satisfied — khóa riêng không được xuất.',
          },
          crypto: {
            tone: 'ok',
            badge: 'KHÓA AN TOÀN',
            headline: 'Private Key nằm trong chip',
            detail: 'extractable = false, không rời vi mạch.',
          },
          policy: {
            tone: 'err',
            badge: 'TỪ CHỐI',
            headline: 'Chặn truy cập trái phép',
            detail: 'Không có bằng chứng mật mã hợp lệ.',
          },
        },
        summaryNote: 'Đọc chứng thư ≠ đọc được khóa riêng (Slide 6 & Khung 1).',
        lastCmdHex: cmdHex,
        lastResHex: respHex,
      };
    }

    // Special Contrast Case: Static UID Read (Slide 3)
    if (opts.attack === 'STATIC_UID_CLONE') {
      const uidCmd = 'FF CA 00 00 00';
      const uidResp = await this.#transport.transmitAPDU(uidCmd);
      const uidBytes = hexToBytes(uidResp);
      const sw = formatHex(uidBytes.slice(-2));
      const uidHex = formatHex(uidBytes.subarray(0, Math.max(0, uidBytes.length - 2)));

      steps.push({
        stepNumber: 1,
        from: 'TERMINAL',
        to: 'CARD',
        shortLabel: 'Đọc UID tĩnh (FF CA)',
        detail: `Đầu đọc ngây thơ chỉ hỏi mã định danh tĩnh từ thẻ: "${uidHex}".`,
        apduHex: uidCmd,
        responseHex: uidResp,
        statusWord: sw,
        activeChipZone: 'CERT',
      });
      steps.push({
        stepNumber: 2,
        from: 'ATTACKER',
        to: 'TERMINAL',
        shortLabel: 'Thẻ giả phát lại UID cũ',
        detail: `Kẻ tấn công sao chép đúng "${uidHex}" sang thẻ trắng — KHÔNG cần Private Key!`,
        isWarning: true,
        formulaNote: `Static UID == ${uidHex}`,
      });
      steps.push({
        stepNumber: 3,
        from: 'VERIFIER',
        to: 'TERMINAL',
        shortLabel: 'Đầu đọc bị đánh lừa!',
        detail: 'Vì chỉ đọc mã tĩnh (không tạo thử thách ký), thẻ giả vẫn qua cửa dễ dàng.',
        isError: true,
      });

      return {
        mechanism: 'PIV',
        scenarioLabel: 'Đọc UID tĩnh vs Thử thách (Slide 3)',
        steps,
        verdict: {
          apdu: {
            tone: 'ok',
            badge: `APDU ${sw}`,
            headline: 'Đọc được mã thẻ tĩnh',
            detail: `UID: ${uidHex}`,
          },
          crypto: {
            tone: 'err',
            badge: 'KHÔNG CÓ BẰNG CHỨNG',
            headline: 'Chưa chứng minh giữ khóa',
            detail: 'Giá trị tĩnh lần nào cũng giống nhau, chép được ngay.',
          },
          policy: {
            tone: 'warn',
            badge: 'MỞ CỬA NHẦM!',
            headline: 'Lỗ hổng xác thực UID',
            detail: 'Cần chuyển sang thử thách–chữ ký số mới (PIV 9E/9A).',
          },
        },
        summaryNote: 'Slide 3: Đọc được mã định danh chưa đủ để tin thẻ.',
        lastCmdHex: uidCmd,
        lastResHex: uidResp,
      };
    }

    // Standard 7+1 Step PIV Flow (Slides 10, 11, 12)
    // Step 1: Read Certificate (Card Authentication Key 9E or PIV Auth 9A)
    const certTag = opts.keyRef === '9A' ? '05' : '01';
    const certCmd = `00 CB 3F FF 05 5C 03 5F C1 ${certTag}`;
    const certResp = await this.#transport.transmitAPDU(certCmd);
    const certBytes = hexToBytes(certResp);
    const certSw = formatHex(certBytes.slice(-2));
    const certSwClean = certSw.replace(/\s+/g, '');

    if (certSwClean !== '9000') {
      steps.push({
        stepNumber: 1,
        from: 'CARD',
        to: 'TERMINAL',
        shortLabel: `Không đọc được chứng thư ${opts.keyRef}`,
        detail: `Thẻ trả mã ${certSw} — hãy cá thể hóa thẻ trước khi xác thực.`,
        apduHex: certCmd,
        responseHex: certResp,
        statusWord: certSw,
        isError: true,
        activeChipZone: 'BLOCKED',
      });
      return {
        mechanism: 'PIV',
        scenarioLabel: `PIV ${opts.keyRef} — Thiếu chứng thư`,
        steps,
        verdict: {
          apdu: {
            tone: 'err',
            badge: `APDU ${certSw}`,
            headline: 'Đọc chứng thư thất bại',
            detail: 'Thẻ chưa được cá thể hóa khóa ECDSA P-256.',
          },
          crypto: {
            tone: 'neutral',
            badge: 'CHƯA CHẠY',
            headline: 'Không có khóa công khai',
            detail: 'Dừng trước khi tạo thử thách.',
          },
          policy: {
            tone: 'err',
            badge: 'TỪ CHỐI',
            headline: 'Không mở cửa',
            detail: 'Thiếu căn cứ tin cậy.',
          },
        },
        summaryNote: 'Không thể tạo thử thách khi chưa có chứng thư hợp lệ.',
        lastCmdHex: certCmd,
        lastResHex: certResp,
      };
    }

    const rawPubBytes = new Uint8Array(certBytes.subarray(0, certBytes.length - 2));
    const certPublicKey = await globalThis.crypto.subtle.importKey(
      'raw',
      rawPubBytes,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );

    steps.push({
      stepNumber: 1,
      from: 'CARD',
      to: 'VERIFIER',
      shortLabel: `Đọc chứng thư ${opts.keyRef}`,
      detail: `Đầu đọc đọc chứng thư chứa khóa công khai (pk ${opts.keyRef}, 65B) và chuyển cho Bên xác minh.`,
      apduHex: certCmd,
      responseHex: certResp,
      statusWord: certSw,
      activeChipZone: 'CERT',
    });

    // Step 2: Verifier checks Certificate Trust Chain, Expiry, and CRL Revocation (with 18h cache lag!)
    let certCheckPassed = true;
    let certNote = 'Chuỗi tin cậy hợp lệ, còn hạn và chưa thu hồi.';
    let certWarning = false;

    if (opts.certState === 'EXPIRED') {
      certCheckPassed = false;
      certNote = 'Chứng thư đã hết hạn! Dừng ngay trước khi tạo thử thách (không có căn cứ tin pk).';
    } else if (opts.certState === 'REVOKED_AT_CA') {
      if (opts.localCrlSynced) {
        certCheckPassed = false;
        certNote = 'Chứng thư đã bị CA thu hồi (CRL đồng bộ). Dừng ngay trước khi gửi thử thách!';
      } else {
        certCheckPassed = true;
        certWarning = true;
        certNote =
          'CẢNH BÁO CACHE 18H: CA đã thu hồi nhưng bản lưu CRL cục bộ ở cửa chưa cập nhật → vẫn cho đi tiếp!';
      }
    }

    steps.push({
      stepNumber: 2,
      from: 'VERIFIER',
      to: 'VERIFIER',
      shortLabel: certCheckPassed
        ? certWarning
          ? 'Chứng thư: Trễ CRL 18h!'
          : 'Kiểm tra chứng thư: Đạt'
        : 'Từ chối chứng thư (Dừng)',
      detail: certNote,
      isError: !certCheckPassed,
      isWarning: certWarning,
      formulaNote:
        opts.certState === 'REVOKED_AT_CA' && !opts.localCrlSynced
          ? 'CA=REVOKED, LocalCRL=STALE (<18h)'
          : `Cert=${opts.certState}`,
    });

    if (!certCheckPassed) {
      return {
        mechanism: 'PIV',
        scenarioLabel: `PIV ${opts.keyRef} — Từ chối chứng thư`,
        steps,
        verdict: {
          apdu: {
            tone: 'ok',
            badge: 'APDU 90 00',
            headline: 'Đọc chứng thư thành công',
            detail: 'Chứng thư đọc được từ thẻ bình thường.',
          },
          crypto: {
            tone: 'err',
            badge: 'CHỨNG THƯ LỖI',
            headline: opts.certState === 'EXPIRED' ? 'Chứng thư hết hạn' : 'Chứng thư đã thu hồi',
            detail: 'Dừng trước bước tạo thử thách — không có căn cứ tin pk.',
          },
          policy: {
            tone: 'err',
            badge: 'TỪ CHỐI',
            headline: 'Không mở cửa',
            detail: 'Từ chối ngay từ bước ② kiểm tra chứng thư.',
          },
        },
        summaryNote: 'Slide 10: Từ chối chứng thư và từ chối chữ ký trả lời hai câu hỏi khác nhau.',
        lastCmdHex: certCmd,
        lastResHex: certResp,
      };
    }

    // Step 3: Verifier generates fresh challenge m (16B) and hashes h = SHA-256(m) (32B)
    const challengeM = randomBytes(16);
    const challengeHex = bytesToHex(challengeM);
    const hashBuf = await globalThis.crypto.subtle.digest('SHA-256', challengeM);
    const hash32 = new Uint8Array(hashBuf);
    const hashHex = bytesToHex(hash32);

    steps.push({
      stepNumber: 3,
      from: 'VERIFIER',
      to: 'VERIFIER',
      shortLabel: 'Tạo m & băm h = SHA-256(m)',
      detail: `Tạo thử thách mới m (${challengeHex.slice(0, 12)}…) và băm thành h dài 32 byte.`,
      formulaNote: `h = SHA-256(${challengeHex.slice(0, 8)}…)`,
    });

    // Step 4: Send exact Slide 11 GENERAL AUTHENTICATE APDU (00 87 11 [9E|9A] 26 7C 24 82 00 81 20 || h || 00)
    const genAuthCmd = buildPivGeneralAuthCommand(opts.keyRef, hash32);
    const isRelay = opts.attack === 'RELAY_NFC';
    const simulatedRttMs = isRelay ? 185 : 12;

    steps.push({
      stepNumber: 4,
      from: isRelay ? 'ATTACKER' : 'TERMINAL',
      to: 'CARD',
      shortLabel: isRelay
        ? `Chuyển tiếp Relay (00 87 ${opts.keyRef})`
        : `GENERAL AUTHENTICATE (${opts.keyRef})`,
      detail: isRelay
        ? 'Proxy ở cửa chuyển tiếp lệnh h sang điện thoại Mole đặt gần thẻ nạn nhân (RTT tăng lên ~185ms)!'
        : `Gửi 00 87 11 ${opts.keyRef} 26 | 7C 24 82 00 81 20 || h | 00 xuống thẻ.`,
      apduHex: genAuthCmd,
      isWarning: isRelay,
      activeChipZone: opts.keyRef === '9A' ? 'PIN' : 'SIGN',
    });

    // Step 5 & 6: Chip signs h inside secure hardware (returns 7C L1 82 L2 || σ_DER || 90 00)
    const genAuthResp = await this.#transport.transmitAPDU(genAuthCmd);
    const respBytes = hexToBytes(genAuthResp);
    const swFormatted = formatHex(respBytes.slice(-2));
    const swClean = swFormatted.replace(/\s+/g, '');
    const breakdown = explainPivGeneralAuthApdu(genAuthCmd, genAuthResp);

    if (swClean !== '9000') {
      const reason =
        swClean === '6982'
          ? 'Khóa 9A (PKI-AUTH) yêu cầu xác thực PIN trước trên RAM (69 82)!'
          : swClean === '6983'
          ? 'Thẻ đang bị khóa PIN (69 83) — cần mở khóa bằng PUK!'
          : swClean === '6985'
          ? 'Thẻ chưa được cá thể hóa cặp khóa (69 85).'
          : `Thẻ trả về mã lỗi ${swFormatted}.`;

      steps.push({
        stepNumber: 5,
        from: 'CARD',
        to: 'TERMINAL',
        shortLabel: `Chip từ chối ký (${swFormatted})`,
        detail: reason,
        responseHex: genAuthResp,
        statusWord: swFormatted,
        isError: true,
        activeChipZone: swClean === '6983' ? 'BLOCKED' : 'PIN',
      });

      return {
        mechanism: 'PIV',
        scenarioLabel: `PIV ${opts.keyRef} — Chip chặn ký (${swFormatted})`,
        steps,
        verdict: {
          apdu: {
            tone: 'err',
            badge: `APDU ${swFormatted}`,
            headline: 'Lệnh ký bị thẻ từ chối',
            detail: reason,
          },
          crypto: {
            tone: 'neutral',
            badge: 'CHƯA CÓ CHỮ KÝ',
            headline: 'Chip không sinh σ',
            detail: 'Chính sách khóa bên trong vi mạch đã chặn.',
          },
          policy: {
            tone: 'err',
            badge: 'TỪ CHỐI',
            headline: 'Không mở cửa',
            detail:
              opts.keyRef === '9A'
                ? 'Hãy nhập PIN 1234 (Xác thực PIN) để mở khóa 9A.'
                : 'Không có bằng chứng mật mã.',
          },
        },
        pivByteBreakdown: breakdown,
        lastCmdHex: genAuthCmd,
        lastResHex: genAuthResp,
        challengeHex,
        hashHex,
        summaryNote: 'Slide 12: Khóa 9A (PKI-AUTH) yêu cầu PIN trên RAM mới ký được.',
      };
    }

    // Parse 7C L1 82 L2 || σ_DER
    const respBody = respBytes.subarray(0, respBytes.length - 2);
    let derSigBytes = unwrapPivGeneralAuthResponse(respBody);

    steps.push({
      stepNumber: 5,
      from: 'CARD',
      to: 'CARD',
      shortLabel: `Chip ký bằng khóa riêng ${opts.keyRef}`,
      detail:
        opts.keyRef === '9E'
          ? 'Khóa 9E (PKI-CAK) KHÔNG yêu cầu PIN — chip ký ngay bằng sk_9E.'
          : 'RAM đã có PIN OK — chip ký bằng sk_9A.',
      activeChipZone: 'SIGN',
      formulaNote: `σ = Sign(sk_${opts.keyRef}, h)`,
    });

    const isReplay = opts.attack === 'REPLAY';
    if (isReplay) {
      if (this.#lastCapturedDerSigHex) {
        derSigBytes = hexToBytes(this.#lastCapturedDerSigHex);
      } else {
        // Flip 1 byte in DER signature to visibly demonstrate mismatch if no prior signature saved
        const copy = new Uint8Array(derSigBytes);
        copy[copy.length - 1] ^= 0xff;
        derSigBytes = copy;
      }
    } else {
      this.#lastCapturedDerSigHex = bytesToHex(derSigBytes);
      this.#lastCapturedKeyRef = opts.keyRef;
    }

    const sigHex = bytesToHex(derSigBytes);
    const sigPreview = `${sigHex.slice(0, 14)}…${sigHex.slice(-10)}`;

    steps.push({
      stepNumber: 6,
      from: isRelay ? 'ATTACKER' : 'CARD',
      to: 'VERIFIER',
      shortLabel: isReplay
        ? `Replay σ cũ (ATC cũ) · 90 00`
        : `Phản hồi σ_DER (${derSigBytes.length}B) · 90 00`,
      detail: isReplay
        ? `Kẻ tấn công ghi đè chữ ký cũ (khóa ${this.#lastCapturedKeyRef ?? opts.keyRef}) vào phản hồi! Lưu ý mã APDU vẫn là 90 00.`
        : `Trả về 7C L1 82 L2 || σ_DER kèm SW = 90 00 (lệnh chạy xong — CHƯA phải xác thực xong!).`,
      responseHex: genAuthResp,
      statusWord: '90 00',
      isWarning: isReplay || isRelay,
    });

    // Step 7: Verifier executes Verify(pk, m, σ)
    let verifyAccepted = false;
    try {
      const rs64 = derToP1363(derSigBytes);
      verifyAccepted = await globalThis.crypto.subtle.verify(
        { name: 'ECDSA', hash: { name: 'SHA-256' } },
        certPublicKey,
        rs64,
        hash32
      );
    } catch {
      verifyAccepted = false;
    }

    steps.push({
      stepNumber: 7,
      from: 'VERIFIER',
      to: 'VERIFIER',
      shortLabel: verifyAccepted
        ? 'Verify(pk, m, σ) = ACCEPT'
        : 'Verify(pk, m, σ) = REJECT',
      detail: verifyAccepted
        ? isRelay
          ? `CHỮ KÝ THẬT VẪN ĐÚNG! Thẻ nạn nhân đã ký đúng h mới (nhưng RTT = ${simulatedRttMs}ms bất thường!).`
          : 'Chữ ký σ khớp hoàn toàn với thử thách m mới và khóa công khai pk trong chứng thư.'
        : 'Phát hiện Replay/giả mạo: chữ ký cũ σ được ký cho thử thách khác nên Verify(pk, m, σ) thất bại!',
      isError: !verifyAccepted,
      isWarning: verifyAccepted && isRelay,
      formulaNote: verifyAccepted
        ? `Verify(pk, m, σ) = accept`
        : `Verify(pk, m_new, σ_old) = reject`,
    });

    // Step 8: Separate Policy & User Verification Decision (Slide 12 & 19)
    let policyTone: 'ok' | 'err' | 'warn' = 'ok';
    let policyBadge = 'MỞ CỬA';
    let policyHeadline = 'Cho phép vào khu vực';
    let policyDetail =
      opts.keyRef === '9A'
        ? 'Đã xác thực thẻ + xác minh PIN chủ thẻ + kiểm tra quyền.'
        : 'Đã xác thực thẻ 9E + tra quyền hợp lệ (lưu ý: chưa xác minh người cầm thẻ).';

    if (!verifyAccepted) {
      policyTone = 'err';
      policyBadge = 'TỪ CHỐI';
      policyHeadline = 'Chặn đứng Replay / Giả mạo';
      policyDetail = 'Dù APDU báo 90 00, chữ ký không hợp lệ cho thử thách mới.';
    } else if (isRelay && opts.distanceBoundEnabled) {
      policyTone = 'err';
      policyBadge = 'CHẶN RELAY';
      policyHeadline = `Vượt ngưỡng RTT (${simulatedRttMs}ms > 50ms)`;
      policyDetail = 'Giới hạn khoảng cách NFC đã phát hiện đầu đọc chuyển tiếp!';
    } else if (isRelay && !opts.distanceBoundEnabled) {
      policyTone = 'warn';
      policyBadge = 'BỊ LỪA RELAY!';
      policyHeadline = `Chữ ký thật → MỞ CỬA NHẦM (${simulatedRttMs}ms)`;
      policyDetail =
        'Thử thách mới KHÔNG tự chống Relay! Bật "Giới hạn khoảng cách NFC" hoặc dùng khóa 9A + PIN.';
    } else if (!opts.employeeAuthorized) {
      policyTone = 'err';
      policyBadge = 'TỪ CHỐI QUYỀN';
      policyHeadline = 'Chữ ký đúng nhưng KHÔNG có quyền';
      policyDetail = 'Nhân viên đã đổi nhiệm vụ — chính sách cửa từ chối dù thẻ hợp lệ.';
    } else if (certWarning) {
      policyTone = 'warn';
      policyBadge = 'RỦI RO CACHE 18H';
      policyHeadline = 'Mở cửa nhầm cho thẻ đã thu hồi!';
      policyDetail = 'CA đã thu hồi chứng thư nhưng cửa chưa đồng bộ CRL cục bộ.';
    } else if (opts.keyRef === '9E') {
      policyTone = 'warn';
      policyBadge = 'MỞ CỬA (CHỈ THẺ)';
      policyHeadline = 'Chưa xác minh người cầm thẻ';
      policyDetail = 'Ai nhặt được thẻ còn hạn đều qua được khóa 9E (không yêu cầu PIN).';
    }

    steps.push({
      stepNumber: 8,
      from: 'VERIFIER',
      to: 'TERMINAL',
      shortLabel: policyHeadline,
      detail: policyDetail,
      isError: policyTone === 'err',
      isWarning: policyTone === 'warn',
    });

    return {
      mechanism: 'PIV',
      scenarioLabel: `PIV ${opts.keyRef}${isReplay ? ' · Replay' : isRelay ? ' · Relay NFC' : ''}`,
      steps,
      verdict: {
        apdu: {
          tone: 'ok',
          badge: 'APDU 90 00',
          headline: 'Lệnh đã chạy xong trên chip',
          detail: 'Mã 90 00 CHỈ báo giao tiếp/thực thi APDU thành công.',
        },
        crypto: verifyAccepted
          ? {
              tone: isRelay || certWarning ? 'warn' : 'ok',
              badge: certWarning ? 'CRL TRỄ 18H' : 'VERIFY = ACCEPT',
              headline: isRelay ? 'Chữ ký thật vẫn hợp lệ!' : 'Chữ ký ECDSA hợp lệ',
              detail: isRelay
                ? `Thẻ nạn nhân ký đúng thử thách mới (RTT ${simulatedRttMs}ms).`
                : `Khớp khóa ${opts.keyRef} · ${sigPreview}`,
            }
          : {
              tone: 'err',
              badge: 'VERIFY = REJECT',
              headline: 'Chữ ký không khớp thử thách mới',
              detail: 'Replay bị chặn bởi thử thách m mới của bên xác minh.',
            },
        policy: {
          tone: policyTone,
          badge: policyBadge,
          headline: policyHeadline,
          detail: policyDetail,
        },
      },
      pivByteBreakdown: breakdown,
      lastCmdHex: genAuthCmd,
      lastResHex: genAuthResp,
      challengeHex,
      hashHex,
      signaturePreview: sigPreview,
      rttMs: simulatedRttMs,
      summaryNote:
        'Slide 12 & 19: APDU 90 00 ≠ Verify = accept ≠ xác minh người dùng ≠ cấp quyền.',
    };
  }
}
