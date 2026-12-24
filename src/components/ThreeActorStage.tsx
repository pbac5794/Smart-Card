import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  CreditCard,
  Database,
  HardDrive,
  KeyRound,
  Lock,
  Radio,
  RotateCcw,
  Server,
  ShieldCheck,
  ShieldOff,
  Skull,
  Unlock,
  Wifi,
  Zap,
  ZapOff,
} from 'lucide-react';
import type {
  MechanismId,
  ProtocolStepEvent,
  SimulationRunResult,
} from '../core/protocolTypes';
import type {
  ChipDebugSnapshot,
  PinVerifyResult,
  UnblockResult,
} from '../core/types';
import type { PivCertState, PivKeyRef } from '../core/piv/PivSystem';
import type { AkaWindowState } from '../core/aka/UmtsAkaEngine';
import type { MifareSnapshot } from '../core/mifare/MifareEv1Engine';
import { shortenHex } from '../utils/hex';

interface ThreeActorStageProps {
  mechanism: MechanismId;
  chipSnapshot: ChipDebugSnapshot;
  runResult: SimulationRunResult | null;
  visibleStepCount: number;
  // PIV controls
  pivKeyRef: PivKeyRef;
  onPivKeyRefChange: (k: PivKeyRef) => void;
  pivCertState: PivCertState;
  onPivCertStateChange: (s: PivCertState) => void;
  pivCrlSynced: boolean;
  onPivCrlSyncedChange: (v: boolean) => void;
  pivAuthorized: boolean;
  onPivAuthorizedChange: (v: boolean) => void;
  pivDistanceBound: boolean;
  onPivDistanceBoundChange: (v: boolean) => void;
  // PIN / PUK
  pinInput: string;
  onPinInputChange: (v: string) => void;
  pukInput: string;
  onPukInputChange: (v: string) => void;
  pinFeedback: PinVerifyResult | null;
  pukFeedback: UnblockResult | null;
  onVerifyPin: () => void;
  onUnblockPuk: () => void;
  // EMV controls
  emvAmount: string;
  onEmvAmountChange: (v: string) => void;
  emvPolicyApprove: boolean;
  onEmvPolicyApproveChange: (v: boolean) => void;
  emvSendArpc: boolean;
  onEmvSendArpcChange: (v: boolean) => void;
  emvCheckCvm: boolean;
  onEmvCheckCvmChange: (v: boolean) => void;
  emvRngMode: 'CSPRNG' | 'WEAK_PREDICTABLE';
  onEmvRngModeChange: (v: 'CSPRNG' | 'WEAK_PREDICTABLE') => void;
  // AKA controls
  akaState: AkaWindowState;
  akaCandidateSeq: string;
  onAkaCandidateSeqChange: (v: string) => void;
  akaTamperMac: boolean;
  onAkaTamperMacChange: (v: boolean) => void;
  onAkaResetSqn: () => void;
  // MIFARE controls
  mifareSnapshot: MifareSnapshot;
  mifareUsePwd: boolean;
  onMifareUsePwdChange: (v: boolean) => void;
  onMifareIssue: () => void;
  onMifareIncrCounter: () => void;
  isBusy: boolean;
}

const CIRCLED_NUMS = ['①', '②', '③', '④', '⑤', '⑥', '⑦', '⑧'];

function actorMeta(mechanism: MechanismId) {
  switch (mechanism) {
    case 'PIV':
      return {
        leftTitle: 'Bên xác minh (Hệ thống cửa)',
        leftSub: 'CA / CRL & Chính sách phòng ban',
        leftKey: 'Dùng pk trong chứng thư (KHÔNG giữ sk)',
        midTitle: 'Thiết bị đầu cuối (Đầu đọc cửa)',
        midSub: 'Chuyển tiếp lệnh APDU',
        midKey: 'Không giữ khóa bí mật',
        rightTitle: 'Thẻ PIV (Vi mạch)',
        rightSub: 'Dual interface · 9E & 9A ECDSA P-256',
      };
    case 'EMV':
      return {
        leftTitle: 'Tổ chức phát hành (Ngân hàng)',
        leftSub: 'Xác thực MAC & Hạn mức tài khoản',
        leftKey: 'Giữ khóa đối xứng MK & chính sách',
        midTitle: 'Thiết bị thanh toán (Máy POS)',
        midSub: 'Tạo UN & chuyển tiếp ARQC/ARPC',
        midKey: 'Không giữ khóa bí mật',
        rightTitle: 'Thẻ Chip EMV (Tiếp xúc)',
        rightSub: 'Tính ARQC / kiểm ARPC bằng MAC',
      };
    case 'AKA':
      return {
        leftTitle: 'Mạng nhà (Home Network / AuC)',
        leftSub: 'Sinh vector RAND, AUTN, XRES, CK, IK',
        leftKey: 'Quản lý khóa dài hạn K',
        midTitle: 'Mạng phục vụ (Serving Network)',
        midSub: 'So sánh RES = XRES',
        midKey: 'KHÔNG nhận khóa dài hạn K!',
        rightTitle: 'Thẻ USIM (Vi mạch 3G)',
        rightSub: 'Giữ K + mảng cửa sổ SEQ_MS',
      };
    case 'MIFARE':
      return {
        leftTitle: 'Hệ thống Cổng vé',
        leftSub: 'Quyết định nghiệp vụ vé lượt',
        leftKey: 'Tự kiểm tra trạng thái ĐÃ DÙNG',
        midTitle: 'Đầu đọc Vô tuyến (NFC 13.56MHz)',
        midSub: 'Cấp nguồn RF & đọc/ghi trang 4B',
        midKey: 'Không tạo thử thách mật mã',
        rightTitle: 'MIFARE Ultralight EV1',
        rightSub: 'Thẻ nhớ cố định (KHÔNG có CPU)',
      };
  }
}

export function ThreeActorStage(props: ThreeActorStageProps) {
  const {
    mechanism,
    chipSnapshot,
    runResult,
    visibleStepCount,
  } = props;
  const { eeprom, ram, isInserted } = chipSnapshot;
  const meta = actorMeta(mechanism);

  const shownSteps: ProtocolStepEvent[] = runResult
    ? runResult.steps.slice(0, visibleStepCount)
    : [];
  const activeStep: ProtocolStepEvent | null =
    shownSteps.length > 0 ? shownSteps[shownSteps.length - 1] : null;
  const activeZone = activeStep?.activeChipZone ?? null;
  const hasAttackerStep = shownSteps.some((s) => s.from === 'ATTACKER');
  const showPukPanel =
    mechanism === 'PIV' && isInserted && eeprom.isBlocked;

  const isLink1Active =
    activeStep !== null &&
    ((activeStep.from === 'VERIFIER' && activeStep.to === 'TERMINAL') ||
      (activeStep.from === 'TERMINAL' && activeStep.to === 'VERIFIER') ||
      (activeStep.from === 'CARD' && activeStep.to === 'VERIFIER') ||
      (activeStep.from === 'VERIFIER' && activeStep.to === 'CARD'));

  const isLink2Active =
    activeStep !== null &&
    ((activeStep.from === 'TERMINAL' && activeStep.to === 'CARD') ||
      (activeStep.from === 'CARD' && activeStep.to === 'TERMINAL') ||
      (activeStep.from === 'ATTACKER' && activeStep.to === 'CARD') ||
      (activeStep.from === 'CARD' && activeStep.to === 'VERIFIER') ||
      (activeStep.from === 'VERIFIER' && activeStep.to === 'CARD'));

  const ramPinText = !isInserted
    ? 'ĐÃ XÓA (NGẮT NGUỒN)'
    : ram.isPinVerified
    ? 'PIN OK'
    : 'Chưa mở khóa';

  const ramSessionText = !isInserted
    ? 'ĐÃ XÓA (NGẮT NGUỒN)'
    : !eeprom.isPersonalized || !ram.sessionKeyHex
    ? '—'
    : `${ram.sessionKeyHex.slice(0, 10)}…`;

  return (
    <section className="stage-wrapper" aria-label="Sân khấu mô phỏng 3 thực thể">
      <div className="three-actor-grid">
        {/* ACTOR 1: Verifier / Bank / Home Network / Gate System */}
        <div
          className={`actor-card actor-verifier ${
            activeStep?.from === 'VERIFIER' || activeStep?.to === 'VERIFIER'
              ? 'is-active'
              : ''
          }`}
        >
          <div className="actor-gold-bar" />
          <div className="actor-head">
            <div className="actor-icon">
              <Server size={16} />
            </div>
            <div>
              <h2>{meta.leftTitle}</h2>
              <p>{meta.leftSub}</p>
            </div>
          </div>
          <div className="key-ownership-chip">{meta.leftKey}</div>

          <div className="actor-controls">
            {mechanism === 'PIV' && (
              <>
                <label className="ctrl-row">
                  <span>Trạng thái chứng thư:</span>
                  <select
                    className="ctrl-select"
                    data-testid="select-piv-cert"
                    value={props.pivCertState}
                    onChange={(e) =>
                      props.onPivCertStateChange(e.target.value as PivCertState)
                    }
                  >
                    <option value="VALID">Hợp lệ (Còn hạn)</option>
                    <option value="EXPIRED">Đã hết hạn</option>
                    <option value="REVOKED_AT_CA">Đã thu hồi tại CA</option>
                  </select>
                </label>

                <label className="ctrl-check">
                  <input
                    type="checkbox"
                    data-testid="toggle-piv-crl-synced"
                    checked={props.pivCrlSynced}
                    onChange={(e) => props.onPivCrlSyncedChange(e.target.checked)}
                  />
                  <span>CRL cục bộ đã đồng bộ (bỏ tick = trễ cache 18h)</span>
                </label>

                <label className="ctrl-check">
                  <input
                    type="checkbox"
                    data-testid="toggle-piv-authorized"
                    checked={props.pivAuthorized}
                    onChange={(e) => props.onPivAuthorizedChange(e.target.checked)}
                  />
                  <span>Nhân viên còn quyền vào phòng này</span>
                </label>
              </>
            )}

            {mechanism === 'EMV' && (
              <>
                <label className="ctrl-check">
                  <input
                    type="checkbox"
                    data-testid="toggle-emv-policy"
                    checked={props.emvPolicyApprove}
                    onChange={(e) => props.onEmvPolicyApproveChange(e.target.checked)}
                  />
                  <span>Tài khoản đủ hạn mức cấp phép</span>
                </label>
                <label className="ctrl-check">
                  <input
                    type="checkbox"
                    data-testid="toggle-emv-arpc"
                    checked={props.emvSendArpc}
                    onChange={(e) => props.onEmvSendArpcChange(e.target.checked)}
                  />
                  <span>Gửi ngược ARPC xác thực ngân hàng</span>
                </label>
                <label className="ctrl-check">
                  <input
                    type="checkbox"
                    data-testid="toggle-emv-check-cvm"
                    checked={props.emvCheckCvm}
                    onChange={(e) => props.onEmvCheckCvmChange(e.target.checked)}
                  />
                  <span>Đối chiếu CVM của POS với ARQC</span>
                </label>
              </>
            )}

            {mechanism === 'AKA' && (
              <>
                <div className="ctrl-row">
                  <span>SEQ thử nghiệm:</span>
                  <div className="inline-seq-btns">
                    <input
                      type="number"
                      className="ctrl-input narrow"
                      data-testid="input-aka-seq"
                      value={props.akaCandidateSeq}
                      onChange={(e) => props.onAkaCandidateSeqChange(e.target.value)}
                    />
                    <button
                      type="button"
                      className="chip-btn"
                      onClick={() => props.onAkaCandidateSeqChange('103')}
                    >
                      103
                    </button>
                    <button
                      type="button"
                      className="chip-btn"
                      onClick={() => props.onAkaCandidateSeqChange('100')}
                    >
                      100
                    </button>
                  </div>
                </div>
                <label className="ctrl-check">
                  <input
                    type="checkbox"
                    data-testid="toggle-aka-tamper-mac"
                    checked={props.akaTamperMac}
                    onChange={(e) => props.onAkaTamperMacChange(e.target.checked)}
                  />
                  <span>Giả lập sửa / sai MAC trong AUTN</span>
                </label>
                <button
                  type="button"
                  className="mini-action"
                  data-testid="btn-aka-reset-sqn"
                  onClick={props.onAkaResetSqn}
                >
                  <RotateCcw size={12} />
                  <span>Đặt lại mảng SQN (100 / 105)</span>
                </button>
              </>
            )}

            {mechanism === 'MIFARE' && (
              <>
                <div className="ctrl-note">
                  MIFARE EV1 không có khóa mật mã xác thực — hệ thống cổng tự kiểm tra trạng thái Page 5.
                </div>
                <button
                  type="button"
                  className="mini-action"
                  data-testid="btn-mifare-issue"
                  onClick={props.onMifareIssue}
                >
                  <CreditCard size={12} />
                  <span>Phát hành vé mới (Page 5 = 01)</span>
                </button>
              </>
            )}
          </div>

          {activeStep?.formulaNote && (
            <div className="formula-pill">
              <code>{activeStep.formulaNote}</code>
            </div>
          )}
        </div>

        {/* BUS 1: Verifier <-> Terminal */}
        <div className={`bus-connector ${isLink1Active ? 'active' : ''}`}>
          <div className="bus-arrows">
            <ArrowRight size={16} />
            <ArrowLeft size={16} />
          </div>
          <span className="bus-caption">
            {mechanism === 'PIV'
              ? 'Mạng nội bộ'
              : mechanism === 'EMV'
              ? 'Mạng thanh toán'
              : mechanism === 'AKA'
              ? 'Vector (không K)'
              : 'CSDL cổng'}
          </span>
          {hasAttackerStep && activeStep?.from === 'ATTACKER' && (
            <div className="bus-attacker-tag" data-testid="attacker-node">
              <Skull size={12} />
              <span>Tấn công</span>
            </div>
          )}
        </div>

        {/* ACTOR 2: Terminal / POS / Serving Network / NFC Reader */}
        <div
          className={`actor-card actor-terminal ${
            activeStep?.from === 'TERMINAL' || activeStep?.to === 'TERMINAL'
              ? 'is-active'
              : ''
          }`}
        >
          <div className="actor-gold-bar" />
          <div className="actor-head">
            <div className="actor-icon">
              {mechanism === 'MIFARE' || mechanism === 'AKA' ? (
                <Radio size={16} />
              ) : (
                <Wifi size={16} className="rot90" />
              )}
            </div>
            <div>
              <h2>{meta.midTitle}</h2>
              <p>{meta.midSub}</p>
            </div>
          </div>
          <div className="key-ownership-chip muted">{meta.midKey}</div>

          <div className="actor-controls">
            {mechanism === 'PIV' && (
              <>
                <div className="key-switch">
                  <button
                    type="button"
                    className={`seg-btn ${props.pivKeyRef === '9E' ? 'active' : ''}`}
                    data-testid="btn-piv-key-9E"
                    onClick={() => props.onPivKeyRefChange('9E')}
                  >
                    9E · CAK (Không PIN)
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${props.pivKeyRef === '9A' ? 'active' : ''}`}
                    data-testid="btn-piv-key-9A"
                    onClick={() => props.onPivKeyRefChange('9A')}
                  >
                    9A · PKI-AUTH (PIN)
                  </button>
                </div>

                <div className="pin-inline-box">
                  <input
                    type="text"
                    className="ctrl-input"
                    data-testid="input-pin"
                    maxLength={4}
                    value={props.pinInput}
                    onChange={(e) => props.onPinInputChange(e.target.value)}
                    placeholder="PIN 1234"
                  />
                  <button
                    type="button"
                    className="mini-action primary"
                    data-testid="btn-verify-pin"
                    disabled={props.isBusy || !isInserted}
                    onClick={props.onVerifyPin}
                  >
                    <KeyRound size={12} />
                    Xác thực PIN
                  </button>
                </div>

                {showPukPanel && (
                  <div className="puk-inline-box" data-testid="puk-panel">
                    <div className="puk-label">
                      <Unlock size={11} /> Thẻ khóa — PUK (12345678)
                    </div>
                    <div className="pin-inline-box">
                      <input
                        type="text"
                        className="ctrl-input"
                        data-testid="input-puk"
                        maxLength={8}
                        value={props.pukInput}
                        onChange={(e) => props.onPukInputChange(e.target.value)}
                        placeholder="12345678"
                      />
                      <button
                        type="button"
                        className="mini-action danger"
                        data-testid="btn-unblock-puk"
                        disabled={props.isBusy || !isInserted}
                        onClick={props.onUnblockPuk}
                      >
                        Mở khóa PUK
                      </button>
                    </div>
                  </div>
                )}

                <label className="ctrl-check">
                  <input
                    type="checkbox"
                    data-testid="toggle-piv-distance-bound"
                    checked={props.pivDistanceBound}
                    onChange={(e) =>
                      props.onPivDistanceBoundChange(e.target.checked)
                    }
                  />
                  <span>Giới hạn khoảng cách NFC (chống Relay)</span>
                </label>

                {(props.pinFeedback || props.pukFeedback) && (
                  <div
                    className={`inline-feedback ${
                      (props.pukFeedback ?? props.pinFeedback)!.success ? 'ok' : 'err'
                    }`}
                    data-testid={props.pukFeedback ? 'puk-feedback' : 'pin-feedback'}
                  >
                    <strong>[{(props.pukFeedback ?? props.pinFeedback)!.statusWord}]</strong>{' '}
                    {(props.pukFeedback ?? props.pinFeedback)!.message}
                  </div>
                )}
              </>
            )}

            {mechanism === 'EMV' && (
              <>
                <label className="ctrl-row">
                  <span>Số tiền (₫):</span>
                  <input
                    type="number"
                    className="ctrl-input"
                    data-testid="input-emv-amount"
                    value={props.emvAmount}
                    onChange={(e) => props.onEmvAmountChange(e.target.value)}
                  />
                </label>
                <label className="ctrl-row">
                  <span>Bộ sinh số UN:</span>
                  <select
                    className="ctrl-select"
                    data-testid="select-emv-rng"
                    value={props.emvRngMode}
                    onChange={(e) =>
                      props.onEmvRngModeChange(
                        e.target.value as 'CSPRNG' | 'WEAK_PREDICTABLE'
                      )
                    }
                  >
                    <option value="CSPRNG">CSPRNG chuẩn</option>
                    <option value="WEAK_PREDICTABLE">RNG yếu (đoán được)</option>
                  </select>
                </label>
              </>
            )}

            {mechanism === 'AKA' && (
              <div className="ctrl-note">
                Mạng phục vụ không giữ <code>K</code>. Chỉ chuyển tiếp{' '}
                <code>RAND, AUTN</code> và kiểm tra <code>RES = XRES</code>.
              </div>
            )}

            {mechanism === 'MIFARE' && (
              <>
                <label className="ctrl-check">
                  <input
                    type="checkbox"
                    data-testid="toggle-mifare-pwd"
                    checked={props.mifareUsePwd}
                    onChange={(e) => props.onMifareUsePwdChange(e.target.checked)}
                  />
                  <span>Gửi mật khẩu PWD_AUTH (2026) trước khi ghi</span>
                </label>
                <button
                  type="button"
                  className="mini-action warn"
                  data-testid="btn-mifare-incr-cnt"
                  onClick={props.onMifareIncrCounter}
                >
                  <AlertTriangle size={12} />
                  <span>Tăng Counter KHÔNG cần PWD</span>
                </button>
              </>
            )}
          </div>
        </div>

        {/* BUS 2: Terminal <-> Smart Card */}
        <div
          className={`bus-connector ${
            !isInserted && mechanism === 'PIV' ? 'broken' : ''
          } ${isLink2Active ? 'active' : ''}`}
        >
          <div className="bus-arrows">
            <ArrowRight size={16} />
            <ArrowLeft size={16} />
          </div>
          <span className="bus-caption">
            {!isInserted && mechanism === 'PIV'
              ? 'NGẮT KẾT NỐI'
              : mechanism === 'MIFARE'
              ? 'RF · Điều chế tải'
              : 'APDU (ISO 7816)'}
          </span>
          {activeStep?.statusWord && (
            <span
              className={`bus-sw ${
                activeStep.statusWord === '90 00' ? 'ok' : 'err'
              }`}
            >
              {activeStep.statusWord}
            </span>
          )}
        </div>

        {/* ACTOR 3: Smart Card Cutaway */}
        <div
          className={`actor-card actor-chip ${
            !isInserted && mechanism === 'PIV' ? 'detached' : ''
          } ${eeprom.isBlocked && mechanism === 'PIV' ? 'card-locked' : ''} ${
            activeStep?.from === 'CARD' || activeStep?.to === 'CARD'
              ? 'is-active'
              : ''
          }`}
          data-testid="smart-card-visual"
        >
          <div className="actor-gold-bar" />
          <div className="actor-head">
            <svg width="32" height="24" viewBox="0 0 38 29" aria-hidden="true">
              <rect
                x="1"
                y="1"
                width="36"
                height="27"
                rx="5"
                fill="#C68E2E"
                stroke="#F3D28A"
                strokeWidth="1.2"
              />
              <line x1="13" y1="1" x2="13" y2="28" stroke="#784E10" strokeWidth="1" />
              <line x1="25" y1="1" x2="25" y2="28" stroke="#784E10" strokeWidth="1" />
              <line x1="1" y1="10" x2="37" y2="10" stroke="#784E10" strokeWidth="1" />
              <line x1="1" y1="19" x2="37" y2="19" stroke="#784E10" strokeWidth="1" />
            </svg>
            <div>
              <h2>{meta.rightTitle}</h2>
              <p>{meta.rightSub}</p>
            </div>
            {mechanism === 'PIV' && (
              <span
                className={`verdict-badge ${eeprom.isBlocked ? 'tone-err' : 'tone-ok'}`}
                data-testid="eeprom-blocked-status"
              >
                {eeprom.isBlocked ? <ShieldOff size={11} /> : <ShieldCheck size={11} />}
                {eeprom.isBlocked ? 'ĐÃ KHÓA' : 'HOẠT ĐỘNG'}
              </span>
            )}
          </div>

          {mechanism === 'MIFARE' ? (
            <div className="chip-die-grid">
              <div className="die-box eeprom">
                <div className="die-title">
                  <HardDrive size={12} /> Lưới trang EEPROM 4 byte (Không CPU)
                </div>
                <div className="mifare-pages">
                  {props.mifareSnapshot.pages.map((pg) => (
                    <div
                      key={pg.page}
                      className={`mifare-page ${pg.page === 5 ? 'highlight' : ''}`}
                      data-testid={`mifare-page-${pg.page}`}
                    >
                      <span>P{pg.page}: {pg.label}</span>
                      <code>{pg.hex}</code>
                    </div>
                  ))}
                </div>
              </div>
              <div className="die-box ram">
                <div className="die-title">
                  <Database size={12} /> Bộ đếm 24-bit (Không khóa PWD)
                </div>
                <div className="mifare-cnt" data-testid="mifare-counter">
                  Counter 0 = <strong>{props.mifareSnapshot.counter24}</strong>
                </div>
              </div>
            </div>
          ) : (
            <div className="chip-die-grid">
              <div
                className={`die-box eeprom ${
                  activeZone === 'BLOCKED'
                    ? 'alert'
                    : activeZone === 'SIGN' || activeZone === 'MAC' || activeZone === 'SQN'
                    ? 'lit'
                    : ''
                }`}
              >
                <div className="die-title">
                  <HardDrive size={12} /> EEPROM (Bền vững — Giữ khi rút thẻ)
                </div>
                {mechanism === 'PIV' && (
                  <>
                    <div className="die-kv" data-testid="eeprom-private-key">
                      <Lock size={12} />
                      <span>
                        {eeprom.isPersonalized
                          ? 'Khóa 9E & 9A: ĐÃ KHÓA CỨNG'
                          : 'Chưa cá thể hóa'}
                      </span>
                    </div>
                    <div className="die-kv">
                      <span>Public Key:</span>
                      <code data-testid="eeprom-public-key">
                        {eeprom.publicKeyHex
                          ? shortenHex(eeprom.publicKeyHex, 8, 6)
                          : '—'}
                      </code>
                    </div>
                    <div className="die-kv-row">
                      <span data-testid="eeprom-retry-counter">
                        PIN: <strong>{eeprom.retryCounter}/{eeprom.maxRetries}</strong>
                      </span>
                      <span data-testid="eeprom-atc">
                        ATC: <strong>#{eeprom.atc}</strong>
                      </span>
                    </div>
                  </>
                )}
                {mechanism === 'EMV' && (
                  <>
                    <div className="die-kv">
                      <Lock size={12} />
                      <span>Khóa đối xứng MK: Bất khả xuất</span>
                    </div>
                    <div className="die-kv">
                      <span>Cơ chế: SK = HMAC(MK, ATC)</span>
                    </div>
                  </>
                )}
                {mechanism === 'AKA' && (
                  <>
                    <div className="die-kv">
                      <Lock size={12} />
                      <span>Khóa dài hạn K: Bất khả xuất</span>
                    </div>
                    <div className="die-kv">
                      <span>
                        SEQ_MS(i)=<strong>{props.akaState.seqMsSlot}</strong> · Max=
                        <strong>{props.akaState.seqMsMax}</strong> (Δ={props.akaState.delta}, L={props.akaState.ageLimit})
                      </span>
                    </div>
                  </>
                )}
              </div>

              <div
                className={`die-box ram ${
                  !isInserted && mechanism === 'PIV' ? 'wiped' : ''
                } ${activeZone === 'PIN' ? 'lit' : ''}`}
              >
                <div className="die-title">
                  <Database size={12} /> RAM (Tạm thời — Xóa khi rút)
                  {mechanism === 'PIV' && (
                    <span
                      className={`vcc-tag ${
                        isInserted && ram.isPowered ? 'on' : 'off'
                      }`}
                      data-testid="ram-power-status"
                    >
                      {isInserted && ram.isPowered ? (
                        <Zap size={10} />
                      ) : (
                        <ZapOff size={10} />
                      )}
                      {isInserted && ram.isPowered
                        ? 'VCC ON'
                        : 'ĐÃ XÓA (NGẮT NGUỒN)'}
                    </span>
                  )}
                </div>
                {mechanism === 'PIV' ? (
                  <div className="die-kv-row">
                    <span
                      className={`pin-state ${
                        !isInserted ? 'wiped' : ram.isPinVerified ? 'ok' : 'locked'
                      }`}
                      data-testid="ram-pin-verified"
                    >
                      {ramPinText}
                    </span>
                    <code data-testid="ram-session-key">Key: {ramSessionText}</code>
                  </div>
                ) : (
                  <div className="die-kv">
                    <span>
                      {mechanism === 'EMV'
                        ? 'Lưu khóa phiên SK tạm trong lượt giao dịch'
                        : 'Lưu CK, IK phiên kết nối sau khi đạt MAC & SQN'}
                    </span>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Numbered Step Trace Strip (matches Slide 10 ①..⑦ / Slide 14 ①..⑤) */}
      <div className="step-strip" data-testid="step-timeline">
        {!runResult ? (
          <div className="step-empty">
            <CheckCircle2 size={14} />
            <span>
              Chọn một kịch bản ở trên hoặc bấm <strong>Chạy kiểm tra</strong> để xem từng bước ① → ② → ③ chạy trực tiếp giữa 3 thực thể.
            </span>
          </div>
        ) : (
          <>
            <div className="step-pills">
              {runResult.steps.map((s, idx) => {
                const visible = idx < visibleStepCount;
                const isCurrent = idx === visibleStepCount - 1;
                return (
                  <div
                    key={`${s.stepNumber}-${s.shortLabel}`}
                    className={`step-pill ${!visible ? 'pending' : ''} ${
                      isCurrent ? 'current' : ''
                    } ${s.isError ? 'err' : s.isWarning ? 'warn' : visible ? 'ok' : ''}`}
                  >
                    <span>{CIRCLED_NUMS[idx] ?? s.stepNumber}</span>
                    <strong>{s.shortLabel}</strong>
                  </div>
                );
              })}
            </div>
            {activeStep && (
              <div className="active-step-detail" data-testid="active-step-card">
                <strong>
                  Bước {CIRCLED_NUMS[visibleStepCount - 1] ?? activeStep.stepNumber} ({activeStep.from} → {activeStep.to}):
                </strong>{' '}
                <span>{activeStep.detail}</span>
                {runResult.summaryNote && visibleStepCount === runResult.steps.length && (
                  <em className="summary-hint"> · {runResult.summaryNote}</em>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}
