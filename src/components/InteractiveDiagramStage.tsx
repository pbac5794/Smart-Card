import {
  Check,
  Database,
  HardDrive,
  KeyRound,
  Lock,
  PenTool,
  ShieldCheck,
  ShieldOff,
  Skull,
  Unlock,
  Wifi,
  X,
  Zap,
  ZapOff,
} from 'lucide-react';
import type {
  ChipDebugSnapshot,
  PinVerifyResult,
  UnblockResult,
} from '../core/types';
import { shortenHex } from '../utils/hex';

export type ActiveAttackType = 'NONE' | 'READ_KEY' | 'REPLAY' | 'TAMPER';

export type ActiveCircuit = 'IDLE' | 'SELECT' | 'PIN' | 'SIGN' | 'READ_KEY_BLOCKED';

export type PosVerifyState =
  | 'IDLE'
  | 'VALID'
  | 'TAMPER_FAIL'
  | 'REPLAY_FAIL'
  | 'CARD_ERROR';

export interface FlowTelemetry {
  activeCircuit: ActiveCircuit;
  txPacketTitle: string;
  txPacketDetail: string;
  rxPacketTitle: string;
  rxPacketDetail: string;
  tamperOriginalAmount?: number;
  tamperModifiedAmount?: number;
  replayedAtc?: number;
  currentNonceHex?: string;
  currentAtc?: number;
  posVerifyState: PosVerifyState;
  posVerifyReason?: string;
}

export interface PacketBubbleInfo {
  label: string;
  statusWord: string;
  isSuccess: boolean;
}

interface InteractiveDiagramStageProps {
  snapshot: ChipDebugSnapshot;
  isTerminalConnected: boolean;
  isTerminalBlocked: boolean;
  pinInput: string;
  onPinInputChange: (val: string) => void;
  pukInput: string;
  onPukInputChange: (val: string) => void;
  amountInput: string;
  onAmountInputChange: (val: string) => void;
  pinFeedback: PinVerifyResult | null;
  pukFeedback: UnblockResult | null;
  packetBubble: PacketBubbleInfo | null;
  activeAttack: ActiveAttackType;
  flowTelemetry: FlowTelemetry;
  tamperAmountInput: string;
  ramWipeFlash: boolean;
  isBusy: boolean;
  onVerifyPin: () => void;
  onUnblockPuk: () => void;
  onExecuteTransaction: () => void;
}

function getResponseHint(statusWord: string): string {
  const clean = statusWord.replace(/\s+/g, '').toUpperCase();
  if (clean === '9000') return 'OK';
  if (clean === '6982') return 'TỪ CHỐI';
  if (clean === '6983') return 'KHÓA';
  if (clean.startsWith('63C')) return 'SAI PIN';
  if (clean === '6300') return 'SAI PUK';
  return 'LỖI';
}

export function InteractiveDiagramStage({
  snapshot,
  isTerminalConnected,
  isTerminalBlocked,
  pinInput,
  onPinInputChange,
  pukInput,
  onPukInputChange,
  amountInput,
  onAmountInputChange,
  pinFeedback,
  pukFeedback,
  packetBubble,
  activeAttack,
  flowTelemetry,
  tamperAmountInput,
  ramWipeFlash,
  isBusy,
  onVerifyPin,
  onUnblockPuk,
  onExecuteTransaction,
}: InteractiveDiagramStageProps) {
  const { eeprom, ram, isInserted } = snapshot;
  const numericAmount = Number(amountInput) || 0;
  const numericTamper = Number(tamperAmountInput) || 9999999;

  const isAttackActive = activeAttack !== 'NONE';
  const showBlockedPanel = isInserted && (isTerminalBlocked || eeprom.isBlocked);

  let attackerLabel = '';
  if (activeAttack === 'READ_KEY') {
    attackerLabel = 'Kẻ tấn công: Đọc trộm Key (69 82)';
  } else if (activeAttack === 'REPLAY') {
    attackerLabel = 'Kẻ tấn công: Bơm lại Sig cũ';
  } else if (activeAttack === 'TAMPER') {
    attackerLabel = `Kẻ tấn công: Sửa thành ${numericTamper.toLocaleString('vi-VN')} ₫`;
  }

  const cmdLabelText = packetBubble ? `CMD: ${packetBubble.label} →` : 'CHỜ LỆNH →';
  const resLabelText = packetBubble
    ? `← RES: ${packetBubble.statusWord} (${getResponseHint(packetBubble.statusWord)})`
    : '← PHẢN HỒI';

  const ramPinText = !isInserted
    ? 'ĐÃ XÓA (NGẮT NGUỒN)'
    : ram.isPinVerified
    ? 'PIN OK'
    : 'Chưa mở khóa';

  const ramSessionKeyText = !isInserted
    ? 'ĐÃ XÓA (NGẮT NGUỒN)'
    : !eeprom.isPersonalized || !ram.sessionKeyHex
    ? '—'
    : `${ram.sessionKeyHex.slice(0, 10)}…`;

  const isPinCircuitLit =
    isInserted && flowTelemetry.activeCircuit === 'PIN';
  const isSignCircuitLit =
    isInserted && flowTelemetry.activeCircuit === 'SIGN';
  const isReadKeyBlocked =
    isInserted &&
    (flowTelemetry.activeCircuit === 'READ_KEY_BLOCKED' ||
      activeAttack === 'READ_KEY');

  const isVerifyFail =
    flowTelemetry.posVerifyState === 'TAMPER_FAIL' ||
    flowTelemetry.posVerifyState === 'REPLAY_FAIL' ||
    flowTelemetry.posVerifyState === 'CARD_ERROR';

  return (
    <section
      className="diagram-stage"
      aria-label="Sơ đồ tương tác Đầu đọc, Đường truyền APDU và Vi mạch Smart Card"
    >
      {/* LEFT: POS / Card Reader (Compact Top Control Strip + Challenge/Verify Flow) */}
      <div className={`pos-device ${!isInserted ? 'idle' : ''}`}>
        <div className="pos-bezel-top">
          <div className="pos-brand">
            <Wifi size={14} className="nfc-wave-icon" />
            <span>MÁY POS / ĐẦU ĐỌC</span>
          </div>
          <span
            className={`status-pill ${
              !isInserted
                ? 'pill-amber'
                : isTerminalBlocked
                ? 'pill-red'
                : 'pill-green'
            }`}
            data-testid="terminal-card-presence"
          >
            {!isInserted
              ? 'ĐÃ RÚT THẺ'
              : isTerminalBlocked
              ? 'THẺ KHÓA'
              : 'ĐÃ CẮM THẺ'}
          </span>
        </div>

        {/* Compact Top Micro-Toolbar for PIN / Amount */}
        <div className="pos-micro-controls">
          <div className="micro-row">
            <label className="micro-tag" htmlFor="pos-pin-input">
              PIN
            </label>
            <input
              id="pos-pin-input"
              type="text"
              className="diagram-input micro"
              data-testid="input-pin"
              maxLength={4}
              value={pinInput}
              onChange={(e) => onPinInputChange(e.target.value)}
              placeholder="1234"
            />
            <button
              type="button"
              className="diagram-btn diagram-btn-blue"
              data-testid="btn-verify-pin"
              disabled={isBusy || !isInserted}
              onClick={onVerifyPin}
            >
              Xác thực PIN
            </button>
          </div>

          <div className="micro-row">
            <label className="micro-tag" htmlFor="pos-amount-input">
              TIỀN
            </label>
            <input
              id="pos-amount-input"
              type="number"
              className="diagram-input micro"
              data-testid="input-amount"
              min={1000}
              step={1000}
              value={amountInput}
              onChange={(e) => onAmountInputChange(e.target.value)}
            />
            <button
              type="button"
              className="diagram-btn diagram-btn-green"
              data-testid="btn-transaction"
              disabled={isBusy || !isInserted}
              onClick={onExecuteTransaction}
            >
              Giao dịch
            </button>
          </div>
        </div>

        {showBlockedPanel && (
          <div className="pos-puk-box" data-testid="puk-panel">
            <div className="pos-puk-title">
              <Unlock size={12} />
              <span>Thẻ khóa — Nhập PUK (12345678)</span>
            </div>
            <div className="pos-input-group">
              <input
                type="text"
                className="diagram-input micro"
                data-testid="input-puk"
                maxLength={8}
                value={pukInput}
                onChange={(e) => onPukInputChange(e.target.value)}
                placeholder="12345678"
              />
              <button
                type="button"
                className="diagram-btn diagram-btn-red"
                data-testid="btn-unblock-puk"
                disabled={isBusy || !isInserted}
                onClick={onUnblockPuk}
              >
                Mở khóa PUK
              </button>
            </div>
          </div>
        )}

        {/* POS Visual Flow Schematic: 1. Phát Challenge -> 2. So khớp chữ ký */}
        <div className="pos-flow-schematic">
          <div className="pos-flow-node challenge">
            <div className="flow-node-head">
              <span className="flow-step-dot">1</span>
              <span>PHÁT CHALLENGE</span>
              <span className="flow-mono-tag">
                {numericAmount.toLocaleString('vi-VN')} ₫
              </span>
            </div>
            <div className="flow-node-sub">
              {flowTelemetry.currentNonceHex
                ? `Nonce: ${flowTelemetry.currentNonceHex.slice(0, 12)}…`
                : 'Tạo Nonce ngẫu nhiên 8 byte'}
            </div>
          </div>

          <div className="pos-flow-connector" aria-hidden="true">
            <svg width="24" height="16" viewBox="0 0 24 16">
              <path d="M12 0 L12 11" stroke="#38bdf8" strokeWidth="2" strokeDasharray="3 2" />
              <path d="M8 9 L12 15 L16 9 Z" fill="#38bdf8" />
            </svg>
          </div>

          <div
            className={`pos-flow-node verify-gate ${
              flowTelemetry.posVerifyState === 'VALID'
                ? 'valid'
                : isVerifyFail
                ? 'invalid'
                : 'idle'
            }`}
            data-testid="pos-verify-gate"
          >
            <div className="flow-node-head">
              <span className="flow-step-dot">2</span>
              <span>SO KHỚP CHỮ KÝ (ECDSA)</span>
              {flowTelemetry.posVerifyState === 'VALID' && (
                <span className="gate-mark ok">
                  <Check size={13} />
                </span>
              )}
              {isVerifyFail && (
                <span className="gate-mark err">
                  <X size={13} />
                </span>
              )}
            </div>
            <div className="flow-node-sub">
              {flowTelemetry.posVerifyState === 'VALID' &&
                '✓ Khớp hoàn toàn với Nonce + Số tiền + ATC'}
              {flowTelemetry.posVerifyState === 'TAMPER_FAIL' &&
                '✕ Sai lệch chữ ký! Số tiền đã bị sửa trên đường truyền'}
              {flowTelemetry.posVerifyState === 'REPLAY_FAIL' &&
                '✕ Chặn Replay! Chữ ký cũ không khớp Nonce mới'}
              {flowTelemetry.posVerifyState === 'CARD_ERROR' &&
                (flowTelemetry.posVerifyReason || '✕ Thẻ từ chối ký giao dịch')}
              {flowTelemetry.posVerifyState === 'IDLE' &&
                'Chờ chữ ký ECDSA P-256 trả về từ Chip…'}
            </div>
          </div>
        </div>

        {(pinFeedback || pukFeedback) && (
          <div
            className={`pos-feedback ${
              (pukFeedback ?? pinFeedback)!.success ? 'ok' : 'err'
            }`}
            data-testid={pukFeedback ? 'puk-feedback' : 'pin-feedback'}
          >
            <strong>[{(pukFeedback ?? pinFeedback)!.statusWord}]</strong>{' '}
            {(pukFeedback ?? pinFeedback)!.message}
          </div>
        )}

        <div className="pos-slot-indicator" aria-hidden="true">
          <div className={`slot-led ${isTerminalConnected ? 'on' : ''}`} />
          <span>KHE THẺ · P-256 VERIFIER</span>
        </div>
      </div>

      {/* CENTER: Live Animated APDU Channel + Packet Capsules + Attacker */}
      <div className="apdu-bus-column">
        <div className="bus-title-tag">KÊNH TRUYỀN APDU (ISO 7816)</div>

        <div className="svg-bus-wrapper">
          <svg
            className="apdu-svg"
            viewBox="0 0 300 255"
            role="img"
            aria-label="Đường truyền APDU giữa đầu đọc và thẻ thông minh"
          >
            <defs>
              <marker
                id="arrow-forward"
                markerWidth="8"
                markerHeight="8"
                refX="6"
                refY="4"
                orient="auto"
              >
                <path d="M0,1 L7,4 L0,7 Z" fill="#22d3ee" />
              </marker>
              <marker
                id="arrow-back-ok"
                markerWidth="8"
                markerHeight="8"
                refX="6"
                refY="4"
                orient="auto"
              >
                <path d="M0,1 L7,4 L0,7 Z" fill="#22c55e" />
              </marker>
              <marker
                id="arrow-back-err"
                markerWidth="8"
                markerHeight="8"
                refX="6"
                refY="4"
                orient="auto"
              >
                <path d="M0,1 L7,4 L0,7 Z" fill="#ef4444" />
              </marker>
            </defs>

            <text
              x="150"
              y="22"
              textAnchor="middle"
              className="arrow-label-cmd"
              data-testid="apdu-cmd-label"
            >
              {cmdLabelText}
            </text>

            <circle cx="14" cy="40" r="5.5" fill={isInserted ? '#22d3ee' : '#475569'} />
            <circle cx="286" cy="40" r="5.5" fill={isInserted ? '#22d3ee' : '#475569'} />
            <circle
              cx="14"
              cy="178"
              r="5.5"
              fill={
                !isInserted
                  ? '#475569'
                  : packetBubble && !packetBubble.isSuccess
                  ? '#ef4444'
                  : isAttackActive
                  ? '#ef4444'
                  : '#22c55e'
              }
            />
            <circle
              cx="286"
              cy="178"
              r="5.5"
              fill={
                !isInserted
                  ? '#475569'
                  : packetBubble && !packetBubble.isSuccess
                  ? '#ef4444'
                  : isAttackActive
                  ? '#ef4444'
                  : '#22c55e'
              }
            />

            {isInserted ? (
              <>
                <path d="M 20 40 L 276 40" className="wire-base" fill="none" />
                <path
                  d="M 20 40 L 276 40"
                  className="wire-flow-forward"
                  fill="none"
                  markerEnd="url(#arrow-forward)"
                />

                <path d="M 280 178 L 24 178" className="wire-base" fill="none" />
                <path
                  d="M 280 178 L 24 178"
                  className={
                    (packetBubble && !packetBubble.isSuccess) || isAttackActive
                      ? 'wire-flow-backward err'
                      : 'wire-flow-backward ok'
                  }
                  fill="none"
                  markerEnd={
                    (packetBubble && !packetBubble.isSuccess) || isAttackActive
                      ? 'url(#arrow-back-err)'
                      : 'url(#arrow-back-ok)'
                  }
                />

                {isAttackActive && (
                  <>
                    <path
                      d="M 150 40 L 150 220"
                      className="wire-attacker-tap"
                      fill="none"
                    />
                    <circle cx="150" cy="40" r="4.5" fill="#f59e0b" />
                    <circle cx="150" cy="178" r="4.5" fill="#ef4444" />
                  </>
                )}
              </>
            ) : (
              <>
                <path d="M 20 40 L 112 40" className="wire-broken" fill="none" />
                <path d="M 188 40 L 280 40" className="wire-broken" fill="none" />
                <path d="M 20 178 L 112 178" className="wire-broken" fill="none" />
                <path d="M 188 178 L 280 178" className="wire-broken" fill="none" />
                <text x="150" y="114" textAnchor="middle" className="wire-gap-text">
                  NGẮT KẾT NỐI
                </text>
              </>
            )}

            <text
              x="150"
              y="202"
              textAnchor="middle"
              className={`arrow-label-res ${
                (packetBubble && !packetBubble.isSuccess) || isAttackActive
                  ? 'err'
                  : 'ok'
              }`}
              data-testid="apdu-res-label"
            >
              {resLabelText}
            </text>
          </svg>

          {/* Upper Packet Capsule: POS -> Chip */}
          {isInserted && (
            <div className="packet-capsule tx" data-testid="packet-tx-capsule">
              <span className="cap-badge">GỬI →</span>
              <div className="cap-text">
                <strong>{flowTelemetry.txPacketTitle}</strong>
                <span>{flowTelemetry.txPacketDetail}</span>
              </div>
            </div>
          )}

          {/* Concise SW Status Bubble */}
          {packetBubble && (
            <div
              className={`packet-bubble ${
                packetBubble.isSuccess && !isAttackActive ? 'ok' : 'err'
              }`}
              data-testid="apdu-bubble"
            >
              <span>{packetBubble.label}</span>
              <strong>{packetBubble.statusWord}</strong>
            </div>
          )}

          {/* Lower Return Packet Capsule: Chip -> POS (including MitM visual interception) */}
          {isInserted && (
            <div
              className={`packet-capsule rx ${
                isAttackActive || (packetBubble && !packetBubble.isSuccess)
                  ? 'err'
                  : 'ok'
              }`}
              data-testid="packet-rx-capsule"
            >
              {activeAttack === 'TAMPER' &&
              flowTelemetry.tamperOriginalAmount !== undefined &&
              flowTelemetry.tamperModifiedAmount !== undefined ? (
                <div className="mitm-capsule-diff">
                  <span className="strike-val">
                    {flowTelemetry.tamperOriginalAmount.toLocaleString('vi-VN')} ₫
                  </span>
                  <span className="mitm-arrow">→ Kẻ tấn công sửa →</span>
                  <strong className="tampered-val">
                    {flowTelemetry.tamperModifiedAmount.toLocaleString('vi-VN')} ₫
                  </strong>
                </div>
              ) : activeAttack === 'REPLAY' ? (
                <div className="mitm-capsule-diff">
                  <span className="crossed-sig">
                    ✕ Bơm Sig cũ (ATC #{flowTelemetry.replayedAtc ?? '?'})
                  </span>
                  <span>vào Nonce mới</span>
                </div>
              ) : (
                <>
                  <span className="cap-badge">← TRẢ</span>
                  <div className="cap-text">
                    <strong>{flowTelemetry.rxPacketTitle}</strong>
                    <span>{flowTelemetry.rxPacketDetail}</span>
                  </div>
                </>
              )}
            </div>
          )}

          {/* Attacker Interceptor Node */}
          {isAttackActive && (
            <div className="attacker-node" data-testid="attacker-node">
              <div className="attacker-badge">
                <Skull size={14} />
                <span>{attackerLabel}</span>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* RIGHT: Plastic Smart Card with Cutaway Interactive Silicon Block Schematic */}
      <div
        className={`smart-card-cutaway ${!isInserted ? 'detached' : ''} ${
          eeprom.isBlocked ? 'locked' : ''
        }`}
        data-testid="smart-card-visual"
      >
        <div className="plastic-card-top">
          <div className="card-chip-title">
            <svg width="34" height="26" viewBox="0 0 38 29" aria-hidden="true">
              <defs>
                <linearGradient id="gold-pad" x1="0" y1="0" x2="1" y2="1">
                  <stop offset="0%" stopColor="#fde68a" />
                  <stop offset="55%" stopColor="#eab308" />
                  <stop offset="100%" stopColor="#a16207" />
                </linearGradient>
              </defs>
              <rect
                x="1"
                y="1"
                width="36"
                height="27"
                rx="5"
                fill="url(#gold-pad)"
                stroke="#fef08a"
                strokeWidth="1.2"
              />
              <line x1="13" y1="1" x2="13" y2="28" stroke="#854d0e" strokeWidth="1" />
              <line x1="25" y1="1" x2="25" y2="28" stroke="#854d0e" strokeWidth="1" />
              <line x1="1" y1="10" x2="37" y2="10" stroke="#854d0e" strokeWidth="1" />
              <line x1="1" y1="19" x2="37" y2="19" stroke="#854d0e" strokeWidth="1" />
            </svg>
            <div>
              <div className="card-title-main">THẺ NHỰA SMART CARD</div>
              <div className="card-title-sub" data-testid="terminal-personalize-status">
                •••• 7816 ·{' '}
                {eeprom.isPersonalized ? 'ECDSA P-256 Đã nạp' : 'Chưa cá thể hóa'}
              </div>
            </div>
          </div>

          <span
            className={`status-pill ${eeprom.isBlocked ? 'pill-red' : 'pill-green'}`}
            data-testid="eeprom-blocked-status"
          >
            {eeprom.isBlocked ? <ShieldOff size={11} /> : <ShieldCheck size={11} />}
            {eeprom.isBlocked ? 'ĐÃ KHÓA (BLOCKED)' : 'HOẠT ĐỘNG'}
          </span>
        </div>

        {/* Cutaway Silicon Die Schematic */}
        <div className="cutaway-silicon-window">
          <div className="cutaway-corner-label">
            <span>GÓC CẮT LỘ VI MẠCH SILICON</span>
            <span className="pcb-traces" aria-hidden="true">
              ─── ═ ───
            </span>
          </div>

          {/* CIRCUIT ROW 1: Khối Xác thực PIN -> Bộ đếm PIN (EEPROM) & Trạng thái phiên (RAM) */}
          <div className="silicon-circuit-row">
            <div
              className={`circuit-block pin-block ${
                isPinCircuitLit ? 'active-pin' : ''
              }`}
              data-testid="chip-block-pin"
            >
              <div className="block-head">
                <KeyRound size={12} />
                <span>KHỐI XÁC THỰC PIN</span>
              </div>
              <div className="retry-inline">
                <div className="retry-dots">
                  {[1, 2, 3].map((n) => (
                    <span
                      key={n}
                      className={`rdot ${
                        n <= eeprom.retryCounter
                          ? eeprom.retryCounter === 1
                            ? 'warn'
                            : 'ok'
                          : ''
                      }`}
                    />
                  ))}
                </div>
                <strong data-testid="eeprom-retry-counter">
                  {eeprom.retryCounter} / {eeprom.maxRetries}
                </strong>
              </div>
            </div>

            <div className="circuit-link" aria-hidden="true">
              <svg width="24" height="18" viewBox="0 0 24 18">
                <path
                  d="M 0 9 L 18 9"
                  stroke={isPinCircuitLit ? '#22d3ee' : '#475569'}
                  strokeWidth="2"
                  strokeDasharray="3 2"
                />
                <path
                  d="M 16 5 L 23 9 L 16 13 Z"
                  fill={isPinCircuitLit ? '#22d3ee' : '#475569'}
                />
              </svg>
            </div>

            <div
              className={`circuit-block ram-block ${
                !isInserted ? 'powered-off' : ''
              } ${ramWipeFlash ? 'wipe-flash' : ''} ${
                isPinCircuitLit ? 'active-pin' : ''
              }`}
            >
              <div className="block-head">
                <Database size={12} />
                <span>RAM (XÓA KHI RÚT)</span>
                <span
                  className={`mini-vcc ${isInserted && ram.isPowered ? 'on' : 'off'}`}
                  data-testid="ram-power-status"
                >
                  {isInserted && ram.isPowered ? (
                    <Zap size={10} />
                  ) : (
                    <ZapOff size={10} />
                  )}
                  {isInserted && ram.isPowered ? 'VCC' : 'ĐÃ XÓA (NGẮT NGUỒN)'}
                </span>
              </div>
              <div
                className={`ram-lamp ${
                  !isInserted ? 'wiped' : ram.isPinVerified ? 'ok' : 'locked'
                }`}
                data-testid="ram-pin-verified"
              >
                <span className="lamp-dot" />
                {ramPinText}
              </div>
              <code className="cell-code tiny" data-testid="ram-session-key">
                Key: {ramSessionKeyText}
              </code>
            </div>
          </div>

          {/* CIRCUIT ROW 2: Private Key (EEPROM) ==> Khối Ký số ECDSA */}
          <div className="silicon-circuit-row">
            <div
              className={`circuit-block eeprom-key-block ${
                isReadKeyBlocked ? 'under-attack' : isSignCircuitLit ? 'active-sign' : ''
              }`}
            >
              <div className="block-head">
                <HardDrive size={12} />
                <span>EEPROM · KHÓA BÍ MẬT</span>
              </div>
              <div className="cell-val locked" data-testid="eeprom-private-key">
                <Lock size={12} />
                {eeprom.isPersonalized
                  ? 'ĐÃ KHÓA CỨNG - CẤM ĐỌC'
                  : 'Chưa sinh khóa'}
              </div>
              <code className="cell-code tiny" data-testid="eeprom-public-key">
                Pub:{' '}
                {eeprom.publicKeyHex
                  ? shortenHex(eeprom.publicKeyHex, 8, 6)
                  : 'Chưa cá thể hóa'}
              </code>
            </div>

            <div className="circuit-link" aria-hidden="true">
              <svg width="24" height="18" viewBox="0 0 24 18">
                <path
                  d="M 0 9 L 18 9"
                  stroke={isSignCircuitLit ? '#a78bfa' : '#475569'}
                  strokeWidth="2.4"
                  strokeDasharray={isSignCircuitLit ? '4 2' : 'none'}
                />
                <path
                  d="M 16 5 L 23 9 L 16 13 Z"
                  fill={isSignCircuitLit ? '#a78bfa' : '#475569'}
                />
              </svg>
            </div>

            <div
              className={`circuit-block ecdsa-block ${
                isSignCircuitLit ? 'active-sign' : ''
              }`}
              data-testid="chip-block-ecdsa"
            >
              <div className="block-head">
                <PenTool size={12} />
                <span>KHỐI KÝ SỐ ECDSA</span>
              </div>
              <div className="ecdsa-desc">
                {isSignCircuitLit
                  ? 'Đang ký Nonce + Tiền + ATC'
                  : 'Ký nội bộ (SHA-256)'}
              </div>
              <div className="atc-row">
                <span className="cell-lbl">ATC:</span>
                <strong className="atc-val" data-testid="eeprom-atc">
                  #{eeprom.atc.toString().padStart(4, '0')} ({eeprom.atc} giao dịch)
                </strong>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
