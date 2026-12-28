import {
  AlertTriangle,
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
  onSelectStepIndex: (index: number) => void;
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
        cardTitle: 'Thẻ PIV',
        cardSub: 'ECDSA P-256 · 9E / 9A',
        midTitle: 'Đầu đọc cửa',
        midSub: 'APDU ISO 7816-4',
        midKey: 'Không giữ khóa bí mật',
        verifierTitle: 'Bên xác minh',
        verifierSub: 'CA / CRL · Quyền cửa',
        verifierKey: 'Khóa công khai pk',
      };
    case 'EMV':
      return {
        cardTitle: 'Thẻ EMV',
        cardSub: 'HMAC-SHA-256 · ARQC/ARPC',
        midTitle: 'Máy POS',
        midSub: 'UN · Chuyển tiếp ARQC',
        midKey: 'Không giữ khóa bí mật',
        verifierTitle: 'Ngân hàng',
        verifierSub: 'Xác thực MAC · Hạn mức',
        verifierKey: 'Khóa đối xứng MK',
      };
    case 'AKA':
      return {
        cardTitle: 'Thẻ USIM',
        cardSub: 'Khóa K · Cửa sổ SEQ_MS',
        midTitle: 'Mạng phục vụ',
        midSub: 'Đối chiếu RES = XRES',
        midKey: 'Không nhận khóa K',
        verifierTitle: 'Mạng nhà (AuC)',
        verifierSub: 'Sinh RAND / AUTN / XRES',
        verifierKey: 'Khóa dài hạn K',
      };
    case 'MIFARE':
      return {
        cardTitle: 'MIFARE EV1',
        cardSub: 'EEPROM · Không CPU',
        midTitle: 'Đầu đọc NFC',
        midSub: '13.56 MHz · Trang 4B',
        midKey: 'Không ký thử thách',
        verifierTitle: 'Cổng vé',
        verifierSub: 'Kiểm tra trạng thái vé',
        verifierKey: 'Quy tắc ĐÃ DÙNG',
      };
  }
}

type PacketTone = 'ok' | 'err' | 'warn' | 'gold';

function getPacketCapsule(
  mechanism: MechanismId,
  step: ProtocolStepEvent | null,
  link: 'CARD_TERM' | 'TERM_VER'
): { label: string; dir: 'ltr' | 'rtl'; tone: PacketTone } | null {
  if (!step) return null;

  const isAttacker = step.from === 'ATTACKER';
  const tone: PacketTone = step.isError
    ? 'err'
    : step.isWarning || isAttacker
    ? 'warn'
    : step.statusWord === '90 00'
    ? 'ok'
    : 'gold';

  // Channel A: Smart Card [LEFT] <-> Terminal [MIDDLE]
  // ltr = upper lane (→) Card -> Terminal; rtl = lower lane (←) Terminal -> Card
  if (link === 'CARD_TERM') {
    if (mechanism === 'PIV') {
      if (step.apduHex?.startsWith('00 B0')) return { label: '00 B0 · 69 82', dir: 'rtl', tone: 'err' };
      if (step.apduHex?.startsWith('FF CA')) return { label: 'FF CA · UID', dir: 'ltr', tone: 'ok' };
      if (step.apduHex?.startsWith('00 CB')) return { label: 'Chứng thư pk', dir: 'ltr', tone: 'ok' };
      if (step.apduHex?.startsWith('00 87')) return { label: '00 87 (h)', dir: 'rtl', tone };
      if (step.stepNumber === 5 && step.isError) {
        return { label: step.statusWord ?? 'ERR', dir: 'ltr', tone: 'err' };
      }
      if (step.stepNumber === 6) {
        return {
          label: step.isWarning ? 'σ_old · 90 00' : 'σ_DER · 90 00',
          dir: 'ltr',
          tone,
        };
      }
      return null;
    }

    if (mechanism === 'EMV') {
      if (step.stepNumber === 1) return { label: step.isWarning ? 'CVM giả' : 'GEN AC · UN', dir: 'rtl', tone };
      if (step.stepNumber === 2) return { label: 'ARQC · 90 00', dir: 'ltr', tone };
      if (step.stepNumber === 5 && step.apduHex?.startsWith('00 82')) {
        return { label: 'ARPC · 90 00', dir: 'rtl', tone };
      }
      return null;
    }

    if (mechanism === 'AKA') {
      if (step.stepNumber === 2) return { label: step.isWarning ? 'AUTN (Sửa MAC)' : 'RAND + AUTN', dir: 'rtl', tone };
      if (step.stepNumber === 3 && step.statusWord === '98 62') return { label: '98 62', dir: 'ltr', tone: 'err' };
      if (step.stepNumber === 3 && step.responseHex?.includes('AUTS')) return { label: 'AUTS', dir: 'ltr', tone: 'warn' };
      if (step.stepNumber === 4) return { label: 'RES · 90 00', dir: 'ltr', tone: 'ok' };
      return null;
    }

    // MIFARE
    if (step.apduHex?.startsWith('30 05')) return { label: 'READ P5', dir: 'rtl', tone: 'gold' };
    if (step.apduHex?.startsWith('1B ')) return { label: 'PWD_AUTH', dir: 'rtl', tone: 'ok' };
    if (step.apduHex?.startsWith('A2 05')) return { label: 'WRITE P5', dir: 'rtl', tone };
    if (step.apduHex?.startsWith('A5 00')) return { label: 'INCR_CNT', dir: 'rtl', tone: 'warn' };
    return null;
  }

  // Channel B: Terminal [MIDDLE] <-> Verifier [RIGHT]
  // ltr = upper lane (→) Terminal -> Verifier; rtl = lower lane (←) Verifier -> Terminal
  if (mechanism === 'PIV') {
    if (step.stepNumber === 1 && step.apduHex?.startsWith('00 CB')) {
      return { label: 'Chứng thư pk', dir: 'ltr', tone: 'gold' };
    }
    if (step.stepNumber === 6) {
      return { label: step.isWarning ? 'σ_old (Replay)' : 'σ_DER', dir: 'ltr', tone };
    }
    if (step.stepNumber === 8) {
      return { label: step.isError ? 'TỪ CHỐI' : 'MỞ CỬA', dir: 'rtl', tone };
    }
    return null;
  }
  if (mechanism === 'EMV') {
    if (step.stepNumber === 3) return { label: 'ARQC', dir: 'ltr', tone: 'gold' };
    if (step.stepNumber === 5) {
      return {
        label: step.apduHex?.startsWith('00 82') ? 'ARPC' : step.isError ? 'ARC 51' : 'ARC 00',
        dir: 'rtl',
        tone,
      };
    }
    return null;
  }
  if (mechanism === 'AKA') {
    if (step.stepNumber === 1) return { label: 'RAND + AUTN', dir: 'rtl', tone: 'gold' };
    return null;
  }
  if (mechanism === 'MIFARE') {
    if (step.stepNumber === 1 && step.from === 'VERIFIER') {
      return { label: 'PWD + P5=01', dir: 'rtl', tone: 'gold' };
    }
    if (step.stepNumber === 2 && step.from === 'VERIFIER') {
      return { label: 'ĐÃ DÙNG', dir: 'rtl', tone: 'err' };
    }
    return null;
  }
  return null;
}

interface PillSwitchProps {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  testId: string;
}

function PillSwitch({ checked, onChange, label, testId }: PillSwitchProps) {
  return (
    <label className={`pill-switch ${checked ? 'checked' : ''}`}>
      <input
        type="checkbox"
        className="sr-only-input"
        data-testid={testId}
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span className="pill-track" aria-hidden="true">
        <span className="pill-thumb" />
      </span>
      <span className="pill-label">{label}</span>
    </label>
  );
}

interface WireChannelProps {
  id: string;
  caption: string;
  isActive: boolean;
  isBroken: boolean;
  isAttackerTapped: boolean;
  packet: { label: string; dir: 'ltr' | 'rtl'; tone: PacketTone } | null;
  statusWord?: string;
}

function toneColor(tone: PacketTone): string {
  switch (tone) {
    case 'err':
      return 'var(--err)';
    case 'warn':
      return 'var(--warn)';
    case 'ok':
      return 'var(--ok)';
    case 'gold':
      return 'var(--gold)';
  }
}

function WireChannel({
  id,
  caption,
  isActive,
  isBroken,
  isAttackerTapped,
  packet,
  statusWord,
}: WireChannelProps) {
  const ltrActive = isActive && packet?.dir === 'ltr';
  const rtlActive = isActive && packet?.dir === 'rtl';
  const activeColor = packet ? toneColor(packet.tone) : 'var(--gold)';

  const upperColor = isBroken
    ? 'var(--warn)'
    : isAttackerTapped && ltrActive
    ? 'var(--err)'
    : ltrActive
    ? activeColor
    : 'var(--wire-muted)';
  const lowerColor = isBroken
    ? 'var(--warn)'
    : isAttackerTapped && !ltrActive
    ? 'var(--err)'
    : rtlActive
    ? activeColor
    : 'var(--wire-muted)';

  const tapTargetY = ltrActive ? 62 : 112;

  return (
    <div
      className={`wire-channel ${isBroken ? 'broken' : ''} ${
        isActive ? 'active' : ''
      } ${isAttackerTapped ? 'under-attack' : ''}`}
    >
      <span className="wire-caption">{caption}</span>

      <div className="wire-svg-box">
        <svg viewBox="0 0 156 170" className="wire-svg" aria-hidden="true">
          <defs>
            <marker
              id={`arrow-r-${id}`}
              markerWidth="8"
              markerHeight="8"
              refX="6"
              refY="4"
              orient="auto"
            >
              <path d="M0,1 L7,4 L0,7 Z" fill={upperColor} />
            </marker>
            <marker
              id={`arrow-l-${id}`}
              markerWidth="8"
              markerHeight="8"
              refX="2"
              refY="4"
              orient="auto"
            >
              <path d="M8,1 L1,4 L8,7 Z" fill={lowerColor} />
            </marker>
          </defs>

          {/* Upper Lane: Left -> Right */}
          {isBroken ? (
            <>
              <line x1="8" y1="62" x2="56" y2="62" stroke={upperColor} strokeWidth="2.5" strokeDasharray="5 5" />
              <line x1="100" y1="62" x2="148" y2="62" stroke={upperColor} strokeWidth="2.5" strokeDasharray="5 5" />
              <path d="M70,54 L86,70 M86,54 L70,70" stroke="var(--warn)" strokeWidth="2.6" strokeLinecap="round" />
            </>
          ) : (
            <line
              x1="8"
              y1="62"
              x2="144"
              y2="62"
              stroke={upperColor}
              strokeWidth={ltrActive ? 3.2 : 2.2}
              strokeDasharray="7 6"
              className={ltrActive ? 'wire-flow-fwd' : ''}
              markerEnd={`url(#arrow-r-${id})`}
            />
          )}

          {/* Lower Lane: Right -> Left */}
          {isBroken ? (
            <>
              <line x1="8" y1="112" x2="56" y2="112" stroke={lowerColor} strokeWidth="2.5" strokeDasharray="5 5" />
              <line x1="100" y1="112" x2="148" y2="112" stroke={lowerColor} strokeWidth="2.5" strokeDasharray="5 5" />
            </>
          ) : (
            <line
              x1="12"
              y1="112"
              x2="148"
              y2="112"
              stroke={lowerColor}
              strokeWidth={rtlActive ? 3.2 : 2.2}
              strokeDasharray="7 6"
              className={rtlActive ? 'wire-flow-rev' : ''}
              markerStart={`url(#arrow-l-${id})`}
            />
          )}

          {/* Attacker vertical wire-tap line */}
          {isAttackerTapped && !isBroken && (
            <>
              <line
                x1="78"
                y1="26"
                x2="78"
                y2={tapTargetY}
                stroke="var(--err)"
                strokeWidth="2.2"
                strokeDasharray="4 3"
              />
              <circle cx="78" cy={tapTargetY} r="4.5" fill="var(--err)" />
            </>
          )}
        </svg>

        {isAttackerTapped && (
          <div className="attacker-overlay" data-testid="attacker-node">
            <Skull size={14} />
            <span>Kẻ tấn công</span>
          </div>
        )}

        {packet && !isBroken && (
          <div
            className={`packet-capsule tone-${packet.tone} ${
              packet.dir === 'ltr' ? 'lane-top' : 'lane-bottom'
            }`}
          >
            {packet.label}
          </div>
        )}
      </div>

      {statusWord && (
        <span className={`bus-sw ${statusWord === '90 00' ? 'ok' : 'err'}`}>
          {statusWord}
        </span>
      )}
    </div>
  );
}

export function ThreeActorStage(props: ThreeActorStageProps) {
  const {
    mechanism,
    chipSnapshot,
    runResult,
    visibleStepCount,
    onSelectStepIndex,
  } = props;
  const { eeprom, ram, isInserted } = chipSnapshot;
  const meta = actorMeta(mechanism);

  const shownSteps: ProtocolStepEvent[] = runResult
    ? runResult.steps.slice(0, visibleStepCount)
    : [];
  const activeStep: ProtocolStepEvent | null =
    shownSteps.length > 0 ? shownSteps[shownSteps.length - 1] : null;
  const activeZone = activeStep?.activeChipZone ?? null;
  const isAttackerActive = activeStep?.from === 'ATTACKER';
  const showPukPanel = mechanism === 'PIV' && isInserted && eeprom.isBlocked;

  const packetCardTerm = getPacketCapsule(mechanism, activeStep, 'CARD_TERM');
  const packetTermVer = getPacketCapsule(mechanism, activeStep, 'TERM_VER');

  const isCardTermActive = packetCardTerm !== null;
  const isTermVerActive = packetTermVer !== null;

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
    <section className="stage-wrapper" aria-label="Sân khấu 3 thực thể">
      <div className="three-actor-grid">
        {/* ACTOR 1 (LEFT): Iconic Navy & Gold Smart Card Cutaway */}
        <div
          className={`smart-card-shell ${
            !isInserted && mechanism === 'PIV' ? 'detached' : ''
          } ${eeprom.isBlocked && mechanism === 'PIV' ? 'card-locked' : ''} ${
            activeStep?.from === 'CARD' || activeStep?.to === 'CARD'
              ? 'is-active'
              : ''
          }`}
          data-testid="smart-card-visual"
        >
          <div className="card-sheen" aria-hidden="true" />
          <div className="card-face-head">
            <svg width="46" height="34" viewBox="0 0 46 34" className="emv-gold-pad" aria-hidden="true">
              <defs>
                <linearGradient id="goldPadGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#F8DF9F" />
                  <stop offset="50%" stopColor="#C68E2E" />
                  <stop offset="100%" stopColor="#9A6A16" />
                </linearGradient>
              </defs>
              <rect x="1" y="1" width="44" height="32" rx="6" fill="url(#goldPadGrad)" stroke="#FDE7AC" strokeWidth="1.2" />
              <line x1="16" y1="1" x2="16" y2="33" stroke="#6F470A" strokeWidth="1.1" />
              <line x1="30" y1="1" x2="30" y2="33" stroke="#6F470A" strokeWidth="1.1" />
              <line x1="1" y1="12" x2="45" y2="12" stroke="#6F470A" strokeWidth="1.1" />
              <line x1="1" y1="22" x2="45" y2="22" stroke="#6F470A" strokeWidth="1.1" />
              <rect x="16" y="12" width="14" height="10" fill="none" stroke="#6F470A" strokeWidth="1" />
            </svg>

            <div className="card-title-block">
              <h2>{meta.cardTitle}</h2>
              <p>{meta.cardSub}</p>
            </div>

            <div className="card-head-right">
              <Wifi size={18} className="nfc-emblem rot90" aria-hidden="true" />
              {mechanism === 'PIV' && (
                <span
                  className={`card-status-pill ${eeprom.isBlocked ? 'err' : 'ok'}`}
                  data-testid="eeprom-blocked-status"
                >
                  {eeprom.isBlocked ? <ShieldOff size={13} /> : <ShieldCheck size={13} />}
                  {eeprom.isBlocked ? 'ĐÃ KHÓA' : 'HOẠT ĐỘNG'}
                </span>
              )}
            </div>
          </div>

          {mechanism === 'MIFARE' ? (
            <div className="chip-die-grid">
              <div className="die-box eeprom">
                <div className="die-title">
                  <HardDrive size={14} /> EEPROM 4-Byte Pages
                </div>
                <div className="mifare-pages">
                  {props.mifareSnapshot.pages.map((pg) => (
                    <div
                      key={pg.page}
                      className={`mifare-page ${pg.page === 5 ? 'highlight' : ''}`}
                      data-testid={`mifare-page-${pg.page}`}
                    >
                      <span>P{pg.page} · {pg.label}</span>
                      <code>{pg.hex}</code>
                    </div>
                  ))}
                </div>
              </div>
              <div className="die-box ram">
                <div className="die-title">
                  <Database size={14} /> Counter 24-bit
                </div>
                <div className="mifare-cnt" data-testid="mifare-counter">
                  CNT0 = <strong>{props.mifareSnapshot.counter24}</strong>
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
                  <HardDrive size={14} /> EEPROM · Bền vững
                </div>
                {mechanism === 'PIV' && (
                  <>
                    <div className="die-kv" data-testid="eeprom-private-key">
                      <Lock size={14} />
                      <span>
                        {eeprom.isPersonalized
                          ? 'sk 9E / 9A: Bị khóa'
                          : 'Chưa cá thể hóa'}
                      </span>
                    </div>
                    <div className="die-kv">
                      <span>pk:</span>
                      <code data-testid="eeprom-public-key">
                        {eeprom.publicKeyHex
                          ? shortenHex(eeprom.publicKeyHex, 8, 6)
                          : '—'}
                      </code>
                    </div>
                    <div className="die-kv-row">
                      <span data-testid="eeprom-retry-counter">
                        PIN <strong>{eeprom.retryCounter}/{eeprom.maxRetries}</strong>
                      </span>
                      <span data-testid="eeprom-atc">
                        ATC <strong>#{eeprom.atc}</strong>
                      </span>
                    </div>
                  </>
                )}
                {mechanism === 'EMV' && (
                  <>
                    <div className="die-kv">
                      <Lock size={14} />
                      <span>Khóa MK: Bị khóa</span>
                    </div>
                    <div className="die-kv">
                      <code>SK = HMAC(MK, ATC)</code>
                    </div>
                  </>
                )}
                {mechanism === 'AKA' && (
                  <>
                    <div className="die-kv">
                      <Lock size={14} />
                      <span>Khóa K: Bị khóa</span>
                    </div>
                    <div className="die-kv">
                      <code>
                        SEQ_MS(i)={props.akaState.seqMsSlot} · Max={props.akaState.seqMsMax} · Δ={props.akaState.delta} · L={props.akaState.ageLimit}
                      </code>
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
                  <Database size={14} /> RAM
                  {mechanism === 'PIV' && (
                    <span
                      className={`vcc-tag ${
                        isInserted && ram.isPowered ? 'on' : 'off'
                      }`}
                      data-testid="ram-power-status"
                    >
                      {isInserted && ram.isPowered ? (
                        <Zap size={12} />
                      ) : (
                        <ZapOff size={12} />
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
                    <code data-testid="ram-session-key">{ramSessionText}</code>
                  </div>
                ) : (
                  <div className="die-kv">
                    <code>{mechanism === 'EMV' ? 'SK phiên' : 'CK / IK phiên'}</code>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* CHANNEL A: Smart Card [LEFT] <-> Terminal [MIDDLE] */}
        <WireChannel
          id="card-term"
          caption={
            !isInserted && mechanism === 'PIV'
              ? 'NGẮT NGUỒN'
              : mechanism === 'MIFARE'
              ? 'RF 13.56 MHz'
              : 'APDU'
          }
          isActive={isCardTermActive || isAttackerActive}
          isBroken={!isInserted && mechanism === 'PIV'}
          isAttackerTapped={isAttackerActive}
          packet={packetCardTerm}
          statusWord={activeStep?.statusWord}
        />

        {/* ACTOR 2 (MIDDLE): Terminal / POS / Serving Network / NFC Reader */}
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
                <Radio size={20} />
              ) : (
                <Wifi size={20} className="rot90" />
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
                    9E · CAK
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${props.pivKeyRef === '9A' ? 'active' : ''}`}
                    data-testid="btn-piv-key-9A"
                    onClick={() => props.onPivKeyRefChange('9A')}
                  >
                    9A · PIN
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
                    placeholder="PIN"
                  />
                  <button
                    type="button"
                    className="mini-action primary"
                    data-testid="btn-verify-pin"
                    disabled={props.isBusy || !isInserted}
                    onClick={props.onVerifyPin}
                  >
                    <KeyRound size={14} />
                    PIN
                  </button>
                </div>

                {showPukPanel && (
                  <div className="puk-inline-box" data-testid="puk-panel">
                    <div className="puk-label">
                      <Unlock size={13} /> PUK (12345678)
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
                        Mở khóa
                      </button>
                    </div>
                  </div>
                )}

                <PillSwitch
                  testId="toggle-piv-distance-bound"
                  checked={props.pivDistanceBound}
                  onChange={props.onPivDistanceBoundChange}
                  label="Giới hạn RTT NFC"
                />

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
                  <span>Số tiền (₫)</span>
                  <input
                    type="number"
                    className="ctrl-input"
                    data-testid="input-emv-amount"
                    value={props.emvAmount}
                    onChange={(e) => props.onEmvAmountChange(e.target.value)}
                  />
                </label>
                <label className="ctrl-row">
                  <span>Bộ sinh UN</span>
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
                    <option value="CSPRNG">CSPRNG</option>
                    <option value="WEAK_PREDICTABLE">RNG yếu</option>
                  </select>
                </label>
              </>
            )}

            {mechanism === 'AKA' && (
              <div className="aka-terminal-badge">
                <code>K = ∅</code>
                <span>RES = XRES</span>
              </div>
            )}

            {mechanism === 'MIFARE' && (
              <>
                <PillSwitch
                  testId="toggle-mifare-pwd"
                  checked={props.mifareUsePwd}
                  onChange={props.onMifareUsePwdChange}
                  label="PWD_AUTH (2026)"
                />
                <button
                  type="button"
                  className="mini-action warn"
                  data-testid="btn-mifare-incr-cnt"
                  onClick={props.onMifareIncrCounter}
                >
                  <AlertTriangle size={14} />
                  <span>Tăng Counter</span>
                </button>
              </>
            )}
          </div>
        </div>

        {/* CHANNEL B: Terminal [MIDDLE] <-> Verifier [RIGHT] */}
        <WireChannel
          id="term-ver"
          caption={
            mechanism === 'PIV'
              ? 'Mạng nội bộ'
              : mechanism === 'EMV'
              ? 'Ngân hàng'
              : mechanism === 'AKA'
              ? 'Vector (no K)'
              : 'Cổng vé'
          }
          isActive={isTermVerActive}
          isBroken={false}
          isAttackerTapped={false}
          packet={packetTermVer}
        />

        {/* ACTOR 3 (RIGHT): Verifier / Bank / Home Network / Gate */}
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
              <Server size={20} />
            </div>
            <div>
              <h2>{meta.verifierTitle}</h2>
              <p>{meta.verifierSub}</p>
            </div>
          </div>
          <div className="key-ownership-chip">{meta.verifierKey}</div>

          <div className="actor-controls">
            {mechanism === 'PIV' && (
              <>
                <label className="ctrl-row">
                  <span>Chứng thư</span>
                  <select
                    className="ctrl-select"
                    data-testid="select-piv-cert"
                    value={props.pivCertState}
                    onChange={(e) =>
                      props.onPivCertStateChange(e.target.value as PivCertState)
                    }
                  >
                    <option value="VALID">Hợp lệ</option>
                    <option value="EXPIRED">Hết hạn</option>
                    <option value="REVOKED_AT_CA">Thu hồi (CA)</option>
                  </select>
                </label>

                <PillSwitch
                  testId="toggle-piv-crl-synced"
                  checked={props.pivCrlSynced}
                  onChange={props.onPivCrlSyncedChange}
                  label="Đồng bộ CRL"
                />

                <PillSwitch
                  testId="toggle-piv-authorized"
                  checked={props.pivAuthorized}
                  onChange={props.onPivAuthorizedChange}
                  label="Quyền vào phòng"
                />
              </>
            )}

            {mechanism === 'EMV' && (
              <>
                <PillSwitch
                  testId="toggle-emv-policy"
                  checked={props.emvPolicyApprove}
                  onChange={props.onEmvPolicyApproveChange}
                  label="Đủ hạn mức"
                />
                <PillSwitch
                  testId="toggle-emv-arpc"
                  checked={props.emvSendArpc}
                  onChange={props.onEmvSendArpcChange}
                  label="Phản hồi ARPC"
                />
                <PillSwitch
                  testId="toggle-emv-check-cvm"
                  checked={props.emvCheckCvm}
                  onChange={props.onEmvCheckCvmChange}
                  label="Đối chiếu CVM"
                />
              </>
            )}

            {mechanism === 'AKA' && (
              <>
                <div className="ctrl-row">
                  <span>SEQ</span>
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
                <PillSwitch
                  testId="toggle-aka-tamper-mac"
                  checked={props.akaTamperMac}
                  onChange={props.onAkaTamperMacChange}
                  label="Sai MAC trong AUTN"
                />
                <button
                  type="button"
                  className="mini-action"
                  data-testid="btn-aka-reset-sqn"
                  onClick={props.onAkaResetSqn}
                >
                  <RotateCcw size={14} />
                  <span>Đặt lại SQN</span>
                </button>
              </>
            )}

            {mechanism === 'MIFARE' && (
              <button
                type="button"
                className="mini-action primary"
                data-testid="btn-mifare-issue"
                onClick={props.onMifareIssue}
              >
                <CreditCard size={15} />
                <span>Phát hành vé mới</span>
              </button>
            )}
          </div>

          {activeStep?.formulaNote && (
            <div className="formula-pill">
              <code>{activeStep.formulaNote}</code>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Clickable Numbered Step Timeline */}
      <div className="step-strip" data-testid="step-timeline">
        {!runResult ? (
          <div className="step-idle-row">
            <span className="step-pill">① —</span>
            <span className="step-idle-text">Sẵn sàng</span>
          </div>
        ) : (
          <>
            <div className="step-pills">
              {runResult.steps.map((s, idx) => {
                const visible = idx < visibleStepCount;
                const isCurrent = idx === visibleStepCount - 1;
                return (
                  <button
                    key={`${s.stepNumber}-${s.shortLabel}`}
                    type="button"
                    className={`step-pill ${!visible ? 'pending' : ''} ${
                      isCurrent ? 'current' : ''
                    } ${s.isError ? 'err' : s.isWarning ? 'warn' : visible ? 'ok' : ''}`}
                    onClick={() => onSelectStepIndex(idx + 1)}
                  >
                    <span>{CIRCLED_NUMS[idx] ?? s.stepNumber}</span>
                    <strong>{s.shortLabel}</strong>
                  </button>
                );
              })}
            </div>
            {activeStep && (
              <div className="active-step-detail" data-testid="active-step-card">
                <strong>
                  {CIRCLED_NUMS[visibleStepCount - 1] ?? activeStep.stepNumber} {activeStep.from} → {activeStep.to}:
                </strong>{' '}
                <span>{activeStep.detail}</span>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}
