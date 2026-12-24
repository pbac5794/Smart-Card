import type { PivByteFieldRow } from '../utils/der';

export type MechanismId = 'PIV' | 'EMV' | 'AKA' | 'MIFARE';

export type ActorNodeId = 'VERIFIER' | 'TERMINAL' | 'CARD' | 'ATTACKER';

export type ChipActiveZone =
  | 'CERT'
  | 'PIN'
  | 'SIGN'
  | 'MAC'
  | 'SQN'
  | 'EEPROM_PAGE'
  | 'BLOCKED';

export type VerdictTone = 'neutral' | 'ok' | 'err' | 'warn';

export interface VerdictTileState {
  tone: VerdictTone;
  badge: string;
  headline: string;
  detail: string;
}

export interface ThreeLayerVerdict {
  apdu: VerdictTileState;
  crypto: VerdictTileState;
  policy: VerdictTileState;
}

export interface ProtocolStepEvent {
  stepNumber: number;
  from: ActorNodeId;
  to: ActorNodeId;
  shortLabel: string;
  detail: string;
  apduHex?: string;
  responseHex?: string;
  statusWord?: string;
  isError?: boolean;
  isWarning?: boolean;
  activeChipZone?: ChipActiveZone;
  formulaNote?: string;
}

export interface SimulationRunResult {
  mechanism: MechanismId;
  scenarioLabel: string;
  steps: ProtocolStepEvent[];
  verdict: ThreeLayerVerdict;
  pivByteBreakdown?: PivByteFieldRow[];
  lastCmdHex?: string;
  lastResHex?: string;
  summaryNote: string;
  challengeHex?: string;
  hashHex?: string;
  signaturePreview?: string;
  rttMs?: number;
}

export const IDLE_VERDICT: ThreeLayerVerdict = {
  apdu: {
    tone: 'neutral',
    badge: 'CHỜ LỆNH',
    headline: 'Chưa truyền APDU',
    detail: 'Chọn kịch bản hoặc bấm Chạy kiểm tra',
  },
  crypto: {
    tone: 'neutral',
    badge: 'CHỜ KIỂM TRA',
    headline: 'Chưa có bằng chứng',
    detail: 'Tách biệt hoàn toàn với mã 90 00',
  },
  policy: {
    tone: 'neutral',
    badge: 'CHỜ QUYẾT ĐỊNH',
    headline: 'Chưa cấp phép',
    detail: 'Xác thực thẻ ≠ Người dùng ≠ Quyền',
  },
};
