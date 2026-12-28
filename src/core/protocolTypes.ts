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
    badge: '—',
    headline: 'Sẵn sàng',
    detail: 'Chưa có gói APDU',
  },
  crypto: {
    tone: 'neutral',
    badge: '—',
    headline: 'Sẵn sàng',
    detail: 'Chưa xác minh',
  },
  policy: {
    tone: 'neutral',
    badge: '—',
    headline: 'Sẵn sàng',
    detail: 'Chưa quyết định',
  },
};
