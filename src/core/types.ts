/**
 * Shared protocol types for the Smart Card simulation.
 * CardTerminal ONLY depends on ApduTransport and these DTOs — never SmartCardChip.
 */

export interface ApduTransport {
  transmitAPDU(hexCommand: string): Promise<string>;
}

export type ApduDirection = 'TERMINAL_TO_CARD' | 'CARD_TO_TERMINAL';

export type ApduStatusCategory = 'COMMAND' | 'SUCCESS' | 'ERROR';

export interface ApduLogEntry {
  id: number;
  timestamp: string;
  direction: ApduDirection;
  instructionName: string;
  hex: string;
  statusWord: string | null;
  statusDescription: string | null;
  statusCategory: ApduStatusCategory;
  isMitmIntercepted: boolean;
  mitmNote?: string;
}

export interface CapturedCdaPacket {
  nonceHex: string;
  amount: number;
  amountHex: string;
  atc: number;
  atcHex: string;
  signatureHex: string;
  capturedAt: string;
}

export type VerificationStatus = 'IDLE' | 'VALID' | 'INVALID' | 'ERROR';

export interface VerificationResult {
  status: VerificationStatus;
  title: string;
  reason: string;
  amount: number;
  nonceHex: string;
  atc: number | null;
  signaturePreview: string | null;
  statusWord: string;
  timestamp: string;
}

export interface PinVerifyResult {
  success: boolean;
  statusWord: string;
  retriesLeft: number | null;
  isBlocked: boolean;
  message: string;
}

export interface UnblockResult {
  success: boolean;
  statusWord: string;
  message: string;
}

export interface CardConnectionInfo {
  connected: boolean;
  atrHex: string;
  isPersonalized: boolean;
  isBlocked: boolean;
  retryCounter: number;
  publicKeyHex: string | null;
}

export interface ChipDebugSnapshot {
  isInserted: boolean;
  eeprom: {
    isPersonalized: boolean;
    privateKeyLocked: boolean;
    privateKeyExtractable: boolean;
    publicKeyHex: string | null;
    pinMasked: string;
    pukMasked: string;
    retryCounter: number;
    maxRetries: number;
    isBlocked: boolean;
    atc: number;
    antiTearingTrace: string[];
  };
  ram: {
    isPowered: boolean;
    isPinVerified: boolean;
    sessionKeyHex: string | null;
  };
}
