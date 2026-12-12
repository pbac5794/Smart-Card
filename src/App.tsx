import { useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Info,
  Shield,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { ApduChannel } from './core/ApduChannel';
import { CardTerminal } from './core/CardTerminal';
import { SmartCardChip } from './core/SmartCardChip';
import type {
  ApduLogEntry,
  CapturedCdaPacket,
  CardConnectionInfo,
  ChipDebugSnapshot,
  PinVerifyResult,
  UnblockResult,
  VerificationResult,
} from './core/types';
import { QuickActionBar } from './components/QuickActionBar';
import {
  InteractiveDiagramStage,
  type ActiveAttackType,
  type FlowTelemetry,
  type PacketBubbleInfo,
} from './components/InteractiveDiagramStage';
import { HexLogDrawer } from './components/HexLogDrawer';

function buildShortPacketBubble(logs: ApduLogEntry[]): PacketBubbleInfo | null {
  for (let i = logs.length - 1; i >= 0; i--) {
    const entry = logs[i];
    if (entry.direction !== 'CARD_TO_TERMINAL' || !entry.statusWord) continue;

    let label = entry.instructionName;
    if (entry.instructionName.includes('SELECT AID')) label = 'SELECT AID';
    else if (entry.instructionName.includes('GET DATA')) label = 'GET PUBLIC KEY';
    else if (entry.instructionName.includes('VERIFY PIN')) label = 'VERIFY PIN';
    else if (entry.instructionName.includes('UNBLOCK PIN')) label = 'UNBLOCK PUK';
    else if (entry.instructionName.includes('INTERNAL AUTHENTICATE')) label = 'SIGN NONCE';
    else if (entry.instructionName.includes('READ PRIVATE KEY')) label = 'READ KEY';

    return {
      label,
      statusWord: entry.statusWord,
      isSuccess: entry.statusCategory === 'SUCCESS',
    };
  }
  return null;
}

const DEFAULT_FLOW_TELEMETRY: FlowTelemetry = {
  activeCircuit: 'SELECT',
  txPacketTitle: 'SELECT AID',
  txPacketDetail: 'Chọn ứng dụng thẻ',
  rxPacketTitle: 'ATR + Trạng thái',
  rxPacketDetail: '90 00',
  posVerifyState: 'IDLE',
};

export function App() {
  const chipRef = useRef<SmartCardChip | null>(null);
  const channelRef = useRef<ApduChannel | null>(null);
  const terminalRef = useRef<CardTerminal | null>(null);

  if (!chipRef.current) {
    const chip = new SmartCardChip();
    const channel = new ApduChannel(chip);
    const terminal = new CardTerminal(channel);
    chipRef.current = chip;
    channelRef.current = channel;
    terminalRef.current = terminal;
  }

  const chip = chipRef.current;
  const channel = channelRef.current!;
  const terminal = terminalRef.current!;

  const [chipSnapshot, setChipSnapshot] = useState<ChipDebugSnapshot>(() =>
    chip.getVisualizerSnapshot()
  );
  const [connectionInfo, setConnectionInfo] = useState<CardConnectionInfo>(() =>
    terminal.getConnectionInfo()
  );
  const [logs, setLogs] = useState<ApduLogEntry[]>(() => channel.getLogs());
  const [capturedCda, setCapturedCda] = useState<CapturedCdaPacket | null>(() =>
    channel.getCapturedCda()
  );

  const [pinInput, setPinInput] = useState('1234');
  const [pukInput, setPukInput] = useState('12345678');
  const [amountInput, setAmountInput] = useState('500000');
  const [tamperAmountInput, setTamperAmountInput] = useState('9999999');

  const [pinFeedback, setPinFeedback] = useState<PinVerifyResult | null>(null);
  const [pukFeedback, setPukFeedback] = useState<UnblockResult | null>(null);
  const [verificationResult, setVerificationResult] = useState<VerificationResult | null>(
    null
  );
  const [activeAttack, setActiveAttack] = useState<ActiveAttackType>('NONE');
  const [flowTelemetry, setFlowTelemetry] = useState<FlowTelemetry>(
    DEFAULT_FLOW_TELEMETRY
  );
  const [bannerOverride, setBannerOverride] = useState<{
    status: 'VALID' | 'BLOCKED';
    title: string;
    detail: string;
  } | null>(null);
  const [ramWipeFlash, setRamWipeFlash] = useState(false);
  const [isHexDrawerOpen, setIsHexDrawerOpen] = useState(false);
  const [isBusy, setIsBusy] = useState(false);
  const didAutoConnectRef = useRef(false);

  const syncAllState = () => {
    setChipSnapshot(chip.getVisualizerSnapshot());
    setConnectionInfo(terminal.getConnectionInfo());
    setLogs(channel.getLogs());
    setCapturedCda(channel.getCapturedCda());
  };

  useEffect(() => {
    const unsubscribe = channel.subscribe(() => {
      setLogs(channel.getLogs());
      setCapturedCda(channel.getCapturedCda());
      setChipSnapshot(chip.getVisualizerSnapshot());
    });
    return unsubscribe;
  }, [channel, chip]);

  useEffect(() => {
    if (didAutoConnectRef.current) return;
    didAutoConnectRef.current = true;
    if (chip.isInserted && !terminal.getConnectionInfo().connected) {
      void terminal.connectCard().then(() => {
        syncAllState();
      });
    }
  }, [chip, terminal]);

  const packetBubble = useMemo(() => buildShortPacketBubble(logs), [logs]);

  const handlePersonalize = async () => {
    setIsBusy(true);
    setPinFeedback(null);
    setPukFeedback(null);
    setVerificationResult(null);
    setBannerOverride(null);
    setActiveAttack('NONE');
    try {
      channel.resetCapturedState();
      if (!chip.isInserted) {
        chip.insertCard();
      }
      await chip.personalize();
      await terminal.connectCard();
      setFlowTelemetry({
        activeCircuit: 'SELECT',
        txPacketTitle: 'SELECT AID + GET KEY',
        txPacketDetail: 'Sinh khóa ECDSA P-256',
        rxPacketTitle: 'Public Key (65B)',
        rxPacketDetail: 'Gửi Public Key về POS',
        posVerifyState: 'IDLE',
      });
    } finally {
      syncAllState();
      setIsBusy(false);
    }
  };

  const handleToggleCard = async () => {
    setIsBusy(true);
    setPinFeedback(null);
    setPukFeedback(null);
    setBannerOverride(null);
    setActiveAttack('NONE');
    try {
      if (chip.isInserted) {
        chip.removeCard();
        terminal.disconnectCard();
        setRamWipeFlash(true);
        setTimeout(() => setRamWipeFlash(false), 700);
        setFlowTelemetry({
          activeCircuit: 'IDLE',
          txPacketTitle: 'NGẮT KẾT NỐI',
          txPacketDetail: 'Đã rút thẻ khỏi khe',
          rxPacketTitle: 'RAM ĐÃ XÓA',
          rxPacketDetail: 'EEPROM giữ nguyên',
          posVerifyState: 'IDLE',
        });
      } else {
        chip.insertCard();
        await terminal.connectCard();
        setFlowTelemetry({
          activeCircuit: 'SELECT',
          txPacketTitle: 'SELECT AID',
          txPacketDetail: 'Kết nối lại thẻ',
          rxPacketTitle: 'ATR + Trạng thái',
          rxPacketDetail: '90 00',
          posVerifyState: 'IDLE',
        });
      }
    } finally {
      syncAllState();
      setIsBusy(false);
    }
  };

  const handleVerifyPin = async () => {
    setIsBusy(true);
    setPukFeedback(null);
    setBannerOverride(null);
    setActiveAttack('NONE');
    try {
      const res = await terminal.verifyPin(pinInput);
      setPinFeedback(res);
      setFlowTelemetry({
        activeCircuit: 'PIN',
        txPacketTitle: 'VERIFY PIN',
        txPacketDetail: `PIN [${'•'.repeat(pinInput.length || 4)}]`,
        rxPacketTitle: res.success ? 'PIN OK (RAM Mở)' : `Từ chối (${res.statusWord})`,
        rxPacketDetail: res.success ? '90 00' : res.message,
        posVerifyState: 'IDLE',
      });
    } finally {
      syncAllState();
      setIsBusy(false);
    }
  };

  const handleUnblockPuk = async () => {
    setIsBusy(true);
    setPinFeedback(null);
    setBannerOverride(null);
    setActiveAttack('NONE');
    try {
      const res = await terminal.unblockPin(pukInput);
      setPukFeedback(res);
      setFlowTelemetry({
        activeCircuit: 'PIN',
        txPacketTitle: 'UNBLOCK PUK',
        txPacketDetail: 'PUK 8 ký tự',
        rxPacketTitle: res.success ? 'Đã mở khóa (3/3)' : `Lỗi (${res.statusWord})`,
        rxPacketDetail: res.statusWord,
        posVerifyState: 'IDLE',
      });
    } finally {
      syncAllState();
      setIsBusy(false);
    }
  };

  const handleExecuteTransaction = async () => {
    setIsBusy(true);
    setBannerOverride(null);
    setActiveAttack('NONE');
    try {
      const parsedAmount = Number(amountInput) || 0;
      const result = await terminal.executeTransaction(parsedAmount);
      setVerificationResult(result);

      const formattedAmt = parsedAmount.toLocaleString('vi-VN');
      if (result.status === 'VALID') {
        setFlowTelemetry({
          activeCircuit: 'SIGN',
          txPacketTitle: `Nonce + ${formattedAmt} ₫`,
          txPacketDetail: `Challenge ${result.nonceHex.slice(0, 8)}…`,
          rxPacketTitle: `Chữ ký ECDSA (64B)`,
          rxPacketDetail: `ATC #${result.atc ?? 0} · 90 00`,
          currentNonceHex: result.nonceHex,
          currentAtc: result.atc ?? undefined,
          posVerifyState: 'VALID',
        });
      } else {
        setFlowTelemetry({
          activeCircuit: 'SIGN',
          txPacketTitle: `Nonce + ${formattedAmt} ₫`,
          txPacketDetail: `Challenge ${result.nonceHex.slice(0, 8)}…`,
          rxPacketTitle: `Từ chối (${result.statusWord})`,
          rxPacketDetail: result.reason,
          currentNonceHex: result.nonceHex,
          posVerifyState: 'CARD_ERROR',
          posVerifyReason: result.reason,
        });
      }
    } finally {
      syncAllState();
      setIsBusy(false);
    }
  };

  const handleAttackReadPrivateKey = async () => {
    setIsBusy(true);
    setActiveAttack('READ_KEY');
    try {
      const sw = await channel.injectReadPrivateKeyAttack();
      setBannerOverride({
        status: 'BLOCKED',
        title: `BỊ CHẶN — TỪ CHỐI ĐỌC TRỘM PRIVATE KEY (${sw})`,
        detail:
          'Vi mạch Smart Card khóa cứng Private Key (extractable: false) và trả về mã lỗi 69 82.',
      });
      setFlowTelemetry({
        activeCircuit: 'READ_KEY_BLOCKED',
        txPacketTitle: 'READ KEY (00 B0)',
        txPacketDetail: 'Thử đọc Private Key',
        rxPacketTitle: `BỊ CHẶN · ${sw}`,
        rxPacketDetail: 'Khóa bí mật bất khả xâm phạm',
        posVerifyState: 'CARD_ERROR',
        posVerifyReason: 'Lệnh 00 B0 bị vi mạch từ chối (69 82)',
      });
    } finally {
      syncAllState();
      setIsBusy(false);
    }
  };

  const handleAttackReplay = async () => {
    const captured = channel.getCapturedCda();
    if (!captured) {
      setActiveAttack('REPLAY');
      setBannerOverride({
        status: 'BLOCKED',
        title: 'CHƯA CÓ GÓI TIN CDA ĐỂ REPLAY',
        detail:
          'Hãy thực hiện 1 giao dịch hợp lệ trước để Attacker bắt được chữ ký, sau đó nhấn lại nút Replay.',
      });
      return;
    }
    setIsBusy(true);
    setBannerOverride(null);
    setActiveAttack('REPLAY');
    try {
      channel.armReplayAttack();
      const parsedAmount = Number(amountInput) || 500000;
      const result = await terminal.executeTransaction(parsedAmount);
      setVerificationResult(result);
      setFlowTelemetry({
        activeCircuit: 'SIGN',
        txPacketTitle: `Nonce mới + ${parsedAmount.toLocaleString('vi-VN')} ₫`,
        txPacketDetail: `Challenge ${result.nonceHex.slice(0, 8)}…`,
        rxPacketTitle: `Sig cũ (ATC #${captured.atc})`,
        rxPacketDetail: 'Bơm đè vào Nonce mới',
        replayedAtc: captured.atc,
        currentNonceHex: result.nonceHex,
        currentAtc: result.atc ?? undefined,
        posVerifyState: result.status === 'ERROR' ? 'CARD_ERROR' : 'REPLAY_FAIL',
        posVerifyReason: result.reason,
      });
    } finally {
      syncAllState();
      setIsBusy(false);
    }
  };

  const handleAttackTamperAmount = async () => {
    setIsBusy(true);
    setBannerOverride(null);
    setActiveAttack('TAMPER');
    try {
      const origAmount = Number(amountInput) || 500000;
      const rawTamper = Number(tamperAmountInput) || 9999999;
      const effectiveTamper =
        rawTamper === origAmount ? origAmount * 10 + 100000 : rawTamper;
      channel.armAmountTamperAttack(effectiveTamper);
      const result = await terminal.executeTransaction(origAmount);
      setVerificationResult(result);
      setFlowTelemetry({
        activeCircuit: 'SIGN',
        txPacketTitle: `Nonce + ${origAmount.toLocaleString('vi-VN')} ₫`,
        txPacketDetail: `Challenge ${result.nonceHex.slice(0, 8)}…`,
        rxPacketTitle: `Sửa ${effectiveTamper.toLocaleString('vi-VN')} ₫`,
        rxPacketDetail: 'Chữ ký gốc không khớp',
        tamperOriginalAmount: origAmount,
        tamperModifiedAmount: effectiveTamper,
        currentNonceHex: result.nonceHex,
        currentAtc: result.atc ?? undefined,
        posVerifyState: result.status === 'ERROR' ? 'CARD_ERROR' : 'TAMPER_FAIL',
        posVerifyReason: result.reason,
      });
    } finally {
      syncAllState();
      setIsBusy(false);
    }
  };

  const handleClearLogs = () => {
    channel.clearLogs();
    syncAllState();
  };

  let verdictClass = 'idle';
  let verdictTitle = 'SẴN SÀNG MÔ PHỎNG — NHẤN "CÁ THỂ HÓA THẺ" ĐỂ BẮT ĐẦU';
  let verdictDetail =
    'Cá thể hóa thẻ → Xác thực PIN (1234) → Giao dịch CDA → Thử các kịch bản tấn công & khóa thẻ.';

  if (bannerOverride) {
    verdictClass = bannerOverride.status === 'VALID' ? 'valid' : 'blocked';
    verdictTitle = bannerOverride.title;
    verdictDetail = bannerOverride.detail;
  } else if (verificationResult) {
    if (verificationResult.status === 'VALID') {
      verdictClass = 'valid';
      verdictTitle = `HỢP LỆ — ${verificationResult.title}`;
      verdictDetail = verificationResult.reason;
    } else {
      verdictClass = 'blocked';
      verdictTitle = `BỊ CHẶN — ${verificationResult.title}`;
      verdictDetail = verificationResult.reason;
    }
  }

  return (
    <div className="app-shell">
      <header className="top-header">
        <div className="header-title-group">
          <div className="header-icon">
            <Shield size={18} />
          </div>
          <h1 className="header-title">
            Mô phỏng Hệ thống Thẻ Thông Minh (Smart Card)
          </h1>
          <span className="header-inline-spec">
            ISO/IEC 7816-4 · Anti-Tearing &amp; CDA
          </span>
        </div>

        <div className="header-actions">
          <span className="tech-pill highlight">ECDSA P-256 · Non-Extractable</span>
          <button
            type="button"
            className={`qbtn ${isHexDrawerOpen ? 'qbtn-primary' : 'qbtn-secondary'}`}
            data-testid="btn-toggle-hex-log"
            onClick={() => setIsHexDrawerOpen((prev) => !prev)}
          >
            <Terminal size={13} />
            Log Hex APDU ({logs.length})
            {isHexDrawerOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          </button>
        </div>
      </header>

      <QuickActionBar
        isCardInserted={chipSnapshot.isInserted}
        capturedCda={capturedCda}
        isBusy={isBusy}
        onPersonalize={handlePersonalize}
        onToggleCard={handleToggleCard}
        onAttackReadPrivateKey={handleAttackReadPrivateKey}
        onAttackReplay={handleAttackReplay}
        onAttackTamperAmount={handleAttackTamperAmount}
      />

      <div
        className={`verdict-banner ${verdictClass}`}
        data-testid="verification-status"
        role="status"
      >
        <div className="verdict-icon">
          {verdictClass === 'valid' ? (
            <CheckCircle2 size={20} />
          ) : verdictClass === 'blocked' ? (
            <ShieldAlert size={20} />
          ) : (
            <Info size={19} />
          )}
        </div>
        <div className="verdict-copy">
          <div className="verdict-title">{verdictTitle}</div>
          <div className="verdict-detail">{verdictDetail}</div>
        </div>
      </div>

      <InteractiveDiagramStage
        snapshot={chipSnapshot}
        isTerminalConnected={connectionInfo.connected}
        isTerminalBlocked={connectionInfo.connected && connectionInfo.isBlocked}
        pinInput={pinInput}
        onPinInputChange={setPinInput}
        pukInput={pukInput}
        onPukInputChange={setPukInput}
        amountInput={amountInput}
        onAmountInputChange={setAmountInput}
        pinFeedback={pinFeedback}
        pukFeedback={pukFeedback}
        packetBubble={packetBubble}
        activeAttack={activeAttack}
        flowTelemetry={flowTelemetry}
        tamperAmountInput={tamperAmountInput}
        ramWipeFlash={ramWipeFlash}
        isBusy={isBusy}
        onVerifyPin={handleVerifyPin}
        onUnblockPuk={handleUnblockPuk}
        onExecuteTransaction={handleExecuteTransaction}
      />

      <HexLogDrawer
        isOpen={isHexDrawerOpen}
        logs={logs}
        tamperAmountInput={tamperAmountInput}
        onTamperAmountInputChange={setTamperAmountInput}
        onClearLogs={handleClearLogs}
      />
    </div>
  );
}

export default App;
