import { useEffect, useRef, useState } from 'react';
import { ApduChannel } from './core/ApduChannel';
import { CardTerminal } from './core/CardTerminal';
import { SmartCardChip } from './core/SmartCardChip';
import { PivSystem, type PivAttackMode, type PivCertState, type PivKeyRef } from './core/piv/PivSystem';
import { EmvOnlineEngine, type EmvScenario } from './core/emv/EmvOnlineEngine';
import { UmtsAkaEngine, type AkaWindowState } from './core/aka/UmtsAkaEngine';
import { MifareEv1Engine, type MifareSnapshot } from './core/mifare/MifareEv1Engine';
import {
  IDLE_VERDICT,
  type MechanismId,
  type SimulationRunResult,
} from './core/protocolTypes';
import type {
  ApduLogEntry,
  ChipDebugSnapshot,
  PinVerifyResult,
  UnblockResult,
} from './core/types';
import { TopMechanismBar, type PacingMode, type ThemeMode } from './components/TopMechanismBar';
import { ScenarioPresetBar, type PresetItem } from './components/ScenarioPresetBar';
import { ThreeLayerVerdictStrip } from './components/ThreeLayerVerdictStrip';
import { ThreeActorStage } from './components/ThreeActorStage';
import { ApduByteInspectorDrawer } from './components/ApduByteInspectorDrawer';
import { ComparisonMatrixDrawer } from './components/ComparisonMatrixDrawer';

const PIV_PRESETS: PresetItem[] = [
  { id: 'piv-9e-ok', label: '9E chuẩn (Không PIN)', slideHint: 'S10' },
  { id: 'piv-9a-pin', label: '9A · PKI-AUTH (Cần PIN)', slideHint: 'S12' },
  { id: 'piv-no-acl', label: 'Đúng thẻ · Sai quyền', slideHint: 'S12', tone: 'warn' },
  { id: 'piv-crl-18h', label: 'Thu hồi · Trễ cache 18h', slideHint: 'S8', tone: 'warn' },
  { id: 'piv-uid', label: 'Đọc UID tĩnh', slideHint: 'S3', tone: 'danger' },
];

const EMV_PRESETS: PresetItem[] = [
  { id: 'emv-ok', label: 'Chuẩn ARQC + ARPC', slideHint: 'S13' },
  { id: 'emv-limit', label: 'ARQC đúng · Hết hạn mức', slideHint: 'S13', tone: 'warn' },
  { id: 'emv-bypass', label: 'Lừa bước PIN (2010)', slideHint: 'S19', tone: 'danger' },
  { id: 'emv-preplay', label: 'Pre-play RNG yếu', slideHint: 'S19', tone: 'danger' },
];

const AKA_PRESETS: PresetItem[] = [
  { id: 'aka-103', label: 'SEQ = 103 (Chấp nhận)', slideHint: 'S15' },
  { id: 'aka-100', label: 'SEQ = 100 (Lỗi đồng bộ)', slideHint: 'S15', tone: 'warn' },
  { id: 'aka-120', label: 'SEQ = 120 (Vượt Δ=8)', slideHint: 'S15', tone: 'warn' },
  { id: 'aka-badmac', label: 'Sai MAC (Dừng bước ①)', slideHint: 'S15', tone: 'danger' },
];

const MIFARE_PRESETS: PresetItem[] = [
  { id: 'mf-issue', label: 'Phát hành vé mới', slideHint: 'S16' },
  { id: 'mf-tap-ok', label: 'Quét cổng (Có PWD)', slideHint: 'S16' },
  { id: 'mf-tap-nopwd', label: 'Ghi thiếu PWD (NAK)', slideHint: 'S16', tone: 'warn' },
  { id: 'mf-cnt', label: 'Tăng Counter không PWD', slideHint: 'S16', tone: 'danger' },
];

export function App() {
  // Persistent engine instances
  const chipRef = useRef<SmartCardChip | null>(null);
  const channelRef = useRef<ApduChannel | null>(null);
  const terminalRef = useRef<CardTerminal | null>(null);
  const pivRef = useRef<PivSystem | null>(null);
  const emvRef = useRef<EmvOnlineEngine | null>(null);
  const akaRef = useRef<UmtsAkaEngine | null>(null);
  const mifareRef = useRef<MifareEv1Engine | null>(null);

  if (!chipRef.current) {
    const chip = new SmartCardChip();
    const channel = new ApduChannel(chip);
    chipRef.current = chip;
    channelRef.current = channel;
    terminalRef.current = new CardTerminal(channel);
    pivRef.current = new PivSystem(channel);
    emvRef.current = new EmvOnlineEngine();
    akaRef.current = new UmtsAkaEngine();
    mifareRef.current = new MifareEv1Engine();
  }

  const chip = chipRef.current;
  const channel = channelRef.current!;
  const terminal = terminalRef.current!;
  const piv = pivRef.current!;
  const emv = emvRef.current!;
  const aka = akaRef.current!;
  const mifare = mifareRef.current!;

  const [theme, setTheme] = useState<ThemeMode>('light');
  const [mechanism, setMechanism] = useState<MechanismId>('PIV');
  const [pacingMode, setPacingMode] = useState<PacingMode>('AUTO');
  const [activePresetId, setActivePresetId] = useState<string | null>(null);

  const [chipSnapshot, setChipSnapshot] = useState<ChipDebugSnapshot>(() =>
    chip.getVisualizerSnapshot()
  );
  const [logs, setLogs] = useState<ApduLogEntry[]>(() => channel.getLogs());
  const [akaState, setAkaState] = useState<AkaWindowState>(() => aka.getWindowState());
  const [mifareSnapshot, setMifareSnapshot] = useState<MifareSnapshot>(() =>
    mifare.getSnapshot()
  );

  // PIV state
  const [pivKeyRef, setPivKeyRef] = useState<PivKeyRef>('9E');
  const [pivCertState, setPivCertState] = useState<PivCertState>('VALID');
  const [pivCrlSynced, setPivCrlSynced] = useState(true);
  const [pivAuthorized, setPivAuthorized] = useState(true);
  const [pivDistanceBound, setPivDistanceBound] = useState(false);

  // PIN / PUK state
  const [pinInput, setPinInput] = useState('1234');
  const [pukInput, setPukInput] = useState('12345678');
  const [pinFeedback, setPinFeedback] = useState<PinVerifyResult | null>(null);
  const [pukFeedback, setPukFeedback] = useState<UnblockResult | null>(null);

  // EMV state
  const [emvAmount, setEmvAmount] = useState('500000');
  const [emvPolicyApprove, setEmvPolicyApprove] = useState(true);
  const [emvSendArpc, setEmvSendArpc] = useState(true);
  const [emvCheckCvm, setEmvCheckCvm] = useState(true);
  const [emvRngMode, setEmvRngMode] = useState<'CSPRNG' | 'WEAK_PREDICTABLE'>('CSPRNG');

  // AKA state
  const [akaCandidateSeq, setAkaCandidateSeq] = useState('103');
  const [akaTamperMac, setAkaTamperMac] = useState(false);

  // MIFARE state
  const [mifareUsePwd, setMifareUsePwd] = useState(true);

  // Simulation result & pacing
  const [runResult, setRunResult] = useState<SimulationRunResult | null>(null);
  const [visibleStepCount, setVisibleStepCount] = useState(0);
  const [isApduDrawerOpen, setIsApduDrawerOpen] = useState(false);
  const [isCompareDrawerOpen, setIsCompareDrawerOpen] = useState(false);
  const [isBusy, setIsBusy] = useState(false);
  const didBootRef = useRef(false);
  const autoTimerRef = useRef<number | null>(null);

  const syncHardwareSnapshots = () => {
    setChipSnapshot(chip.getVisualizerSnapshot());
    setLogs(channel.getLogs());
    setAkaState(aka.getWindowState());
    setMifareSnapshot(mifare.getSnapshot());
  };

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    const unsub = channel.subscribe(() => {
      setLogs(channel.getLogs());
      setChipSnapshot(chip.getVisualizerSnapshot());
    });
    return unsub;
  }, [channel, chip]);

  // Auto-personalize on initial load so the presenter can immediately click any Slide 10–12 demo!
  useEffect(() => {
    if (didBootRef.current) return;
    didBootRef.current = true;
    void (async () => {
      await chip.personalize();
      await terminal.connectCard();
      syncHardwareSnapshots();
    })();
  }, []);

  // Auto pacing timer
  useEffect(() => {
    if (autoTimerRef.current !== null) {
      window.clearTimeout(autoTimerRef.current);
      autoTimerRef.current = null;
    }
    if (
      pacingMode === 'AUTO' &&
      runResult &&
      visibleStepCount < runResult.steps.length
    ) {
      autoTimerRef.current = window.setTimeout(() => {
        setVisibleStepCount((prev) => Math.min(prev + 1, runResult.steps.length));
      }, 650);
    }
    return () => {
      if (autoTimerRef.current !== null) {
        window.clearTimeout(autoTimerRef.current);
      }
    };
  }, [pacingMode, runResult, visibleStepCount]);

  const presentResult = (res: SimulationRunResult) => {
    setRunResult(res);
    setVisibleStepCount(
      pacingMode === 'STEP' ? 1 : res.steps.length
    );
    syncHardwareSnapshots();
  };

  const handleSelectMechanism = (next: MechanismId) => {
    setMechanism(next);
    setActivePresetId(null);
    setRunResult(null);
    setVisibleStepCount(0);
    setPinFeedback(null);
    setPukFeedback(null);
  };

  const ensurePersonalizedAndInserted = async () => {
    if (!chip.isInserted) {
      chip.insertCard();
      await terminal.connectCard();
    }
    if (!chip.getVisualizerSnapshot().eeprom.isPersonalized) {
      await chip.personalize();
      await terminal.connectCard();
    }
  };

  const handlePersonalize = async () => {
    setIsBusy(true);
    setPinFeedback(null);
    setPukFeedback(null);
    setRunResult(null);
    setVisibleStepCount(0);
    try {
      channel.resetCapturedState();
      piv.resetCapturedSignature();
      if (!chip.isInserted) chip.insertCard();
      await chip.personalize();
      await terminal.connectCard();
    } finally {
      syncHardwareSnapshots();
      setIsBusy(false);
    }
  };

  const handleToggleCard = async () => {
    setIsBusy(true);
    setPinFeedback(null);
    setPukFeedback(null);
    try {
      if (chip.isInserted) {
        chip.removeCard();
        terminal.disconnectCard();
        setRunResult(null);
        setVisibleStepCount(0);
      } else {
        chip.insertCard();
        await terminal.connectCard();
      }
    } finally {
      syncHardwareSnapshots();
      setIsBusy(false);
    }
  };

  const handleVerifyPin = async () => {
    setIsBusy(true);
    setPukFeedback(null);
    try {
      const res = await terminal.verifyPin(pinInput);
      setPinFeedback(res);
    } finally {
      syncHardwareSnapshots();
      setIsBusy(false);
    }
  };

  const handleUnblockPuk = async () => {
    setIsBusy(true);
    setPinFeedback(null);
    try {
      const res = await terminal.unblockPin(pukInput);
      setPukFeedback(res);
    } finally {
      syncHardwareSnapshots();
      setIsBusy(false);
    }
  };

  const executePiv = async (
    overrides?: Partial<{
      keyRef: PivKeyRef;
      certState: PivCertState;
      localCrlSynced: boolean;
      employeeAuthorized: boolean;
      distanceBoundEnabled: boolean;
      attack: PivAttackMode;
    }>
  ) => {
    setIsBusy(true);
    try {
      const res = await piv.runAccessCheck({
        keyRef: overrides?.keyRef ?? pivKeyRef,
        certState: overrides?.certState ?? pivCertState,
        localCrlSynced: overrides?.localCrlSynced ?? pivCrlSynced,
        employeeAuthorized: overrides?.employeeAuthorized ?? pivAuthorized,
        distanceBoundEnabled: overrides?.distanceBoundEnabled ?? pivDistanceBound,
        attack: overrides?.attack ?? 'NONE',
      });
      presentResult(res);
    } finally {
      setIsBusy(false);
    }
  };

  const executeEmv = async (
    scenario: EmvScenario,
    overrides?: Partial<{
      issuerPolicyApprove: boolean;
      sendArpc: boolean;
      checkCvmInArqc: boolean;
      rngMode: 'CSPRNG' | 'WEAK_PREDICTABLE';
    }>
  ) => {
    setIsBusy(true);
    try {
      const res = await emv.runTransaction({
        amount: Number(emvAmount) || 500000,
        issuerPolicyApprove: overrides?.issuerPolicyApprove ?? emvPolicyApprove,
        sendArpc: overrides?.sendArpc ?? emvSendArpc,
        checkCvmInArqc: overrides?.checkCvmInArqc ?? emvCheckCvm,
        rngMode: overrides?.rngMode ?? emvRngMode,
        scenario,
      });
      presentResult(res);
    } finally {
      setIsBusy(false);
    }
  };

  const executeAka = async (seqNum: number, tamperMac: boolean) => {
    setIsBusy(true);
    try {
      const res = await aka.runAka({ candidateSeq: seqNum, tamperMac });
      presentResult(res);
    } finally {
      setIsBusy(false);
    }
  };

  const handleSelectPreset = async (presetId: string) => {
    setActivePresetId(presetId);
    if (mechanism === 'PIV') {
      await ensurePersonalizedAndInserted();
      if (presetId === 'piv-9e-ok') {
        setPivKeyRef('9E');
        setPivCertState('VALID');
        setPivCrlSynced(true);
        setPivAuthorized(true);
        setPivDistanceBound(false);
        await executePiv({
          keyRef: '9E',
          certState: 'VALID',
          localCrlSynced: true,
          employeeAuthorized: true,
          distanceBoundEnabled: false,
          attack: 'NONE',
        });
      } else if (presetId === 'piv-9a-pin') {
        setPivKeyRef('9A');
        setPivCertState('VALID');
        setPivCrlSynced(true);
        setPivAuthorized(true);
        await executePiv({
          keyRef: '9A',
          certState: 'VALID',
          localCrlSynced: true,
          employeeAuthorized: true,
          attack: 'NONE',
        });
      } else if (presetId === 'piv-no-acl') {
        setPivKeyRef('9E');
        setPivCertState('VALID');
        setPivCrlSynced(true);
        setPivAuthorized(false);
        await executePiv({
          keyRef: '9E',
          certState: 'VALID',
          localCrlSynced: true,
          employeeAuthorized: false,
          attack: 'NONE',
        });
      } else if (presetId === 'piv-crl-18h') {
        setPivKeyRef('9E');
        setPivCertState('REVOKED_AT_CA');
        setPivCrlSynced(false);
        setPivAuthorized(true);
        await executePiv({
          keyRef: '9E',
          certState: 'REVOKED_AT_CA',
          localCrlSynced: false,
          employeeAuthorized: true,
          attack: 'NONE',
        });
      } else if (presetId === 'piv-uid') {
        await executePiv({ attack: 'STATIC_UID_CLONE' });
      }
      return;
    }

    if (mechanism === 'EMV') {
      if (presetId === 'emv-ok') {
        setEmvPolicyApprove(true);
        setEmvSendArpc(true);
        setEmvCheckCvm(true);
        setEmvRngMode('CSPRNG');
        await executeEmv('STANDARD_ONLINE', {
          issuerPolicyApprove: true,
          sendArpc: true,
          checkCvmInArqc: true,
          rngMode: 'CSPRNG',
        });
      } else if (presetId === 'emv-limit') {
        setEmvPolicyApprove(false);
        setEmvSendArpc(true);
        await executeEmv('ISSUER_POLICY_DECLINE', {
          issuerPolicyApprove: false,
          sendArpc: true,
        });
      } else if (presetId === 'emv-bypass') {
        await executeEmv('CAMBRIDGE_PIN_BYPASS');
      } else if (presetId === 'emv-preplay') {
        setEmvRngMode('WEAK_PREDICTABLE');
        await executeEmv('PREPLAY_WEAK_RNG', { rngMode: 'WEAK_PREDICTABLE' });
      }
      return;
    }

    if (mechanism === 'AKA') {
      if (presetId === 'aka-103') {
        setAkaCandidateSeq('103');
        setAkaTamperMac(false);
        await executeAka(103, false);
      } else if (presetId === 'aka-100') {
        setAkaCandidateSeq('100');
        setAkaTamperMac(false);
        await executeAka(100, false);
      } else if (presetId === 'aka-120') {
        setAkaCandidateSeq('120');
        setAkaTamperMac(false);
        await executeAka(120, false);
      } else if (presetId === 'aka-badmac') {
        setAkaTamperMac(true);
        await executeAka(Number(akaCandidateSeq) || 103, true);
      }
      return;
    }

    if (mechanism === 'MIFARE') {
      if (presetId === 'mf-issue') {
        presentResult(mifare.issueFreshTicket());
      } else if (presetId === 'mf-tap-ok') {
        setMifareUsePwd(true);
        presentResult(mifare.tapGate(true));
      } else if (presetId === 'mf-tap-nopwd') {
        setMifareUsePwd(false);
        presentResult(mifare.tapGate(false));
      } else if (presetId === 'mf-cnt') {
        presentResult(mifare.incrementCounterWithoutPassword());
      }
    }
  };

  const handleRunPrimary = async () => {
    if (mechanism === 'PIV') {
      await executePiv({ attack: 'NONE' });
    } else if (mechanism === 'EMV') {
      await executeEmv('STANDARD_ONLINE');
    } else if (mechanism === 'AKA') {
      await executeAka(Number(akaCandidateSeq) || 103, akaTamperMac);
    } else {
      presentResult(mifare.tapGate(mifareUsePwd));
    }
  };

  const activePresets =
    mechanism === 'PIV'
      ? PIV_PRESETS
      : mechanism === 'EMV'
      ? EMV_PRESETS
      : mechanism === 'AKA'
      ? AKA_PRESETS
      : MIFARE_PRESETS;

  return (
    <div className="app-viewport">
      <TopMechanismBar
        activeMechanism={mechanism}
        onSelectMechanism={handleSelectMechanism}
        pacingMode={pacingMode}
        onTogglePacing={() =>
          setPacingMode((prev) => (prev === 'AUTO' ? 'STEP' : 'AUTO'))
        }
        stepProgress={
          runResult
            ? { current: visibleStepCount, total: runResult.steps.length }
            : null
        }
        onNextStep={() =>
          setVisibleStepCount((prev) =>
            runResult ? Math.min(prev + 1, runResult.steps.length) : 0
          )
        }
        apduCount={logs.length}
        isApduDrawerOpen={isApduDrawerOpen}
        onToggleApduDrawer={() => {
          setIsApduDrawerOpen((v) => !v);
          setIsCompareDrawerOpen(false);
        }}
        isCompareDrawerOpen={isCompareDrawerOpen}
        onToggleCompareDrawer={() => {
          setIsCompareDrawerOpen((v) => !v);
          setIsApduDrawerOpen(false);
        }}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
      />

      <ScenarioPresetBar
        mechanism={mechanism}
        presets={activePresets}
        activePresetId={activePresetId}
        onSelectPreset={handleSelectPreset}
        onRunPrimary={handleRunPrimary}
        isBusy={isBusy}
        isCardInserted={chipSnapshot.isInserted}
        onPersonalize={handlePersonalize}
        onToggleCard={handleToggleCard}
        onAttackReadKey={() => void executePiv({ attack: 'READ_KEY' })}
        onAttackReplay={() => void executePiv({ attack: 'REPLAY' })}
        onAttackRelay={() => void executePiv({ attack: 'RELAY_NFC' })}
        hasCapturedSig={piv.hasCapturedSignature}
      />

      <ThreeLayerVerdictStrip verdict={runResult?.verdict ?? IDLE_VERDICT} />

      <ThreeActorStage
        mechanism={mechanism}
        chipSnapshot={chipSnapshot}
        runResult={runResult}
        visibleStepCount={visibleStepCount}
        pivKeyRef={pivKeyRef}
        onPivKeyRefChange={setPivKeyRef}
        pivCertState={pivCertState}
        onPivCertStateChange={setPivCertState}
        pivCrlSynced={pivCrlSynced}
        onPivCrlSyncedChange={setPivCrlSynced}
        pivAuthorized={pivAuthorized}
        onPivAuthorizedChange={setPivAuthorized}
        pivDistanceBound={pivDistanceBound}
        onPivDistanceBoundChange={setPivDistanceBound}
        pinInput={pinInput}
        onPinInputChange={setPinInput}
        pukInput={pukInput}
        onPukInputChange={setPukInput}
        pinFeedback={pinFeedback}
        pukFeedback={pukFeedback}
        onVerifyPin={handleVerifyPin}
        onUnblockPuk={handleUnblockPuk}
        emvAmount={emvAmount}
        onEmvAmountChange={setEmvAmount}
        emvPolicyApprove={emvPolicyApprove}
        onEmvPolicyApproveChange={setEmvPolicyApprove}
        emvSendArpc={emvSendArpc}
        onEmvSendArpcChange={setEmvSendArpc}
        emvCheckCvm={emvCheckCvm}
        onEmvCheckCvmChange={setEmvCheckCvm}
        emvRngMode={emvRngMode}
        onEmvRngModeChange={setEmvRngMode}
        akaState={akaState}
        akaCandidateSeq={akaCandidateSeq}
        onAkaCandidateSeqChange={setAkaCandidateSeq}
        akaTamperMac={akaTamperMac}
        onAkaTamperMacChange={setAkaTamperMac}
        onAkaResetSqn={() => {
          aka.resetWindowState();
          setAkaState(aka.getWindowState());
        }}
        mifareSnapshot={mifareSnapshot}
        mifareUsePwd={mifareUsePwd}
        onMifareUsePwdChange={setMifareUsePwd}
        onMifareIssue={() => presentResult(mifare.issueFreshTicket())}
        onMifareIncrCounter={() =>
          presentResult(mifare.incrementCounterWithoutPassword())
        }
        isBusy={isBusy}
      />

      <ApduByteInspectorDrawer
        isOpen={isApduDrawerOpen}
        onClose={() => setIsApduDrawerOpen(false)}
        logs={logs}
        pivByteBreakdown={runResult?.pivByteBreakdown}
        lastCmdHex={runResult?.lastCmdHex}
        lastResHex={runResult?.lastResHex}
        onClearLogs={() => {
          channel.clearLogs();
          syncHardwareSnapshots();
        }}
      />

      <ComparisonMatrixDrawer
        isOpen={isCompareDrawerOpen}
        onClose={() => setIsCompareDrawerOpen(false)}
        onJumpToMode={(m) => handleSelectMechanism(m)}
      />
    </div>
  );
}

export default App;
