import {
  KeyRound,
  Play,
  PlugZap,
  Radio,
  Repeat,
  ShieldAlert,
  Unplug,
} from 'lucide-react';
import type { MechanismId } from '../core/protocolTypes';

export interface PresetItem {
  id: string;
  label: string;
  slideHint?: string;
  tone?: 'default' | 'danger' | 'warn';
}

interface ScenarioPresetBarProps {
  mechanism: MechanismId;
  presets: PresetItem[];
  activePresetId: string | null;
  onSelectPreset: (presetId: string) => void;
  onRunPrimary: () => void;
  isBusy: boolean;
  // PIV hardware shortcuts
  isCardInserted: boolean;
  onPersonalize: () => void;
  onToggleCard: () => void;
  onAttackReadKey: () => void;
  onAttackReplay: () => void;
  onAttackRelay: () => void;
  hasCapturedSig: boolean;
}

export function ScenarioPresetBar({
  mechanism,
  presets,
  activePresetId,
  onSelectPreset,
  onRunPrimary,
  isBusy,
  isCardInserted,
  onPersonalize,
  onToggleCard,
  onAttackReadKey,
  onAttackReplay,
  onAttackRelay,
  hasCapturedSig,
}: ScenarioPresetBarProps) {
  return (
    <div className="scenario-bar" role="toolbar" aria-label="Kịch bản nhanh theo Slide">
      <div className="scenario-presets">
        <span className="bar-label">Kịch bản:</span>
        {presets.map((p) => (
          <button
            key={p.id}
            type="button"
            className={`preset-pill ${p.tone ?? 'default'} ${
              activePresetId === p.id ? 'active' : ''
            }`}
            data-testid={`preset-${p.id}`}
            disabled={isBusy}
            onClick={() => onSelectPreset(p.id)}
          >
            <span>{p.label}</span>
            {p.slideHint && <small>{p.slideHint}</small>}
          </button>
        ))}
      </div>

      <div className="scenario-actions">
        {mechanism === 'PIV' && (
          <>
            <button
              type="button"
              className="mini-action"
              data-testid="btn-personalize"
              disabled={isBusy}
              onClick={onPersonalize}
            >
              <KeyRound size={13} />
              <span>Cá thể hóa</span>
            </button>
            <button
              type="button"
              className="mini-action"
              data-testid="btn-toggle-card"
              disabled={isBusy}
              onClick={onToggleCard}
            >
              {isCardInserted ? <Unplug size={13} /> : <PlugZap size={13} />}
              <span>{isCardInserted ? 'Rút thẻ' : 'Cắm thẻ'}</span>
            </button>
            <button
              type="button"
              className="mini-action danger"
              data-testid="btn-attack-read-key"
              disabled={isBusy || !isCardInserted}
              onClick={onAttackReadKey}
            >
              <ShieldAlert size={13} />
              <span>00 B0 (69 82)</span>
            </button>
            <button
              type="button"
              className="mini-action warn"
              data-testid="btn-attack-replay"
              disabled={isBusy || !isCardInserted}
              onClick={onAttackReplay}
              title={hasCapturedSig ? 'Phát lại chữ ký vừa bắt' : 'Sẽ gửi chữ ký sai lệch'}
            >
              <Repeat size={13} />
              <span>Replay</span>
            </button>
            <button
              type="button"
              className="mini-action warn"
              data-testid="btn-attack-relay"
              disabled={isBusy || !isCardInserted}
              onClick={onAttackRelay}
            >
              <Radio size={13} />
              <span>Relay NFC</span>
            </button>
          </>
        )}

        <button
          type="button"
          className="run-primary-btn"
          data-testid="btn-run-flow"
          disabled={isBusy || (mechanism === 'PIV' && !isCardInserted)}
          onClick={onRunPrimary}
        >
          <Play size={13} />
          <span>
            {mechanism === 'MIFARE' ? 'Quét cổng vé' : 'Chạy kiểm tra'}
          </span>
        </button>
      </div>
    </div>
  );
}
