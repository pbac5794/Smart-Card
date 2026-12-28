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
  tone?: 'default' | 'danger' | 'warn';
}

interface ScenarioPresetBarProps {
  mechanism: MechanismId;
  presets: PresetItem[];
  activePresetId: string | null;
  onSelectPreset: (presetId: string) => void;
  onRunPrimary: () => void;
  isBusy: boolean;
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
    <div className="scenario-bar" role="toolbar" aria-label="Kịch bản">
      <div className="scenario-presets">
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
            {p.label}
          </button>
        ))}
      </div>

      <div className="scenario-actions">
        {mechanism === 'PIV' && (
          <>
            <button
              type="button"
              className="mini-action danger"
              data-testid="btn-attack-read-key"
              disabled={isBusy || !isCardInserted}
              onClick={onAttackReadKey}
            >
              <ShieldAlert size={15} />
              <span>00 B0</span>
            </button>
            <button
              type="button"
              className="mini-action warn"
              data-testid="btn-attack-replay"
              disabled={isBusy || !isCardInserted}
              onClick={onAttackReplay}
              data-has-sig={hasCapturedSig ? 'true' : 'false'}
            >
              <Repeat size={15} />
              <span>Replay</span>
            </button>
            <button
              type="button"
              className="mini-action warn"
              data-testid="btn-attack-relay"
              disabled={isBusy || !isCardInserted}
              onClick={onAttackRelay}
            >
              <Radio size={15} />
              <span>Relay</span>
            </button>
            <button
              type="button"
              className="mini-action"
              data-testid="btn-toggle-card"
              disabled={isBusy}
              onClick={onToggleCard}
            >
              {isCardInserted ? <Unplug size={15} /> : <PlugZap size={15} />}
              <span>{isCardInserted ? 'Rút thẻ' : 'Cắm thẻ'}</span>
            </button>
            <button
              type="button"
              className="mini-action"
              data-testid="btn-personalize"
              disabled={isBusy}
              onClick={onPersonalize}
            >
              <KeyRound size={15} />
              <span>Cá thể hóa</span>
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
          <Play size={15} />
          <span>{mechanism === 'MIFARE' ? 'Quét vé' : 'Chạy'}</span>
        </button>
      </div>
    </div>
  );
}
