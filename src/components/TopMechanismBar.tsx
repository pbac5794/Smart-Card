import {
  ArrowRight,
  Columns2,
  Moon,
  Pause,
  Play,
  Sun,
  Terminal,
} from 'lucide-react';
import type { MechanismId } from '../core/protocolTypes';

export type PacingMode = 'AUTO' | 'STEP';
export type ThemeMode = 'light' | 'dark';

interface TopMechanismBarProps {
  activeMechanism: MechanismId;
  onSelectMechanism: (m: MechanismId) => void;
  pacingMode: PacingMode;
  onTogglePacing: () => void;
  stepProgress: { current: number; total: number } | null;
  onNextStep: () => void;
  apduCount: number;
  isApduDrawerOpen: boolean;
  onToggleApduDrawer: () => void;
  isCompareDrawerOpen: boolean;
  onToggleCompareDrawer: () => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
}

const MECHANISM_TABS: Array<{ id: MechanismId; label: string }> = [
  { id: 'PIV', label: 'PIV 9E/9A' },
  { id: 'EMV', label: 'EMV' },
  { id: 'AKA', label: 'UMTS AKA' },
  { id: 'MIFARE', label: 'MIFARE EV1' },
];

export function TopMechanismBar({
  activeMechanism,
  onSelectMechanism,
  pacingMode,
  onTogglePacing,
  stepProgress,
  onNextStep,
  apduCount,
  isApduDrawerOpen,
  onToggleApduDrawer,
  isCompareDrawerOpen,
  onToggleCompareDrawer,
  theme,
  onToggleTheme,
}: TopMechanismBarProps) {
  const hasMoreSteps =
    stepProgress !== null && stepProgress.current < stepProgress.total;

  return (
    <header className="top-nav">
      <div className="brand-block">
        <div className="brand-chip-mark" aria-hidden="true">
          <svg width="32" height="24" viewBox="0 0 38 29">
            <rect
              x="1"
              y="1"
              width="36"
              height="27"
              rx="5"
              fill="#C68E2E"
              stroke="#F7DC9C"
              strokeWidth="1.4"
            />
            <line x1="13" y1="1" x2="13" y2="28" stroke="#7A4F0E" strokeWidth="1.1" />
            <line x1="25" y1="1" x2="25" y2="28" stroke="#7A4F0E" strokeWidth="1.1" />
            <line x1="1" y1="10" x2="37" y2="10" stroke="#7A4F0E" strokeWidth="1.1" />
            <line x1="1" y1="19" x2="37" y2="19" stroke="#7A4F0E" strokeWidth="1.1" />
          </svg>
        </div>
        <h1>Smart Card</h1>
      </div>

      <nav className="mechanism-tabs" aria-label="Cơ chế thẻ thông minh">
        {MECHANISM_TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={`mech-tab ${activeMechanism === tab.id ? 'active' : ''}`}
            data-testid={`tab-mode-${tab.id}`}
            onClick={() => onSelectMechanism(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      <div className="top-tools">
        <button
          type="button"
          className="tool-btn"
          data-testid="btn-toggle-pacing"
          onClick={onTogglePacing}
        >
          {pacingMode === 'AUTO' ? <Play size={15} /> : <Pause size={15} />}
          <span>{pacingMode === 'AUTO' ? 'Tự động' : 'Từng bước'}</span>
        </button>

        {hasMoreSteps && (
          <button
            type="button"
            className="tool-btn accent-gold"
            data-testid="btn-next-step"
            onClick={onNextStep}
          >
            <span>
              Bước tiếp ({stepProgress.current}/{stepProgress.total})
            </span>
            <ArrowRight size={15} />
          </button>
        )}

        <button
          type="button"
          className={`tool-btn ${isApduDrawerOpen ? 'active' : ''}`}
          data-testid="btn-toggle-hex-log"
          onClick={onToggleApduDrawer}
        >
          <Terminal size={15} />
          <span>APDU ({apduCount})</span>
        </button>

        <button
          type="button"
          className={`tool-btn ${isCompareDrawerOpen ? 'active' : ''}`}
          data-testid="btn-open-compare-drawer"
          onClick={onToggleCompareDrawer}
        >
          <Columns2 size={15} />
          <span>So sánh</span>
        </button>

        <button
          type="button"
          className="tool-btn icon-only"
          data-testid="btn-toggle-theme"
          onClick={onToggleTheme}
          aria-label={theme === 'light' ? 'Nền tối' : 'Nền sáng'}
        >
          {theme === 'light' ? <Moon size={16} /> : <Sun size={16} />}
        </button>
      </div>
    </header>
  );
}
