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

const MECHANISM_TABS: Array<{ id: MechanismId; label: string; sub: string }> = [
  { id: 'PIV', label: '① PIV 9E / 9A', sub: 'Chữ ký số' },
  { id: 'EMV', label: '② EMV Trực tuyến', sub: 'ARQC/ARPC' },
  { id: 'AKA', label: '③ UMTS AKA', sub: 'MAC & SQN' },
  { id: 'MIFARE', label: '④ Vé MIFARE EV1', sub: 'Thẻ nhớ' },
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
        <div className="brand-chip-mark" aria-hidden="true" />
        <div className="brand-text">
          <h1>Mô phỏng Thẻ Thông Minh</h1>
          <span>ECDSA P-256 · APDU · PIV / EMV / AKA / MIFARE</span>
        </div>
      </div>

      <nav className="mechanism-tabs" aria-label="Chọn cơ chế thẻ thông minh">
        {MECHANISM_TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={`mech-tab ${activeMechanism === tab.id ? 'active' : ''}`}
            data-testid={`tab-mode-${tab.id}`}
            onClick={() => onSelectMechanism(tab.id)}
          >
            <strong>{tab.label}</strong>
            <small>{tab.sub}</small>
          </button>
        ))}
      </nav>

      <div className="top-tools">
        <button
          type="button"
          className="tool-btn"
          data-testid="btn-toggle-pacing"
          onClick={onTogglePacing}
          title="Chuyển giữa chạy tự động và bấm từng bước theo lời thoại"
        >
          {pacingMode === 'AUTO' ? <Play size={13} /> : <Pause size={13} />}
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
            <ArrowRight size={13} />
          </button>
        )}

        <button
          type="button"
          className={`tool-btn ${isApduDrawerOpen ? 'active' : ''}`}
          data-testid="btn-toggle-hex-log"
          onClick={onToggleApduDrawer}
        >
          <Terminal size={13} />
          <span>APDU ({apduCount})</span>
        </button>

        <button
          type="button"
          className={`tool-btn ${isCompareDrawerOpen ? 'active' : ''}`}
          data-testid="btn-open-compare-drawer"
          onClick={onToggleCompareDrawer}
        >
          <Columns2 size={13} />
          <span>Bảng So sánh</span>
        </button>

        <button
          type="button"
          className="tool-btn icon-only"
          data-testid="btn-toggle-theme"
          onClick={onToggleTheme}
          aria-label={theme === 'light' ? 'Chuyển sang nền tối' : 'Chuyển sang nền sáng'}
          title={theme === 'light' ? 'Nền tối (Slide 1/22)' : 'Nền sáng (Đồng bộ Slide)'}
        >
          {theme === 'light' ? <Moon size={14} /> : <Sun size={14} />}
        </button>
      </div>
    </header>
  );
}
