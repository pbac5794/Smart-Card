import {
  Banknote,
  KeyRound,
  PlugZap,
  Repeat,
  ShieldAlert,
  Unplug,
} from 'lucide-react';
import type { CapturedCdaPacket } from '../core/types';

interface QuickActionBarProps {
  isCardInserted: boolean;
  capturedCda: CapturedCdaPacket | null;
  isBusy: boolean;
  onPersonalize: () => void;
  onToggleCard: () => void;
  onAttackReadPrivateKey: () => void;
  onAttackReplay: () => void;
  onAttackTamperAmount: () => void;
}

export function QuickActionBar({
  isCardInserted,
  capturedCda,
  isBusy,
  onPersonalize,
  onToggleCard,
  onAttackReadPrivateKey,
  onAttackReplay,
  onAttackTamperAmount,
}: QuickActionBarProps) {
  return (
    <nav className="quick-bar" aria-label="Thanh điều khiển kịch bản nhanh">
      <button
        type="button"
        className="qbtn qbtn-primary"
        data-testid="btn-personalize"
        disabled={isBusy}
        onClick={onPersonalize}
      >
        <KeyRound size={15} />
        Cá thể hóa thẻ
      </button>

      <button
        type="button"
        className="qbtn qbtn-secondary"
        data-testid="btn-toggle-card"
        disabled={isBusy}
        onClick={onToggleCard}
      >
        {isCardInserted ? <Unplug size={15} /> : <PlugZap size={15} />}
        {isCardInserted ? 'Rút thẻ' : 'Cắm thẻ'}
      </button>

      <div className="quick-divider" aria-hidden="true" />

      <button
        type="button"
        className="qbtn qbtn-danger"
        data-testid="btn-attack-read-key"
        disabled={isBusy || !isCardInserted}
        onClick={onAttackReadPrivateKey}
      >
        <ShieldAlert size={15} />
        Đọc trộm Key (69 82)
      </button>

      <button
        type="button"
        className="qbtn qbtn-amber"
        data-testid="btn-attack-replay"
        disabled={isBusy || !isCardInserted}
        onClick={onAttackReplay}
      >
        <Repeat size={15} />
        Replay gói tin cũ
        <span
          className={`capture-pill ${capturedCda ? 'ready' : ''}`}
          data-testid="captured-buffer-status"
        >
          {capturedCda ? `ATC #${capturedCda.atc}` : 'Chưa bắt'}
        </span>
      </button>

      <button
        type="button"
        className="qbtn qbtn-amber"
        data-testid="btn-attack-tamper"
        disabled={isBusy || !isCardInserted}
        onClick={onAttackTamperAmount}
      >
        <Banknote size={15} />
        Sửa số tiền (MitM)
      </button>
    </nav>
  );
}
