import { AlertTriangle, Terminal, Trash2 } from 'lucide-react';
import type { ApduLogEntry } from '../core/types';

interface HexLogDrawerProps {
  isOpen: boolean;
  logs: ApduLogEntry[];
  tamperAmountInput: string;
  onTamperAmountInputChange: (val: string) => void;
  onClearLogs: () => void;
}

export function HexLogDrawer({
  isOpen,
  logs,
  tamperAmountInput,
  onTamperAmountInputChange,
  onClearLogs,
}: HexLogDrawerProps) {
  if (!isOpen) return null;

  return (
    <section className="hex-drawer" aria-label="Nhật ký gói tin APDU Hex chi tiết">
      <div className="hex-drawer-head">
        <div className="hex-drawer-title">
          <Terminal size={15} color="#a78bfa" />
          <span>Chi tiết gói tin APDU Hex ({logs.length} bản tin)</span>
        </div>

        <div className="hex-drawer-tools">
          <label className="tamper-inline-label">
            <span>Số tiền giả mạo (MitM):</span>
            <input
              type="number"
              className="diagram-input compact"
              data-testid="input-tamper-amount"
              min={1000}
              step={1000}
              value={tamperAmountInput}
              onChange={(e) => onTamperAmountInputChange(e.target.value)}
            />
          </label>

          <button
            type="button"
            className="qbtn qbtn-ghost"
            data-testid="btn-clear-logs"
            onClick={onClearLogs}
          >
            <Trash2 size={13} />
            Xóa log
          </button>
        </div>
      </div>

      <div className="apdu-log-container" data-testid="apdu-log">
        {logs.length === 0 ? (
          <div className="apdu-empty">
            Chưa có gói tin APDU nào. Hãy nhấn &ldquo;Cá thể hóa thẻ&rdquo; để bắt đầu giao tiếp
            ISO/IEC 7816-4.
          </div>
        ) : (
          [...logs].reverse().map((entry) => {
            const isTx = entry.direction === 'TERMINAL_TO_CARD';
            const swClass =
              entry.statusCategory === 'SUCCESS' ? 'sw-success' : 'sw-error';

            return (
              <div
                key={entry.id}
                className={`apdu-entry ${entry.isMitmIntercepted ? 'mitm' : ''}`}
                data-testid={`apdu-entry-${entry.id}`}
              >
                <div className="apdu-entry-head">
                  <div className="apdu-head-left">
                    <span className={`apdu-dir ${isTx ? 'dir-tx' : 'dir-rx'}`}>
                      {isTx ? 'Terminal → Card' : 'Card → Terminal'}
                    </span>
                    <span className="apdu-ins">{entry.instructionName}</span>
                    {entry.isMitmIntercepted && (
                      <span className="status-pill pill-amber">
                        <AlertTriangle size={11} />
                        MITM
                      </span>
                    )}
                  </div>

                  <div className="apdu-head-right">
                    {entry.statusWord && (
                      <span className={`sw-pill ${swClass}`} data-testid="apdu-sw">
                        {entry.statusWord}
                      </span>
                    )}
                    <span className="apdu-time">
                      #{entry.id} · {entry.timestamp}
                    </span>
                  </div>
                </div>

                <div className="apdu-hex">{entry.hex}</div>

                {entry.mitmNote && <div className="mitm-note">{entry.mitmNote}</div>}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
