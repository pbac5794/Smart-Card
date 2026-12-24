import { AlertTriangle, Terminal, Trash2, X } from 'lucide-react';
import type { ApduLogEntry } from '../core/types';
import type { PivByteFieldRow } from '../utils/der';

interface ApduByteInspectorDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  logs: ApduLogEntry[];
  pivByteBreakdown?: PivByteFieldRow[];
  lastCmdHex?: string;
  lastResHex?: string;
  onClearLogs: () => void;
}

export function ApduByteInspectorDrawer({
  isOpen,
  onClose,
  logs,
  pivByteBreakdown,
  lastCmdHex,
  lastResHex,
  onClearLogs,
}: ApduByteInspectorDrawerProps) {
  if (!isOpen) return null;

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside
        className="overlay-drawer wide"
        onClick={(e) => e.stopPropagation()}
        aria-label="Soi Byte APDU Slide 11 và Nhật ký Hex"
      >
        <div className="drawer-header">
          <div className="drawer-title">
            <Terminal size={17} />
            <div>
              <h2>Soi Byte APDU (Khung 1 / Slide 11) &amp; Nhật ký Hex</h2>
              <p>90 00 chỉ báo lệnh chạy xong — không thay cho bước Verify chữ ký</p>
            </div>
          </div>
          <div className="drawer-header-actions">
            <button
              type="button"
              className="tool-btn"
              data-testid="btn-clear-logs"
              onClick={onClearLogs}
            >
              <Trash2 size={13} />
              Xóa log
            </button>
            <button
              type="button"
              className="tool-btn icon-only"
              onClick={onClose}
              aria-label="Đóng ngăn soi byte APDU"
            >
              <X size={16} />
            </button>
          </div>
        </div>

        <div className="drawer-body">
          {pivByteBreakdown && pivByteBreakdown.length > 0 && (
            <section className="drawer-section">
              <h3>Giải nghĩa từng byte lệnh GENERAL AUTHENTICATE (00 87 11 9E/9A)</h3>
              {lastCmdHex && (
                <div className="raw-apdu-bar">
                  <span>CMD:</span>
                  <code>{lastCmdHex}</code>
                </div>
              )}
              {lastResHex && (
                <div className="raw-apdu-bar res">
                  <span>RES:</span>
                  <code>{lastResHex}</code>
                </div>
              )}
              <table className="academic-table" data-testid="piv-byte-table">
                <thead>
                  <tr>
                    <th style={{ width: 130 }}>Trường</th>
                    <th style={{ width: 220 }}>Giá trị Hex</th>
                    <th>Ý nghĩa (NIST SP 800-73-5)</th>
                  </tr>
                </thead>
                <tbody>
                  {pivByteBreakdown.map((row) => (
                    <tr key={row.field} className={row.highlight ? `hl-${row.highlight}` : ''}>
                      <td>
                        <strong>{row.field}</strong>
                      </td>
                      <td className="mono-cell">{row.hexValue}</td>
                      <td>{row.meaning}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          <section className="drawer-section">
            <h3>Nhật ký gói tin APDU Hex thời gian thực ({logs.length})</h3>
            <div className="apdu-log-container" data-testid="apdu-log">
              {logs.length === 0 ? (
                <div className="apdu-empty">
                  Chưa có gói tin APDU nào được truyền.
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
                    >
                      <div className="apdu-entry-head">
                        <div className="apdu-head-left">
                          <span className={`apdu-dir ${isTx ? 'dir-tx' : 'dir-rx'}`}>
                            {isTx ? 'Terminal → Card' : 'Card → Terminal'}
                          </span>
                          <strong>{entry.instructionName}</strong>
                          {entry.isMitmIntercepted && (
                            <span className="verdict-badge tone-warn">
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
        </div>
      </aside>
    </div>
  );
}
