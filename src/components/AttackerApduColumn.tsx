import {
  Activity,
  AlertTriangle,
  Banknote,
  KeyRound,
  Repeat,
  Skull,
  Trash2,
} from 'lucide-react';
import type { ApduLogEntry, CapturedCdaPacket } from '../core/types';

interface AttackerApduColumnProps {
  logs: ApduLogEntry[];
  capturedCda: CapturedCdaPacket | null;
  isCardInserted: boolean;
  tamperAmountInput: string;
  onTamperAmountInputChange: (val: string) => void;
  attackerAlert: string | null;
  isBusy: boolean;
  onAttackReadPrivateKey: () => void;
  onAttackReplay: () => void;
  onAttackTamperAmount: () => void;
  onClearLogs: () => void;
}

export function AttackerApduColumn({
  logs,
  capturedCda,
  isCardInserted,
  tamperAmountInput,
  onTamperAmountInputChange,
  attackerAlert,
  isBusy,
  onAttackReadPrivateKey,
  onAttackReplay,
  onAttackTamperAmount,
  onClearLogs,
}: AttackerApduColumnProps) {
  return (
    <section className="panel-column" aria-label="Kênh truyền APDU và Kẻ tấn công">
      <div className="panel-header">
        <div className="panel-header-left">
          <div className="panel-icon-wrap violet">
            <Activity size={17} />
          </div>
          <h2>Kênh truyền APDU &amp; Kẻ tấn công</h2>
        </div>
        <span className="col-tag">CỘT 2</span>
      </div>

      <div className="panel-body">
        {/* Attacker Panel */}
        <div className="subcard attacker-card">
          <div className="subcard-title">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: '#fca5a5' }}>
              <Skull size={15} />
              Bảng điều khiển Kẻ tấn công (MitM)
            </span>
            <span
              className={`status-badge ${capturedCda ? 'badge-amber' : 'badge-slate'}`}
              data-testid="captured-buffer-status"
            >
              {capturedCda ? `Đã bắt ATC #${capturedCda.atc}` : 'Chưa bắt gói CDA'}
            </span>
          </div>

          <div className="attack-list">
            <div className="attack-item">
              <button
                type="button"
                className="btn btn-danger btn-full"
                data-testid="btn-attack-read-key"
                disabled={isBusy || !isCardInserted}
                onClick={onAttackReadPrivateKey}
              >
                <KeyRound size={15} />
                Thử đọc trộm Private Key (00 B0 00 00 00)
              </button>
              <span className="attack-desc">
                Gửi trực tiếp lệnh đọc khóa bí mật lên bus APDU — vi mạch luôn từ chối với mã{' '}
                <code>69 82</code>.
              </span>
            </div>

            <div className="attack-item">
              <button
                type="button"
                className="btn btn-amber btn-full"
                data-testid="btn-attack-replay"
                disabled={isBusy || !isCardInserted}
                onClick={onAttackReplay}
              >
                <Repeat size={15} />
                Bắt &amp; Phát lại gói tin (Replay Attack)
              </button>
              <span className="attack-desc">
                Bơm lại chữ ký cũ đã nghe lén vào phiên Challenge Nonce mới — Terminal phát hiện và
                chặn đứng.
              </span>
            </div>

            <div className="attack-item">
              <div className="field-label">
                <span>Số tiền giả mạo trên đường truyền (VNĐ)</span>
              </div>
              <div className="input-row">
                <input
                  type="number"
                  className="text-input"
                  data-testid="input-tamper-amount"
                  min={1000}
                  step={1000}
                  value={tamperAmountInput}
                  onChange={(e) => onTamperAmountInputChange(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-amber"
                  data-testid="btn-attack-tamper"
                  disabled={isBusy || !isCardInserted}
                  onClick={onAttackTamperAmount}
                >
                  <Banknote size={15} />
                  Sửa số tiền (MitM)
                </button>
              </div>
              <span className="attack-desc">
                Can thiệp sửa số tiền sau khi thẻ đã ký — chữ ký CDA ECDSA phát hiện sai lệch ngay
                lập tức.
              </span>
            </div>
          </div>

          {attackerAlert && (
            <div className="inline-alert info" data-testid="attacker-alert">
              {attackerAlert}
            </div>
          )}
        </div>

        {/* Real-time APDU Hex Log */}
        <div className="subcard">
          <div className="subcard-title">
            <span>Nhật ký gói tin APDU Hex ({logs.length})</span>
            <button
              type="button"
              className="btn btn-ghost"
              data-testid="btn-clear-logs"
              onClick={onClearLogs}
            >
              <Trash2 size={12} />
              Xóa nhật ký
            </button>
          </div>

          <div className="apdu-log-container" data-testid="apdu-log">
            {logs.length === 0 ? (
              <div className="apdu-empty">
                Chưa có gói tin APDU nào. Hãy nhấn &ldquo;Cá thể hóa thẻ mới&rdquo; để bắt đầu phiên
                giao tiếp ISO/IEC 7816-4.
              </div>
            ) : (
              [...logs].reverse().map((entry) => {
                const isTx = entry.direction === 'TERMINAL_TO_CARD';
                const swClass =
                  entry.statusCategory === 'SUCCESS' ? 'sw-success' : 'sw-error';
                const descClass =
                  entry.statusCategory === 'SUCCESS' ? 'success' : 'error';

                return (
                  <div
                    key={entry.id}
                    className={`apdu-entry ${entry.isMitmIntercepted ? 'mitm' : ''}`}
                    data-testid={`apdu-entry-${entry.id}`}
                  >
                    <div className="apdu-entry-head">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className={`apdu-dir ${isTx ? 'dir-tx' : 'dir-rx'}`}>
                          {isTx ? 'Terminal → Card' : 'Card → Terminal'}
                        </span>
                        {entry.isMitmIntercepted && (
                          <span
                            className="status-badge badge-amber"
                            style={{ padding: '1px 7px', fontSize: 10 }}
                          >
                            <AlertTriangle size={11} />
                            MITM
                          </span>
                        )}
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        {entry.statusWord && (
                          <span className={`sw-pill ${swClass}`} data-testid="apdu-sw">
                            {entry.statusWord}
                          </span>
                        )}
                        <span style={{ color: '#64748b', fontFamily: 'var(--font-mono)' }}>
                          #{entry.id} · {entry.timestamp}
                        </span>
                      </div>
                    </div>

                    <div className="apdu-ins">{entry.instructionName}</div>
                    <div className="apdu-hex">{entry.hex}</div>

                    {entry.statusDescription && (
                      <div className={`apdu-sw-desc ${descClass}`}>
                        SW: {entry.statusWord} — {entry.statusDescription}
                      </div>
                    )}

                    {entry.mitmNote && <div className="mitm-note">{entry.mitmNote}</div>}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
