import {
  CheckCircle2,
  Cpu,
  CreditCard,
  KeyRound,
  PlugZap,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Unplug,
  Wifi,
} from 'lucide-react';
import type {
  CardConnectionInfo,
  PinVerifyResult,
  UnblockResult,
  VerificationResult,
} from '../core/types';

interface TerminalColumnProps {
  isCardInserted: boolean;
  connectionInfo: CardConnectionInfo;
  isPersonalized: boolean;
  isBlocked: boolean;
  atcCount: number;
  pinInput: string;
  onPinInputChange: (val: string) => void;
  pukInput: string;
  onPukInputChange: (val: string) => void;
  amountInput: string;
  onAmountInputChange: (val: string) => void;
  pinFeedback: PinVerifyResult | null;
  pukFeedback: UnblockResult | null;
  verificationResult: VerificationResult | null;
  isBusy: boolean;
  onPersonalize: () => void;
  onToggleCard: () => void;
  onVerifyPin: () => void;
  onUnblockPuk: () => void;
  onExecuteTransaction: () => void;
}

export function TerminalColumn({
  isCardInserted,
  connectionInfo,
  isPersonalized,
  isBlocked,
  atcCount,
  pinInput,
  onPinInputChange,
  pukInput,
  onPukInputChange,
  amountInput,
  onAmountInputChange,
  pinFeedback,
  pukFeedback,
  verificationResult,
  isBusy,
  onPersonalize,
  onToggleCard,
  onVerifyPin,
  onUnblockPuk,
  onExecuteTransaction,
}: TerminalColumnProps) {
  const numericAmount = Number(amountInput) || 0;

  return (
    <section className="panel-column" aria-label="Đầu đọc thẻ Terminal POS">
      <div className="panel-header">
        <div className="panel-header-left">
          <div className="panel-icon-wrap cyan">
            <CreditCard size={17} />
          </div>
          <h2>Đầu đọc thẻ (Terminal / POS)</h2>
        </div>
        <span className="col-tag">CỘT 1</span>
      </div>

      <div className="panel-body">
        {/* Visual EMV Smart Card Preview */}
        <div
          className={`emv-card-visual ${!isCardInserted ? 'removed' : ''} ${
            isBlocked ? 'blocked' : ''
          }`}
        >
          <div className="emv-card-top">
            <span className="emv-brand">CRYPTO-LAB EMV · ISO/IEC 7816-4</span>
            <span
              className={`status-badge ${
                !isCardInserted
                  ? 'badge-amber'
                  : isBlocked
                  ? 'badge-red'
                  : 'badge-green'
              }`}
              data-testid="terminal-card-presence"
            >
              {isCardInserted ? <PlugZap size={12} /> : <Unplug size={12} />}
              {!isCardInserted
                ? 'ĐÃ RÚT THẺ'
                : isBlocked
                ? 'THẺ BỊ KHÓA'
                : 'ĐÃ CẮM THẺ'}
            </span>
          </div>

          <div className="emv-chip-row">
            <div className="emv-chip-gold" aria-hidden="true">
              <Cpu size={17} color="#713f12" />
            </div>
            <div className="emv-pan">•••• •••• •••• 7816</div>
            <Wifi size={18} color="#93c5fd" style={{ transform: 'rotate(90deg)' }} />
          </div>

          <div className="emv-card-bottom">
            <span
              className={`status-badge ${isPersonalized ? 'badge-green' : 'badge-slate'}`}
              data-testid="terminal-personalize-status"
            >
              {isPersonalized ? 'ECDSA P-256 ĐÃ NẠP' : 'CHƯA CÁ THỂ HÓA'}
            </span>
            <span style={{ fontFamily: 'var(--font-mono)', color: '#cbd5e1' }}>
              ATC #{atcCount.toString().padStart(4, '0')}
            </span>
          </div>
        </div>

        {/* 01 · Card Slot & Personalization */}
        <div className="subcard">
          <div className="subcard-title">
            <span>
              <span className="step-num">01</span>
              Kết nối &amp; Cá thể hóa thẻ
            </span>
          </div>

          <div className="btn-grid-2">
            <button
              type="button"
              className="btn btn-primary"
              data-testid="btn-personalize"
              disabled={isBusy}
              onClick={onPersonalize}
            >
              <KeyRound size={15} />
              Cá thể hóa thẻ mới
            </button>

            <button
              type="button"
              className="btn btn-secondary"
              data-testid="btn-toggle-card"
              disabled={isBusy}
              onClick={onToggleCard}
            >
              {isCardInserted ? <Unplug size={15} /> : <PlugZap size={15} />}
              {isCardInserted ? 'Rút thẻ (Remove)' : 'Cắm thẻ (Insert)'}
            </button>
          </div>

          {connectionInfo.connected && connectionInfo.atrHex && (
            <div className="meta-cell">
              <span>ATR (Answer To Reset — ISO 7816-3)</span>
              <code>{connectionInfo.atrHex}</code>
            </div>
          )}
        </div>

        {/* 02 · PIN Verification */}
        <div className="subcard">
          <div className="subcard-title">
            <span>
              <span className="step-num">02</span>
              Xác thực mã PIN (00 20 00 00 04)
            </span>
            <span style={{ fontSize: 11, color: '#94a3b8' }}>Mặc định: 1234</span>
          </div>

          <div>
            <div className="field-label">
              <span>Mã PIN (4 chữ số)</span>
              <span>Anti-Tearing: Trừ lượt trước khi so sánh</span>
            </div>
            <div className="input-row">
              <input
                type="text"
                className="text-input"
                data-testid="input-pin"
                maxLength={4}
                value={pinInput}
                onChange={(e) => onPinInputChange(e.target.value)}
                placeholder="1234"
              />
              <button
                type="button"
                className="btn btn-primary"
                data-testid="btn-verify-pin"
                disabled={isBusy || !isCardInserted}
                onClick={onVerifyPin}
              >
                Xác thực PIN
              </button>
            </div>
          </div>

          {pinFeedback && (
            <div
              className={`inline-alert ${pinFeedback.success ? 'ok' : 'err'}`}
              data-testid="pin-feedback"
            >
              <strong>[{pinFeedback.statusWord}]</strong> {pinFeedback.message}
            </div>
          )}
        </div>

        {/* Conditional PUK Unblock Panel */}
        {isBlocked && (
          <div className="subcard danger-card" data-testid="puk-panel">
            <div className="subcard-title" style={{ color: '#fca5a5' }}>
              <span>Mở khóa thẻ bằng PUK (00 2C 00 00 08)</span>
              <span style={{ fontSize: 11 }}>Mặc định: 12345678</span>
            </div>
            <div style={{ fontSize: 12, color: '#fecaca' }}>
              Thẻ đang ở trạng thái <strong>BỊ KHÓA (69 83)</strong> do nhập sai PIN 3 lần liên
              tiếp. Nhập mã PUK 8 ký tự để khôi phục <code>Retry Counter = 3</code>.
            </div>
            <div className="input-row">
              <input
                type="text"
                className="text-input"
                data-testid="input-puk"
                maxLength={8}
                value={pukInput}
                onChange={(e) => onPukInputChange(e.target.value)}
                placeholder="12345678"
              />
              <button
                type="button"
                className="btn btn-danger"
                data-testid="btn-unblock-puk"
                disabled={isBusy || !isCardInserted}
                onClick={onUnblockPuk}
              >
                <Unlock size={15} />
                Mở khóa PUK
              </button>
            </div>
          </div>
        )}

        {pukFeedback && (
          <div
            className={`inline-alert ${pukFeedback.success ? 'ok' : 'err'}`}
            data-testid="puk-feedback"
          >
            <strong>[{pukFeedback.statusWord}]</strong> {pukFeedback.message}
          </div>
        )}

        {/* 03 · CDA Transaction Execution */}
        <div className="subcard">
          <div className="subcard-title">
            <span>
              <span className="step-num">03</span>
              Giao dịch CDA (00 88 00 00)
            </span>
            <span style={{ fontSize: 11, color: '#4ade80' }}>
              {numericAmount.toLocaleString('vi-VN')} ₫
            </span>
          </div>

          <div>
            <div className="field-label">
              <span>Số tiền giao dịch (VNĐ)</span>
              <span>Challenge-Response ECDSA P-256</span>
            </div>
            <input
              type="number"
              className="text-input"
              data-testid="input-amount"
              min={1000}
              step={1000}
              value={amountInput}
              onChange={(e) => onAmountInputChange(e.target.value)}
            />
          </div>

          <button
            type="button"
            className="btn btn-emerald btn-full"
            data-testid="btn-transaction"
            disabled={isBusy || !isCardInserted}
            onClick={onExecuteTransaction}
          >
            <ShieldCheck size={16} />
            Thực hiện giao dịch (Challenge-Response)
          </button>
        </div>

        {/* Signature Verification Status Box */}
        <div
          className={`verify-box ${
            verificationResult ? verificationResult.status.toLowerCase() : ''
          }`}
          data-testid="verification-status"
        >
          <div className="verify-title">
            {verificationResult?.status === 'VALID' ? (
              <CheckCircle2 size={18} />
            ) : (
              <ShieldAlert size={18} />
            )}
            <span>
              {verificationResult
                ? verificationResult.title
                : 'CHỜ GIAO DỊCH XÁC MINH CHỮ KÝ'}
            </span>
          </div>

          <div style={{ fontSize: 12, color: '#cbd5e1' }}>
            {verificationResult
              ? verificationResult.reason
              : 'Nhấn "Thực hiện giao dịch (Challenge-Response)" sau khi xác thực PIN để Terminal tạo Nonce 8 byte và xác minh chữ ký ECDSA từ thẻ.'}
          </div>

          {verificationResult && (
            <div className="verify-meta">
              <div className="meta-cell">
                <span>Challenge Nonce (8 bytes)</span>
                <code>{verificationResult.nonceHex}</code>
              </div>
              <div className="meta-cell">
                <span>Số tiền / ATC / Mã SW</span>
                <code>
                  {verificationResult.amount.toLocaleString('vi-VN')} ₫ | ATC #
                  {verificationResult.atc ?? '-'} | {verificationResult.statusWord}
                </code>
              </div>
              {verificationResult.signaturePreview && (
                <div className="meta-cell" style={{ gridColumn: '1 / -1' }}>
                  <span>Chữ ký số ECDSA P-256 (64 bytes)</span>
                  <code>{verificationResult.signaturePreview}</code>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
