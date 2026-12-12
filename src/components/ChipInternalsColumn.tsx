import {
  Cpu,
  Database,
  HardDrive,
  Lock,
  ShieldCheck,
  ShieldOff,
  Zap,
  ZapOff,
} from 'lucide-react';
import type { ChipDebugSnapshot } from '../core/types';
import { shortenHex } from '../utils/hex';

interface ChipInternalsColumnProps {
  snapshot: ChipDebugSnapshot;
}

export function ChipInternalsColumn({ snapshot }: ChipInternalsColumnProps) {
  const { eeprom, ram, isInserted } = snapshot;

  return (
    <section className="panel-column" aria-label="Bên trong vi mạch Smart Card">
      <div className="panel-header">
        <div className="panel-header-left">
          <div className="panel-icon-wrap emerald">
            <Cpu size={17} />
          </div>
          <h2>Bên trong vi mạch Smart Card</h2>
        </div>
        <span className="col-tag">CỘT 3</span>
      </div>

      <div className="panel-body">
        {/* EEPROM Section */}
        <div className="subcard eeprom-card">
          <div className="subcard-title">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: '#c4b5fd' }}>
              <HardDrive size={14} />
              EEPROM (Bền vững — Giữ khi rút thẻ)
            </span>
            <span
              className={`status-badge ${eeprom.isBlocked ? 'badge-red' : 'badge-green'}`}
              data-testid="eeprom-blocked-status"
            >
              {eeprom.isBlocked ? <ShieldOff size={12} /> : <ShieldCheck size={12} />}
              {eeprom.isBlocked ? 'ĐÃ KHÓA (BLOCKED)' : 'HOẠT ĐỘNG'}
            </span>
          </div>

          <div className="reg-list">
            <div className="reg-row">
              <div className="reg-head">
                <span>Private Key (ECDSA P-256)</span>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 10.5 }}>
                  extractable: {String(eeprom.privateKeyExtractable)}
                </span>
              </div>
              <div className="reg-value locked" data-testid="eeprom-private-key">
                <Lock size={14} />
                {eeprom.isPersonalized
                  ? '•••••••••••• [ĐÃ KHÓA CỨNG - CẤM ĐỌC]'
                  : '[Chưa sinh khóa — Nhấn Cá thể hóa]'}
              </div>
            </div>

            <div className="reg-row">
              <div className="reg-head">
                <span>Public Key (P-256 SEC1)</span>
                <span>{eeprom.isPersonalized ? '65 bytes' : 'N/A'}</span>
              </div>
              <div className="reg-value" data-testid="eeprom-public-key">
                {eeprom.publicKeyHex
                  ? shortenHex(eeprom.publicKeyHex, 16, 12)
                  : 'Chưa cá thể hóa'}
              </div>
            </div>

            <div className="reg-row">
              <div className="reg-head">
                <span>PIN / PUK lưu nội bộ</span>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 10.5 }}>
                  PIN: 1234 · PUK: 12345678
                </span>
              </div>
              <div className="reg-value">
                PIN: {eeprom.pinMasked} &nbsp;|&nbsp; PUK: {eeprom.pukMasked}
              </div>
            </div>

            <div className="reg-row">
              <div className="reg-head">
                <span>Retry Counter (Anti-Tearing)</span>
                <strong
                  data-testid="eeprom-retry-counter"
                  style={{
                    color: eeprom.retryCounter === 0 ? '#f87171' : '#e2e8f0',
                    fontFamily: 'var(--font-mono)',
                  }}
                >
                  {eeprom.retryCounter} / {eeprom.maxRetries}
                </strong>
              </div>
              <div className="retry-meter">
                <div className="retry-bars">
                  {[1, 2, 3].map((idx) => {
                    const active = idx <= eeprom.retryCounter;
                    const barClass = active
                      ? eeprom.retryCounter === 1
                        ? 'active-warn'
                        : 'active-ok'
                      : '';
                    return <div key={idx} className={`retry-bar ${barClass}`} />;
                  })}
                </div>
              </div>
            </div>

            <div className="reg-row">
              <div className="reg-head">
                <span>ATC (Application Transaction Counter)</span>
                <span>2 bytes (Big-Endian)</span>
              </div>
              <div className="reg-value" data-testid="eeprom-atc">
                #{eeprom.atc.toString().padStart(4, '0')} ({eeprom.atc} giao dịch)
              </div>
            </div>

            <div className="reg-row">
              <div className="reg-head">
                <span>Quy trình Anti-Tearing nội bộ</span>
              </div>
              <ol className="trace-list">
                {eeprom.antiTearingTrace.map((line, i) => (
                  <li key={i}>{line}</li>
                ))}
              </ol>
            </div>
          </div>
        </div>

        {/* RAM Section */}
        <div className="subcard ram-card">
          <div className="subcard-title">
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: '#67e8f9' }}>
              <Database size={14} />
              RAM (Tạm thời — Xóa khi rút thẻ)
            </span>
            <span
              className={`status-badge ${
                isInserted && ram.isPowered ? 'badge-green' : 'badge-amber'
              }`}
              data-testid="ram-power-status"
            >
              {isInserted && ram.isPowered ? <Zap size={12} /> : <ZapOff size={12} />}
              {isInserted && ram.isPowered ? 'VCC ON' : 'VCC OFF (ĐÃ XÓA RAM)'}
            </span>
          </div>

          <div className="reg-list">
            <div className="reg-row">
              <div className="reg-head">
                <span>Trạng thái xác thực (isPinVerified)</span>
              </div>
              <div
                className="reg-value"
                data-testid="ram-pin-verified"
                style={{
                  color: ram.isPinVerified ? '#4ade80' : '#f87171',
                  fontWeight: 700,
                }}
              >
                {ram.isPinVerified
                  ? 'TRUE (Đã xác thực PIN)'
                  : 'FALSE (Chưa xác thực PIN)'}
              </div>
            </div>

            <div className="reg-row">
              <div className="reg-head">
                <span>Khóa phiên (Session Key - 16B)</span>
              </div>
              <div className="reg-value" data-testid="ram-session-key">
                {ram.sessionKeyHex ?? 'NULL (Chưa cấp hoặc đã xóa khi rút thẻ)'}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
