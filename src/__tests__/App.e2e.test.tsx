import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { Window } from 'happy-dom';
import type * as TestingLibraryReact from '@testing-library/react';

let cleanup: typeof TestingLibraryReact.cleanup;
let fireEvent: typeof TestingLibraryReact.fireEvent;
let render: typeof TestingLibraryReact.render;
let screen: typeof TestingLibraryReact.screen;
let waitFor: typeof TestingLibraryReact.waitFor;
let within: typeof TestingLibraryReact.within;
let App: typeof import('../App').default;

describe('Smart Card Web App - Interactive SVG Diagram E2E Tests (9 Flows)', () => {
  beforeAll(async () => {
    const happyWindow = new Window({ url: 'http://localhost:5173/' });
    const keysToAssign: Array<[string, unknown]> = [
      ['window', happyWindow],
      ['document', happyWindow.document],
      ['navigator', happyWindow.navigator],
      ['HTMLElement', happyWindow.HTMLElement],
      ['Element', happyWindow.Element],
      ['Node', happyWindow.Node],
      ['Text', happyWindow.Text],
      ['HTMLInputElement', happyWindow.HTMLInputElement],
      ['HTMLButtonElement', happyWindow.HTMLButtonElement],
      ['Event', happyWindow.Event],
      ['MouseEvent', happyWindow.MouseEvent],
      ['KeyboardEvent', happyWindow.KeyboardEvent],
      ['CustomEvent', happyWindow.CustomEvent],
      ['getComputedStyle', happyWindow.getComputedStyle.bind(happyWindow)],
      ['requestAnimationFrame', happyWindow.requestAnimationFrame.bind(happyWindow)],
      ['cancelAnimationFrame', happyWindow.cancelAnimationFrame.bind(happyWindow)],
    ];

    for (const [key, value] of keysToAssign) {
      Object.defineProperty(globalThis, key, {
        value,
        configurable: true,
        writable: true,
      });
    }

    const rtl = await import('@testing-library/react');
    cleanup = rtl.cleanup;
    fireEvent = rtl.fireEvent;
    render = rtl.render;
    screen = rtl.screen;
    waitFor = rtl.waitFor;
    within = rtl.within;

    const appMod = await import('../App');
    App = appMod.default;
  });

  afterEach(() => {
    cleanup();
  });

  it('executes all 9 Smart Card flows on the interactive SVG diagram stage and toggleable Hex drawer', async () => {
    render(<App />);

    // Hex drawer starts collapsed on main presentation stage
    expect(screen.queryByTestId('apdu-log')).toBeNull();

    // Wait for initial SELECT AID on mount to populate bubble
    await waitFor(() => {
      expect(screen.getByTestId('apdu-bubble').textContent).toContain('SELECT AID');
    });

    // Before personalization, RAM Session Key must be empty ("—")
    expect(screen.getByTestId('ram-session-key').textContent).toContain('—');

    // Open Hex drawer to inspect detailed APDU hex packets throughout the test
    fireEvent.click(screen.getByTestId('btn-toggle-hex-log'));
    expect(screen.getByTestId('apdu-log')).toBeTruthy();

    // 1. Cá thể hóa thẻ
    fireEvent.click(screen.getByTestId('btn-personalize'));
    await waitFor(() => {
      expect(screen.getByTestId('eeprom-public-key').textContent).toContain('04');
    });
    expect(screen.getByTestId('eeprom-private-key').textContent).toContain(
      'ĐÃ KHÓA CỨNG - CẤM ĐỌC'
    );
    expect(screen.getByTestId('eeprom-retry-counter').textContent).toBe('3 / 3');
    expect(screen.getByTestId('eeprom-atc').textContent).toBe('#0000 (0 giao dịch)');
    expect(screen.getByTestId('apdu-log').querySelector('.sw-success')?.textContent).toBe(
      '90 00'
    );

    // 2. Xác thực PIN đúng ("1234")
    const pinInput = screen.getByTestId('input-pin') as HTMLInputElement;
    expect(pinInput.value).toBe('1234');
    fireEvent.click(screen.getByTestId('btn-verify-pin'));

    await waitFor(() => {
      expect(screen.getByTestId('ram-pin-verified').textContent).toContain('PIN OK');
    });
    expect(screen.getByTestId('chip-block-pin').className).toContain('active-pin');
    expect(screen.getByTestId('packet-tx-capsule').textContent).toContain('VERIFY PIN');
    expect(screen.getByTestId('apdu-cmd-label').textContent).toContain('VERIFY PIN');
    expect(screen.getByTestId('apdu-res-label').textContent).toContain('90 00');
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('VERIFY PIN');
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('90 00');
    expect(screen.getByTestId('apdu-log').textContent).toContain('00 20 00 00 04 31 32 33 34');

    // 3. Giao dịch hợp lệ (500000 VNĐ)
    const amountInput = screen.getByTestId('input-amount') as HTMLInputElement;
    expect(amountInput.value).toBe('500000');
    fireEvent.click(screen.getByTestId('btn-transaction'));

    await waitFor(() => {
      expect(screen.getByTestId('verification-status').className).toContain('valid');
    });
    expect(screen.getByTestId('verification-status').textContent).toContain('HỢP LỆ');
    expect(screen.getByTestId('packet-tx-capsule').textContent).toContain('500.000');
    expect(screen.getByTestId('packet-rx-capsule').textContent).toContain('Chữ ký ECDSA');
    expect(screen.getByTestId('chip-block-ecdsa').className).toContain('active-sign');
    expect(screen.getByTestId('pos-verify-gate').className).toContain('valid');
    expect(screen.getByTestId('apdu-cmd-label').textContent).toContain('SIGN NONCE');
    expect(screen.getByTestId('apdu-res-label').textContent).toContain('90 00');
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('SIGN NONCE');
    expect(screen.getByTestId('eeprom-atc').textContent).toBe('#0001 (1 giao dịch)');
    expect(screen.getByTestId('captured-buffer-status').textContent).toBe('ATC #1');

    // 4. Tấn công Replay
    fireEvent.click(screen.getByTestId('btn-attack-replay'));

    await waitFor(() => {
      expect(screen.getByTestId('verification-status').className).toContain('blocked');
    });
    expect(screen.getByTestId('verification-status').textContent).toContain('BỊ CHẶN');
    expect(screen.getByTestId('packet-rx-capsule').textContent).toContain('ATC #1');
    expect(screen.getByTestId('pos-verify-gate').className).toContain('invalid');
    expect(screen.getByTestId('attacker-node').textContent).toContain('Kẻ tấn công');
    expect(screen.getByTestId('apdu-log').textContent).toContain('MITM');

    // 5. Tấn công sửa tiền (MitM Tampering)
    const tamperInput = screen.getByTestId('input-tamper-amount') as HTMLInputElement;
    expect(tamperInput.value).toBe('9999999');
    fireEvent.click(screen.getByTestId('btn-attack-tamper'));

    await waitFor(() => {
      expect(screen.getByTestId('verification-status').textContent).toContain('MITM TAMPERING');
    });
    expect(screen.getByTestId('verification-status').className).toContain('blocked');
    expect(screen.getByTestId('packet-rx-capsule').textContent).toContain('500.000');
    expect(screen.getByTestId('packet-rx-capsule').textContent).toContain('9.999.999');
    expect(screen.getByTestId('pos-verify-gate').className).toContain('invalid');
    expect(screen.getByTestId('attacker-node').textContent).toContain('Sửa thành');

    // 6. Đọc trộm Key (00 B0 00 00 00 -> 69 82 đỏ)
    fireEvent.click(screen.getByTestId('btn-attack-read-key'));

    await waitFor(() => {
      expect(screen.getByTestId('apdu-bubble').textContent).toContain('READ KEY');
    });
    expect(screen.getByTestId('apdu-cmd-label').textContent).toContain('READ KEY');
    expect(screen.getByTestId('apdu-res-label').textContent).toContain('69 82');
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('69 82');
    expect(screen.getByTestId('attacker-node').textContent).toContain('Kẻ tấn công');
    expect(screen.getByTestId('attacker-node').textContent).toContain('69 82');
    expect(screen.getByTestId('verification-status').textContent).toContain('BỊ CHẶN');
    const errorPillsAfterRead = Array.from(
      screen.getByTestId('apdu-log').querySelectorAll('.sw-error')
    ).map((el) => el.textContent);
    expect(errorPillsAfterRead).toContain('69 82');

    // 7. Nhập sai PIN 3 lần khóa thẻ -> 63 C2, 63 C1, 63 C0, sau đó thử tiếp -> 69 83
    fireEvent.change(pinInput, { target: { value: '0000' } });

    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => {
      expect(screen.getByTestId('eeprom-retry-counter').textContent).toBe('2 / 3');
    });
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('63 C2');

    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => {
      expect(screen.getByTestId('eeprom-retry-counter').textContent).toBe('1 / 3');
    });
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('63 C1');

    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => {
      expect(screen.getByTestId('eeprom-retry-counter').textContent).toBe('0 / 3');
    });
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('63 C0');
    expect(screen.getByTestId('eeprom-blocked-status').textContent).toContain(
      'ĐÃ KHÓA (BLOCKED)'
    );
    expect(screen.getByTestId('puk-panel')).toBeTruthy();

    // 4th attempt while blocked -> 69 83
    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => {
      expect(screen.getByTestId('apdu-bubble').textContent).toContain('69 83');
    });

    // 8. Rút thẻ -> thẻ trượt tách (detached), RAM xóa ngay về ĐÃ XÓA (NGẮT NGUỒN), EEPROM vẫn khóa
    fireEvent.click(screen.getByTestId('btn-toggle-card'));
    await waitFor(() => {
      expect(screen.getByTestId('ram-power-status').textContent).toContain('ĐÃ XÓA (NGẮT NGUỒN)');
    });
    expect(screen.getByTestId('smart-card-visual').className).toContain('detached');
    expect(screen.getByTestId('ram-pin-verified').textContent).toContain('ĐÃ XÓA (NGẮT NGUỒN)');
    expect(screen.getByTestId('ram-session-key').textContent).toContain('ĐÃ XÓA (NGẮT NGUỒN)');
    expect(screen.getByTestId('eeprom-blocked-status').textContent).toContain(
      'ĐÃ KHÓA (BLOCKED)'
    );
    expect(screen.getByTestId('eeprom-retry-counter').textContent).toBe('0 / 3');

    // Cắm thẻ lại -> vẫn khóa, PUK panel hiện lại
    fireEvent.click(screen.getByTestId('btn-toggle-card'));
    await waitFor(() => {
      expect(screen.getByTestId('puk-panel')).toBeTruthy();
    });
    expect(screen.getByTestId('smart-card-visual').className).not.toContain('detached');
    expect(screen.getByTestId('eeprom-blocked-status').textContent).toContain(
      'ĐÃ KHÓA (BLOCKED)'
    );

    // 9. Mở khóa bằng PUK ("12345678") -> xác thực lại PIN -> giao dịch hợp lệ
    const pukPanel = screen.getByTestId('puk-panel');
    const pukInput = within(pukPanel).getByTestId('input-puk') as HTMLInputElement;
    expect(pukInput.value).toBe('12345678');
    fireEvent.click(within(pukPanel).getByTestId('btn-unblock-puk'));

    await waitFor(() => {
      expect(screen.queryByTestId('puk-panel')).toBeNull();
    });
    expect(screen.getByTestId('eeprom-blocked-status').textContent).toContain('HOẠT ĐỘNG');
    expect(screen.getByTestId('eeprom-retry-counter').textContent).toBe('3 / 3');
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('UNBLOCK PUK');
    expect(screen.getByTestId('apdu-bubble').textContent).toContain('90 00');

    // Re-verify PIN "1234" & execute valid transaction
    fireEvent.change(pinInput, { target: { value: '1234' } });
    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => {
      expect(screen.getByTestId('ram-pin-verified').textContent).toContain('PIN OK');
    });

    fireEvent.click(screen.getByTestId('btn-transaction'));
    await waitFor(() => {
      expect(screen.getByTestId('verification-status').className).toContain('valid');
    });
    expect(screen.getByTestId('verification-status').textContent).toContain('HỢP LỆ');
  });
});
