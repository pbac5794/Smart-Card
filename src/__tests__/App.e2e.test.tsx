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

describe('Academic Smart Card Simulation Suite - Full E2E UI Tests', () => {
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
      ['HTMLSelectElement', happyWindow.HTMLSelectElement],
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

  it('exercises PIV (9E/9A, Anti-Tearing PIN/PUK, CRL 18h, Relay/Replay, APDU byte inspector), Step pacing, EMV, AKA, MIFARE & Comparison drawer', async () => {
    render(<App />);

    // Wait for initial auto-personalization on boot
    await waitFor(() => {
      expect(screen.getByTestId('eeprom-public-key').textContent).toContain('04');
    });

    // 1. PIV 9E works WITHOUT PIN
    fireEvent.click(screen.getByTestId('preset-piv-9e-ok'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-apdu').textContent).toContain('90 00');
      expect(screen.getByTestId('verdict-tile-crypto').textContent).toContain('VERIFY = ACCEPT');
    });

    // 2. Open APDU Byte Inspector (Khung 1 / Slide 11) and verify 00 87 byte table
    fireEvent.click(screen.getByTestId('btn-toggle-hex-log'));
    expect(screen.getByTestId('piv-byte-table').textContent).toContain('GENERAL AUTHENTICATE');
    expect(screen.getByTestId('apdu-log').textContent).toContain('00 87 11 9E');
    // Close drawer
    fireEvent.click(screen.getByTestId('btn-toggle-hex-log'));

    // 3. Switch to 9A (PKI-AUTH) without PIN -> rejected with 69 82
    fireEvent.click(screen.getByTestId('btn-piv-key-9A'));
    fireEvent.click(screen.getByTestId('btn-run-flow'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-apdu').textContent).toContain('69 82');
    });

    // Verify PIN 1234 -> 9A succeeds!
    const pinInput = screen.getByTestId('input-pin') as HTMLInputElement;
    fireEvent.change(pinInput, { target: { value: '1234' } });
    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => {
      expect(screen.getByTestId('ram-pin-verified').textContent).toContain('PIN OK');
    });
    fireEvent.click(screen.getByTestId('btn-run-flow'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-policy').textContent).toContain('MỞ CỬA');
    });

    // 4. Valid signature denied by department policy
    fireEvent.click(screen.getByTestId('preset-piv-no-acl'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-crypto').textContent).toContain('VERIFY = ACCEPT');
      expect(screen.getByTestId('verdict-tile-policy').textContent).toContain('TỪ CHỐI QUYỀN');
    });

    // 5. Revoked cert + 18h stale cache warning
    fireEvent.click(screen.getByTestId('preset-piv-crl-18h'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-crypto').textContent).toContain('CRL TRỄ 18H');
    });

    // 6. Replay blocked & Read Key 69 82 & Relay NFC warning
    fireEvent.click(screen.getByTestId('btn-attack-replay'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-crypto').textContent).toContain('VERIFY = REJECT');
    });

    fireEvent.click(screen.getByTestId('btn-attack-read-key'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-apdu').textContent).toContain('69 82');
    });

    fireEvent.click(screen.getByTestId('btn-attack-relay'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-policy').textContent).toContain('RELAY');
    });

    // 7. Wrong PIN 3x locks card -> Remove card wipes RAM while EEPROM stays blocked -> PUK unblocks
    fireEvent.change(pinInput, { target: { value: '0000' } });
    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => expect(screen.getByTestId('eeprom-retry-counter').textContent).toContain('2/3'));
    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => expect(screen.getByTestId('eeprom-retry-counter').textContent).toContain('1/3'));
    fireEvent.click(screen.getByTestId('btn-verify-pin'));
    await waitFor(() => {
      expect(screen.getByTestId('eeprom-blocked-status').textContent).toContain('ĐÃ KHÓA');
      expect(screen.getByTestId('puk-panel')).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId('btn-toggle-card')); // Rút thẻ
    await waitFor(() => {
      expect(screen.getByTestId('ram-power-status').textContent).toContain('ĐÃ XÓA (NGẮT NGUỒN)');
      expect(screen.getByTestId('smart-card-visual').className).toContain('detached');
    });
    expect(screen.getByTestId('eeprom-blocked-status').textContent).toContain('ĐÃ KHÓA');

    fireEvent.click(screen.getByTestId('btn-toggle-card')); // Cắm lại
    await waitFor(() => expect(screen.getByTestId('puk-panel')).toBeTruthy());

    const pukPanel = screen.getByTestId('puk-panel');
    fireEvent.click(within(pukPanel).getByTestId('btn-unblock-puk'));
    await waitFor(() => {
      expect(screen.queryByTestId('puk-panel')).toBeNull();
      expect(screen.getByTestId('eeprom-blocked-status').textContent).toContain('HOẠT ĐỘNG');
    });

    // 8. Step-by-step pacing toggle
    fireEvent.click(screen.getByTestId('btn-toggle-pacing'));
    fireEvent.click(screen.getByTestId('preset-piv-9e-ok'));
    await waitFor(() => expect(screen.getByTestId('btn-next-step')).toBeTruthy());
    fireEvent.click(screen.getByTestId('btn-next-step'));
    expect(screen.getByTestId('active-step-card').textContent).toContain('②');

    // Switch back to Auto mode for clean remaining tab checks
    fireEvent.click(screen.getByTestId('btn-toggle-pacing'));

    // 9. EMV Online mode
    fireEvent.click(screen.getByTestId('tab-mode-EMV'));
    fireEvent.click(screen.getByTestId('preset-emv-limit'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-crypto').textContent).toContain('ARQC HỢP LỆ');
      expect(screen.getByTestId('verdict-tile-policy').textContent).toContain('HẾT HẠN MỨC');
    });
    fireEvent.click(screen.getByTestId('preset-emv-bypass'));
    await waitFor(() => {
      expect(screen.getByTestId('step-timeline').textContent).toContain('Wedge lừa bước PIN (2010)');
      expect(screen.getByTestId('verdict-tile-crypto').textContent).toContain('CVM');
    });

    // 10. UMTS AKA mode (Slide 15: SEQ=103 accept, SEQ=100 resync, bad MAC stop)
    fireEvent.click(screen.getByTestId('tab-mode-AKA'));
    fireEvent.click(screen.getByTestId('preset-aka-100'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-policy').textContent).toContain('RESYNC');
    });
    fireEvent.click(screen.getByTestId('preset-aka-103'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-crypto').textContent).toContain('MAC + SQN + RES');
    });
    fireEvent.click(screen.getByTestId('preset-aka-badmac'));
    await waitFor(() => {
      expect(screen.getByTestId('verdict-tile-apdu').textContent).toContain('98 62');
    });

    // 11. MIFARE Ultralight EV1 mode
    fireEvent.click(screen.getByTestId('tab-mode-MIFARE'));
    fireEvent.click(screen.getByTestId('preset-mf-tap-ok'));
    await waitFor(() => {
      expect(screen.getByTestId('mifare-page-5').textContent).toContain('00 00 00 00');
    });
    fireEvent.click(screen.getByTestId('preset-mf-cnt'));
    await waitFor(() => {
      expect(screen.getByTestId('mifare-counter').textContent).toContain('1');
    });

    // 12. Comparison Matrix Drawer & Theme Toggle
    fireEvent.click(screen.getByTestId('btn-open-compare-drawer'));
    expect(screen.getByText(/Bảng 1 \/ Slide 20/i)).toBeTruthy();

    fireEvent.click(screen.getByTestId('btn-toggle-theme'));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
  });
});
