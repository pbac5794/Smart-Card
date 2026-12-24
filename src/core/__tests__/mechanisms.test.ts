import { describe, expect, it } from 'vitest';
import { ApduChannel } from '../ApduChannel';
import { SmartCardChip } from '../SmartCardChip';
import { CardTerminal } from '../CardTerminal';
import { PivSystem } from '../piv/PivSystem';
import { EmvOnlineEngine } from '../emv/EmvOnlineEngine';
import { UmtsAkaEngine } from '../aka/UmtsAkaEngine';
import { MifareEv1Engine } from '../mifare/MifareEv1Engine';
import {
  buildPivGeneralAuthCommand,
  derToP1363,
  p1363ToDer,
} from '../../utils/der';
import { hexToBytes } from '../../utils/hex';

describe('4-Mechanism Academic Smart Card Engines', () => {
  it('encodes/decodes ASN.1 DER signatures and builds exact Slide 11 44-byte APDU', async () => {
    const kp = await globalThis.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify']
    );
    const hash32 = new Uint8Array(
      await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array([1, 2, 3, 4]))
    );
    const sigBuf = await globalThis.crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      kp.privateKey,
      hash32
    );
    const rs64 = new Uint8Array(sigBuf);
    const der = p1363ToDer(rs64);
    expect(der[0]).toBe(0x30);
    const back = derToP1363(der);
    expect(Array.from(back)).toEqual(Array.from(rs64));

    const cmdHex = buildPivGeneralAuthCommand('9E', hash32);
    const cmdBytes = hexToBytes(cmdHex);
    expect(cmdBytes.length).toBe(44);
    expect(cmdBytes[0]).toBe(0x00);
    expect(cmdBytes[1]).toBe(0x87);
    expect(cmdBytes[2]).toBe(0x11);
    expect(cmdBytes[3]).toBe(0x9e);
    expect(cmdBytes[4]).toBe(0x26);
    expect(cmdBytes[5]).toBe(0x7c);
    expect(cmdBytes[43]).toBe(0x00);
  });

  it('PIV 9E (no PIN) vs 9A (requires PIN), CRL 18h lag, Policy split, Replay & Relay NFC', async () => {
    const chip = new SmartCardChip();
    await chip.personalize();
    const channel = new ApduChannel(chip);
    const terminal = new CardTerminal(channel);
    const piv = new PivSystem(channel);

    // 1. Key 9E works WITHOUT PIN
    const r9E = await piv.runAccessCheck({
      keyRef: '9E',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'NONE',
    });
    expect(r9E.verdict.apdu.tone).toBe('ok');
    expect(r9E.verdict.crypto.tone).toBe('ok');
    expect(r9E.verdict.policy.tone).toBe('warn'); // Warns no user verification on 9E
    expect(r9E.pivByteBreakdown?.length).toBe(9);

    // 2. Key 9A REQUIRES PIN -> rejected with 69 82 before VERIFY PIN
    const r9ANoPin = await piv.runAccessCheck({
      keyRef: '9A',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'NONE',
    });
    expect(r9ANoPin.verdict.apdu.badge).toContain('69 82');
    expect(r9ANoPin.verdict.policy.tone).toBe('err');

    // Verify PIN -> 9A succeeds cleanly!
    await terminal.verifyPin('1234');
    const r9AWithPin = await piv.runAccessCheck({
      keyRef: '9A',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'NONE',
    });
    expect(r9AWithPin.verdict.apdu.tone).toBe('ok');
    expect(r9AWithPin.verdict.crypto.tone).toBe('ok');
    expect(r9AWithPin.verdict.policy.tone).toBe('ok');

    // 3. Valid signature DENIED when employee lost room ACL
    const rNoAcl = await piv.runAccessCheck({
      keyRef: '9A',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: false,
      distanceBoundEnabled: false,
      attack: 'NONE',
    });
    expect(rNoAcl.verdict.crypto.tone).toBe('ok');
    expect(rNoAcl.verdict.policy.tone).toBe('err');

    // 4. Revoked cert stopped when CRL synced, slips through when 18h cache stale
    const rRevokedSynced = await piv.runAccessCheck({
      keyRef: '9E',
      certState: 'REVOKED_AT_CA',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'NONE',
    });
    expect(rRevokedSynced.verdict.crypto.tone).toBe('err');
    expect(rRevokedSynced.steps.length).toBe(2); // Stops before generating challenge

    const rRevokedStale = await piv.runAccessCheck({
      keyRef: '9E',
      certState: 'REVOKED_AT_CA',
      localCrlSynced: false,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'NONE',
    });
    expect(rRevokedStale.verdict.policy.tone).toBe('warn');

    // 5. Replay blocked (even though APDU is 90 00)
    const rReplay = await piv.runAccessCheck({
      keyRef: '9E',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'REPLAY',
    });
    expect(rReplay.verdict.apdu.tone).toBe('ok');
    expect(rReplay.verdict.crypto.tone).toBe('err');
    expect(rReplay.verdict.policy.tone).toBe('err');

    // 6. Relay NFC: crypto is VALID; blocked only when distance-bounding enabled
    const rRelayOpen = await piv.runAccessCheck({
      keyRef: '9E',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'RELAY_NFC',
    });
    expect(rRelayOpen.verdict.crypto.tone).toBe('warn');
    expect(rRelayOpen.verdict.policy.badge).toContain('RELAY');

    const rRelayBlocked = await piv.runAccessCheck({
      keyRef: '9E',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: true,
      attack: 'RELAY_NFC',
    });
    expect(rRelayBlocked.verdict.policy.tone).toBe('err');

    // 7. Static UID clone & Read Private Key 69 82
    const rUid = await piv.runAccessCheck({
      keyRef: '9E',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'STATIC_UID_CLONE',
    });
    expect(rUid.verdict.crypto.tone).toBe('err');

    const rReadKey = await piv.runAccessCheck({
      keyRef: '9E',
      certState: 'VALID',
      localCrlSynced: true,
      employeeAuthorized: true,
      distanceBoundEnabled: false,
      attack: 'READ_KEY',
    });
    expect(rReadKey.verdict.apdu.badge).toContain('69 82');
  });

  it('EMV Online: ARQC/ARPC, policy decline, Cambridge 2010 PIN bypass & Pre-play', async () => {
    const emv = new EmvOnlineEngine();

    const ok = await emv.runTransaction({
      amount: 500000,
      issuerPolicyApprove: true,
      sendArpc: true,
      checkCvmInArqc: true,
      rngMode: 'CSPRNG',
      scenario: 'STANDARD_ONLINE',
    });
    expect(ok.verdict.crypto.tone).toBe('ok');
    expect(ok.verdict.policy.tone).toBe('ok');

    // Valid ARQC but declined by bank limit policy
    const declined = await emv.runTransaction({
      amount: 50000000,
      issuerPolicyApprove: false,
      sendArpc: true,
      checkCvmInArqc: true,
      rngMode: 'CSPRNG',
      scenario: 'ISSUER_POLICY_DECLINE',
    });
    expect(declined.verdict.crypto.tone).toBe('ok');
    expect(declined.verdict.policy.tone).toBe('err');

    // Cambridge 2010 PIN Bypass: slips if bank ignores CVM, blocked if bank verifies CVM
    const bypassSlip = await emv.runTransaction({
      amount: 500000,
      issuerPolicyApprove: true,
      sendArpc: false,
      checkCvmInArqc: false,
      rngMode: 'CSPRNG',
      scenario: 'CAMBRIDGE_PIN_BYPASS',
    });
    expect(bypassSlip.verdict.policy.tone).toBe('warn');

    const bypassCaught = await emv.runTransaction({
      amount: 500000,
      issuerPolicyApprove: true,
      sendArpc: false,
      checkCvmInArqc: true,
      rngMode: 'CSPRNG',
      scenario: 'CAMBRIDGE_PIN_BYPASS',
    });
    expect(bypassCaught.verdict.crypto.tone).toBe('err');

    // Pre-play succeeds on weak RNG, fails on CSPRNG
    const preplayWeak = await emv.runTransaction({
      amount: 500000,
      issuerPolicyApprove: true,
      sendArpc: false,
      checkCvmInArqc: true,
      rngMode: 'WEAK_PREDICTABLE',
      scenario: 'PREPLAY_WEAK_RNG',
    });
    expect(preplayWeak.verdict.policy.tone).toBe('warn');

    const preplayStrong = await emv.runTransaction({
      amount: 500000,
      issuerPolicyApprove: true,
      sendArpc: false,
      checkCvmInArqc: true,
      rngMode: 'CSPRNG',
      scenario: 'PREPLAY_WEAK_RNG',
    });
    expect(preplayStrong.verdict.crypto.tone).toBe('err');
  });

  it('UMTS AKA matches Slide 15 exact numbers (SEQ=103 accept, SEQ=100 resync, SEQ=120 reject, bad MAC stop)', async () => {
    const aka = new UmtsAkaEngine();
    expect(aka.getWindowState()).toEqual({
      slotIndex: 0,
      seqMsSlot: 100,
      seqMsMax: 105,
      delta: 8,
      ageLimit: 6,
    });

    // Tampered MAC stops at Check 1 (98 62)
    const badMac = await aka.runAka({ candidateSeq: 103, tamperMac: true });
    expect(badMac.verdict.apdu.badge).toContain('98 62');
    expect(badMac.verdict.crypto.tone).toBe('err');

    // SEQ=100 rejected (Synch failure even with valid MAC)
    const seq100 = await aka.runAka({ candidateSeq: 100, tamperMac: false });
    expect(seq100.verdict.crypto.tone).toBe('warn');
    expect(seq100.verdict.policy.badge).toContain('RESYNC');

    // SEQ=120 rejected (exceeds Δ=8 above 105)
    const seq120 = await aka.runAka({ candidateSeq: 120, tamperMac: false });
    expect(seq120.verdict.crypto.tone).toBe('warn');

    // SEQ=103 ACCEPTED despite being < 105!
    const seq103 = await aka.runAka({ candidateSeq: 103, tamperMac: false });
    expect(seq103.verdict.crypto.tone).toBe('ok');
    expect(seq103.verdict.policy.tone).toBe('ok');
    expect(aka.getWindowState().seqMsSlot).toBe(103);
  });

  it('MIFARE Ultralight EV1 handles page write protection and password-free counter increment', () => {
    const mifare = new MifareEv1Engine();

    // Unauthenticated write to Page 5 blocked
    const noPwd = mifare.tapGate(false);
    expect(noPwd.verdict.apdu.badge).toContain('NAK');

    // Authenticated tap transitions Page 5 from 01 -> 00
    const ok = mifare.tapGate(true);
    expect(ok.verdict.policy.tone).toBe('ok');
    expect(mifare.getSnapshot().pages[3].hex).toBe('00 00 00 00');

    // Second tap denied
    const reuse = mifare.tapGate(true);
    expect(reuse.verdict.policy.tone).toBe('err');

    // Counter increments WITHOUT password!
    const cnt = mifare.incrementCounterWithoutPassword();
    expect(cnt.verdict.apdu.tone).toBe('ok');
    expect(mifare.getSnapshot().counter24).toBe(1);
  });
});
