import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { ApduChannel } from '../ApduChannel';
import { CardTerminal } from '../CardTerminal';
import { SmartCardChip } from '../SmartCardChip';

describe('SmartCardChip & CardTerminal Architecture & Security Tests', () => {
  it('enforces strict isolation: CardTerminal never imports SmartCardChip and privateKey is inaccessible', async () => {
    const terminalSource = readFileSync(
      resolve(__dirname, '../CardTerminal.ts'),
      'utf-8'
    );
    expect(terminalSource).not.toMatch(/from\s+['"].*SmartCardChip['"]/);
    expect(terminalSource).not.toMatch(/\.privateKey\b/);
    expect(terminalSource).not.toContain('#privateKey');

    const chip = new SmartCardChip();
    await chip.personalize();

    expect('privateKey' in chip).toBe(false);
    expect('eeprom' in chip).toBe(false);
    expect('ram' in chip).toBe(false);
    expect((chip as unknown as Record<string, unknown>).privateKey).toBeUndefined();
    expect((chip as unknown as Record<string, unknown>).eeprom).toBeUndefined();
    expect(Object.keys(chip)).toEqual([]);

    const snapshot = chip.getVisualizerSnapshot();
    expect(snapshot.eeprom.isPersonalized).toBe(true);
    expect(snapshot.eeprom.privateKeyLocked).toBe(true);
    expect(snapshot.eeprom.privateKeyExtractable).toBe(false);
    expect(snapshot.eeprom.publicKeyHex).toHaveLength(130); // 65 bytes uncompressed P-256
  });

  it('enforces Anti-Tearing rule: decrements EEPROM retryCounter BEFORE comparing PIN', async () => {
    const observedCountersBeforeCompare: number[] = [];
    const chip = new SmartCardChip({
      onBeforePinCompare: (counter) => {
        observedCountersBeforeCompare.push(counter);
      },
    });
    await chip.personalize();
    const channel = new ApduChannel(chip);
    const terminal = new CardTerminal(channel);
    await terminal.connectCard();

    // Correct PIN: must decrement 3 -> 2 before compare, then restore to 3
    const ok = await terminal.verifyPin('1234');
    expect(ok.success).toBe(true);
    expect(ok.statusWord).toBe('90 00');
    expect(observedCountersBeforeCompare[0]).toBe(2);
    expect(chip.getVisualizerSnapshot().eeprom.retryCounter).toBe(3);

    // Wrong PIN: must decrement 3 -> 2 before compare and keep at 2
    const bad = await terminal.verifyPin('9999');
    expect(bad.success).toBe(false);
    expect(bad.statusWord).toBe('63 C2');
    expect(observedCountersBeforeCompare[1]).toBe(2);
    expect(chip.getVisualizerSnapshot().eeprom.retryCounter).toBe(2);
  });

  it('denies READ PRIVATE KEY (00 B0 00 00 00) with 69 82 both before and after PIN verification', async () => {
    const chip = new SmartCardChip();
    await chip.personalize();
    const channel = new ApduChannel(chip);
    const terminal = new CardTerminal(channel);
    await terminal.connectCard();

    const respBefore = await channel.injectReadPrivateKeyAttack();
    expect(respBefore).toBe('69 82');

    await terminal.verifyPin('1234');
    const respAfter = await channel.injectReadPrivateKeyAttack();
    expect(respAfter).toBe('69 82');
  });

  it('executes full lifecycle: personalize -> PIN -> valid CDA -> Replay -> MitM Tamper -> 3x wrong PIN lock -> remove/reinsert persistence -> PUK unblock', async () => {
    const chip = new SmartCardChip();
    await chip.personalize();
    const channel = new ApduChannel(chip);
    const terminal = new CardTerminal(channel);

    const conn = await terminal.connectCard();
    expect(conn.connected).toBe(true);
    expect(conn.isPersonalized).toBe(true);
    expect(conn.isBlocked).toBe(false);
    expect(conn.retryCounter).toBe(3);

    // 1. Transaction before PIN verification must fail with 69 82
    const txNoPin = await terminal.executeTransaction(500000);
    expect(txNoPin.status).toBe('ERROR');
    expect(txNoPin.statusWord).toBe('69 82');

    // 2. Verify PIN "1234" -> 90 00
    const pinOk = await terminal.verifyPin('1234');
    expect(pinOk.success).toBe(true);
    expect(pinOk.statusWord).toBe('90 00');
    expect(chip.getVisualizerSnapshot().ram.isPinVerified).toBe(true);

    // 3. Valid CDA transaction
    const txValid = await terminal.executeTransaction(500000);
    expect(txValid.status).toBe('VALID');
    expect(txValid.statusWord).toBe('90 00');
    expect(txValid.atc).toBe(1);
    expect(chip.getVisualizerSnapshot().eeprom.atc).toBe(1);
    expect(channel.getCapturedCda()).not.toBeNull();

    // 4. Replay Attack (replays ATC #1 signature against new Challenge Nonce)
    channel.armReplayAttack();
    const txReplay = await terminal.executeTransaction(500000);
    expect(txReplay.status).toBe('INVALID');
    expect(txReplay.reason).toContain('REPLAY ATTACK');

    // 5. MitM Amount Tampering Attack
    channel.armAmountTamperAttack(9999999);
    const txTamper = await terminal.executeTransaction(500000);
    expect(txTamper.status).toBe('INVALID');
    expect(txTamper.reason).toContain('MITM TAMPERING');

    // 6. Wrong PIN 3 times -> locks card
    const w1 = await terminal.verifyPin('0000');
    expect(w1.statusWord).toBe('63 C2');
    expect(w1.retriesLeft).toBe(2);
    expect(w1.isBlocked).toBe(false);

    const w2 = await terminal.verifyPin('0000');
    expect(w2.statusWord).toBe('63 C1');
    expect(w2.retriesLeft).toBe(1);
    expect(w2.isBlocked).toBe(false);

    const w3 = await terminal.verifyPin('0000');
    expect(w3.statusWord).toBe('63 C0');
    expect(w3.retriesLeft).toBe(0);
    expect(w3.isBlocked).toBe(true);

    // 4th attempt while blocked -> 69 83
    const w4 = await terminal.verifyPin('1234');
    expect(w4.statusWord).toBe('69 83');
    expect(w4.isBlocked).toBe(true);

    // 7. Remove card -> RAM wiped, EEPROM (isBlocked, retryCounter=0, atc) persists
    const atcBeforeRemove = chip.getVisualizerSnapshot().eeprom.atc;
    chip.removeCard();
    terminal.disconnectCard();
    const snapRemoved = chip.getVisualizerSnapshot();
    expect(snapRemoved.isInserted).toBe(false);
    expect(snapRemoved.ram.isPowered).toBe(false);
    expect(snapRemoved.ram.isPinVerified).toBe(false);
    expect(snapRemoved.ram.sessionKeyHex).toBeNull();
    expect(snapRemoved.eeprom.isBlocked).toBe(true);
    expect(snapRemoved.eeprom.retryCounter).toBe(0);
    expect(snapRemoved.eeprom.atc).toBe(atcBeforeRemove);

    // Re-insert card -> still blocked!
    chip.insertCard();
    const reConn = await terminal.connectCard();
    expect(reConn.isBlocked).toBe(true);
    expect(reConn.retryCounter).toBe(0);
    const pinAfterReinsert = await terminal.verifyPin('1234');
    expect(pinAfterReinsert.statusWord).toBe('69 83');

    // 8. Unblock with wrong PUK -> 63 00, still blocked
    const wrongPuk = await terminal.unblockPin('00000000');
    expect(wrongPuk.success).toBe(false);
    expect(wrongPuk.statusWord).toBe('63 00');

    // 9. Unblock with correct PUK "12345678" -> 90 00, retryCounter=3
    const goodPuk = await terminal.unblockPin('12345678');
    expect(goodPuk.success).toBe(true);
    expect(goodPuk.statusWord).toBe('90 00');
    expect(chip.getVisualizerSnapshot().eeprom.isBlocked).toBe(false);
    expect(chip.getVisualizerSnapshot().eeprom.retryCounter).toBe(3);

    // 10. Re-verify PIN and perform new valid transaction
    const pinRecovered = await terminal.verifyPin('1234');
    expect(pinRecovered.statusWord).toBe('90 00');
    const txRecovered = await terminal.executeTransaction(250000);
    expect(txRecovered.status).toBe('VALID');
    expect(txRecovered.atc).toBe(atcBeforeRemove + 1);
  });
});
