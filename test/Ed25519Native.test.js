/**
 * Signature checks natively (performance plan 3.1): Node's own Ed25519 (strict RFC 8032,
 * like Conscrypt / BoringSSL and CryptoKit) stands in for modules/wasla-crypto here.
 */
import nacl from 'tweetnacl';
import nodeCrypto from 'crypto';
import { verifyDetached, verifyMode, _setNativeForTests } from '../src/crypto/ed25519';

const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const nodeNative = () => ({
  calls: 0,
  ed25519Verify(msgB64, sigB64, pubB64) {
    this.calls += 1;
    const key = nodeCrypto.createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(pubB64, 'base64')]), format: 'der', type: 'spki' });
    return nodeCrypto.verify(null, Buffer.from(msgB64, 'base64'), key, Buffer.from(sigB64, 'base64'));
  },
});

afterEach(() => _setNativeForTests(null));

describe('verifyDetached', () => {
  const keys = nacl.sign.keyPair();
  const message = Uint8Array.from(Buffer.from('a sealed push, more or less'));
  const sig = nacl.sign.detached(message, keys.secretKey);

  it('gives tweetnacl’s answer, natively, for good and bad signatures', () => {
    const native = nodeNative();
    _setNativeForTests(native);
    expect(verifyMode()).toBe('native');
    const cases = [
      [message, sig, keys.publicKey],
      [Uint8Array.from(Buffer.from('another text')), sig, keys.publicKey],
      [message, Uint8Array.from(sig).map((b, i) => (i === 3 ? b ^ 1 : b)), keys.publicKey],
      [message, sig, nacl.sign.keyPair().publicKey],
    ];
    for (const [m, s, p] of cases) expect(verifyDetached(m, s, p)).toBe(nacl.sign.detached.verify(m, s, p));
    expect(native.calls).toBeGreaterThan(4); // the self-test, then each case
  });

  it('a native side that answers wrongly (or not at all) is never used this run', () => {
    _setNativeForTests({ ed25519Verify: () => true });
    expect(verifyMode()).toBe('js');
    expect(verifyDetached(Uint8Array.from(Buffer.from('x')), sig, keys.publicKey)).toBe(false);
    _setNativeForTests({ ed25519Verify: () => null }); // an Android before 13
    expect(verifyMode()).toBe('js');
    expect(verifyDetached(message, sig, keys.publicKey)).toBe(true);
    _setNativeForTests({ ed25519Verify: () => { throw new Error('boom'); } });
    expect(verifyMode()).toBe('js');
  });

  it('the one known difference: a malleated S (S + L) passes tweetnacl, not the platform', () => {
    // Why the group ledger never uses this (see src/crypto/ed25519.js).
    const L = (1n << 252n) + 27742317777372353535851937790883648493n;
    const s = sig.slice(32);
    let n = 0n;
    for (let i = 31; i >= 0; i--) n = (n << 8n) | BigInt(s[i]);
    n += L;
    const bad = Uint8Array.from(sig);
    for (let i = 0; i < 32; i++) { bad[32 + i] = Number(n & 255n); n >>= 8n; }
    if (n !== 0n) return; // didn't fit in 32 bytes for this key: nothing to show
    expect(nacl.sign.detached.verify(message, bad, keys.publicKey)).toBe(true);
    _setNativeForTests(nodeNative());
    expect(verifyDetached(message, bad, keys.publicKey)).toBe(false);
  });
});
