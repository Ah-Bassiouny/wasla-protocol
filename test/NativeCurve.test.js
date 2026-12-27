/**
 * Native Ed25519 signing and X25519 (modules/wasla-crypto), with Node's own crypto standing in for
 * the phone's: it takes the same key encodings the Kotlin builds (PKCS#8 / SPKI headers + raw key).
 * What this holds: the JavaScript wrappers give what tweetnacl gives, use the native side only after
 * its self-test, and fall back whenever it answers anything else.
 */
import crypto from 'crypto';
import nacl from 'tweetnacl';
import * as ed from '../src/crypto/ed25519';
import * as x from '../src/crypto/x25519';
import { sealPush, openPush } from '../src/crypto/SealedPush';

const hex = (s) => Buffer.from(s, 'hex');
const ED_PKCS8 = hex('302e020100300506032b657004220420');
const ED_SPKI = hex('302a300506032b6570032100');
const X_PKCS8 = hex('302e020100300506032b656e04220420');
const X_SPKI = hex('302a300506032b656e032100');
const b64 = (u) => Buffer.from(u).toString('base64');
const raw = (s) => Buffer.from(s, 'base64');

function nodeNative(over = {}) {
  const calls = { sign: 0, verify: 0, x: 0, pub: 0 };
  const x25519 = (secretB64, publicB64) => {
    calls.x += 1;
    try {
      const mine = crypto.createPrivateKey({ key: Buffer.concat([X_PKCS8, raw(secretB64)]), format: 'der', type: 'pkcs8' });
      const theirs = crypto.createPublicKey({ key: Buffer.concat([X_SPKI, raw(publicB64)]), format: 'der', type: 'spki' });
      return b64(crypto.diffieHellman({ privateKey: mine, publicKey: theirs }));
    } catch {
      return null;
    }
  };
  return {
    calls,
    ed25519Verify: (msgB64, sigB64, pubB64) => {
      calls.verify += 1;
      const key = crypto.createPublicKey({ key: Buffer.concat([ED_SPKI, raw(pubB64)]), format: 'der', type: 'spki' });
      return crypto.verify(null, raw(msgB64), key, raw(sigB64));
    },
    ed25519Sign: (msgB64, seedB64) => {
      calls.sign += 1;
      const key = crypto.createPrivateKey({ key: Buffer.concat([ED_PKCS8, raw(seedB64)]), format: 'der', type: 'pkcs8' });
      return b64(crypto.sign(null, raw(msgB64), key));
    },
    x25519,
    x25519Public: (secretB64) => {
      calls.pub += 1;
      const base = Buffer.alloc(32); base[0] = 9;
      return x25519(secretB64, b64(base));
    },
    ...over,
  };
}

const message = Uint8Array.from('a message to sign', (c) => c.charCodeAt(0));

afterEach(() => { ed._setNativeForTests(null); x._setNativeForTests(null); });

describe('signing natively', () => {
  test('gives the bytes tweetnacl gives, and uses the native side', () => {
    const native = nodeNative();
    ed._setNativeForTests(native);
    const keys = nacl.sign.keyPair();
    expect(ed.signMode()).toBe('native');
    const before = native.calls.sign;
    const sig = ed.signDetached(message, keys.secretKey);
    expect(native.calls.sign).toBe(before + 1);
    expect(b64(sig)).toBe(b64(nacl.sign.detached(message, keys.secretKey)));
    expect(nacl.sign.detached.verify(message, sig, keys.publicKey)).toBe(true);
  });

  test('no native module: tweetnacl', () => {
    const keys = nacl.sign.keyPair();
    expect(ed.signMode()).toBe('js');
    expect(b64(ed.signDetached(message, keys.secretKey))).toBe(b64(nacl.sign.detached(message, keys.secretKey)));
  });

  test('a native side that signs wrongly is never used', () => {
    const native = nodeNative({ ed25519Sign: () => b64(new Uint8Array(64)) });
    ed._setNativeForTests(native);
    const keys = nacl.sign.keyPair();
    expect(ed.signMode()).toBe('js');
    expect(ed.verifyMode()).toBe('native');
    const sig = ed.signDetached(message, keys.secretKey);
    expect(nacl.sign.detached.verify(message, sig, keys.publicKey)).toBe(true);
  });

  test('a native side without signing (an older build) still checks natively', () => {
    const native = nodeNative();
    delete native.ed25519Sign;
    ed._setNativeForTests(native);
    expect(ed.verifyMode()).toBe('native');
    expect(ed.signMode()).toBe('js');
  });

  test('one call that answers nothing falls back for that call', () => {
    let fail = false;
    const base = nodeNative();
    const native = { ...base, ed25519Sign: (m, s) => (fail ? null : base.ed25519Sign(m, s)) };
    ed._setNativeForTests(native);
    const keys = nacl.sign.keyPair();
    expect(ed.signMode()).toBe('native');
    fail = true;
    const sig = ed.signDetached(message, keys.secretKey);
    expect(nacl.sign.detached.verify(message, sig, keys.publicKey)).toBe(true);
  });
});

describe('X25519 natively', () => {
  test('shared secrets and key pairs are tweetnacl\'s', () => {
    const native = nodeNative();
    x._setNativeForTests(native);
    expect(x.mode()).toBe('native');
    const a = nacl.box.keyPair();
    const b = x.keyPair();
    expect(b.secretKey).toHaveLength(32);
    expect(b64(b.publicKey)).toBe(b64(nacl.box.keyPair.fromSecretKey(b.secretKey).publicKey));
    const before = native.calls.x;
    expect(b64(x.sharedSecret(a.secretKey, b.publicKey))).toBe(b64(nacl.scalarMult(a.secretKey, b.publicKey)));
    expect(b64(x.sharedSecret(b.secretKey, a.publicKey))).toBe(b64(nacl.scalarMult(a.secretKey, b.publicKey)));
    expect(native.calls.x).toBe(before + 2);
  });

  test('a native side with a wrong answer is never used', () => {
    x._setNativeForTests(nodeNative({ x25519: () => b64(new Uint8Array(32).fill(7)) }));
    expect(x.mode()).toBe('js');
    const a = nacl.box.keyPair();
    const b = nacl.box.keyPair();
    expect(b64(x.sharedSecret(a.secretKey, b.publicKey))).toBe(b64(nacl.scalarMult(a.secretKey, b.publicKey)));
  });

  test('a key the platform refuses gives what tweetnacl gives (all zeros, refused by callers)', () => {
    x._setNativeForTests(nodeNative());
    const a = nacl.box.keyPair();
    const zero = new Uint8Array(32);
    expect(b64(x.sharedSecret(a.secretKey, zero))).toBe(b64(nacl.scalarMult(a.secretKey, zero)));
  });
});

describe('a sealed push made natively opens with tweetnacl, and the other way', () => {
  const id = (k) => b64(k.publicKey);
  const make = () => {
    const from = nacl.sign.keyPair();
    const to = nacl.sign.keyPair();
    const delivery = nacl.box.keyPair();
    return { from, to, delivery };
  };

  test('native sender, JavaScript receiver', () => {
    const { from, to, delivery } = make();
    ed._setNativeForTests(nodeNative()); x._setNativeForTests(nodeNative());
    const envelope = sealPush({ payload: { type: 'new-message', data: { id: 'm1', text: 'hi' } }, from: id(from), to: id(to), signingSecretKey: from.secretKey, recipientKey: delivery.publicKey });
    ed._setNativeForTests(null); x._setNativeForTests(null);
    const opened = openPush({ envelope, myId: id(to), mySecretKey: delivery.secretKey, myPublicKey: delivery.publicKey });
    expect(opened.from).toBe(id(from));
    expect(opened.payload.data.text).toBe('hi');
  });

  test('JavaScript sender, native receiver', () => {
    const { from, to, delivery } = make();
    const envelope = sealPush({ payload: { type: 'new-message', data: { id: 'm2', text: 'hello' } }, from: id(from), to: id(to), signingSecretKey: from.secretKey, recipientKey: delivery.publicKey });
    ed._setNativeForTests(nodeNative()); x._setNativeForTests(nodeNative());
    const opened = openPush({ envelope, myId: id(to), mySecretKey: delivery.secretKey, myPublicKey: delivery.publicKey });
    expect(opened.payload.data.text).toBe('hello');
  });
});
