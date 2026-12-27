import nacl from 'tweetnacl';
import {
  SecureSession,
  createHandshake,
  verifyHandshake,
  generateEphemeral,
  MAX_SKIP,
} from '../src/crypto/SecureSession';
import { toB64 } from '../src/crypto/encoding';

function identity() {
  const kp = nacl.sign.keyPair();
  return { peerId: toB64(kp.publicKey), secretKey: kp.secretKey };
}

/** Run a full handshake and return both sides' sessions. */
function establish(alice, bob) {
  const aEph = generateEphemeral();
  const init = createHandshake({ role: 'init', from: alice.peerId, to: bob.peerId, signingSecretKey: alice.secretKey, ephPublicKey: aEph.publicKey });

  const aEphSeenByBob = verifyHandshake(init, { from: alice.peerId, to: bob.peerId, expectedRole: 'init' });
  const bEph = generateEphemeral();
  const bobSession = new SecureSession({
    role: 'responder', myEphSecret: bEph.secretKey, myEphPublic: bEph.publicKey, theirEphPublic: aEphSeenByBob,
    initiatorId: alice.peerId, responderId: bob.peerId,
  });
  const resp = createHandshake({ role: 'resp', from: bob.peerId, to: alice.peerId, signingSecretKey: bob.secretKey, ephPublicKey: bEph.publicKey, replyTo: init.nonce });

  const bEphSeenByAlice = verifyHandshake(resp, { from: bob.peerId, to: alice.peerId, expectedRole: 'resp', expectedReplyTo: init.nonce });
  const aliceSession = new SecureSession({
    role: 'initiator', myEphSecret: aEph.secretKey, myEphPublic: aEph.publicKey, theirEphPublic: bEphSeenByAlice,
    initiatorId: alice.peerId, responderId: bob.peerId,
  });
  return { aliceSession, bobSession, init, resp };
}

describe('SecureSession handshake', () => {
  const alice = identity();
  const bob = identity();
  const mallory = identity();

  it('derives matching session IDs on both sides', () => {
    const { aliceSession, bobSession } = establish(alice, bob);
    expect(aliceSession.id).toBe(bobSession.id);
  });

  it('rejects a handshake signed by someone else (relay key substitution)', () => {
    const eph = generateEphemeral();
    const forged = createHandshake({ role: 'init', from: mallory.peerId, to: bob.peerId, signingSecretKey: mallory.secretKey, ephPublicKey: eph.publicKey });
    expect(() => verifyHandshake(forged, { from: alice.peerId, to: bob.peerId, expectedRole: 'init' }))
      .toThrow(expect.objectContaining({ code: 'BAD_SIGNATURE' }));
  });

  it('rejects a handshake whose ephemeral key was swapped in transit', () => {
    const eph = generateEphemeral();
    const init = createHandshake({ role: 'init', from: alice.peerId, to: bob.peerId, signingSecretKey: alice.secretKey, ephPublicKey: eph.publicKey });
    const tampered = { ...init, eph: toB64(generateEphemeral().publicKey) };
    expect(() => verifyHandshake(tampered, { from: alice.peerId, to: bob.peerId, expectedRole: 'init' }))
      .toThrow(expect.objectContaining({ code: 'BAD_SIGNATURE' }));
  });

  it('rejects a handshake redirected to a different recipient', () => {
    const eph = generateEphemeral();
    const init = createHandshake({ role: 'init', from: alice.peerId, to: bob.peerId, signingSecretKey: alice.secretKey, ephPublicKey: eph.publicKey });
    expect(() => verifyHandshake(init, { from: alice.peerId, to: mallory.peerId, expectedRole: 'init' }))
      .toThrow(expect.objectContaining({ code: 'BAD_SIGNATURE' }));
  });

  it('rejects stale handshakes (replay of an old capture)', () => {
    const eph = generateEphemeral();
    const old = createHandshake({ role: 'init', from: alice.peerId, to: bob.peerId, signingSecretKey: alice.secretKey, ephPublicKey: eph.publicKey, now: Date.now() - 60 * 60 * 1000 });
    expect(() => verifyHandshake(old, { from: alice.peerId, to: bob.peerId, expectedRole: 'init' }))
      .toThrow(expect.objectContaining({ code: 'STALE' }));
  });

  it('rejects a response that answers a different request', () => {
    const { resp } = establish(alice, bob);
    expect(() => verifyHandshake(resp, { from: bob.peerId, to: alice.peerId, expectedRole: 'resp', expectedReplyTo: 'other-nonce' }))
      .toThrow(expect.objectContaining({ code: 'BAD_REPLY' }));
  });
});

describe('SecureSession messaging', () => {
  const alice = identity();
  const bob = identity();

  it('round-trips messages in both directions, including Unicode', () => {
    const { aliceSession, bobSession } = establish(alice, bob);
    const payload = { type: 'new-message', data: { id: '1', text: 'مرحبا 👋 hello' } };
    expect(bobSession.decrypt(aliceSession.encrypt(payload))).toEqual(payload);
    expect(aliceSession.decrypt(bobSession.encrypt({ ok: true }))).toEqual({ ok: true });
  });

  it('never puts plaintext on the wire', () => {
    const { aliceSession } = establish(alice, bob);
    const env = aliceSession.encrypt({ text: 'top secret plan' });
    expect(JSON.stringify(env)).not.toContain('top secret');
  });

  it('uses a different key for every message (same plaintext, different ciphertext)', () => {
    const { aliceSession } = establish(alice, bob);
    const a = aliceSession.encrypt({ text: 'same' });
    const b = aliceSession.encrypt({ text: 'same' });
    expect(a.ct).not.toBe(b.ct);
    expect(b.c).toBe(a.c + 1);
  });

  it('rejects tampered ciphertext without corrupting state', () => {
    const { aliceSession, bobSession } = establish(alice, bob);
    const env = aliceSession.encrypt({ n: 1 });
    const bytes = Buffer.from(env.ct, 'base64');
    bytes[5] ^= 0xff;
    expect(() => bobSession.decrypt({ ...env, ct: bytes.toString('base64') }))
      .toThrow(expect.objectContaining({ code: 'TAMPERED' }));
    expect(bobSession.decrypt(env)).toEqual({ n: 1 });
  });

  it('rejects a forged counter header', () => {
    const { aliceSession, bobSession } = establish(alice, bob);
    const env = aliceSession.encrypt({ n: 1 });
    expect(() => bobSession.decrypt({ ...env, c: 5 })).toThrow();
  });

  it('rejects replayed messages', () => {
    const { aliceSession, bobSession } = establish(alice, bob);
    const env = aliceSession.encrypt({ n: 1 });
    bobSession.decrypt(env);
    expect(() => bobSession.decrypt(env)).toThrow(expect.objectContaining({ code: 'REPLAY' }));
  });

  it('handles out-of-order delivery exactly once per message', () => {
    const { aliceSession, bobSession } = establish(alice, bob);
    const envs = [0, 1, 2, 3].map((n) => aliceSession.encrypt({ n }));
    expect(bobSession.decrypt(envs[2])).toEqual({ n: 2 });
    expect(bobSession.decrypt(envs[0])).toEqual({ n: 0 });
    expect(bobSession.decrypt(envs[3])).toEqual({ n: 3 });
    expect(bobSession.decrypt(envs[1])).toEqual({ n: 1 });
    expect(() => bobSession.decrypt(envs[1])).toThrow(expect.objectContaining({ code: 'REPLAY' }));
  });

  it('refuses to skip absurdly far ahead (memory exhaustion attack)', () => {
    const { aliceSession, bobSession } = establish(alice, bob);
    const env = aliceSession.encrypt({ n: 0 });
    expect(() => bobSession.decrypt({ ...env, c: MAX_SKIP + 5 })).toThrow(expect.objectContaining({ code: 'TOO_FAR' }));
  });

  it('rejects envelopes from another session', () => {
    const first = establish(alice, bob);
    const second = establish(alice, bob);
    const env = first.aliceSession.encrypt({ n: 1 });
    expect(() => second.bobSession.decrypt(env)).toThrow(expect.objectContaining({ code: 'STALE_SESSION' }));
  });

  it('provides forward secrecy: past chain keys are wiped as the ratchet advances', () => {
    const { aliceSession } = establish(alice, bob);
    const before = Uint8Array.from(aliceSession.sendChain);
    const oldRef = aliceSession.sendChain;
    aliceSession.encrypt({ n: 1 });
    expect(Array.from(oldRef).every((b) => b === 0)).toBe(true);
    expect(Buffer.from(aliceSession.sendChain).equals(Buffer.from(before))).toBe(false);
  });
});
