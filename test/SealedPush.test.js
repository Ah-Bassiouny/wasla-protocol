import nacl from 'tweetnacl';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { sealPush, openPush, envelopeSize, MAX_ENVELOPE_CHARS } from '../src/crypto/SealedPush';
import { toB64, fromB64, concatBytes, utf8Encode } from '../src/crypto/encoding';

function person() {
  const sign = nacl.sign.keyPair();
  const box = nacl.box.keyPair();
  return { id: toB64(sign.publicKey), sign, box };
}

const alice = person();
const bob = person();
const mallory = person();

const openForBob = (envelope, extra = {}) => openPush({ envelope, myId: bob.id, mySecretKey: bob.box.secretKey, myPublicKey: bob.box.publicKey, ...extra });

describe('SealedPush', () => {
  const payload = { type: 'new-message', data: { id: 'm1', text: 'مرحبا — see you at 8' } };
  const seal = (o = {}) => sealPush({ payload, from: alice.id, to: bob.id, signingSecretKey: alice.sign.secretKey, recipientKey: bob.box.publicKey, ...o });

  it('round-trips, recovering the sender from inside the encrypted content', () => {
    const env = seal();
    const opened = openForBob(env);
    expect(opened.from).toBe(alice.id);
    expect(opened.payload).toEqual(payload);
    expect(JSON.stringify(env)).not.toContain('see you');
    expect(JSON.stringify(env)).not.toContain(alice.id); // no sender ID in the clear
  });

  it('uses exactly the construction CryptoKit implements (X25519 → HKDF-SHA256 → ChaCha20-Poly1305, AAD = ephemeral key)', () => {
    // Re-derive independently, the way the iOS extension does it.
    const env = seal();
    const ephPub = fromB64(env.e);
    const shared = nacl.scalarMult(bob.box.secretKey, ephPub);
    const key = hkdf(sha256, shared, concatBytes(ephPub, bob.box.publicKey), utf8Encode('wasla-push-v1'), 32);
    const raw = fromB64(env.c);
    expect(fromB64(env.n)).toHaveLength(12);
    const plain = chacha20poly1305(key, fromB64(env.n), ephPub).decrypt(raw);
    const inner = JSON.parse(Buffer.from(plain).toString('utf8'));
    expect(inner.from).toBe(alice.id);
    // Ed25519 over the documented string
    const signed = utf8Encode(`wasla-push-v1|${inner.from}|${inner.to}|${inner.ts}|${inner.body}`);
    expect(nacl.sign.detached.verify(signed, fromB64(inner.sig), alice.sign.publicKey)).toBe(true);
  });

  it('cannot be opened by anyone else', () => {
    expect(() => openPush({ envelope: seal(), myId: mallory.id, mySecretKey: mallory.box.secretKey, myPublicKey: mallory.box.publicKey }))
      .toThrow(expect.objectContaining({ code: 'TAMPERED' }));
  });

  it('rejects forgeries, tampering, wrong recipient and stale pushes', () => {
    const forged = sealPush({ payload, from: alice.id, to: bob.id, signingSecretKey: mallory.sign.secretKey, recipientKey: bob.box.publicKey });
    expect(() => openForBob(forged)).toThrow(expect.objectContaining({ code: 'BAD_SIGNATURE' }));

    const env = seal();
    const c = fromB64(env.c);
    c[0] ^= 1;
    expect(() => openForBob({ ...env, c: toB64(c) })).toThrow(expect.objectContaining({ code: 'TAMPERED' }));

    const swappedEph = { ...seal(), e: toB64(nacl.box.keyPair().publicKey) };
    expect(() => openForBob(swappedEph)).toThrow(expect.objectContaining({ code: 'TAMPERED' }));

    const toMallory = sealPush({ payload, from: alice.id, to: mallory.id, signingSecretKey: alice.sign.secretKey, recipientKey: bob.box.publicKey });
    expect(() => openForBob(toMallory)).toThrow(expect.objectContaining({ code: 'WRONG_RECIPIENT' }));

    const old = seal({ now: Date.now() - 31 * 24 * 3600 * 1000 });
    expect(() => openForBob(old)).toThrow(expect.objectContaining({ code: 'STALE' }));
  });
});


describe('estimateEnvelopeSize', () => {
  it('matches the real envelope size exactly', () => {
    const { estimateEnvelopeSize } = require('../src/crypto/SealedPush');
    for (const text of ['hi', 'x'.repeat(777), 'مرحبا '.repeat(50)]) {
      const now = 1_700_000_000_000;
      const payload = { type: 'new-message', data: { id: 'm', text } };
      const env = sealPush({ payload, from: alice.id, to: bob.id, signingSecretKey: alice.sign.secretKey, recipientKey: bob.box.publicKey, now });
      expect(estimateEnvelopeSize({ payload, from: alice.id, to: bob.id, now })).toBe(envelopeSize(env));
    }
  });
});


describe('SealedPush v3 (post-quantum)', () => {
  const { pqSeedFrom, pqKeyPairFromSeed, decapsulate } = require('../src/crypto/PqKeys');
  const { MAX_ENVELOPE_CHARS_V3 } = require('../src/crypto/SealedPush');

  it('is sealed with the X-Wing key, opens only with its decapsulation, and fits its limit', () => {
    const seed = pqSeedFrom(bob.sign.secretKey);
    const env = sealPush({
      payload: { type: 'new-message', data: { text: 'word '.repeat(190) } }, from: alice.id, to: bob.id,
      signingSecretKey: alice.sign.secretKey, recipientKey: bob.box.publicKey, pqKey: toB64(pqKeyPairFromSeed(seed).publicKey),
    });
    expect(env.v).toBe(3);
    expect(JSON.stringify(env).length).toBeLessThanOrEqual(MAX_ENVELOPE_CHARS_V3);
    expect(openForBob(env, { pqShared: decapsulate(env.q, seed) }).from).toBe(alice.id);
    expect(() => openForBob(env)).toThrow(expect.objectContaining({ code: 'NO_PQ' }));
    expect(() => openForBob(env, { pqShared: decapsulate(env.q, pqSeedFrom(mallory.sign.secretKey)) })).toThrow(expect.objectContaining({ code: 'TAMPERED' }));
  });
});
