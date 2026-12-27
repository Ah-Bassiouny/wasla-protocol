/**
 * Contact requests: the display name is sealed to the recipient, so the relay
 * never learns it, and nobody else can read or replace it.
 */
import nacl from 'tweetnacl';
import {
  edPublicToX25519, edSecretToX25519, sealName, openName,
  signContactMessage, verifyContactMessage, openContactMessage,
} from '../src/crypto/ContactRequest';
import { toB64, utf8Encode } from '../src/crypto/encoding';

function person() {
  const kp = nacl.sign.keyPair();
  return { id: toB64(kp.publicKey), secretKey: kp.secretKey, publicKey: kp.publicKey };
}

describe('Ed25519 ID → X25519 encryption key', () => {
  it('matches the key derived from the secret, for many random IDs', () => {
    for (let i = 0; i < 25; i++) {
      const p = person();
      expect(toB64(edPublicToX25519(p.publicKey))).toBe(toB64(nacl.scalarMult.base(edSecretToX25519(p.secretKey))));
    }
  });

  it('rejects malformed keys', () => {
    expect(() => edPublicToX25519(new Uint8Array(31))).toThrow();
    expect(() => edSecretToX25519(new Uint8Array(32))).toThrow();
  });
});

describe('sealed names', () => {
  it('opens only for the intended recipient', () => {
    const bob = person();
    const eve = person();
    const sealed = sealName('مرحبا Alice 👋', bob.id);
    expect(openName(sealed, bob.secretKey)).toBe('مرحبا Alice 👋');
    expect(openName(sealed, eve.secretKey)).toBeNull();
  });

  it('hides the name length (every sealed name is the same size)', () => {
    const bob = person();
    expect(sealName('Al', bob.id).length).toBe(sealName('A much much longer display name here', bob.id).length);
  });

  it('is different every time (fresh one-time key)', () => {
    const bob = person();
    expect(sealName('Alice', bob.id)).not.toBe(sealName('Alice', bob.id));
  });

  it('returns null for tampered data', () => {
    const bob = person();
    const sealed = sealName('Alice', bob.id);
    const bytes = Buffer.from(sealed, 'base64');
    bytes[bytes.length - 1] ^= 1;
    expect(openName(bytes.toString('base64'), bob.secretKey)).toBeNull();
    expect(openName('not base64 at all!', bob.secretKey)).toBeNull();
  });
});

describe('contact messages (version 2)', () => {
  it('never carries the name in readable form, and the recipient reads it', () => {
    const alice = person();
    const bob = person();
    const data = signContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, name: 'Alice Smith', signingSecretKey: alice.secretKey });
    expect(JSON.stringify(data)).not.toMatch(/Alice/);
    expect(data.name).toBeUndefined();
    const opened = openContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, data, mySigningSecretKey: bob.secretKey });
    expect(opened).toMatchObject({ name: 'Alice Smith', accepted: false });
  });

  it('rejects a request that was meant for someone else', () => {
    const alice = person();
    const bob = person();
    const eve = person();
    const data = signContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, name: 'Alice', signingSecretKey: alice.secretKey });
    expect(openContactMessage({ kind: 'contact-request', from: alice.id, to: eve.id, data, mySigningSecretKey: eve.secretKey })).toBeNull();
  });

  it('keeps acceptance and invite proofs tamper-proof', () => {
    const alice = person();
    const bob = person();
    const no = signContactMessage({ kind: 'contact-response', from: bob.id, to: alice.id, accepted: false, name: 'Bob', signingSecretKey: bob.secretKey });
    expect(verifyContactMessage({ kind: 'contact-response', from: bob.id, to: alice.id, data: { ...no, accepted: true } })).toBe(false);
    const inv = signContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, name: 'Alice', invite: 'proof123', signingSecretKey: alice.secretKey });
    expect(verifyContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, data: { ...inv, invite: 'other' } })).toBe(false);
  });

  it('refuses the old version-1 format (name signed in the clear), even correctly signed', () => {
    const alice = person();
    const bob = person();
    const ts = Date.now();
    const old = `wasla-contact-v1|contact-request|${alice.id}|${bob.id}|Alice|${ts}|0`;
    const data = { name: 'Alice', ts, accepted: false, sig: toB64(nacl.sign.detached(utf8Encode(old), alice.secretKey)) };
    expect(openContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, data, mySigningSecretKey: bob.secretKey })).toBeNull();
  });
});

describe('the "about" line travels sealed and signed with the request', () => {
  it('only the recipient reads it, and it arrives intact (emoji and Arabic too)', () => {
    const alice = person();
    const bob = person();
    const about = 'مطوّر تطبيقات ☕ · Building Wasla';
    const data = signContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, name: 'Alice', about, signingSecretKey: alice.secretKey });
    expect(JSON.stringify(data)).not.toContain('Building');
    const opened = openContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, data, mySigningSecretKey: bob.secretKey });
    expect(opened).toMatchObject({ name: 'Alice', about });
    expect(opened.sealedAbout).toBeUndefined();
  });

  it('the relay can neither swap it for another nor strip it', () => {
    const alice = person();
    const bob = person();
    const data = signContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, name: 'Alice', about: 'Hello', signingSecretKey: alice.secretKey });
    const other = signContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, name: 'Alice', about: 'Send money now', signingSecretKey: alice.secretKey });
    expect(verifyContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, data: { ...data, sealedAbout: other.sealedAbout } })).toBe(false);
    const { sealedAbout: _gone, ...stripped } = data;
    expect(verifyContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, data: stripped })).toBe(false);
  });

  it('no about line: the request is exactly as before, and opens with about ""', () => {
    const alice = person();
    const bob = person();
    const data = signContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, name: 'Alice', signingSecretKey: alice.secretKey });
    expect(data.sealedAbout).toBeUndefined();
    expect(openContactMessage({ kind: 'contact-request', from: alice.id, to: bob.id, data, mySigningSecretKey: bob.secretKey }).about).toBe('');
  });
});
