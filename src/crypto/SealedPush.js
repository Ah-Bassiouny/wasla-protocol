/**
 * SealedPush — end-to-end encrypted message carried inside a push.
 *
 * Built only from primitives Apple's CryptoKit implements natively, so the iOS
 * Notification Service Extension can decrypt it with no custom crypto:
 *
 *   X25519 (fresh ephemeral sender key × recipient's delivery key)
 *   HKDF-SHA256 (salt = ephPub ‖ recipientPub, info = "wasla-push-v1") → 32-byte key
 *   ChaCha20-Poly1305 (12-byte random nonce, AAD = ephPub)
 *   Ed25519 signature by the sender's identity over
 *     "wasla-push-v1|from|to|ts|body"
 *
 * Wire format (all base64): { v: 1, e: ephPub, n: nonce, c: ciphertext‖tag }
 * Plaintext: JSON { from, to, ts, body, sig } where body is the JSON payload.
 *
 * v2 is gone (17 Dec 2026, after two reviews): it sealed under a "pair secret"
 * from the last hybrid chat handshake, both phones had to keep it, and one that lost it dropped every
 * push, note and receipt from that contact without a word (NO_PAIR). A v2 envelope is refused.

 * Post-quantum, v3 (13 Dec 2026): the envelope carries its own X-Wing part, a fresh encapsulation to
 * the recipient's published post-quantum key, so it opens with nothing else kept on either phone:
 *   { v: 3, e, q, n, c }, q = the X-Wing ciphertext (1,120 bytes),
 *   HKDF(ikm = X25519 secret ‖ X-Wing secret, salt = ephPub ‖ recipientPub ‖ SHA-256(q), "wasla-push-v3")
 * About 1.5 KB more, so its text room is smaller (MAX_ENVELOPE_CHARS_V3; APNs and FCM allow 4 KB).
 *
 * Pushes are capped at 4 KB by Expo/APNs/FCM, so envelopes are kept under
 * MAX_ENVELOPE_CHARS; longer text travels as a preview and the full message
 * follows phone to phone.
 */
import nacl from 'tweetnacl';
import { signDetached, verifyDetached } from './ed25519';
import { keyPair, sharedSecret } from './x25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { utf8Encode, utf8Decode, toB64, fromB64, concatBytes, isValidPeerId } from './encoding';
import { encapsulate, PQ_CT_BYTES, PQ_CT_B64_LEN } from './PqKeys';

export const PUSH_VERSION = 1;
export const MAX_ENVELOPE_CHARS = 3000;
// A v3 envelope (its own X-Wing part): the relay takes up to 3,700 (APNs / FCM: 4 KB with the rest).
export const MAX_ENVELOPE_CHARS_V3 = 3700;
export const MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;
const INFO = utf8Encode('wasla-push-v1');
const INFO_V3 = utf8Encode('wasla-push-v3');



export class PushCryptoError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function signedBytes(from, to, ts, body) {
  return utf8Encode(`wasla-push-v${PUSH_VERSION}|${from}|${to}|${ts}|${body}`);
}

function deriveKey(shared, ephPub, recipientPub) {
  return hkdf(sha256, shared, concatBytes(ephPub, recipientPub), INFO, 32);
}

function deriveKeyV3(shared, pqShared, ephPub, recipientPub, qBytes) {
  return hkdf(sha256, concatBytes(shared, pqShared), concatBytes(ephPub, recipientPub, sha256(qBytes)), INFO_V3, 32);
}

/**
 * pqKey: the recipient's published X-Wing key (base64), for a v3 (post-quantum) envelope; without it,
 * v1 exactly as before.
 */
export function sealPush({ payload, from, to, signingSecretKey, recipientKey, now = Date.now(), pqKey = null }) {
  if (pqKey) return sealPushV3({ payload, from, to, signingSecretKey, recipientKey, now, pqKey });
  if (!isValidPeerId(from) || !isValidPeerId(to)) throw new PushCryptoError('BAD_ID', 'Invalid peer ID');
  if (!(recipientKey instanceof Uint8Array) || recipientKey.length !== 32) throw new PushCryptoError('NO_KEY', 'Recipient key unavailable');
  const body = JSON.stringify(payload);
  const sig = toB64(signDetached(signedBytes(from, to, now, body), signingSecretKey));
  const plaintext = utf8Encode(JSON.stringify({ from, to, ts: now, body, sig }));

  const eph = keyPair();
  const shared = sharedSecret(eph.secretKey, recipientKey);
  const key = deriveKey(shared, eph.publicKey, recipientKey);
  const nonce = nacl.randomBytes(12);
  const ct = chacha20poly1305(key, nonce, eph.publicKey).encrypt(plaintext);
  eph.secretKey.fill(0);
  shared.fill(0);
  key.fill(0);
  return { v: PUSH_VERSION, e: toB64(eph.publicKey), n: toB64(nonce), c: toB64(ct) };
}

function sealPushV3({ payload, from, to, signingSecretKey, recipientKey, now, pqKey }) {
  if (!isValidPeerId(from) || !isValidPeerId(to)) throw new PushCryptoError('BAD_ID', 'Invalid peer ID');
  if (!(recipientKey instanceof Uint8Array) || recipientKey.length !== 32) throw new PushCryptoError('NO_KEY', 'Recipient key unavailable');
  let made;
  try { made = encapsulate(pqKey); } catch { throw new PushCryptoError('NO_KEY', 'Bad post-quantum key'); }
  const body = JSON.stringify(payload);
  const sig = toB64(signDetached(signedBytes(from, to, now, body), signingSecretKey));
  const plaintext = utf8Encode(JSON.stringify({ from, to, ts: now, body, sig }));
  const eph = keyPair();
  const shared = sharedSecret(eph.secretKey, recipientKey);
  const q = fromB64(made.ct);
  const key = deriveKeyV3(shared, made.ss, eph.publicKey, recipientKey, q);
  const nonce = nacl.randomBytes(12);
  const ct = chacha20poly1305(key, nonce, eph.publicKey).encrypt(plaintext);
  eph.secretKey.fill(0);
  shared.fill(0);
  made.ss.fill(0);
  key.fill(0);
  return { v: 3, e: toB64(eph.publicKey), q: made.ct, n: toB64(nonce), c: toB64(ct) };
}

/** The largest an envelope of this kind may be (a v3 one carries its own X-Wing part). */
export function envelopeLimit(env) {
  return env && env.v === 3 ? MAX_ENVELOPE_CHARS_V3 : MAX_ENVELOPE_CHARS;
}

/** Whether an envelope is a v3 one: its own X-Wing part, opened with our post-quantum key. */
export function isV3Envelope(envelope) {
  return Boolean(envelope && envelope.v === 3 && typeof envelope.q === 'string' && envelope.q.length === PQ_CT_B64_LEN);
}

/** Size of the envelope as it will appear in the push JSON. */
export function envelopeSize(env) {
  return JSON.stringify(env).length;
}

/**
 * Exact envelope size for a payload, computed without any crypto (the
 * ciphertext is plaintext + 16-byte tag; keys and nonce have fixed sizes).
 */
export function estimateEnvelopeSize({ payload, from, to, now = Date.now(), v3 = false }) {
  const body = JSON.stringify(payload);
  const fakeSig = 'A'.repeat(86) + '==';
  const plainLen = utf8Encode(JSON.stringify({ from, to, ts: now, body, sig: fakeSig })).length;
  const b64 = (n) => 4 * Math.ceil(n / 3);
  if (v3) return JSON.stringify({ v: 3, e: 'A'.repeat(b64(32)), q: 'A'.repeat(b64(PQ_CT_BYTES)), n: 'A'.repeat(b64(12)), c: 'A'.repeat(b64(plainLen + 16)) }).length;
  return JSON.stringify({ v: PUSH_VERSION, e: 'A'.repeat(b64(32)), n: 'A'.repeat(b64(12)), c: 'A'.repeat(b64(plainLen + 16)) }).length;
}

/**
 * Open a push envelope. The sender is taken from inside the encrypted,
 * signed content (pushes carry no sender ID in the clear).
 * Returns { from, ts, payload }.
 *
 * pqShared: for a v3 envelope, the X-Wing secret its `q` opens to with our post-quantum key (the
 * caller decapsulates: JavaScript, or natively on an iPhone).
 */
export function openPush({ envelope, myId, mySecretKey, myPublicKey, now = Date.now(), pqShared = null }) {
  if (!envelope || (envelope.v !== PUSH_VERSION && envelope.v !== 3)) throw new PushCryptoError('BAD_VERSION', 'Unsupported push envelope');
  if (envelope.v === 3 && (!isV3Envelope(envelope) || !(pqShared instanceof Uint8Array) || pqShared.length !== 32)) throw new PushCryptoError('NO_PQ', 'Post-quantum part could not be opened');
  let plain;
  try {
    const ephPub = fromB64(envelope.e);
    const shared = sharedSecret(mySecretKey, ephPub);
    const key = envelope.v === 3
      ? deriveKeyV3(shared, pqShared, ephPub, myPublicKey, fromB64(envelope.q))
      : deriveKey(shared, ephPub, myPublicKey);
    plain = chacha20poly1305(key, fromB64(envelope.n), ephPub).decrypt(fromB64(envelope.c));
  } catch {
    throw new PushCryptoError('TAMPERED', 'Push could not be decrypted');
  }
  let inner;
  try {
    inner = JSON.parse(utf8Decode(plain));
  } catch {
    throw new PushCryptoError('BAD_FORMAT', 'Malformed push content');
  }
  if (!inner || typeof inner !== 'object' || typeof inner.body !== 'string') throw new PushCryptoError('BAD_FORMAT', 'Malformed push content');
  if (inner.to !== myId) throw new PushCryptoError('WRONG_RECIPIENT', 'Push addressed to someone else');
  if (!isValidPeerId(inner.from)) throw new PushCryptoError('BAD_ID', 'Invalid sender');
  if (typeof inner.ts !== 'number' || now - inner.ts > MAX_AGE_MS || inner.ts - now > 5 * 60 * 1000) {
    throw new PushCryptoError('STALE', 'Push too old');
  }
  let ok = false;
  try {
    ok = verifyDetached(signedBytes(inner.from, inner.to, inner.ts, inner.body), fromB64(inner.sig), fromB64(inner.from));
  } catch {
    ok = false;
  }
  if (!ok) throw new PushCryptoError('BAD_SIGNATURE', 'Push signature invalid');
  let payload;
  try {
    payload = JSON.parse(inner.body);
  } catch {
    throw new PushCryptoError('BAD_FORMAT', 'Malformed push content');
  }
  return { from: inner.from, ts: inner.ts, payload };
}
