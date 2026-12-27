/**
 * SecureSession — Wasla end-to-end encryption protocol (v2)
 *
 * Identity:   a peer's ID *is* its Ed25519 public key, so a peer is
 *             authenticated by signature, never by trusting the server.
 *
 * Handshake:  each side generates a fresh, memory-only X25519 key pair per
 *             session and signs it with its identity key. The transcript binds
 *             sender, recipient, ephemeral key, timestamp and nonce, so a relay
 *             cannot substitute keys, redirect handshakes or replay them.
 *
 * Keys:       HKDF-SHA256(X25519(ephA, ephB), transcript) gives two directional
 *             chain keys. Every message advances a symmetric HMAC ratchet, so
 *             each message has a unique key that is wiped after use. This gives
 *             forward secrecy inside a session, and ephemeral keys give forward
 *             secrecy across sessions.
 *
 * Messages:   XSalsa20-Poly1305 (nacl.secretbox). Out-of-order delivery is
 *             supported up to MAX_SKIP messages. Replays are rejected.
 *
 * Post-quantum (Dec 2026): to a contact whose Wasla said `pq`, the
 *             init also carries a fresh ML-KEM-768 key (`pq`) and the answer a ciphertext
 *             to it (`pqct`), both inside the signatures. The session keys then come from
 *             BOTH the X25519 and the ML-KEM secrets: a recording of the session opens
 *             later only if both fall. Without them the handshake is byte for byte the
 *             old one, so older phones are unchanged.
 */
import 'react-native-get-random-values';
import nacl from 'tweetnacl';
import { signDetached, verifyDetached } from './ed25519';
import { keyPair, sharedSecret } from './x25519';
import { hkdf } from '@noble/hashes/hkdf';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import {
  utf8Encode, utf8Decode, toB64, fromB64, concatBytes, isValidPeerId,
} from './encoding';

export const PROTOCOL_VERSION = 2;
export const HANDSHAKE_MAX_SKEW_MS = 5 * 60 * 1000;
export const MAX_SKIP = 1000;
const MAX_STORED_SKIPPED = 2000;
export const PQ_HS_PK_BYTES = 1184; // ML-KEM-768 public key
export const PQ_HS_CT_BYTES = 1088; // ML-KEM-768 ciphertext

export class SecureSessionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SecureSessionError';
    this.code = code;
  }
}

// ─── Handshake ───────────────────────────────────────────────────────────────

function transcript({ role, from, to, eph, ts, nonce, replyTo = '', mbx = '', pq = '', pqct = '' }) {
  // The post-quantum parts are added only when present: without them the text (and so the
  // signature) is exactly what older phones check.
  const extra = `${pq ? `|pq:${pq}` : ''}${pqct ? `|pqct:${pqct}` : ''}`;
  return utf8Encode(`wasla-kx-v${PROTOCOL_VERSION}|${role}|${from}|${to}|${eph}|${ts}|${nonce}|${replyTo}|${mbx}${extra}`);
}

/** A fresh ML-KEM-768 key pair for one handshake (memory only). */
export function generatePqEphemeral() {
  return ml_kem768.keygen();
}

/** Responder: a shared secret and its ciphertext for the initiator's ML-KEM key. */
export function pqEncapsulate(pqB64) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromB64(pqB64));
  return { pqct: toB64(cipherText), pqShared: sharedSecret };
}

/** Initiator: the same secret from the answer. */
export function pqDecapsulate(pqctB64, pqSecretKey) {
  return ml_kem768.decapsulate(fromB64(pqctB64), pqSecretKey);
}

export function generateEphemeral() {
  return keyPair();
}

/**
 * Build a signed handshake message.
 * role: 'init' | 'resp'. from/to are peer IDs (base64 Ed25519 public keys).
 * replyTo is the nonce of the init being answered (resp only).
 */
export function createHandshake({ role, from, signingSecretKey, to, ephPublicKey, replyTo, mailboxPublicKey, pqPublicKey, pqCipherText, now = Date.now() }) {
  const msg = {
    v: PROTOCOL_VERSION,
    role,
    eph: toB64(ephPublicKey),
    ts: now,
    nonce: toB64(nacl.randomBytes(16)),
  };
  if (role === 'resp') msg.replyTo = replyTo;
  if (mailboxPublicKey) msg.mbx = toB64(mailboxPublicKey);
  if (role === 'init' && pqPublicKey) msg.pq = toB64(pqPublicKey);
  if (role === 'resp' && pqCipherText) msg.pqct = pqCipherText;
  const sig = signDetached(
    transcript({ role, from, to, eph: msg.eph, ts: msg.ts, nonce: msg.nonce, replyTo: msg.replyTo, mbx: msg.mbx, pq: msg.pq, pqct: msg.pqct }),
    signingSecretKey,
  );
  msg.sig = toB64(sig);
  return msg;
}

/**
 * Verify a handshake that claims to come from `from` and is addressed to `to`.
 * Throws SecureSessionError on any problem. Returns the peer's ephemeral key.
 */
export function verifyHandshake(msg, { from, to, expectedRole, expectedReplyTo, now = Date.now() }) {
  if (!msg || typeof msg !== 'object') throw new SecureSessionError('BAD_FORMAT', 'Handshake missing');
  if (msg.v !== PROTOCOL_VERSION) throw new SecureSessionError('BAD_VERSION', 'Unsupported protocol version');
  if (msg.role !== expectedRole) throw new SecureSessionError('BAD_ROLE', 'Unexpected handshake role');
  if (!isValidPeerId(from) || !isValidPeerId(to)) throw new SecureSessionError('BAD_ID', 'Invalid peer ID');
  if (typeof msg.ts !== 'number' || Math.abs(now - msg.ts) > HANDSHAKE_MAX_SKEW_MS) {
    throw new SecureSessionError('STALE', 'Handshake timestamp outside allowed window');
  }
  if (expectedRole === 'resp' && msg.replyTo !== expectedReplyTo) {
    throw new SecureSessionError('BAD_REPLY', 'Handshake response does not match our request');
  }
  let eph;
  let sig;
  try {
    eph = fromB64(msg.eph);
    sig = fromB64(msg.sig);
  } catch {
    throw new SecureSessionError('BAD_FORMAT', 'Malformed handshake encoding');
  }
  if (eph.length !== nacl.box.publicKeyLength || sig.length !== nacl.sign.signatureLength) {
    throw new SecureSessionError('BAD_FORMAT', 'Malformed handshake keys');
  }
  if (msg.mbx !== undefined) {
    let mbx;
    try { mbx = fromB64(msg.mbx); } catch { mbx = null; }
    if (!mbx || mbx.length !== nacl.box.publicKeyLength) throw new SecureSessionError('BAD_FORMAT', 'Malformed mailbox key');
  }
  const pqLen = (b64, want) => { try { return fromB64(b64).length === want; } catch { return false; } };
  if (msg.pq !== undefined && (msg.role !== 'init' || typeof msg.pq !== 'string' || !pqLen(msg.pq, PQ_HS_PK_BYTES))) {
    throw new SecureSessionError('BAD_FORMAT', 'Malformed post-quantum key');
  }
  if (msg.pqct !== undefined && (msg.role !== 'resp' || typeof msg.pqct !== 'string' || !pqLen(msg.pqct, PQ_HS_CT_BYTES))) {
    throw new SecureSessionError('BAD_FORMAT', 'Malformed post-quantum ciphertext');
  }
  const ok = verifyDetached(
    transcript({ role: msg.role, from, to, eph: msg.eph, ts: msg.ts, nonce: msg.nonce, replyTo: msg.replyTo, mbx: msg.mbx, pq: msg.pq, pqct: msg.pqct }),
    sig,
    fromB64(from),
  );
  if (!ok) throw new SecureSessionError('BAD_SIGNATURE', 'Handshake signature invalid — possible interception');
  return eph;
}

// ─── Ratchet primitives ──────────────────────────────────────────────────────

const ONE = new Uint8Array([1]);
const TWO = new Uint8Array([2]);

function stepChain(chainKey) {
  return {
    messageKey: hmac(sha256, chainKey, ONE),
    nextChain: hmac(sha256, chainKey, TWO),
  };
}

function wipe(bytes) {
  if (bytes && typeof bytes.fill === 'function') bytes.fill(0);
}

// ─── Session ─────────────────────────────────────────────────────────────────

export class SecureSession {
  /**
   * role: 'initiator' | 'responder'
   * myEphSecret / myEphPublic: our ephemeral X25519 key pair
   * theirEphPublic: the peer's verified ephemeral key
   */
  constructor({ role, myEphSecret, myEphPublic, theirEphPublic, initiatorId, responderId, pqShared = null }) {
    const classical = sharedSecret(myEphSecret, theirEphPublic);
    if (classical.every((b) => b === 0)) throw new SecureSessionError('BAD_KEY', 'Degenerate shared secret');
    // Hybrid: both secrets go into the key derivation, under a label of its own.
    const shared = pqShared ? concatBytes(classical, pqShared) : classical;
    if (pqShared) wipe(classical);
    this.pq = Boolean(pqShared);

    const initEph = role === 'initiator' ? myEphPublic : theirEphPublic;
    const respEph = role === 'initiator' ? theirEphPublic : myEphPublic;
    const info = concatBytes(
      utf8Encode(`wasla-session-v${PROTOCOL_VERSION}${pqShared ? '-pq' : ''}|${initiatorId}|${responderId}|`),
      initEph,
      respEph,
    );
    // (Until 17 Dec 2026 a hybrid session took 64 more bytes for push "pair secrets", v2 pushes, which
    // were dropped: HKDF's first 96 bytes are the same either way, so sessions didn't change.)
    const okm = hkdf(sha256, shared, undefined, info, 96);
    wipe(shared);

    const i2r = okm.slice(0, 32);
    const r2i = okm.slice(32, 64);
    this.id = toB64(okm.slice(64, 80));
    wipe(okm);

    this.role = role;
    this.sendChain = role === 'initiator' ? i2r : r2i;
    this.recvChain = role === 'initiator' ? r2i : i2r;
    this.sendCounter = 0;
    this.recvCounter = 0;
    this.skipped = new Map(); // counter → message key
    this.createdAt = Date.now();
  }

  encrypt(payload) {
    const { messageKey, nextChain } = stepChain(this.sendChain);
    wipe(this.sendChain);
    this.sendChain = nextChain;
    const c = this.sendCounter++;

    const nonce = nacl.randomBytes(nacl.secretbox.nonceLength);
    const plaintext = utf8Encode(JSON.stringify({ c, sid: this.id, m: payload }));
    const ct = nacl.secretbox(plaintext, nonce, messageKey);
    wipe(messageKey);
    return { v: PROTOCOL_VERSION, sid: this.id, c, n: toB64(nonce), ct: toB64(ct) };
  }

  decrypt(envelope) {
    if (!envelope || envelope.v !== PROTOCOL_VERSION) {
      throw new SecureSessionError('BAD_VERSION', 'Unsupported envelope');
    }
    if (envelope.sid !== this.id) throw new SecureSessionError('STALE_SESSION', 'Envelope belongs to another session');
    const c = envelope.c;
    if (!Number.isInteger(c) || c < 0) throw new SecureSessionError('BAD_FORMAT', 'Invalid counter');

    let nonce;
    let ct;
    try {
      nonce = fromB64(envelope.n);
      ct = fromB64(envelope.ct);
    } catch {
      throw new SecureSessionError('BAD_FORMAT', 'Malformed envelope');
    }
    if (nonce.length !== nacl.secretbox.nonceLength) throw new SecureSessionError('BAD_FORMAT', 'Bad nonce');

    let messageKey;
    let newChain = null;
    let newCounter = this.recvCounter;
    const newSkipped = [];
    const fromSkipped = c < this.recvCounter;

    if (fromSkipped) {
      messageKey = this.skipped.get(c);
      if (!messageKey) throw new SecureSessionError('REPLAY', 'Duplicate or replayed message');
    } else {
      if (c - this.recvCounter > MAX_SKIP) throw new SecureSessionError('TOO_FAR', 'Too many skipped messages');
      let chain = this.recvChain;
      for (let i = this.recvCounter; i < c; i++) {
        const step = stepChain(chain);
        newSkipped.push([i, step.messageKey]);
        chain = step.nextChain;
      }
      const step = stepChain(chain);
      messageKey = step.messageKey;
      newChain = step.nextChain;
      newCounter = c + 1;
    }

    const plain = nacl.secretbox.open(ct, nonce, messageKey);
    if (!plain) {
      // Never commit ratchet state for a forged message.
      newSkipped.forEach(([, k]) => wipe(k));
      if (!fromSkipped) wipe(messageKey);
      throw new SecureSessionError('TAMPERED', 'Message authentication failed');
    }
    let parsed;
    try {
      parsed = JSON.parse(utf8Decode(plain));
    } catch {
      throw new SecureSessionError('BAD_FORMAT', 'Invalid plaintext');
    }
    if (parsed.c !== c || parsed.sid !== this.id) {
      throw new SecureSessionError('TAMPERED', 'Header does not match ciphertext');
    }

    // Commit state
    if (fromSkipped) {
      this.skipped.delete(c);
    } else {
      newSkipped.forEach(([i, k]) => this.skipped.set(i, k));
      wipe(this.recvChain);
      this.recvChain = newChain;
      this.recvCounter = newCounter;
      while (this.skipped.size > MAX_STORED_SKIPPED) {
        const oldest = this.skipped.keys().next().value;
        wipe(this.skipped.get(oldest));
        this.skipped.delete(oldest);
      }
    }
    wipe(messageKey);
    return parsed.m;
  }

  destroy() {
    wipe(this.sendChain);
    wipe(this.recvChain);
    this.skipped.forEach((k) => wipe(k));
    this.skipped.clear();
  }
}
