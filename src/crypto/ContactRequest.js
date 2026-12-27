/**
 * Contact requests travel through the relay, so they are signed. The relay
 * cannot forge a request "from" someone else, alter the display name, or flip
 * a rejection into an acceptance.
 *
 * The display name is also sealed to the recipient (version 2), so the relay
 * never sees it. A Wasla ID is an Ed25519 public key; it converts to the
 * X25519 key that nacl.box needs, so no earlier contact is required. The
 * signature covers the sealed text, not the name, so the relay can't test
 * guesses against it either. Names are padded to a fixed size to hide their
 * length.
 */
import nacl from 'tweetnacl';
import { verifyDetached } from './ed25519';
import { utf8Encode, utf8Decode, toB64, fromB64, isValidPeerId } from './encoding';

export const CONTACT_REQUEST_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_NAME = 100;
const MAX_INVITE = 64;
const MAX_SEALED = 1024;
// 2-byte length + up to 100 characters of UTF-8 (4 bytes each), padded.
const NAME_BOX = 448;
// The "about" line: 2-byte length + up to 139 characters (4 bytes each), padded.
const ABOUT_BOX = 640;
const MAX_ABOUT_CHARS = 139;

// ─── Ed25519 → X25519 (RFC 7748 birational map) ──────────────────────────────
// BigInt without literals or **, which Babel may rewrite for older engines.
const P = BigInt('0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed');
const ONE = BigInt(1);
const ZERO = BigInt(0);
const EIGHT = BigInt(8);

function mod(a) {
  const r = a % P;
  return r < ZERO ? r + P : r;
}

function powMod(base, exp) {
  let result = ONE;
  let b = mod(base);
  let e = exp;
  while (e > ZERO) {
    if (e & ONE) result = (result * b) % P;
    b = (b * b) % P;
    e >>= ONE;
  }
  return result;
}

function bytesToBigLE(bytes) {
  let n = ZERO;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << EIGHT) | BigInt(bytes[i]);
  return n;
}

function bigToBytesLE(n, length = 32) {
  const out = new Uint8Array(length);
  let v = n;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & BigInt(255));
    v >>= EIGHT;
  }
  return out;
}

/** X25519 public key for an Ed25519 public key (a Wasla ID). */
export function edPublicToX25519(edPublicKey) {
  if (!(edPublicKey instanceof Uint8Array) || edPublicKey.length !== 32) throw new Error('Bad Ed25519 key');
  const y = edPublicKey.slice();
  y[31] &= 0x7f; // drop the sign bit of x
  const yn = bytesToBigLE(y);
  if (yn >= P || mod(ONE - yn) === ZERO) throw new Error('Bad Ed25519 key');
  // u = (1 + y) / (1 - y) mod p
  const u = mod((ONE + yn) * powMod(ONE - yn, P - BigInt(2)));
  return bigToBytesLE(u);
}

/** X25519 secret key for an Ed25519 secret key (tweetnacl format: seed || public). */
export function edSecretToX25519(edSecretKey) {
  if (!(edSecretKey instanceof Uint8Array) || edSecretKey.length !== 64) throw new Error('Bad Ed25519 secret');
  const h = nacl.hash(edSecretKey.subarray(0, 32));
  const x = h.slice(0, 32);
  x[0] &= 248;
  x[31] &= 127;
  x[31] |= 64;
  return x;
}

// ─── Sealed names ────────────────────────────────────────────────────────────
function pad(name, boxSize = NAME_BOX) {
  const bytes = utf8Encode(name);
  const out = new Uint8Array(boxSize);
  out[0] = bytes.length >> 8;
  out[1] = bytes.length & 0xff;
  out.set(bytes.subarray(0, boxSize - 2), 2);
  return out;
}

function unpad(bytes, boxSize = NAME_BOX) {
  if (bytes.length !== boxSize) return null;
  const len = (bytes[0] << 8) | bytes[1];
  if (len > boxSize - 2) return null;
  return utf8Decode(bytes.subarray(2, 2 + len));
}

/** Seal a display name (or, with boxSize, another short text) so only `recipientId` can read it. */
export function sealName(name, recipientId, boxSize = NAME_BOX) {
  const eph = nacl.box.keyPair();
  const nonce = nacl.randomBytes(nacl.box.nonceLength);
  const box = nacl.box(pad(name, boxSize), nonce, edPublicToX25519(fromB64(recipientId)), eph.secretKey);
  const out = new Uint8Array(32 + nonce.length + box.length);
  out.set(eph.publicKey);
  out.set(nonce, 32);
  out.set(box, 32 + nonce.length);
  eph.secretKey.fill(0);
  return toB64(out);
}

/** Open a sealed name with our Ed25519 secret key. null if it isn't for us or was altered. */
export function openName(sealed, mySigningSecretKey, boxSize = NAME_BOX, max = MAX_NAME) {
  try {
    const raw = fromB64(sealed);
    if (raw.length < 32 + nacl.box.nonceLength + nacl.box.overheadLength) return null;
    const opened = nacl.box.open(
      raw.subarray(32 + nacl.box.nonceLength),
      raw.subarray(32, 32 + nacl.box.nonceLength),
      raw.subarray(0, 32),
      edSecretToX25519(mySigningSecretKey),
    );
    if (!opened) return null;
    const name = unpad(opened, boxSize);
    return name == null ? null : name.slice(0, max);
  } catch {
    return null;
  }
}

// ─── Signing ─────────────────────────────────────────────────────────────────
// An invite proof (from a "tap to add me" link) is covered by the signature,
// so the relay can't strip it or move it to another request.
// The sealed "about" line is covered too (only when there is one).
function payload(version, kind, from, to, nameField, ts, accepted, invite, about = null) {
  let text = `wasla-contact-v${version}|${kind}|${from}|${to}|${nameField}|${ts}|${accepted ? 1 : 0}`;
  if (invite) text = `${text}|invite:${invite}`;
  if (about) text = `${text}|about:${about}`;
  return utf8Encode(text);
}

export function signContactMessage({ kind, from, to, name = '', about = '', accepted = false, invite = null, signingSecretKey, now = Date.now() }) {
  const safeName = String(name).slice(0, MAX_NAME);
  const safeInvite = typeof invite === 'string' && invite && invite.length <= MAX_INVITE ? invite : null;
  const safeAbout = Array.from(typeof about === 'string' ? about : '').slice(0, MAX_ABOUT_CHARS).join('');
  const sealedName = sealName(safeName, to);
  const sealedAbout = safeAbout ? sealName(safeAbout, to, ABOUT_BOX) : null;
  const sig = nacl.sign.detached(payload(2, kind, from, to, sealedName, now, accepted, safeInvite, sealedAbout), signingSecretKey);
  return {
    v: 2, sealedName, ts: now, accepted: Boolean(accepted),
    ...(safeInvite ? { invite: safeInvite } : {}),
    ...(sealedAbout ? { sealedAbout } : {}),
    sig: toB64(sig),
  };
}

function basicChecks(from, to, data, now) {
  if (!data || typeof data !== 'object' || !isValidPeerId(from) || !isValidPeerId(to)) return false;
  if (typeof data.ts !== 'number' || Math.abs(now - data.ts) > CONTACT_REQUEST_MAX_AGE_MS) return false;
  if (data.invite != null && (typeof data.invite !== 'string' || !data.invite || data.invite.length > MAX_INVITE)) return false;
  if (data.sealedAbout != null && (typeof data.sealedAbout !== 'string' || !data.sealedAbout || data.sealedAbout.length > MAX_SEALED)) return false;
  return true;
}

function signatureOk(version, kind, from, to, nameField, data) {
  try {
    return verifyDetached(
      payload(version, kind, from, to, nameField, data.ts, data.accepted, data.invite || null, data.sealedAbout || null),
      fromB64(data.sig),
      fromB64(from),
    );
  } catch {
    return false;
  }
}

/** True if the message is genuinely from `from` to `to` (the name stays sealed). */
export function verifyContactMessage({ kind, from, to, data, now = Date.now() }) {
  if (!basicChecks(from, to, data, now) || data.v !== 2) return false;
  if (typeof data.sealedName !== 'string' || data.sealedName.length > MAX_SEALED) return false;
  return signatureOk(2, kind, from, to, data.sealedName, data);
}

/**
 * Verify and open a received request/response. Returns the data with `name`
 * filled in, or null if it is forged, altered, not for us, or too old.
 */
export function openContactMessage({ kind, from, to, data, mySigningSecretKey, now = Date.now() }) {
  if (!verifyContactMessage({ kind, from, to, data, now })) return null;
  const name = openName(data.sealedName, mySigningSecretKey);
  if (name == null) return null;
  // The about line is optional; one that doesn't open is simply left out.
  const about = data.sealedAbout ? openName(data.sealedAbout, mySigningSecretKey, ABOUT_BOX, MAX_ABOUT_CHARS) : '';
  const { sealedName: _sealed, sealedAbout: _sealedAbout, ...rest } = data;
  return { ...rest, name, about: about || '' };
}
