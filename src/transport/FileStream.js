/**
 * FileStream — the files inside an item fetched on arrival (MediaPipe,
 * protocol 2), sent as raw encrypted pieces instead of text.
 *
 * Protocol 1 sealed the whole message, photo / voice note / document included,
 * as one signed push envelope: the file was base64 inside JSON, encrypted, and
 * base64 again (≈ 1.8 × its size on the wire), and the Ed25519 signature
 * hashed all of it twice in JavaScript. A 10 MB document often couldn't finish
 * in time, or the phone ran out of memory.
 *
 * Protocol 2 keeps the same guarantees with far less work:
 *   - The message without its files, plus for each file its type prefix,
 *     size and SHA-256, and one fresh random 32-byte key for the item, is sealed and signed
 *     exactly as before (the "head": small). So the sender's signature covers
 *     every file's fingerprint, and only the recipient can read the key.
 *   - Each file goes as numbered binary pieces of CHUNK bytes, each sealed with
 *     ChaCha20-Poly1305 under that key. The piece's header (item, part, number,
 *     "last") is its nonce and its associated data: a piece can't be moved,
 *     repeated, swapped between files, or the file cut short without failing.
 *   - The joined file must match the signed SHA-256, or nothing is kept.
 * One key per item; the part, number and "last" flag in the nonce keep every
 * piece's nonce distinct, so no nonce repeats under the key.
 *
 * Wire format of a piece (binary data-channel message):
 *   [0x57 'W'][2][item k][part p][seq: uint32 big-endian][flags: 1 = last] ‖ ciphertext‖tag
 *
 * Where the work is done: hashing and encrypting megabytes in JavaScript
 * froze the app for many seconds on a phone (Hermes has no JIT), long enough
 * for the relay connection to drop and the fetch to time out. On builds with
 * the native module (modules/wasla-crypto: streamSeal / streamOpen) the hash
 * and the pieces are made off the JavaScript thread, in exactly this format
 * (prepareFilesFast / openFilesFast); the JavaScript code below stays as the
 * reference, the fallback (older Android, tests) and the check on the first
 * piece the native side makes.
 */
import nacl from 'tweetnacl';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { sha256 } from '@noble/hashes/sha256';
import { toB64, fromB64, constantTimeEqual } from '../crypto/encoding';

export const STREAM_VERSION = 2;
export const CHUNK = 64 * 1024; // plaintext bytes per piece
export const HEAD_BYTES = 9;
export const BIG_FIELD_CHARS = 32 * 1024; // smaller data URIs stay inside the head
export const MAX_PARTS = 4;
// All files of one item, decoded: a little over the largest any message may hold
// (a 10 MB document or video); bigger ones are refused later anyway, so never held.
export const MAX_ITEM_BYTES = 12 * 1024 * 1024;
export const MAX_PIECE_BYTES = HEAD_BYTES + CHUNK + 16;
const MAGIC = 0x57;
const DATA_URI = /^(data:[a-z0-9.+-]+\/[a-z0-9.+-]+(?:;[a-z0-9=.+-]+)*;base64,)/i;
const B64_BODY = /^[A-Za-z0-9+/]*={0,2}$/;
const B64_PLAIN = /^[A-Za-z0-9+/]*$/;
// Base64 that needs no decoding to be trusted as such: all of it up to 256 KB, else its
// first and last 16 KB (no regular expression over megabytes on Hermes; plan 3.5). A file
// is our own here, and the native side decodes it strictly anyway.
function plainBase64(b64) {
  if (b64.length % 4 !== 0) return false;
  if (b64.length <= 256 * 1024) return B64_BODY.test(b64);
  return B64_PLAIN.test(b64.slice(0, 16384)) && B64_BODY.test(b64.slice(-16384));
}

let native = null;
try {
  native = require('expo-modules-core').requireOptionalNativeModule('WaslaCrypto');
} catch {
  native = null;
}
// Android before 9 has no ChaCha20-Poly1305 at all: JavaScript at once, without a native
// exception (and a fallback report) for every file.
let oldAndroid = false;
try {
  const { Platform } = require('react-native');
  oldAndroid = Platform?.OS === 'android' && Number(Platform.Version) < 28;
} catch {
  oldAndroid = false;
}
const fast = () => (!oldAndroid && native && typeof native.streamSeal === 'function' && typeof native.streamOpen === 'function' ? native : null);
/** True when this build hashes and encrypts files natively. */
export function fastAvailable() { return Boolean(fast()); }
/** For the one start-up log line: 'native', 'old-android' (never tried there) or 'js' (no module in this build). */
export function fileCipherMode() { return fast() ? 'native' : (oldAndroid ? 'old-android' : 'js'); }
/**
 * Told once per run and kind when this build has the native cipher but fell back
 * to JavaScript: a failure
 * would otherwise only show as a slow phone. (kind, reason) — no content.
 */
let reportFallback = () => {};
const reported = new Set();
export function setFallbackReporter(fn) { reportFallback = typeof fn === 'function' ? fn : () => {}; reported.clear(); }
function fellBack(kind, error) {
  if (reported.has(kind)) return;
  reported.add(kind);
  const reason = String(error?.message || error || 'unknown').slice(0, 80);
  console.warn('[wasla] file cipher fell back to JavaScript (' + kind + '): ' + reason); // no content
  try { reportFallback(kind, reason); } catch { /* never in the way */ }
}

/** Test hook: stand in for the native module (null = JavaScript only). */
export function _setNativeForTests(module) { native = module; }

const PREFIX_ONLY = /^data:[a-z0-9.+-]+\/[a-z0-9.+-]+(?:;[a-z0-9=.+-]+)*;base64,$/i;

function header(k, p, seq, last) {
  const h = new Uint8Array(HEAD_BYTES);
  h[0] = MAGIC;
  h[1] = STREAM_VERSION;
  h[2] = k;
  h[3] = p;
  h[4] = (seq >>> 24) & 255;
  h[5] = (seq >>> 16) & 255;
  h[6] = (seq >>> 8) & 255;
  h[7] = seq & 255;
  h[8] = last ? 1 : 0;
  return h;
}

/** The 12-byte nonce for a piece: its header after the magic and version. */
function nonceFor(h) {
  const n = new Uint8Array(12);
  n.set(h.subarray(2, HEAD_BYTES), 0);
  return n;
}

/**
 * Take the big data URIs out of a payload. Returns { stripped, files } where
 * files = [{ path, prefix, bytes }] and stripped is a copy without them.
 * Only plain objects are walked, a few levels deep (data.file, data.image,
 * data.audio, msg.media, …).
 */
export function splitMedia(payload) {
  const files = [];
  const walk = (value, path, depth) => {
    if (files.length >= MAX_PARTS) return value;
    if (typeof value === 'string') {
      if (value.length < BIG_FIELD_CHARS) return value;
      const m = DATA_URI.exec(value.slice(0, 200));
      if (!m) return value;
      // The file stays base64 until someone needs its bytes: the native side takes it as it is.
      const b64 = value.slice(m[1].length);
      let decoded = null;
      if (!plainBase64(b64)) {
        try { decoded = fromB64(b64); } catch { return value; }
      }
      const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
      files.push({
        path,
        prefix: m[1],
        b64,
        size: decoded ? decoded.length : (b64.length / 4) * 3 - pad,
        get bytes() { if (!decoded) decoded = fromB64(b64); return decoded; },
      });
      return null;
    }
    if (!value || typeof value !== 'object' || Array.isArray(value) || depth > 3) return value;
    const out = {};
    for (const [key, v] of Object.entries(value)) out[key] = walk(v, [...path, key], depth + 1);
    return out;
  };
  const stripped = walk(payload, [], 0);
  return { stripped, files };
}

/** Put a file back where splitMedia found it. False for a path that isn't there. */
export function placeMedia(payload, path, value) {
  if (!Array.isArray(path) || !path.length || path.length > 5) return false;
  let node = payload;
  for (let i = 0; i < path.length - 1; i++) {
    const key = path[i];
    if (typeof key !== 'string' || key === '__proto__' || !node || typeof node !== 'object' || !Object.prototype.hasOwnProperty.call(node, key)) return false;
    node = node[key];
  }
  const last = path[path.length - 1];
  if (typeof last !== 'string' || last === '__proto__' || !node || typeof node !== 'object' || !Object.prototype.hasOwnProperty.call(node, last) || node[last] !== null) return false;
  node[last] = value;
  return true;
}

/**
 * Sender: the head's file list (goes inside the sealed, signed head) and a
 * function giving each encrypted piece in order. One fresh key per item.
 */
export function prepareFiles(k, files, random = (n) => nacl.randomBytes(n)) {
  const key = random(32);
  const parts = files.map((f) => ({
    path: f.path,
    prefix: f.prefix,
    size: f.bytes.length,
    n: Math.max(1, Math.ceil(f.bytes.length / CHUNK)),
    h: toB64(sha256(f.bytes)),
  }));
  function* pieces() {
    for (let p = 0; p < files.length; p++) {
      const { bytes } = files[p];
      const n = parts[p].n;
      for (let seq = 0; seq < n; seq++) {
        const h = header(k, p, seq, seq === n - 1);
        const ct = chacha20poly1305(key, nonceFor(h), h).encrypt(bytes.subarray(seq * CHUNK, (seq + 1) * CHUNK));
        const frame = new Uint8Array(HEAD_BYTES + ct.length);
        frame.set(h, 0);
        frame.set(ct, HEAD_BYTES);
        yield frame;
      }
    }
  }
  // The same pieces as base64, for storing instead of sending (see MediaOutbox).
  function* frames64() {
    for (const frame of pieces()) yield toB64(frame);
  }
  return { info: { v: STREAM_VERSION, key: toB64(key), parts }, pieces, frames64, wipe: () => key.fill(0) };
}

/**
 * prepareFiles with the hash and the pieces made natively when this build can.
 * The first piece is opened here in JavaScript and compared with the file: if
 * the native side ever disagreed with this format, the JavaScript way is used.
 */
export async function prepareFilesFast(k, files, random = (n) => nacl.randomBytes(n)) {
  const mod = fast();
  if (!mod) return prepareFiles(k, files, random);
  const key = random(32);
  try {
    const keyB64 = toB64(key);
    const sealed = [];
    for (let p = 0; p < files.length; p++) {
      const f = files[p];
      const size = typeof f.size === 'number' ? f.size : f.bytes.length;
      const out = await mod.streamSeal(keyB64, k, p, typeof f.b64 === 'string' ? f.b64 : toB64(f.bytes));
      const n = Math.max(1, Math.ceil(size / CHUNK));
      if (!out || typeof out.h !== 'string' || out.size !== size || !Array.isArray(out.pieces) || out.pieces.length !== n) throw new Error('native');
      sealed.push({ h: out.h, size, n, pieces: out.pieces });
    }
    // The check: piece 0 of file 0, opened by the JavaScript code, is the file's beginning.
    const first = fromB64(sealed[0].pieces[0]);
    const want = header(k, 0, 0, sealed[0].n === 1);
    if (!constantTimeEqual(first.subarray(0, HEAD_BYTES), want)) throw new Error('native');
    const plain = chacha20poly1305(key, nonceFor(want), want).decrypt(first.subarray(HEAD_BYTES));
    const f0 = files[0];
    const begin = typeof f0.b64 === 'string' ? fromB64(f0.b64.slice(0, 4 * Math.ceil(plain.length / 3))) : f0.bytes;
    if (plain.length !== Math.min(CHUNK, sealed[0].size) || !constantTimeEqual(plain, begin.subarray(0, plain.length))) throw new Error('native');
    const parts = files.map((f, p) => ({ path: f.path, prefix: f.prefix, size: sealed[p].size, n: sealed[p].n, h: sealed[p].h }));
    function* pieces() {
      for (let p = 0; p < sealed.length; p++) {
        for (let seq = 0; seq < sealed[p].n; seq++) yield fromB64(sealed[p].pieces[seq]);
      }
    }
    function* frames64() {
      for (let p = 0; p < sealed.length; p++) {
        for (let seq = 0; seq < sealed[p].n; seq++) yield sealed[p].pieces[seq];
      }
    }
    return { info: { v: STREAM_VERSION, key: keyB64, parts }, pieces, frames64, wipe: () => key.fill(0) };
  } catch (error) {
    fellBack('seal', error);
    return prepareFiles(k, files, () => key);
  }
}

/**
 * Receiver, as a piece arrives: on builds that open files natively keep it as
 * base64 (made now, a piece at a time, not megabytes at the end).
 */
export function packPiece(piece) {
  if (!fast() || !piece?.bytes) return piece;
  return { k: piece.k, p: piece.p, seq: piece.seq, last: piece.last, b64: toB64(piece.bytes), bytes: null };
}

/** openFiles with the pieces opened and the file hashed natively when this build can. */
export async function openFilesFast(info, pieces) {
  const mod = fast();
  if (!mod) return openFiles(info, pieces);
  try {
    const out = [];
    for (let p = 0; p < info.parts.length; p++) {
      const part = info.parts[p];
      const list = pieces[p] || [];
      const b64s = [];
      for (let seq = 0; seq < part.n; seq++) {
        const piece = list[seq];
        if (!piece || piece.p !== p || piece.seq !== seq || piece.last !== (seq === part.n - 1)) return null;
        b64s.push(typeof piece.b64 === 'string' ? piece.b64 : toB64(piece.bytes));
      }
      const file = await mod.streamOpen(info.key, p, part.size, part.h, b64s);
      if (typeof file !== 'string') throw new Error('native');
      out.push(part.prefix + file);
    }
    return out;
  } catch (error) {
    // Refused natively (altered, or a phone without the cipher): the JavaScript code decides.
    const opened = await openFiles(info, pieces);
    // Only when JavaScript opened what the native side refused is it the native side's fault.
    if (opened) fellBack('open', error);
    return opened;
  }
}

/**
 * A piece kept as base64, its header read from its first 12 characters only (the
 * 9-byte header). On builds that open files natively the rest is never decoded in
 * JavaScript: the native side decodes, opens and checks it (performance plan 3.6).
 */
export function parseFrameHead(frame) {
  if (typeof frame !== 'string' || frame.length < 12 || frame.length % 4 !== 0) return null;
  const pad = frame.endsWith('==') ? 2 : frame.endsWith('=') ? 1 : 0;
  const size = (frame.length / 4) * 3 - pad;
  let head;
  try { head = fromB64(frame.slice(0, 12)); } catch { return null; }
  if (size <= HEAD_BYTES + 16 || size > MAX_PIECE_BYTES || head[0] !== MAGIC || head[1] !== STREAM_VERSION) return null;
  const seq = ((head[4] << 24) >>> 0) + (head[5] << 16) + (head[6] << 8) + head[7];
  return { k: head[2], p: head[3], seq, last: head[8] === 1 };
}

/** Read a piece's header, or null if it isn't one. */
export function parsePiece(data) {
  let bytes = null;
  if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
  else if (ArrayBuffer.isView(data)) bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (!bytes || bytes.length <= HEAD_BYTES + 16 || bytes.length > MAX_PIECE_BYTES || bytes[0] !== MAGIC || bytes[1] !== STREAM_VERSION) return null;
  const seq = ((bytes[4] << 24) >>> 0) + (bytes[5] << 16) + (bytes[6] << 8) + bytes[7];
  return { k: bytes[2], p: bytes[3], seq, last: bytes[8] === 1, bytes };
}

/** A path from a head is only ever a few plain keys. */
export const safePath = (path) => Array.isArray(path) && path.length > 0 && path.length <= 5 && path.every((k) => typeof k === 'string' && k.length < 40);

/** Is the head's file list well formed? (Checked before any piece is kept.) */
export function validInfo(info) {
  if (!info || info.v !== STREAM_VERSION || typeof info.key !== 'string' || !Array.isArray(info.parts)) return false;
  if (!info.parts.length || info.parts.length > MAX_PARTS) return false;
  let total = 0;
  for (const part of info.parts) {
    if (!part || !Array.isArray(part.path) || typeof part.prefix !== 'string' || part.prefix.length > 120 || !PREFIX_ONLY.test(part.prefix) || typeof part.h !== 'string') return false;
    if (!Number.isInteger(part.size) || part.size < 0 || !Number.isInteger(part.n) || part.n !== Math.max(1, Math.ceil(part.size / CHUNK))) return false;
    total += part.size;
  }
  return total <= MAX_ITEM_BYTES;
}

/**
 * Receiver: open the pieces of one item and give back each file as a data
 * URI, in part order, or null if anything is missing, out of place, altered
 * or doesn't match the signed fingerprint. pieces[p][seq] = parsed piece.
 */
export function openFiles(info, pieces) {
  let key;
  try { key = fromB64(info.key); } catch { return null; }
  if (key.length !== 32) return null;
  try {
    const out = [];
    for (let p = 0; p < info.parts.length; p++) {
      const part = info.parts[p];
      const list = pieces[p] || [];
      const file = new Uint8Array(part.size);
      let offset = 0;
      for (let seq = 0; seq < part.n; seq++) {
        const piece = list[seq];
        // Its own header must say this place: the header is the nonce, so a moved piece would still open.
        if (!piece || piece.p !== p || piece.seq !== seq || piece.last !== (seq === part.n - 1)) return null;
        const raw = piece.bytes || fromB64(piece.b64);
        const h = raw.subarray(0, HEAD_BYTES);
        const plain = chacha20poly1305(key, nonceFor(h), h).decrypt(raw.subarray(HEAD_BYTES));
        if (offset + plain.length > part.size) return null;
        file.set(plain, offset);
        offset += plain.length;
      }
      if (offset !== part.size) return null;
      if (!constantTimeEqual(sha256(file), fromB64(part.h))) return null;
      out.push(part.prefix + toB64(file));
    }
    return out;
  } catch {
    return null; // a piece that doesn't open: altered, or under another key
  } finally {
    key.fill(0);
  }
}

/**
 * Receiver, from storage: an opened head's payload (still carrying its `wf2`
 * file list) and the item's pieces as base64, as the iPhone notification
 * extension leaves them for Wasla (it fetched them while Wasla was closed).
 * Gives back the payload with its files in place, or null if anything is
 * missing, extra, out of place, altered or doesn't match the signed
 * fingerprints. Nothing the extension did is trusted: all of it is opened and
 * checked again here.
 */
export async function openStreamed(payload, frames) {
  if (!payload || typeof payload !== 'object' || !Array.isArray(frames)) return null;
  const info = payload.wf2;
  if (!validInfo(info) || !info.parts.every((part) => safePath(part.path))) return null;
  if (frames.length !== info.parts.reduce((n, part) => n + part.n, 0)) return null;
  const pieces = [];
  let k = null;
  for (const frame of frames) {
    if (typeof frame !== 'string') return null;
    let piece;
    if (fast()) {
      piece = parseFrameHead(frame);
    } else {
      let bytes;
      try { bytes = fromB64(frame); } catch { return null; }
      piece = parsePiece(bytes);
    }
    if (!piece || piece.p >= info.parts.length || piece.seq >= info.parts[piece.p].n) return null;
    // One item's pieces only.
    if (k === null) k = piece.k; else if (piece.k !== k) return null;
    const list = pieces[piece.p] || (pieces[piece.p] = []);
    if (list[piece.seq]) return null;
    list[piece.seq] = fast() ? { k: piece.k, p: piece.p, seq: piece.seq, last: piece.last, b64: frame, bytes: null } : piece;
  }
  const uris = await openFilesFast(info, pieces);
  if (!uris) return null;
  delete payload.wf2;
  for (let p = 0; p < uris.length; p++) {
    if (!placeMedia(payload, info.parts[p].path, uris[p])) return null;
  }
  return payload;
}
