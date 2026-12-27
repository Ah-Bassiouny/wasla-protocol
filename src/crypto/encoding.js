/**
 * Byte/string helpers that work identically on Hermes, JSC and Node.
 * Hermes historically lacks TextDecoder, so UTF-8 is implemented by hand.
 */
import { encode as b64encodeBuf, decode as b64decodeBuf } from 'base64-arraybuffer';

/**
 * The code point at s[i] (a surrogate pair joined; a lone surrogate kept as it
 * is, as it always was) and how many UTF-16 units it took.
 */
function codeAt(s, i) {
  const code = s.charCodeAt(i);
  if (code >= 0xd800 && code <= 0xdbff && i + 1 < s.length) {
    const next = s.charCodeAt(i + 1);
    if (next >= 0xdc00 && next <= 0xdfff) return [0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00), 2];
  }
  return [code, 1];
}

/**
 * Text to UTF-8 bytes. Large messages (a photo or document is base64 inside
 * JSON) are almost all ASCII: those are copied straight into a Uint8Array of
 * the right size. Others are measured first, then written: never a growing
 * JS array, which on Hermes held 8 bytes per byte (≈ 100 MB for 13 MB of text).
 * The bytes are exactly the same as before.
 */
export function utf8Encode(str) {
  const s = String(str);
  const n = s.length;
  let i = 0;
  while (i < n && s.charCodeAt(i) < 0x80) i++;
  if (i === n) {
    const out = new Uint8Array(n);
    for (let k = 0; k < n; k++) out[k] = s.charCodeAt(k);
    return out;
  }
  let size = i;
  for (let k = i; k < n;) {
    const [code, units] = codeAt(s, k);
    size += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
    k += units;
  }
  const out = new Uint8Array(size);
  for (let k = 0; k < i; k++) out[k] = s.charCodeAt(k);
  let at = i;
  for (let k = i; k < n;) {
    const [code, units] = codeAt(s, k);
    k += units;
    if (code < 0x80) out[at++] = code;
    else if (code < 0x800) { out[at++] = 0xc0 | (code >> 6); out[at++] = 0x80 | (code & 63); }
    else if (code < 0x10000) { out[at++] = 0xe0 | (code >> 12); out[at++] = 0x80 | ((code >> 6) & 63); out[at++] = 0x80 | (code & 63); }
    else { out[at++] = 0xf0 | (code >> 18); out[at++] = 0x80 | ((code >> 12) & 63); out[at++] = 0x80 | ((code >> 6) & 63); out[at++] = 0x80 | (code & 63); }
  }
  return out;
}

const DECODE_RUN = 8192; // UTF-16 units turned into a string at a time

/**
 * UTF-8 bytes to text, a run of DECODE_RUN units at a time instead of one
 * character at a time (13 M string appends for a 10 MB document). Same text
 * as before, byte for byte, malformed input included.
 */
export function utf8Decode(bytes) {
  const parts = [];
  const units = new Uint16Array(DECODE_RUN + 2);
  let len = 0;
  let i = 0;
  const n = bytes.length;
  while (i < n) {
    const b = bytes[i++];
    let code;
    if (b < 0x80) code = b;
    else if (b >= 0xc0 && b < 0xe0) code = ((b & 31) << 6) | (bytes[i++] & 63);
    else if (b >= 0xe0 && b < 0xf0) code = ((b & 15) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63);
    else code = ((b & 7) << 18) | ((bytes[i++] & 63) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63);
    if (code > 0xffff) {
      code -= 0x10000;
      units[len++] = 0xd800 + (code >> 10);
      units[len++] = 0xdc00 + (code & 1023);
    } else {
      units[len++] = code;
    }
    if (len >= DECODE_RUN) {
      parts.push(String.fromCharCode.apply(null, units.subarray(0, len)));
      len = 0;
    }
  }
  if (len) parts.push(String.fromCharCode.apply(null, units.subarray(0, len)));
  return parts.join('');
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_CODES = Uint8Array.from(B64, (ch) => ch.charCodeAt(0));
const B64_BLOCK = 3 * 4096; // bytes turned into text at a time

/**
 * Standard base64 with padding, the same text base64-arraybuffer gave. That
 * library added the output a few characters at a time (seconds for a 10 MB
 * file on a phone); this writes blocks of character codes and joins them.
 */
export function toB64(bytes) {
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (src.length < 64) {
    const whole = src.byteOffset === 0 && src.byteLength === src.buffer.byteLength;
    return b64encodeBuf(whole ? src.buffer : src.buffer.slice(src.byteOffset, src.byteOffset + src.byteLength));
  }
  const parts = [];
  const codes = new Uint8Array((B64_BLOCK / 3) * 4);
  const full = src.length - (src.length % 3);
  for (let start = 0; start < full; start += B64_BLOCK) {
    const end = Math.min(full, start + B64_BLOCK);
    let at = 0;
    for (let i = start; i < end; i += 3) {
      const n = (src[i] << 16) | (src[i + 1] << 8) | src[i + 2];
      codes[at++] = B64_CODES[n >> 18];
      codes[at++] = B64_CODES[(n >> 12) & 63];
      codes[at++] = B64_CODES[(n >> 6) & 63];
      codes[at++] = B64_CODES[n & 63];
    }
    parts.push(String.fromCharCode.apply(null, codes.subarray(0, at)));
  }
  const rest = src.length - full;
  if (rest === 1) {
    const n = src[full] << 16;
    parts.push(`${B64[n >> 18]}${B64[(n >> 12) & 63]}==`);
  } else if (rest === 2) {
    const n = (src[full] << 16) | (src[full + 1] << 8);
    parts.push(`${B64[n >> 18]}${B64[(n >> 12) & 63]}${B64[(n >> 6) & 63]}=`);
  }
  return parts.join('');
}

export function fromB64(str) {
  if (typeof str !== 'string') throw new Error('Expected base64 string');
  return new Uint8Array(b64decodeBuf(str));
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Ed25519 public keys are 32 bytes → 44 base64 chars ending in '='. Only the
 * one spelling base64 gives for those bytes: the last character carries two
 * spare bits, so four different IDs would decode to the same key, and one
 * person could appear as up to four contacts (or slip past a block). Every
 * Wasla ID is made by encoding the key, so real IDs are always this spelling.
 */
export function isValidPeerId(id) {
  if (typeof id !== 'string' || id.length !== 44) return false;
  if (!/^[A-Za-z0-9+/]{43}=$/.test(id)) return false;
  try {
    const bytes = fromB64(id);
    return bytes.length === 32 && toB64(bytes) === id;
  } catch {
    return false;
  }
}
