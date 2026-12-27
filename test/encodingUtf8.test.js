/**
 * utf8Encode / utf8Decode were rewritten for speed: they must give exactly
 * the bytes and text the old ones did (signatures and older phones depend on
 * it), malformed input and lone surrogates included.
 */
import nacl from 'tweetnacl';
import { utf8Encode, utf8Decode, toB64, fromB64, isValidPeerId } from '../src/crypto/encoding';

describe('Wasla IDs', () => {
  test('only the canonical spelling of a key is an ID (no aliases of one person)', () => {
    for (let i = 0; i < 20; i++) {
      const id = toB64(nacl.sign.keyPair().publicKey);
      expect(isValidPeerId(id)).toBe(true);
      // The last character before '=' carries two spare bits: flipping them decodes to the same key.
      const B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      const last = B.indexOf(id[42]);
      for (let spare = 1; spare < 4; spare++) {
        const alias = `${id.slice(0, 42)}${B[(last & ~3) | spare]}=`;
        expect(Array.from(fromB64(alias))).toEqual(Array.from(fromB64(id)));
        expect(isValidPeerId(alias)).toBe(false);
      }
    }
  });
});

describe('base64 is unchanged', () => {
  test('every length and byte value gives the standard text, and reads back', () => {
    let seed = 3;
    const rand = () => { seed = (seed * 1103515245 + 12345) >>> 0; return (seed >>> 16) & 255; };
    for (const len of [0, 1, 2, 3, 4, 5, 63, 64, 65, 66, 12287, 12288, 12289, 40000, 100001]) {
      const bytes = Uint8Array.from({ length: len }, rand);
      expect(toB64(bytes)).toBe(Buffer.from(bytes).toString('base64'));
      expect(Array.from(fromB64(toB64(bytes)))).toEqual(Array.from(bytes));
    }
    // A view into a bigger buffer encodes only its own bytes.
    const big = Uint8Array.from({ length: 300 }, rand);
    expect(toB64(big.subarray(7, 207))).toBe(Buffer.from(big.subarray(7, 207)).toString('base64'));
  });
});

// The previous implementations, kept here as the reference.
function oldEncode(str) {
  const s = String(str);
  const out = [];
  for (let i = 0; i < s.length; i++) {
    let code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < s.length) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) { code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00); i++; }
    }
    if (code < 0x80) out.push(code);
    else if (code < 0x800) out.push(0xc0 | (code >> 6), 0x80 | (code & 63));
    else if (code < 0x10000) out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
    else out.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 63), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
  }
  return new Uint8Array(out);
}
function oldDecode(bytes) {
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i++];
    let code;
    if (b < 0x80) code = b;
    else if (b >= 0xc0 && b < 0xe0) code = ((b & 31) << 6) | (bytes[i++] & 63);
    else if (b >= 0xe0 && b < 0xf0) code = ((b & 15) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63);
    else code = ((b & 7) << 18) | ((bytes[i++] & 63) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63);
    if (code > 0xffff) { code -= 0x10000; out += String.fromCharCode(0xd800 + (code >> 10), 0xdc00 + (code & 1023)); } else out += String.fromCharCode(code);
  }
  return out;
}

const samples = [
  '', 'hello', 'مرحبا بك في وصلة', 'mixed عربي and English 123', '😀👍🏽 family 👨‍👩‍👧',
  `data:image/jpeg;base64,${'A'.repeat(20000)}`, // long ASCII, more than one decode run
  'é'.repeat(9000), // long non-ASCII
  'lone \uD800 high', 'lone \uDC00 low', 'end high \uD83D', '￿\u0000\u007F\u0080߿ࠀ',
];

describe('utf8 encoding is unchanged', () => {
  test.each(samples.map((s, i) => [i, s]))('sample %i encodes and decodes exactly as before', (_i, s) => {
    const bytes = utf8Encode(s);
    expect(Array.from(bytes)).toEqual(Array.from(oldEncode(s)));
    expect(utf8Decode(bytes)).toBe(oldDecode(bytes));
  });

  test('random and malformed bytes decode exactly as before', () => {
    let seed = 7;
    const rand = () => { seed = (seed * 1103515245 + 12345) >>> 0; return seed & 255; };
    for (let round = 0; round < 50; round++) {
      const bytes = Uint8Array.from({ length: 1 + (round * 337) % 20000 }, rand);
      expect(utf8Decode(bytes)).toBe(oldDecode(bytes));
    }
  });
});
