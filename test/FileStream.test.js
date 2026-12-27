/**
 * FileStream: files taken out of a payload, sent as encrypted numbered pieces,
 * and put back only when every piece is there, in place and unaltered.
 */
import { splitMedia, placeMedia, prepareFiles, parsePiece, validInfo, openFiles, CHUNK, BIG_FIELD_CHARS } from '../src/transport/FileStream';

const bytes = (n) => Uint8Array.from({ length: n }, (_, i) => (i * 31) % 256);
const uri = (mime, b) => `data:${mime};base64,${Buffer.from(b).toString('base64')}`;

function pieces(prepared) {
  const out = [];
  for (const frame of prepared.pieces()) {
    const p = parsePiece(frame);
    (out[p.p] || (out[p.p] = []))[p.seq] = p;
  }
  return out;
}

describe('FileStream', () => {
  const file = bytes(CHUNK * 2 + 123);
  const payload = { type: 'new-message', data: { id: 'm1', text: 'hi', file: uri('application/pdf', file), thumb: 'data:image/jpeg;base64,AAAA' } };

  test('only big data URIs leave the payload; small ones stay', () => {
    const { stripped, files } = splitMedia(payload);
    expect(files).toHaveLength(1);
    expect(files[0].path).toEqual(['data', 'file']);
    expect(files[0].prefix).toBe('data:application/pdf;base64,');
    expect(stripped.data.file).toBeNull();
    expect(stripped.data.thumb).toBe(payload.data.thumb);
    expect(payload.data.file).toMatch(/^data:/); // the original is untouched
    expect(splitMedia({ data: { text: 'x'.repeat(BIG_FIELD_CHARS + 10) } }).files).toHaveLength(0);
  });

  test('round trip: every piece, in order, gives the same data URI back', () => {
    const { stripped, files } = splitMedia(payload);
    const prepared = prepareFiles(0, files);
    expect(validInfo(prepared.info)).toBe(true);
    expect(prepared.info.parts[0].n).toBe(3);
    const out = openFiles(prepared.info, pieces(prepared));
    expect(out).toEqual([payload.data.file]);
    expect(placeMedia(stripped, prepared.info.parts[0].path, out[0])).toBe(true);
    expect(stripped).toEqual(payload);
  });

  test('a missing, swapped, altered or foreign piece opens nothing', () => {
    const { files } = splitMedia(payload);
    const prepared = prepareFiles(0, files);
    const good = pieces(prepared);

    const missing = [[good[0][0], good[0][1]]];
    expect(openFiles(prepared.info, missing)).toBeNull();

    const swapped = [[good[0][1], good[0][0], good[0][2]]];
    expect(openFiles(prepared.info, swapped)).toBeNull();

    const altered = [good[0].map((p) => ({ ...p, bytes: new Uint8Array(p.bytes) }))];
    altered[0][1].bytes[40] ^= 1;
    expect(openFiles(prepared.info, altered)).toBeNull();

    // The same file under another key (another item) doesn't open with this one.
    const other = pieces(prepareFiles(0, files));
    expect(openFiles(prepared.info, other)).toBeNull();

    // A wrong fingerprint in the head: refused even with good pieces.
    expect(openFiles({ ...prepared.info, parts: [{ ...prepared.info.parts[0], h: Buffer.alloc(32).toString('base64') }] }, good)).toBeNull();
  });

  test('a head that claims too much, or doesn\'t add up, is refused', () => {
    const { files } = splitMedia(payload);
    const { info } = prepareFiles(0, files);
    expect(validInfo({ ...info, parts: [{ ...info.parts[0], n: 99 }] })).toBe(false);
    expect(validInfo({ ...info, parts: [{ ...info.parts[0], size: 100 * 1024 * 1024, n: 1600 }] })).toBe(false);
    expect(validInfo({ ...info, parts: [{ ...info.parts[0], prefix: 'javascript:' }] })).toBe(false);
    expect(validInfo({ ...info, v: 1 })).toBe(false);
  });

  test('placeMedia only fills the empty slot it came from', () => {
    expect(placeMedia({ data: { file: 'x' } }, ['data', 'file'], 'y')).toBe(false);
    expect(placeMedia({ data: { file: null } }, ['__proto__', 'polluted'], 'y')).toBe(false);
    expect(placeMedia({ data: { file: null } }, ['data', 'other'], 'y')).toBe(false);
    expect(({}).polluted).toBeUndefined();
  });
});
