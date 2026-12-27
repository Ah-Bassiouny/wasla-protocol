import { encodeFrame, Reassembler, CHUNK_SIZE, MAX_INFLIGHT, REASSEMBLY_TIMEOUT_MS, REASSEMBLY_MAX_MS } from '../src/transport/ChunkCodec';

describe('ChunkCodec', () => {
  it('passes small frames through untouched', () => {
    expect(encodeFrame('hello')).toEqual(['hello']);
  });

  it('splits and reassembles large frames, in any order', () => {
    const big = 'x'.repeat(CHUNK_SIZE * 3 + 17);
    const parts = encodeFrame(big).map((p) => JSON.parse(p));
    expect(parts).toHaveLength(4);
    const r = new Reassembler();
    const shuffled = [parts[2], parts[0], parts[3], parts[1]];
    const results = shuffled.map((p) => r.push(p));
    expect(results.slice(0, 3)).toEqual([null, null, null]);
    expect(results[3]).toBe(big);
  });

  it('ignores duplicate chunks', () => {
    const parts = encodeFrame('y'.repeat(CHUNK_SIZE + 1)).map((p) => JSON.parse(p));
    const r = new Reassembler();
    expect(r.push(parts[0])).toBeNull();
    expect(r.push(parts[0])).toBeNull();
    expect(r.push(parts[1])).toBe('y'.repeat(CHUNK_SIZE + 1));
  });

  it('rejects malformed chunks', () => {
    const r = new Reassembler();
    expect(() => r.push({ id: 'a', i: 5, n: 2, d: 'x' })).toThrow();
    expect(() => r.push({ id: 'a', i: 0, n: 1, d: 'x' })).toThrow();
    expect(() => r.push({ id: 'a', i: 0, n: 2, d: 5 })).toThrow();
  });

  it('limits the number of in-flight frames (memory exhaustion defence)', () => {
    const r = new Reassembler();
    for (let k = 0; k < MAX_INFLIGHT; k++) r.push({ id: `f${k}`, i: 0, n: 2, d: 'x' });
    expect(() => r.push({ id: 'one-too-many', i: 0, n: 2, d: 'x' })).toThrow(/in-flight/);
  });

  it('expires stale partial frames', () => {
    let t = 0;
    const r = new Reassembler({ now: () => t });
    r.push({ id: 'old', i: 0, n: 2, d: 'x' });
    t = REASSEMBLY_TIMEOUT_MS + 1;
    r.push({ id: 'new', i: 0, n: 2, d: 'x' });
    expect(r.buffers.has('old')).toBe(false);
  });

  it('keeps a frame that is still arriving, however long it takes (a big file on a slow link)', () => {
    let t = 0;
    const r = new Reassembler({ now: () => t });
    const n = 6;
    let full = null;
    for (let i = 0; i < n; i++) {
      t += REASSEMBLY_TIMEOUT_MS - 1000; // each piece comes just inside the idle limit
      full = r.push({ id: 'slow', i, n, d: String(i) });
    }
    expect(full).toBe('012345');
  });

  it('gives up a frame held longer than the hard limit', () => {
    let t = 0;
    const r = new Reassembler({ now: () => t });
    r.push({ id: 'drip', i: 0, n: 1000, d: 'x' });
    let i = 1;
    while (t <= REASSEMBLY_MAX_MS) { t += 60_000; r.push({ id: 'drip', i: i++, n: 1000, d: 'x' }); }
    // The piece that crossed the limit dropped the old buffer and started a new one.
    expect(r.buffers.get('drip').received).toBe(1);
  });
});
