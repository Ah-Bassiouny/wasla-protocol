/**
 * ChunkCodec — splits large frames for WebRTC data channels.
 *
 * Many WebRTC stacks drop messages above ~64 KB, so frames larger than
 * CHUNK_SIZE are split into pieces and rebuilt on the other side. The
 * reassembler enforces hard limits so a hostile peer cannot exhaust memory.
 */

export const CHUNK_SIZE = 16 * 1024;
// One frame: a 10 MB document, base64 and encrypted, fits (≈ 18.7 MB).
export const MAX_FRAME_BYTES = 20 * 1024 * 1024;
export const MAX_INFLIGHT = 16;
// All frames being rebuilt at once, together.
export const MAX_BUFFERED_BYTES = 2 * MAX_FRAME_BYTES;
// A frame is given up when nothing of it arrived for this long. It used to be
// 3 minutes from its FIRST piece: a large file on a slow link was dropped while
// still arriving, its later pieces could never complete, and the sender sent
// it all again, for ever.
export const REASSEMBLY_TIMEOUT_MS = 180_000;
// However slowly it comes, a frame may not be held longer than this.
export const REASSEMBLY_MAX_MS = 20 * 60_000;

let counter = 0;
function nextId() {
  counter = (counter + 1) % Number.MAX_SAFE_INTEGER;
  return `${Date.now().toString(36)}-${counter.toString(36)}`;
}

/** Returns an array of strings ready for channel.send(). */
export function encodeFrame(frameString, chunkSize = CHUNK_SIZE) {
  if (typeof frameString !== 'string') throw new Error('Frame must be a string');
  if (frameString.length > MAX_FRAME_BYTES) throw new Error('Frame too large');
  if (frameString.length <= chunkSize) return [frameString];

  const id = nextId();
  const total = Math.ceil(frameString.length / chunkSize);
  const out = [];
  for (let i = 0; i < total; i++) {
    out.push(JSON.stringify({
      t: 'k', id, i, n: total, d: frameString.slice(i * chunkSize, (i + 1) * chunkSize),
    }));
  }
  return out;
}

export class Reassembler {
  constructor({ now = () => Date.now() } = {}) {
    this.now = now;
    this.buffers = new Map(); // id → { parts, received, total, size, startedAt, lastAt }
    this.buffered = 0; // characters held across all buffers
  }

  /**
   * Feed a parsed chunk object. Returns the full frame string when complete,
   * otherwise null. Throws on protocol violations.
   */
  push(chunk) {
    this._expire();
    const { id, i, n, d } = chunk;
    if (typeof id !== 'string' || id.length > 64) throw new Error('Bad chunk id');
    if (!Number.isInteger(n) || n < 2 || n > Math.ceil(MAX_FRAME_BYTES / 1024)) throw new Error('Bad chunk count');
    if (!Number.isInteger(i) || i < 0 || i >= n) throw new Error('Bad chunk index');
    if (typeof d !== 'string') throw new Error('Bad chunk data');

    let buf = this.buffers.get(id);
    if (!buf) {
      if (this.buffers.size >= MAX_INFLIGHT) throw new Error('Too many in-flight frames');
      buf = { parts: new Array(n), received: 0, total: n, size: 0, startedAt: this.now(), lastAt: this.now() };
      this.buffers.set(id, buf);
    }
    if (buf.total !== n) throw new Error('Chunk count mismatch');
    if (buf.parts[i] !== undefined) return null; // duplicate, ignore

    buf.size += d.length;
    this.buffered += d.length;
    if (buf.size > MAX_FRAME_BYTES || this.buffered > MAX_BUFFERED_BYTES) {
      this._drop(id);
      throw new Error('Reassembled frame too large');
    }
    buf.parts[i] = d;
    buf.received += 1;
    buf.lastAt = this.now();

    if (buf.received === buf.total) {
      this._drop(id);
      return buf.parts.join('');
    }
    return null;
  }

  _expire() {
    const now = this.now();
    for (const [id, buf] of this.buffers) {
      if (now - (buf.lastAt || buf.startedAt) > REASSEMBLY_TIMEOUT_MS || now - buf.startedAt > REASSEMBLY_MAX_MS) this._drop(id);
    }
  }

  _drop(id) {
    const buf = this.buffers.get(id);
    if (buf) this.buffered = Math.max(0, this.buffered - buf.size);
    this.buffers.delete(id);
  }

  clear() {
    this.buffers.clear();
    this.buffered = 0;
  }
}
