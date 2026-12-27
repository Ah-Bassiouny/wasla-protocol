/**
 * A file stored on the relay's temporary storage (Dec 2026; format 2 since the
 * review of 13 Dec 2026).
 *
 * What travels to Cloudflare R2 is one text object, one part per line:
 *
 *   WV2
 *   <file 1, sealed>
 *   …
 *   <the item without its files, with the sender and the signature, sealed>
 *   <head: JSON, in the clear>
 *
 * Every sealed part is AES-256-GCM under one fresh 32-byte file key (natively on the phone,
 * MediaCipher.sealB64WithKey). The file key is wrapped for each recipient with a key from X-Wing
 * (X25519 + ML-KEM-768, services/crypto/PqKeys) to that recipient's published key.
 *
 * The head in the clear holds only what anyone storing the object must see to hand it over: the
 * object ID, the time, the hash of the file parts and the wraps (each a ciphertext and a box). It
 * names nobody: format 1 carried the sender's Wasla ID and, per recipient, a hash of their ID,
 * so Cloudflare (or anyone given a link) could tell who sent what to whom. A recipient finds its
 * wrap by the position the push gave it (`hint`), else by trying each one (a wrong one fails its
 * box). The sender's ID and signature are inside the sealed item part: the signature covers the
 * object ID, the sender, the time, the hash of the files, the hash of the item and every wrap, so
 * nothing can be swapped, added or passed off as someone else's.
 *
 * The file parts come first so the object can be written to disk one part at a time (`sink`):
 * format 1 needed the whole object as one string, twice, beside the file it was made from.
 */
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { bytesToHex } from '@noble/hashes/utils';
import { encapsulate, decapsulate } from './PqKeys';
import { utf8Encode, utf8Decode, toB64, fromB64, concatBytes } from './encoding';
import { signDetached, verifyDetached } from './ed25519';
import { splitMedia, placeMedia, safePath } from '../transport/FileStream';
import { sealB64WithKey, openB64WithKey, sha256TextNative } from '../media/MediaCipher';

export const VAULT_MAGIC = 'WV2';
export const MAX_VAULT_RECIPIENTS = 32;
const LF = '\n';
const ZERO_NONCE = new Uint8Array(12);
const PREFIX = /^data:[a-z0-9.+-]+\/[a-z0-9.+-]+(?:;[a-z0-9=.+-]+)*;base64,$/i; // as FileStream's

const randomBytes = (n) => {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
};

async function hashText(text) {
  return (await sha256TextNative(text)) || bytesToHex(sha256(utf8Encode(text)));
}

/** The hash of the file parts: SHA-256 of each part's hash, in order (no part is ever joined). */
async function filesHash(parts) {
  const each = [];
  for (const p of parts) each.push(await hashText(p));
  return hashText(each.join(','));
}

const wrapKey = (ss, o, to) => hkdf(sha256, ss, utf8Encode('wasla-vault-salt-v2'), utf8Encode(`wasla-vault-v2|${o}|${to}`), 32);

/**
 * Format 3 (13 Dec 2026): the wrap also needs a random 32-byte secret that never goes
 * into the object, only beside its pointer (`vault: { o, i, s }` inside the sealed push, then the
 * recipient's preview). Without it, whoever kept a copy of the object (Cloudflare, a leaked link)
 * and later got the 12 words could open it: the X-Wing key comes from them. Nothing is kept on the
 * relay, so its data going missing changes nothing; a phone restored from its words that knows the
 * pointer knows the secret with it.
 */
export const VAULT_SECRET_RE = /^[A-Za-z0-9_-]{43}$/;
const wrapKeyV3 = (ss, secret, o, to) => hkdf(sha256, concatBytes(ss, secret), utf8Encode('wasla-vault-salt-v3'), utf8Encode(`wasla-vault-v3|${o}|${to}`), 32);
const labelOf = (v) => (v === 3 ? 'wasla-vault-v3' : 'wasla-vault-v2');

/** A new secret for an object, as it travels (base64url, 43 characters). */
export function newVaultSecret() {
  return toB64(randomBytes(32)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The 32 bytes of a secret as it travels, or null. */
export function vaultSecretBytes(text) {
  if (typeof text !== 'string' || !VAULT_SECRET_RE.test(text)) return null;
  const b = fromB64(text.replace(/-/g, '+').replace(/_/g, '/') + '=');
  return b.length === 32 ? b : null;
}

/** The text the sender signs: label, object, sender, time, files hash, item hash, then each wrap. */
export const vaultSignedText = ({ o, from, ts, h, hm, to, v = 2 }) => [
  labelOf(v), o, from, ts, h, hm,
  (to || []).map((x) => `${x.e}:${x.ct}:${x.w}`).join(','),
].join('|');

/**
 * recipients: [{ id, epoch, pk }] (published X-Wing keys, already checked), in the order the
 * pushes name them (`hint` = index). sink: { append(text) } to write the object part by part
 * (then `text` is not returned), else the whole text is returned.
 * Returns { size, text? } (size in bytes = characters: everything is ASCII).
 */
export async function buildVaultObject({ o, from, secretKey, payload, recipients, now = Date.now(), sink = null, secret = null }) {
  if (!Array.isArray(recipients) || !recipients.length || recipients.length > MAX_VAULT_RECIPIENTS) throw new Error('VAULT_RECIPIENTS');
  // secret (base64url, newVaultSecret): format 3. Without one, format 2 (records from before it).
  const sec = secret == null ? null : vaultSecretBytes(secret);
  if (secret != null && !sec) throw new Error('VAULT_SECRET');
  const v = sec ? 3 : 2;
  const fileKey = randomBytes(32);
  const chunks = sink ? null : [];
  let size = 0;
  const write = async (part) => {
    size += part.length + LF.length;
    if (sink) await sink.append(part + LF);
    else chunks.push(part);
  };
  await write(VAULT_MAGIC);
  const { stripped, files } = splitMedia(payload);
  const fileHashes = [];
  for (const f of files) {
    let sealed = await sealB64WithKey(fileKey, f.b64);
    f.b64 = null; // the original goes as soon as its copy is out
    fileHashes.push(await hashText(sealed));
    await write(sealed);
    sealed = null;
  }
  const h = await hashText(fileHashes.join(','));
  const m = JSON.stringify({ p: stripped, f: files.map((f) => ({ path: f.path, prefix: f.prefix })) });
  const to = recipients.map((r) => {
    const { ct, ss } = encapsulate(r.pk);
    const w = toB64(chacha20poly1305(sec ? wrapKeyV3(ss, sec, o, r.id) : wrapKey(ss, o, r.id), ZERO_NONCE).encrypt(fileKey));
    return { e: r.epoch, ct, w };
  });
  const ts = now;
  const sig = toB64(signDetached(utf8Encode(vaultSignedText({ o, from, ts, h, hm: await hashText(m), to, v })), secretKey));
  await write(await sealB64WithKey(fileKey, toB64(utf8Encode(JSON.stringify({ m, from, sig })))));
  const head = JSON.stringify({ v, o, ts, h, to });
  size += head.length;
  if (sink) { await sink.append(head); return { size }; }
  chunks.push(head);
  const text = chunks.join(LF);
  return { text, size: text.length };
}

/** The head alone (cheap), and the lines. Null if it isn't one. */
export function readVaultHead(text) {
  if (typeof text !== 'string' || !text.startsWith(VAULT_MAGIC + LF)) return null;
  const lines = text.split(LF);
  if (lines.length < 3) return null;
  let head;
  try { head = JSON.parse(lines[lines.length - 1]); } catch { return null; }
  if (!head || (head.v !== 2 && head.v !== 3) || typeof head.o !== 'string' || typeof head.h !== 'string' || !Array.isArray(head.to)
    || !head.to.length || head.to.length > MAX_VAULT_RECIPIENTS) return null;
  return { head, files: lines.slice(1, -2), item: lines[lines.length - 2] };
}

/**
 * Open an object meant for `me`. expect: { o, from } from the push that pointed here; hint: the
 * index of our wrap the push gave (optional). seedFor(epoch) → our X-Wing seed for that epoch, or null.
 * Returns the payload, files back in place. Throws VAULT_* on anything wrong.
 */
export async function openVaultObject(text, { me, seedFor, expect, hint = null, secret = null }) {
  const read = readVaultHead(text);
  if (!read) throw new Error('VAULT_FORMAT');
  const { head, files, item } = read;
  // Format 3 opens only with the secret its pointer carried.
  const sec = head.v === 3 ? vaultSecretBytes(secret) : null;
  if (head.v === 3 && !sec) throw new Error('VAULT_NO_SECRET');
  if (expect?.o && head.o !== expect.o) throw new Error('VAULT_WRONG_OBJECT');
  if ((await filesHash(files)) !== head.h) throw new Error('VAULT_ALTERED');
  // Our wrap: the hinted one first, then the others (a wrong one fails its box).
  const order = head.to.map((_, i) => i);
  if (Number.isSafeInteger(hint) && hint >= 0 && hint < order.length) { order.splice(hint, 1); order.unshift(hint); }
  const seeds = new Map();
  let fileKey = null;
  let haveSeed = false;
  for (const i of order) {
    const x = head.to[i];
    if (!x || typeof x.ct !== 'string' || typeof x.w !== 'string') continue;
    if (!seeds.has(x.e)) seeds.set(x.e, await seedFor(x.e));
    const seed = seeds.get(x.e);
    if (!seed) continue;
    haveSeed = true;
    try {
      const ss = decapsulate(x.ct, seed);
      fileKey = chacha20poly1305(sec ? wrapKeyV3(ss, sec, head.o, me) : wrapKey(ss, head.o, me), ZERO_NONCE).decrypt(fromB64(x.w));
      break;
    } catch { fileKey = null; }
  }
  if (!fileKey) throw new Error(haveSeed ? 'VAULT_NOT_FOR_US' : 'VAULT_NO_KEY');
  let inner;
  try { inner = JSON.parse(utf8Decode(fromB64(await openB64WithKey(fileKey, item)))); } catch { throw new Error('VAULT_ALTERED'); }
  if (!inner || typeof inner.m !== 'string' || typeof inner.from !== 'string' || typeof inner.sig !== 'string') throw new Error('VAULT_ALTERED');
  if (expect?.from && inner.from !== expect.from) throw new Error('VAULT_WRONG_SENDER');
  let sigOk = false;
  try {
    const signed = vaultSignedText({ o: head.o, from: inner.from, ts: head.ts, h: head.h, hm: await hashText(inner.m), to: head.to, v: head.v });
    sigOk = verifyDetached(utf8Encode(signed), fromB64(inner.sig), fromB64(inner.from));
  } catch { sigOk = false; }
  if (!sigOk) throw new Error('VAULT_SIGNATURE');
  let meta;
  try { meta = JSON.parse(inner.m); } catch { throw new Error('VAULT_ALTERED'); }
  if (!meta || typeof meta !== 'object' || !Array.isArray(meta.f) || meta.f.length !== files.length) throw new Error('VAULT_ALTERED');
  const payload = meta.p;
  for (let i = 0; i < meta.f.length; i++) {
    const f = meta.f[i];
    if (!f || !safePath(f.path) || typeof f.prefix !== 'string' || !PREFIX.test(f.prefix)) throw new Error('VAULT_ALTERED');
    let b64;
    try { b64 = await openB64WithKey(fileKey, files[i]); } catch { throw new Error('VAULT_ALTERED'); }
    if (!placeMedia(payload, f.path, f.prefix + b64)) throw new Error('VAULT_ALTERED');
  }
  return { payload, from: inner.from, ts: head.ts };
}
