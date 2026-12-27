/**
 * DeliveryReceipt — a "received" note proven with the two phones' delivery
 * keys, for the iPhone notification extension (it shows messages while
 * Wasla is closed but deliberately never holds the identity key, so it
 * can't sign; see NotificationService.swift, WaslaReceipt).
 *
 *   shared = X25519(our delivery secret, their delivery public)
 *   key    = HKDF-SHA256(shared, salt "wasla-receipt-v1", info "wasla-receipt-v1|from|to", 32)
 *   box    = ChaCha20-Poly1305(key, random 12-byte nonce, AAD = info)({ ids, ts })
 *
 * Only the two phones can compute `shared`, so only the contact could have
 * made it: not the relay, nobody else. from/to are in the key and the AAD, so
 * a note can't be turned around or sent on to someone else. The relay
 * doesn't see which messages it covers. Delivery keys rotate every 30 days, so the
 * sender adds one box per key it still holds, and the receiver tries its
 * current and retired keys against the key it holds for the contact (their
 * signed published record, or a newer one learned since). A replayed note only repeats the same marks.
 *
 * Group messages have the same note under a label of their own
 * ("wasla-group-receipt-v1", in the key, the salt and the AAD), with the group's
 * ID inside the box: { g, ids, ts }. Outside, it looks exactly like the other
 * one, so the relay can't tell that it is about a group, or which. A note of one
 * kind never opens as the other.
 *
 * Must stay byte-for-byte compatible with the Swift side.
 */
import nacl from 'tweetnacl';
import { sharedSecret } from './x25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { utf8Encode, utf8Decode, toB64, fromB64, isValidPeerId } from './encoding';

const LABEL = 'wasla-receipt-v1';
const GROUP_LABEL = 'wasla-group-receipt-v1';
const MAX_GROUP_ID = 64;
const MAX_BOXES = 5;
const MAX_IDS = 50;
const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

function context(label, from, to) {
  return utf8Encode(`${label}|${from}|${to}`);
}

function keyFor(label, mySecret, theirPublic, info) {
  const shared = sharedSecret(mySecret, theirPublic);
  if (shared.every((b) => b === 0)) return null; // a degenerate key: refuse
  const key = hkdf(sha256, shared, utf8Encode(label), info, 32);
  shared.fill(0);
  return key;
}

/** Seal a note (the app doesn't send this kind itself; used by tests and kept in step with Swift). */
export function sealDeliveryReceipt({ ids, from, to, mySecretKeys, theirPublicKey, now = Date.now() }) {
  return seal(LABEL, { ids, ts: now }, { from, to, mySecretKeys, theirPublicKey });
}

/** The same for messages of one group. */
export function sealGroupDeliveryReceipt({ g, ids, from, to, mySecretKeys, theirPublicKey, now = Date.now() }) {
  return seal(GROUP_LABEL, { g, ids, ts: now }, { from, to, mySecretKeys, theirPublicKey });
}

function seal(label, inner, { from, to, mySecretKeys, theirPublicKey }) {
  const info = context(label, from, to);
  const plain = utf8Encode(JSON.stringify(inner));
  const boxes = [];
  for (const secret of mySecretKeys.slice(0, MAX_BOXES)) {
    const key = keyFor(label, secret, theirPublicKey, info);
    if (!key) continue;
    const nonce = nacl.randomBytes(12);
    boxes.push({ n: toB64(nonce), c: toB64(chacha20poly1305(key, nonce, info).encrypt(plain)) });
    key.fill(0);
  }
  return { kind: 'ack2', v: 1, boxes };
}

/**
 * Open a note that claims to come from `from` (the relay says who sent it;
 * the keys prove it). Returns the message IDs, or null.
 */
export function openDeliveryReceipt(args) {
  return open(LABEL, args)?.ids || null;
}

/** The same for a group's messages: { g, ids } or null. Whether `from` is in that group is the caller's to check. */
export function openGroupDeliveryReceipt(args) {
  const got = open(GROUP_LABEL, args);
  return got && typeof got.g === 'string' && got.g.length > 0 && got.g.length <= MAX_GROUP_ID ? { g: got.g, ids: got.ids } : null;
}

function open(label, { body, from, to, mySecretKeys, theirPublicKey, now = Date.now() }) {
  if (!body || body.v !== 1 || !Array.isArray(body.boxes) || !isValidPeerId(from) || !isValidPeerId(to)) return null;
  if (!(theirPublicKey instanceof Uint8Array) || theirPublicKey.length !== 32) return null;
  const info = context(label, from, to);
  for (const secret of mySecretKeys.slice(0, MAX_BOXES)) {
    const key = keyFor(label, secret, theirPublicKey, info);
    if (!key) continue;
    for (const box of body.boxes.slice(0, MAX_BOXES)) {
      if (typeof box?.n !== 'string' || typeof box?.c !== 'string' || box.c.length > 8192) continue;
      let plain = null;
      try {
        const nonce = fromB64(box.n);
        if (nonce.length !== 12) continue;
        plain = chacha20poly1305(key, nonce, info).decrypt(fromB64(box.c));
      } catch {
        plain = null; // another key's box
      }
      if (!plain) continue;
      key.fill(0);
      let inner;
      try { inner = JSON.parse(utf8Decode(plain)); } catch { return null; }
      if (typeof inner?.ts !== 'number' || now - inner.ts > MAX_AGE_MS || inner.ts - now > 5 * 60 * 1000) return null;
      const ids = Array.isArray(inner.ids) ? inner.ids.filter((id) => typeof id === 'string' && id.length > 0 && id.length <= 128).slice(0, MAX_IDS) : [];
      return ids.length ? { ids, g: inner.g } : null;
    }
    key.fill(0);
  }
  return null;
}

/**
 * What an iPhone extension's "received" note says (above), tried as
 * a one-to-one note, then as a group's with each key this person may have used.
 * → { verdict: 'applied', ids, g? } | { verdict: 'unreadable' } | { verdict: 'retry' }.
 * A one-to-one note from someone blocked or deleted who still shares a group with us
 * is read and dropped ('unreadable'): as 'retry' it sat in the receipt box for six
 * days, tried at every sign-in. One nothing opens may open once we learn their
 * newer key (a phone restored from its words): 'retry'.
 */
export function readKeyReceipt(note, { chat, direct, groupKeys }) {
  if (chat?.mailboxKey) {
    const ids = openDeliveryReceipt({ ...note, theirPublicKey: fromB64(chat.mailboxKey) });
    if (ids) return direct ? { verdict: 'applied', ids } : { verdict: 'unreadable' };
  }
  for (const key of groupKeys) {
    const got = openGroupDeliveryReceipt({ ...note, theirPublicKey: fromB64(key) });
    if (got) return { verdict: 'applied', ids: got.ids, g: got.g };
  }
  return { verdict: 'retry' };
}
