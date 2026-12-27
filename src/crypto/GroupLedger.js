/**
 * GroupLedger — the phone's side of a group's ledger: making entries, and
 * reading a list of them into "who is in this group".
 *
 * The rules of the list itself (what the relay also checks) are in
 * GroupLedgerRules. This file adds what only members can do:
 *
 *   keys     A member takes part under keys made for that one group, derived
 *            from the identity key, the group and the invitation it joined by
 *            (memberKeys). Derived, not random: a phone restored from its 12
 *            words can make them again. The relay sees only these keys.
 *   group key  32 random bytes ("gk"), numbered: 1 at creation, the next
 *            number whenever someone leaves, is removed, or an invitation is
 *            declined or taken back. It seals the private part of entries.
 *            Each new key is boxed to everyone who stays, and carries the
 *            previous key sealed inside it, so the newest key opens
 *            everything older and an old key opens nothing newer. That
 *            link can be missing (an admin who had to start a new key
 *            without holding the last one) or wrong (readLedger says so:
 *            brokenLink), so a newcomer is handed every key the link
 *            doesn't reach (keysToHand).
 *   cards    Who is behind a member key: { id (Wasla ID), mk, bk, ik, dk
 *            (delivery key), ts } signed by the WASLA IDENTITY key. It sits in
 *            the private part of "create" and "join". No display name in it
 *            (a design rule: names never rest on the server, even
 *            sealed); names travel phone to phone (GroupService, g2-card).
 *   invited  An invitation says who it is for twice: the Wasla ID in its
 *            private part (dropped by the relay once answered), and in the
 *            open a fingerprint of that ID with a random salt (`ih`), which
 *            stays. The salt travels with the invitation and comes back
 *            inside the join, so every phone, whenever it reads the list,
 *            can check that the one who joined is the one who was invited.
 *   name     The group's name never goes to the relay. An entry carries only
 *            a fingerprint of (random salt ‖ name) inside its private part;
 *            the name and salt travel sealed between phones, and a phone
 *            checks what it is handed against that fingerprint.
 *   photo    The same for the group's photo: an admin's "meta" entry carries,
 *            inside its private part, a fingerprint of (random salt ‖ photo),
 *            or null when it was removed. The photo itself only ever goes
 *            phone to phone over the members' encrypted channels (GroupService).
 *
 * readLedger() turns a list plus our keys into the same shape the rest of the
 * app has always used for a group ({ members: [Wasla IDs], admins, invited,
 * cards, joinedAt … }), so messages, receipts and screens didn't change.
 * Nothing inside a private part can make an entry invalid: what can't be
 * opened or doesn't check out has a defined, harmless effect (an unverified
 * member is nobody: never sent to, never shown as a contact).
 *
 * Pure: no storage, no network.
 */
import nacl from 'tweetnacl';
import { signDetached } from './ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { hkdf } from '@noble/hashes/hkdf';
import { utf8Encode, utf8Decode, toB64, fromB64, isValidPeerId } from './encoding';
import { createRules, LedgerError } from './GroupLedgerRules';

export const rules = createRules({
  sha256: (bytes) => sha256(bytes),
  verify: (message, signature, publicKey) => nacl.sign.detached.verify(message, signature, publicKey),
  utf8: utf8Encode,
  toB64,
  fromB64,
});
export { LedgerError };

export const TIMER_OPTIONS = [0, 30, 300, 3600, 86400, 604800];
const PAD = 128; // private parts are padded to a multiple of this, so their length says little

const b64 = (bytes) => toB64(bytes);
const sign = (text, secretKey) => b64(nacl.sign.detached(utf8Encode(text), secretKey));
const verify = (text, sig, publicKeyB64) => {
  try { return nacl.sign.detached.verify(utf8Encode(text), fromB64(sig), fromB64(publicKeyB64)); } catch { return false; }
};

// ─── Keys ────────────────────────────────────────────────────────────────────

function pairsFrom(seed64) {
  const s = nacl.sign.keyPair.fromSeed(seed64.slice(0, 32));
  const b = nacl.box.keyPair.fromSecretKey(seed64.slice(32, 64));
  return { mk: b64(s.publicKey), mkSecret: s.secretKey, bk: b64(b.publicKey), bkSecret: b.secretKey };
}

/** The identity key's 32-byte seed (tweetnacl keeps it as the first half of the secret key). */
const seedOf = (identitySecretKey) => identitySecretKey.slice(0, 32);

/**
 * Our keys for a group we were invited to: from our identity, the group and
 * the invitation key we joined by. A new invitation gives new keys (a key that
 * was once in a group can't come back, see the rules).
 */
export function memberKeys(identitySecretKey, groupId, inviteKey) {
  return pairsFrom(hkdf(sha256, seedOf(identitySecretKey), utf8Encode('wasla-group-member-v2'), utf8Encode(`${groupId}|${inviteKey}`), 64));
}

/** The creator's keys: the group ID is made from them, so they come from the salt instead. */
export function creatorKeys(identitySecretKey, salt) {
  return pairsFrom(hkdf(sha256, seedOf(identitySecretKey), utf8Encode('wasla-group-creator-v2'), utf8Encode(salt), 64));
}

/** A one-time invitation: a signing pair (answers it) and a box pair (receives the group key). */
export function newInviteKeys(random = nacl.randomBytes) {
  const s = nacl.sign.keyPair.fromSeed(random(32));
  const b = nacl.box.keyPair.fromSecretKey(random(32));
  return { ik: b64(s.publicKey), ikSecret: b64(s.secretKey), ibk: b64(b.publicKey), ibkSecret: b64(b.secretKey) };
}

export const newGroupKey = (random = nacl.randomBytes) => b64(random(32));
export const keyCommit = (g, ep, gk) => rules.hashText(`wasla-gk-commit-v2|${g}|${ep}|${gk}`);
/** The fingerprint of a group's name that entries carry (the name itself never leaves phones unsealed). */
export const nameCommit = (salt, name) => rules.hashText(`wasla-group-name-v2|${salt}|${name}`);
/** The fingerprint of a group's photo (a data URI): like the name's, under a label of its own. */
export const photoCommit = (salt, photo) => rules.hashText(`wasla-group-photo-v2|${salt}|${photo}`);
/**
 * The fingerprint of a group's background photo ("cover"). The photo is some
 * 240 KB, slow to hash in JavaScript, so it is hashed first (SHA-256 hex of its
 * data URI, natively where the phone can) and this covers salt and that hash.
 */
export const coverCommit = (salt, fileHash) => rules.hashText(`wasla-group-cover-v1|${salt}|${fileHash}`);
export const newSalt = (random = nacl.randomBytes) => b64(random(24));
/** Exactly what newSalt makes (24 bytes): a salt handed to us in any other shape is not one. */
export const isSalt = (x) => typeof x === 'string' && /^[A-Za-z0-9+/]{32}$/.test(x);
/** The open fingerprint of who an invitation is for (`ih`). */
export const inviteeCommit = (g, ik, id, salt) => rules.hashText(`wasla-invitee-v2|${g}|${ik}|${id}|${salt}`);

/** Group keys as a clean { number → key } map: anything that isn't a key number with a key is left out. */
export function cleanKeys(gks) {
  const out = {};
  if (!gks || typeof gks !== 'object') return out;
  for (const ep of Object.keys(gks)) {
    if (/^[1-9][0-9]{0,5}$/.test(ep) && rules.isKey(gks[ep])) out[ep] = gks[ep];
  }
  return out;
}

// ─── Private parts ───────────────────────────────────────────────────────────

/** Seal a small object with the group key. Returns { c } and its fingerprint eh. */
export function sealPrivate(value, gk, random = nacl.randomBytes) {
  let text = JSON.stringify(value);
  text += ' '.repeat((PAD - (text.length % PAD)) % PAD);
  const nonce = random(24);
  const box = nacl.secretbox(utf8Encode(text), nonce, fromB64(gk));
  const out = new Uint8Array(24 + box.length);
  out.set(nonce, 0);
  out.set(box, 24);
  const c = b64(out);
  return { enc: { c }, eh: rules.hashText(c) };
}

/** Open a private part with one of the keys we hold. null if none fits. */
export function openPrivate(enc, keys) {
  if (!enc || typeof enc.c !== 'string') return null;
  let raw;
  try { raw = fromB64(enc.c); } catch { return null; }
  if (raw.length < 24 + 16) return null;
  for (const gk of keys) {
    try {
      const plain = nacl.secretbox.open(raw.slice(24), raw.slice(0, 24), fromB64(gk));
      if (plain) {
        const value = JSON.parse(utf8Decode(plain));
        return value && typeof value === 'object' ? value : null;
      }
    } catch { /* another key's */ }
  }
  return null;
}

function boxTo(gk, toBk, fromBkSecret, random = nacl.randomBytes) {
  const nonce = random(24);
  const box = nacl.box(fromB64(gk), nonce, fromB64(toBk), fromBkSecret);
  const out = new Uint8Array(24 + box.length);
  out.set(nonce, 0);
  out.set(box, 24);
  return b64(out);
}

function unbox(boxed, fromBk, myBkSecret) {
  try {
    const raw = fromB64(boxed);
    const plain = nacl.box.open(raw.slice(24), raw.slice(0, 24), fromB64(fromBk), myBkSecret);
    return plain && plain.length === 32 ? b64(plain) : null;
  } catch { return null; }
}

function sealKey(prevGk, gk, random = nacl.randomBytes) {
  const nonce = random(24);
  const box = nacl.secretbox(fromB64(prevGk), nonce, fromB64(gk));
  const out = new Uint8Array(24 + box.length);
  out.set(nonce, 0);
  out.set(box, 24);
  return b64(out);
}

function unsealKey(pk, gk) {
  try {
    const raw = fromB64(pk);
    const plain = nacl.secretbox.open(raw.slice(24), raw.slice(0, 24), fromB64(gk));
    return plain && plain.length === 32 ? b64(plain) : null;
  } catch { return null; }
}

// ─── Cards ───────────────────────────────────────────────────────────────────

// Signed as a list, not as fields joined by '|': a display name may contain
// '|', and joined text could then be read back as a different name and key.
const cardText = (g, c) => 'wasla-group-card-v3|' + rules.canonical([g, c.mk, c.bk, c.id, c.ik || '', c.name || '', c.dk, c.ts]);

/**
 * Who is behind a member key, signed by their Wasla identity. `name` only on
 * cards sent phone to phone; the one inside the ledger has none.
 */
export function signCard({ groupId, id, mk, bk, ik = '', name = '', deliveryKey, identitySecretKey, now = Date.now() }) {
  const card = { id, mk, bk, ik, name, dk: deliveryKey, ts: now };
  return { ...card, sig: sign(cardText(groupId, card), identitySecretKey) };
}

// Cards that verified once (a signature check costs tens of milliseconds on a
// phone, and a group is read again on every change): the signed text, remembered.
const goodCards = new Set();

export function verifyCard(card, groupId) {
  if (!card || typeof card !== 'object' || !isValidPeerId(card.id) || !rules.isKey(card.mk) || !rules.isKey(card.bk)) return false;
  if (!rules.isKey(card.dk) || !Number.isFinite(card.ts)) return false;
  if (typeof (card.name || '') !== 'string' || (card.name || '').length > 100) return false;
  if ((card.ik || '') !== '' && !rules.isKey(card.ik)) return false;
  if (typeof card.sig !== 'string' || card.sig.length !== 88) return false;
  const text = cardText(groupId, card);
  const key = card.sig + text;
  if (goodCards.has(key)) return true;
  if (!verify(text, card.sig, card.id)) return false;
  if (goodCards.size > 2000) goodCards.clear();
  goodCards.add(key);
  return true;
}

// ─── Making entries ──────────────────────────────────────────────────────────

function finish(entry, secretKey, enc = null) {
  const out = { ...entry, sig: sign(rules.signText(entry), secretKey) };
  return enc ? { ...out, enc } : out;
}

const base = (state, op, by) => ({ v: rules.VERSION, g: state.g, n: state.n + 1, prev: state.head, op, by });

/**
 * A new group. Returns { entry, groupId, keys, gk, salt, nameSalt }.
 * keys: the creator's member keys; gk: the first group key.
 */
export function buildCreate({ identitySecretKey, id, name, deliveryKey, now = Date.now(), random = nacl.randomBytes }) {
  const salt = b64(random(16));
  const keys = creatorKeys(identitySecretKey, salt);
  const g = rules.groupIdFor(keys.mk, salt);
  const gk = newGroupKey(random);
  const nameSalt = newSalt(random);
  const card = signCard({ groupId: g, id, mk: keys.mk, bk: keys.bk, deliveryKey, identitySecretKey, now });
  const { enc, eh } = sealPrivate({ card, nh: nameCommit(nameSalt, name) }, gk, random);
  const entry = { v: rules.VERSION, g, n: 1, prev: null, op: 'create', by: keys.mk, salt, bk: keys.bk, kc: keyCommit(g, 1, gk), eh };
  return { entry: finish(entry, keys.mkSecret, enc), groupId: g, keys, gk, salt, nameSalt };
}

/**
 * An invitation for `inviteeId`. Returns { entry, invite }: invite is what to
 * hand over, the one-time keys and `salt` (the invitee needs it to join: it
 * is what ties the open fingerprint `ih` to them).
 */
export function buildInvite({ state, keys, gk, inviteeId, random = nacl.randomBytes }) {
  const invite = { ...newInviteKeys(random), salt: newSalt(random) };
  const { enc, eh } = sealPrivate({ id: inviteeId }, gk, random);
  const ih = inviteeCommit(state.g, invite.ik, inviteeId, invite.salt);
  return { entry: finish({ ...base(state, 'invite', keys.mk), ik: invite.ik, ibk: invite.ibk, ih, eh }, keys.mkSecret, enc), invite };
}

/**
 * Our "yes": signed by the invitation key, and by our new member key (proof we
 * hold it). invite.salt (as handed over) goes into the private part: without
 * it nobody can check we are the one invited, and we would be "unverified".
 */
export function buildJoin({ state, invite, keys, gk, card, random = nacl.randomBytes }) {
  const { enc, eh } = sealPrivate({ card, is: invite.salt }, gk, random);
  const entry = { ...base(state, 'join', invite.ik), mk: keys.mk, bk: keys.bk, eh };
  const signed = finish(entry, fromB64(invite.ikSecret));
  return { ...signed, pop: sign(rules.popText(entry), keys.mkSecret), enc };
}

export function buildDecline({ state, invite }) {
  return finish(base(state, 'decline', invite.ik), fromB64(invite.ikSecret));
}

/**
 * The "new keys" fields: a fresh group key for everyone in `after`. Returns { fields, gk }.
 * prevGk null: we don't hold the current key (a key change whose boxes opened
 * for nobody). The new key then carries no link back (`pk` is left out), which
 * is the only way out of that: see the rules.
 */
function freshKeys({ before, after, keys, prevGk = null, random }) {
  const gk = newGroupKey(random);
  const ep = before.epoch + 1;
  const boxes = {};
  for (const holder of rules.keyHolders(after)) boxes[holder] = boxTo(gk, holder, keys.bkSecret, random);
  const pk = prevGk ? { pk: sealKey(prevGk, gk, random) } : {};
  return { fields: { ep, kc: keyCommit(before.g, ep, gk), ...pk, keys: boxes }, gk };
}

/** The state without a member or an invitation (who the new key must reach). */
function without(state, { member = null, invite = null }) {
  const after = { ...state, members: { ...state.members }, invites: { ...state.invites } };
  if (member) delete after.members[member];
  if (invite) delete after.invites[invite];
  return after;
}

/** Take a member out. Returns { entry, gk } (the new group key). prevGk may be null (freshKeys). */
export function buildRemove({ state, keys, prevGk = null, who, random = nacl.randomBytes }) {
  const { fields, gk } = freshKeys({ before: state, after: without(state, { member: who }), keys, prevGk, random });
  return { entry: finish({ ...base(state, 'remove', keys.mk), who, ...fields }, keys.mkSecret), gk };
}

/** Take an invitation back. Returns { entry, gk }. prevGk may be null. */
export function buildRevoke({ state, keys, prevGk = null, ik, random = nacl.randomBytes }) {
  const { fields, gk } = freshKeys({ before: state, after: without(state, { invite: ik }), keys, prevGk, random });
  return { entry: finish({ ...base(state, 'revoke', keys.mk), ik, ...fields }, keys.mkSecret), gk };
}

/**
 * A new group key: after someone left or declined (any member), or at any
 * time by an admin (the current key reached nobody). Returns { entry, gk }.
 * prevGk may be null.
 */
export function buildRekey({ state, keys, prevGk = null, random = nacl.randomBytes }) {
  const { fields, gk } = freshKeys({ before: state, after: state, keys, prevGk, random });
  return { entry: finish({ ...base(state, 'rekey', keys.mk), ...fields }, keys.mkSecret), gk };
}

export function buildLeave({ state, keys }) {
  return finish(base(state, 'leave', keys.mk), keys.mkSecret);
}

export function buildAdmin({ state, keys, who, on }) {
  return finish({ ...base(state, 'admin', keys.mk), who, on: Boolean(on) }, keys.mkSecret);
}

/**
 * A new name (only its fingerprint goes in), a new photo (likewise: photoHash
 * from photoCommit, or null when the photo is removed), a new background photo
 * (coverHash from coverCommit, or null) or a new timer.
 */
export function buildMeta({ state, keys, gk, name = null, nameSalt = null, photoHash, coverHash, seconds = null, random = nacl.randomBytes }) {
  let value;
  if (name !== null) value = { kind: 'name', nh: nameCommit(nameSalt, name) };
  else if (photoHash !== undefined) value = { kind: 'photo', ph: photoHash };
  else if (coverHash !== undefined) value = { kind: 'cover', ch: coverHash };
  else value = { kind: 'timer', seconds };
  const { enc, eh } = sealPrivate(value, gk, random);
  return finish({ ...base(state, 'meta', keys.mk), eh }, keys.mkSecret, enc);
}

/** What a phone signs to read a group's entries. */
export function readRequest({ groupId, from, key, secretKey, now = Date.now() }) {
  // A request to read, not part of the list: signed natively where the phone can (one goes out per
  // group at every return to Wasla, and a signature in JavaScript froze the screen for a fifth of a second).
  return { g: groupId, from, by: key, ts: now, sig: b64(signDetached(utf8Encode(rules.readText(groupId, from, now)), secretKey)) };
}

// ─── Reading a list ──────────────────────────────────────────────────────────

/**
 * Read a list of entries (already accepted one by one, see appendChecked)
 * with what we hold: { bkSecrets: [Uint8Array] (our box keys: member, and
 * invitation), gks: { number → key } (group keys we already know), times:
 * { n → ms } (when each entry was taken: the relay's mark, else when we first
 * saw it) }.
 *
 * Returns { ledger (the rules' state), state (the shape the app uses), gks
 * (every group key we could work out), lines (what happened, for the chat) }.
 *
 * gks may hold keys someone handed us (an inviter, another member): one that
 * doesn't match the fingerprint the list commits to for its number is dropped
 * here, so a wrong key is never used and never comes back in the result.
 */
export function readLedger(groupId, entries, { bkSecrets = [], gks = {}, times = {} } = {}) {
  let ledger = rules.emptyState(groupId);
  const known = cleanKeys(gks);
  const people = {}; // member key → { id, card } (verified)
  const invitedBy = {}; // invitation key → { id (who was invited, if readable), by, n }
  const lines = [];
  const state = {
    groupId, v: 2, version: 0, head: null, name: '', nameHash: null, nameN: 0, photoHash: null, photoN: 0, photoBy: null, photoAt: 0, coverHash: null, coverN: 0, disappearAfter: 0, createdBy: null,
    admins: [], members: [], invited: [], cards: {}, invitedAt: {}, joinedAt: {},
    keyOf: {}, unverified: [], epoch: 0, dirty: false, ended: false, needKey: false,
    // brokenLink: a key number whose entry does not carry the key before it
    // as it should (we hold both and they don't fit). brokenLinkBy: the member
    // key that wrote that entry, so an admin can see who.
    brokenLink: null, brokenLinkBy: null,
  };
  const at = (n, entry) => Number(times[n]) || Number(entry.sa?.t) || 0;
  const idOf = (mk) => people[mk]?.id || null;

  // First, every group key we can work out. Forward: a new key boxed to one of
  // our box keys by the entry's author. Then backward: each key opens the one
  // before it (`pk`). Only a key the entry commits to (`kc`) is taken, so an
  // admin can't hand one member a different key unnoticed.
  const commits = {}; // key number → its fingerprint
  const sealedPrev = {}; // key number → the previous key sealed under it (may be missing)
  const authorOf = {}; // key number → the member key that wrote it
  const mine = bkSecrets.map((secret) => ({ secret, pub: b64(nacl.box.keyPair.fromSecretKey(secret).publicKey) }));
  let walk = rules.emptyState(groupId);
  for (const entry of entries) {
    const before = walk;
    walk = rules.apply(walk, entry, false);
    if (entry.op === 'create') commits[1] = entry.kc;
    if (!entry.keys || !entry.ep) continue;
    commits[entry.ep] = entry.kc;
    sealedPrev[entry.ep] = entry.pk;
    authorOf[entry.ep] = entry.by;
    // A key we hold for this number that isn't the one the entry commits to
    // (left from a change of ours that lost, or handed to us wrong) must not
    // stand in the way of opening the right one.
    if (known[entry.ep] && keyCommit(groupId, entry.ep, known[entry.ep]) !== entry.kc) delete known[entry.ep];
    const authorBk = before.members[entry.by]?.bk;
    if (!authorBk || known[entry.ep]) continue;
    for (const { secret, pub } of mine) {
      const gk = entry.keys[pub] ? unbox(entry.keys[pub], authorBk, secret) : null;
      if (gk && keyCommit(groupId, entry.ep, gk) === entry.kc) { known[entry.ep] = gk; break; }
    }
  }
  for (const ep of Object.keys(known)) if (commits[ep] && keyCommit(groupId, Number(ep), known[ep]) !== commits[ep]) delete known[ep];
  for (let ep = walk.epoch; ep > 1; ep--) {
    if (!known[ep] || known[ep - 1] || !sealedPrev[ep]) continue;
    const prev = unsealKey(sealedPrev[ep], known[ep]);
    if (prev && keyCommit(groupId, ep - 1, prev) === commits[ep - 1]) known[ep - 1] = prev;
  }
  // Where we hold a key and the one before it, the link between them is
  // checked: a wrong one cuts every later member off from the older entries.
  for (let ep = 2; ep <= walk.epoch; ep++) {
    if (!known[ep] || !known[ep - 1] || sealedPrev[ep] === undefined) continue;
    if (unsealKey(sealedPrev[ep], known[ep]) !== known[ep - 1]) { state.brokenLink = ep; state.brokenLinkBy = authorOf[ep] || null; }
  }
  const allKeys = Object.keys(known).sort((a, b) => Number(b) - Number(a)).map((k) => known[k]);

  for (const entry of entries) {
    ledger = rules.apply(ledger, entry, false);
    const n = entry.n;
    const value = entry.enc ? openPrivate(entry.enc, allKeys) : null;
    switch (entry.op) {
      case 'create':
      case 'join': {
        const mk = entry.op === 'create' ? entry.by : entry.mk;
        const bk = entry.bk;
        const card = value?.card;
        const invited = entry.op === 'join' ? invitedBy[entry.by] : null;
        // The card must be for these very keys, and (a join) for the person the
        // admin invited: the invitation's open fingerprint must come out of the
        // card's ID and the salt the join repeats. That holds whenever the list
        // is read; the invitation's private part is gone once it is answered.
        const forThem = entry.op === 'join' && card && invited && card.ik === entry.by && isSalt(value.is)
          && inviteeCommit(groupId, entry.by, card.id, value.is) === invited.ih
          && (!invited.id || invited.id === card.id);
        const good = card && verifyCard(card, groupId) && card.mk === mk && card.bk === bk
          && (entry.op === 'create' || forThem);
        // One person, one place: a second key claiming someone who is already in is nobody.
        const taken = good && Object.keys(ledger.members).some((k) => k !== mk && people[k]?.id === card.id);
        if (good && !taken) {
          people[mk] = { id: card.id, card };
          lines.push(entry.op === 'create' ? { n, kind: 'created', by: card.id } : { n, kind: 'joined', id: card.id });
        }
        if (entry.op === 'create' && value?.nh) { state.nameHash = value.nh; state.nameN = 1; }
        if (entry.op === 'create') state.createdBy = idOf(mk);
        break;
      }
      case 'invite': {
        const id = value && isValidPeerId(value.id) ? value.id : null;
        invitedBy[entry.ik] = { id, by: idOf(entry.by), n, ih: entry.ih };
        if (id) lines.push({ n, kind: 'added', by: idOf(entry.by), id });
        break;
      }
      case 'decline': lines.push({ n, kind: 'declined', id: invitedBy[entry.by]?.id || null }); break;
      case 'revoke': lines.push({ n, kind: 'removed', by: idOf(entry.by), id: invitedBy[entry.ik]?.id || null }); break;
      case 'remove': lines.push({ n, kind: 'removed', by: idOf(entry.by), id: idOf(entry.who) }); break;
      case 'leave': lines.push({ n, kind: 'left', id: idOf(entry.by) }); break;
      case 'admin': lines.push({ n, kind: 'admin', by: idOf(entry.by), id: idOf(entry.who), on: entry.on }); break;
      case 'meta': {
        if (value?.kind === 'name' && typeof value.nh === 'string') {
          state.nameHash = value.nh;
          state.nameN = n;
          lines.push({ n, kind: 'renamed', by: idOf(entry.by) });
        } else if (value?.kind === 'photo' && (value.ph === null || (typeof value.ph === 'string' && rules.isKey(value.ph)))) {
          // (A fingerprint is 32 bytes in base64, the shape isKey checks.)
          state.photoHash = value.ph;
          state.photoN = n;
          state.photoBy = idOf(entry.by);
          state.photoAt = at(n, entry);
          lines.push({ n, kind: 'photo', by: idOf(entry.by), on: value.ph !== null });
        } else if (value?.kind === 'cover' && (value.ch === null || (typeof value.ch === 'string' && rules.isKey(value.ch)))) {
          // The background photo (Dec 2026). Sealed like the photo's, so the rules
          // are the same for every phone; an older Wasla reads no kind it knows
          // here and simply has no background photo for the group.
          state.coverHash = value.ch;
          state.coverN = n;
          lines.push({ n, kind: 'cover', by: idOf(entry.by), on: value.ch !== null });
        } else if (value?.kind === 'timer' && TIMER_OPTIONS.includes(value.seconds)) {
          state.disappearAfter = value.seconds;
          lines.push({ n, kind: 'disappear', by: idOf(entry.by), seconds: value.seconds });
        }
        break;
      }
      default: break;
    }
    // When each person came in (the relay's time for that entry): nothing from before is handed to them.
    if (entry.op === 'create' || entry.op === 'join') {
      const id = idOf(entry.op === 'create' ? entry.by : entry.mk);
      if (id) state.joinedAt[id] = { v: n, ts: at(n, entry) };
    }
    if (entry.op === 'invite' && invitedBy[entry.ik]?.id) state.invitedAt[invitedBy[entry.ik].id] = { v: n, ts: at(n, entry) };
    lines.filter((l) => l.n === n && l.at === undefined).forEach((l) => { l.at = at(n, entry); l.hash = ledger.head; });
  }

  // The members as people. A member key we can't tie to a verified card is
  // nobody to us: not sent to, not shown. (Shown to admins as a number, so it
  // can be removed.)
  for (const mk of Object.keys(ledger.members)) {
    const person = people[mk];
    if (!person) { state.unverified.push(mk); continue; }
    state.members.push(person.id);
    state.keyOf[person.id] = mk;
    state.cards[person.id] = { id: person.id, name: '', dk: person.card.dk, ts: person.card.ts };
    if (ledger.members[mk].role === 'admin') state.admins.push(person.id);
  }
  for (const ik of Object.keys(ledger.invites)) {
    const id = invitedBy[ik]?.id;
    if (id && !state.invited.includes(id)) { state.invited.push(id); state.keyOf[`invite:${id}`] = ik; }
  }
  for (const id of Object.keys(state.joinedAt)) if (!state.members.includes(id)) delete state.joinedAt[id];
  for (const id of Object.keys(state.invitedAt)) if (!state.invited.includes(id)) delete state.invitedAt[id];
  state.version = ledger.n;
  state.head = ledger.head;
  state.epoch = ledger.epoch;
  state.dirty = ledger.dirty;
  state.ended = ledger.ended;
  // The current group key didn't reach us (we were away across a change and our slot can't be opened).
  state.needKey = ledger.epoch > 0 && !known[ledger.epoch];
  return { ledger, state, gks: known, lines };
}

/**
 * The keys to hand a newcomer (or a phone asking for keys) so that it can
 * open everything we can: the current key, and every older key the chain of
 * `pk` links does not lead to (a link left out, or a wrong one). Usually that
 * is the current key alone. Returns { number → key }; the receiver passes it
 * to readLedger as `gks`, which keeps only keys the list commits to.
 */
export function keysToHand(groupId, entries, gks) {
  const known = cleanKeys(gks);
  const commits = {};
  const sealedPrev = {};
  let top = 0;
  for (const entry of entries) {
    if (entry.op === 'create') { commits[1] = entry.kc; top = Math.max(top, 1); }
    if (!entry.keys || !entry.ep) continue;
    commits[entry.ep] = entry.kc;
    sealedPrev[entry.ep] = entry.pk;
    top = Math.max(top, entry.ep);
  }
  const fits = (ep) => Boolean(known[ep]) && keyCommit(groupId, ep, known[ep]) === commits[ep];
  const out = {};
  if (fits(top)) out[top] = known[top];
  for (let ep = top; ep > 1; ep--) {
    if (!fits(ep - 1)) continue;
    const reached = fits(ep) && sealedPrev[ep] !== undefined && unsealKey(sealedPrev[ep], known[ep]) === known[ep - 1];
    if (!reached) out[ep - 1] = known[ep - 1];
  }
  return out;
}

/**
 * Our own copy keeps to the relay's promise: once someone has left, been
 * removed, or an invitation is answered or taken back, the private part of
 * the entry that named them goes (the relay drops it too; without this a
 * phone that had read it would keep it for ever and hand it back in a
 * restore or a backup). `after`: only entries numbered above it are looked
 * at as the ones that close (pass the length the list had before new
 * entries were added; 0 = all). Returns the same array when nothing changed.
 */
export function dropClosed(groupId, entries, after = 0) {
  let state = rules.emptyState(groupId);
  const closed = new Set();
  try {
    for (const entry of entries) {
      if (entry.n > after) for (const n of rules.closedBy(state, entry)) closed.add(n);
      state = rules.apply(state, entry, false);
    }
  } catch { return entries; }
  if (!entries.some((e) => closed.has(e.n) && e.enc !== undefined)) return entries;
  return entries.map((e) => {
    if (!closed.has(e.n) || e.enc === undefined) return e;
    const c = { ...e };
    delete c.enc;
    return c;
  });
}

/**
 * Add entries a phone was handed (by the relay, or by another member) to its
 * own list, one by one, each fully checked. Stops at the first that doesn't
 * fit. Returns { entries, ledger, added, problem } (problem: the rules' code
 * for the entry that stopped it, 'FORK' when it doesn't follow ours).
 */
export function appendChecked(groupId, mine, ledgerState, incoming) {
  const entries = [...mine];
  let ledger = ledgerState || rules.fold(groupId, mine, false);
  let added = 0;
  let problem = null;
  for (const entry of incoming) {
    if (!entry || typeof entry !== 'object') { problem = 'BAD_ENTRY'; break; }
    if (Number.isInteger(entry.n) && entry.n <= ledger.n) {
      // One we have: it must be the same one, or the two lists differ.
      const ours = entries[entry.n - 1];
      if (ours && rules.hashOf(ours) === rules.hashOf(entry)) {
        // The private part may have been dropped since (someone left): ours follows.
        if (ours.enc && !entry.enc) { const c = { ...ours }; delete c.enc; entries[entry.n - 1] = c; }
        continue;
      }
      problem = 'FORK';
      break;
    }
    try {
      ledger = rules.apply(ledger, entry, true);
    } catch (e) {
      problem = e instanceof LedgerError ? (e.code === 'WRONG_PREV' ? 'FORK' : e.code) : 'BAD_ENTRY';
      break;
    }
    entries.push(entry);
    added += 1;
  }
  return { entries, ledger, added, problem };
}
