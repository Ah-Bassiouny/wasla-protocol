/**
 * GroupLedgerRules — what a group's ledger is and which entries are allowed.
 *
 * THIS FILE EXISTS TWICE, byte for byte: services/crypto/GroupLedgerRules.js
 * (the app) and server/ledger/rules.js (the relay, which is deployed on its
 * own and can't reach the app's folder). A test fails if they differ. Change
 * one, copy it to the other.
 *
 * A group's membership is a numbered list of entries (the ledger). The relay
 * keeps it and puts it in one order; every phone keeps its own copy and checks
 * every entry itself. Nobody in it is a Wasla ID: each member takes part under
 * a random key made for that one group (`mk`), and an invitation under a
 * one-time key (`ik`). So the relay can check "was this written by an admin of
 * this group?" without ever learning who anyone is.
 *
 * An entry:
 *   { v: 2, g, n, prev, op, by, …open fields, eh?, sig, pop?, enc?, sa? }
 *   g     group ID (derived from the creator's key and a salt: see groupIdFor)
 *   n     1, 2, 3 …         prev  the hash of entry n-1 (null for the first)
 *   by    the public key that signs it (a member key, or an invitation key)
 *   eh    SHA-256 of the private part `enc`, when there is one. The entry's
 *         hash and signature cover `eh`, not `enc`, so the private part can be
 *         dropped later (a member who left) without breaking the list.
 *   sig   Ed25519 by `by` over "wasla-ledger-v2|" + canonical(body)
 *   pop   (join) the new member key's own signature: proof it holds that key
 *   enc   { c } the private part, sealed with the group key: only members read it
 *   sa    the relay's mark { t, k, s }: when it took the entry (see Marks)
 * body = the entry without sig, pop, enc and sa. hash = SHA-256(canonical(body)).
 *
 * Operations (the open fields the relay sees, and the rule):
 *   create   salt, bk, kc                  n = 1; `by` becomes the first admin
 *   invite   ik, ibk, ih                   by an admin; members + invitations ≤ 32.
 *                                          ih: a fingerprint of who is invited (their
 *                                          ID with a random salt: see GroupLedger),
 *                                          open so it outlives the private part
 *   join     mk, bk (+ pop)                by an open invitation key; a key that was
 *                                          ever in the group can't come back, and a
 *                                          box key is never used twice
 *   decline  —                             by an open invitation key
 *   revoke   ik + new keys                 by an admin: an invitation taken back
 *   remove   who + new keys                by an admin: a member taken out
 *   leave    —                             by the member; never the only admin
 *                                          while others remain
 *   rekey    new keys                      by any member after a leave or a decline
 *                                          (the group key must change); by an admin
 *                                          at any time (see below)
 *   admin    who, on                       by an admin; never the last admin off
 *   meta     —                             by an admin: a new name or timer (what
 *                                          changed is inside `enc`)
 * "new keys" = ep (the next key number), kc (a fingerprint of the new group
 * key), pk (the previous key sealed under the new one, so the newest key opens
 * everything older) and keys { box key → the new group key sealed to it }, one
 * for every member who stays and every open invitation, no more and no fewer.
 * `pk` may be left out: the relay can't check what is inside the boxes, so a
 * member could write a key change nobody can open. An admin must then be able
 * to start a new key without holding the last one (remove, revoke, or a rekey
 * of their own), or that one entry would freeze the group for good.
 *
 * Room to shrink: past MAX_ENTRIES a list still takes ENTRY_RESERVE entries of
 * the kinds that make a group smaller (leave, remove, decline, revoke), so a
 * full group can always be left.
 *
 * Only these open-field rules decide whether an entry is valid. Nothing inside
 * `enc` or `keys` can make a phone refuse an entry the relay accepted: an
 * unreadable private part has a defined, harmless effect instead (GroupLedger).
 *
 * Pure: no storage, no network, no clock. Hashing and signature checks are
 * handed in, so the relay (Node) and the app (Hermes) each use their own.
 */
'use strict';

let VERSION = 2;
let MAX_MEMBERS = 32; // members + open invitations
let MAX_ENTRIES = 2000;
let ENTRY_RESERVE = 50; // above MAX_ENTRIES, only for the kinds in LEAVING
let LEAVING = ['leave', 'remove', 'decline', 'revoke'];
let MAX_MARK_KEY_NO = 1000;
let MAX_ENTRY_CHARS = 8 * 1024;
let KEY_RE = /^[A-Za-z0-9+/]{43}=$/; // 32 bytes, standard base64
let HASH_RE = /^[A-Za-z0-9+/]{43}=$/;
let GROUP_RE = /^[A-Za-z0-9_-]{22}$/; // 16 bytes, base64url
let SIG_RE = /^[A-Za-z0-9+/]{86}==$/; // 64 bytes
let B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
let OPS = ['create', 'invite', 'join', 'decline', 'revoke', 'remove', 'leave', 'rekey', 'admin', 'meta'];
// Fields an entry of each kind may carry besides the common ones.
let OPEN = {
  create: ['salt', 'bk', 'kc'],
  invite: ['ik', 'ibk', 'ih'],
  join: ['mk', 'bk'],
  decline: [],
  revoke: ['ik', 'ep', 'kc', 'pk', 'keys'],
  remove: ['who', 'ep', 'kc', 'pk', 'keys'],
  leave: [],
  rekey: ['ep', 'kc', 'pk', 'keys'],
  admin: ['who', 'on'],
  meta: [],
};
let COMMON = ['v', 'g', 'n', 'prev', 'op', 'by', 'eh'];
let OUTSIDE = ['sig', 'pop', 'enc', 'sa']; // not part of the body

function LedgerError(code) {
  this.name = 'LedgerError';
  this.code = code;
  this.message = code;
}
LedgerError.prototype = Object.create(Error.prototype);

function fail(code) { throw new LedgerError(code); }

/** JSON with keys in order, so the same value always gives the same text. */
function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  let keys = Object.keys(value).sort();
  let out = [];
  for (let i = 0; i < keys.length; i++) {
    if (value[keys[i]] === undefined) continue;
    out.push(JSON.stringify(keys[i]) + ':' + canonical(value[keys[i]]));
  }
  return '{' + out.join(',') + '}';
}

function isKey(x) { return typeof x === 'string' && KEY_RE.test(x); }
function isObj(x) { return x !== null && typeof x === 'object' && !Array.isArray(x); }

/**
 * The relay's mark, exactly as the relay makes it: { t, k, s } and nothing
 * else. It sits outside the entry's signature, so anything loose in it would
 * be a place to hide padding.
 */
function markShapeOk(sa) {
  if (!isObj(sa) || Object.keys(sa).length !== 3) return false;
  if (!Number.isSafeInteger(sa.t) || sa.t <= 0) return false;
  if (!Number.isInteger(sa.k) || sa.k < 1 || sa.k > MAX_MARK_KEY_NO) return false;
  return typeof sa.s === 'string' && SIG_RE.test(sa.s);
}

/** The entry without what sits outside its hash and signature. */
function bodyOf(entry) {
  let body = {};
  let keys = Object.keys(entry);
  for (let i = 0; i < keys.length; i++) {
    if (OUTSIDE.indexOf(keys[i]) === -1) body[keys[i]] = entry[keys[i]];
  }
  return body;
}

function emptyState(g) {
  return { g: g, n: 0, head: null, epoch: 0, dirty: false, ended: false, members: {}, invites: {}, gone: {}, closed: {} };
}

function copyState(s) {
  let out = { g: s.g, n: s.n, head: s.head, epoch: s.epoch, dirty: s.dirty, ended: s.ended, members: {}, invites: {}, gone: {}, closed: {} };
  let k;
  for (k in s.members) out.members[k] = { role: s.members[k].role, bk: s.members[k].bk, at: s.members[k].at };
  for (k in s.invites) out.invites[k] = { ibk: s.invites[k].ibk, at: s.invites[k].at, by: s.invites[k].by };
  for (k in s.gone) out.gone[k] = s.gone[k];
  for (k in s.closed) out.closed[k] = s.closed[k];
  return out;
}

function adminsOf(state) {
  return Object.keys(state.members).filter(function (k) { return state.members[k].role === 'admin'; });
}

/** The box keys that must each get the new group key: everyone who stays, every open invitation. */
function keyHolders(state) {
  let out = [];
  let k;
  for (k in state.members) out.push(state.members[k].bk);
  for (k in state.invites) out.push(state.invites[k].ibk);
  return out.sort();
}

/** Is this box key already someone's in the group (a member's, or an open invitation's)? */
function boxKeyUsed(state, bk) {
  return keyHolders(state).indexOf(bk) !== -1;
}

/**
 * Entries whose private part names someone this entry takes out (`before`:
 * the state the entry is applied to). The relay drops those private parts,
 * and phones do the same in their own copies.
 */
function closedBy(before, entry) {
  let out = [];
  if (entry.op === 'remove' && before.members[entry.who]) out.push(before.members[entry.who].at);
  if (entry.op === 'leave' && before.members[entry.by]) out.push(before.members[entry.by].at);
  // An answered or revoked invitation: the entry that said who was invited.
  if ((entry.op === 'join' || entry.op === 'decline') && before.invites[entry.by]) out.push(before.invites[entry.by].at);
  if (entry.op === 'revoke' && before.invites[entry.ik]) out.push(before.invites[entry.ik].at);
  return out;
}

/**
 * crypto: { sha256(bytes) → bytes, verify(messageBytes, signatureBytes, publicKeyBytes) → bool,
 *           utf8(text) → bytes, toB64(bytes) → text, fromB64(text) → bytes }
 */
function createRules(crypto) {
  function hashText(text) { return crypto.toB64(crypto.sha256(crypto.utf8(text))); }

  /** An entry's hash: what the next entry's `prev` names. */
  function hashOf(entry) { return hashText(canonical(bodyOf(entry))); }

  function signText(entry) { return 'wasla-ledger-v2|' + canonical(bodyOf(entry)); }
  function popText(entry) { return 'wasla-ledger-pop-v2|' + canonical(bodyOf(entry)); }
  /** What a phone signs to read a group's entries (member key or invitation key). */
  function readText(g, from, ts) { return 'wasla-ledger-read-v2|' + g + '|' + from + '|' + ts; }
  /** What the relay signs when it takes an entry. */
  function markText(g, n, hash, t) { return 'wasla-ledger-mark-v2|' + g + '|' + n + '|' + hash + '|' + t; }

  function sigOk(text, sig, key) {
    if (typeof sig !== 'string' || !SIG_RE.test(sig) || !isKey(key)) return false;
    try { return crypto.verify(crypto.utf8(text), crypto.fromB64(sig), crypto.fromB64(key)) === true; } catch (_e) { return false; }
  }

  /** The group ID a creator's key and salt give: nobody can make someone else's. */
  function groupIdFor(creatorKey, salt) {
    let full = crypto.sha256(crypto.utf8('wasla-group-v2|' + creatorKey + '|' + salt));
    let b64 = crypto.toB64(full.slice(0, 16));
    return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  /** Shape only: the right fields of the right kinds, nothing else. */
  function shapeOk(entry) {
    if (!isObj(entry) || entry.v !== VERSION) return false;
    if (typeof entry.g !== 'string' || !GROUP_RE.test(entry.g)) return false;
    if (!Number.isInteger(entry.n) || entry.n < 1 || entry.n > MAX_ENTRIES + ENTRY_RESERVE) return false;
    if (entry.n === 1 ? entry.prev !== null : (typeof entry.prev !== 'string' || !HASH_RE.test(entry.prev))) return false;
    if (OPS.indexOf(entry.op) === -1 || !isKey(entry.by)) return false;
    if (entry.eh !== undefined && (typeof entry.eh !== 'string' || !HASH_RE.test(entry.eh))) return false;
    let allowed = COMMON.concat(OPEN[entry.op]).concat(OUTSIDE);
    let keys = Object.keys(entry);
    for (let i = 0; i < keys.length; i++) if (allowed.indexOf(keys[i]) === -1) return false;
    if (entry.enc !== undefined) {
      if (!isObj(entry.enc) || typeof entry.enc.c !== 'string' || !B64_RE.test(entry.enc.c) || Object.keys(entry.enc).length !== 1) return false;
      if (entry.eh === undefined) return false;
    }
    if (entry.pop !== undefined && entry.op !== 'join') return false;
    if (entry.sa !== undefined && !markShapeOk(entry.sa)) return false;
    return true;
  }

  /** The "new keys" part of revoke / remove / rekey, against the state AFTER the change. */
  function checkNewKeys(entry, after, before) {
    if (entry.ep !== before.epoch + 1) fail('BAD_EPOCH');
    if (!isKey(entry.kc)) fail('BAD_KEYS');
    // No `pk`: the author didn't hold the previous key (see the header).
    if (entry.pk !== undefined && (typeof entry.pk !== 'string' || !B64_RE.test(entry.pk) || entry.pk.length < 60 || entry.pk.length > 200)) fail('BAD_KEYS');
    if (!isObj(entry.keys)) fail('BAD_KEYS');
    let want = keyHolders(after);
    let have = Object.keys(entry.keys).sort();
    if (want.length !== have.length) fail('BAD_KEYS');
    for (let i = 0; i < want.length; i++) {
      if (want[i] !== have[i]) fail('BAD_KEYS');
      let box = entry.keys[have[i]];
      if (typeof box !== 'string' || !B64_RE.test(box) || box.length < 60 || box.length > 200) fail('BAD_KEYS');
    }
    after.epoch = entry.ep;
    after.dirty = false;
  }

  /**
   * Apply one entry. Returns the new state or throws LedgerError(code).
   * checkSig false: an entry of our own stored copy, checked when it came in.
   */
  function apply(state, entry, checkSig) {
    if (!shapeOk(entry)) fail('BAD_ENTRY');
    if (entry.g !== state.g) fail('WRONG_GROUP');
    if (state.ended) fail('ENDED');
    if (entry.n !== state.n + 1) fail('WRONG_NUMBER');
    if ((entry.prev || null) !== state.head) fail('WRONG_PREV');
    if (entry.n > MAX_ENTRIES && LEAVING.indexOf(entry.op) === -1) fail('FULL');
    // Measured without the relay's mark: the relay measures before it adds
    // one, and an entry it took must never be too big for the phones.
    let sized = entry.sa === undefined ? entry : Object.assign({}, entry, { sa: undefined });
    if (canonical(sized).length > MAX_ENTRY_CHARS) fail('TOO_BIG');
    if (checkSig !== false && !sigOk(signText(entry), entry.sig, entry.by)) fail('BAD_SIGNATURE');
    // A private part must be the one the entry's fingerprint names.
    if (entry.enc !== undefined && hashText(entry.enc.c) !== entry.eh) fail('BAD_ENTRY');

    let s = copyState(state);
    let by = entry.by;
    let member = s.members[by];
    let isAdmin = Boolean(member) && member.role === 'admin';
    let room = function () { return MAX_MEMBERS - Object.keys(s.members).length - Object.keys(s.invites).length; };

    switch (entry.op) {
      case 'create': {
        if (entry.n !== 1) fail('BAD_ENTRY');
        if (typeof entry.salt !== 'string' || !/^[A-Za-z0-9+/]{22}==$/.test(entry.salt)) fail('BAD_ENTRY');
        if (!isKey(entry.bk) || !isKey(entry.kc)) fail('BAD_ENTRY');
        if (groupIdFor(by, entry.salt) !== entry.g) fail('WRONG_GROUP');
        s.members[by] = { role: 'admin', bk: entry.bk, at: 1 };
        s.epoch = 1;
        break;
      }
      case 'invite': {
        if (!isAdmin) fail('NOT_ADMIN');
        if (!isKey(entry.ik) || !isKey(entry.ibk)) fail('BAD_ENTRY');
        if (typeof entry.ih !== 'string' || !HASH_RE.test(entry.ih)) fail('BAD_ENTRY');
        // A box key used twice could never be given a new group key twice
        // (`keys` names each once), and every later key change would be refused.
        if (entry.ibk === entry.ik || boxKeyUsed(s, entry.ibk)) fail('KEY_USED');
        if (s.invites[entry.ik] || s.closed[entry.ik] !== undefined || s.members[entry.ik] || s.gone[entry.ik] !== undefined) fail('KEY_USED');
        if (room() < 1) fail('TOO_MANY');
        s.invites[entry.ik] = { ibk: entry.ibk, at: entry.n, by: by };
        break;
      }
      case 'join': {
        if (!s.invites[by]) fail('NOT_INVITED');
        if (!isKey(entry.mk) || !isKey(entry.bk)) fail('BAD_ENTRY');
        if (s.members[entry.mk] || s.gone[entry.mk] !== undefined || s.invites[entry.mk] || s.closed[entry.mk] !== undefined) fail('KEY_USED');
        // The same for a joiner's box key (its own invitation's box key counts too).
        if (entry.bk === entry.mk || boxKeyUsed(s, entry.bk)) fail('KEY_USED');
        if (checkSig !== false && !sigOk(popText(entry), entry.pop, entry.mk)) fail('BAD_SIGNATURE');
        s.members[entry.mk] = { role: 'member', bk: entry.bk, at: entry.n };
        delete s.invites[by];
        s.closed[by] = entry.n;
        break;
      }
      case 'decline': {
        if (!s.invites[by]) fail('NOT_INVITED');
        delete s.invites[by];
        s.closed[by] = entry.n;
        s.dirty = true;
        break;
      }
      case 'revoke': {
        if (!isAdmin) fail('NOT_ADMIN');
        if (!isKey(entry.ik) || !s.invites[entry.ik]) fail('NOT_INVITED');
        delete s.invites[entry.ik];
        s.closed[entry.ik] = entry.n;
        checkNewKeys(entry, s, state);
        break;
      }
      case 'remove': {
        if (!isAdmin) fail('NOT_ADMIN');
        if (!isKey(entry.who) || !s.members[entry.who] || entry.who === by) fail('NOT_MEMBER');
        delete s.members[entry.who];
        s.gone[entry.who] = entry.n;
        checkNewKeys(entry, s, state);
        break;
      }
      case 'leave': {
        if (!member) fail('NOT_MEMBER');
        let others = Object.keys(s.members).length - 1;
        if (isAdmin && adminsOf(s).length === 1 && others > 0) fail('LAST_ADMIN');
        delete s.members[by];
        s.gone[by] = entry.n;
        s.dirty = true;
        if (others === 0) s.ended = true;
        break;
      }
      case 'rekey': {
        if (!member) fail('NOT_MEMBER');
        // An admin may change the key at any time: it is the way out when a
        // member's key change opened for nobody. Anyone else, only when needed.
        if (!s.dirty && !isAdmin) fail('NOTHING_TO_DO');
        checkNewKeys(entry, s, state);
        break;
      }
      case 'admin': {
        if (!isAdmin) fail('NOT_ADMIN');
        if (!isKey(entry.who) || !s.members[entry.who] || typeof entry.on !== 'boolean') fail('NOT_MEMBER');
        let target = s.members[entry.who];
        if (entry.on) {
          if (target.role === 'admin') fail('NOTHING_TO_DO');
          target.role = 'admin';
        } else {
          if (target.role !== 'admin') fail('NOTHING_TO_DO');
          if (adminsOf(s).length === 1) fail('LAST_ADMIN');
          target.role = 'member';
        }
        break;
      }
      case 'meta': {
        if (!isAdmin) fail('NOT_ADMIN');
        if (entry.eh === undefined) fail('BAD_ENTRY');
        break;
      }
      default:
        fail('BAD_ENTRY');
    }
    s.n = entry.n;
    s.head = hashOf(entry);
    return s;
  }

  /** Fold a whole list from the start. Throws at the first entry that doesn't fit. */
  function fold(g, entries, checkSig) {
    let state = emptyState(g);
    for (let i = 0; i < entries.length; i++) state = apply(state, entries[i], checkSig);
    return state;
  }

  /**
   * May this key read the group's entries, and up to which one?
   * A member or an open invitation: everything. A key that left, was removed,
   * or an invitation that was answered or taken back: up to that entry (so its
   * phone learns what happened), and nothing after. Anyone else: null.
   */
  function readableUpTo(state, key) {
    if (!isKey(key)) return null;
    if (state.members[key] || state.invites[key]) return state.n;
    if (state.gone[key] !== undefined) return state.gone[key];
    if (state.closed[key] !== undefined) return state.closed[key];
    return null;
  }

  /** Is the relay's mark on this entry genuine? markKeys: { key number → public key }. */
  function markOk(entry, markKeys) {
    let sa = entry && entry.sa;
    if (!markShapeOk(sa) || !isObj(markKeys)) return false;
    let key = markKeys[String(sa.k)];
    if (!key) return false;
    return sigOk(markText(entry.g, entry.n, hashOf(entry), sa.t), sa.s, key);
  }

  /**
   * Two lists that differ from entry d on: which one is the group's? The one
   * whose entry d the relay marked first (an entry without a genuine mark
   * loses to one with). 'ours', 'theirs', or null when neither has a mark
   * (nobody can tell: the group is out of step until a marked copy turns up).
   * This is what stops someone who was removed from handing the relay, after
   * it lost its data, the list as it was just before, and going on from there.
   */
  function winnerAt(ours, theirs, markKeys) {
    let a = markOk(ours, markKeys) ? ours.sa.t : null;
    let b = markOk(theirs, markKeys) ? theirs.sa.t : null;
    if (a === null && b === null) return null;
    if (b === null) return 'ours';
    if (a === null) return 'theirs';
    if (a === b) return hashOf(ours) < hashOf(theirs) ? 'ours' : 'theirs';
    return a < b ? 'ours' : 'theirs';
  }

  return {
    VERSION: VERSION,
    MAX_MEMBERS: MAX_MEMBERS,
    MAX_ENTRIES: MAX_ENTRIES,
    ENTRY_RESERVE: ENTRY_RESERVE,
    MAX_ENTRY_CHARS: MAX_ENTRY_CHARS,
    canonical: canonical,
    bodyOf: bodyOf,
    hashOf: hashOf,
    hashText: hashText,
    signText: signText,
    popText: popText,
    readText: readText,
    markText: markText,
    groupIdFor: groupIdFor,
    emptyState: emptyState,
    apply: apply,
    fold: fold,
    adminsOf: adminsOf,
    keyHolders: keyHolders,
    closedBy: closedBy,
    readableUpTo: readableUpTo,
    markOk: markOk,
    winnerAt: winnerAt,
    isKey: isKey,
    isGroupId: function (g) { return typeof g === 'string' && GROUP_RE.test(g); },
  };
}

module.exports = { createRules: createRules, LedgerError: LedgerError, canonical: canonical };
