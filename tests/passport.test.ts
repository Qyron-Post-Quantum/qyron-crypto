import { afterAll, describe, expect, it } from 'vitest';
import { keccak256, zeroAddress, zeroHash, type Hex } from 'viem';
import { signMessage, toHex } from '../src/index.js';
import { encodePqAuthorizationMessage } from '../src/authorization.js';
import { Kind, decodeRecord, encodeRecord, statementHash, type Statement } from '../src/passport/encoding.js';
import { DAY, MAX_PAYMENT, MAX_VALIDITY, RESET_DELAY, paymentOf, reconcileHistories, resolvePassport, sealSnapshot, type ChainEvent, type Resolved } from '../src/passport/resolver.js';
import { acceptLiveProof, challengeHash, issueChallenge, type Challenge, type LiveProofPolicy } from '../src/passport/challenge.js';
import { fromHex } from '../src/bytes.js';
import { ALICE, BOB, CAROL, Sim, W1, W2, a, addr, b, c, ctx, enrolled, recording, resolve, saveVectors } from './passport.sim.js';

afterAll(saveVectors);
const pk = (k: typeof a) => toHex(k.publicKey);

describe('passport encoding', () => {
  const record = () => { const s = new Sim(); return s.build(Kind.ENROLL, { next: a }, { expiresAt: s.t + DAY }); };
  it('round-trips and refuses malformed or non-canonical bytes', () => {
    const r = record();
    expect(encodeRecord(decodeRecord(r))).toBe(r);
    const word = (i: number, v: string) => `0x${r.slice(2, 2 + i * 64)}${v}${r.slice(2 + (i + 1) * 64)}` as Hex;
    const ff = 'f'.repeat(64);
    for (const bad of ['0x', '0x00', `${r}00`, `${r}${'00'.repeat(32)}`, r.slice(0, -64), word(0, ff), word(1, ff), word(3, ff), word(17, ff), word(6, ff), `0x${'00'.repeat(8193)}`] as Hex[])
      expect(() => decodeRecord(bad)).toThrow();
  });
  it('every signed field changes the hash', () => {
    const { statement: s } = decodeRecord(record());
    const other: Partial<Statement> = {
      version: 2, kind: Kind.ROTATE, chainId: 1n, anchor: addr(9), identityRegistry: addr(9), agentId: 1n, owner: addr(9), agentWallet: addr(9), successor: addr(9), successorWallet: addr(9),
      prev: keccak256('0x01'), lineage: 9, keyVersion: 9, epoch: 9n, expiresAt: 9n, target: keccak256('0x01'), rawPk: '0x01',
    };
    const hashes = Object.entries(other).map(([k, v]) => statementHash({ ...s, [k]: v }));
    expect(new Set([statementHash(s), ...hashes]).size).toBe(18);
  });
});

describe('passport enrollment', () => {
  it('enrolls once', () => {
    const s = new Sim();
    expect(s.result.status).toBe('NOT_ENROLLED');
    expect(s.enroll()).toBe(true);
    expect(s.ok).toMatchObject({ status: 'ACTIVE', walletBinding: 'BOUND', continuousFromGenesis: true, enforcement: false });
    expect(s.enroll(b)).toBe(false);
    expect(s.state.pk).toBe(pk(a));
  });
  it('supports identity-only passports and the default mint wallet', () => {
    const s = new Sim();
    s.setWallet(zeroAddress);
    s.enroll();
    expect(s.ok).toMatchObject({ status: 'ACTIVE', walletBinding: 'NONE' });
    const m = new Sim();
    m.events = m.events.slice(0, 1); m.block = 1n; m.wallet = ALICE; // anchored inside the mint callback, before the wallet log
    m.enroll();
    expect(m.ok).toMatchObject({ status: 'ACTIVE', walletBinding: 'BOUND' });
  });
  it('refuses wrong lane, subject, version, kind, owner, wallet, key and lifetime', () => {
    const s = new Sim();
    const exp = { expiresAt: s.t + DAY };
    const bad: Partial<Statement>[] = [
      { version: 2 }, { kind: 0 as Kind }, { kind: Kind.PAYMENT }, { kind: 14 as Kind }, { chainId: 1n }, { anchor: addr(9) }, { identityRegistry: addr(9) }, { agentId: 1n },
      { owner: BOB }, { agentWallet: W2 }, { successor: BOB }, { successorWallet: W2 }, { prev: keccak256('0x01') }, { lineage: 1 }, { keyVersion: 1 }, { epoch: 1n }, { target: keccak256('0x01') },
      { expiresAt: s.t }, { expiresAt: s.t + MAX_VALIDITY + 1n }, { rawPk: '0x' }, { rawPk: `${pk(a)}00` }, { rawPk: `0x${'00'.repeat(1312)}` },
    ];
    for (const over of bad) expect(s.act(Kind.ENROLL, { next: a }, { ...exp, ...over }), JSON.stringify(over, (_k, v) => String(v).slice(0, 20))).toBe(false);
    expect(s.act(Kind.ENROLL, { next: a }, exp, false)).toBe(false);
    expect(s.act(Kind.ENROLL, { next: a, active: a }, exp)).toBe(false); // unused signature slot must be empty
    const good = decodeRecord(s.build(Kind.ENROLL, { next: a }, exp));
    const flip = (h: Hex) => `${h.slice(0, -1)}${h.endsWith('0') ? '1' : '0'}` as Hex;
    expect(s.submit(encodeRecord({ ...good, newSig: flip(good.newSig) }), true)).toBe(false);
    expect(s.submit(encodeRecord({ ...good, newSig: good.newSig.slice(0, -2) as Hex }), true)).toBe(false);
    expect(s.submit(encodeRecord({ ...good, statement: { ...good.statement, rawPk: pk(b) } }), true)).toBe(false); // someone else's key
    expect(s.result.status).toBe('NOT_ENROLLED');
    expect(s.act(Kind.ENROLL, { next: a }, { expiresAt: s.t + MAX_VALIDITY })).toBe(true);
  });
  it('refuses a Vault signature as a passport proof', () => {
    const s = new Sim();
    const good = decodeRecord(s.build(Kind.ENROLL, { next: a }, { expiresAt: s.t + DAY }));
    const msg = encodePqAuthorizationMessage({ chainId: 4663n, vault: addr(9), asset: zeroAddress, recipient: ALICE, amount: 1n, nonce: 0n, deadline: s.t });
    expect(s.submit(encodeRecord({ ...good, newSig: toHex(signMessage(a.seed, msg)) }), true)).toBe(false);
  });
  it('separates missing, burned and unreadable identities', () => {
    const s = new Sim();
    const none = { ...s.history(), events: [] };
    Object.assign(none.checkpoint, { owner: zeroAddress, agentWallet: zeroAddress });
    expect(resolve(none).status).toBe('NOT_FOUND');
    s.enroll();
    s.setWallet(zeroAddress);
    s.transfer(zeroAddress);
    expect(s.ok).toMatchObject({ status: 'BURNED', walletBinding: 'NONE' });
    expect(resolve({ ...none, registryHistory: 'INCOMPLETE' })).toMatchObject({ status: 'UNVERIFIABLE', reason: 'REGISTRY_HISTORY_INCOMPLETE' });
  });
  it('is bound to its chain, anchor, registry and agent', () => {
    const r = new Sim().build(Kind.ENROLL, { next: a }, { expiresAt: 1_800_000_000n + DAY });
    for (const over of [{ chainId: 1n }, { anchor: addr(9) }, { identityRegistry: addr(9) }, { agentId: 1n }])
      expect(new Sim({ ...ctx, ...over }).submit(r, true)).toBe(false);
    expect(new Sim().submit(r, true)).toBe(true);
  });
});

describe('passport ownership and wallet', () => {
  it('keeps W1 to W2 to W1 sticky until owner and PQ key accept', () => {
    const s = enrolled();
    s.setWallet(W1); // same value: not a change
    expect(s.result.status).toBe('ACTIVE');
    s.setWallet(W2); s.setWallet(W1);
    expect(s.ok).toMatchObject({ status: 'WALLET_CHANGED', walletBinding: 'INACTIVE' });
    expect(s.act(Kind.UPDATE_WALLET, { active: b })).toBe(false);
    expect(s.act(Kind.UPDATE_WALLET, { active: a }, {}, false)).toBe(false);
    expect(s.act(Kind.RENEW, { active: a }, { expiresAt: s.t + 360n * DAY })).toBe(false);
    expect(s.act(Kind.UPDATE_WALLET, { active: a })).toBe(true);
    expect(s.ok).toMatchObject({ status: 'ACTIVE', walletBinding: 'BOUND' });
    expect(s.act(Kind.UPDATE_WALLET, { active: a })).toBe(false); // nothing to accept
  });
  it('keeps A to B, A to B to A and A to A sticky', () => {
    for (const path of [[BOB], [BOB, ALICE], [ALICE]]) {
      const s = enrolled();
      for (const to of path) s.transfer(to);
      s.setWallet(W1);
      expect(s.result.status).toBe('OWNER_CHANGED');
      for (const k of [Kind.UPDATE_WALLET, Kind.UNFREEZE]) expect(s.act(k, { active: a })).toBe(false);
      expect(s.act(Kind.RENEW, { active: a }, { expiresAt: s.t + 360n * DAY })).toBe(false);
      expect(s.act(Kind.ROTATE, { active: a, next: b })).toBe(false);
      expect(s.enroll(b)).toBe(false);
    }
  });
});

describe('passport lifecycle', () => {
  it('renews before and after expiry; only a late renewal changes the epoch', () => {
    const s = enrolled();
    expect(s.act(Kind.RENEW, { active: a }, { expiresAt: s.t + 299n * DAY })).toBe(false); // must extend
    expect(s.act(Kind.RENEW, { active: a }, { expiresAt: s.t + 301n * DAY })).toBe(true);
    expect(s.state.epoch).toBe(1n);
    s.wait(301n * DAY);
    expect(s.ok).toMatchObject({ status: 'EXPIRED', walletBinding: 'INACTIVE' });
    expect(s.act(Kind.RENEW, { active: a }, { expiresAt: s.t + DAY })).toBe(true);
    expect(s.state.epoch).toBe(2n);
    expect(s.result.status).toBe('ACTIVE');
  });
  it('freezes by owner or key, and unfreezes only with both', () => {
    for (const byOwner of [true, false]) {
      const s = enrolled();
      expect(s.act(Kind.FREEZE, { active: b }, {}, false)).toBe(false);
      const freeze = s.build(Kind.FREEZE, byOwner ? {} : { active: a });
      expect(s.submit(freeze, byOwner)).toBe(true);
      expect(s.ok).toMatchObject({ status: 'FROZEN', walletBinding: 'INACTIVE' });
      expect(s.act(Kind.UNFREEZE, {})).toBe(false);
      expect(s.act(Kind.UNFREEZE, { active: a }, {}, false)).toBe(false);
      expect(s.act(Kind.UNFREEZE, { active: a })).toBe(true);
      expect(s.submit(freeze, byOwner)).toBe(false); // replay
      expect(s.state).toMatchObject({ frozen: false, epoch: 3n });
    }
  });
  it('rotation needs the owner and both keys', () => {
    const s = enrolled();
    expect(s.act(Kind.ROTATE, { active: b, next: b })).toBe(false);
    expect(s.act(Kind.ROTATE, { next: b })).toBe(false);
    const good = decodeRecord(s.build(Kind.ROTATE, { active: a, next: b }));
    expect(s.submit(encodeRecord({ ...good, newSig: good.activeSig }), true)).toBe(false);
    expect(s.submit(encodeRecord({ ...good, newSig: '0x' }), true)).toBe(false);
    expect(s.submit(encodeRecord(good), false)).toBe(false);
    expect(s.act(Kind.ROTATE, { active: a, next: a })).toBe(false);
    expect(s.submit(encodeRecord(good), true)).toBe(true);
    expect(s.state).toMatchObject({ keyVersion: 2, epoch: 2n, origin: 'GENESIS', pk: pk(b) });
    expect(s.act(Kind.REVOKE, { active: a })).toBe(false); // the replaced key is powerless
    expect(s.act(Kind.REVOKE, { active: b })).toBe(true);
    expect(s.result.status).toBe('REVOKED');
    for (const k of [Kind.UNFREEZE, Kind.FREEZE]) expect(s.act(k, { active: b }, {}, k !== Kind.FREEZE)).toBe(false);
  });
});

describe('passport endorsement', () => {
  it('continues the lineage across exactly one intended transfer', () => {
    const s = enrolled();
    expect(s.endorse()).toBe(true);
    s.transfer(BOB); s.setWallet(W2);
    expect(s.result.status).toBe('OWNER_CHANGED');
    expect(s.accept()).toBe(true);
    expect(s.ok).toMatchObject({ status: 'ACTIVE', continuousFromGenesis: true, walletBinding: 'BOUND' });
    expect(s.state).toMatchObject({ keyVersion: 2, lineage: 1, pk: pk(b) });
  });
  it('allows an identity-only successor and a wallet that was already empty', () => {
    const s = new Sim();
    s.setWallet(zeroAddress); s.enroll();
    expect(s.endorse({ successorWallet: zeroAddress })).toBe(true);
    s.transfer(BOB);
    expect(s.accept()).toBe(true);
    expect(s.ok).toMatchObject({ status: 'ACTIVE', walletBinding: 'NONE' });
  });
  it('refuses an intent made after the transfer, by the wrong key, or for the same key', () => {
    const s = enrolled();
    expect(s.endorse({}, b, c)).toBe(false);
    expect(s.endorse({}, a, a)).toBe(false);
    expect(s.endorse({ successor: zeroAddress })).toBe(false);
    expect(s.endorse({ owner: BOB })).toBe(false); // the current owner is a separate field
    expect(s.act(Kind.ENDORSE_INTENT, { active: a, next: b }, { successor: BOB, successorWallet: W2, expiresAt: s.t + DAY }, false)).toBe(false); // PQ key alone
    expect(s.endorse({ expiresAt: s.t + 31n * DAY })).toBe(false);
    s.transfer(BOB); s.setWallet(W2);
    expect(s.endorse()).toBe(false);
    expect(s.accept()).toBe(false);
    expect(s.result.status).toBe('OWNER_CHANGED');
  });
  const broken: [string, (s: Sim) => void][] = [
    ['wrong successor', (s) => { s.transfer(CAROL); s.setWallet(W2); }],
    ['wrong wallet', (s) => { s.transfer(BOB); s.setWallet(W1); }],
    ['wallet not set', (s) => { s.transfer(BOB); }],
    ['two transfers', (s) => { s.transfer(BOB); s.transfer(ALICE); s.transfer(BOB); s.setWallet(W2); }],
    ['self-transfer after', (s) => { s.transfer(BOB); s.transfer(BOB); s.setWallet(W2); }],
    ['wallet set, unset, set', (s) => { s.transfer(BOB); s.setWallet(W2); s.setWallet(zeroAddress); s.setWallet(W2); }],
    ['wallet unset before transfer', (s) => { s.setWallet(zeroAddress); s.transfer(BOB); s.setWallet(W2); }],
    ['wallet changed before transfer', (s) => { s.setWallet(W2); s.transfer(BOB); s.setWallet(W2); }],
    ['frozen by key before', (s) => { s.act(Kind.FREEZE, { active: a }, {}, false); s.transfer(BOB); s.setWallet(W2); }],
    ['frozen by key after', (s) => { s.transfer(BOB); s.act(Kind.FREEZE, { active: a }, {}, false); s.setWallet(W2); }],
    ['revoked', (s) => { s.act(Kind.REVOKE, { active: a }); s.transfer(BOB); s.setWallet(W2); }],
    ['rotated', (s) => { s.act(Kind.ROTATE, { active: a, next: c }); s.transfer(BOB); s.setWallet(W2); }],
    ['transferred at the deadline', (s) => { s.wait(7n * DAY); s.transfer(BOB); s.setWallet(W2); }],
    ['accepted at the deadline', (s) => { s.transfer(BOB); s.setWallet(W2); s.wait(7n * DAY); }],
  ];
  it.each(broken)('ends on: %s', (_name, run) => {
    const s = enrolled();
    s.endorse();
    const target = s.state.intent!.id;
    run(s);
    expect(s.accept(b, { target })).toBe(false);
    expect(s.result.status).not.toBe('ACTIVE');
  });
  it('binds the successor key and refuses replays and replaced intents', () => {
    const s = enrolled();
    const first = s.build(Kind.ENDORSE_INTENT, { active: a, next: b }, { successor: BOB, successorWallet: W2, expiresAt: s.t + DAY });
    expect(s.submit(first, true)).toBe(true);
    expect(s.submit(first, true)).toBe(false); // duplicate
    const old = s.state.intent!.id;
    expect(s.endorse({}, a, c)).toBe(true); // replacement
    expect(s.submit(first, true)).toBe(false); // the old one cannot come back
    s.transfer(BOB); s.setWallet(W2);
    expect(s.accept(b, { target: old })).toBe(false);
    expect(s.accept(b)).toBe(false);
    expect(s.accept(c)).toBe(true);
  });
});

describe('passport reset', () => {
  const cancel = (s: Sim, target = s.state.reset!.id, over = {}) => s.act(Kind.RESET_CANCEL, { active: a }, { target, ...over });
  it('unchanged owner: the old key can cancel; the request cannot be replayed', () => {
    const s = enrolled();
    const req = s.build(Kind.RESET_REQUEST, { next: b }, { expiresAt: s.t + 300n * DAY });
    expect(s.submit(req, false)).toBe(false);
    expect(s.submit(req, true)).toBe(true);
    expect(s.submit(req, true)).toBe(false);
    expect(s.ok).toMatchObject({ status: 'ACTIVE', resetPending: true });
    expect(cancel(s, keccak256('0x01'))).toBe(false);
    expect(cancel(s)).toBe(true);
    expect(s.submit(req, true)).toBe(false);
    s.wait(RESET_DELAY);
    expect(s.state).toMatchObject({ lineage: 1, reset: null });
  });
  it('is on time one second before readyAt and too late exactly at it', () => {
    for (const [delay, lineage] of [[RESET_DELAY - 1n, 1], [RESET_DELAY, 2]] as const) {
      const s = enrolled();
      s.requestReset();
      const target = s.state.reset!.id;
      s.wait(delay);
      expect(cancel(s, target, { lineage: 1, keyVersion: 1 })).toBe(lineage === 1);
      s.wait(RESET_DELAY);
      expect(s.state.lineage).toBe(lineage);
    }
  });
  it('refuses bad lifetimes, stale requests and the current key', () => {
    const s = enrolled();
    for (const expiresAt of [s.t + RESET_DELAY, s.t + RESET_DELAY + MAX_VALIDITY + 1n, 0n])
      expect(s.act(Kind.RESET_REQUEST, { next: b }, { expiresAt })).toBe(false);
    expect(s.requestReset(a)).toBe(false);
    const stale = s.build(Kind.RESET_REQUEST, { next: b }, { expiresAt: s.t + 300n * DAY });
    s.act(Kind.FREEZE, {});
    expect(s.submit(stale, true)).toBe(false);
  });
  it('ends when the owner or wallet changes', () => {
    for (const change of [(s: Sim) => s.setWallet(W2), (s: Sim) => s.transfer(BOB)]) {
      const s = enrolled();
      s.requestReset(); change(s); s.wait(RESET_DELAY);
      expect(s.state).toMatchObject({ lineage: 1, reset: null });
    }
  });
  it('owner plus active key ends a pending reset', () => {
    const s = enrolled();
    s.requestReset();
    expect(s.act(Kind.RENEW, { active: a }, { expiresAt: s.t + 360n * DAY })).toBe(true);
    expect(s.state.reset).toBeNull();
  });
  it('after REVOKE the old key can still contest but not cancel, in either order', () => {
    for (const contestFirst of [true, false]) {
      const s = enrolled();
      s.requestReset();
      const target = s.state.reset!.id;
      const contest = () => s.act(Kind.RESET_CONTEST, { active: a }, { target });
      if (contestFirst) expect(contest()).toBe(true);
      expect(s.act(Kind.REVOKE, { active: a })).toBe(true);
      expect(cancel(s, target)).toBe(false);
      if (!contestFirst) expect(contest()).toBe(true);
      s.wait(RESET_DELAY);
      expect(s.ok).toMatchObject({ status: 'ACTIVE', contested: true, continuousFromGenesis: false });
    }
  });
  it('after a transfer the old key can contest but not block, and RESET origin is permanent', () => {
    const s = enrolled();
    s.transfer(BOB); s.setWallet(W2);
    expect(s.requestReset()).toBe(true);
    const target = s.state.reset!.id;
    expect(cancel(s, target)).toBe(false);
    expect(s.act(Kind.RESET_CONTEST, { active: a }, { target })).toBe(true);
    expect(s.act(Kind.RESET_CONTEST, { active: a }, { target })).toBe(false);
    expect(s.act(Kind.FREEZE, { active: a }, {}, false)).toBe(true);
    expect(s.act(Kind.REVOKE, { active: a })).toBe(true);
    s.wait(RESET_DELAY);
    expect(s.ok).toMatchObject({ status: 'ACTIVE', continuousFromGenesis: false, contested: true });
    expect(s.state).toMatchObject({ lineage: 2, keyVersion: 1, origin: 'RESET', pk: pk(b) });
    for (const k of [Kind.FREEZE, Kind.REVOKE]) expect(s.act(k, { active: a }, {}, false)).toBe(false);

    expect(s.act(Kind.ENDORSE_INTENT, { active: b, next: c }, { successor: ALICE, successorWallet: W1, expiresAt: s.t + DAY })).toBe(true);
    s.transfer(ALICE); s.setWallet(W1);
    expect(s.accept(c)).toBe(true);
    expect(s.ok).toMatchObject({ status: 'ACTIVE', continuousFromGenesis: false, contested: true });
    expect(s.state).toMatchObject({ origin: 'RESET', lastTransition: 'ENDORSED_TRANSFER' });
  });
  it('activates without a new event and can then expire', () => {
    const s = enrolled();
    s.act(Kind.RESET_REQUEST, { next: b }, { expiresAt: s.t + RESET_DELAY + 1n });
    s.wait(RESET_DELAY);
    expect(s.result.status).toBe('ACTIVE');
    s.wait(1n);
    expect(s.ok).toMatchObject({ status: 'EXPIRED' });
    expect(s.state.lineage).toBe(2);
  });
});

describe('passport history', () => {
  const why = (events: (e: ChainEvent[]) => ChainEvent[], s = enrolled()) => {
    const h = s.history();
    h.events = events(h.events);
    const r = resolve(h);
    expect(r.status).toBe('UNVERIFIABLE');
    return r.status === 'UNVERIFIABLE' ? r.reason : '';
  };
  const busy = () => { const s = enrolled(); s.raw(false, '0xdeadbeef'); s.transfer(BOB); s.setWallet(W2); s.transfer(ALICE); s.raw(true, '0x01'); return s; };
  it('refuses missing, duplicated, reordered and altered logs', () => {
    expect(why((e) => e.slice(0, -1))).toBe('ANCHOR_INCOMPLETE');
    expect(why((e) => e.slice(1))).toBe('WALLET_GAP');
    expect(why((e) => [...e, e.at(-1)!])).toBe('EVENT_ORDER');
    expect(why((e) => [e[0]!, e[2]!, e[1]!, ...e.slice(3)])).toBe('EVENT_ORDER');
    // Dropping one log is caught, except where nothing afterwards depends on it: log 1 repeats the mint default, and
    // log 7 sets a wallet that the next transfer clears again. The second case still must not be usable.
    const s = busy();
    for (let i = 0; i < s.events.length; i++) {
      const drop = (e: ChainEvent[]) => e.filter((_x, j) => j !== i);
      if (i === 1 || i === 7) expect(resolve({ ...s.history(), events: drop(s.events) }).status).toBe('OWNER_CHANGED');
      else why(drop, s);
    }
    expect(why((e) => e.map((x) => (x.type === 'anchored' ? { ...x, sender: BOB } : x)))).toBe('ANCHOR_HEAD');
    expect(why((e) => e.map((x) => (x.type === 'anchored' ? { ...x, timestamp: x.timestamp - 1n } : x)))).toBe('EVENT_ORDER');
    expect(why((e) => e.map((x, i) => (i === 1 ? { ...x, blockHash: zeroHash } : x)))).toBe('BLOCK_MISMATCH');
  });
  it('detects a hidden transfer pair through the next anchor or the wallet', () => {
    expect(why((e) => e.filter((x) => !(x.type === 'transfer' && x.to === BOB)), busy())).toBe('TRANSFER_GAP');
    expect(why((e) => e.filter((x) => x.block < 5n || x.type === 'anchored'), busy())).toBe('WALLET_GAP');
  });
  it('requires a wallet clear before each transfer', () => {
    const s = enrolled(); s.transfer(BOB);
    expect(why((e) => e.filter((_x, i) => i !== e.length - 2), s)).toBe('WALLET_CLEAR_MISSING');
  });
  it('refuses wrong checkpoints, registry upgrades and single providers', () => {
    const s = enrolled();
    const cp = (over: object) => { const h = s.history(); Object.assign(h.checkpoint, over); return resolve(h); };
    expect(cp({ owner: BOB })).toMatchObject({ reason: 'OWNER_MISMATCH' });
    expect(cp({ agentWallet: W2 })).toMatchObject({ reason: 'WALLET_MISMATCH' });
    expect(cp({ relayLane: { count: 1n, head: zeroHash } })).toMatchObject({ reason: 'ANCHOR_INCOMPLETE' });
    expect(cp({ registryImplementation: addr(9) })).toMatchObject({ reason: 'REGISTRY_CHANGED' });
    expect(cp({ block: 0n })).toMatchObject({ reason: 'BEYOND_CHECKPOINT' });
    expect(cp({ block: s.block })).toMatchObject({ reason: 'BLOCK_MISMATCH' }); // another hash for a block we have logs from
    const { registryHistory: _, ...read } = s.history();
    expect(resolve(reconcileHistories([read]))).toMatchObject({ reason: 'SINGLE_PROVIDER' });
    expect(resolve(reconcileHistories([read]), { allowSingleProvider: true })).toMatchObject({ status: 'ACTIVE', registryHistory: 'SINGLE_PROVIDER' });
    expect(resolve(reconcileHistories([read, structuredClone(read)]))).toMatchObject({ status: 'ACTIVE' });
    expect(resolve(reconcileHistories([read, { ...read, events: read.events.slice(0, -1) }]))).toMatchObject({ reason: 'REGISTRY_HISTORY_INCOMPLETE' });
  });
  it('ignores malformed relay spam but stops at its limits', () => {
    const s = enrolled();
    for (const r of ['0xdeadbeef', '0x00', `0x${'ff'.repeat(8192)}`, `0x${'00'.repeat(700)}`] as Hex[]) s.raw(false, r);
    expect(s.state.rejectedRecords).toBe(4);
    expect(s.result.status).toBe('ACTIVE');
    expect(resolve(s.history(), { maxEvents: 3 })).toMatchObject({ reason: 'EVENT_LIMIT' });
    expect(resolve(s.history(), { maxVerifications: 0 })).toMatchObject({ reason: 'VERIFICATION_LIMIT' });
    expect(resolve(s.history(), { verify: () => { throw new Error('down'); } })).toMatchObject({ reason: 'VERIFIER_UNAVAILABLE' });
  });
});

describe('passport resume', () => {
  const secret = new Uint8Array(32).fill(9);
  const long = () => {
    const s = enrolled();
    s.requestReset(); s.wait(RESET_DELAY); // one virtual activation
    s.act(Kind.RENEW, { active: b }, { expiresAt: s.t + 350n * DAY });
    s.act(Kind.ENDORSE_INTENT, { active: b, next: c }, { successor: BOB, successorWallet: W2, expiresAt: s.t + DAY });
    s.raw(false, '0x00');
    s.transfer(BOB); s.setWallet(W2);
    s.accept(c);
    return s;
  };
  it('equals a full replay from every block', () => {
    const s = long();
    const full = s.history();
    const want = resolve(full);
    const end = Number(full.checkpoint.block);
    for (let cut = 1; cut < end; cut++) {
      const seen = full.events.filter((e) => e.block <= BigInt(cut));
      const at = partial(s, cut);
      const first = resolvePassport(ctx, { ...full, events: seen, checkpoint: at });
      expect(first.status).not.toBe('UNVERIFIABLE');
      const snapshot = sealSnapshot(ctx, first, secret);
      const rest = { ...full, events: full.events.filter((e) => e.block > BigInt(cut)) };
      expect(resolvePassport(ctx, rest, { resume: { snapshot, key: secret, canonicalBlockHash: at.blockHash } })).toEqual(want);
    }
  });
  /** Checkpoint values as they were at the end of block `cut`. */
  function partial(s: Sim, cut: number) {
    const seen = s.events.filter((e) => e.block <= BigInt(cut));
    const cp = s.history().checkpoint;
    const last = seen.at(-1)!;
    Object.assign(cp, { block: BigInt(cut), blockHash: last.blockHash, timestamp: last.timestamp, ownerLane: { count: 0n, head: zeroHash }, relayLane: { count: 0n, head: zeroHash } });
    for (const e of seen) {
      if (e.type === 'transfer') { cp.owner = e.to; if (e.from === zeroAddress) cp.agentWallet = e.to; }
      else if (e.type === 'wallet') cp.agentWallet = e.wallet;
      else cp[e.ownerLane ? 'ownerLane' : 'relayLane'] = { count: e.index + 1n, head: e.head };
    }
    return cp;
  }
  it('refuses tampered, foreign, reorged and mismatched snapshots', () => {
    const s = enrolled();
    const h = s.history();
    const snapshot = sealSnapshot(ctx, s.result, secret);
    const hash = h.checkpoint.blockHash;
    const go = (over = {}, context = ctx, hist = {}) => resolvePassport(context, { ...h, events: [], ...hist }, { resume: { snapshot, key: secret, canonicalBlockHash: hash, ...over } });
    expect(go().status).toBe('ACTIVE');
    expect(go({ snapshot: { ...snapshot, body: snapshot.body.replace('"frozen":false', '"frozen":true') } })).toMatchObject({ reason: 'SNAPSHOT_INVALID' });
    expect(go({ snapshot: { ...snapshot, mac: '0x' } })).toMatchObject({ reason: 'SNAPSHOT_INVALID' });
    expect(go({ key: new Uint8Array(32) })).toMatchObject({ reason: 'SNAPSHOT_INVALID' });
    expect(go({}, { ...ctx, agentId: 1n })).toMatchObject({ reason: 'SNAPSHOT_INVALID' });
    expect(go({}, { ...ctx, anchor: addr(9) })).toMatchObject({ reason: 'SNAPSHOT_INVALID' });
    expect(go({ canonicalBlockHash: zeroHash })).toMatchObject({ reason: 'SNAPSHOT_REORG' });
    expect(go({}, ctx, { registryHistory: 'SINGLE_PROVIDER' })).toMatchObject({ status: 'UNVERIFIABLE' });
    expect(go({}, ctx, { checkpoint: { ...h.checkpoint, block: 1n } })).toMatchObject({ reason: 'SNAPSHOT_AHEAD' });
    expect(go({}, ctx, { events: h.events })).toMatchObject({ reason: 'EVENT_ORDER' });
  });
});

describe('passport random walks', () => {
  it('keep the invariants (seeded; final states are cross-checked by the second resolver)', () => {
    let seed = 0x51f0;
    const rnd = (n: number) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 8) % n; };
    const pick = <T,>(xs: readonly T[]) => xs[rnd(xs.length)]!;
    const seen = new Set<string>();
    for (let walk = 0; walk < 60; walk++) {
      const s = new Sim();
      recording.on = false;
      s.enroll();
      let prev = s.state;
      for (let step = 0; step < 14; step++) {
        const old = pick([a, b, c]), next = pick([a, b, c]), lane = rnd(5) > 0;
        const moved = rnd(3) === 0 ? pick(['transfer', 'wallet'] as const) : null;
        if (moved === 'transfer') s.transfer(pick([ALICE, BOB]));
        else if (moved === 'wallet') s.setWallet(pick([W1, W2, zeroAddress]));
        else switch (rnd(12)) {
          case 0: s.endorse({ successor: pick([ALICE, BOB]), successorWallet: pick([W1, W2, zeroAddress]) }, old, next); break;
          case 1: case 2: s.accept(next); break;
          case 3: case 4: s.requestReset(next); break;
          case 5: s.act(Kind.RESET_CANCEL, { active: old }, { target: s.state.reset?.id ?? zeroHash }); break;
          case 6: s.act(Kind.RESET_CONTEST, { active: old }, { target: s.state.reset?.id ?? zeroHash }); break;
          case 7: s.act(Kind.ROTATE, { active: old, next }, {}, lane); break;
          case 8: s.act(Kind.UPDATE_WALLET, { active: old }, {}, lane); break;
          case 9: s.act(pick([Kind.FREEZE, Kind.REVOKE]), { active: old }, {}, false); break;
          case 10: s.act(Kind.UNFREEZE, { active: old }, {}, lane); break;
          case 11: s.act(Kind.RENEW, { active: old }, { expiresAt: s.t + 360n * DAY }, lane); break;
        }
        if (rnd(4) === 0) s.wait(pick([DAY, 8n * DAY, RESET_DELAY, 320n * DAY]));
        const r = s.ok, now = r.state;
        seen.add(r.status);
        expect(now.epoch >= prev.epoch && now.lineage - prev.lineage >= 0 && now.lineage - prev.lineage <= 1).toBe(true);
        if (prev.origin === 'RESET') expect(now.origin).toBe('RESET');
        if (now.lineage === prev.lineage && prev.contested) expect(now.contested).toBe(true);
        if (now.lineage === prev.lineage && prev.revoked) expect(now.revoked).toBe(true);
        if (moved === 'transfer' && now.lineage === prev.lineage) expect(r.status).not.toBe('ACTIVE');
        if (now.lineage === prev.lineage && now.pk !== prev.pk) expect(['ROTATE', 'ENDORSED_TRANSFER']).toContain(now.lastTransition);
        prev = now;
      }
      recording.on = true;
      s.result;
    }
    expect([...seen].sort()).toEqual(['ACTIVE', 'EXPIRED', 'FROZEN', 'OWNER_CHANGED', 'REVOKED', 'WALLET_CHANGED']);
  }, 60_000);
});

describe('passport live proof', () => {
  const policy: LiveProofPolicy = { audience: 'https://consumer.example', purpose: 'login', maxCheckpointAge: 3600n };
  const store = () => { const used = new Set<Hex>(); return (n: Hex) => (used.has(n) ? false : !!used.add(n)); };
  const sign = (ch: Challenge, k = a) => toHex(signMessage(k.seed, fromHex(challengeHash(ch))));
  const setup = (s = enrolled()) => { const p = s.ok; return { s, p, ch: issueChallenge(p, policy.audience, policy.purpose, s.t) }; };
  const reason = async (p: Resolved, ch: Challenge, over: { sig?: Hex; now?: bigint; policy?: Partial<LiveProofPolicy> } = {}) => {
    const r = await acceptLiveProof(p, ch, over.sig ?? sign(ch), over.now ?? ch.issuedAt, { ...policy, ...over.policy }, store());
    return r.ok ? 'OK' : r.reason;
  };
  it('accepts once, even when two requests race', async () => {
    const { p, ch } = setup();
    const consume = store();
    const go = () => acceptLiveProof(p, ch, sign(ch), ch.issuedAt, policy, consume);
    expect((await Promise.all([go(), go(), go()])).filter((r) => r.ok)).toHaveLength(1);
    expect(await go()).toEqual({ ok: false, reason: 'NONCE_USED' });
  });
  it('refuses the wrong audience, purpose, subject, key, time or window', async () => {
    const { p, ch } = setup();
    const change = (over: Partial<Challenge>) => reason(p, { ...ch, ...over });
    expect(await change({})).toBe('OK');
    expect(await change({ audience: 'https://evil.example' })).toBe('WRONG_AUDIENCE');
    expect(await change({ purpose: 'pay' })).toBe('WRONG_PURPOSE');
    expect(await change({ passportId: 'x' })).toBe('WRONG_SUBJECT');
    expect(await change({ anchor: addr(9) })).toBe('WRONG_SUBJECT');
    expect(await change({ credential: zeroHash })).toBe('OLD_CREDENTIAL');
    expect(await change({ epoch: 0n })).toBe('OLD_CREDENTIAL');
    expect(await change({ expiresAt: ch.issuedAt + 301n })).toBe('BAD_WINDOW');
    expect(await reason(p, ch, { now: ch.expiresAt })).toBe('EXPIRED');
    expect(await reason(p, ch, { now: p.asOfTimestamp + 3601n })).toBe('STALE_CHECKPOINT');
    expect(await reason(p, ch, { sig: sign(ch, b) })).toBe('BAD_SIGNATURE');
    expect(await reason(p, ch, { sig: '0x00' })).toBe('BAD_SIGNATURE');
    expect(await reason(p, ch, { sig: sign({ ...ch, nonce: zeroHash }) })).toBe('BAD_SIGNATURE');
  });
  it('a failed proof does not use up the nonce', async () => {
    const { p, ch } = setup();
    const consume = store();
    expect((await acceptLiveProof(p, ch, sign(ch, b), ch.issuedAt, policy, consume)).ok).toBe(false);
    expect((await acceptLiveProof(p, ch, sign(ch), ch.issuedAt, policy, consume)).ok).toBe(true);
  });
  it('refuses every unusable credential and challenges from before a change', async () => {
    const { s, ch } = setup();
    s.act(Kind.ROTATE, { active: a, next: b });
    expect(await reason(s.ok, ch)).toBe('OLD_CREDENTIAL');
    s.act(Kind.FREEZE, {});
    expect(await reason(s.ok, ch)).toBe('STATUS_FROZEN');
    s.act(Kind.REVOKE, { active: b });
    expect(await reason(s.ok, ch)).toBe('STATUS_REVOKED');
    const near = new Sim();
    near.act(Kind.ENROLL, { next: a }, { expiresAt: near.t + 100n });
    expect(await reason(near.ok, issueChallenge(near.ok, policy.audience, policy.purpose, near.t))).toBe('EXPIRED'); // would outlive the credential
    expect(await reason(near.ok, issueChallenge(near.ok, policy.audience, policy.purpose, near.t, 100n))).toBe('OK');
    expect((await acceptLiveProof({ id: 'x', status: 'UNVERIFIABLE', reason: '' }, ch, '0x', 0n, policy, store())).ok).toBe(false);
  });
  it('needs opt-in for pending, reset and contested credentials', async () => {
    const s = enrolled();
    s.requestReset();
    let { p, ch } = setup(s);
    expect(await reason(p, ch)).toBe('RESET_PENDING');
    expect(await reason(p, ch, { policy: { allowPendingReset: true } })).toBe('OK');
    s.act(Kind.RESET_CONTEST, { active: a }, { target: s.state.reset!.id });
    s.wait(RESET_DELAY - 10n);
    ({ p, ch } = setup(s));
    expect(await reason(p, ch, { now: s.t + 10n, policy: { allowPendingReset: true } })).toBe('STALE_CHECKPOINT'); // replaced since
    s.wait(10n);
    ({ p, ch } = setup(s));
    const sig = sign(ch, b);
    expect(await reason(p, ch, { sig })).toBe('RESET_LINEAGE');
    expect(await reason(p, ch, { sig, policy: { allowReset: true } })).toBe('CONTESTED');
    expect(await reason(p, ch, { sig, policy: { allowReset: true, allowContested: true } })).toBe('OK');
  });
});

describe('passport payment address', () => {
  const [PAY, EVIL] = [addr(0x7001), addr(0x7666)];
  it('needs the owner wallet and the active key, and leaves the credential record chain alone', () => {
    const s = enrolled(), before = s.state;
    expect(paymentOf(s.ok)).toBeNull();
    expect(s.pay(EVIL, {}, b)).toBe(false); // a stolen owner wallet without the key
    expect(s.act(Kind.PAYMENT, { active: a }, { successor: EVIL, expiresAt: s.t + DAY }, false)).toBe(false); // a stolen key without the owner wallet
    expect(s.pay(PAY)).toBe(true);
    expect(paymentOf(s.ok)).toEqual({ payTo: PAY, expiresAt: s.t + 90n * DAY });
    expect(s.state).toMatchObject({ last: before.last, epoch: before.epoch, lastTransition: 'ENROLL', pk: before.pk });
    expect(s.act(Kind.RENEW, { active: a }, { expiresAt: s.t + 301n * DAY })).toBe(true);
    expect(paymentOf(s.ok)?.payTo).toBe(PAY);
  });
  it('refuses other fields, long lifetimes and agents without a key', () => {
    expect(new Sim().pay(PAY)).toBe(false);
    const s = enrolled();
    for (const over of [{ successor: zeroAddress }, { successorWallet: W2 }, { target: keccak256('0x01') }, { expiresAt: s.t }, { expiresAt: 0n }, { expiresAt: s.t + MAX_PAYMENT + 1n }, { rawPk: pk(a) }, { prev: zeroHash }, { epoch: 0n }, { owner: BOB }, { agentWallet: W2 }, { chainId: 1n }, { agentId: 1n }] as Partial<Statement>[])
      expect(s.pay(PAY, over), Object.keys(over)[0]).toBe(false);
    s.wait(299n * DAY);
    expect(s.pay(PAY, { expiresAt: s.t + 2n * DAY })).toBe(false); // longer than the key itself
    expect(s.pay(PAY, { expiresAt: s.t + DAY })).toBe(true);
  });
  it('a tampered address or a replayed older record does not count', () => {
    const s = enrolled();
    const first = s.build(Kind.PAYMENT, { active: a }, { successor: PAY, expiresAt: s.t + 90n * DAY }), d = decodeRecord(first);
    expect(s.submit(encodeRecord({ ...d, statement: { ...d.statement, successor: EVIL } }), true)).toBe(false);
    expect(s.submit(first, true)).toBe(true);
    expect(s.submit(first, true)).toBe(false);
    expect(s.pay(W2)).toBe(true);
    expect(s.submit(first, true)).toBe(false); // back to the old address with the old signature
    expect(paymentOf(s.ok)?.payTo).toBe(W2);
    expect(s.pay(PAY)).toBe(true); // the owner can return to it with a new signature
    expect(paymentOf(s.ok)?.payTo).toBe(PAY);
  });
  it('ends at expiry and with every owner, wallet, key or status change', () => {
    const end: Record<string, (s: Sim) => void> = {
      expiry: (s) => s.wait(90n * DAY), sale: (s) => s.transfer(BOB), 'sale and back': (s) => { s.transfer(BOB); s.transfer(ALICE); }, wallet: (s) => { s.setWallet(W2); s.act(Kind.UPDATE_WALLET, { active: a }); },
      rotate: (s) => { s.act(Kind.ROTATE, { active: a, next: b }); }, revoke: (s) => { s.act(Kind.REVOKE, { active: a }); }, freeze: (s) => { s.act(Kind.FREEZE, {}); }, unfreeze: (s) => { s.act(Kind.FREEZE, {}); s.act(Kind.UNFREEZE, { active: a }); },
      'endorsed sale': (s) => { s.endorse(); s.transfer(BOB); s.setWallet(W2); s.accept(); }, reset: (s) => { s.requestReset(); s.wait(RESET_DELAY); },
    };
    const after: Record<string, string> = {};
    for (const [name, act] of Object.entries(end)) {
      const s = enrolled(); expect(s.pay(PAY)).toBe(true); act(s);
      expect(paymentOf(s.ok), name).toBeNull(); after[name] = s.ok.status;
      if (name === 'rotate') { expect(s.pay(W2)).toBe(false); expect(s.pay(W2, {}, b)).toBe(true); expect(paymentOf(s.ok)?.payTo).toBe(W2); }
    }
    expect(after).toEqual({ expiry: 'ACTIVE', sale: 'OWNER_CHANGED', 'sale and back': 'OWNER_CHANGED', wallet: 'ACTIVE', rotate: 'ACTIVE', revoke: 'REVOKED', freeze: 'FROZEN', unfreeze: 'ACTIVE', 'endorsed sale': 'ACTIVE', reset: 'ACTIVE' });
  });
  it('one second decides at the exact expiry', () => {
    const s = enrolled(); s.pay(PAY); s.wait(90n * DAY - 1n); expect(paymentOf(s.ok)?.payTo).toBe(PAY); s.wait(1n); expect(paymentOf(s.ok)).toBeNull();
  });
});
