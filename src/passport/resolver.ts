import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hexToBytes, size, stringToBytes, zeroAddress, zeroHash, type Address, type Hex } from 'viem';
import { toHex } from '../bytes.js';
import { isDegeneratePublicKey } from '../keys.js';
import { PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from '../params.js';
import { verifySignature } from '../signatures.js';
import { Kind, decodeRecord, laneHead, passportId, statementHash, type PassportRecord } from './encoding.js';

/**
 * Deterministic Passport credential resolver. Pure: no network, no clock. Anything missing, inconsistent or over a
 * limit gives UNVERIFIABLE, never ACTIVE. Rules and open decisions: docs/PASSPORT_ANCHOR_SPEC.md.
 */
export const RESOLVER_VERSION = 2; // 2: PAYMENT
export const DAY = 86_400n;
export const RESET_DELAY = 30n * DAY;
export const MAX_VALIDITY = 365n * DAY;
export const MAX_INTENT = 30n * DAY;
export const MAX_PAYMENT = 90n * DAY;

/** Returns false for an invalid signature. Throwing means the verifier is unavailable. */
export type PqVerify = (pk: Uint8Array, msg: Uint8Array, sig: Uint8Array) => boolean;
export type Context = {
  chainId: bigint; anchor: Address; identityRegistry: Address; agentId: bigint;
  registryImplementation: Address; // the reviewed implementation behind the registry proxy
};

/** Position and block data must come from finalized receipts, never from the record sender. */
type Base = { block: bigint; blockHash: Hex; txIndex: number; logIndex: number; timestamp: bigint };
export type AnchoredEvent = Base & {
  type: 'anchored'; ownerLane: boolean; sender: Address; index: bigint;
  owner: Address; agentWallet: Address; head: Hex; record: Hex;
};
export type ChainEvent =
  | (Base & { type: 'transfer'; from: Address; to: Address })
  | (Base & { type: 'wallet'; wallet: Address }) // MetadataSet with key "agentWallet"; empty value = zero address
  | AnchoredEvent;

type Lane = { count: bigint; head: Hex };
export type Checkpoint = {
  block: bigint; blockHash: Hex; timestamp: bigint; // finalized block
  owner: Address; // zero only when ownerOf reverted with ERC721NonexistentToken; any other read error is INCOMPLETE
  agentWallet: Address; registryImplementation: Address; ownerLane: Lane; relayLane: Lane;
};
export type RegistryHistory = 'PROVIDERS_AGREE' | 'SINGLE_PROVIDER' | 'INCOMPLETE';
export type History = { events: ChainEvent[]; registryHistory: RegistryHistory; checkpoint: Checkpoint };

export type State = {
  owner: Address; wallet: Address; minted: boolean; ownerLane: Lane; relayLane: Lane;
  lineage: number; keyVersion: number; epoch: bigint;
  origin: 'GENESIS' | 'RESET' | null; lastTransition: string | null;
  last: Hex; pk: Hex; expiresAt: bigint; frozen: boolean; revoked: boolean;
  ownerStale: boolean; walletStale: boolean; contested: boolean; rejectedRecords: number;
  intent: null | {
    id: Hex; successor: Address; wallet: Address; pk: Hex; deadline: bigint;
    // SIGNED -> CLEARING (registry cleared the wallet) -> TRANSFERRED -> READY
    phase: 'SIGNED' | 'CLEARING' | 'TRANSFERRED' | 'READY';
  };
  /** The newest signed payment address, kept when it no longer counts so that an old one cannot return. Read it with paymentOf. */
  payment: null | { id: Hex; payTo: Address; expiresAt: bigint; epoch: bigint };
  reset: null | { id: Hex; pk: Hex; owner: Address; wallet: Address; readyAt: bigint; expiresAt: bigint; contested: boolean };
};

export type Status =
  | 'NOT_FOUND' | 'BURNED' | 'NOT_ENROLLED' | 'ACTIVE' | 'FROZEN' | 'REVOKED' | 'EXPIRED' | 'OWNER_CHANGED' | 'WALLET_CHANGED';
export type Resolved = {
  id: string; anchor: Address; status: Status; state: State;
  continuousFromGenesis: boolean; contested: boolean; resetPending: boolean;
  /** BOUND = usable now. INACTIVE = a wallet was bound, but the credential is not active. */
  walletBinding: 'BOUND' | 'INACTIVE' | 'NONE';
  /** Provider agreement is not proof that the history is complete. */
  registryHistory: 'PROVIDERS_AGREE' | 'SINGLE_PROVIDER';
  enforcement: false; asOfBlock: bigint; asOfBlockHash: Hex; asOfTimestamp: bigint;
};
export type Resolution = Resolved | { id: string; status: 'UNVERIFIABLE'; reason: string };

export type SealedSnapshot = { body: string; mac: Hex };
export type ResolveOptions = {
  /** Development only: lets one provider's history produce a result. */
  allowSingleProvider?: boolean;
  /** Continue from a snapshot sealed with the same local key. `canonicalBlockHash` is the snapshot block's hash, read again now. */
  resume?: { snapshot: SealedSnapshot; key: Uint8Array; canonicalBlockHash: Hex };
  maxEvents?: number; maxVerifications?: number; verify?: PqVerify;
  /** Filled with what each event did, for display. */
  trace?: TraceEntry[];
};
export type TraceEntry = { what: string; accepted: boolean; timestamp: bigint; block: bigint | null };

class HistoryError extends Error {}
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const isZero = (a: string) => BigInt(a) === 0n;
function must(ok: boolean, why: string): asserts ok { if (!ok) throw new HistoryError(why); }

const initial = (): State => ({
  owner: zeroAddress, wallet: zeroAddress, minted: false,
  ownerLane: { count: 0n, head: zeroHash }, relayLane: { count: 0n, head: zeroHash },
  lineage: 0, keyVersion: 0, epoch: 0n, origin: null, lastTransition: null,
  last: zeroHash, pk: '0x', expiresAt: 0n, frozen: false, revoked: false,
  ownerStale: false, walletStale: false, contested: false, rejectedRecords: 0, intent: null, payment: null, reset: null,
});

export function resolvePassport(ctx: Context, history: History, opts: ResolveOptions = {}): Resolution {
  const id = passportId(ctx.chainId, ctx.identityRegistry, ctx.agentId);
  const { events, checkpoint: cp, registryHistory } = history;
  try {
    must(registryHistory === 'PROVIDERS_AGREE' || registryHistory === 'SINGLE_PROVIDER', 'REGISTRY_HISTORY_INCOMPLETE');
    must(registryHistory === 'PROVIDERS_AGREE' || opts.allowSingleProvider === true, 'SINGLE_PROVIDER');
    must(same(cp.registryImplementation, ctx.registryImplementation), 'REGISTRY_CHANGED');
    must(events.length <= (opts.maxEvents ?? 10_000), 'EVENT_LIMIT');
    let budget = opts.maxVerifications ?? 5_000;
    const verify: PqVerify = (pk, msg, sig) => {
      must(budget-- > 0, 'VERIFICATION_LIMIT');
      try { return (opts.verify ?? verifySignature)(pk, msg, sig); } catch { throw new HistoryError('VERIFIER_UNAVAILABLE'); }
    };

    let s = initial();
    let prev: Base | undefined;
    if (opts.resume) {
      const snap = openSnapshot(ctx, registryHistory, opts.resume);
      must(snap.block <= cp.block, 'SNAPSHOT_AHEAD');
      must(events.every((e) => e.block > snap.block), 'EVENT_ORDER');
      must(cp.block > snap.block || same(cp.blockHash, snap.blockHash), 'SNAPSHOT_REORG');
      must(cp.timestamp >= snap.timestamp, 'EVENT_ORDER');
      s = snap.state;
      prev = { block: snap.block, blockHash: snap.blockHash, txIndex: 0, logIndex: 0, timestamp: snap.timestamp };
    }

    for (const e of events) {
      if (prev) checkOrder(e, prev);
      must(e.block <= cp.block && e.timestamp <= cp.timestamp, 'BEYOND_CHECKPOINT');
      must(e.block !== cp.block || (same(e.blockHash, cp.blockHash) && e.timestamp === cp.timestamp), 'BLOCK_MISMATCH');
      // A wallet clear belongs to a transfer only if the very next log of the same transaction is that transfer.
      if (s.intent?.phase === 'CLEARING' &&
        !(e.type === 'transfer' && e.block === prev?.block && e.txIndex === prev.txIndex && e.logIndex === prev.logIndex + 1)) s.intent = null;
      prev = e;
      activateReset(s, e.timestamp, opts.trace); // events at readyAt come after activation
      const step = (what: string, accepted = true) => opts.trace?.push({ what, accepted, timestamp: e.timestamp, block: e.block });
      if (e.type === 'transfer') { onTransfer(s, e.from, e.to, e.timestamp); step(isZero(e.from) ? 'MINT' : isZero(e.to) ? 'BURN' : 'TRANSFER'); }
      else if (e.type === 'wallet') { onWallet(s, e.wallet); step('WALLET'); }
      else {
        const kind = onAnchored(ctx, s, e, verify);
        if (!kind) s.rejectedRecords++;
        step(kind ?? 'RECORD', kind !== null);
      }
    }
    if (s.intent?.phase === 'CLEARING') s.intent = null;
    activateReset(s, cp.timestamp, opts.trace);

    must(same(s.owner, cp.owner), 'OWNER_MISMATCH');
    must(same(s.wallet, cp.agentWallet), 'WALLET_MISMATCH');
    for (const lane of ['ownerLane', 'relayLane'] as const)
      must(s[lane].count === cp[lane].count && same(s[lane].head, cp[lane].head), 'ANCHOR_INCOMPLETE');

    const status = statusOf(s, cp.timestamp);
    return {
      id, anchor: ctx.anchor, status, state: s,
      continuousFromGenesis: s.origin === 'GENESIS', contested: s.contested, resetPending: s.reset !== null,
      walletBinding: s.lineage === 0 || isZero(s.wallet) ? 'NONE' : status === 'ACTIVE' ? 'BOUND' : 'INACTIVE',
      registryHistory, enforcement: false, asOfBlock: cp.block, asOfBlockHash: cp.blockHash, asOfTimestamp: cp.timestamp,
    };
  } catch (err) {
    return { id, status: 'UNVERIFIABLE', reason: err instanceof HistoryError ? err.message : 'INTERNAL_ERROR' };
  }
}

/** The payment address the current owner and the active key both signed, or null. Any owner, wallet or key change ends it. */
export function paymentOf(r: Resolution): { payTo: Address; expiresAt: bigint } | null {
  if (r.status !== 'ACTIVE') return null;
  const p = r.state.payment;
  return p && p.epoch === r.state.epoch && r.asOfTimestamp < p.expiresAt ? { payTo: p.payTo, expiresAt: p.expiresAt } : null;
}

/** Joins the same history read from independent providers. Any difference makes it INCOMPLETE. */
export function reconcileHistories(reads: readonly Omit<History, 'registryHistory'>[]): History {
  const [first] = reads;
  if (!first) throw new Error('no history');
  const text = (h: Omit<History, 'registryHistory'>) => toJson({ events: h.events, checkpoint: h.checkpoint }).toLowerCase();
  const agree = reads.every((h) => text(h) === text(first));
  return { events: first.events, checkpoint: first.checkpoint, registryHistory: !agree ? 'INCOMPLETE' : reads.length > 1 ? 'PROVIDERS_AGREE' : 'SINGLE_PROVIDER' };
}

function checkOrder(e: Base, prev: Base) {
  if (e.block === prev.block) {
    must(e.txIndex >= prev.txIndex && e.logIndex > prev.logIndex, 'EVENT_ORDER'); // logIndex counts across the whole block
    must(same(e.blockHash, prev.blockHash) && e.timestamp === prev.timestamp, 'BLOCK_MISMATCH');
  } else must(e.block > prev.block && e.timestamp >= prev.timestamp, 'EVENT_ORDER');
}

function statusOf(s: State, now: bigint): Status {
  if (isZero(s.owner)) return s.minted ? 'BURNED' : 'NOT_FOUND';
  if (s.lineage === 0) return 'NOT_ENROLLED';
  if (s.revoked) return 'REVOKED';
  if (s.ownerStale) return 'OWNER_CHANGED';
  if (s.frozen) return 'FROZEN';
  if (s.walletStale) return 'WALLET_CHANGED';
  return now >= s.expiresAt ? 'EXPIRED' : 'ACTIVE';
}

function activateReset(s: State, now: bigint, trace?: TraceEntry[]) {
  const r = s.reset;
  if (!r || now < r.readyAt) return;
  must(same(r.owner, s.owner) && same(r.wallet, s.wallet), 'RESET_SNAPSHOT'); // onTransfer/onWallet end the reset first
  trace?.push({ what: 'RESET', accepted: true, timestamp: r.readyAt, block: null }); // computed, not an on-chain event
  Object.assign(s, {
    lineage: s.lineage + 1, keyVersion: 1, epoch: s.epoch + 1n, origin: 'RESET', lastTransition: 'RESET',
    last: r.id, pk: r.pk, expiresAt: r.expiresAt, frozen: false, revoked: false,
    ownerStale: false, walletStale: false, contested: r.contested, intent: null, reset: null,
  } satisfies Partial<State>);
}

function onTransfer(s: State, from: Address, to: Address, now: bigint) {
  must(same(from, s.owner) && !(isZero(from) && isZero(to)), 'TRANSFER_GAP');
  must(isZero(from) || isZero(to) || isZero(s.wallet), 'WALLET_CLEAR_MISSING'); // the registry clears it first
  s.owner = to;
  if (isZero(from)) { s.minted = true; s.wallet = to; } // the registry binds the wallet to the owner at mint
  if (s.lineage === 0) return;
  s.ownerStale = true;
  s.epoch++;
  s.reset = null;
  const i = s.intent;
  if (i && (i.phase === 'SIGNED' || i.phase === 'CLEARING') && same(i.successor, to) && now < i.deadline)
    i.phase = isZero(i.wallet) ? 'READY' : 'TRANSFERRED';
  else s.intent = null;
}

function onWallet(s: State, wallet: Address) {
  must(!isZero(s.owner), 'WALLET_GAP');
  if (same(s.wallet, wallet)) return;
  s.wallet = wallet;
  if (s.lineage === 0) return;
  s.walletStale = true;
  s.epoch++;
  s.reset = null;
  const i = s.intent;
  if (i?.phase === 'SIGNED' && isZero(wallet)) i.phase = 'CLEARING';
  else if (i?.phase === 'TRANSFERRED' && same(wallet, i.wallet)) i.phase = 'READY';
  else s.intent = null;
}

function onAnchored(ctx: Context, s: State, e: AnchoredEvent, verify: PqVerify): string | null {
  const lane = e.ownerLane ? s.ownerLane : s.relayLane;
  must(e.index === lane.count, 'ANCHOR_GAP');
  const head = laneHead({ ...e, chainId: ctx.chainId, anchor: ctx.anchor, agentId: ctx.agentId, prevHead: lane.head });
  must(same(head, e.head), 'ANCHOR_HEAD');
  must(same(e.owner, s.owner) && (!e.ownerLane || same(e.sender, e.owner)), 'OWNER_GAP');
  must(same(e.agentWallet, s.wallet), 'WALLET_GAP');
  lane.count++;
  lane.head = head;

  let r: PassportRecord;
  try { r = decodeRecord(e.record); } catch { return null; }
  return transition(ctx, s, e, r, verify) ? Kind[r.statement.kind]! : null;
}

const { ENROLL, RENEW, UPDATE_WALLET, UNFREEZE, ROTATE, ENDORSE_INTENT, ENDORSED_TRANSFER, FREEZE, REVOKE, RESET_REQUEST, RESET_CANCEL, RESET_CONTEST, PAYMENT } = Kind;
const OWNER_LANE = new Set([ENROLL, RENEW, UPDATE_WALLET, UNFREEZE, ROTATE, ENDORSE_INTENT, ENDORSED_TRANSFER, RESET_REQUEST, PAYMENT]);
const NEW_SIG = new Set([ENROLL, ROTATE, ENDORSED_TRANSFER, RESET_REQUEST]);
const ACTIVE_SIG = new Set([RENEW, UPDATE_WALLET, UNFREEZE, ROTATE, ENDORSE_INTENT, REVOKE, RESET_CANCEL, RESET_CONTEST, PAYMENT]);

function transition(ctx: Context, s: State, e: AnchoredEvent, r: PassportRecord, verify: PqVerify): boolean {
  const x = r.statement;
  const k = x.kind;
  const now = e.timestamp;

  // Cheap checks first; signatures last.
  if (x.version !== 1 || k < ENROLL || k > PAYMENT) return false;
  if (x.chainId !== ctx.chainId || x.agentId !== ctx.agentId) return false;
  if (!same(x.anchor, ctx.anchor) || !same(x.identityRegistry, ctx.identityRegistry)) return false;
  if (k !== FREEZE && OWNER_LANE.has(k) !== e.ownerLane) return false; // FREEZE: owner, or the active key by relay
  if (!same(x.owner, s.owner) || !same(x.agentWallet, s.wallet)) return false;
  if (isZero(x.successor) === (k === ENDORSE_INTENT || k === PAYMENT)) return false;
  if (k !== ENDORSE_INTENT && !isZero(x.successorWallet)) return false;
  if (x.lineage !== s.lineage || x.keyVersion !== s.keyVersion) return false;
  // CANCEL and CONTEST are bound by the exact request id in `target` instead.
  if (k !== RESET_CANCEL && k !== RESET_CONTEST && (!same(x.prev, s.last) || x.epoch !== s.epoch)) return false;

  const needsActive = ACTIVE_SIG.has(k) || (k === FREEZE && !e.ownerLane);
  const hasPk = NEW_SIG.has(k) || k === ENDORSE_INTENT;
  if (size(x.rawPk) !== (hasPk ? PUBLIC_KEY_BYTES : 0)) return false;
  if (size(r.activeSig) !== (needsActive ? SIGNATURE_BYTES : 0)) return false;
  if (size(r.newSig) !== (NEW_SIG.has(k) ? SIGNATURE_BYTES : 0)) return false;
  if (!expiryOk(s, k, x.expiresAt, now) || !stateOk(s, r, now)) return false;
  if (hasPk && isDegeneratePublicKey(hexToBytes(x.rawPk))) return false;

  const hash = statementHash(x);
  const msg = hexToBytes(hash);
  if (needsActive && !verify(hexToBytes(s.pk), msg, hexToBytes(r.activeSig))) return false;
  if (NEW_SIG.has(k) && !verify(hexToBytes(x.rawPk), msg, hexToBytes(r.newSig))) return false;

  switch (k) {
    // These leave the credential record chain untouched, so resolvers without PAYMENT still agree on everything else.
    case PAYMENT: s.payment = { id: hash, payTo: x.successor, expiresAt: x.expiresAt, epoch: s.epoch }; return true;
    case RESET_REQUEST:
      s.reset = { id: hash, pk: x.rawPk, owner: s.owner, wallet: s.wallet, readyAt: now + RESET_DELAY, expiresAt: x.expiresAt, contested: false };
      return true;
    case RESET_CONTEST: s.reset!.contested = true; return true;

    case ENDORSE_INTENT:
      s.intent = { id: hash, successor: x.successor, wallet: x.successorWallet, pk: x.rawPk, deadline: x.expiresAt, phase: 'SIGNED' };
      break;
    case RESET_CANCEL: s.reset = null; break;
    case FREEZE: s.frozen = true; s.epoch++; break; // keeps a pending reset
    case REVOKE: s.revoked = true; s.epoch++; break; // keeps a pending reset
    case ENROLL:
      s.lineage = 1; s.keyVersion = 1; s.epoch = 1n; s.origin = 'GENESIS'; s.pk = x.rawPk; s.expiresAt = x.expiresAt;
      break;
    case RENEW:
      if (now >= s.expiresAt) s.epoch++;
      s.expiresAt = x.expiresAt; s.reset = null;
      break;
    case UPDATE_WALLET: s.walletStale = false; s.epoch++; s.reset = null; break;
    case UNFREEZE: s.frozen = false; s.epoch++; s.reset = null; break;
    case ROTATE: s.pk = x.rawPk; s.keyVersion++; s.epoch++; s.reset = null; break;
    case ENDORSED_TRANSFER:
      s.pk = x.rawPk; s.keyVersion++; s.epoch++; s.expiresAt = x.expiresAt;
      s.ownerStale = false; s.walletStale = false; s.reset = null;
      break;
  }
  if (k !== ENDORSE_INTENT && k !== RESET_CANCEL) s.intent = null;
  s.last = hash;
  s.lastTransition = Kind[k];
  return true;
}

function expiryOk(s: State, k: Kind, exp: bigint, now: bigint): boolean {
  switch (k) {
    case RENEW: return exp > now && exp > s.expiresAt && exp <= now + MAX_VALIDITY;
    case ENROLL: case ENDORSED_TRANSFER: return exp > now && exp <= now + MAX_VALIDITY;
    case ENDORSE_INTENT: return exp > now && exp <= now + MAX_INTENT;
    case PAYMENT: return exp > now && exp <= now + MAX_PAYMENT && exp <= s.expiresAt;
    case RESET_REQUEST: return exp > now + RESET_DELAY && exp <= now + RESET_DELAY + MAX_VALIDITY;
    default: return exp === 0n;
  }
}

function stateOk(s: State, r: PassportRecord, now: bigint): boolean {
  const x = r.statement;
  const noTarget = isZero(x.target);
  if (x.kind === ENROLL) return s.lineage === 0 && noTarget;
  if (s.lineage === 0) return false;
  if (x.kind === RESET_REQUEST) return !s.reset && noTarget && !same(x.rawPk, s.pk);
  // A revoked key may still record an objection, but it can no longer stop a reset.
  if (x.kind === RESET_CONTEST) return !!s.reset && !s.reset.contested && same(x.target, s.reset.id);
  if (s.revoked) return false;
  switch (x.kind) {
    case PAYMENT: return !s.ownerStale && !s.walletStale && !s.frozen && same(x.target, s.payment?.id ?? zeroHash);
    case RESET_CANCEL: return !!s.reset && !s.ownerStale && same(x.target, s.reset.id);
    case ENDORSED_TRANSFER: {
      const i = s.intent;
      return i?.phase === 'READY' && now < i.deadline && same(x.target, i.id) && same(x.rawPk, i.pk);
    }
  }
  if (!noTarget) return false;
  switch (x.kind) {
    case FREEZE: return !s.frozen;
    case REVOKE: return true;
    case ENDORSE_INTENT: return !s.ownerStale && !s.frozen && !same(x.rawPk, s.pk);
    case UPDATE_WALLET: return !s.ownerStale && s.walletStale;
    case UNFREEZE: return !s.ownerStale && !s.walletStale && s.frozen;
    case RENEW: return !s.ownerStale && !s.walletStale && !s.frozen;
    case ROTATE: return !s.ownerStale && !s.walletStale && !same(x.rawPk, s.pk);
    default: return false;
  }
}

// ---- Incremental resume. A snapshot is trusted only with a MAC made by a local secret key.

type SnapshotBody = { v: number; subject: string; anchor: string; implementation: string; registryHistory: RegistryHistory; block: bigint; blockHash: Hex; timestamp: bigint; state: State };
const toJson = (v: unknown) => JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? { $n: x.toString() } : x));
const fromJson = (t: string) => JSON.parse(t, (_k, x) => (x && typeof x === 'object' && typeof x.$n === 'string' ? BigInt(x.$n) : x));
const macOf = (key: Uint8Array, body: string): Hex => {
  if (key.length !== 32) throw new Error('snapshot key must be 32 bytes');
  return toHex(hmac(sha256, key, stringToBytes(`QYRON-PASSPORT-SNAPSHOT-V1\n${body}`)));
};

export function sealSnapshot(ctx: Context, r: Resolution, key: Uint8Array): SealedSnapshot {
  if (r.status === 'UNVERIFIABLE') throw new Error('cannot snapshot an unverifiable result');
  if (r.id !== passportId(ctx.chainId, ctx.identityRegistry, ctx.agentId) || !same(r.anchor, ctx.anchor)) throw new Error('context mismatch');
  const body = toJson({
    v: RESOLVER_VERSION, subject: r.id, anchor: ctx.anchor.toLowerCase(), implementation: ctx.registryImplementation.toLowerCase(),
    registryHistory: r.registryHistory, block: r.asOfBlock, blockHash: r.asOfBlockHash, timestamp: r.asOfTimestamp, state: r.state,
  } satisfies SnapshotBody);
  return { body, mac: macOf(key, body) };
}

function openSnapshot(ctx: Context, registryHistory: RegistryHistory, r: NonNullable<ResolveOptions['resume']>): SnapshotBody {
  const mac = macOf(r.key, r.snapshot.body);
  let diff = mac.length ^ r.snapshot.mac.length;
  for (let i = 0; i < mac.length; i++) diff |= mac.charCodeAt(i) ^ r.snapshot.mac.charCodeAt(i);
  must(diff === 0, 'SNAPSHOT_INVALID');
  const b = fromJson(r.snapshot.body) as SnapshotBody;
  must(b.v === RESOLVER_VERSION && b.subject === passportId(ctx.chainId, ctx.identityRegistry, ctx.agentId) &&
    same(b.anchor, ctx.anchor) && same(b.implementation, ctx.registryImplementation), 'SNAPSHOT_INVALID');
  must(b.registryHistory === registryHistory, 'SNAPSHOT_PROFILE');
  must(same(b.blockHash, r.canonicalBlockHash), 'SNAPSHOT_REORG');
  return b;
}
