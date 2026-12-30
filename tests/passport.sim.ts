// Synthetic registry + anchor history for the Passport tests. Event order follows the real registry
// (checked in contracts/test/passport/PassportAnchorFork.t.sol). Public test keys only.
import { writeFileSync } from 'node:fs';
import { concat, hexToBytes, keccak256, numberToHex, zeroAddress, zeroHash, type Address, type Hex } from 'viem';
import { keyPairFromSeed, signMessage, toHex, verifySignature, type PqKeyPair } from '../src/index.js';
import { Kind, encodeRecord, laneHead, statementHash, type Statement } from '../src/passport/encoding.js';
import { DAY, resolvePassport, type ChainEvent, type Context, type History, type PqVerify, type Resolution, type ResolveOptions, type Resolved, type State } from '../src/passport/resolver.js';

export const addr = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
export const [ALICE, BOB, CAROL, W1, W2, SPAM] = [1, 2, 3, 4, 5, 6].map((n) => addr(n + 0x1000)) as [Address, Address, Address, Address, Address, Address];
export const key = (n: number) => keyPairFromSeed(new Uint8Array(32).fill(n));
export const [a, b, c] = [key(1), key(2), key(3)];
export const ctx: Context = { chainId: 4663n, anchor: addr(0xa), identityRegistry: addr(0xb), agentId: 28725n, registryImplementation: addr(0xc) };
const RELAY_ONLY = new Set([Kind.REVOKE, Kind.RESET_CANCEL, Kind.RESET_CONTEST]);

// Every resolution made by the tests can be replayed by the independent resolver (scripts/passport_resolver2.py).
const vectors: unknown[] = [];
export const recording = { on: true };
/** Real verification, each distinct signature once. */
const seen = new Map<string, boolean>();
const memoVerify: PqVerify = (pk, msg, sig) => {
  const id = keccak256(concat([pk, msg, sig]));
  if (!seen.has(id)) seen.set(id, verifySignature(pk, msg, sig));
  return seen.get(id)!;
};
export const saveVectors = () => {
  const path = process.env.PASSPORT_VECTORS;
  if (path) writeFileSync(path, JSON.stringify(vectors, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)));
};
export function resolve(history: History, opts: ResolveOptions = {}, context = ctx): Resolution {
  const result = resolvePassport(context, history, { verify: memoVerify, ...opts });
  if (recording.on && !opts.verify && !opts.resume)
    vectors.push(structuredClone({ context, history, limits: { maxEvents: opts.maxEvents ?? 10_000, maxVerifications: opts.maxVerifications ?? 5_000, allowSingleProvider: opts.allowSingleProvider ?? false }, result }));
  return result;
}

export class Sim {
  events: ChainEvent[] = [];
  t = 1_800_000_000n;
  block = 0n;
  private log = -1;
  owner = zeroAddress as Address;
  wallet = zeroAddress as Address;
  lanes = { ownerLane: { count: 0n, head: zeroHash as Hex }, relayLane: { count: 0n, head: zeroHash as Hex } };
  constructor(readonly context = ctx) { this.transfer(ALICE); this.setWallet(W1); }

  wait(s: bigint) { this.t += s; }
  private tx() { this.block++; this.log = -1; }
  private at() {
    return { block: this.block, blockHash: keccak256(numberToHex(this.block)), txIndex: 0, logIndex: ++this.log, timestamp: this.t };
  }
  transfer(to: Address) {
    this.tx();
    const mint = this.owner === zeroAddress;
    if (!mint && to !== zeroAddress) { this.events.push({ ...this.at(), type: 'wallet', wallet: zeroAddress }); this.wallet = zeroAddress; }
    this.events.push({ ...this.at(), type: 'transfer', from: this.owner, to });
    this.owner = to;
    if (mint) { this.wallet = to; this.events.push({ ...this.at(), type: 'wallet', wallet: to }); }
  }
  setWallet(wallet: Address) { this.tx(); this.events.push({ ...this.at(), type: 'wallet', wallet }); this.wallet = wallet; }
  raw(ownerLane: boolean, record: Hex) {
    this.tx();
    const lane = this.lanes[ownerLane ? 'ownerLane' : 'relayLane'];
    const e = { ...this.at(), type: 'anchored' as const, ownerLane, index: lane.count, sender: ownerLane ? this.owner : SPAM, owner: this.owner, agentWallet: this.wallet, record };
    lane.head = laneHead({ ...this.context, ...e, prevHead: lane.head });
    lane.count++;
    this.events.push({ ...e, head: lane.head });
  }
  history(): History {
    return structuredClone({
      events: this.events, registryHistory: 'PROVIDERS_AGREE' as const,
      checkpoint: {
        block: this.block + 1n, blockHash: keccak256(numberToHex(this.block + 1n)), timestamp: this.t, owner: this.owner,
        agentWallet: this.wallet, registryImplementation: this.context.registryImplementation, ...this.lanes,
      },
    });
  }
  get result() { return resolve(this.history(), {}, this.context); }
  get ok(): Resolved { const r = this.result; if (r.status === 'UNVERIFIABLE') throw new Error(r.reason); return r; }
  get state(): State { return this.ok.state; }

  build(kind: Kind, keys: { active?: PqKeyPair; next?: PqKeyPair }, over: Partial<Statement> = {}): Hex {
    const s = this.state;
    const { registryImplementation: _, ...subject } = this.context;
    const x: Statement = {
      version: 1, kind, ...subject, owner: this.owner, agentWallet: this.wallet, successor: zeroAddress, successorWallet: zeroAddress, prev: s.last, lineage: s.lineage,
      keyVersion: s.keyVersion, epoch: s.epoch, expiresAt: 0n, target: zeroHash, rawPk: keys.next ? toHex(keys.next.publicKey) : '0x', ...over,
    };
    const sign = (k?: PqKeyPair): Hex => (k ? toHex(signMessage(k.seed, hexToBytes(statementHash(x)))) : '0x');
    return encodeRecord({ statement: x, activeSig: sign(keys.active), newSig: kind === Kind.ENDORSE_INTENT ? '0x' : sign(keys.next) });
  }
  /** Anchors a record and returns whether the resolver accepted it. */
  act(kind: Kind, keys: { active?: PqKeyPair; next?: PqKeyPair }, over: Partial<Statement> = {}, ownerLane = !RELAY_ONLY.has(kind)) {
    return this.submit(this.build(kind, keys, over), ownerLane);
  }
  submit(record: Hex, ownerLane: boolean) {
    const before = this.state.rejectedRecords;
    this.raw(ownerLane, record);
    return this.state.rejectedRecords === before;
  }
  enroll(next = a) { return this.act(Kind.ENROLL, { next }, { expiresAt: this.t + 300n * DAY }); }
  requestReset(next = b) { return this.act(Kind.RESET_REQUEST, { next }, { expiresAt: this.t + 300n * DAY }); }
  endorse(over: Partial<Statement> = {}, active = a, next = b) {
    return this.act(Kind.ENDORSE_INTENT, { active, next }, { successor: BOB, successorWallet: W2, expiresAt: this.t + 7n * DAY, ...over });
  }
  pay(payTo: Address, over: Partial<Statement> = {}, active = a) {
    return this.act(Kind.PAYMENT, { active }, { successor: payTo, target: this.state.payment?.id ?? zeroHash, expiresAt: this.t + 90n * DAY, ...over });
  }
  accept(next = b, over: Partial<Statement> = {}) {
    return this.act(Kind.ENDORSED_TRANSFER, { next }, { expiresAt: this.t + 300n * DAY, target: this.state.intent?.id ?? zeroHash, ...over });
  }
}
export const enrolled = () => { const s = new Sim(); if (!s.enroll()) throw new Error('enroll'); return s; };
