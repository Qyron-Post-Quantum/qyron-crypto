import { BaseError, ContractFunctionRevertedError, HttpRequestError, TimeoutError, keccak256, parseAbi, parseEventLogs, size, stringToHex, zeroAddress, zeroHash, type Address, type Hex, type PublicClient } from 'viem';
import { laneHead } from './encoding.js';
import { reconcileHistories, type ChainEvent, type Checkpoint, type Context, type History } from './resolver.js';

/**
 * Read-only evidence reader. Every client is an independent provider answering for the same blocks; any missing or
 * different answer makes the history INCOMPLETE or null, never usable.
 *
 * Public RPCs drop contract state before a block is finalized here (about 7,800 blocks). So the state is read at the
 * newest common block, the logs up to that block must reproduce it exactly, and the history is then cut at the finalized block.
 */
export const PASSPORT_REGISTRY = {
  chainId: 4663n,
  identityRegistry: '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432' as Address,
  registryImplementation: '0x7274e874ca62410a93bd8bf61c69d8045e399c02' as Address, // source reviewed 2026-12-28
  registryFromBlock: 12_058_809n, // the block that created the registry proxy
} as const;

export const ANCHOR_ABI = parseAbi([
  'function anchorAsOwner(uint256 agentId, bytes record)',
  'function anchorAsRelay(uint256 agentId, bytes record)',
  'function identityRegistry() view returns (address)',
  'function count(uint256 agentId, bool ownerLane) view returns (uint256)',
  'function head(uint256 agentId, bool ownerLane) view returns (bytes32)',
  'event Anchored(uint256 indexed agentId, bool indexed ownerLane, address indexed sender, uint256 index, address owner, address agentWallet, uint64 timestamp, bytes32 head, bytes record)',
]);
const REGISTRY_ABI = parseAbi([
  'function ownerOf(uint256) view returns (address)',
  'function getAgentWallet(uint256) view returns (address)',
  'event Transfer(address indexed from, address indexed to, uint256 indexed tokenId)',
  'event MetadataSet(uint256 indexed agentId, string indexed indexedMetadataKey, string metadataKey, bytes metadataValue)',
  'error ERC721NonexistentToken(uint256 tokenId)',
]);
const [TRANSFER, METADATA, WALLET_KEY] = ['Transfer(address,address,uint256)', 'MetadataSet(uint256,string,string,bytes)', 'agentWallet'].map((s) => keccak256(stringToHex(s))) as [Hex, Hex, Hex];
const ANCHORED = keccak256(stringToHex('Anchored(uint256,bool,address,uint256,address,address,uint64,bytes32,bytes)'));
const IMPL_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc' as Hex;
const MAX_RANGE = 10_000_000n; // the official RPC refuses more
const MAX_BLOCKS = 200; // blocks with events for one agent; more is treated as unreadable

export type ReadOptions = { registryFromBlock: bigint; anchorFromBlock: bigint };
type Read = Omit<History, 'registryHistory'>;

export async function readHistory(clients: readonly PublicClient[], ctx: Context, from: ReadOptions): Promise<{ history: History | null; error: string | null }> {
  try {
    if (!clients.length) throw new Error('no provider');
    const tips = await Promise.all(clients.map(async (c) => {
      const [id, finalized, head] = await Promise.all([c.getChainId(), c.getBlock({ blockTag: 'finalized' }), c.getBlockNumber({ cacheTime: 0 })]);
      if (BigInt(id) !== ctx.chainId) throw new Error('wrong chain');
      return { finalized: finalized.number, head };
    }));
    const lowest = (xs: bigint[]) => xs.reduce((x, y) => (y < x ? y : x));
    const finalized = lowest(tips.map((t) => t.finalized)), head = lowest(tips.map((t) => t.head));
    return { history: reconcileHistories(await Promise.all(clients.map((c) => readAt(c, ctx, from, finalized, head)))), error: null };
  } catch (e) {
    // The message may hold an RPC URL, so only its kind leaves this function.
    const kind = e instanceof BaseError ? (e.walk((x) => x instanceof TimeoutError) ? 'RPC_TIMEOUT' : e.walk((x) => x instanceof HttpRequestError || (x as { status?: number }).status === 429) ? 'RPC_UNAVAILABLE' : 'READ_FAILED') : 'READ_FAILED';
    return { history: null, error: kind };
  }
}

async function readAt(c: PublicClient, ctx: Context, from: ReadOptions, finalized: bigint, blockNumber: bigint): Promise<Read> {
  const id = `0x${ctx.agentId.toString(16).padStart(64, '0')}` as Hex, { agentId } = ctx;
  const checkpoint = await c.getBlock({ blockNumber: finalized });
  const registry = { address: ctx.identityRegistry, abi: REGISTRY_ABI, blockNumber } as const, anchor = { address: ctx.anchor, abi: ANCHOR_ABI, blockNumber } as const;
  const lane = async (ownerLane: boolean) => {
    const [count, head] = await Promise.all([c.readContract({ ...anchor, functionName: 'count', args: [agentId, ownerLane] }), c.readContract({ ...anchor, functionName: 'head', args: [agentId, ownerLane] })]);
    return { count, head };
  };
  const [slot, owner, agentWallet, ownerLane, relayLane, bound] = await Promise.all([
    c.getStorageAt({ address: ctx.identityRegistry, slot: IMPL_SLOT, blockNumber }),
    c.readContract({ ...registry, functionName: 'ownerOf', args: [agentId] }).catch(missingAsZero),
    c.readContract({ ...registry, functionName: 'getAgentWallet', args: [agentId] }),
    lane(true), lane(false), c.readContract({ ...anchor, functionName: 'identityRegistry' }),
  ]);
  if (bound.toLowerCase() !== ctx.identityRegistry.toLowerCase()) throw new Error('anchor uses another registry');
  if (!slot || size(slot) !== 32) throw new Error('unreadable registry implementation');

  // One request after another: public RPCs answer 429 to bursts. Nothing about an agent can precede its mint.
  const moves = await getLogs(c, ctx.identityRegistry, [TRANSFER, null, null, id], from.registryFromBlock, blockNumber);
  const mint = moves.reduce((m, l) => (l.blockNumber < m ? l.blockNumber : m), blockNumber);
  const logs = [
    ...moves,
    ...(moves.length ? await getLogs(c, ctx.identityRegistry, [METADATA, id, WALLET_KEY], mint, blockNumber) : []),
    ...(ownerLane.count + relayLane.count === 0n ? [] : await getLogs(c, ctx.anchor, [ANCHORED, id], from.anchorFromBlock, blockNumber)),
  ];
  const blocks = new Map<bigint, { hash: Hex; timestamp: bigint }>();
  const numbers = [...new Set(logs.map((l) => l.blockNumber))];
  if (numbers.length > MAX_BLOCKS) throw new Error('too many events');
  for (const n of numbers) { const b = await c.getBlock({ blockNumber: n }); blocks.set(n, { hash: b.hash, timestamp: b.timestamp }); }

  const events = parseEventLogs({ abi: [...REGISTRY_ABI, ...ANCHOR_ABI], logs, strict: true }).map((l): ChainEvent => {
    const b = blocks.get(l.blockNumber)!;
    if (b.hash !== l.blockHash) throw new Error('log from another block');
    const base = { block: l.blockNumber, blockHash: b.hash, txIndex: l.transactionIndex, logIndex: l.logIndex, timestamp: b.timestamp };
    if (l.eventName === 'Transfer') return { ...base, type: 'transfer', from: l.args.from, to: l.args.to };
    if (l.eventName === 'MetadataSet') {
      const v = l.args.metadataValue, n = size(v);
      if (n !== 0 && n !== 20) throw new Error('unexpected wallet value');
      return { ...base, type: 'wallet', wallet: n ? v : zeroAddress };
    }
    const { agentId: _, timestamp, ...rest } = l.args;
    if (timestamp !== b.timestamp) throw new Error('anchor time differs from its block');
    return { ...base, type: 'anchored', ...rest };
  });
  if (events.length !== logs.length) throw new Error('undecodable log');
  events.sort((x, y) => (x.block === y.block ? x.logIndex - y.logIndex : x.block < y.block ? -1 : 1));
  const now = replay(ctx, events), same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
  if (!same(now.owner, owner) || !same(now.agentWallet, agentWallet) || now.ownerLane.count !== ownerLane.count || !same(now.ownerLane.head, ownerLane.head) ||
    now.relayLane.count !== relayLane.count || !same(now.relayLane.head, relayLane.head)) throw new Error('logs do not reproduce the current state');
  const old = events.filter((e) => e.block <= finalized);
  return { events: old, checkpoint: { block: finalized, blockHash: checkpoint.hash, timestamp: checkpoint.timestamp, registryImplementation: `0x${slot.slice(-40)}`, ...replay(ctx, old) } };
}

/** Owner, wallet and anchor lanes after these events. */
function replay(ctx: Context, events: readonly ChainEvent[]): Pick<Checkpoint, 'owner' | 'agentWallet' | 'ownerLane' | 'relayLane'> {
  const s = { owner: zeroAddress as Address, agentWallet: zeroAddress as Address, ownerLane: { count: 0n, head: zeroHash as Hex }, relayLane: { count: 0n, head: zeroHash as Hex } };
  for (const e of events) {
    if (e.type === 'wallet') s.agentWallet = e.wallet;
    else if (e.type === 'transfer') { if (s.owner === zeroAddress) s.agentWallet = e.to; s.owner = e.to; }
    else {
      const lane = s[e.ownerLane ? 'ownerLane' : 'relayLane'];
      if (e.index !== lane.count) throw new Error('missing anchor log');
      lane.head = laneHead({ ...e, chainId: ctx.chainId, anchor: ctx.anchor, agentId: ctx.agentId, prevHead: lane.head });
      lane.count++;
    }
  }
  return s;
}

/** Only the registry's own "no such token" error means the agent does not exist. */
function missingAsZero(e: unknown): Address {
  const r = e instanceof BaseError ? e.walk((x) => x instanceof ContractFunctionRevertedError) : null;
  if (r instanceof ContractFunctionRevertedError && r.data?.errorName === 'ERC721NonexistentToken') return zeroAddress;
  throw e;
}

type RawLog = { address: Address; topics: [Hex, ...Hex[]]; data: Hex; blockNumber: bigint; blockHash: Hex; transactionHash: Hex; transactionIndex: number; logIndex: number; removed: boolean };
async function getLogs(c: PublicClient, address: Address, topics: (Hex | null)[], from: bigint, to: bigint): Promise<RawLog[]> {
  const out: RawLog[] = [];
  const get = async (a: bigint, b: bigint) => {
    const got = await c.request({ method: 'eth_getLogs', params: [{ address, topics, fromBlock: `0x${a.toString(16)}`, toBlock: `0x${b.toString(16)}` }] } as never) as Record<string, any>[];
    for (const l of got) {
      if (l.removed || l.address.toLowerCase() !== address.toLowerCase() || topics.some((t, i) => t && l.topics[i] !== t)) throw new Error('unexpected log');
      out.push({ ...l, blockNumber: BigInt(l.blockNumber), transactionIndex: Number(l.transactionIndex), logIndex: Number(l.logIndex) } as RawLog);
    }
  };
  if (to - from >= MAX_RANGE) {
    // One request where the provider allows it; ranges where it refuses the span.
    try { await get(from, to); return out; } catch (e) {
      if (!(e instanceof BaseError) || e.walk((x) => x instanceof TimeoutError || (x as { status?: number }).status === 429)) throw e;
    }
  }
  for (let a = from; a <= to; a += MAX_RANGE) await get(a, a + MAX_RANGE - 1n < to ? a + MAX_RANGE - 1n : to);
  return out;
}

// Evidence as JSON: bigints are decimal strings, so other implementations can read it (scripts/passport_resolver2.py does).
const BIGINTS = new Set(['chainId', 'agentId', 'block', 'timestamp', 'index', 'count']);
export type Evidence = { context: Context; history: History };
export const evidenceToJson = (e: Evidence): string => JSON.stringify(e, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
export const evidenceFromJson = (t: string): Evidence => JSON.parse(t, (k, v) => (BIGINTS.has(k) && typeof v === 'string' && /^\d{1,78}$/.test(v) ? BigInt(v) : v));
