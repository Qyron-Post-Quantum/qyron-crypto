// READ ONLY: decides one agent's post-quantum credential from two RPC providers, without QYRON's servers.
// Usage: pnpm passport:verify <agentId> [rpc1 rpc2]
import { createPublicClient, http, type PublicClient } from 'viem';
import { PASSPORT_REGISTRY, paymentOf, readHistory, resolvePassport, type Context } from '../src/passport/index.js';

const [agent, ...given] = process.argv.slice(2);
if (!/^[1-9]\d{0,77}$/.test(agent ?? '') || given.length === 1) throw new Error('usage: pnpm passport:verify <agentId> [rpc1 rpc2]');
const urls = given.length ? given : ['https://rpc.mainnet.chain.robinhood.com', 'https://robinhood.rpc.pinax.network'];
const { registryFromBlock, ...registry } = PASSPORT_REGISTRY;
const ctx: Context = { ...registry, anchor: '0x4ec4aEEaa3ec035d95C1851C7117eDA8E2a003b0', agentId: BigInt(agent!) };
// Free RPCs answer 429 for a few seconds at a time, so retries are patient.
const clients = urls.map((url) => createPublicClient({ transport: http(url, { timeout: 15_000, retryCount: 5, retryDelay: 500 }) }) as PublicClient);
const { history, error } = await readHistory(clients, ctx, { registryFromBlock, anchorFromBlock: 148_760_975n });
if (!history) { console.error(`UNVERIFIABLE: ${error}. The chain could not be read; this says nothing about the agent.`); process.exit(1); }
const p = resolvePassport(ctx, history), at = `${history.registryHistory}, finalized block ${history.checkpoint.block}`;
if (p.status === 'UNVERIFIABLE') { console.error(`UNVERIFIABLE: ${p.reason} (${at})`); process.exit(1); }
console.log(`agent ${agent}: ${p.status} (${at})`);
console.log(`owner ${p.state.owner}\nagent wallet ${p.state.wallet} (${p.walletBinding})`);
if (p.state.lineage) console.log(`ML-DSA-44 key version ${p.state.keyVersion}, valid until ${new Date(Number(p.state.expiresAt) * 1000).toISOString()}\n${p.state.pk}`);
const pay = p.contested ? null : paymentOf(p); // a contested credential gives no address, as in QYRON's hosted check
console.log(pay ? `payment address signed by the owner: ${pay.payTo}, valid until ${new Date(Number(pay.expiresAt) * 1000).toISOString()}` : 'no signed payment address counts now');
