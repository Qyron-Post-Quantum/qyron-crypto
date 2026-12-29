// Unsigned TypeScript <-> Solidity parity vectors for the Passport Anchor: record bytes, statement hash, lane heads.
// Usage: pnpm fixtures
import { writeFileSync } from 'node:fs';
import { getContractAddress, keccak256, zeroHash, type Address, type Hex } from 'viem';
import { Kind, encodeRecord, laneHead, statementHash, type Statement } from '../src/passport/encoding.js';

const a = (n: number) => `0x${n.toString(16).padStart(40, '0')}` as Address;
const deployer = a(0xd3910), registry = a(0x8004), owner = a(0xa11ce), relay = a(0x5e1a), agentWallet = a(0x3a11e7);
const anchor = getContractAddress({ from: deployer, nonce: 0n });
const chainId = 4663n, agentId = 28725n, timestamp = 1_800_000_000n;
const statement: Statement = {
  version: 1, kind: Kind.ROTATE, chainId, anchor, identityRegistry: registry, agentId, owner, agentWallet, successor: relay, successorWallet: deployer,
  prev: keccak256('0x01'), lineage: 3, keyVersion: 7, epoch: 11n, expiresAt: 1_900_000_000n, target: keccak256('0x02'),
  rawPk: `0x${'a5'.repeat(1312)}`,
};
const record = encodeRecord({ statement, activeSig: `0x${'b6'.repeat(2420)}`, newSig: `0x${'c7'.repeat(2420)}` });

const heads: Hex[] = [];
let prevHead: Hex = zeroHash;
for (const [i, r] of (['0x01', record] as Hex[]).entries())
  heads.push((prevHead = laneHead({ prevHead, chainId, anchor, agentId, ownerLane: true, index: BigInt(i), sender: owner, owner, agentWallet, timestamp, record: r })));
const relayHead = laneHead({ prevHead: zeroHash, chainId, anchor, agentId, ownerLane: false, index: 0n, sender: relay, owner, agentWallet, timestamp, record: '0x01' });

writeFileSync(new URL('../../qyron-contracts/test/fixtures/passport.json', import.meta.url),
  `${JSON.stringify({ anchor, statementHash: statementHash(statement), record, recordHash: keccak256(record), heads, relayHead }, null, 1)}\n`);
