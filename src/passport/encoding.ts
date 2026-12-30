import { concat, decodeAbiParameters, encodeAbiParameters, keccak256, size, stringToHex, type Address, type Hex } from 'viem';

/**
 * QYRON Passport Anchor record format, version 1. Spec: docs/PASSPORT_ANCHOR_SPEC.md.
 * laneHead mirrors contracts/src/passport/QyronPassportAnchor.sol (parity: contracts/test/passport/PassportAnchor.t.sol).
 */
export enum Kind {
  ENROLL = 1, RENEW, UPDATE_WALLET, UNFREEZE, ROTATE, ENDORSE_INTENT,
  ENDORSED_TRANSFER, FREEZE, REVOKE, RESET_REQUEST, RESET_CANCEL, RESET_CONTEST,
  PAYMENT, // successor = the address to pay on this chain, target = the previous PAYMENT or zero
}

export const MAX_RECORD_SIZE = 8192;
const TAG = stringToHex('QYRON-PASSPORT-V1');

const statementParam = {
  type: 'tuple',
  components: [
    { name: 'version', type: 'uint8' },
    { name: 'kind', type: 'uint8' },
    { name: 'chainId', type: 'uint256' },
    { name: 'anchor', type: 'address' },
    { name: 'identityRegistry', type: 'address' },
    { name: 'agentId', type: 'uint256' },
    { name: 'owner', type: 'address' }, // current registry owner
    { name: 'agentWallet', type: 'address' }, // current registry wallet
    { name: 'successor', type: 'address' }, // ENDORSE_INTENT and PAYMENT only, otherwise zero
    { name: 'successorWallet', type: 'address' }, // ENDORSE_INTENT only, otherwise zero
    { name: 'prev', type: 'bytes32' },
    { name: 'lineage', type: 'uint32' }, // state before this statement
    { name: 'keyVersion', type: 'uint32' },
    { name: 'epoch', type: 'uint64' },
    { name: 'expiresAt', type: 'uint64' },
    { name: 'target', type: 'bytes32' }, // reset, intent or previous payment id
    { name: 'rawPk', type: 'bytes' },
  ],
} as const;
const recordParams = [statementParam, { type: 'bytes' }, { type: 'bytes' }] as const;

export type Statement = {
  version: number; kind: Kind; chainId: bigint; anchor: Address; identityRegistry: Address; agentId: bigint;
  owner: Address; agentWallet: Address; successor: Address; successorWallet: Address; prev: Hex; lineage: number; keyVersion: number;
  epoch: bigint; expiresAt: bigint; target: Hex; rawPk: Hex;
};
export type PassportRecord = { statement: Statement; activeSig: Hex; newSig: Hex };

/** The 32-byte message both PQ signatures cover: ML-DSA-44, pure mode, empty context. */
export const statementHash = (s: Statement): Hex => keccak256(concat([TAG, encodeAbiParameters([statementParam], [s])]));

export const encodeRecord = (r: PassportRecord): Hex =>
  encodeAbiParameters(recordParams, [r.statement, r.activeSig, r.newSig]);

/** Throws on oversize, malformed or non-canonical bytes. */
export function decodeRecord(data: Hex): PassportRecord {
  if (size(data) > MAX_RECORD_SIZE) throw new Error('record too large');
  const [statement, activeSig, newSig] = decodeAbiParameters(recordParams, data);
  const record = { statement: statement as Statement, activeSig, newSig };
  if (encodeRecord(record) !== data.toLowerCase()) throw new Error('non-canonical record');
  return record;
}

export type LaneInput = {
  prevHead: Hex; chainId: bigint; anchor: Address; agentId: bigint; ownerLane: boolean; index: bigint;
  sender: Address; owner: Address; agentWallet: Address; timestamp: bigint; record: Hex;
};

export const laneHead = (x: LaneInput): Hex =>
  keccak256(encodeAbiParameters(
    [
      { type: 'bytes32' }, { type: 'uint256' }, { type: 'address' }, { type: 'uint256' }, { type: 'bool' }, { type: 'uint256' },
      { type: 'address' }, { type: 'address' }, { type: 'address' }, { type: 'uint64' }, { type: 'bytes32' },
    ],
    [
      x.prevHead, x.chainId, x.anchor, x.agentId, x.ownerLane, x.index,
      x.sender, x.owner, x.agentWallet, x.timestamp, keccak256(x.record),
    ],
  ));

/** QYRON's own subject format, not a standard. */
export const passportId = (chainId: bigint, registry: Address, agentId: bigint) =>
  `eip155:${chainId}:${registry.toLowerCase()}:${agentId}`;
