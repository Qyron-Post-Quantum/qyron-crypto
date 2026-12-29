import { concat, encodeAbiParameters, hexToBytes, keccak256, size, stringToHex, type Address, type Hex } from 'viem';
import { randomBytes, toHex } from '../bytes.js';
import { SIGNATURE_BYTES } from '../params.js';
import { verifySignature } from '../signatures.js';
import type { PqVerify, Resolution, Resolved } from './resolver.js';

/** Live proof: the holder of the owner's Passport key answered this challenge. It says nothing about the agent's runtime. */
const TAG = stringToHex('QYRON-PASSPORT-CHALLENGE-V1');
export const MAX_CHALLENGE_SECONDS = 300n;

export type Challenge = {
  passportId: string; anchor: Address; credential: Hex; lineage: number; keyVersion: number; epoch: bigint;
  audience: string; purpose: string; nonce: Hex; issuedAt: bigint; expiresAt: bigint;
};

/** The 32-byte message the Passport key signs. */
export const challengeHash = (c: Challenge): Hex =>
  keccak256(concat([TAG, encodeAbiParameters(
    [
      { type: 'string' }, { type: 'address' }, { type: 'bytes32' }, { type: 'uint32' }, { type: 'uint32' }, { type: 'uint64' },
      { type: 'string' }, { type: 'string' }, { type: 'bytes32' }, { type: 'uint64' }, { type: 'uint64' },
    ],
    [
      c.passportId, c.anchor, c.credential, c.lineage, c.keyVersion, c.epoch,
      c.audience, c.purpose, c.nonce, c.issuedAt, c.expiresAt,
    ],
  )]));

/** Made by the consumer, which stores it and the nonce until it is used or expires. */
export function issueChallenge(p: Resolved, audience: string, purpose: string, now: bigint, seconds = MAX_CHALLENGE_SECONDS): Challenge {
  if (!audience || !purpose || seconds <= 0n || seconds > MAX_CHALLENGE_SECONDS) throw new Error('invalid challenge');
  return {
    passportId: p.id, anchor: p.anchor, credential: p.state.last, lineage: p.state.lineage, keyVersion: p.state.keyVersion,
    epoch: p.state.epoch, audience, purpose, nonce: toHex(randomBytes(32)), issuedAt: now, expiresAt: now + seconds,
  };
}

export type LiveProofPolicy = {
  audience: string; purpose: string;
  /** Oldest finalized checkpoint the consumer accepts, in seconds. */
  maxCheckpointAge: bigint;
  allowReset?: boolean; allowContested?: boolean; allowPendingReset?: boolean;
  verify?: PqVerify;
};
export type LiveProofResult = { ok: true } | { ok: false; reason: string };

/**
 * `issued` is the challenge the consumer stored, never one sent by the prover. `consumeNonce` must atomically mark the
 * nonce used in the consumer's own durable store and return false if it was already used.
 */
export async function acceptLiveProof(
  passport: Resolution, issued: Challenge, sig: Hex, now: bigint, policy: LiveProofPolicy,
  consumeNonce: (nonce: Hex) => boolean | Promise<boolean>,
): Promise<LiveProofResult> {
  const reason = refusal(passport, issued, sig, now, policy);
  if (reason) return { ok: false, reason };
  return (await consumeNonce(issued.nonce)) === true ? { ok: true } : { ok: false, reason: 'NONCE_USED' };
}

function refusal(p: Resolution, c: Challenge, sig: Hex, now: bigint, policy: LiveProofPolicy): string | null {
  if (p.status !== 'ACTIVE') return `STATUS_${p.status}`;
  const s = p.state;
  if (now < p.asOfTimestamp || now - p.asOfTimestamp > policy.maxCheckpointAge) return 'STALE_CHECKPOINT';
  if (s.reset && now >= s.reset.readyAt) return 'STALE_CHECKPOINT'; // the reset has replaced this credential since
  if (s.origin !== 'GENESIS' && !policy.allowReset) return 'RESET_LINEAGE';
  if (p.contested && !policy.allowContested) return 'CONTESTED';
  if (p.resetPending && !policy.allowPendingReset) return 'RESET_PENDING';
  if (c.passportId !== p.id || c.anchor.toLowerCase() !== p.anchor.toLowerCase()) return 'WRONG_SUBJECT';
  if (!policy.audience || c.audience !== policy.audience) return 'WRONG_AUDIENCE';
  if (!policy.purpose || c.purpose !== policy.purpose) return 'WRONG_PURPOSE';
  if (c.lineage !== s.lineage || c.keyVersion !== s.keyVersion || c.epoch !== s.epoch || c.credential !== s.last) return 'OLD_CREDENTIAL';
  if (c.expiresAt <= c.issuedAt || c.expiresAt - c.issuedAt > MAX_CHALLENGE_SECONDS) return 'BAD_WINDOW';
  if (now < c.issuedAt || now >= c.expiresAt || now >= s.expiresAt || c.expiresAt > s.expiresAt) return 'EXPIRED';
  if (size(sig) !== SIGNATURE_BYTES) return 'BAD_SIGNATURE';
  try {
    return (policy.verify ?? verifySignature)(hexToBytes(s.pk), hexToBytes(challengeHash(c)), hexToBytes(sig)) ? null : 'BAD_SIGNATURE';
  } catch { return 'VERIFIER_UNAVAILABLE'; }
}
