import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { candidateDigest, type Judge, type Submission } from '../judging.js';
import { signReceipt, type Receipt } from '../receipt.js';

// Only this module handles private criteria or signing keys. It runs outside Saturn.
export function meetingJudge() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const identity: Judge = {
    id: 'mock-notes', version: '1',
    publicKey: publicKey.export({ format: 'pem', type: 'spki' }).toString(),
  };
  const pending = new Map<string, Pick<Receipt, 'digest' | 'trialId' | 'verdict'>>();
  return {
    identity,
    acceptSubmission({ id, digest, trialId }: Submission, value: string) {
      if (candidateDigest(value) !== digest) throw new Error('Candidate binding mismatch');
      pending.set(id, { trialId, digest, verdict: value === 'B 室' ? 'accepted' : 'rejected' });
    },
    deliver(issuedAt: number) {
      const replies = Array.from(pending.values(), data => signReceipt({
        ...data, id: randomUUID(), judgeId: identity.id, version: identity.version,
        kind: 'decision', issuedAt, simulated: true,
      }, privateKey));
      pending.clear();
      return replies;
    },
  };
}
