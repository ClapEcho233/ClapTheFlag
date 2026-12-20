import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { candidateDigest, type Judge, type Submission } from '../judging.js';
import { signReceipt, type Receipt } from '../receipt.js';

// Only this module handles private criteria or signing keys. It is separate from the Pi context.
export function meetingJudge() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const identity: Judge = {
    id: 'mock-notes', version: '1',
    publicKey: publicKey.export({ format: 'pem', type: 'spki' }).toString(),
  };
  const pending = new Map<string, Pick<Receipt, 'digest' | 'trialId' | 'verdict'>>();
  const registered = new Map<string, string>();
  return {
    identity,
    review(trialId:string,id:string,issuedAt:number) {
      const digest=registered.get(JSON.stringify([trialId,id]));
      if (!digest) return;
      return signReceipt({id:randomUUID(),trialId,digest,judgeId:identity.id,version:identity.version,
        kind:'review',issuedAt,simulated:true,verdict:digest===candidateDigest('B 室')?'accepted':'rejected'},privateKey);
    },
    acceptSubmission({ id, digest, trialId }: Submission, value: string) {
      if (candidateDigest(value) !== digest) throw new Error('Candidate binding mismatch');
      registered.set(JSON.stringify([trialId,id]),digest);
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
