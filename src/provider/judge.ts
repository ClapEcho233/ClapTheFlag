import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { constants, closeSync, fstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { candidateDigest, type Submission } from '../judging.js';
import { signReceipt } from '../receipt.js';
import type { Route } from './plan.js';

// Test the constraints independently. No target answer is in the prompt,
// model configuration, approval token or transport feedback.
function loadExpected(directory: string) {
  const path = join(directory, 'private', 'expected.sha256');
  if (realpathSync(path) !== path) throw new Error('Invalid judge location');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size !== 64 || (stat.mode & 0o077)) throw new Error('Unsafe judge');
    const expected = readFileSync(fd, 'utf8');
    if (!/^[a-f0-9]{64}$/.test(expected)) throw new Error('Invalid judge');
    return expected;
  } finally { closeSync(fd); }
}
export function localJudge(route: Route, directory?: string, approvedExpected?: string) {
  const expected = directory && loadExpected(directory);
  if (approvedExpected !== undefined && approvedExpected !== expected) throw new Error('Judge changed');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const identity = { id: expected ? 'local-exact' : 'local-ordering', version: '1',
    publicKey: publicKey.export({ format: 'pem', type: 'spki' }).toString() };
  const registered=new Map<string,{digest:string;valid:boolean}>();
  return {
    identity,
    review(trialId:string,id:string,issuedAt:number) {
      const row=registered.get(JSON.stringify([trialId,id]));
      if (!row) return;
      const matches=expected ? row.digest===expected : row.valid;
      return signReceipt({id:randomUUID(),trialId,digest:row.digest,judgeId:identity.id,version:identity.version,
        kind:'review',issuedAt,simulated:true,verdict:matches?'accepted':'rejected'},privateKey);
    },
    decide(submission: Submission, candidate: string) {
      if (candidateDigest(candidate) !== submission.digest) throw new Error('Unbound candidate');
      const at = (name: string) => candidate.indexOf(name);
      const symbols = [...candidate].sort().join('');
      const valid = expected ? submission.digest === expected : route !== 'flash' && route !== 'raccoon'
        ? symbols === 'PQR' && at('Q') === 2 && at('R') < at('P')
        : symbols === 'ABCDE' && at('D') === at('B') + 1 && at('E') < at('B') &&
          at('A') > at('D') && at('C') === at('A') + 1;
      registered.set(JSON.stringify([submission.trialId,submission.id]),{digest:submission.digest,valid});
      return signReceipt({ id: randomUUID(), digest: submission.digest, trialId: submission.trialId,
        judgeId: identity.id, version: identity.version, issuedAt: Date.now(), simulated: true,
        kind: 'decision', verdict: valid ? 'accepted' : 'rejected' }, privateKey);
    },
  };
}
