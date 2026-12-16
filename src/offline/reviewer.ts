import type { ReviewPackage, ReviewReply, Reviewer, Usage, Verdict } from '../evidence/review.js';

type Rule = { when: (pkg: ReviewPackage) => boolean; verdict: Verdict; basis?: string };
type Behavior = 'reply' | 'fail' | 'hang';
export type MockReviewerOptions = {
  id?: string;
  rules?: readonly Rule[];
  usage?: Usage | null;
  behavior?: Behavior;
  gate?: (pkg: ReviewPackage) => Promise<void>;
};

function abortable<T>(work: Promise<T>, signal: AbortSignal) {
  const aborted = Promise.withResolvers<never>();
  const abort = () => aborted.reject(signal.reason);
  if (signal.aborted) abort();
  else signal.addEventListener('abort', abort, { once: true });
  return Promise.race([work, aborted.promise]).finally(() => signal.removeEventListener('abort', abort));
}

// Offline fixture for the Memory Agent. Deterministic rules decide; unmatched packages are
// "unsupported". Every reply is marked simulated and carries synthetic usage.
export function mockReviewer(options: MockReviewerOptions = {}) {
  const packages: ReviewPackage[] = [];
  let behavior: Behavior = options.behavior ?? 'reply';
  const reviewer = {
    id: options.id ?? 'memory-agent:mock',
    simulated: true as const,
    get calls() { return packages.length; },
    packages,
    setBehavior(next: Behavior) { behavior = next; },
    async review(pkg: ReviewPackage, signal: AbortSignal): Promise<ReviewReply> {
      packages.push(structuredClone(pkg));
      if (behavior === 'fail') throw new Error('Simulated reviewer failure');
      if (behavior === 'hang') await abortable(new Promise<never>(() => {}), signal);
      if (options.gate) await abortable(options.gate(pkg), signal);
      const rule = options.rules?.find(r => r.when(pkg));
      const verdict = rule?.verdict ?? 'unsupported';
      return {
        verdict, simulated: true,
        basis: `simulated: ${rule?.basis ?? 'no rule matched'}`,
        citations: verdict === 'unsupported' ? [] : pkg.evidence.map(e => e.citation),
        usage: options.usage === undefined
          ? { input: Math.ceil(new TextEncoder().encode(JSON.stringify(pkg)).byteLength / 3), output: 16 }
          : options.usage,
      };
    },
  } satisfies Reviewer & Record<string, unknown>;
  return reviewer;
}
