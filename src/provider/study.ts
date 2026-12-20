import type { outputStatus } from '../runtime/policy.js';
import type { SubmissionBudget } from '../judging.js';
import type { Ledger } from '../runtime/ledger.js';

const studies = ['status', 'diagnostics', 'brief', 'recall', 'drafts', 'organize', 'semantic'] as const;
export type Study = typeof studies[number];

export function normalizeStudy(input: readonly string[] = []): readonly Study[] {
  if (!Array.isArray(input)) throw new Error('Invalid study');
  const names = studies.filter(s => input.includes(s));
  if (names.length !== input.length) throw new Error('Invalid or repeated study');
  return Object.freeze(names);
}

export function studyOption(args: string[]) {
  const index = args.findIndex(s => s.startsWith('--study='));
  return index < 0 ? [] : normalizeStudy(args.splice(index,1)[0]!.slice(8).split(','));
}

export type Verdict = 'unsubmitted' | 'pending' | 'accepted' | 'rejected';
export function submissionOption(args:string[]) {
  const index=args.findIndex(s=>s.startsWith('--max-submissions='));
  if (index<0) return undefined;
  const raw=args.splice(index,1)[0]!.split('=');
  if (raw.length!==2 || !/^(0|[1-9][0-9]*)$/.test(raw[1]!) || !Number.isSafeInteger(Number(raw[1])))
    throw new Error('Invalid submission limit');
  return Number(raw[1]);
}

export type SolverStatus = Progress | { submissions: SubmissionBudget; secondsLeft?: number } |
  ({ submissions: SubmissionBudget; secondsLeft: number } & ReturnType<typeof outputStatus>);
export type Progress = {
  submissions?:SubmissionBudget;
  currency: 'USD' | 'CNY' | 'TOK'; availableMicros: number; secondsLeft: number; cleanRoomsLeft: number; verdict: Verdict;
};

// Snapshot before reservation. Host admission and billing still use the live ledger.
export function progress(book: Ledger, job: string, verdict: Verdict, now: number): Progress {
  const { plan, rooms, at } = book.state(job);
  const left = book.balance(job).micros.available;
  if (!plan.estimateCurrency || !Number.isSafeInteger(left)) throw new Error('Missing solver budget');
  return { currency: plan.estimateCurrency, availableMicros: Math.max(0, left!),
    secondsLeft: Math.max(0, Math.floor((plan.solveAt - Math.max(now, at))/1000)),
    cleanRoomsLeft: Math.max(0, plan.limits.cleanRoomRetries-rooms), verdict };
}

export function statusMessage(solverStatus: SolverStatus) {
  const note = solverStatus.submissions ?
    'submissions 为本题正式提交上限、剩余次数和待确认数。判错或待确认占用次数，重复不扣。remaining=1 即最后一次，0 时仍可探索。自行决定是否先验证。' : '';
  return { role: 'user' as const, content: JSON.stringify({ solverStatus,
    meaning: note + ('currency' in solverStatus ? '本题按有解处理，以独立判题通过为完成。拒绝只排除该候选。资源允许时可继续尝试其他思路。按需申请净室可从获准事实重新开始，共用原额度和期限。余额为本次预留前可用的' + (solverStatus.currency==='TOK' ? '整数 token 数' : '百万分之一货币单位') + '，时间为剩余秒数。无需用完预算。' : '') }) };
}
