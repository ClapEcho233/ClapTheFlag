const DEFAULT_MAX_DURATION_SEC = 900;
const DEFAULT_JUDGE_WAIT_SEC = 0;
const MS_PER_SEC = 1000n;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

export type Timing = {
  maxDurationSec?: number;
  judgeWaitSec?: number;
  totalSec?: number;
};

function assertNonNegSafeInt(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative safe integer`);
  }
  return value === 0 ? 0 : value;
}

function cap(value: bigint, limit: bigint | undefined): bigint {
  return limit !== undefined && limit < value ? limit : value;
}

function toSafeMs(value: bigint, name: string): number {
  if (value > MAX_SAFE_BIGINT) {
    throw new RangeError(`${name} overflows safe integer milliseconds`);
  }
  return Number(value);
}

export function deadlines(
  startedAt: number,
  readyAt: number,
  timing: Timing = {},
): { solveAt: number; judgeAt: number } {
  const start = assertNonNegSafeInt(startedAt, 'startedAt');
  const ready = assertNonNegSafeInt(readyAt, 'readyAt');
  if (ready < start) {
    throw new RangeError('readyAt must not be earlier than startedAt');
  }
  const {
    maxDurationSec = DEFAULT_MAX_DURATION_SEC,
    judgeWaitSec = DEFAULT_JUDGE_WAIT_SEC,
    totalSec,
  } = timing;
  const maxDur = assertNonNegSafeInt(maxDurationSec, 'maxDurationSec');
  const judgeWait = assertNonNegSafeInt(judgeWaitSec, 'judgeWaitSec');
  const total = totalSec === undefined ? undefined : assertNonNegSafeInt(totalSec, 'totalSec');

  const totalCap = total === undefined ? undefined : BigInt(start) + BigInt(total) * MS_PER_SEC;
  const solve = cap(BigInt(ready) + BigInt(maxDur) * MS_PER_SEC, totalCap);
  const judge = cap(solve + BigInt(judgeWait) * MS_PER_SEC, totalCap);
  return { solveAt: toSafeMs(solve, 'solveAt'), judgeAt: toSafeMs(judge, 'judgeAt') };
}

export function windowAt(
  limits: { solveAt: number; judgeAt: number },
  now: number,
): 'solving' | 'waiting' | 'expired' {
  const solveAt = assertNonNegSafeInt(limits.solveAt, 'solveAt');
  const judgeAt = assertNonNegSafeInt(limits.judgeAt, 'judgeAt');
  const at = assertNonNegSafeInt(now, 'now');
  if (judgeAt < solveAt) {
    throw new RangeError('judgeAt must not be earlier than solveAt');
  }
  if (at < solveAt) return 'solving';
  if (at < judgeAt) return 'waiting';
  return 'expired';
}
