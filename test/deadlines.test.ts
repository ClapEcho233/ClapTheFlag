import assert from 'node:assert/strict';
import test from 'node:test';
import { deadlines, windowAt, type Timing } from '../src/deadlines.js';

test('default 900s solve with 0s and 5s wait windows', () => {
  const ready = 15_000;
  const zeroWait = deadlines(10_000, ready);
  assert.deepEqual(zeroWait, { solveAt: 915_000, judgeAt: 915_000 });
  assert.deepEqual(deadlines(10_000, ready, { judgeWaitSec: 0 }), zeroWait);
  assert.equal(windowAt(zeroWait, ready + 899_000), 'solving');
  assert.equal(windowAt(zeroWait, ready + 900_000), 'expired');
  assert.equal(windowAt(zeroWait, ready + 901_000), 'expired');
  const fiveWait = deadlines(10_000, ready, { judgeWaitSec: 5 });
  assert.deepEqual(fiveWait, { solveAt: 915_000, judgeAt: 920_000 });
  assert.equal(windowAt(fiveWait, ready + 899_000), 'solving');
  assert.equal(windowAt(fiveWait, ready + 900_000), 'waiting');
  assert.equal(windowAt(fiveWait, ready + 901_000), 'waiting');
  assert.equal(windowAt(fiveWait, ready + 905_000), 'expired');
});

test('totalSec 900 caps equal deadlines and partial judge window', () => {
  const timing: Timing = { judgeWaitSec: 5, totalSec: 900 };
  const capped = deadlines(10_000, 10_000, timing);
  assert.deepEqual(capped, { solveAt: 910_000, judgeAt: 910_000 });
  assert.equal(windowAt(capped, 10_000 + 899_000), 'solving');
  assert.equal(windowAt(capped, 10_000 + 900_000), 'expired');
  assert.equal(windowAt(capped, 10_000 + 901_000), 'expired');
  const partial = deadlines(10_000, 20_000, { maxDurationSec: 888, judgeWaitSec: 5, totalSec: 900 });
  assert.deepEqual(partial, { solveAt: 908_000, judgeAt: 910_000 });
  assert.equal(windowAt(partial, 907_999), 'solving');
  assert.equal(windowAt(partial, 908_000), 'waiting');
  assert.equal(windowAt(partial, 909_999), 'waiting');
  assert.equal(windowAt(partial, 910_000), 'expired');
});

test('late readyAt cannot exceed totalSec and zero values are valid', () => {
  const late = deadlines(10_000, 915_000, { judgeWaitSec: 5, totalSec: 900 });
  assert.deepEqual(late, { solveAt: 910_000, judgeAt: 910_000 });
  assert.equal(windowAt(late, 915_000), 'expired');
  assert.deepEqual(deadlines(10_000, 30_000, { judgeWaitSec: 5, totalSec: 900 }), { solveAt: 910_000, judgeAt: 910_000 });
  assert.deepEqual(deadlines(0, 0, { maxDurationSec: 0 }), { solveAt: 0, judgeAt: 0 });
  assert.deepEqual(deadlines(100, 100, { judgeWaitSec: 5, totalSec: 0 }), { solveAt: 100, judgeAt: 100 });
  assert.equal(windowAt({ solveAt: 0, judgeAt: 0 }, 0), 'expired');
});

test('rejects readyAt before startedAt, invalid inputs, and overflow', () => {
  const max = Number.MAX_SAFE_INTEGER;
  assert.deepEqual(deadlines(max - 1_000, max - 1_000, { maxDurationSec: 1 }), { solveAt: max, judgeAt: max });
  assert.throws(() => deadlines(10_000, 9_999));
  assert.throws(() => deadlines(max - 999, max - 999, { maxDurationSec: 1 }));
  assert.throws(() => deadlines(max - 1_999, max - 1_999, { maxDurationSec: 1, judgeWaitSec: 1 }));
  assert.throws(() => deadlines(0, 0, { maxDurationSec: Math.floor(max / 1_000) + 1 }));
  assert.throws(() => deadlines(-1, 0));
  assert.throws(() => deadlines(0, 1.5));
  assert.throws(() => deadlines(0, max + 1, { maxDurationSec: 0 }));
  assert.throws(() => deadlines(0, 0, { maxDurationSec: -1 }));
  assert.throws(() => deadlines(0, 0, { judgeWaitSec: 0.5 }));
  assert.throws(() => deadlines(0, 0, { totalSec: Number.NaN }));
});
