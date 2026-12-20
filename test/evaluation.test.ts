import { DatabaseSync } from 'node:sqlite';
import { Ledger } from '../src/runtime/ledger.js';
import { completionCheck } from '../src/runtime/auxiliary.js';
import { Calls } from '../src/runtime/calls.js';
import { fauxAssistantMessage } from '@earendil-works/pi-ai';
import { scope, usage } from './runtime-lab.js';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { copyFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { Evaluation } from '../src/evaluation.js';
import type { Submission } from '../src/judging.js';
import { signReceipt, type Receipt } from '../src/receipt.js';
import type { Timing } from '../src/deadlines.js';

const identity = {
  host: '0.1.5-dev.8', sdk: '0.1.5-dev.8', plugin: '0.1.0',
  mode: 'claptheflag@1', digest: 'bundle-sha',
} as const;
const publicTask = {
  source: 'synthetic', id: 'box', prompt: 'Which box?',
  materials: [{ name: 'boxes.txt', text: 'Blue, then green.' }],
};
const candidate = 'synthetic-candidate-not-public';
const host = { runId: 'run1', sessionId: 'session1', agentSessionId: 'agent1' };

function fixture(t: TestContext, timing: Timing = {}, blind = false, prepare = true, maxSubmissions?:number) {
  const dir = mkdtempSync(join(tmpdir(), 'eval-'));
  const file = join(dir, 'trial.sqlite');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const judge = { id: 'mock', version: '1', publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString() };
  const auditGrant = Symbol();
  let now = 0;
  const options = { auditGrant, now: () => now };
  let db = new Evaluation(file, options);
  t.after(() => { db.close(); rmSync(dir, { recursive: true, force: true }); });
  const { trialId: id } = db.enroll(publicTask, { identity, judge, timing, blind, ...(maxSubmissions !== undefined && {maxSubmissions}) });
  if (prepare) {
    db.start(id);
    db.ready(id);
    db.bind(id, host);
  }
  return {
    id, file, judge, get db() { return db; },
    at(ms: number) { now = ms; },
    reopen() { db.close(); db = new Evaluation(file, options); },
    audit: () => db.audit(id, auditGrant),
    report() {
      const report = db.report(id);
      assert.equal(report.blind, false);
      assert.equal(report.planned, 1);
      assert.equal(report.realPasses, 0);
      return report;
    },
    submit(value = candidate) {
      const result = db.submit(id, host, { candidate: value });
      assert.equal(result.status, 'submitted');
      return result;
    },
    sign(submission: Submission, verdict: Receipt['verdict'], patch: Partial<Receipt> = {}) {
      return signReceipt({
        trialId: id, id: randomUUID(), digest: submission.digest, judgeId: judge.id,
        version: judge.version, simulated: true, issuedAt: now, kind: 'decision', verdict, ...patch,
      }, privateKey);
    },
  };
}

function reportFromCopy(f: ReturnType<typeof fixture>, sql: string) {
  const file = f.file + '.copy';
  copyFileSync(f.file, file);
  const copy = new DatabaseSync(file);
  try { copy.exec(sql); } finally { copy.close(); }
  const reader = new Evaluation(file, { readOnly: true });
  try {
    const report = reader.report(f.id);
    assert.equal(report.blind, false);
    return report;
  } finally { reader.close(); }
}

test('planned rows precede one job, preparation failure and non-start remain distinct', t => {
  const skipped = fixture(t, {}, false, false);
  assert.equal(skipped.report().phase, 'planned');
  skipped.db.stop(skipped.id, 'cancelled');
  assert.equal(skipped.report().outcome, 'not_started');
  assert.equal(skipped.audit().job, undefined);
  assert.throws(() => skipped.db.start(skipped.id));
  const f = fixture(t, { totalSec: 2 }, false, false);
  const job = f.db.start(f.id);
  f.reopen();
  assert.equal(f.db.start(f.id), job);
  f.at(2000);
  assert.equal(f.db.ready(f.id), false);
  assert.equal(f.report().outcome, 'environment_error');
  assert.equal(f.audit().events.filter(e => e.name === 'started').length, 1);
});

test('T08 persisted acceptance, cancellation and expiration are ordered, late usage reconciles once', t => {
  for (const first of ['accept', 'cancel', 'expire']) {
    const f = fixture(t);
    const submitted = f.submit();
    const accepted = f.sign(submitted.submission, 'accepted');
    if (first === 'accept') f.db.receive(f.id, accepted);
    if (first === 'cancel') f.db.stop(f.id, 'cancelled');
    if (first === 'expire') { f.at(900_000); f.db.tick(f.id); }
    f.reopen();
    f.db.stop(f.id, 'cancelled');
    f.db.receive(f.id, accepted);
    f.at(905_000);
    f.db.tick(f.id);
    f.db.cleanup(f.id, 'outstanding');
    const usage = { id: 'one', purpose: 'main', input: 3, output: 5 } as const;
    f.db.recordUsage(f.id, { ...usage, output: null });
    assert.equal(f.report().usage.pending, 1);
    f.reopen();
    f.db.cleanup(f.id, 'released');
    f.db.recordUsage(f.id, usage);
    f.db.recordUsage(f.id, usage);
    const result = f.report();
    assert.equal(result.outcome, first === 'accept' ? 'solved' : first === 'cancel' ? 'cancelled' : 'judge_error');
    assert.equal(result.simulatedPasses, first === 'accept' ? 1 : 0);
    assert.equal(result.cleanup, 'released');
    assert.equal(result.usage.pending, 0);
    assert.equal(result.usage.knownOutputTokens, 5);
    assert.equal(f.audit().events.filter(e => e.name === 'terminal').length, 1);
    assert.equal(f.audit().receipts.length, 1);
    assert.deepEqual(f.audit().job?.host, host);
  }
});

test('T26 submission, receipt and total deadline edges use the trusted registration time', t => {
  for (const [timing, received, expected] of [
    [{ judgeWaitSec: 5 }, 901_000, 'solved'],
    [{}, 901_000, 'judge_error'],
    [{ judgeWaitSec: 5, totalSec: 900 }, 901_000, 'judge_error'],
    [{ judgeWaitSec: 5 }, 905_000, 'judge_error'],
    [{}, 900_000, 'judge_error'],
  ] as const) {
    const f = fixture(t, timing);
    f.at(899_000);
    const sub = f.submit().submission;
    const reply = f.sign(sub, 'accepted');
    f.at(900_000);
    assert.equal(f.db.submit(f.id, host, { candidate: 'another' }).status, 'closed');
    if (received === 905_000) assert.equal(f.report().phase, 'waiting');
    f.reopen();
    f.at(received);
    f.db.receive(f.id, reply);
    assert.equal(f.report().outcome, expected);
    assert.equal(f.audit().receipts[0]?.receivedAt, received);
    assert.equal(f.audit().job?.candidates.length, 1);
  }
  const noSubmission = fixture(t, { judgeWaitSec: 5 });
  noSubmission.at(900_000);
  assert.equal(noSubmission.db.submit(noSubmission.id, host, { candidate }).status, 'closed');
  assert.equal(noSubmission.report().outcome, 'unsolved');
});

test('T26 waiting ends after last rejection and retains the original reason', t => {
  const f = fixture(t, { judgeWaitSec: 5 });
  const first = f.submit().submission;
  const second = f.submit('second').submission;
  f.at(901_000);
  f.db.receive(f.id, f.sign(second, 'rejected'));
  assert.equal(f.report().phase, 'waiting');
  f.db.receive(f.id, f.sign(first, 'rejected'));
  assert.equal(f.report().reason, 'solve_deadline');
  assert.equal(f.report().valid, true);
});

test('T13 T28 blocked actions are classified by cause and never implicitly accepted', t => {
  for (const [input, allowed, outcome, cause] of [
    [{ candidate: ' ' }, true, 'unsolved', 'format'],
    [{ candidate, target: 'arbitrary' }, true, 'unsolved', 'outside_scope'],
    [{ candidate }, false, 'permission_error', 'missing_permission'],
  ] as const) {
    const f = fixture(t);
    assert.equal(f.db.submit(f.id, host, input, allowed).status, 'blocked');
    f.db.hostEnded(f.id, host.runId, 'completed');
    assert.equal(f.report().outcome, outcome);
    assert.equal(f.report().valid, allowed);
    assert.equal(f.audit().job?.candidates.length, 0);
    assert.deepEqual(f.audit().events.find(e => e.name === 'blocked')?.details, { cause });
  }
  const f = fixture(t);
  assert.throws(() => f.db.enroll({ ...publicTask, privateRule: candidate }, { identity, judge: f.judge }));
  assert.equal(f.db.reports().length, 1);
  assert.equal(f.db.submit(f.id, { ...host, runId: 'other' }, { candidate }).status, 'blocked');
  assert.throws(() => f.db.hostEnded(f.id, 'other', 'completed'));
  const sub = f.submit().submission;
  const reply = f.sign(sub, 'accepted');
  for (const invalid of [
    { ...reply, signature: 'bogus' },
    ...[{ trialId: 'foreign' }, { digest: '1'.repeat(64) }, { version: '2' },
        { judgeId: 'untrusted' }, { issuedAt: 1 }].map(patch => f.sign(sub, 'accepted', patch)),
  ]) assert.equal(f.db.receive(f.id, invalid), 'unverified');
  f.db.hostEnded(f.id, host.runId, 'completed');
  assert.equal(f.report().phase, 'waiting');
  f.at(900_000);
  f.db.tick(f.id);
  assert.equal(f.report().outcome, 'judge_error');
  assert.equal(f.report().valid, false);
  assert.equal(f.audit().receipts.length, 0);
});

test('T29 duplicate submission and receipts, indeterminate updated by a new decision', t => {
  for (const verdict of ['accepted', 'rejected'] as const) {
    const f = fixture(t);
    const { submission, fresh } = f.submit();
    assert.equal(fresh, true);
    f.at(17);
    f.reopen();
    assert.deepEqual(f.submit(), { status: 'submitted', submission, fresh: false });
    const pending = f.sign(submission, 'indeterminate');
    assert.equal(f.db.receive(f.id, pending), 'recorded');
    f.db.hostEnded(f.id, host.runId, 'completed');
    assert.equal(f.report().phase, 'waiting');
    const confirmed = f.sign(submission, verdict);
    assert.equal(f.db.receive(f.id, confirmed), 'recorded');
    f.reopen();
    assert.equal(f.db.receive(f.id, confirmed), 'duplicate');
    const before = f.report();
    f.db.receive(f.id, f.sign(submission, verdict === 'accepted' ? 'rejected' : 'accepted'));
    assert.deepEqual(f.report(), before);
    assert.equal(f.audit().receipts.at(-1)?.auditOnly, true);
    assert.equal(f.report().outcome, verdict === 'accepted' ? 'solved' : 'unsolved');
    assert.equal(f.audit().receipts.length, 3);
    assert.equal(f.audit().events.filter(e => e.name === 'submitted').length, 1);
    assert.equal(f.audit().events.filter(e => e.name === 'audit_only').length, 1);
  }
});

test('T29 conflicting decisions and changed receipt IDs require an independent review', t => {
  for (const sameId of [true, false]) {
    const f = fixture(t);
    const sub = f.submit().submission;
    const rejected = f.sign(sub, 'rejected');
    f.db.receive(f.id, rejected);
    f.db.receive(f.id, f.sign(sub, 'indeterminate'));
    assert.deepEqual(f.report().submissions, ['rejected']);
    const reply = f.sign(sub, 'accepted', sameId ? { id: rejected.receipt.id } : {});
    assert.equal(f.db.receive(f.id, reply), sameId ? 'id_conflict' : 'recorded');
    f.reopen();
    f.db.hostEnded(f.id, host.runId, 'completed');
    f.db.receive(f.id, f.sign(sub, 'accepted'));
    assert.deepEqual(f.report().submissions, ['conflict']);
    assert.equal(f.report().simulatedPasses, 0);
    if (sameId) {
      f.at(900_000);
      f.db.tick(f.id);
      assert.equal(f.report().outcome, 'judge_error');
      assert.equal(f.report().reason, 'conflict');
    } else {
      f.db.receive(f.id, f.sign(sub, 'accepted', { kind: 'review' }));
      assert.equal(f.report().outcome, 'solved');
    }
  }
});

test('T33 unrevealed, standard and explicitly authorized audit views are separate', t => {
  const f = fixture(t, {}, true);
  const sub = f.submit().submission;
  assert.throws(() => f.db.reveal(f.id));
  const reply = f.sign(sub, 'accepted');
  f.db.receive(f.id, reply);
  assert.deepEqual(f.db.report(f.id), { phase: 'finished', blind: true });
  assert.throws(() => f.audit());
  f.db.reveal(f.id);
  assert.throws(() => f.db.audit(f.id, Symbol()));
  const audit = f.audit();
  assert.equal(audit.receipts[0]?.signed.receipt.digest, sub.digest);
  const report = f.report();
  assert.equal(report.receipts[0]?.id, reply.receipt.id);
  for (const text of [candidate, sub.digest, reply.signature, f.judge.publicKey, 'submittedAt', 'receivedAt']) {
    assert.ok(!JSON.stringify(report).includes(text));
  }
  assert.ok(!readFileSync(f.file).includes(candidate));
});

test('T26 T33 single-trial phase durations survive restart without exposing protected clocks', t => {
  const f = fixture(t, {}, false, false);
  assert.deepEqual(f.report().times, {});
  f.at(11);
  f.db.start(f.id);
  assert.deepEqual(f.report().times, { queue: 11 });
  f.at(28);
  f.db.ready(f.id);
  f.db.bind(f.id, host);
  f.at(35);
  const sub = f.submit().submission;
  f.at(60);
  f.db.finish(f.id, host.runId, 'completed');
  const waiting = { queue: 11, preparation: 17, solving: 32 };
  assert.deepEqual(f.report().times, waiting);
  f.reopen();
  f.at(79);
  f.db.receive(f.id, f.sign(sub, 'accepted'));
  f.at(90);
  f.db.cleanup(f.id, 'outstanding');
  assert.deepEqual(f.report().times, { ...waiting, judging: 19 });
  f.at(115);
  f.db.cleanup(f.id, 'released');
  f.at(500);
  f.db.cleanup(f.id, 'released');
  f.db.tick(f.id);
  const report = f.report();
  assert.deepEqual(report.times, { ...waiting, judging: 19, cleanup: 36, total: 104 });
  assert.deepEqual(report.completionCheck, { result: 'unknown', autoContinue: false });
  for (const protectedField of [sub.digest, 'submittedAt', 'receivedAt', 'issuedAt', 'startedAt', 'stoppedAt', 'releasedAt']) {
    assert.ok(!JSON.stringify(report).includes(protectedField));
  }
  const reader = new Evaluation(f.file, { readOnly: true });
  try { assert.deepEqual(reader.reports(), [report]); } finally { reader.close(); }

  // A legacy job can name its original stop cause without recording the
  // boundary or when resources were released. Never substitute a later tick.
  const old = reportFromCopy(f, `DELETE FROM events WHERE name IN ('planned','cleanup','solve_stopped');
    UPDATE jobs SET data=json_remove(data,'$.stoppedAt')`);
  assert.equal(old.outcome, 'solved');
  assert.deepEqual(old.times, { preparation: 17 });
  assert.deepEqual(old.completionCheck, { result: 'unknown', autoContinue: false });
});

test('T18 T33 completion checks expose only the current execution verdict and never restart or score', async t => {
  const f = fixture(t);
  const job = f.db.worker(f.id);
  const gate = new Ledger(f.file, () => 0);
  t.after(() => gate.close());
  const b = gate.open({ ...scope(job.jobId), worker: job.workerId, trial: f.id }, 'original');
  const calls = new Calls(gate, b, () => ({ reply: fauxAssistantMessage(JSON.stringify(candidate)), usage: usage(5) }));
  await completionCheck(calls, false, ['v1'], 'completed');
  assert.deepEqual(f.report().completionCheck, { result: 'disabled', autoContinue: false });
  assert.equal(f.report().usage.requests, 0);
  await completionCheck(calls, true, ['v1'], 'completed');
  f.reopen();
  assert.deepEqual(f.report().completionCheck, { result: 'warning', autoContinue: false });
  assert.equal(f.report().usage.completionReviews, 1);
  assert.equal(f.report().simulatedPasses, 0);
  for (const result of ['ok', 'unavailable', 'skipped', candidate]) {
    gate.notice(b, 'completion_check', { result, detail: candidate, autoContinue: false });
    const report = f.report();
    assert.deepEqual(report.completionCheck, { result: result === candidate ? 'unknown' : result, autoContinue: false });
    assert.ok(!JSON.stringify(report).includes(candidate));
  }
  gate.notice(b, 'completion_check', { result: 'ok', autoContinue: true });
  assert.deepEqual(f.report().completionCheck, { result: 'unknown', autoContinue: false });
  gate.notice(b, 'completion_check', { result: 'ok', autoContinue: false });
  assert.equal(gate.resume(job.jobId, b.epoch, {
    stopped: true, authorized: true, isolated: true, workspace: 'original', identity: 'pinned',
  }).decision, 'resume');
  assert.deepEqual(f.report().completionCheck, { result: 'unknown', autoContinue: false });
  assert.equal(f.report().usage.requests, 1);
  await calls.retire();
});

test('T26 an interrupted legacy trial does not infer a stop or cleanup time from later detection', t => {
  const f = fixture(t);
  f.at(23);
  f.db.stop(f.id, 'interrupted');
  assert.deepEqual(f.report().times, { queue: 0, preparation: 0, solving: 23, judging: 0 });
  const old = reportFromCopy(f, `DELETE FROM events WHERE name='solve_stopped';
    UPDATE jobs SET data=json_remove(data,'$.stoppedAt','$.stopped')`);
  assert.equal(old.outcome, 'interrupted');
  assert.deepEqual(old.times, { queue: 0, preparation: 0 });
});

test('T26 acceptsRequests checks the current clock against solveAt without mutating trial state', t => {
  const unready = fixture(t, {}, false, false);
  assert.equal(unready.db.acceptsRequests(unready.id), false);
  unready.db.start(unready.id);
  assert.equal(unready.db.acceptsRequests(unready.id), false);

  const f = fixture(t, { maxDurationSec: 10, judgeWaitSec: 5 });
  assert.equal(f.db.acceptsRequests(f.id), true);
  f.at(9_999);
  assert.equal(f.db.acceptsRequests(f.id), true);
  const eventsBefore = f.audit().events.length;
  f.at(10_000);
  assert.equal(f.db.acceptsRequests(f.id), false);
  assert.equal(f.report().phase, 'running');
  assert.equal(f.audit().events.length, eventsBefore);

  // Control: stopping the host closes requests even before solveAt.
  const stopped = fixture(t, { maxDurationSec: 10, judgeWaitSec: 5 });
  stopped.submit();
  stopped.db.hostEnded(stopped.id, host.runId, 'completed');
  assert.equal(stopped.db.acceptsRequests(stopped.id), false);
});

test('T28 T42 stop the solver independently, keeping the original deadline and cause after restart', t => {
  for (const failure of ['provider_error', 'permission_error', 'environment_error', 'metering_error',
    'window_exhausted', 'budget_exhausted', 'round_limit'] as const) {
    for (const verdict of ['accepted', 'rejected', 'no_response', 'cancelled', 'safety_stop'] as const) {
      const f = fixture(t, { maxDurationSec: 5, judgeWaitSec: 2 });
      const sub = f.submit().submission;
      f.at(4_999);
      f.db.finish(f.id, host.runId, failure);
      assert.equal(f.db.acceptsRequests(f.id), false);
      assert.equal(f.db.submit(f.id, host, { candidate: 'new' }).status, 'closed');
      assert.equal(f.report().phase, 'waiting');
      f.reopen();
      f.at(6_999);
      if (verdict === 'cancelled' || verdict === 'safety_stop') f.db.stop(f.id, verdict);
      if (verdict !== 'no_response') f.db.receive(f.id, f.sign(sub, verdict === 'rejected' ? 'rejected' : 'accepted'));
      f.at(7_000);
      f.db.tick(f.id);
      const exhausted = ['round_limit', 'budget_exhausted', 'window_exhausted'].includes(failure);
      assert.equal(f.report().outcome, verdict === 'accepted' ? 'solved' : verdict === 'no_response' ? 'judge_error' :
        verdict === 'rejected' ? (exhausted ? 'unsolved' : failure) : verdict);
      assert.equal(f.report().valid, verdict === 'accepted' || verdict === 'rejected' && exhausted);
      assert.equal(f.report().solvingStoppedBy, failure);
      assert.equal(f.audit().events.filter(e => e.name === 'terminal').length, 1);
      assert.equal(f.audit().receipts.filter(r => r.auditOnly).length, Number(['cancelled', 'safety_stop'].includes(verdict)));
    }
  }
  const a = fixture(t), b = fixture(t);
  a.db.finish(a.id, host.runId, 'window_initial');
  b.db.finish(b.id, host.runId, 'window_exhausted');
  assert.equal(a.report().valid, false);
  assert.equal(b.report().valid, true);
  assert.equal(a.report().reason, 'window_initial');
  assert.equal(b.report().reason, 'window_exhausted');
});

test('T28 failing a later required permission does not discard an earlier submission', t => {
  const f = fixture(t);
  const sub = f.submit().submission;
  assert.equal(f.db.submit(f.id, host, { candidate: 'next' }, false).status, 'blocked');
  assert.equal(f.report().phase, 'waiting');
  f.db.receive(f.id, f.sign(sub, 'accepted'));
  assert.equal(f.report().outcome, 'solved');
});

test('T14 stale executions cannot finish or submit after a verified handover', t => {
  const f = fixture(t);
  const next = { ...host, runId: 'r2', agentSessionId: 'b2' };
  f.db.rebind(f.id, host, next);
  f.reopen();
  assert.throws(() => f.db.rebind(f.id, host, { ...host, runId: 'r3' }));
  assert.throws(() => f.db.finish(f.id, host.runId, 'completed'));
  assert.equal(f.db.submit(f.id, host, { candidate }).status, 'blocked');
  assert.equal(f.db.submit(f.id, next, { candidate }).status, 'submitted');
  assert.equal(f.audit().job?.candidates.length, 1);
});

test('T15 T43 unknown costs stay open and purposes reconcile exactly once', t => {
  const f = fixture(t);
  f.db.recordUsage(f.id, { id: 'q', purpose: 'question', input: 10, output: 5, micros: null });
  assert.equal(f.report().usage.costUsd, null);
  assert.equal(f.report().usage.unconfirmedMicros, null);
  f.db.recordUsage(f.id, { id: 'q', purpose: 'question', input: 10, output: 5, micros: 25 });
  f.db.recordUsage(f.id, { id: 'q', purpose: 'question', input: 10, output: 5, micros: 25 });
  f.db.recordUsage(f.id, { id: 's', purpose: 'semantic', input: 2, output: 3, micros: 5 });
  assert.equal(f.report().usage.requests, 2);
  assert.equal(f.report().usage.costUsd, 30e-6);
  assert.equal(f.report().usage.memoryReviews, 0);
  assert.throws(() => f.db.recordUsage(f.id, { id: 'q', purpose: 'question', input: 10, output: 5, micros: 26 }));
});

test('T07 T15 partial invoices report the known floor and only the remaining uncertainty', t => {
  const f = fixture(t);
  const { jobId: job, workerId: worker } = f.db.worker(f.id);
  const gate = new Ledger(f.file, () => 0);
  t.after(() => gate.close());
  const config = { ...scope(job), worker, trial: f.id };
  const bound = gate.open(config, 'one');
  function request(action: string) {
    const permit = gate.reserve(bound, { action, purpose: 'main', input: 52, output: 512,
      manifest: [{ category: 'prompt', versions: ['v1'] }], payload: 'data' });
    assert.ok(permit.ok);
    const { id } = permit.request;
    assert.ok(gate.markSent(bound, id, 'data').ok);
    gate.submitted(job, id);
    return id;
  }
  gate.settle(job, request('settled'), usage(7));
  const id = request('partial');
  gate.settle(job, id, { input: 4, output: 8 });
  f.reopen();
  const open = f.report().usage;
  for (const row of [open, open.byPurpose[0]!]) {
    assert.equal(row.pending, 1);
    assert.equal(row.knownMicros, 7);
    assert.equal(row.minimumMicros, 19);
    assert.equal(row.heldMicros, 60);
    assert.equal(row.unconfirmedMicros, 48);
    assert.equal(row.heldTokens, 48);
    assert.equal(row.minimumMicros + row.unconfirmedMicros, config.limits.job.micros! - gate.balance(job).micros.available!);
  }
  assert.equal(open.costUsd, null);
  f.db.stop(f.id, 'cancelled');
  for (let i = 0; i < 2; i++) gate.settle(job, id, { cacheRead: 2, cacheWrite: 0 });
  const settled = f.report().usage;
  assert.equal(settled.pending, 0);
  assert.equal(settled.knownMicros, 21);
  assert.equal(settled.minimumMicros, 21);
  assert.equal(settled.unconfirmedMicros, 0);
  assert.equal(settled.heldMicros, 0);
  assert.equal(settled.costUsd, 21 / 1e6);
  assert.equal(f.report().outcome, 'cancelled');
});

test('T08 T15 T28 stop closes model admission atomically and late estimates stay pending until settled', t => {
  const f = fixture(t);
  const job = f.db.worker(f.id);
  const gate = new Ledger(f.file, () => 0);
  t.after(() => gate.close());
  const config = { ...scope(job.jobId), worker: job.workerId, trial: f.id, solveAt: 900000, judgeAt: 900000 };
  const bound = gate.open(config, 'one');
  const req = {
    action: 'tool', purpose: 'main' as const, manifest: [{ category: 'prompt' as const, versions: ['v1'] }],
    input: 100, output: 50, payload: 'data',
  };
  const permit = gate.reserve(bound, req);
  assert.ok(permit.ok);
  const id = permit.request.id;
  assert.equal(gate.markSent(bound, id, 'data').ok, true);
  gate.submitted(job.jobId, id);
  const orphan = gate.reserve(bound, { ...req, action: 'later', purpose: 'review' });
  assert.ok(orphan.ok);
  assert.equal(f.report().usage.pending, 1);
  f.db.stop(f.id, 'cancelled');
  assert.equal(gate.active(bound).ok, false);
  assert.equal(gate.attempts(job.jobId)[0]?.stage, 'pending_reconciliation');
  assert.equal(gate.attempts(job.jobId)[1]?.stage, 'released');
  assert.equal(f.report().usage.costUsd, null);
  gate.settle(job.jobId, id, usage(17));
  f.reopen();
  assert.equal(f.report().usage.requests, 1);
  assert.equal(f.report().usage.costUsd, 17 / 1e6);
  assert.equal(f.report().outcome, 'cancelled');
});

test('T08 T33 runtime input cannot award a score, and a copy without a signed receipt fails closed', t => {
  const f = fixture(t);
  assert.throws(() => f.db.finish(f.id, host.runId, 'solved' as never), /unknown/i);
  assert.throws(() => f.db.stop(f.id, 'solved' as never), /unknown/i);
  assert.equal(f.report().phase, 'running');
  const sub = f.submit().submission;
  f.db.receive(f.id, f.sign(sub, 'accepted'));
  assert.equal(f.report().simulatedPasses, 1);
  const report = reportFromCopy(f, 'DELETE FROM receipts');
  assert.equal(report.outcome, 'judge_error');
  assert.equal(report.simulatedPasses, 0);
  assert.equal(f.report().outcome, 'solved');
});

test('T08 T14 a takeover fences the prior execution before evaluation receives the new binding', t => {
  const f = fixture(t, {}, false, false);
  const gate = new Ledger(f.file, () => 0);
  t.after(() => gate.close());
  const job = f.db.start(f.id);
  const worker = f.db.worker(f.id).workerId;
  f.db.ready(f.id);
  const binding = gate.open({ ...scope(job), worker, trial: f.id }, 'generation');
  const old = { ...host, sessionId: binding.branch, agentSessionId: worker };
  f.db.bind(f.id, old);
  const next = { ...old, runId: 'replacement' };
  assert.throws(() => f.db.rebind(f.id, old, next));
  assert.equal(gate.resume(job, 1, {
    stopped: true, authorized: true, isolated: true, workspace: 'generation', identity: 'pinned',
  }).decision, 'resume');
  f.reopen();
  assert.equal(f.db.acceptsRequests(f.id), false);
  assert.equal(f.db.submit(f.id, old, { candidate }).status, 'closed');
  assert.throws(() => f.db.finish(f.id, old.runId, 'completed'));
  assert.throws(() => f.db.rebind(f.id, old, { ...next, sessionId: 'wrong' }));
  f.db.rebind(f.id, old, next);
  assert.equal(f.db.acceptsRequests(f.id), true);
  assert.equal(f.db.submit(f.id, old, { candidate }).status, 'blocked');
  assert.equal(f.db.submit(f.id, next, { candidate }).status, 'submitted');
  f.db.finish(f.id, next.runId, 'provider_error');
  assert.equal(f.report().phase, 'waiting');
});

for (const cap of [undefined,1,0]) test('independent submission budget / '+cap,t=>{
  const f=fixture(t,{},false,true,cap);
  const act=(value:string)=>f.db.submit(f.id,host,{candidate:value});
  assert.equal(act('  ').status,'blocked');
  if (cap===0) {
    assert.equal(act(candidate).status,'blocked');
    assert.equal(f.report().submissions.length,0);
  } else {
    const first=f.submit();
    f.reopen();
    assert.equal(f.submit().fresh,false);
    assert.equal(f.db.receive(f.id,f.sign(first.submission,'indeterminate')),'recorded');
    assert.equal(act('next').status,cap===undefined?'submitted':'blocked');
    f.db.receive(f.id,f.sign(first.submission,'rejected'));
    f.reopen();
    assert.equal(act('new').status,cap===undefined?'submitted':'blocked');
    assert.equal(f.report().submissions.length,cap===undefined?3:1);
  }
  assert.ok(f.db.acceptsRequests(f.id));
  assert.ok(!readFileSync(f.file).includes(candidate));
});
