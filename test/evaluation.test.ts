import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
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

function fixture(t: TestContext, timing: Timing = {}, blind = false, prepare = true) {
  const dir = mkdtempSync(join(tmpdir(), 'eval-'));
  const file = join(dir, 'trial.sqlite');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const judge = { id: 'mock', version: '1', publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString() };
  const auditGrant = Symbol();
  let now = 0;
  const options = { auditGrant, now: () => now };
  let db = new Evaluation(file, options);
  t.after(() => { db.close(); rmSync(dir, { recursive: true, force: true }); });
  const { trialId: id } = db.enroll(publicTask, { identity, judge, timing, blind });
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
