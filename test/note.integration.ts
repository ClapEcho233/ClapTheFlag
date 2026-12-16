import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { Evaluation } from '../src/evaluation.js';
import { inspectMode } from '../src/host.js';
import { listenForSubmissions } from '../src/offline/bridge.js';
import { meetingJudge } from '../src/offline/judge.js';
import { lab } from './lab.js';
import { runNote, submissionConfig } from '../src/offline/run.js';

test('T01 T20 T33 one public task, three outcomes, separate receipts and reproducible reports', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'notes-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'evaluation.sqlite');
  const reports = [];
  for (const [scenario, outcome, calls] of [
    ['accepted', 'solved', 3], ['no-candidate', 'unsolved', 1], ['timeout', 'judge_error', 3],
  ] as const) {
    const report = await runNote(file, scenario);
    t.diagnostic(JSON.stringify({ scenario, outcome: report.outcome, usage: report.usage, cleanup: report.cleanup }));
    assert.equal(report.blind, false);
    assert.equal(report.outcome, outcome);
    assert.equal(report.host, 'completed');
    assert.equal(report.realPasses, 0);
    assert.equal(report.simulatedPasses, Number(outcome === 'solved'));
    assert.equal(report.usage.requests, calls);
    assert.equal(report.usage.completionReviews, Number(calls === 3));
    assert.equal(report.usage.pending, 0);
    assert.equal(report.cleanup, 'released');
    assert.equal(report.receipts.length, Number(outcome === 'solved'));
    assert.deepEqual(report.submissions, scenario === 'no-candidate' ? []
      : [scenario === 'timeout' ? 'indeterminate' : 'accepted']);
    assert.equal(report.valid, outcome !== 'judge_error');
    assert.doesNotMatch(JSON.stringify(report), /[AB] 室|publicKey|signature|submittedAt|receivedAt/);
    reports.push(report);
  }
  assert.equal(new Set(reports.map(r => r.task.fingerprint)).size, 1);
  assert.equal(new Set(reports.map(r => r.trialId)).size, 3);
  const reopened = new Evaluation(file, { readOnly: true });
  try { assert.deepEqual(reopened.reports(), reports); } finally { reopened.close(); }
});

test('T08 T13 cancellation and independent rejection cannot score', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'notes-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'evaluation.sqlite');
  const cancelled = await runNote(file, 'cancel');
  assert.equal(cancelled.blind, false);
  assert.equal(cancelled.outcome, 'cancelled');
  assert.equal(cancelled.host, 'cancelled');
  assert.equal(cancelled.usage.pending, 1);
  assert.equal(cancelled.cleanup, 'released');
  const deadline = await runNote(file, 'solve-deadline');
  assert.equal(deadline.blind, false);
  assert.equal(deadline.outcome, 'unsolved');
  assert.equal(deadline.host, 'cancelled');
  assert.equal(deadline.reason, 'solve_deadline');
  assert.equal(deadline.usage.pending, 1);
  const rejected = await runNote(file, 'rejected');
  assert.equal(rejected.blind, false);
  assert.equal(rejected.outcome, 'unsolved');
  assert.equal(rejected.receipts[0]?.verdict, 'rejected');
  assert.equal(rejected.simulatedPasses, 0);
});

test('T13 submission profile refuses ungranted Host tools', async t => {
  const f = await lab(t);
  await f.install();
  await writeFile(join(f.root, 'synthetic.txt'), 'synthetic-main-marker');
  await f.start('claptheflag@1', submissionConfig);
  f.model.answers.push({ tool: 'read_file', args: { path: 'synthetic.txt' } }, { text: 'done' });
  const { runId } = await f.submit('Attempt an unavailable synthetic read.');
  const { run } = await f.finish(runId);
  t.diagnostic(JSON.stringify({ state: run.status, error: run.error?.code,
    tools: run.tools?.map(t => ({ name: t.call.toolName, status: t.result?.outcome.status })) }));
  assert.deepEqual(f.model.requests[0]?.tools, ['ctf_submit']);
  assert.equal(run.tools?.[0]?.call.toolName, 'read_file');
  assert.equal(run.tools[0].result?.outcome.status, 'error');
  assert.ok(f.model.requests.every(row => !row.sawMarker));
});

test('T29 T33 two Host submissions dispatch once and expose only acknowledgement', async t => {
  const f = await lab(t);
  await f.install();
  await f.start('claptheflag@1', submissionConfig);
  const { identity } = await inspectMode(f.root, f.bundle);
  const judge = meetingJudge();
  const db = new Evaluation(':memory:');
  const { trialId, task } = db.enroll({
    source: 'synthetic', id: 'duplicate-note', prompt: 'Read the last line.',
    materials: [{ name: 'note.txt', text: 'First line\nLast line' }],
  }, { identity, judge: judge.identity });
  db.start(trialId);
  db.ready(trialId);
  let dispatches = 0;
  const bridge = await listenForSubmissions(f.root, db, trialId, (submission, value) => {
    dispatches++;
    judge.acceptSubmission(submission, value);
  });
  const gate = Promise.withResolvers<void>();
  try {
    f.model.holdUntil(gate.promise);
    const submit = { tool: 'ctf_submit', args: { candidate: 'Last line' } };
    f.model.answers.push(submit, submit, { text: 'done' },
      { text: JSON.stringify({ goalAchieved: true, isGenuineExternalBlocker: false }) });
    const { runId, sessionId, turnId } = await f.submit(JSON.stringify(task));
    const turn = (await f.send({ type: 'run.query', runId })).turns?.find(row => row.id === turnId);
    assert.ok(turn && 'agentSessionId' in turn && typeof turn.agentSessionId === 'string');
    db.bind(trialId, { runId, sessionId, agentSessionId: turn.agentSessionId });
    gate.resolve();
    const { run } = await f.finish(runId);
    assert.equal(run.status, 'completed');
    assert.equal(bridge.failed, false);
    assert.equal(dispatches, 1);
    assert.equal(run.tools?.length, 2);
    for (const tool of run.tools) {
      assert.equal(tool.call.toolName, 'ctf_submit');
      const outcome = tool.result?.outcome;
      assert.ok(outcome && 'content' in outcome);
      assert.deepEqual(outcome.content, [{ type: 'text', text: 'submitted' }]);
    }
    db.hostEnded(trialId, runId, 'completed');
    assert.equal(db.report(trialId).phase, 'waiting');
    const [reply] = judge.deliver(Date.now());
    assert.equal(db.receive(trialId, reply), 'recorded');
    assert.equal(db.receive(trialId, reply), 'duplicate');
    const report = db.report(trialId);
    assert.equal(report.blind, false);
    assert.deepEqual(report.submissions, ['rejected']);
    assert.equal(report.receipts.length, 1);
  } finally {
    gate.resolve();
    await bridge.close();
    db.close();
  }
});
