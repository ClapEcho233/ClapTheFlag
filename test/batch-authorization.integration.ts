import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { Batch, dashboard, freezeOfflineVariant, type BatchTrial } from '../src/batch/index.js';
import { Evaluation } from '../src/evaluation.js';
import { startSyntheticPlan } from '../src/offline/authorization.js';
import { runBatch } from '../src/offline/batch.js';
import { fixture, note } from '../src/offline/fixtures.js';
import { rehearsePilot } from '../src/offline/pilot.js';
import { runNote } from '../src/offline/run.js';
import { meetingJudge } from '../src/offline/judge.js';
import { Ledger } from '../src/runtime/ledger.js';
import { auditPilot } from '../src/runtime/pilot.js';
import { digest } from '../src/runtime/policy.js';

function database(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-approval-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'evaluation.sqlite');
}

function audit(file: string) {
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    return {
      grants: db.prepare('SELECT * FROM ctrl_grants ORDER BY rowid').all(),
      actions: db.prepare('SELECT * FROM ctrl_commands ORDER BY rowid').all(),
      events: db.prepare('SELECT name,actor,target,details FROM ctrl_events ORDER BY seq').all(),
    };
  } finally { db.close(); }
}

for (const mode of ['independent', 'shared', 'pilot'] as const) {
  test('T16 T32 one synthetic start approval covers the entire frozen plan / ' + mode, async t => {
    const file = database(t);
    const atSend: string[][] = [];
    const { planId } = mode === 'pilot' ? await rehearsePilot(file, 2, () => {
      const send = fixture('accepted');
      return packet => {
        atSend.push(audit(file).events.map(row => String(row.name)));
        return send(packet);
      };
    }) : await runBatch(file, mode === 'shared');
    if (mode === 'pilot') assert.deepEqual(atSend, [['approved', 'accepted'], ['approved', 'accepted']]);
    const budget = mode === 'independent' ? 8 * 3_500_000 : mode === 'shared' ? 2 * 4_000_000 : 2 * 3_500_000;
    const journal = audit(file);
    assert.equal(journal.grants.length, 1);
    assert.equal(journal.actions.length, 1);
    const grant = journal.grants[0]!, action = journal.actions[0]!;
    const approval = JSON.parse(String(grant.approval));
    assert.equal(approval.target, planId);
    assert.equal(approval.mode, 'once');
    assert.equal(approval.commandId, action.id);
    assert.equal(approval.maxMicros, budget);
    assert.equal(approval.parameterHash, digest('offline-only'));
    assert.equal(approval.operation, 'start');
    assert.equal(approval.requester, action.actor);
    assert.equal(grant.approver, 'synthetic-fixture');
    assert.equal(action.grant_id, grant.id);
    assert.equal(grant.remaining, 0);
    assert.equal(grant.micros, 0);
    assert.equal(action.decision, 'done');
    assert.deepEqual(journal.events.map(e => e.name), ['approved', 'accepted', 'done']);
    assert.ok(!JSON.stringify(journal).includes(note.prompt));
    let repeats = 0;
    const replay = await startSyntheticPlan(file, planId, budget, async () => { ++repeats; });
    assert.deepEqual(replay, { decision: 'done', replayed: true });
    assert.equal(repeats, 0);
    assert.deepEqual(audit(file), journal);
  });
}

test('T31 T32 concurrent replay gets the durable acceptance and never sees a blind result', async t => {
  const file = database(t), batch = new Batch(file);
  try {
    const id = batch.freeze({ tasks: [{ task: note, family: 'synthetic' }], variable: 'fixture',
      variants: [await freezeOfflineVariant('one', {})] });
    const release = Promise.withResolvers<void>();
    const entered = Promise.withResolvers<void>();
    let starts = 0;
    const start = () => startSyntheticPlan(file, id, 3_500_000, async trial => {
      ++starts;
      entered.resolve();
      await release.promise;
      return runNote(file, 'accepted', { batch: trial });
    });
    const task = start();
    await Promise.race([entered.promise, task.then(() => assert.fail('Plan did not start'))]);
    try {
      const duplicate = await start();
      assert.deepEqual(duplicate, { decision: 'accepted', replayed: true });
      assert.deepEqual(Object.keys(batch.report(id)).sort(), ['blind', 'progress']);
      assert.equal(audit(file).events.length, 2);
    } finally { release.resolve(); }
    assert.deepEqual(await task, { decision: 'done', replayed: false });
    assert.equal(starts, 1);
    assert.ok(batch.report(id).blind);
    batch.reveal(id);
    const result = batch.report(id);
    assert.ok(!result.blind);
    assert.equal(result.variants[0]!.scores.solved, 1);
    assert.equal(audit(file).events.length, 3);
  } finally { batch.close(); }
});

for (const mode of ['expired', 'insufficient', 'excess', 'non-synthetic', 'other-model', 'unbound', 'cancelled'] as const) {
  test('T32 synthetic start does not grant authority outside the frozen action / ' + mode, async t => {
    const file = database(t), batch = new Batch(file, mode === 'expired' ? { now: () => 1 } : {});
    try {
      const variant = await freezeOfflineVariant('one', {});
      if (mode === 'other-model') variant.contract!.model = 'unapproved';
      if (mode === 'unbound') delete variant.contract;
      const task = mode === 'non-synthetic' ? { ...note, source: 'unknown' } : note;
      const id = batch.freeze({ tasks: [{ task, family: 'synthetic' }], variable: 'fixture', variants: [variant] });
      if (mode === 'cancelled') batch.cancel(id);
      let starts = 0;
      const approved = 3_500_000 + Number(mode === 'excess') - Number(mode === 'insufficient');
      const result = startSyntheticPlan(file, id, approved, async () => { ++starts; });
      if (mode === 'cancelled') {
        assert.deepEqual(await result, { decision: 'denied', replayed: false });
        assert.equal(audit(file).grants.length, 0);
      } else {
        await assert.rejects(result, mode === 'expired' ? /Expired approval/ :
          mode === 'insufficient' || mode === 'excess' ? /budget mismatch/ : /Synthetic plan required/);
      }
      assert.equal(starts, 0);
      assert.equal(batch.report(id).progress.queued, mode === 'cancelled' ? 0 : 1);
    } finally { batch.close(); }
  });
}

for (const mode of ['missing', 'revoked', 'expired', 'purpose'] as const) {
  test('T11 T32 a claimed row alone cannot launch a Pi worker / ' + mode, async t => {
    const file = database(t), batch = new Batch(file);
    t.after(() => batch.close());
    const variant = await freezeOfflineVariant('single', { semantic: mode === 'purpose' });
    const id = batch.freeze({ tasks: [{ task: note, family: 'local' }], variable: 'fixture', variants: [variant] });
    let sent = 0;
    const start = (trial: BatchTrial) => {
      if (mode === 'revoked') {
        const db = new DatabaseSync(file);
        try { db.prepare('UPDATE ctrl_grants SET revoked=1').run(); } finally { db.close(); }
      }
      return runNote(file, 'accepted', { batch: trial, supplier: () => { ++sent; throw new Error(); },
        ...(mode === 'expired' ? { now: () => Date.now() + 901_000 } : {}) });
    };
    if (mode === 'purpose') {
      await assert.rejects(startSyntheticPlan(file, id, 3_500_000, start), /purpose mismatch/);
      assert.equal(batch.report(id).progress.queued, 1);
    } else {
      if (mode === 'missing') await batch.run(id, start);
      else await startSyntheticPlan(file, id, 3_500_000, start);
      batch.reveal(id);
      const report = batch.report(id);
      assert.ok(!report.blind);
      assert.equal(report.progress.notStarted, 1);
      assert.equal(report.variants[0]!.scores.valid, 0);
    }
    assert.equal(sent, 0);
  });
}

test('T01 T08 T27 a manual signed acceptance is preserved only as an assisted score', async t => {
  const file = database(t), batch = new Batch(file);
  t.after(() => batch.close());
  const id = batch.freeze({ tasks: [{ task: note, family: 'local' }], variable: 'fixture', blind: false,
    variants: [await freezeOfflineVariant('single', {})] });
  const judge = meetingJudge();
  let observed: ReturnType<typeof auditPilot> | undefined;
  const command = await startSyntheticPlan(file, id, 3_500_000, async trial => {
    const report = await runNote(file, 'accepted', { batch: trial, mockJudge: judge,
      onReady({ evaluation, trialId }) {
        const entry = evaluation.submit(trialId, evaluation.worker(trialId).host!, { candidate: 'B 室' });
        assert.equal(entry.status, 'submitted');
        judge.acceptSubmission(entry.submission, 'B 室');
        for (const r of judge.deliver(Date.now())) evaluation.receive(trialId, r);
      },
    });
    const book = new Ledger(file, Date.now, true);
    try { observed = auditPilot(book, report, []); } finally { book.close(); }
  });
  assert.equal(command.decision, 'done');
  assert.equal(observed?.outcome, 'solved');
  assert.equal(observed?.requests, 0);
  assert.equal(observed?.ok, false);
  assert.ok(observed?.issues.includes('decision'));
  const result = batch.report(id);
  assert.ok(!result.blind);
  const { trials, scores } = result.variants[0]!;
  assert.deepEqual(trials[0]!.interventions, ['unverified_submission']);
  assert.equal(scores.solved, 0);
  assert.equal(scores.assisted.solved, 1);
});

test('T04 T11 T27 T33 a human hint is counted at close and never published in the report', async t => {
  const file = database(t), batch = new Batch(file);
  t.after(() => batch.close());
  const id = batch.freeze({ tasks: [{ task: note, family: 'local' }], repeats: 2, variable: 'fixture',
    variants: [await freezeOfflineVariant('single', {})] });
  const command = await startSyntheticPlan(file, id, 7_000_000, trial => runNote(file, 'accepted', {
    batch: trial,
    onReady({ memory, trialId, calls }) {
      if (trial.ordinal === 1) memory.store.addOperatorNote(trialId, { branchId: calls.binding.branch,
        operator: 'private-author', authorization: 'fixture-intervention', topic: 'private-hint', text: '合成私有提示' });
    },
  }));
  assert.equal(command.decision, 'done');
  const before = batch.report(id);
  assert.deepEqual(Object.keys(before).sort(), ['blind', 'progress']);
  assert.doesNotMatch(dashboard(before), /提示|隔离|待审/);
  batch.reveal(id);
  const result = batch.report(id);
  assert.ok(!result.blind);
  const { trials, scores } = result.variants[0]!;
  assert.deepEqual(trials.map(r => r.interventions), [['hint'], []]);
  assert.deepEqual([scores.successes, scores.assisted.successes, scores.missing], [1, 1, 1]);
  assert.deepEqual([scores.quality.recorded, scores.quality.unknown, scores.quality.interventions], [2, 0, 1]);
  const html = dashboard(result);
  assert.match(html, /人工提示 1 次/);
  const read = new Evaluation(file, { readOnly: true });
  try {
    const reports = read.reports();
    assert.deepEqual(reports.map(r => !r.blind && r.valid), [false, true]);
    assert.deepEqual(reports.map(r => !r.blind && r.interventions), trials.map(r => r.interventions));
    assert.deepEqual(reports.map(r => !r.blind && r.quality), trials.map(r => r.quality));
    assert.doesNotMatch(JSON.stringify({ html, reports, result }), /private-author|private-hint|合成私有提示|fixture-intervention|lastEvent/);
  } finally { read.close(); }
  const copy = new Batch(file, { readOnly: true });
  try { assert.deepEqual(copy.report(id), result); } finally { copy.close(); }
});
