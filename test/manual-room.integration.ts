import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Batch, Controls, freezeOfflineVariant, liveDispatcher, type Command } from '../src/batch/index.js';
import { Evaluation } from '../src/evaluation.js';
import { startSyntheticPlan } from '../src/offline/authorization.js';
import { note, tool } from '../src/offline/fixtures.js';
import { runNote } from '../src/offline/run.js';
import { digest } from '../src/runtime/policy.js';
import { Ledger } from '../src/runtime/ledger.js';

test('T12 T21 T32 creating a client does not enable Commander in the frozen plan', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-control-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'evaluation.sqlite');
  const bot = Symbol(), human = Symbol();
  let checked = false;
  const report = await runNote(file, 'accepted', {
    onReady(ready) {
      const target = ready.calls.binding.job;
      const commands = new Controls(file, { commander: 'autonomous', actors: new Map([
        [bot, { id: 'bot', role: 'commander', targets: [target] }],
        [human, { id: 'human', role: 'operator', targets: [target] }],
      ]), dispatcher: liveDispatcher(ready) });
      try {
        assert.equal(commands.status(human, target).phase, 'running');
        assert.throws(() => commands.status(bot, target), /Access denied/);
        assert.throws(() => commands.history(bot, target), /Access denied/);
        checked = true;
      } finally { commands.close(); }
    },
  });
  assert.ok(checked && !report.blind && report.valid);
  assert.equal(report.usage.requests, 1);
});

for (const mode of ['allowed', 'unapproved', 'blind', 'stale', 'disabled', 'limit', 'commander', 'extra'] as const) {
  test('T11 T22 T24 T32 manual room requires a current independent command / ' + mode, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'ctf-manual-room-'));
    const file = join(dir, 'evaluation.sqlite');
    const batch = new Batch(file);
    t.after(() => { batch.close(); rmSync(dir, { recursive: true, force: true }); });
    const variant = await freezeOfflineVariant('current', {
      cleanRoomRetries: mode === 'disabled' ? 0 : 1, maxRounds: mode === 'limit' ? 1 : 2,
      commander: mode === 'commander',
    });
    const plan = batch.freeze({ tasks: [{ task: note, family: 'synthetic' }], variants: [variant],
      variable: 'test', blind: mode === 'blind' });
    const decisions: string[] = [], contexts: string[] = [], epochs: number[] = [];
    const actor = Symbol(), approver = Symbol();
    const start = await startSyntheticPlan(file, plan, 3_500_000, trial => runNote(file, 'accepted', {
      batch: trial,
      onBind: ({ calls }) => { epochs.push(calls.binding.epoch); },
      async onBoundary(ready) {
        const { job: target, epoch } = ready.calls.binding;
        const { identity: version, solveAt } = ready.calls.book.state(target).plan;
        const commands = new Controls(file, { commander: 'autonomous', actors: new Map([
          [actor, { id: 'runner', role: mode === 'commander' ? 'commander' : 'operator', targets: [target] }],
          [approver, { id: 'supervisor', role: 'approver', targets: [target] }],
        ]), dispatcher: liveDispatcher(ready) });
        try {
          const c: Command = { operation: 'intervene', id: 'manual', target, version, maxMicros: 0,
            parameter: JSON.stringify({ action: 'clean_room', epoch: mode === 'stale' ? epoch + 1 : epoch,
              ...(mode === 'extra' && { hint: 'unapproved' }) }) };
          if (mode !== 'unapproved') commands.approve(approver, {
            id: 'approval', commandId: c.id, operation: c.operation, requester: 'runner', target, version,
            expires: solveAt, maxMicros: 0, parameterHash: digest(c.parameter),
          });
          decisions.push((await commands.execute(actor, c)).decision, (await commands.execute(actor, c)).decision);
        } finally { commands.close(); }
      },
      supplier({ context }) {
        contexts.push(JSON.stringify(context.messages));
        return contexts.length === 1 ? tool('ask_memory', { query: 'previous-private-marker' }) :
          tool('ctf_submit', { candidate: 'B 室' });
      },
    }));
    assert.equal(start.decision, 'done');
    const allowed = mode === 'allowed';
    const expected = allowed ? 'requested' : mode === 'unapproved' ? 'approval_required' : 'denied';
    assert.deepEqual(decisions, [expected, expected]);
    assert.deepEqual(epochs, allowed ? [1, 2] : [1]);
    assert.equal(contexts.length, mode === 'limit' ? 1 : 2);
    if (mode !== 'limit') assert.equal(contexts[1]!.includes('previous-private-marker'), !allowed);
    if (mode === 'blind') batch.reveal(plan);
    const report = batch.report(plan);
    assert.ok(!report.blind);
    const { scores, trials } = report.variants[0]!;
    assert.equal(scores.assisted.count, +allowed);
    assert.equal(scores.assisted.solved, +allowed);
    assert.equal(scores.solved, +(mode !== 'limit' && !allowed));
    assert.deepEqual(trials[0]!.interventions, allowed ? ['manual_clean_room'] : []);
    const db = new Evaluation(file, { readOnly: true });
    const ledger = new Ledger(file, Date.now, true);
    try {
      const single = db.report(trials[0]!.trialId);
      assert.ok(!single.blind && single.execution !== 'unknown');
      assert.equal(single.execution.cleanRooms, +allowed);
      assert.equal(single.valid, !allowed);
      assert.deepEqual(single.interventions, trials[0]!.interventions);
      assert.equal(single.execution.independentSubmission, mode !== 'limit' && !allowed);
      assert.equal(single.execution.rounds, contexts.length);
      assert.equal(single.usage.requests, contexts.length);
      assert.equal(single.cleanup, 'released');
      const log = ledger.events(single.jobId!).filter(e => e.name === 'clean_room');
      assert.equal(log.length, +allowed);
      if (allowed) assert.equal((log[0]!.details as { origin: string }).origin, 'manual');
    } finally { ledger.close(); db.close(); }
  });
}
