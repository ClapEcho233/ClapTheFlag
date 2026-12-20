import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Batch, Controls, liveDispatcher, validateOfflineScope, type BatchPlan, type BatchTrial, type Command,
  type Variant } from '../src/batch/index.js';
import { Evaluation } from '../src/evaluation.js';
import { capacities, dataScope, features } from '../src/offline/contract.js';
import { Calls } from '../src/runtime/calls.js';
import { Ledger } from '../src/runtime/ledger.js';
import { digest } from '../src/runtime/policy.js';
import { signReceipt } from '../src/receipt.js';
import { resolveOptions, toolsFor } from '../src/preview.js';
import { scope, usage } from './runtime-lab.js';

const identity = { host: 'pi', sdk: 'unit', plugin: 'note', mode: 'offline', digest: 'synthetic' };
function input(id: string, family: string | null = id, text = 'notice ' + id) {
  return { task: { source: 'synthetic', id, prompt: 'Read the note ' + id, materials: [{ name: id + '.txt', text }] }, family };
}
function plan(tasks = [input('A'), input('B'), input('C')]): BatchPlan {
  return {
    tasks, variable: 'noteFormat', repeats: 3,
    variants: [{ version: 'base', settings: { noteFormat: 'plain' } }, { version: 'test', settings: { noteFormat: 'tagged' } }]
  };
}
function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-batches-'));
  const file = join(dir, 'trials.sqlite');
  const clock = { now: 100 };
  const now = () => clock.now;
  const batch = new Batch(file, { now });
  const peer = new Batch(file, { now });
  const evaluation = new Evaluation(file, { now });
  const ledger = new Ledger(file, now);
  const keys = generateKeyPairSync('ed25519');
  const judge = { id: 'synthetic', version: '1', publicKey: keys.publicKey.export({ format: 'pem', type: 'spki' }).toString() };
  t.after(() => {
    ledger.close();
    evaluation.close();
    peer.close();
    batch.close();
    rmSync(dir, { recursive: true, force: true });
  });
  function start(trial: BatchTrial, task = input(trial.taskId).task) {
    const { trialId: id } = evaluation.enroll(task, { identity, judge, batch: trial });
    assert.equal(id, trial.trialId);
    const job = evaluation.start(id);
    evaluation.ready(id);
    const config = scope(job);
    config.trial = id;
    config.worker = evaluation.worker(id).workerId;
    config.family = trial.family;
    config.batch = trial.evalRunId;
    config.limits.job.micros = trial.maxMicros;
    config.limits.batch = trial.sharedMicros === null ? {} : { micros: trial.sharedMicros };
    config.limits.maxOutputTokens = 1;
    config.limits.contextWindow = 4_000_000;
    const binding = ledger.open(config, 'generation');
    const host = { runId: randomUUID(), sessionId: binding.branch, agentSessionId: binding.worker };
    evaluation.bind(id, host);
    function reserve(cost: number) {
      const request = {
        action: 'decision', payload: 'fixture', purpose: 'main' as const,
        input: cost, output: 1, manifest: [{ category: 'prompt' as const, versions: ['v1'] }]
      };
      const admission = ledger.reserve(binding, request);
      assert.ok(admission.ok);
      const requestId = admission.request.id;
      return { requestId, send: () => ledger.markSent(binding, requestId, request.payload) };
    }
    function complete(pass: boolean) {
      if (pass) {
        const submission = evaluation.submit(id, host, { candidate: 'fictional' });
        assert.equal(submission.status, 'submitted');
        evaluation.receive(id, signReceipt({
          id: randomUUID(), trialId: id, digest: submission.submission.digest, judgeId: judge.id, version: judge.version,
          issuedAt: now(), verdict: 'accepted', simulated: true, kind: 'decision',
        }, keys.privateKey));
      }
      evaluation.finish(id, host.runId, 'completed');
      evaluation.cleanup(id, 'released');
    }
    return { id, job, host, binding, reserve, complete };
  }
  function run(trial: BatchTrial, pass = true, cost = 10) {
    const { job, reserve, complete } = start(trial);
    const { requestId, send } = reserve(cost);
    assert.equal(send().ok, true);
    ledger.submitted(job, requestId);
    ledger.settle(job, requestId, usage(cost));
    complete(pass);
  }
  return { file, batch, peer, evaluation, ledger, clock, start, run, judge };
}

test('T14 a second client cannot start while the first callback is cleaning up a scored trial', async t => {
  const f = fixture(t);
  const id = f.batch.freeze({ ...plan([input('A')]), repeats: 1, blind: false });
  const gate = Promise.withResolvers<void>();
  const scored = Promise.withResolvers<void>();
  const owners: string[] = [];
  const first = f.batch.run(id, async trial => {
    owners.push('first');
    f.run(trial);
    scored.resolve();
    await gate.promise;
  });
  await scored.promise;
  await f.peer.run(id, async trial => {
    owners.push('other');
    f.run(trial);
  });
  gate.resolve();
  await first;
  assert.deepEqual(owners, ['first', 'first']);
  assert.equal(f.batch.report(id).progress.finished, 2);
});

test('T28 a returned callback waiting on judgment cannot be reissued on restart', async t => {
  const f = fixture(t);
  const id = f.batch.freeze({ ...plan([input('A')]), repeats: 1, blind: false });
  let trialId = '';
  await f.batch.run(id, async trial => {
    const { host } = f.start(trial);
    trialId = trial.trialId;
    f.evaluation.submit(trialId, host, { candidate: 'pending' });
    f.evaluation.finish(trialId, host.runId, 'provider_error');
  });
  assert.equal(f.batch.report(id).progress.running, 1);
  assert.equal(f.batch.report(id).progress.waiting, 1);
  let calls = 0;
  const second = async (trial: BatchTrial) => { calls++; f.run(trial); };
  await f.peer.run(id, second);
  assert.equal(calls, 0);
  f.clock.now = f.evaluation.timing(trialId).judgeAt;
  f.evaluation.tick(trialId);
  assert.equal(f.batch.report(id).progress.finished, 1);
  const report = await f.peer.run(id, second);
  assert.equal(calls, 1);
  assert.equal(report.blind, false);
  assert.equal(report.variants[0]!.trials[0]!.outcome, 'judge_error');
  assert.equal(report.variants[1]!.scores.successes, 1);
});

test('T09 T27 T33 freeze both versions before any start, blind until one joint reveal, reconstruct without writes', async t => {
  const f = fixture(t);
  const spec = plan();
  const id = f.batch.freeze(spec);
  assert.equal(f.batch.report(id).progress.planned, 18);
  assert.throws(() => f.batch.reveal(id));
  const seen: string[] = [];
  await f.batch.run(id, async trial => {
    const first = trial.version === 'base';
    const pass = first ? (trial.taskId === 'A' ? trial.ordinal === 1 : trial.ordinal === 2) : trial.taskId !== 'C';
    f.run(trial, pass);
    seen.push(trial.trialId);
    assert.equal(f.evaluation.report(trial.trialId).blind, true);
    assert.throws(() => f.evaluation.reveal(trial.trialId));
    const health = f.peer.report(id);
    assert.deepEqual(Object.keys(health).sort(), ['blind', 'progress']);
  });
  assert.equal(seen.length, 18);
  assert.equal(f.batch.reveal(id), true);
  assert.equal(f.batch.reveal(id), false);
  assert.equal(f.evaluation.reports().every(r => !r.blind), true);
  const check = new Batch(f.file, { readOnly: true });
  t.after(() => check.close());
  const report = check.report(id);
  assert.equal(report.blind, false);
  assert.deepEqual(report.variants.map(v => [v.scores.successes, v.scores.solved, v.scores.passAt1.value]), [[3, 3, 1 / 3], [6, 2, 2 / 3]]);
  assert.equal(report.comparison?.first.freshDelta, 1 / 3);
  assert.equal(report.comparison?.deltaSolved, -1);
  assert.equal(report.comparison?.pairs.length, 9);
  assert.ok(!JSON.stringify(report).includes('fictional'));
  await f.peer.run(id, async () => { throw new Error('must not run again'); });
  assert.deepEqual(check.report(id), report);
});

test('T09 T16 pending fees and unavailable shared budget preserve rows and do not create interventions', async t => {
  const f = fixture(t);
  const id = f.batch.freeze({ ...plan(), sharedMicros: 11, repeats: 1 });
  const requests: string[][] = [];
  await f.batch.run(id, async trial => {
    const { job, reserve, complete } = f.start(trial);
    const { requestId, send } = reserve(10);
    assert.ok(send().ok);
    f.ledger.submitted(job, requestId);
    f.ledger.settle(job, requestId, null);
    requests.push([job, requestId]);
    complete(true);
  });
  assert.equal(requests.length, 2);
  f.batch.reveal(id);
  let report = f.batch.report(id);
  assert.equal(report.blind, false);
  for (const { scores } of report.variants) {
    assert.equal(scores.notStarted, 2);
    assert.equal(scores.blockedByPending, 2);
    assert.equal(scores.unavailable, 0);
    assert.equal(scores.assisted.count, 0);
    assert.equal(scores.cost.status, 'pending');
    assert.equal(scores.byPurpose[0]?.role, 'solver');
    assert.equal(scores.byPurpose[0]?.heldMicros, 11);
    assert.equal(scores.byPurpose[0]?.heldTokens, 11);
    assert.equal(scores.byPurpose[0]?.confirmed, 1);
    assert.equal(scores.cost.perSolveUsd, null);
    assert.equal(scores.planned, 3);
    assert.equal(scores.solved, 1);
  }
  for (const [job, id] of requests) f.ledger.settle(job!, id!, { input: 10 });
  report = f.peer.report(id);
  assert.equal(report.blind, false);
  assert.equal(report.variants[0]?.scores.byPurpose[0]?.minimumMicros, 10);
  assert.equal(report.variants[0]?.scores.byPurpose[0]?.unconfirmedMicros, 1);
  for (const [job, id] of requests) f.ledger.settle(job!, id!, usage(10));
  report = f.peer.report(id);
  assert.equal(report.blind, false);
  assert.equal(report.variants[0]?.scores.cost.perSolveUsd, 10 / 1e6);
  assert.equal(report.variants[0]?.scores.byPurpose[0]?.heldMicros, 0);
  assert.equal(report.variants[0]?.scores.byPurpose[0]?.input.total, 10);
});

test('T11 T31 manual changes become assisted and renamed, same-family or previously seen tasks cannot be fresh', async t => {
  const f = fixture(t);
  const id = f.batch.freeze({ ...plan([input('A')]), blind: false, repeats: 1 });
  await f.batch.run(id, async trial => {
    f.batch.assist(id, trial.trialId, 'model');
    f.batch.assist(id, trial.trialId, 'hint');
    f.run(trial);
  });
  const report = f.batch.report(id);
  assert.equal(report.blind, false);
  assert.equal(report.variants[0]?.scores.successes, 0);
  assert.equal(report.variants[0]?.scores.assisted.successes, 1);
  const assisted = f.evaluation.report(report.variants[0]!.trials[0]!.trialId);
  assert.ok(!assisted.blind && !assisted.valid);
  assert.deepEqual(assisted.interventions, ['model', 'hint']);
  for (const entry of [input('rename', 'new', 'notice A'), input('related', 'A'), input('unknown', null)]) {
    const another = f.batch.freeze({ ...plan([entry]), blind: false });
    let called = false;
    const check = await f.batch.run(another, async () => { called = true; });
    assert.equal(called, false);
    assert.equal(check.progress.notStarted, 6);
  }
  const independent = f.batch.freeze({ ...plan([input('B')]), blind: false });
  f.batch.cancel(independent);
  const retry = f.batch.freeze({ ...plan([input('B')]), blind: false });
  const next = f.batch.report(retry);
  assert.equal(next.blind, false);
  assert.equal(next.variants[0]?.trials[0]?.qualification, 'fresh');
});

test('T31 independently frozen plans recheck first sends, provisional claims survive reopen', async t => {
  for (const status of ['unsent', 'unknown', 'submitted'] as const) {
    const f = fixture(t);
    const spec = { ...plan([input('A')]), blind: false, repeats: 1 };
    const first = f.batch.freeze(spec), second = f.peer.freeze(spec);
    const gate = Promise.withResolvers<void>();
    const overlap = Promise.withResolvers<void>();
    const send = f.batch.run(first, async trial => {
      const item = f.start(trial);
      const request = item.reserve(10);
      assert.ok(request.send().ok);
      gate.resolve();
      await overlap.promise;
      if (status === 'unsent') f.ledger.cancel(item.job, request.requestId, true);
      else if (status === 'submitted') f.ledger.submitted(item.job, request.requestId);
      f.batch.cancel(first);
    });
    await gate.promise;
    const pending = f.peer.report(second);
    assert.equal(pending.blind, false);
    assert.equal(pending.variants[0]?.trials[0]?.qualification, 'unknown');
    overlap.resolve();
    await send;
    let calls = 0;
    const check = await f.peer.run(second, async trial => { calls++; f.run(trial); });
    assert.equal(calls, status === 'unsent' ? 2 : 0);
    assert.equal(check.blind, false);
    assert.equal(check.variants[0]?.trials[0]?.qualification,
      status === 'unknown' ? 'unknown' : status === 'submitted' ? 'regression' : 'fresh');
  }
});

test('T31 same comparison retains its claim across intervening independent regression', async t => {
  const f = fixture(t);
  const spec = { ...plan([input('A')]), blind: false, repeats: 1 };
  const id = f.batch.freeze(spec);
  let callbacks = 0;
  await f.batch.run(id, async trial => {
    f.run(trial); callbacks++;
    if (trial.version !== 'base') return;
    const other = f.peer.freeze({ ...spec, freshOnly: false });
    const report = await f.peer.run(other, async t => f.run(t));
    assert.equal(report.blind, false);
    assert.equal(report.variants[0]?.trials[0]?.qualification, 'regression');
  });
  assert.equal(callbacks, 2);
  const result = f.batch.report(id);
  assert.equal(result.blind, false);
  assert.equal(result.comparison?.first.freshPaired, 1);
  const family = result.variants[0]!.trials[0]!.family;
  f.batch.invalidate(id, family, 'prior_exposure');
  const after = f.batch.report(id);
  assert.equal(after.blind, false);
  assert.equal(after.comparison?.first.freshPaired, 0);
  assert.equal(after.variants[0]?.trials[0]?.frozenQualification, 'fresh');
});

test('T09 T11 reject plan drift, trial substitution and failed start without exposing materials', async t => {
  const f = fixture(t);
  assert.throws(() => f.batch.freeze({ ...plan(), variable: 'other' }));
  assert.throws(() => f.batch.freeze(plan([input('A'), input('A')])));
  const id = f.batch.freeze({ ...plan([input('A')]), repeats: 1 });
  await f.batch.run(id, async trial => {
    assert.throws(() => f.batch.assist(id, trial.trialId, 'model'));
    f.start(trial, input('B').task);
  });
  f.batch.reveal(id);
  const report = f.batch.report(id);
  assert.equal(report.progress.notStarted, 2);
  const db = new DatabaseSync(f.file, { readOnly: true });
  try { assert.equal(db.prepare('SELECT COUNT(*) n FROM rt_family').get()?.n, 0); } finally { db.close(); }
});

test('T31 a newly confirmed outside exposure overrides an existing permit owner at the last check', async t => {
  const f = fixture(t);
  const id = f.batch.freeze({ ...plan([input('A')]), repeats: 1, blind: false });
  let last: { ok: boolean; reason?: string } | undefined;
  await f.batch.run(id, async trial => {
    if (trial.version === 'base') return f.run(trial);
    const current = f.start(trial);
    const request = current.reserve(10);
    f.peer.invalidate(id, trial.family.id, 'prior_exposure');
    last = request.send();
    f.evaluation.stop(trial.trialId, 'permission_error');
  });
  assert.deepEqual(last, { ok: false, reason: 'exposed' });
});

test('T31 standalone exposure blocks a new family claim under a different source and file name', async t => {
  const f = fixture(t);
  const { trialId, family } = f.evaluation.enroll(input('A').task, { identity, judge: f.judge });
  const job = f.evaluation.start(trialId);
  f.evaluation.ready(trialId);
  const config = { ...scope(job), family, trial: trialId, worker: f.evaluation.worker(trialId).workerId };
  const binding = f.ledger.open(config, 'generation');
  const request = f.ledger.reserve(binding, {
    purpose: 'main', action: 'first', payload: 'task', input: 1, output: 1,
    manifest: [{ category: 'prompt', versions: ['v1'] }]
  });
  assert.ok(request.ok);
  assert.ok(f.ledger.markSent(binding, request.request.id, 'task').ok);
  f.ledger.submitted(job, request.request.id);
  f.evaluation.stop(trialId, 'cancelled');
  const renamed = input('new', 'other', 'notice A');
  renamed.task.source = 'mirror';
  const id = f.batch.freeze({ ...plan([renamed]), blind: false });
  let attempts = 0;
  const report = await f.batch.run(id, async () => { attempts++; });
  assert.equal(report.blind, false);
  assert.equal(attempts, 0);
  assert.equal(report.progress.notStarted, 6);
  assert.equal(report.variants[0]?.trials[0]?.qualification, 'regression');
});

test('T14 T32 control requests need separate approvals and cannot confirm or reuse stale lifecycle bindings', async t => {
  const f = fixture(t);
  const { trialId, family } = f.evaluation.enroll(input('A').task, { identity, judge: f.judge });
  const target = f.evaluation.start(trialId);
  const worker = f.evaluation.worker(trialId).workerId;
  f.evaluation.ready(trialId);
  const config = { ...scope(target), family, worker, trial: trialId };
  const version = config.identity;
  const binding = f.ledger.open(config, 'generation');
  const host = { runId: randomUUID(), sessionId: binding.branch, agentSessionId: worker };
  f.evaluation.bind(trialId, host);
  const operator = Symbol(), admin = Symbol();
  const now = () => f.clock.now;
  const calls = new Calls(f.ledger, binding, () => assert.fail('unexpected request'), now);
  const actions: string[] = [];
  const control = { pause: (id: string) => actions.push(id), resume: (id: string) => actions.push(id) };
  const commands = new Controls(f.file, {
    actors: new Map([
      [operator, { id: 'user', role: 'operator', targets: [target] }],
      [admin, { id: 'admin', role: 'approver', targets: [target] }],
    ]),
    now, dispatcher: liveDispatcher({ calls, trialId, control, evaluation: f.evaluation }),
  });
  t.after(() => commands.close());
  const pause: Command = { id: 'pause', target, version, operation: 'pause', parameter: '', maxMicros: 0 };
  const resume: Command = { ...pause, id: 'resume', operation: 'resume' };
  const approve = (c: Command) => commands.approve(admin, { id: 'approve/' + c.id, commandId: c.id,
    version, requester: 'user', operation: c.operation, target, parameterHash: digest(''), expires: 1000, maxMicros: 0 });
  approve(pause);
  assert.equal((await commands.execute(operator, pause)).decision, 'requested');
  assert.equal(commands.status(operator, target).phase, 'running');
  assert.equal((await commands.execute(operator, pause)).replayed, true);
  await calls.stop('pausing');
  assert.equal(commands.status(operator, target).phase, 'paused');
  assert.equal((await commands.execute(operator, resume)).decision, 'approval_required');
  approve(resume);
  assert.equal((await commands.execute(operator, resume)).decision, 'requested');
  assert.equal(commands.status(operator, target).phase, 'paused');
  const next = f.ledger.resume(target, 1, { stopped: true, authorized: true, isolated: true, workspace: 'generation', identity: version });
  assert.equal(next.decision, 'resume');
  f.evaluation.rebind(trialId, host, { ...host, runId: randomUUID() });
  const stale = { ...pause, id: 'stale' };
  approve(stale);
  assert.equal((await commands.execute(operator, stale)).decision, 'denied');
  assert.deepEqual(actions, ['pause', 'resume']);
  assert.equal(f.ledger.attempts(target).length, 0);
  assert.equal(f.evaluation.acceptsRequests(trialId), true);
  f.evaluation.stop(trialId, 'cancelled');
});

test('T15 T16 per-version shared balances constrain later items without changing the planned allocation', async t => {
  const f = fixture(t);
  const id = f.batch.freeze({ ...plan([input('A'), input('B')]), sharedMicros: 4_000_000, repeats: 1 });
  await f.batch.run(id, async trial => f.run(trial, false, trial.taskId === 'A' ?
    (trial.version === 'base' ? 1_000_000 : 250_000) : 10));
  f.batch.reveal(id);
  const report = f.batch.report(id);
  assert.equal(report.blind, false);
  assert.equal(report.plan.mode, 'solved');
  assert.deepEqual(report.variants.map(v => v.trials[1]!.availableMicros), [3_000_000, 3_500_000]);
  assert.deepEqual(report.variants.map(v => v.scores.cost.knownMicros), [1_000_010, 250_010]);
  assert.equal(report.comparison?.pairs.length, 1);
  assert.equal(report.comparison?.different.length, 1);
});

test('T14 a copy taken after the receipt but before callback completion requires a confirmed takeover', async t => {
  const f = fixture(t);
  const id = f.batch.freeze({ ...plan([input('A')]), repeats: 1 });
  const copy = f.file + '.snapshot';
  let trialId = '';
  await f.batch.run(id, async trial => {
    f.run(trial);
    if (!trialId) {
      trialId = trial.trialId;
      copyFileSync(f.file, copy);
    }
  });
  const restored = new Batch(copy, { now: () => f.clock.now });
  try {
    let starts = 0;
    await restored.run(id, async () => { starts++; });
    assert.equal(starts, 0);
    assert.throws(() => restored.reconcile(id, trialId, false));
    restored.reconcile(id, trialId, true);
    restored.reconcile(id, trialId, true);
    await restored.run(id, async () => { starts++; });
    assert.equal(starts, 1);
    restored.reveal(id);
    const report = restored.report(id);
    assert.equal(report.blind, false);
    assert.equal(report.variants[0]!.scores.successes, 1);
    assert.equal(report.variants[1]!.scores.notStarted, 1);
  } finally { restored.close(); }
});

test('T09 callback that only enrolled a trial cannot leave a phantom waiter or replace the result', async t => {
  const f = fixture(t);
  const id = f.batch.freeze({ ...plan([input('A')]), repeats: 1 });
  const result = await f.batch.run(id, async trial => {
    f.evaluation.enroll(input('A').task, { identity, judge: f.judge, batch: trial });
    return { outcome: 'solved' };
  });
  assert.equal(result.progress.notStarted, 2);
  f.batch.reveal(id);
  const report = f.batch.report(id);
  assert.equal(report.blind, false);
  assert.deepEqual(report.variants.map(v => v.scores.successes), [0, 0]);
});

test('T31 later independent exposure does not rewrite an earlier completed plan with an unstarted fresh row', async t => {
  const f = fixture(t);
  const spec = { ...plan([input('unseen')]), repeats: 1, blind: false };
  const first = f.batch.freeze(spec);
  f.batch.cancel(first);
  const original = f.batch.report(first);
  assert.equal(original.blind, false);
  assert.equal(original.variants[0]!.scores.fresh.tasks, 1);
  const later = f.peer.freeze(spec);
  await f.peer.run(later, async trial => f.run(trial));
  assert.deepEqual(f.batch.report(first), original);
});

test('T11 T43 frozen data versions, limits, grant and prices are rechecked before ledger admission', async t => {
  const f = fixture(t);
  const settings = { maxCostUsd: 1, memoryAgent: false };
  const config = resolveOptions(settings);
  const model = scope();
  const contract: NonNullable<Variant['contract']> = {
    identity, model: model.recipient, commit: 'fixture', config, settingsHash: digest(config), tools: toolsFor(config),
    modelLimits: capacities,
    timing: { maxDurationSec: 900, judgeWaitSec: 0 }, purposes: ['main'], retry: 'disabled',
    price: model.price!, backend: 'unsupported', workspaceNetwork: false, retentionAfterJudgeMs: 3_600_000,
    useUntil: null, automaticContinuation: false, outputCache: false, questionVersions: [], reference: null,
    judge: { id: f.judge.id, version: f.judge.version },
  };
  const spec = { tasks: [input('A')], variants: [{ version: 'first', settings, contract }], variable: 'memoryAgent' };
  const id = f.batch.freeze(spec);
  const checked: string[] = [];
  await f.batch.run(id, async trial => {
    assert.equal(trial.maxMicros, 1_000_000);
    const current = { ...model, features: features(config), trial: trial.trialId, batch: trial.evalRunId, global: trial.planId,
      family: trial.family, identity: digest([identity, config]), taskHash: trial.original };
    Object.assign(current.limits, capacities);
    current.limits.job.micros = trial.maxMicros;
    current.limits.batch = {};
    const grant = current.grants.find(g => g.purpose === 'main')!;
    grant.categories = [...dataScope('main', false)];
    grant.versions = trial.versions;
    grant.revision = digest([trial.trialId, grant.purpose, grant.versions, config, current.solveAt]);
    current.grants = [grant];
    validateOfflineScope(trial, current);
    assert.throws(() => validateOfflineScope(trial, { ...current, features: { ...current.features, intentView: !config.intentView } }));
    assert.throws(() => validateOfflineScope(trial, { ...current, grants: [{ ...grant, categories: [...grant.categories, 'reference'] }] }));
    assert.throws(() => validateOfflineScope(trial, { ...current, grants: [{ ...grant, versions: ['other'] }] }));
    assert.throws(() => validateOfflineScope(trial, { ...current, grants: [{ ...grant, revision: 'other' }] }));
    assert.throws(() => validateOfflineScope(trial, { ...current, identity: 'drift' }));
    assert.throws(() => validateOfflineScope(trial, { ...current, taskHash: 'stale' }));
    assert.throws(() => validateOfflineScope(trial, { ...current, price: { ...current.price!, input: 2 } }));
    assert.throws(() => validateOfflineScope(trial, { ...current, limits: { ...current.limits, maxRounds: 2 } }));
    assert.throws(() => f.evaluation.enroll(spec.tasks[0]!.task, { identity, judge: f.judge, batch: trial,
      tools: contract.tools, model: 'other' }));
    checked.push(trial.version);
  });
  assert.deepEqual(checked, ['first']);
  config.maxCostUsd = 2;
  assert.throws(() => f.batch.freeze(spec));
});
