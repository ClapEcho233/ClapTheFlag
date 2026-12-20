import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { Batch, dashboard, freezeOfflineVariant, type BatchTrial, type Variant } from '../src/batch/index.js';
import { note, tool } from '../src/offline/fixtures.js';
import { startSyntheticPlan } from '../src/offline/authorization.js';
import { runNote } from '../src/offline/run.js';
import { frozenStart } from '../src/offline/start.js';
import { initialInputSize } from '../src/runtime/initial.js';
import { digest, upperBound, type Amount } from '../src/runtime/policy.js';
import { usage } from './runtime-lab.js';

const tasks = [{ task: note, family: 'synthetic-note' }];
function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-admission-'));
  const file = join(dir, 'evaluation.sqlite');
  const batch = new Batch(file);
  t.after(() => { batch.close(); rmSync(dir, { recursive: true, force: true }); });
  return { batch, file };
}
function bound(variant: Variant) {
  const { config, modelLimits, price } = variant.contract!;
  const input = initialInputSize(config, note);
  return upperBound(price, input, Math.min(config.maxOutputTokens ?? Infinity, modelLimits.maxOutputTokens));
}

for (const mode of ['new', 'legacy', 'override'] as const) {
  test('T21 T38 T49 only new plans inherit the new intent default / ' + mode, async t => {
    const { file, batch } = fixture(t);
    const expected = mode === 'new';
    const v = await freezeOfflineVariant('one', expected ? {} : { intentView: false });
    const id = batch.freeze({ tasks, variants: [v], variable: 'intentView', blind: false });
    const db = new DatabaseSync(file);
    t.after(() => db.close());
    if (!expected) {
      // Reproduce an old synthetic plan before its first approval. The switch
      // was omitted in settings but the resolved contract always recorded it.
      const row = db.prepare('SELECT trial FROM batch_trials WHERE plan=?').get(id)!;
      const trial = JSON.parse(String(row.trial)) as BatchTrial;
      delete trial.settings.intentView;
      trial.contract!.config.explicit = [];
      trial.contract!.settingsHash = digest(trial.contract!.config);
      db.prepare('UPDATE batch_trials SET trial=? WHERE plan=?').run(JSON.stringify(trial), id);
    }
    const frozen = frozenStart(db, id);
    const calls: { intents: boolean; upper: Amount }[] = [];
    await startSyntheticPlan(file, id, frozen.maxMicros, trial => runNote(file, 'accepted', {
      batch: trial, ...(mode === 'override' && { config: { intentView: true } }),
      supplier: ({ context, request }) => {
        calls.push({ intents: JSON.stringify(context).includes('intent'), upper: request.upper });
        return tool('ctf_submit', { candidate: 'B 室' });
      },
    }));
    const report = batch.report(id);
    assert.ok(!report.blind);
    const variant = report.variants[0]!;
    assert.deepEqual(variant.settings, {});
    assert.ok(typeof variant.contract !== 'string');
    assert.equal(variant.contract.config.intentView, expected);
    assert.equal(variant.contract.config.memoryAgent, true);
    assert.deepEqual(calls, mode === 'override' ? [] : [{ intents: expected, upper: bound(v) }]);
    assert.equal(variant.scores.solved, Number(mode !== 'override'));
    assert.equal(frozenStart(db, id).version, frozen.version);
  });
}

test('T11 T21 tool differences may be frozen independently of the executing code',async t=>{
  const {batch}=fixture(t);
  const left=await freezeOfflineVariant('a',{intentView:false});
  const right=await freezeOfflineVariant('b',{intentView:true});
  const spec={tasks,variants:[left,right],variable:'intentView',blind:false};
  assert.ok(batch.freeze(spec));
  right.contract!.identity.digest='0'.repeat(64);
  assert.throws(()=>batch.freeze(spec),/drift|variable/);
});

for (const key of ['memoryAgent', 'intentView', 'organize', 'semantic'] as const) {
  for (const [frozen, requested] of [[true, false], [false, true], [false, false]] as const) {
    test('T11 T21 explicit memory switches must match the frozen plan / ' + [key, frozen, requested].join('/'), async t => {
      const { file, batch } = fixture(t);
      const variant = await freezeOfflineVariant('one', { [key]: frozen });
      const id = batch.freeze({ tasks, variants: [variant], variable: key, blind: false });
      const sent: string[] = [];
      await startSyntheticPlan(file, id, 3_500_000, trial => runNote(file, 'accepted', {
        batch: trial, config: { [key]: requested }, supplier: ({ request }) => {
          sent.push(request.purpose);
          return tool('ctf_submit', { candidate: 'B 室' });
        },
      }), frozen && (key === 'organize' || key === 'semantic') ? [key] : []);
      const report = batch.report(id);
      assert.ok(!report.blind);
      assert.deepEqual(sent, frozen === requested ? ['main'] : []);
      assert.equal(report.variants[0]!.scores.solved, Number(frozen === requested));
    });
  }
}

for (const [mode, variantUsd, planCap, shared, expected] of [
  ['default', undefined, undefined, undefined, 3_500_000],
  ['variant', 5, undefined, undefined, 5_000_000],
  ['plan', undefined, 5_000_000, undefined, 5_000_000],
  ['stricter variant', 4.25, 5_000_000, undefined, 4_250_000],
  ['stricter plan', 5, 4_500_000, undefined, 4_500_000],
  ['shared', undefined, 5_000_000, 4_000_000, 5_000_000],
  ['zero plan', 5, 0, undefined, 0],
  ['zero variant', 0, 5_000_000, undefined, 0],
  ['legacy frozen row', undefined, 5_000_000, undefined, 3_500_000],
] as const) {
  test('T15 T32 a per-trial fee default applies once / ' + mode, async t => {
    const { file, batch } = fixture(t);
    const v = await freezeOfflineVariant('one', variantUsd === undefined ? {} : { maxCostUsd: variantUsd });
    const id = batch.freeze({ tasks, variants: [v], variable: 'intentView', blind: false,
      ...(planCap === undefined ? {} : { maxMicros: planCap }),
      ...(shared === undefined ? {} : { sharedMicros: shared }) });
    const db = new DatabaseSync(file);
    t.after(() => db.close());
    if (mode === 'legacy frozen row') {
      // This older row was frozen with an outer $5 ceiling but a stored
      // per-trial $3.50 cap. Its authorization must never grow on reopening.
      const row = db.prepare('SELECT trial FROM batch_trials WHERE plan=?').get(id)!;
      const trial = JSON.parse(String(row.trial)) as BatchTrial;
      db.prepare('UPDATE batch_trials SET trial=?,available=? WHERE plan=?')
        .run(JSON.stringify({ ...trial, maxMicros: expected }), expected, id);
    }
    const frozen = frozenStart(db, id);
    const authorized = shared ?? expected;
    assert.equal(frozen.maxMicros, authorized);
    const limits: number[][] = [];
    let sent = 0;
    const inspect = (trial: BatchTrial) => runNote(file, 'no-candidate', {
      batch: trial, supplier() { ++sent; throw new Error('Unexpected send'); },
      async onReady({ calls, trialId, evaluation }) {
        const { job } = calls.binding;
        limits.push([trial.maxMicros, calls.book.state(job).plan.limits.job.micros!, calls.book.balance(job).micros.available!]);
        evaluation.stop(trialId, 'cancelled');
        await calls.stop('cancelled');
      },
    });
    if (authorized) await assert.rejects(startSyntheticPlan(file, id, authorized - 1, inspect), /budget mismatch/);
    await assert.rejects(startSyntheticPlan(file, id, authorized + 1, inspect), /budget mismatch/);
    assert.deepEqual(await startSyntheticPlan(file, id, authorized, inspect), { decision: 'done', replayed: false });
    assert.deepEqual(await startSyntheticPlan(file, id, authorized, inspect), { decision: 'done', replayed: true });
    const available = Math.min(expected, shared ?? Infinity);
    assert.deepEqual(limits, expected ? [[expected, expected, available]] : []);
    assert.equal(sent, 0);
    assert.equal(frozenStart(db, id).version, frozen.version);
    const report = batch.report(id);
    assert.ok(!report.blind);
    assert.equal(report.variants[0]!.maxMicros, expected);
    assert.equal(report.variants[0]!.trials[0]!.availableMicros, available);
    assert.equal(report.variants[0]!.scores.unavailable, Number(expected === 0));
    assert.ok(dashboard(report).includes('单次试验上限 $' + (expected / 1e6).toFixed(2)));
  });
}

test('T15 T32 a per-trial fee default remains local to its variant in a paired plan', async t => {
  const { batch, file } = fixture(t);
  const variants = [await freezeOfflineVariant('one', {}), await freezeOfflineVariant('two', { maxCostUsd: 5 })];
  const id = batch.freeze({ tasks, variants, variable: 'maxCostUsd', repeats: 2 });
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    const frozen = frozenStart(db, id);
    assert.equal(frozen.maxMicros, 2 * (3_500_000 + 5_000_000));
    assert.equal(frozen.trials.size, 4);
    assert.deepEqual(Object.keys(batch.report(id)).sort(), ['blind', 'progress']);
    batch.cancel(id);
    batch.reveal(id);
    const report = batch.report(id);
    assert.ok(!report.blind);
    assert.equal(report.plan.maxMicros, 5_000_000);
    assert.deepEqual(report.variants.map(v => v.maxMicros), [3_500_000, 5_000_000]);
    assert.deepEqual(report.variants.map(v => v.trials.map(row => row.availableMicros)),
      [[3_500_000, 3_500_000], [5_000_000, 5_000_000]]);
    const html = dashboard(report);
    assert.ok(html.includes('单次试验上限 $3.50') && html.includes('单次试验上限 $5.00'));
  } finally { db.close(); }
});

test('T11 T32 a batch missing the frozen runtime contract cannot enable completion review on execution', async t => {
  const { batch, file } = fixture(t);
  const id = batch.freeze({ tasks, variable: 'intentView', variants: [{ version: 'unit', settings: {} }] });
  const receipts: string[] = [];
  await batch.run(id, trial => runNote(file, 'no-candidate', {
    batch: trial, config: { completionReview: true },
    supplier: packet => { receipts.push(packet.request.purpose); throw new Error('Unexpected send'); },
  }));
  batch.reveal(id);
  const report = batch.report(id);
  assert.ok(!report.blind);
  assert.deepEqual(receipts, []);
  assert.equal(report.progress.notStarted, 1);
  assert.equal(report.variants[0]!.trials[0]!.reason, 'preparation_failed');
  assert.equal(report.variants[0]!.scores.valid, 0);
});

for (const mode of ['exact', 'tiny', 'shared', 'job', 'tokens', 'expanded'] as const) {
  test('T09 T16 first Pi reservation includes the complete tool declaration / ' + mode, async t => {
    const { file, batch } = fixture(t);
    const settings = mode === 'expanded'
      ? { intentView: true, semantic: true, organize: true, maxOutputTokens: 512 } : {};
    const upper = bound(await freezeOfflineVariant('one', settings));
    const variant = await freezeOfflineVariant('one', { ...settings, maxTokens: upper.tokens - Number(mode === 'tokens') });
    const sharedMicros = mode === 'tiny' ? 1 : upper.micros - Number(mode === 'shared');
    const id = batch.freeze({ tasks, variable: 'intentView', variants: [variant], sharedMicros,
      maxMicros: upper.micros - Number(mode === 'job') });
    const started: (Amount | undefined)[] = [], received: Amount[] = [];
    await startSyntheticPlan(file, id, sharedMicros, trial => {
      started.push(trial.initialUpper);
      return runNote(file, 'accepted', { batch: trial, supplier: ({ request }) => {
        received.push(request.upper);
        return { ...tool('ctf_submit', { candidate: 'B 室' }), usage: usage(5) };
      } });
    }, mode === 'expanded' ? ['organize', 'semantic'] : []);
    batch.reveal(id);
    const report = batch.report(id);
    assert.ok(!report.blind);
    const allowed = mode === 'exact' || mode === 'expanded';
    const { scores, trials } = report.variants[0]!;
    assert.deepEqual(started, allowed ? [upper] : []);
    assert.deepEqual(received, started);
    assert.equal(scores.planned, 1);
    assert.equal(scores.passAt1.denominator, 1);
    assert.equal(scores.unavailable, Number(!allowed));
    assert.equal(scores.notStarted, Number(!allowed));
    assert.equal(scores.missing, Number(!allowed));
    assert.equal(scores.solved, Number(allowed));
    assert.equal(scores.cost.knownMicros, allowed ? 5 : 0);
    assert.equal(trials[0]!.reason, allowed ? 'independent_acceptance' : 'budget_unavailable');
    const view = new Batch(file, { readOnly: true });
    try { assert.deepEqual(view.report(id), report); } finally { view.close(); }
  });
}

for (const mode of ['settled', 'pending', 'partial', 'exact'] as const) {
  test('T09 T16 T27 second request needs more than the positive residual balance / ' + mode, async t => {
    const { file, batch } = fixture(t);
    const variant = await freezeOfflineVariant('one', { maxOutputTokens: 512 });
    const upper = bound(variant);
    const uncertain = mode === 'pending' || mode === 'partial';
    const sharedMicros = upper.micros + (uncertain ? upper.micros - 1 : mode === 'exact' ? 5 : 4);
    const id = batch.freeze({ tasks, variable: 'intentView', variants: [variant], repeats: 2, sharedMicros });
    const sent: number[] = [];
    await startSyntheticPlan(file, id, sharedMicros, trial => runNote(file, 'accepted', { batch: trial, supplier: () => {
      sent.push(trial.ordinal);
      return { ...tool('ctf_submit', { candidate: 'B 室' }),
        usage: mode === 'pending' ? null : mode === 'partial' ? { input: 5 } : usage(5) };
    } }));
    batch.reveal(id);
    const report = batch.report(id);
    assert.ok(!report.blind);
    const { trials, scores } = report.variants[0]!;
    const enough = mode === 'exact';
    assert.deepEqual(sent, enough ? [1, 2] : [1]);
    assert.equal(trials[1]!.availableMicros, upper.micros - Number(!enough));
    assert.equal(trials[1]!.reason, enough ? 'independent_acceptance' :
      uncertain ? 'pending_reconciliation' : 'budget_unavailable');
    assert.equal(scores.endToEnd.denominator, 2);
    assert.equal(scores.valid, enough ? 2 : 1);
    assert.equal(scores.incomplete, Number(!enough));
    assert.equal(scores.blockedByPending, Number(uncertain));
    assert.equal(scores.unavailable, Number(mode === 'settled'));
    assert.equal(scores.cost.status, uncertain ? 'pending' : 'settled');
    assert.equal(scores.assisted.count, 0);
  });
}

test('T16 exhaustion after a delivered first call remains a valid unsolved attempt', async t => {
  const { batch, file } = fixture(t);
  const variant = await freezeOfflineVariant('one', { maxOutputTokens: 512 });
  const id = batch.freeze({ tasks, variable: 'intentView', variants: [variant], sharedMicros: bound(variant).micros });
  let calls = 0;
  await startSyntheticPlan(file, id, bound(variant).micros, trial => runNote(file, 'no-candidate', { batch: trial, supplier: () => {
    ++calls;
    return { ...tool('ask_memory', { query: 'synthetic' }), usage: usage(5) };
  } }));
  batch.reveal(id);
  const report = batch.report(id);
  assert.ok(!report.blind);
  const { trials, scores } = report.variants[0]!;
  assert.equal(calls, 1);
  assert.equal(trials[0]!.reason, 'budget_exhausted');
  assert.equal(trials[0]!.outcome, 'unsolved');
  assert.equal(scores.valid, 1);
  assert.equal(scores.unavailable, 0);
});

for (const variable of ['maxRounds', 'maxDurationSec', 'maxOutputTokens'] as const) {
  test('T10 T11 only the declared resource variable is omitted from pairing / ' + variable, async t => {
    const { batch, file } = fixture(t);
    const variants = await Promise.all([1, 2].map(n => freezeOfflineVariant('v' + n, { [variable]: n * 512 })));
    const id = batch.freeze({ tasks, variable, variants });
    let first = '';
    await startSyntheticPlan(file, id, 7_000_000, trial => {
      first ||= trial.trialId;
      return runNote(file, 'accepted', { batch: trial });
    });
    batch.reveal(id);
    const report = batch.report(id);
    assert.ok(!report.blind);
    assert.equal(report.comparison?.first.paired, 1);
    assert.equal(report.comparison?.different.length, 0);
    assert.equal(report.comparison?.first.delta, 0);
    // Corruption of a different frozen condition is still a missing pair.
    const { DatabaseSync } = await import('node:sqlite');
    const db = new DatabaseSync(file);
    try {
      db.prepare("UPDATE eval_runs SET plan=json_set(plan,'$.timing.judgeWaitSec',77) WHERE id=?").run(first);
    } finally { db.close(); }
    const changed = batch.report(id);
    assert.ok(!changed.blind);
    assert.equal(changed.comparison?.first.paired, 0);
    assert.equal(changed.comparison?.missing.length, 1);
    assert.ok(changed.variants[0]!.trials[0]!.interventions.includes('contract_drift'));
  });
}

test('T09 T30 inspection hides unrevealed trials and reports metadata only after reveal',async t=>{
  const {file,batch}=fixture(t);
  const {inspectOfflineTrial}=await import('../src/offline/inspect.js');
  const variant=await freezeOfflineVariant('one',{});
  const id=batch.freeze({tasks,variable:'intentView',variants:[variant]});
  let trialId='';
  await startSyntheticPlan(file,id,3_500_000,async trial=>{
    trialId=trial.trialId;
    return runNote(file,'accepted',{batch:trial});
  });
  assert.ok(trialId);
  assert.throws(()=>inspectOfflineTrial(file,trialId),/unavailable/);
  batch.reveal(id);
  const view=inspectOfflineTrial(file,trialId);
  assert.equal(view.trialId,trialId);
  assert.ok(view.sources.length);
  assert.ok(view.sources.every(s=>s.fields.every(f=>!('text' in f))));
  assert.doesNotMatch(JSON.stringify(view),/拟用|A 室|B 室|确认改用|quote|assertion/);
  assert.throws(()=>inspectOfflineTrial(file,'missing'));
});
