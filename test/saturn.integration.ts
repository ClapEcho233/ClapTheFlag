import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import test from 'node:test';
import { bundleDigest, identify, requireSameVersion } from '../src/identity.js';
import { inspectMode } from '../src/host.js';
import plugin from '../src/plugin.js';
import { preview } from '../src/preview.js';
import { lab, probeConfig, until } from './lab.js';

const external = 'claptheflag@1';
const builtin = 'default@1';
const note = 'Please mark the synthetic note.';
const done = { text: 'The note is marked.' };
const stamp = { tool: 'note_stamp' };
const verdict = (goalAchieved: boolean) => ({ text: JSON.stringify({
  goalAchieved, isGenuineExternalBlocker: false, missingCriteria: [], nextConcreteAction: '',
}) });

test('T02 T12 T17 T21 isolated installation, zero-call preview and scoped status tool', async t => {
  const f = await lab(t);
  await f.install();
  await f.start();
  const { status, identity } = await inspectMode(f.root, f.bundle);
  assert.equal(identity.digest, await bundleDigest('dist/claptheflag'));
  assert.equal(identity.plugin, '0.1.0');
  assert.equal(status.runDefaults?.permissionMode, 'strict');
  assert.equal(status.profiles?.length, 1);
  assert.equal(status.profiles?.[0]?.baseURL, f.model.url);
  assert.equal(status.pluginCommands?.[0]?.name, 'ctf-preview');
  assert.equal(status.sandbox?.backend, 'host');
  assert.equal(status.sandbox?.state, 'disabled');
  assert.equal(status.activeWork, false);
  const commandName = status.pluginCommands?.[0]?.name;
  let displayed = '';
  let invoked: Promise<void> | void;
  plugin.setupCommands({
    registerCommand(name, execute) {
      assert.equal(name, commandName);
      invoked = execute({
        args: '', modeRef: external, workspaceRoot: f.root, saturnHome: f.home,
        ui: {
          page: async (_, text) => { displayed = text; },
          confirm: async () => assert.fail(), input: async () => assert.fail(),
          select: async () => assert.fail(), table: async () => assert.fail(), notify: async () => assert.fail(),
        },
      });
    },
  });
  await invoked!;
  assert.deepEqual(JSON.parse(displayed), preview());
  assert.equal(preview().realRunAllowed, false);
  assert.equal(preview({ autoSwarm: true, maxTokens: 1 }).realRunAllowed, false);
  assert.equal(f.model.requests.length, 0);
  t.diagnostic(JSON.stringify({ identity, sandbox: status.sandbox, workspaceTools: status.workspaceTools }));

  for (const text of ['Note 1\nCheck status.', 'Item 97\n\n   Check status.  (unrelated)']) {
    const start = f.model.requests.length;
    f.model.answers.push({ tool: 'ctf_status' }, { tool: 'ctf_status' }, done);
    const { runId } = await f.submit(text, text.split('\n')[0]);
    const { run } = await f.finish(runId);
    const rows = f.model.requests.slice(start);
    assert.equal(run.status, 'completed', JSON.stringify({ error: run.error, tools: run.tools, rows }));
    assert.deepEqual(run.tools?.map(t => t.result?.outcome.status), ['success', 'success']);
    assert.deepEqual(rows.map(row => row.tools), [['ctf_status'], ['ctf_status'], ['ctf_status']]);
    assert.partialDeepStrictEqual(run.tools, [0, 1].map(settled => ({
      policyVersion: 'interactive-strict-v1',
      result: { effect: 'none', outcome: { content: [{ type: 'text', text: JSON.stringify({ offline: true, settled }) }] } },
    })));
    assert.equal(rows.some(row => row.review), false);
  }
  f.model.answers.push('hold');
  const { runId } = await f.submit('Cancellation');
  await until(() => f.model.requests.at(-1), row => row?.state === 'pending');
  await f.send({ type: 'run.cancel', runId, reason: 'Offline check' });
  assert.equal((await f.finish(runId)).run.status, 'cancelled');
  await until(() => f.model.requests.at(-1), row => row?.state === 'closed');
  assert.equal(f.model.requests.length, 7);
  assert.equal(f.model.requests.at(-1)?.usage, undefined);
});

for (const mode of [builtin, external]) {
  test('T17 T18 completion requests with continuation disabled in ' + mode, async t => {
    const f = await lab(t);
    if (mode === external) await f.install();
    const status = await f.start(mode, await probeConfig(f.home, mode));
    assert.equal(status.activeMode.ref, mode);
    if (mode === external) identify(status, await bundleDigest(f.bundle));
    const cases = [
      { name: 'no effect', calls: [], reviews: [], warning: undefined },
      { name: 'confirmed', calls: [stamp], reviews: [verdict(true)], warning: undefined },
      { name: 'unavailable', calls: [stamp], reviews: [{ text: '?' }, { text: '?' }], warning: 'judge_unavailable' },
      { name: 'incomplete', calls: [stamp], reviews: [verdict(false)], warning: 'judge_incomplete' },
    ];
    for (const scenario of cases) {
      const start = f.model.requests.length;
      const reviews = mode === builtin ? [] : scenario.reviews;
      f.model.answers.push(...scenario.calls, done, ...reviews);
      const { runId, sessionId } = await f.submit(note);
      const { run, timeline } = await f.finish(runId);
      const rows = f.model.requests.slice(start);
      const usage = (await f.send({ type: 'session.usage', sessionId })).total;
      t.diagnostic(JSON.stringify({ mode, name: scenario.name, host: run.status,
        warning: timeline.completionWarning?.code, requests: rows.length,
        independentVerdict: 'absent', realPasses: 0, simulatedPasses: 0,
        reviews: rows.filter(row => row.review).length, counted: usage.requests }));
      assert.equal(run.status, 'completed', JSON.stringify(run.error));
      assert.equal(run.turns?.length, 1);
      assert.deepEqual(run.tools?.map(t => t.result?.effect), scenario.calls.map(() => 'applied'));
      assert.equal(timeline.completionWarning?.code, mode === builtin ? undefined : scenario.warning);
      assert.deepEqual(rows.map(row => row.tools), [
        ...scenario.calls.map(() => ['note_stamp']), ['note_stamp'], ...reviews.map(() => []),
      ]);
      assert.equal(rows.filter(row => row.review).length, reviews.length);
      assert.equal(f.model.answers.length, 0);
      assert.equal(usage.requests, scenario.calls.length + 1);
      assert.equal(usage.inputTokens, (scenario.calls.length + 1) * 20);
      assert.equal(usage.outputTokens, (scenario.calls.length + 1) * 10);
      assert.ok(rows.every(row => row.state === 'answered' && row.usage));
    }
    const hooks = (await readFile(join(f.home, 'observations.jsonl'), 'utf8')).trim()
      .split('\n').map(line => JSON.parse(line));
    assert.equal(hooks.length, 7);
    assert.equal(new Set(hooks.map(h => h.id)).size, 7);
    assert.equal(hooks.filter(h => h.cross === 'PLUGIN_RUN_SCOPE_REQUIRED').length, 3);
    assert.equal(hooks.filter(h => h.expired === 'PLUGIN_RUN_SCOPE_REQUIRED').length, 3);
  });
}

test('T19 frozen versions, reload, disable and uninstall', async t => {
  const f = await lab(t);
  await f.install();
  await f.start();
  const { identity: frozen } = await inspectMode(f.root, f.bundle);
  await f.stop();
  await f.start();
  await inspectMode(f.root, f.bundle, frozen);
  await f.stop();
  const entry = join(f.bundle, 'plugin.js');
  await writeFile(entry, (await readFile(entry, 'utf8')).replace('0.1.0', '0.1.1'));
  const changed = identify(await f.start(), await bundleDigest(f.bundle));
  assert.equal(changed.plugin, '0.1.1');
  assert.notEqual(changed.digest, frozen.digest);
  await assert.rejects(inspectMode(f.root, f.bundle, frozen), /plugin/);
  assert.equal(f.model.requests.length, 0);
  assert.throws(() => requireSameVersion(frozen, { ...changed, plugin: frozen.plugin }), /digest/);
  await f.stop();
  const disabled = await f.start(external, '[modes."claptheflag@1".plugins.claptheflag]\nenabled = false');
  assert.throws(() => identify(disabled, frozen.digest), /inactive/);
  assert.ok(!disabled.pluginCommands?.length);
  assert.equal(disabled.activeWork, false);
  f.model.answers.push(done);
  const { runId } = await f.submit('Is anything visible?');
  assert.equal((await f.finish(runId)).run.status, 'completed');
  assert.deepEqual(f.model.requests[0]?.tools, []);
  await f.stop();
  await f.cli('mode', 'remove', 'claptheflag');
  const removed = await f.start(builtin);
  assert.ok(!removed.availableModes.some(m => m.ref === external));
  assert.deepEqual(removed.plugins, []);
  assert.equal(f.model.requests.length, 1);
});

test('auxiliary requests, retry metering and independent context capability', async t => {
  const f = await lab(t);
  await f.install();
  await f.start(external, await probeConfig(f.home, external));
  f.model.answers.push('retry', done, { text: 'Temporary reply.' }, { text: 'Short summary.' });
  const { runId, sessionId } = await f.submit('synthetic-main-marker ' + 'Read the mock meeting note. '.repeat(8));
  const { run } = await f.finish(runId);
  assert.equal(run.status, 'completed', JSON.stringify(run.error));
  assert.deepEqual(f.model.requests.map(row => row.state), ['retry', 'answered']);
  assert.equal(f.model.requests[0]?.usage, undefined);
  await f.send({ type: 'session.btw', sessionId, question: 'What is recorded?' });
  assert.equal(f.model.requests[2]?.sawMarker, true);
  assert.equal(f.model.requests.length, 3);
  assert.deepEqual(f.model.requests[2]?.tools, []);
  const throughTurnId = run.turns?.[0]?.id;
  assert.ok(throughTurnId);
  await f.send({ type: 'surface.compact', runId, throughTurnId });
  assert.equal(f.model.requests.length, 4);
  assert.equal(f.model.requests[3]?.sawMarker, true);
  assert.deepEqual(f.model.requests[3]?.tools, []);
  const usage = (await f.send({ type: 'session.usage', sessionId })).total;
  const hooks = (await readFile(join(f.home, 'observations.jsonl'), 'utf8')).trim().split('\n').map(line => JSON.parse(line));
  assert.deepEqual(hooks.map(h => h.attempt), [1, 2]);
  assert.notEqual(hooks[0].id, hooks[1].id);
  assert.equal(usage.requests, 2);
  assert.equal(usage.unknownUsageRequests, 1);
  assert.equal(usage.inputTokens, 20);
  assert.equal(usage.outputTokens, 10);
  assert.deepEqual(f.model.requests.slice(2).map(row => row.state), ['answered', 'answered']);
  t.diagnostic(JSON.stringify({ requests: f.model.requests, usage, hookAttempts: hooks.map(h => h.attempt) }));

  // A fresh, tool-free session is a capability check only. No Memory Agent is enabled here.
  const isolated = await lab(t);
  await isolated.install();
  await isolated.start(external, '[modes."claptheflag@1".tools]\nallowed_tools = []');
  isolated.model.answers.push(done, { text: 'Unchecked.' });
  const firstSession = await isolated.submit('synthetic-main-marker');
  assert.equal((await isolated.finish(firstSession.runId)).run.status, 'completed');
  assert.equal(isolated.model.requests[0]?.sawMarker, true);
  const review = await isolated.submit('Only the authorized synthetic snapshot.');
  assert.equal((await isolated.finish(review.runId)).run.status, 'completed');
  assert.notEqual(firstSession.sessionId, review.sessionId);
  assert.equal(isolated.model.requests.length, 2);
  assert.deepEqual(isolated.model.requests[1]?.tools, []);
  assert.equal(isolated.model.requests[1]?.sawMarker, false);
});

test('T17 Host refuses a query in a cancelled tool callback', async t => {
  const f = await lab(t);
  await f.install();
  const config = await probeConfig(f.home, external);
  await f.start(external, config + '[modes."claptheflag@1".plugins.lab.config]\nwaitForCancel = true');
  f.model.answers.push(stamp);
  const { runId } = await f.submit(note);
  const observed = () => readFile(join(f.home, 'cancel.txt'), 'utf8')
    .catch(error => { if (error.code === 'ENOENT') return ''; throw error; });
  await until(observed, text => text.includes('entered'));
  await f.send({ type: 'run.cancel', runId, reason: 'Callback cancellation check' });
  assert.equal((await f.finish(runId)).run.status, 'cancelled');
  const result = await until(observed, text => text.trim().includes('\n'));
  assert.equal(result, 'entered\nPLUGIN_RUN_SCOPE_REQUIRED');
  assert.equal(f.model.requests.length, 1);
});
