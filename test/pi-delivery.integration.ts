import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { answer, note, tool } from '../src/offline/fixtures.js';
import { runNote } from '../src/offline/run.js';
import { Ledger } from '../src/runtime/ledger.js';
import { digest } from '../src/runtime/policy.js';

function database(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'ctf-delivery-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return join(root, 'evaluation.sqlite');
}

test('T22 repeated tool failures do not initiate a clean room, model vote or change of budget', async t => {
  const file = database(t);
  let turns = 0;
  const result = await runNote(file, 'no-candidate', {
    supplier: () => ++turns <= 4 ? tool('ctf_material', { name: 'absent' }) : answer('stop'),
  });
  assert.ok(!result.blind && result.execution !== 'unknown');
  assert.equal(result.outcome, 'unsolved');
  assert.equal(result.execution.cleanRooms, 0);
  assert.equal(result.execution.epoch, 1);
  assert.equal(result.execution.limits.job.micros, 3500000);
  assert.equal(result.execution.rounds, 5);
  assert.equal(result.usage.requests, 5);
  const ledger = new Ledger(file, Date.now, true);
  try {
    assert.equal(ledger.effects(result.jobId!).filter(e => e.kind === 'ctf_material' && e.state === 'done').length, 4);
    assert.equal(ledger.events(result.jobId!).filter(e => e.name === 'clean_room').length, 0);
  } finally { ledger.close(); }
});

for (const mode of ['none', 'wrong', 'confirmed'] as const) {
  test('T39 only an exact adapter acknowledgement stops repeating a submitted revocation / ' + mode, async t => {
    const file = database(t);
    let first = '';
    const notices: boolean[] = [];
    const report = await runNote(file, 'no-candidate', {
      onReady({ memory }) {
        memory.capture('fake-read', { name: 'a', version: digest('写字台'), args: {}, result: '写字台',
          versions: [digest(note.prompt)], exit: 'success', durationMs: 1 });
        first = memory.store.facts(memory.reader, 'query')[0]!.id;
      },
      onBoundary({ memory, trialId }) {
        if (notices.length === 1) memory.store.contest(trialId, first, { by: 'control', reason: 'correction' });
      },
      supplier({ context, request }) {
        notices.push(context.messages.some(m => m.role === 'user' && String(m.content).includes('撤销')));
        const next = notices.length < 3 ? tool('ask_memory', { query: 'absent' }) : answer('stop');
        if (notices.length !== 2 || mode === 'none') return next;
        return { ...next, visible: {
          request: request.id, payload: request.payload, brief: mode === 'confirmed' ? request.delivery!.brief! : 'other',
        } };
      },
    });
    assert.ok(!report.blind && report.execution !== 'unknown');
    assert.deepEqual(notices, [false, true, mode !== 'confirmed']);
    assert.equal(report.usage.requests, 3);
    assert.equal(report.outcome, 'unsolved');
    const ledger = new Ledger(file, Date.now, true);
    try {
      assert.equal(ledger.events(report.jobId!).filter(e => e.name === 'visibility_confirmed').length, +(mode === 'confirmed'));
    } finally { ledger.close(); }
  });
}

const pair = { source: 'synthetic', id: 'two-pages', prompt: '读获准的记录。',
  materials: [{ name: 'page-a.txt', text: '青色便签' }, { name: 'page-b.txt', text: '仅限本地的橙色便签' }] };
const [a, b] = pair.materials.map(m => digest([m.name, m.text]));

test('P1 T25 an actual one-file read can narrow provenance, metadata and summaries cannot', async t => {
  const { Calls } = await import('../src/runtime/calls.js');
  const { lab, packet, scope } = await import('./runtime-lab.js');
  const { derived } = await import('../src/runtime/policy.js');
  const { prepareWorkspace, isolatedRead, workspaceSources, releaseWorkspace } = await import('../src/runtime/workspace.js');
  const plan = scope();
  plan.taskHash = digest(pair);
  const grant = plan.grants.find(g => g.purpose === 'main')!;
  grant.versions = [a!];
  const { book, binding, dir } = lab(t, plan);
  const ws = prepareWorkspace(book, plan.job, dir, pair.materials.map(m => m.text));
  const sent: string[] = [];
  try {
    const read = await isolatedRead(ws, 0, new AbortController().signal);
    assert.equal(read.text, pair.materials[0]!.text);
    const calls = new Calls(book, binding, ({ request }) => { sent.push(request.action); return answer('stop'); });
    const send = (id: string, origin: string[] | null) => calls.call({
      ...packet('main', id), manifest: [derived('output', origin), derived('brief', origin)],
    });
    for (const output of [ { text: '两张便签的摘要' }, { ...read, versions: [a], redacted: true }, structuredClone(read) ]) {
      const versions = workspaceSources(ws, pair, plan.taskHash, output);
      assert.deepEqual(versions, [a, b]);
      await assert.rejects(send('mixed' + digest(output), versions), /authorization/);
    }
    const unknown = workspaceSources(ws, pair, 'unverified', read);
    assert.equal(unknown, null);
    await assert.rejects(send('unknown', unknown), /authorization/);
    const narrow = workspaceSources(ws, pair, plan.taskHash, read);
    assert.deepEqual(narrow, [a]);
    await send('isolated', narrow);
    book.revoke(plan.job, 'main', a!);
    await assert.rejects(send('replay', narrow), /authorization/);
    assert.deepEqual(sent, ['isolated']);
  } finally { assert.ok(releaseWorkspace(book, ws)); }
});

for (const mode of ['allowed', 'local', 'revoked'] as const) {
  test('P1 T25 Pi filters attachments before the first turn and rechecks isolated tool history / ' + mode, async t => {
    const seen: string[] = [];
    const report = await runNote(database(t), 'no-candidate', {
      task: pair,
      onReady({ calls }) { calls.book.revoke(calls.binding.job, 'main', b!); },
      onBoundary({ calls }) {
        if (mode === 'revoked') calls.book.revoke(calls.binding.job, 'main', a!);
      },
      supplier({ context }) {
        seen.push(JSON.stringify(context.messages));
        return seen.length === 1 ? tool('ctf_material', { name: mode === 'local' ? 'page-b.txt' : 'page-a.txt' }) : answer('stop');
      },
    });
    assert.ok(!report.blind && report.execution !== 'unknown');
    assert.match(seen[0]!, /青色便签/);
    assert.equal(seen.length, mode === 'allowed' ? 2 : 1);
    assert.doesNotMatch(seen.join(' '), /仅限本地的橙色便签/);
    assert.equal(report.outcome, mode === 'allowed' ? 'unsolved' : 'permission_error');
    assert.equal(report.usage.requests, seen.length);
    assert.equal(report.cleanup, 'released');
  });
}
