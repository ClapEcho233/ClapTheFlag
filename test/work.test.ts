import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { existsSync, linkSync, readFileSync, readdirSync, unlinkSync } from 'node:fs';
import { inspectWorkspace, releaseRegistered } from '../src/runtime/workspace.js';
import { performWork } from '../src/runtime/work.js';
import { workLab } from './work-lab.js';
import { check } from './runtime-lab.js';

const path = 'work/src/file';
const initial = { path, text: '初版📝\nrepeat repeat\n' };

test('E0 C03 file versions, overlapping edits, UTF-8 ranges, deletion and replay', async t => {
  const { run, book, binding, head } = workLab(t);
  const created = await run('create', 'write_file', initial);
  const { version, sha256, action } = JSON.parse(created.output).changes[0];
  assert.equal(action, 'create');
  assert.match(sha256, /^[a-f0-9]{64}$/);
  assert.equal(book.beginEffect(binding, 'create', 'write_file', initial, head().head), 'committed');
  assert.throws(() => book.beginEffect(binding, 'create', 'write_file', {}, head().head));
  assert.equal((await run('dup', 'write_file', initial)).reason, 'version_conflict');
  assert.equal((await run('edit', 'edit_file', { path, version, find: 'repeat', text: 'X' })).reason, 'ambiguous_edit');
  assert.equal((await run('stale', 'delete_file', { path, version: 'bad' })).reason, 'version_conflict');
  const read = JSON.parse((await run('read', 'read_file', { path, start: 1, end: 9 })).output);
  assert.deepEqual([read.start, read.end, read.text, read.partial], [3, 6, '版', true]);
  assert.equal(head().count, 1);
  assert.ok((await run('delete', 'delete_file', { path, version })).change);
  assert.equal((await run('gone', 'read_file', { path })).reason, 'missing');
  assert.equal(JSON.parse((await run('old', 'read_file', { path, version })).output).text, initial.text);
  const next = JSON.parse((await run('again', 'write_file', initial)).output).changes[0];
  assert.notEqual(next.version, version);
  assert.equal(next.sha256, sha256);
});

test('E0 C04 names, case aliases, storage caps, no fallback to a modified private file', async t => {
  const { run, head, ws } = workLab(t);
  for (const [i, path] of ['work/../a', '/work/a', 'work//x', 'input', 'work/a\\b', 'work/.', 'work/a\0'].entries()) {
    assert.equal((await run('bad' + i, 'write_file', { path, text: 'x' })).reason, 'path');
  }
  assert.equal((await run('big', 'write_file', { path, text: 'x'.repeat(65537) })).reason, 'file_limit');
  await run('first', 'write_file', initial);
  assert.equal((await run('alias', 'write_file', { path: 'work/SRC/file', text: 'no' })).reason, 'file_limit_or_path');
  for (let i = 1; i <= 16; i++) {
    const result = await run('w' + i, 'write_file', { path: 'work/f' + i, text: '' });
    assert.equal(result.reason, i === 16 ? 'file_limit_or_path' : null);
  }
  const source = join(ws.root, 'versions', head().head.base), link = join(ws.root, 'versions', 'extra');
  linkSync(source, link);
  try { await assert.rejects(run('bad-link', 'list_files', {})); } finally { unlinkSync(link); }
});

test('E0 C04 predecessor CAS rejects late writes and changes do not cross clean rooms', async t => {
  const { run, stage, head, prepare, book, binding, proof } = workLab(t);
  const late = await stage('old', 'write_file', initial);
  await run('new', 'write_file', { path, text: 'new' });
  assert.equal(late.commit(), false);
  assert.equal(head().count, 1);
  const next = prepare();
  const workspace = inspectWorkspace(next);
  const room = book.cleanRoom(binding, 'transfer', 'solver', { ...check, workspace, unsafe: false, handoff: 'empty' });
  assert.ok(room.accepted);
  assert.throws(head);
  assert.throws(() => book.workState(room.binding, proof));
  const state = book.workState(room.binding, workspace);
  assert.equal(state.count, 1);
  assert.equal(state.head.base, '');
  book.beginEffect(room.binding, 'list', 'list_files', {}, state.head);
  const list = await performWork(book, room.binding, next, 'list', 'list_files', {}, new AbortController().signal);
  assert.deepEqual(JSON.parse(list.output).files, []);
});

for (const phase of ['cancel', 'revoke', 'expire', 'signal']) {
  test('E0 C04 before publish / ' + phase, async t => {
    const { run, stage, book, job, now, plan, head, ws } = workLab(t);
    await run('first', 'write_file', initial);
    const c = new AbortController();
    const next = await stage('late', 'write_file', { path: 'work/out', text: 'unpublished' }, c.signal);
    if (phase === 'signal') c.abort();
    if (phase === 'revoke') book.revoke(job, 'main', 'v1');
    if (phase === 'expire') now.at = plan.solveAt;
    if (phase === 'cancel') book.stop(job, 'cancelled');
    if (phase === 'cancel' || phase === 'expire') assert.equal(next.commit(), false);
    else assert.throws(next.commit);
    assert.equal(readdirSync(join(ws.root, 'versions')).length, 1);
    if (phase !== 'signal') assert.throws(head);
    else assert.equal(head().count, 1);
  });
}

for (const phase of ['staged', 'committed']) {
  test('E0 C04 SIGKILL around atomic manifest publication / ' + phase, async t => {
    const { db, book, job, proof, now, head, binding, ws, dir } = workLab(t);
    const child = spawnSync(process.execPath, [fileURLToPath(new URL('./work-crash.js', import.meta.url)), db, job, phase],
      { timeout: 5000, encoding: 'utf8' });
    assert.equal(child.signal, 'SIGKILL', child.stderr);
    now.at = 3;
    assert.equal(head().count, phase === 'staged' ? 0 : 1);
    assert.equal(book.beginEffect(binding, 'crash', 'write_file', { path: 'work/restart', text: 'survived' }, head().head),
      phase === 'staged' ? 'unknown' : 'committed');
    const take = book.resume(job, binding.epoch, { ...check, workspace: proof });
    assert.throws(head);
    if (phase === 'staged') {
      assert.equal(take.decision, 'reverify');
      assert.ok(take.reasons.includes('unknown_effect'));
    } else {
      assert.equal(take.decision, 'resume');
      const args = { path: 'work/restart' };
      book.beginEffect(take.binding, 'read', 'read_file', args, book.workState(take.binding, proof).head);
      const r = await performWork(book, take.binding, ws, 'read', 'read_file', args, new AbortController().signal);
      assert.equal(JSON.parse(r.output).text, 'survived');
    }
    assert.ok(releaseRegistered(book, job, dir));
    assert.equal(existsSync(ws.root), false);
  });
}

test('E0 C04 cap includes old snapshots, even after files change', async t => {
  const { run, head } = workLab(t);
  let version: string | undefined;
  for (let i = 1; i <= 64; i++) {
    const r = await run('v' + i, 'write_file', { path, text: 'x'.repeat(65535) + String(i % 10), ...(version && { version }) });
    version = JSON.parse(r.output).changes[0].version;
  }
  assert.equal(head().used, 4 << 20);
  assert.equal((await run('over', 'write_file', { path, version, text: 'short' })).reason, 'history_limit');
  assert.equal(head().count, 64);
});

test('E0 C04 quota, generation and a revoked source cannot be reset by resuming', async t => {
  const { book, job, binding, run, head, proof } = workLab(t);
  await run('file', 'write_file', initial);
  book.revoke(job, 'main', 'v1');
  assert.throws(head);
  assert.equal(book.resume(job, binding.epoch, { ...check, workspace: proof }).decision, 'blocked');
});

test('W04 W10 missing committed manifest prevents resume before first tool or send', async t => {
  const { run, ws, proof, book, job, binding, head } = workLab(t);
  await run('v1', 'write_file', initial);
  unlinkSync(join(ws.root, 'versions', head().head.base));
  assert.notEqual(book.resume(job, binding.epoch, { ...check, workspace: proof }).decision, 'resume');
});

test('W06 W07 unchanged large content is not charged per edit', async t => {
  const { run, head } = workLab(t);
  for (let i = 0; i < 8; i++) {
    const r = await run('file' + i, 'write_file', { path: 'work/block' + i, text: 'X'.repeat(65536) });
    assert.ok(r.change);
  }
  assert.equal(head().used, 524288);
});

test('W05 immutable evidence only reflects published actions after idempotent reconciliation', async t => {
  const { EvidenceStore } = await import('../src/evidence/store.js');
  const { SolverMemory } = await import('../src/evidence/session.js');
  const { DatabaseSync } = await import('node:sqlite');
  const { book, stage, binding, dir, job, ws } = workLab(t);
  const file = join(dir, 'evidence.sqlite');
  function open() {
    const store = new EvidenceStore(file, { now: () => 1 });
    const memory = new SolverMemory(store, { now: () => 1, trialId: job, jobId: job, workerId: binding.worker,
      branchId: binding.branch, workspace: ws.generation, runId: 'worker', active: () => book.active(binding).ok,
      work: { book, binding }, retainUntil: 100000, simulated: true });
    return { store, memory, close() { memory.close(); store.close(); } };
  }
  let session = open();
  try {
    const r = await stage('save', 'write_file', initial);
    session.memory.reconcileWork();
    const ref = session.memory.capture('save', { tool: 'write_file', name: path,
      version: 'v1', args: initial, result: r.output, exit: 'success', staged: true });
    const status = () => session.store.trace(session.memory.reader, 'query', ref.traceId, ref.version);
    assert.equal(status()?.effect, 'unknown');
    session.memory.reconcileWork();
    assert.equal(status()?.effect, 'unknown');
    assert.ok(book.endEffect(binding, 'save', 'result', r.change, { ...ref, publication: 'committed', exit: 0, reason: null }));
    session.close();
    session = open();
    assert.equal(status()?.effect, 'unknown');
    session.memory.reconcileWork();
    assert.equal(status()?.effect, 'applied');
    assert.equal(status()?.work?.snapshot, r.change!.hash);
    session.close();
    session = open();
    session.memory.reconcileWork();
    using db = new DatabaseSync(file, { readOnly: true });
    assert.equal(db.prepare("SELECT COUNT(*) n FROM ev_events WHERE name='work_settled'").get()!.n, 1);
    assert.equal(book.effects(job).length, 1);
    book.revoke(job, 'main');
    assert.throws(() => session.memory.reconcileWork());
  } finally { session.close(); }
});

test('W06 W07 55 rounds on 512 KiB of unchanged files charge only changed versions', async t => {
  const { run, ws, head } = workLab(t);
  let first = '';
  for (let i = 0; i < 8; i++) {
    const data = await run('block' + i, 'write_file', { path: 'work/bin' + i, text: 'X'.repeat(65536) });
    if (i === 0) first = JSON.parse(data.output).changes[0].version;
  }
  let version = '';
  for (let i = 0; i < 55; i++) {
    const line = 'print(' + i.toString().padStart(2, ' ') + ')';
    const result = await run('edit' + i, i ? 'edit_file' : 'write_file', i ?
      { path, version, find: 'print(' + (i - 1).toString().padStart(2, ' ') + ')', text: line } : { path, text: line });
    assert.ok(result.change);
    version = JSON.parse(result.output).changes[0].version;
  }
  assert.equal(head().count, 63);
  assert.equal(head().used, 524288 + 55 * 9);
  assert.equal(JSON.parse((await run('old', 'read_file', { path: 'work/bin0', version: first })).output).text, 'X'.repeat(2000));
  const root = join(ws.root, 'versions');
  const stored = readdirSync(root).reduce((n, file) => n + readFileSync(join(root, file)).length, 0);
  assert.ok(stored < 1 << 20);
  t.diagnostic(JSON.stringify({ stored, used: head().used }));
});

test('W04 W05 recovery rejects divergent completion journal even when the files still match', async t => {
  const { db, book, job, binding, run, proof } = workLab(t);
  await run('recorded', 'write_file', initial);
  assert.equal(book.verifyWork(binding), true);
  const { DatabaseSync } = await import('node:sqlite');
  using copy = new DatabaseSync(db);
  copy.prepare("UPDATE rt_effects SET data=json_set(data,'$.result','wrong') WHERE id='recorded'").run();
  assert.equal(book.verifyWork(binding), false);
  assert.notEqual(book.resume(job, binding.epoch, { ...check, workspace: proof }).decision, 'resume');
});

test('W08 index, reply and compaction brief follow branch, goal basis and trace withdrawal', async t => {
  const { EvidenceStore } = await import('../src/evidence/store.js');
  const { SolverMemory } = await import('../src/evidence/session.js');
  const { book, stage, binding, dir, job, ws } = workLab(t, true);
  const store = new EvidenceStore(join(dir, 'evidence.sqlite'), { now: () => 1 });
  const memory = new SolverMemory(store, { now: () => 1, trialId: job, jobId: job, workerId: binding.worker,
    branchId: binding.branch, workspace: ws.generation, runId: 'worker', active: () => book.active(binding).ok,
    work: { book, binding }, intentView: true, retainUntil: 100000, simulated: true });
  try {
    memory.capture('source', { name: 'input', version: 'v1', args: {}, result: 'plain', exit: 'success' });
    const basis = store.history(memory.reader, {}).entries[0]!;
    const created = await memory.tool('create', 'propose_note', { kind: 'intent', goal: 'verify output',
      basis: [{ id: basis.id, rev: basis.rev }] });
    const goal = memory.workGoal(JSON.parse(created.text))!;
    assert.ok(goal.id);
    assert.equal(memory.workGoal({ id: goal.id, rev: 2 }), undefined);
    const args = { ...initial, goal };
    const r = await stage('one', 'write_file', args);
    const ref = memory.capture('one', { tool: 'write_file', name: path,
      version: 'v1', args, result: r.output, exit: 'success', staged: true });
    const version = JSON.parse(r.output).changes[0].version;
    assert.ok(book.endEffect(binding, 'one', 'result', r.change, { ...ref, publication: 'committed', exit: 0, reason: null,
      index: { base: '', goal, changes: [{ kind: 'added', version, incomplete: false }] } }));
    assert.deepEqual(store.workFor(memory.reader, version), []);
    memory.reconcileWork();
    const answer = await memory.tool('lookup', 'ask_memory', { id: version });
    assert.equal(JSON.parse(answer.text).work[0].action, 'one');
    assert.ok(!answer.text.includes(initial.text));
    await memory.delivered('lookup', 'delivered');
    assert.ok(memory.validOutput('lookup'));
    const brief = memory.brief('compaction');
    assert.ok(brief.text.includes(version) && memory.validBrief(brief.id));
    assert.ok(!memory.brief('cleanroom').text.includes(version));
    store.registerBranch({ trialId: job, workerId: binding.worker, branchId: 'clean', parent: binding.branch, workspace: 'new' });
    assert.deepEqual(store.workFor({ ...memory.reader, id: 'solver:clean', branchId: 'clean' }, version), []);
    store.withdrawTrace(job, ref.traceId, 'removed');
    assert.deepEqual(store.workFor(memory.reader, version), []);
    assert.equal(memory.isolated(), true);
    assert.equal(memory.validOutput('lookup'), false);
    assert.equal(memory.validBrief(brief.id), false);
    assert.throws(() => memory.reconcileWork());
  } finally { memory.close(); store.close(); }
});

test('W01 staging failure retains the process receipt and never retries the failed write', async t => {
  const { stageCommand } = await import('../src/runtime/work.js');
  const { ws, head } = workLab(t);
  let saves = 0;
  for (const exit of [0, 7]) {
    const receipt = { output: 'measurement=42', exit, reason: null };
    const status = stageCommand(ws, { ...receipt, change: { hash: 'pending', bytes: 1,
      save() { saves++; throw Object.assign(new Error('full'), { code: 'ENOSPC' }); } } });
    assert.deepEqual(status, { ...receipt, summary: { publication: 'not_committed', reason: 'storage_error' } });
  }
  assert.equal(saves, 2);
  assert.equal(head().count, 0);
});

test('W06 W07 a copied full image can precede a delta and still opens independently', async t => {
  const { loadWork } = await import('../src/runtime/work.js');
  const { snapshotBytes } = await import('../src/runtime/workspace.js');
  const { digest } = await import('../src/runtime/policy.js');
  const { run, ws, head } = workLab(t);
  await run('first', 'write_file', initial);
  const state = head(), first = state.branch[0]!;
  const { format, deleted, ...legacy } = JSON.parse(snapshotBytes(ws, first.hash).toString());
  assert.equal(format, 'delta');
  assert.deepEqual(deleted, []);
  const hash = digest(legacy);
  const copy = Buffer.from(JSON.stringify(legacy));
  snapshotBytes(ws, hash, copy);
  const old = { ...state, branch: [{ ...first, hash }], head: { ...state.head, base: hash } };
  assert.equal(loadWork(ws, old).files.size, 1);
  const drop = { ...legacy, action: 'remove', base: hash, format: 'delta', deleted: [path], files: [] };
  const next = digest(drop);
  snapshotBytes(ws, next, Buffer.from(JSON.stringify(drop)));
  const merged = loadWork(ws, { ...old, head: { ...old.head, base: next }, count: 2, branch: [...old.branch,
    { ...first, hash: next, bytes: 0, sequence: 2, base: hash, action: drop.action }] });
  assert.equal(merged.files.size, 0);
  assert.equal(merged.past.size, 1);
  assert.deepEqual(snapshotBytes(ws, hash), copy);
  assert.equal(loadWork(ws, old).files.get(path)!.data, Buffer.from(initial.text).toString('base64'));
});
