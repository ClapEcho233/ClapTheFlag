import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmodSync, existsSync, linkSync, mkdtempSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { promisify } from 'node:util';
import { bindSelection, freezePolicy, verifyPolicy } from '../src/provider/freeze.js';
import { digest } from '../src/runtime/policy.js';

const spec = { version: 'fixture-v1', tools: ['read', 'submit'], parameters: { cost: 7, attempts: 1 } };
const task = { source: 'synthetic', taskId: 'note', taskHash: digest('sample'), family: 'notes' };

function fixture(t: TestContext) {
  const base = mkdtempSync(join(tmpdir(), 'ctf-freeze-'));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const root = join(base, 'local');
  const dir = join(root, 'provider-policies');
  return { root, dir, file: join(dir, 'records.sqlite') };
}

test('freeze persists the policy before selection, with separate identities for identical policies', t => {
  const { root, dir, file } = fixture(t);
  assert.throws(() => verifyPolicy(root, '0'.repeat(64), spec));
  assert.equal(existsSync(root), false);
  const first = freezePolicy(root, spec);
  const second = freezePolicy(root, spec);
  assert.match(first.id, /^[a-f0-9]{64}$/);
  assert.notEqual(first.id, second.id);
  assert.deepEqual(verifyPolicy(root, first.id, structuredClone(spec)), first);
  assert.equal(statSync(dir).mode & 0o777, 0o700);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  using db = new DatabaseSync(file, { readOnly: true });
  assert.equal(db.prepare('SELECT COUNT(*) n FROM selections').get()!.n, 0);
  assert.equal(db.prepare('SELECT spec FROM policies WHERE id=?').get(first.id)!.spec, JSON.stringify(spec));
  bindSelection(root, first.id, spec, task);
  const read = () => db.prepare('SELECT at,selection FROM selections WHERE policy=?').get(first.id)!;
  const original = read();
  assert.ok(Number(original.at) >= first.at);
  assert.deepEqual(JSON.parse(String(original.selection)), task);
  const { family, ...rest } = task;
  bindSelection(root, first.id, spec, { family, ...rest });
  for (const key of Object.keys(task)) {
    assert.throws(() => bindSelection(root, first.id, spec, { ...task, [key]: 'other' }), /already bound/);
  }
  assert.deepEqual(read(), original);
  bindSelection(root, second.id, spec, { ...task, taskId: 'other' });
  assert.equal(db.prepare('SELECT COUNT(*) n FROM selections').get()!.n, 2);
});

test('unknown IDs, changes, lossy policies and invalid selections cannot claim a freeze', t => {
  const { root, file } = fixture(t);
  const { id } = freezePolicy(root, spec);
  for (const invalid of ['../record', id.toUpperCase(), '0'.repeat(64)]) {
    assert.throws(() => verifyPolicy(root, invalid, spec));
    assert.throws(() => bindSelection(root, invalid, spec, task));
  }
  for (const changed of [
    { ...spec, version: 'v2' }, { ...spec, tools: ['read'] },
    { ...spec, parameters: { ...spec.parameters, attempts: 2 } },
    { ...spec, extra: true }, { ...spec, extra: undefined },
  ]) {
    assert.throws(() => verifyPolicy(root, id, changed));
    assert.throws(() => bindSelection(root, id, changed, task));
  }
  assert.throws(() => freezePolicy(root, { value: NaN }));
  assert.throws(() => bindSelection(root, id, spec, { ...task, family: ' ' }));
  bindSelection(root, id, spec, task);
  using db = new DatabaseSync(file);
  db.prepare('UPDATE policies SET at=at+1 WHERE id=?').run(id);
  assert.throws(() => verifyPolicy(root, id, spec), /changed/);
  assert.throws(() => bindSelection(root, id, spec, task), /changed/);
});

test('a clock rollback cannot create a selection dated before its policy', t => {
  const { root } = fixture(t);
  let now = 20;
  t.mock.method(Date, 'now', () => now);
  const { id } = freezePolicy(root, spec);
  now = 19;
  assert.throws(() => bindSelection(root, id, spec, task), /predates/);
  now = 20;
  const another = { ...task, taskId: 'other' };
  bindSelection(root, id, spec, another);
  now = 18;
  bindSelection(root, id, spec, another);
  assert.throws(() => bindSelection(root, id, spec, task), /already bound/);
});

test('links and non-private local policy storage are refused', t => {
  const { root, dir, file } = fixture(t);
  const { id } = freezePolicy(root, spec);
  const rejected = () => {
    assert.throws(() => freezePolicy(root, spec));
    assert.throws(() => verifyPolicy(root, id, spec));
    assert.throws(() => bindSelection(root, id, spec, task));
  };
  for (const path of [file, dir, root]) {
    renameSync(path, path + '.saved');
    symlinkSync(path + '.saved', path);
    rejected();
    unlinkSync(path);
    renameSync(path + '.saved', path);
  }
  linkSync(file, file + '.link');
  rejected();
  unlinkSync(file + '.link');
  symlinkSync(file, file + '-journal');
  rejected();
  unlinkSync(file + '-journal');
  chmodSync(file, 0o644);
  rejected();
  chmodSync(file, 0o600);
  chmodSync(dir, 0o755);
  rejected();
});

test('concurrent processes claiming different tasks agree on one selection after restart', async t => {
  const { root } = fixture(t);
  const { id } = freezePolicy(root, spec);
  const module = new URL('../src/provider/freeze.js', import.meta.url);
  const script = `
    import { bindSelection } from ${JSON.stringify(module.href)};
    const { root, id, spec, task } = JSON.parse(process.argv[1]);
    try { bindSelection(root, id, spec, task); console.log('bound'); }
    catch (error) {
      if (!error.message.includes('already bound')) throw error;
      console.log('conflict');
    }`;
  const claim = async (taskId: string) => {
    const input = JSON.stringify({ root, id, spec, task: { ...task, taskId } });
    const result = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', script, input]);
    return result.stdout.trim();
  };
  const results = await Promise.all(['a', 'b', 'a', 'b'].map(claim));
  assert.deepEqual(results, [results[0], results[1], results[0], results[1]]);
  assert.notEqual(results[0], results[1]);
  assert.equal(await claim('a'), results[0]);
  assert.equal(await claim('b'), results[1]);
});
