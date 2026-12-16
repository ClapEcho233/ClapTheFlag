import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { prepareTask, type PublicTask } from '../src/material.js';

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');
const txt = '正文α\n  第二行';
const mk = () => ({ source: 'src-91', id: 'id-92', prompt: 'prompt-93', materials: [{ name: 'a.txt', text: txt }, { name: 'b.md', text: 'beta-94' }] });
const withMat = (materials: unknown) => ({ ...mk(), materials });
const leaks = ['src-91', 'id-92', 'prompt-93', txt, 'beta-94'];
const rejects = (inputs: readonly unknown[], extra: readonly string[] = []): void =>
  inputs.forEach((input) =>
    assert.throws(() => prepareTask(input), (err: unknown) => {
      if (!(err instanceof Error)) return false;
      const out = `${String(err)} ${err.message} ${JSON.stringify(err)}`;
      return [...leaks, ...extra].every((s) => !out.includes(s));
    }));

test('returns isolated public copy and UTF-8 SHA-256 manifest', () => {
  const m0 = { name: 'a.txt', text: txt };
  const input = { ...mk(), materials: [m0, { name: 'b.md', text: 'beta-94' }] };
  const res = prepareTask(input);
  input.source = m0.text = 'mutated';
  input.materials.push({ name: 'c.txt', text: 'extra' });
  const task: PublicTask = res.task;
  assert.deepEqual(task, mk());
  assert.deepEqual(res.manifest, [{ name: 'a.txt', sha256: sha256(txt) }, { name: 'b.md', sha256: sha256('beta-94') }]);
  assert.match(res.fingerprint, /^[0-9a-f]{64}$/);
});

test('fingerprint ignores object key order and covers all fields', () => {
  const base = prepareTask(mk());
  assert.deepEqual(prepareTask({ materials: [{ text: txt, name: 'a.txt' }, { text: 'beta-94', name: 'b.md' }], prompt: 'prompt-93', id: 'id-92', source: 'src-91' }), base);
  for (const v of [
    { ...mk(), source: 'src-x' }, { ...mk(), id: 'id-x' }, { ...mk(), prompt: 'prompt-x' },
    withMat([{ name: 'x.txt', text: txt }, { name: 'b.md', text: 'beta-94' }]),
    withMat([{ name: 'a.txt', text: '正文α\n  改' }, { name: 'b.md', text: 'beta-94' }]),
  ]) assert.notEqual(prepareTask(v).fingerprint, base.fingerprint);
});

test('rejects non-plain, incomplete, or empty inputs without leaking values', () => {
  class Box {}
  rejects([
    null, [], Object.assign(new Box(), mk()), withMat('BAD_MAT_99'), withMat([Object.assign(new Box(), { name: 'a.txt', text: 'MAT_95' })]),
    { source: 'src-91', id: 'id-92', materials: mk().materials }, withMat([{ name: 'a.txt' }]),
    { ...mk(), source: '' }, { ...mk(), id: '' }, { ...mk(), prompt: '' }, { ...mk(), id: 123456 },
    withMat([]), withMat([{ name: 'a.txt', text: '   ' }]), withMat([{ name: 'a.txt', text: '\ud800' }]),
    withMat([{ name: '', text: 'EMP_96' }]), withMat([{ name: 'a.txt', text: '' }]),
  ], ['BAD_MAT_99', 'MAT_95', 'EMP_96', '123456']);
});

test('rejects extra fields, duplicates, and bad filenames without leaking values', () => {
  rejects([
    { ...mk(), secret: 'TOP_91' }, withMat([{ name: 'a.txt', text: 'NEST_T92', token: 'NEST_93' }]),
    withMat([{ name: 'DUP_94.txt', text: 'x1' }, { name: 'DUP_94.txt', text: 'x2' }]),
    withMat([{ name: 'dir/BAD_95.txt', text: 'x1' }]), withMat([{ name: 'dir\\BAD_96.txt', text: 'x1' }]),
    withMat([{ name: '.', text: 'DOT_97' }]), withMat([{ name: '..', text: 'DOTDOT_98' }]),
  ], ['TOP_91', 'NEST_T92', 'NEST_93', 'DUP_94.txt', 'BAD_95.txt', 'BAD_96.txt', 'DOT_97', 'DOTDOT_98']);
});
