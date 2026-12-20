import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  linkSync, mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { prepareTask } from '../src/material.js';
import { loadMaterial } from '../src/provider/material.js';

function fixture(t: TestContext, raw: string | Buffer = 'Synthetic report') {
  const root = mkdtempSync(join(tmpdir(), 'ctf-material-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const relative = 'collection/example';
  const dir = join(root, relative);
  mkdirSync(dir, { recursive: true });
  const manifest = {
    source: 'synthetic', id: 'example', prompt: '  保留换行\r\n和原始标点。  ', asset: '附件.txt',
    sha256: createHash('sha256').update(raw).digest('hex'), origin: 'local', index: '0', category: 'example',
  };
  const file = join(dir, manifest.asset);
  const task = join(dir, 'task.json');
  writeFileSync(file, raw);
  writeFileSync(task, JSON.stringify(manifest));
  return { root, dir, file, task, manifest, load: () => loadMaterial(relative, root) };
}

test('UTF-8 attachments round-trip without trimming, normalization or interpretation', t => {
  for (const text of [
    '\uFEFF \r\nCafe\u0301 🌍\t \r\n', '  \t\n \t\u3000', '\uFEFF', '\r\n', '\u0000', '',
    '{"bytes":3,"sha256":"metadata-like text"}', '🌍'.repeat(16_384),
  ]) {
    const { load, dir, manifest } = fixture(t, text);
    mkdirSync(join(dir, 'private'));
    const result = load();
    assert.deepEqual(result, {
      task: { source: manifest.source, id: manifest.id, prompt: manifest.prompt, materials: [{ name: manifest.asset, text }] },
      hash: manifest.sha256, bytes: Buffer.byteLength(text), directory: realpathSync(dir),
    });
    const prepared = prepareTask(result.task);
    assert.deepEqual(prepared.task, result.task);
    assert.deepEqual(prepared.manifest, [{ name: manifest.asset, sha256: result.hash }]);
    assert.deepEqual(Buffer.from(prepared.task.materials[0]!.text), Buffer.from(text));
  }
});

test('No attachment is distinct from a declared zero-byte file', t => {
  const { file, task, manifest, load } = fixture(t, '');
  const empty = load();
  assert.equal(empty.hash, createHash('sha256').update('').digest('hex'));
  assert.equal(empty.bytes, 0);
  assert.deepEqual(empty.task.materials, [{ name: manifest.asset, text: '' }]);
  const { asset, sha256, ...promptOnly } = manifest;
  writeFileSync(task, JSON.stringify(promptOnly));
  assert.throws(load, /Unexpected attachment/);
  unlinkSync(file);
  for (const valid of [promptOnly, { ...promptOnly, asset: null, sha256: null }]) {
    writeFileSync(task, JSON.stringify(valid));
    const result = load();
    assert.deepEqual(result, { task: { source: manifest.source, id: manifest.id, prompt: manifest.prompt, materials: [] },
      hash: null, bytes: 0, directory: empty.directory });
    assert.deepEqual(prepareTask(result.task).manifest, []);
    assert.notEqual(prepareTask(result.task).fingerprint, prepareTask(empty.task).fingerprint);
  }
  for (const invalid of [{ asset }, { sha256 }, { asset: null }, { sha256: null }, { asset, sha256: null }, { asset: null, sha256 }]) {
    writeFileSync(task, JSON.stringify({ ...promptOnly, ...invalid }));
    assert.throws(load);
  }
});

test('Non-UTF-8 and oversized text remain original bytes with a public file index', t => {
  for (const raw of [
    Buffer.from([0xc0, 0x80]), Buffer.from([0xff, 0xfe, 0x41, 0x00]), Buffer.from([0xef, 0xbb, 0xbf, 0xf0]),
    Buffer.alloc(65_537, 0x41), Buffer.alloc(65_537, 0xff), Buffer.alloc(4 * 1024 * 1024, 0x41),
  ]) {
    const { load, manifest, file } = fixture(t, raw);
    const result = load();
    assert.deepEqual(result.raw, raw);
    assert.equal(result.bytes, raw.length);
    assert.equal(result.hash, manifest.sha256);
    assert.deepEqual(result.task, {
      source: manifest.source, id: manifest.id, prompt: manifest.prompt,
      materials: [{ name: manifest.asset, text: JSON.stringify({ bytes: raw.length, sha256: manifest.sha256 }) }],
    });
    assert.deepEqual(prepareTask(result.task).task, result.task);
    writeFileSync(file, Buffer.from([0xf5]));
    assert.throws(load, /SHA-256/);
  }
  assert.throws(fixture(t, Buffer.alloc(4 * 1024 * 1024 + 1)).load, /4 MiB/);
});

test('Manifest keys, UTF-8, the raw SHA-256 and asset basename are required', t => {
  const { task, manifest, file, load } = fixture(t);
  for (const invalid of [
    { ...manifest, extra: 'x' }, { ...manifest, category: undefined }, { ...manifest, index: 1 },
    { ...manifest, prompt: '\ud800' }, { ...manifest, source: '  ' }, { ...manifest, sha256: 'wrong' },
    ...['../asset', 'nested/file', '/absolute', 'C:\\folder\\file', 'task.json', 'private', 'private/data']
      .map(asset => ({ ...manifest, asset })),
  ]) {
    writeFileSync(task, JSON.stringify(invalid));
    assert.throws(load);
  }
  writeFileSync(task, Buffer.from([0xff]));
  assert.throws(load, /Invalid task manifest/);
  writeFileSync(task, JSON.stringify(manifest));
  writeFileSync(file, 'changed');
  assert.throws(load, /SHA-256/);
});

test('Absolute paths, traversal and symbolic directory components are refused', t => {
  const { root, dir } = fixture(t);
  symlinkSync(join(root, 'collection'), join(root, 'alias'));
  symlinkSync(dir, join(root, 'leaf'));
  for (const path of [dir, '', '../elsewhere', 'collection/../collection/example', 'C:/collection/example',
    'collection\\example', 'alias/example', 'leaf', 'collection/example/private']) {
    assert.throws(() => loadMaterial(path, root));
  }
  assert.throws(() => loadMaterial('example', join(root, 'alias')));
});

for (const field of ['task', 'file'] as const) {
  test('Manifest and attachment must be regular files with exactly one link / ' + field, t => {
    for (const makeLink of [linkSync, symlinkSync]) {
      const data = fixture(t);
      const outside = join(data.root, 'outside');
      renameSync(data[field], outside);
      makeLink(outside, data[field]);
      assert.throws(data.load, /Unsafe/);
    }
    const data = fixture(t);
    unlinkSync(data[field]);
    execFileSync('/usr/bin/mkfifo', [data[field]]);
    assert.throws(data.load, /Unsafe/);
  });
}

test('Missing or unexpected attachments, folders and a symbolic judge folder are rejected', t => {
  const missing = fixture(t);
  unlinkSync(missing.file);
  assert.throws(missing.load, /Missing/);
  const first = fixture(t);
  writeFileSync(join(first.dir, 'extra.txt'), 'other');
  assert.throws(first.load, /unexpected/);
  const second = fixture(t);
  mkdirSync(join(second.dir, 'extra'));
  assert.throws(second.load, /Unsafe/);
  const third = fixture(t);
  symlinkSync(third.root, join(third.dir, 'private'));
  assert.throws(third.load, /Unsafe/);
});
