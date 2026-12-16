import { tmpdir } from 'node:os';
import { mkdtemp, rm } from 'node:fs/promises';
import { once } from 'node:events';
import { spawn, spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import test from 'node:test';
import { identify, requireSameVersion } from '../src/identity.js';

const status = {
  activeMode: { ref: 'claptheflag@1', displayName: 'ClapTheFlag', description: '' },
  epoch: 1, cursor: '0', availableModes: [], hostVersion: '0.1.5-dev.8', workspaceTools: false,
  plugins: [{ id: 'claptheflag', kind: 'saturn-registrar', version: '0.1.0', status: 'active' }],
};

test('T19 reject fallback mode, incompatible Host, missing plugin or exposed workspace', () => {
  assert.throws(() => identify({ ...status, activeMode: { ...status.activeMode, ref: 'default@1' } }, 'a'));
  assert.throws(() => identify({ ...status, hostVersion: '0.1.5-dev.9' }, 'a'));
  assert.throws(() => identify({ ...status, plugins: [] }, 'a'));
  assert.throws(() => identify({ ...status, workspaceTools: true }, 'a'));
});

test('T19 each frozen component matters even when the Mode name is unchanged', () => {
  const original = identify(status, 'a');
  requireSameVersion(original, identify(status, 'a'));
  for (const field of Object.keys(original)) {
    assert.throws(() => requireSameVersion(original, { ...original, [field]: 'other' }), new RegExp(field));
  }
});

test('macOS lab file lock is held through exec and released on exit', {
  skip: process.platform !== 'darwin',
}, async () => {
  const dir = await mkdtemp(tmpdir() + '/ctf-lock-');
  const args = ['-I', 'scripts/flock-macos.py', '-n', '-E', '200', '--no-fork', dir + '/lock'];
  const owner = spawn('/usr/bin/python3', [...args, 'sh', '-c', 'echo ready && exec cat']);
  const contender = () => spawnSync('/usr/bin/python3', [...args, 'true']).status;
  try {
    await once(owner.stdout, 'data', { signal: AbortSignal.timeout(3000) });
    assert.equal(contender(), 200);
    const closed = once(owner, 'exit');
    owner.stdin.end();
    await closed;
    assert.equal(contender(), 0);
  } finally {
    if (owner.exitCode === null) owner.kill();
    await rm(dir, { recursive: true, force: true });
  }
});
