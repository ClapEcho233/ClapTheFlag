import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { Ready } from '../src/offline/run.js';
import { Ledger } from '../src/runtime/ledger.js';

const pi = ['@earendil-works/pi-agent-core', '@earendil-works/pi-ai', '@earendil-works/pi-schema',
  '@earendil-works/pi-coding-agent'];

// The public coding-agent entry imports its runtime dependencies. Keep every
// mutation in an independent installation, including transitive dependencies.
async function installation(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'ctf-identity-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const compiled = fileURLToPath(new URL('../src/', import.meta.url));
  for(const file of ['package.json','package-lock.json','tsconfig.json'])copyFileSync(file,join(root,file));
  cpSync('scripts/isolation', join(root, 'scripts/isolation'), { recursive: true });
  for (const file of readdirSync('src', { recursive: true, encoding: 'utf8' })) {
    if (!file.endsWith('.ts')) continue;
    const js = file.slice(0, -3) + '.js';
    if (!existsSync(join(compiled, js))) continue;
    const src = join(root, 'src', file), dist = join(root, 'dist/src', js);
    mkdirSync(dirname(src), { recursive: true });
    mkdirSync(dirname(dist), { recursive: true });
    copyFileSync(join('src', file), src);
    copyFileSync(join(compiled, js), dist);
  }
  const lock = JSON.parse(readFileSync('package-lock.json','utf8'));
  for (const [path, pkg] of Object.entries(lock.packages) as [string, {dev?: boolean; optional?: boolean}][]) {
    if (!path || pkg.dev || pkg.optional && !existsSync(path)) continue;
    assert.match(path, /^node_modules\/(?:@[\w.-]+\/)?[\w.-]+(?:\/node_modules\/(?:@[\w.-]+\/)?[\w.-]+)*$/);
    cpSync(path, join(root,path), { recursive: true, filter: file => {
      if (file !== path && file.endsWith('/node_modules')) return false;
      if (lstatSync(file).isSymbolicLink()) throw new Error('Package copy must be independent');
      return true;
    } });
  }
  const local = (file: string) => pathToFileURL(join(root, 'dist/src', file)).href;
  const { runNote } = await import(local('offline/run.js')) as typeof import('../src/offline/run.js');
  const { identify, requireSameVersion } = await import(local('identity.js')) as typeof import('../src/identity.js');
  return { root, runNote, identify, requireSameVersion };
}

test('T19 isolated Pi reload, hot replacement and removal at the pause barrier', async t => {
  const { root, runNote, identify, requireSameVersion } = await installation(t);
  const tools = ['ctf_submit'];
  const frozen = await identify(tools);
  const boot = () => spawnSync(process.execPath, ['--input-type=module', '--eval', [
    'import { identify } from "./dist/src/identity.js";',
    'import { runNote } from "./dist/src/offline/run.js";',
    'if (typeof runNote === "function") console.log((await identify(["ctf_submit"])).digest);',
  ].join('\n')], { cwd: root, env: { HOME: root, TMPDIR: root }, timeout: 10000, encoding: 'utf8' });
  const reload = boot();
  assert.ifError(reload.error);
  assert.equal(reload.status, 0, reload.stderr);
  assert.equal(reload.stdout.trim(), frozen.digest);
  const invalid = ['entrypoint', 'module-type', 'version'];
  const inputs=new Map([['source','src/runtime/initial.ts'],['compiled','dist/src/runtime/initial.js'],
    ['compiler','tsconfig.json'],['package','package.json']]);
  for (const mode of ['unchanged', ...pi, 'metadata', ...invalid, 'uninstall',...inputs.keys()]) {
    await t.test(mode, async () => {
      const pkg = join(root, 'node_modules', pi.includes(mode) ? mode : '@earendil-works/pi-ai');
      const manifest = join(pkg, 'package.json');
      const target = inputs.has(mode) ? join(root,inputs.get(mode)!) : pi.includes(mode) ? join(pkg, 'dist/index.js') : manifest;
      const original = readFileSync(target);
      const removed = join(root, 'removed');
      const bindings: Ready[] = [];
      let paused = false;
      const file = join(root, 'run.sqlite');
      try {
        const report = await runNote(file, 'accepted', {
          onReady: ready => ready.control.pause('pause'),
          onBind: ready => { bindings.push(ready); },
          onPaused: ({ control }) => {
            paused = true;
            if(inputs.has(mode))appendFileSync(target,'\n');
            if (pi.includes(mode)) appendFileSync(target, '\n// synthetic replacement\n');
            if (invalid.includes(mode) || mode === 'metadata') {
              const metadata = JSON.parse(original.toString());
              if (mode === 'entrypoint') metadata.exports['.'].import = './dist/models.js';
              else if (mode === 'module-type') metadata.type = 'commonjs';
              else if (mode === 'metadata') metadata.description = 'synthetic replacement';
              else metadata.version = '0.0.0';
              writeFileSync(manifest, JSON.stringify(metadata));
            }
            if (mode === 'uninstall') renameSync(pkg, removed);
            control.resume('resume');
          },
        });
        assert.ok(paused && !report.blind && report.execution !== 'unknown');
        const unchanged = mode === 'unchanged';
        assert.equal(report.outcome, unchanged ? 'solved' :
          invalid.includes(mode) || mode === 'uninstall' ? 'environment_error' : 'interrupted');
        assert.equal(report.cleanup, 'released');
        assert.equal(report.usage.requests, unchanged ? 1 : 0);
        assert.deepEqual(bindings.map(b => b.calls.binding.epoch), unchanged ? [1, 2] : [1]);
        const book = new Ledger(file, Date.now, true);
        try {
          for (const { calls, memory } of bindings) {
            assert.ok(calls.signal.aborted);
            assert.equal(book.active(calls.binding).ok, false);
            await assert.rejects(memory.tool('late', 'ask_memory', { query: 'late' }), { name: 'AbortError' });
          }
          assert.equal(book.effects(report.jobId!).length, unchanged ? 1 : 0);
          if (invalid.includes(mode)) await assert.rejects(identify(tools), /Pi dependency drift/);
          else if (mode === 'uninstall') {
            await assert.rejects(identify(tools));
            const failed = boot();
            assert.ifError(failed.error);
            assert.notEqual(failed.status, 0);
            assert.match(failed.stderr, /ERR_MODULE_NOT_FOUND/);
            assert.equal(failed.stdout, '');
          } else if (!unchanged) {
            const changed = await identify(tools);
            assert.throws(() => requireSameVersion(frozen, changed), /digest/);
            const blocked = book.events(report.jobId!).find(e => e.name === 'blocked');
            assert.deepEqual((blocked?.details as { reasons?: string[] })?.reasons, ['identity']);
          }
        } finally { book.close(); }
      } finally {
        if (existsSync(removed)) renameSync(removed, pkg);
        else if (mode !== 'unchanged') writeFileSync(target, original);
        requireSameVersion(frozen, await identify(tools));
      }
    });
  }
});

test('T19 disabling optional capabilities on reload retires prior tools, grants and bindings', async t => {
  const { root, runNote } = await installation(t);
  const file = join(root, 'disable.sqlite');
  const retired: Ready[] = [];
  for (const enabled of [true, false]) {
    const grants: string[][] = [];
    const report = await runNote(file, 'clean-room', {
      config: { memoryAgent: enabled, semantic: enabled, organize: enabled, cleanRoomRetries: enabled ? 1 : 0 },
      onBind: ready => {
        const { book, binding } = ready.calls;
        grants.push(book.state(binding.job).grants.map(g => g.purpose));
        retired.push(ready);
      },
    });
    assert.ok(!report.blind && report.execution !== 'unknown');
    assert.equal(report.cleanup, 'released');
    assert.equal(report.execution.cleanRooms, Number(enabled));
    assert.equal(report.usage.requests, 2);
    assert.equal(grants.length, enabled ? 2 : 1);
    for (const purposes of grants) assert.deepEqual(purposes, enabled ? ['main', 'review', 'organize', 'semantic'] : ['main']);
    const book = new Ledger(file);
    try {
      const effects = book.effects(report.jobId!).map(e => e.kind).sort();
      assert.deepEqual(effects, enabled ? ['clean_room', 'ctf_submit', 'request_clean_room'] : ['ctf_submit']);
      for (const { calls, memory } of retired) {
        assert.ok(calls.signal.aborted);
        assert.throws(() => book.beginEffect(calls.binding, 'late', 'request_clean_room', {}), /Inactive/);
        await assert.rejects(memory.tool('late', 'ask_memory', { query: 'late' }), { name: 'AbortError' });
      }
    } finally { book.close(); }
  }
});

test('T19 retiring an in-flight Pi adapter before removal aborts its work and rejects late writes', async t => {
  const { root, runNote } = await installation(t);
  const file = join(root, 'retire.sqlite');
  const bindings: Ready[] = [];
  let running = 0, aborted = 0, idleAtRemoval = false;
  const report = await runNote(file, 'accepted', {
    onBind: ready => { bindings.push(ready); },
    supplier: ({ signal }) => new Promise((_, reject) => {
      ++running;
      signal.addEventListener('abort', () => {
        --running;
        ++aborted;
        reject(new Error('Stopped fixture'));
      }, { once: true });
      bindings[0]!.control.pause('retire');
    }),
    onPaused: ({ control }) => {
      idleAtRemoval = running === 0 && aborted === 1;
      renameSync(join(root, 'node_modules/@earendil-works/pi-ai'), join(root, 'removed'));
      control.resume('attempt-reload');
    },
  });
  assert.ok(!report.blind && report.execution !== 'unknown');
  assert.equal(report.outcome, 'environment_error');
  assert.equal(report.cleanup, 'released');
  assert.ok(idleAtRemoval);
  assert.equal(running, 0);
  assert.equal(aborted, 1);
  assert.equal(bindings.length, 1);
  const { binding } = bindings[0]!.calls;
  const book = new Ledger(file);
  try {
    const requests = book.attempts(binding.job);
    assert.equal(requests.length, 1);
    assert.ok(requests[0]!.submitted && !requests[0]!.delivered);
    assert.equal(requests[0]!.stage, 'pending_reconciliation');
    assert.equal(book.active(binding).ok, false);
    assert.equal(book.deliver(binding, requests[0]!.id, 'late'), false);
    assert.equal(book.effects(binding.job).length, 0);
  } finally { book.close(); }
});
