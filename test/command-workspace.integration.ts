import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { digest } from '../src/runtime/policy.js';
import {
  inspectWorkspace, isolatedCommand, isolatedRead, matchesTask, prepareWorkspace, releaseRegistered, releaseWorkspace, workspaceSources,
  type Workspace,
} from '../src/runtime/workspace.js';
import { lab } from './runtime-lab.js';

const hash = (data: Buffer) => createHash('sha256').update(data).digest('hex');
const index = (data: Buffer) => JSON.stringify({ bytes: data.length, sha256: hash(data) });
const count = { command: 'wc', args: ['-c', 'input'] };
const signal = new AbortController().signal;

async function fixture(t: TestContext, input: Buffer | string[], run: (ws: Workspace) => Promise<void>) {
  const { book, plan, dir } = lab(t);
  const ws = Buffer.isBuffer(input) ? prepareWorkspace(book, plan.job, dir, [index(input)], input)
    : prepareWorkspace(book, plan.job, dir, input);
  try {
    assert.ok(inspectWorkspace(ws));
    await run(ws);
  } finally {
    assert.ok(releaseWorkspace(book, ws));
    assert.equal(existsSync(ws.root), false);
    assert.equal(book.resources(plan.job)[0]?.state, 'released');
  }
}

function overwrite(path: string, data: string | Buffer) {
  chmodSync(path, 0o600);
  writeFileSync(path, data);
  chmodSync(path, 0o400);
}

test('T06 T25 raw workspace binds file bytes to the exact public index and detects changes', async t => {
  const bytes = Buffer.from([0xff, 0, 10, 0x80]);
  const text = index(bytes);
  const task = { source: 'synthetic', id: 'sample', prompt: 'Read the size.', materials: [{ name: 'data.bin', text }] };
  await fixture(t, bytes, async ws => {
    assert.equal(ws.raw, true);
    assert.deepEqual(ws.files, [hash(bytes)]);
    const file = join(ws.root, '0');
    assert.deepEqual(readFileSync(file), bytes);
    assert.ok(matchesTask(ws, task, digest(task)));
    assert.deepEqual(workspaceSources(ws, task, digest(task), {}), [digest(['data.bin', text])]);
    const wrong = { ...task, materials: [{ name: 'data.bin', text: text + ' ' }] };
    assert.equal(matchesTask(ws, wrong, digest(wrong)), false);
    assert.equal(inspectWorkspace({ ...ws, raw: false }), '');
    assert.throws(() => isolatedRead(ws, 0, signal), /Raw material/);
    await assert.rejects(isolatedCommand({ ...ws, generation: 'other' }, count, signal), /Workspace changed/);
    overwrite(file, Buffer.alloc(bytes.length));
    assert.equal(inspectWorkspace(ws), '');
    assert.equal(matchesTask(ws, task, digest(task)), false);
    await assert.rejects(isolatedCommand(ws, count, signal), /Material changed/);
  });
});

test('Raw imports reject missing, multiple, mismatched and oversized files', t => {
  const { book, plan, dir } = lab(t);
  const raw = Buffer.from([0xff]);
  for (const texts of [[], [index(raw), 'extra'], ['invalid'], [index(Buffer.from([0xfe]))]]) {
    assert.throws(() => prepareWorkspace(book, plan.job, dir, texts, raw), /Invalid raw material/);
  }
  const oversized = Buffer.alloc(4 * 1024 * 1024 + 1);
  assert.throws(() => prepareWorkspace(book, plan.job, dir, [index(oversized)], oversized), /Invalid raw material/);
  assert.deepEqual(book.resources(plan.job), []);
});

test('T14 raw workspace recovery retains only the byte fingerprint and ownership proof', t => {
  const { book, reader, plan, dir } = lab(t);
  const raw = Buffer.from('synthetic-raw-recovery'.repeat(4000));
  const ws = prepareWorkspace(book, plan.job, dir, [index(raw)], raw);
  const proof = reader.resources(plan.job)[0]!.proof!;
  assert.doesNotMatch(proof, /synthetic-raw-recovery/);
  const restored = JSON.parse(proof);
  assert.deepEqual(restored, ws);
  assert.equal(inspectWorkspace(restored), inspectWorkspace(ws));
  assert.ok(releaseRegistered(book, plan.job, dir));
  assert.equal(existsSync(ws.root), false);
});

test('Command validation rejects extra fields, unsupported tools, malformed arguments and invalid bounds', async t => {
  await fixture(t, [], async ws => {
    for (const invalid of [
      { command: 'unknown' }, { command: '/usr/bin/wc' }, { command: 'wc', code: '' },
      { command: 'wc', args: ['x\0'] }, { command: 'wc', args: ['\ud800'] }, { command: 'wc', args: [42] },
      { command: 'wc', args: Array(65).fill('x') }, { command: 'wc', args: ['🌍'.repeat(1024) + '!'] },
      { command: 'wc', args: Array(64).fill('a'.repeat(4096)) }, { command: 'wc', cwd: '/' },
      { command: 'python3' }, { command: 'python3', code: '' }, { command: 'python3', code: 'x'.repeat(65_537) },
    ]) await assert.rejects(isolatedCommand(ws, invalid as Parameters<typeof isolatedCommand>[1], signal));
    await assert.rejects(isolatedCommand(ws, count, AbortSignal.abort()), { name: 'AbortError' });
  });
  await fixture(t, ['one', 'two'], async ws => {
    await assert.rejects(isolatedCommand(ws, count, signal), /single input/);
  });
});

test('T06 guarded computation receives the 4 MiB attachment, never its JSON index', async t => {
  await fixture(t, Buffer.alloc(4 * 1024 * 1024, 0xff), async ws => {
    const result = await isolatedCommand(ws, count, signal);
    assert.equal(result.exit, 0);
    assert.equal(result.reason, null);
    assert.match(result.output, /^\s*4194304\s+input\s*$/);
  });
});

test('T06 guarded commands preserve text, empty files and an empty workspace', async t => {
  for (const texts of [[], ['']]) await fixture(t, texts, async ws => {
    const result = await isolatedCommand(ws, count, signal);
    assert.equal(result.exit, 0);
    assert.match(result.output, /^\s*0\s+input\s*$/);
    if (texts.length) assert.deepEqual(await isolatedRead(ws, 0, signal), { text: '' });
  });
  const text = 'b\nb\na\n';
  await fixture(t, [text], async ws => {
    assert.deepEqual(await isolatedRead(ws, 0, signal), { text });
    const examples: [string, string[], RegExp][] = [
      ['head', ['-n', '1', 'input'], /^b\n$/], ['tail', ['-n', '1', 'input'], /^a\n$/],
      ['sort', ['input'], /^a\nb\nb\n$/], ['uniq', ['input'], /^b\na\n$/],
      ['cut', ['-c', '1', 'input'], /^b\nb\na\n$/], ['od', ['-An', '-tu1', 'input'], /98\s+10\s+98\s+10\s+97\s+10/],
    ];
    for (const [command, args, expected] of examples) {
      const result = await isolatedCommand(ws, { command, args }, signal);
      assert.equal(result.exit, 0, command);
      assert.equal(result.reason, null);
      assert.match(result.output, expected);
    }
  });
});

test('T06 guarded Python can read only the supplied synthetic file, with bounded arguments', async t => {
  await fixture(t, Buffer.from([0xff, 0, 10, 0x80]), async ws => {
    const code = [
      'import sys', 'print(list(open("input", "rb").read()))', 'print(len(sys.argv) - 1, len(sys.argv[-1]))',
      'try:', '    open(sys.argv[1], "rb")', 'except OSError:', '    print("denied")', 'sys.exit(7)',
    ].join('\n');
    const args = [join(ws.root, 'generation'), ...Array<string>(62).fill('x'), 'a'.repeat(4096)];
    const result = await isolatedCommand(ws, { command: 'python3', code, args }, signal);
    assert.deepEqual(result, { exit: 7, reason: null, output: '[255, 0, 10, 128]\n64 4096\ndenied\n' });
  });
});

if (process.platform === 'linux') test('T06 private Linux backend paths reach only the guardian and fail closed', async t => {
  await fixture(t, ['synthetic'], async ws => {
    const backend = process.env.CTF_BWRAP ?? '/usr/bin/bwrap';
    const original = { CTF_BWRAP: process.env.CTF_BWRAP, TMPDIR: process.env.TMPDIR };
    try {
      process.env.CTF_BWRAP = backend;
      delete process.env.TMPDIR;
      await assert.rejects(isolatedCommand(ws, count, signal), /Missing private isolation paths/);
      process.env.TMPDIR = ws.root;
      process.env.CTF_BWRAP = join(ws.root, 'generation');
      await assert.rejects(isolatedCommand(ws, count, signal), /Isolation or output verification failed/);
      assert.deepEqual(await isolatedRead(ws, 0, signal, backend), { text: 'synthetic' });
      process.env.CTF_BWRAP = backend;
      const code = 'import os\nprint("CTF_BWRAP" in os.environ, os.environ.get("TMPDIR"))';
      const result = await isolatedCommand(ws, { command: 'python3', code }, signal);
      assert.deepEqual(result, { exit: 0, reason: null, output: 'False /nonexistent\n' });
    } finally {
      for (const [key, value] of Object.entries(original)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
  });
});

test('T06 guarded output is bounded even when JSON expands control bytes', async t => {
  await fixture(t, [], async ws => {
    const result = await isolatedCommand(ws, { command: 'python3', code: 'print(chr(0) * 70000)' }, signal);
    assert.equal(result.reason, 'output_limit');
    assert.equal(result.output.length, 65_536);
    assert.ok(!result.output.replaceAll('\0', ''));
  });
});

test('T06 the supervisor reports a timed-out operation and reaps it before return', async t => {
  await fixture(t, [], async ws => {
    const result = await isolatedCommand(ws, { command: 'python3', code: 'import time\ntime.sleep(30)' }, signal);
    assert.equal(result.reason, 'timeout');
    assert.notEqual(result.exit, 0);
    assert.equal(result.output, '');
    assert.ok(inspectWorkspace(ws));
  });
});

test('T06 T14 abort and generation changes discard the command response', async t => {
  await fixture(t, ['synthetic'], async ws => {
    const controller = new AbortController();
    const pending = isolatedCommand(ws, { command: 'python3', code: 'import time\ntime.sleep(3)' }, controller.signal);
    const timer = setTimeout(() => controller.abort(), 100);
    try { await assert.rejects(pending, { name: 'AbortError' }); } finally { clearTimeout(timer); }
    assert.ok(inspectWorkspace(ws));
    const marker = join(ws.root, 'generation');
    const changed = isolatedCommand(ws, count, signal);
    overwrite(marker, 'changed');
    try { await assert.rejects(changed, /Workspace changed/); } finally { overwrite(marker, ws.generation); }
  });
});

test('E0 work output limit preserves only verified bytes, earlier version and failure status', async t => {
  const { workLab } = await import('./work-lab.js');
  const { run, head } = workLab(t);
  const path = 'work/part';
  const old = JSON.parse((await run('write', 'write_file', { path, text: 'initial' })).output).changes[0].version;
  const args = { command: 'python3', writes: [{ path, version: old }],
    code: 'with open("work/part","wb") as f: f.write(b"partial")\nprint("x"*100000)' };
  const r = await run('overflow', 'run_command', args);
  assert.equal(r.reason, 'output_limit');
  assert.equal(r.output.length, 65536);
  const file = JSON.parse((await run('current', 'read_file', { path })).output);
  assert.equal(file.text, 'partial');
  assert.ok(file.incomplete);
  assert.equal(JSON.parse((await run('past', 'read_file', { path, version: old })).output).text, 'initial');
  assert.equal((await run('stale', 'run_command', args)).reason, 'version_conflict');
  assert.equal(head().count, 2);
});

test('E0 work cancellation during a command publishes nothing', async t => {
  const { workLab } = await import('./work-lab.js');
  const { stage, head } = workLab(t);
  const controller = new AbortController();
  const pending = stage('cancel', 'run_command', { command: 'python3', writes: [{ path: 'work/out' }],
    code: 'import time;open("work/out","wb").write(b"new");time.sleep(5)' }, controller.signal);
  const timer = setTimeout(() => controller.abort(), 200);
  try { await assert.rejects(pending, { name: 'AbortError' }); }
  finally { clearTimeout(timer); }
  assert.equal(head().count, 0);
});

for (const replacement of ['partial', 'revised']) {
  test('W02 W03 local edits retain incomplete source / ' + replacement, async t => {
    const { run } = (await import('./work-lab.js')).workLab(t);
    const path = 'work/data';
    const r = await run('produce', 'run_command', { command: 'python3', writes: [{ path }],
      code: 'open("work/data","w").write("partial file"); raise SystemExit(7)' });
    assert.equal(r.exit, 7);
    const read = async (action: string, version?: string) =>
      JSON.parse((await run(action, 'read_file', { path, ...(version && { version }) })).output);
    const original = await read('before');
    assert.equal(original.incomplete, true);
    await run('patch', 'edit_file', { path, version: original.version, find: 'partial', text: replacement });
    const current = await read('after');
    assert.equal(current.incomplete, true);
    assert.equal(current.version === original.version, replacement === 'partial');
    assert.equal(current.text, replacement + ' file');
    assert.equal((await read('past', original.version)).incomplete, true);
    await run('rebuild', 'write_file', { path, version: current.version, text: 'fresh program' });
    assert.equal((await read('new')).incomplete, false);
  });
}

test('W01 snapshot ceiling separates execution and publication', async t => {
  const { run, head } = (await import('./work-lab.js')).workLab(t);
  let version = '';
  for (let i = 0; i < 63; i++) {
    const r = await run('v' + i, 'write_file', { path: 'work/script', ...(version && { version }), text: String(i) });
    version = JSON.parse(r.output).changes[0].version;
  }
  const args = { command: 'python3', writes: [{ path: 'work/x' }],
    code: 'open("work/x","wb").write(b"a"); print("measurement=42")' };
  const last = await run('last', 'run_command', args);
  assert.equal(last.output.trim(), 'measurement=42');
  assert.equal(head().count, 64);
  const blocked = await run('blocked', 'run_command', { ...args, writes: [{ path: 'work/new' }] });
  assert.ok(JSON.stringify(blocked.summary).includes('not_executed'));
  const read = await run('read', 'run_command', { command: 'python3', code: 'print(open("work/x").read())' });
  assert.equal(read.output.trim(), 'a');
  assert.equal(head().count, 64);
});

test('C10 cancelling a partial 4 MiB work frame receives a pre-launch receipt',async t=>{
  const {workCommand}=await import('../src/runtime/workspace.js');
  const {book,dir,plan}=lab(t);
  const input=Buffer.alloc(4<<20,33);
  const ws=prepareWorkspace(book,plan.job,dir,[index(input)],input,true);
  const controller=new AbortController();
  const events:string[]=[];
  try {
    const pending=workCommand(ws,{command:'python3',code:"print(1)"},{files:{},writes:[]},controller.signal,{
      effective:{cpuSeconds:1,memoryBytes:32<<20},
      started:()=>{events.push('started');},notStarted:()=>{events.push('not_started');},
      settle:()=>{events.push('settled');},
    });
    controller.abort();
    await assert.rejects(pending,{name:'AbortError'});
    assert.deepEqual(events,['not_started']);
  } finally {assert.ok(releaseWorkspace(book,ws));}
});
