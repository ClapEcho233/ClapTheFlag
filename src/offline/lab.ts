import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { chmod, copyFile, mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { hostCommand } from '../host.js';
import { fakeModel } from './fake-model.js';

export async function until<T>(read: () => T | Promise<T>, ready: (value: T) => boolean) {
  const timeout = AbortSignal.timeout(15_000);
  for (;;) {
    const value = await read();
    if (ready(value)) return value;
    await delay(30, undefined, { signal: timeout });
  }
}

export async function openLab() {
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'ctf-')));
  const home = join(dir, 'home');
  const root = join(dir, 'work');
  const bundle = join(home, 'modes', 'claptheflag');
  const env = { HOME: dir, SATURN_HOME: home, PATH: process.env.PATH, NO_COLOR: '1' };
  if (process.platform === 'darwin') {
    const flock = join(dir, 'flock');
    await copyFile(resolve('scripts/flock-macos.py'), flock);
    await chmod(flock, 0o700);
    env.PATH = dir + ':' + env.PATH;
  }
  const model = await fakeModel().catch(async error => {
    await rm(dir, { recursive: true, force: true });
    throw error;
  });
  let child: ChildProcess | undefined;
  const send = <C extends Parameters<typeof hostCommand>[1]>(c: C) => hostCommand(root, c);

  async function stop() {
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    const closed = once(child, 'exit');
    try {
      await send({ type: 'host.shutdown' });
      const timer = setTimeout(() => child?.kill('SIGKILL'), 5000).unref();
      const [code] = await closed;
      clearTimeout(timer);
      if (code !== 0) throw new Error('Host shutdown failed');
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      await closed;
      child = undefined;
    }
  }

  async function close() {
    try { await stop(); } finally {
      await model.close();
      await rm(dir, { recursive: true, force: true });
    }
  }
  await mkdir(home);
  await mkdir(root);
  async function cli(...args: string[]) {
    const { stdout } = await promisify(execFile)(resolve('node_modules/.bin/saturn'), [...args, '--json'],
      { cwd: root, env, timeout: 15_000 });
    return JSON.parse(stdout);
  }
  async function start(mode = 'claptheflag@1', extra = '') {
    if (child) throw new Error('Stop previous Host before starting another');
    await writeFile(join(home, 'config.toml'), `version = 1
check_updates = false
default_profile = "loopback/fixed"
[providers.loopback]
base_url = "${model.url}"
protocol = "openai-responses"
credential_ref = "none"
[providers.loopback.models.fixed]
streaming = false
tools = true
[run_defaults]
permission_mode = "strict"
${extra}`);
    const host = spawn(resolve('node_modules/.bin/saturn-host'), ['--mode', mode], { cwd: root, env });
    child = host;
    const lines = createInterface({ input: host.stdout });
    let error = '';
    host.stderr.on('data', chunk => { error += chunk; });
    const result = await Promise.race([
      once(lines, 'line').then(([line]) => JSON.parse(line)),
      once(host, 'exit').then(() => { throw new Error('Saturn failed to start: ' + error); }),
      delay(15_000, null, { ref: false }),
    ]);
    if (!result?.ready) throw new Error('Saturn startup timeout ' + error);
    return send({ type: 'host.status' });
  }
  async function submit(text: string, title = 'Synthetic') {
    const [existing] = await send({ type: 'workspace.query' });
    const workspaceId = existing?.id ??
      (await send({ type: 'workspace.create', rootUri: pathToFileURL(root).href })).workspaceId;
    const { sessionId } = await send({ type: 'session.create', workspaceId, title });
    const { runId, turnId } = await send({ type: 'run.submit', input: {
      workspaceId, sessionId, content: [{ type: 'text', text }], nonInteractive: true,
      config: { continuation: { enabled: false } },
    } });
    return { runId, sessionId, turnId };
  }
  async function finish(runId: string) {
    const run = await until(() => send({ type: 'run.query', runId }),
      r => ['completed', 'failed', 'cancelled', 'paused'].includes(r.status));
    const timeline = await send({ type: 'run.timeline', runId, after: '0' });
    return { run, timeline };
  }
  return { start, stop, close, send, submit, finish, model, cli, root, home, bundle,
    install: () => cli('mode', 'install', resolve('dist/claptheflag')) };
}
