import type {KitMount} from './python-kits.js';
import type {ResearchMount} from './research.js';
import { createHash, randomUUID } from 'node:crypto';
import { constants as fs, closeSync, fstatSync, lstatSync, mkdirSync, openSync, readSync,
  readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { digest } from './policy.js';
import { commandNames } from './work-policy.js';
import type { Resources,Reading } from './compute.js';
import type { Ledger } from './ledger.js';
import { readPlainObject, type PublicTask } from '../material.js';

// Keep these limits aligned with the guardian's framed compute protocol.
const CAP = 65_536;
const INPUT_LIMIT = 4 * 1024 * 1024;
const sha256 = (data: Buffer) => createHash('sha256').update(data).digest('hex');
const fileIndex = (bytes: number, hash: string) => JSON.stringify({ bytes, sha256: hash });

export type Workspace = {
  job: string; id: string; root: string; owner: string; generation: string; files: string[]; raw?: boolean; workOwner?: string;
};
function regular(file: string, max = CAP) {
  const original = lstatSync(file, { bigint: true });
  if (!original.isFile()) throw new Error('Unsafe file');
  const fd = openSync(file, fs.O_RDONLY | fs.O_NOFOLLOW | fs.O_NONBLOCK);
  try {
    const stat = fstatSync(fd, { bigint: true });
    if (stat.dev !== original.dev || stat.ino !== original.ino || stat.ctimeNs !== original.ctimeNs || stat.nlink !== 1n ||
        (stat.mode & 0o777n) !== 0o400n || Number(stat.uid) !== process.getuid!() || stat.size > BigInt(max)) {
      throw new Error('Unsafe file');
    }
    const data = Buffer.alloc(Number(stat.size));
    for (let pos = 0; pos < data.length;) {
      const n = readSync(fd, data, pos, data.length - pos, pos);
      if (!n) throw new Error('File changed');
      pos += n;
    }
    const current = lstatSync(file, { bigint: true });
    if (current.dev !== stat.dev || current.ino !== stat.ino || current.ctimeNs !== stat.ctimeNs) throw new Error('File changed');
    return data;
  } finally { closeSync(fd); }
}
function identify(root: string) {
  const stat = lstatSync(root, { bigint: true });
  if (!stat.isDirectory() || realpathSync(root) !== root || Number(stat.uid) !== process.getuid!() ||
      (stat.mode & 0o077n) !== 0n) throw new Error('Workspace ownership');
  return [stat.dev, stat.ino, stat.birthtimeNs].join('/');
}
function verifiedInput(ws: Workspace, index?: number) {
  if (identify(ws.root) !== ws.owner || regular(join(ws.root, 'generation')).toString() !== ws.generation ||
      !Array.isArray(ws.files) || (ws.raw !== undefined && typeof ws.raw !== 'boolean') ||
      (ws.raw && ws.files.length !== 1) || (ws.workOwner !== undefined && identify(join(ws.root, 'versions')) !== ws.workOwner) ||
      readdirSync(ws.root).length !== ws.files.length + 1 + Number(!!ws.workOwner)) {
    throw new Error('Workspace changed');
  }
  let input: Buffer | undefined;
  for (let i = 0; i < ws.files.length; i++) {
    const bytes = regular(join(ws.root, String(i)), ws.raw ? INPUT_LIMIT : CAP);
    if ((ws.raw ? sha256(bytes) : digest(bytes)) !== ws.files[i]) throw new Error('Material changed');
    if (i === index) input = bytes;
  }
  return input;
}
export function inspectWorkspace(ws: Workspace) {
  try { verifiedInput(ws); return digest(ws); } catch { return ''; }
}
export function matchesTask(ws: Workspace, task: PublicTask, taskHash: string) {
  if (taskHash !== digest(task) || task.materials.length !== ws.files.length) return false;
  if (!ws.raw) return task.materials.every((m, i) => digest(Buffer.from(m.text)) === ws.files[i]);
  try {
    const bytes = verifiedInput(ws, 0);
    return !!bytes && task.materials[0]!.text === fileIndex(bytes.length, ws.files[0]!);
  } catch { return false; }
}
export function prepareWorkspace(book: Ledger, job: string, parent: string, texts: readonly string[], raw?: Buffer, work = false): Workspace {
  if (raw !== undefined && (!Buffer.isBuffer(raw) || raw.length > INPUT_LIMIT || texts.length !== 1)) {
    throw new Error('Invalid raw material index');
  }
  const bytes = raw && Buffer.from(raw);
  const hash = bytes && sha256(bytes);
  if (bytes && hash && texts[0] !== fileIndex(bytes.length, hash)) throw new Error('Invalid raw material index');
  const id = randomUUID(), generation = randomUUID();
  const root = join(realpathSync(parent), 'workspace-' + id);
  const resource = { id, kind: 'workspace', handle: root, generation };
  book.resource(job, { ...resource, state: 'planned' });
  let owner = '';
  let proof: string | undefined;
  try {
    mkdirSync(root, { mode: 0o700 });
    owner = identify(root);
    writeFileSync(join(root, 'generation'), generation, { mode: 0o400, flag: 'wx' });
    const files = hash ? [hash] : texts.map(text => {
      if (Buffer.byteLength(text) > CAP) throw new Error('Material too large');
      return digest(Buffer.from(text));
    });
    if (work) mkdirSync(join(root, 'versions'), { mode: 0o700 });
    const workspace = { id, job, root, generation, owner, files,
      ...(work && { workOwner: identify(join(root, 'versions')) }), ...(bytes && { raw: true }) };
    // Establish ownership before the first material byte is written. A
    // partial copy can be released but cannot pass inspectWorkspace.
    proof = JSON.stringify(workspace);
    book.resource(job, { ...resource, state: 'planned', proof });
    (bytes ? [bytes] : texts).forEach((data, i) => writeFileSync(join(root, String(i)), data, { mode: 0o400, flag: 'wx' }));
    if (!inspectWorkspace(workspace)) throw new Error('Preparation failed');
    book.resource(job, { ...resource, state: 'held', proof });
    return workspace;
  } catch (error) {
    let state: 'released' | 'outstanding' = 'outstanding';
    try {
      if (owner && identify(root) === owner) {
        rmSync(root, { recursive: true });
        state = 'released';
      }
    } catch { /* ownership or deletion could not be confirmed */ }
    book.resource(job, { ...resource, state, reason: 'preparation', ...(proof && { proof }) });
    throw error;
  }
}

export function releaseWorkspace(book: Ledger, ws: Workspace) {
  const r = book.resources(ws.job).find(res => res.id === ws.id);
  if (!r || r.handle !== ws.root) throw new Error('Foreign resource');
  if (r.state === 'released') return true;
  if (r.proof !== JSON.stringify(ws)) throw new Error('Workspace proof mismatch');
  try {
    if (lstatSync(ws.root, { throwIfNoEntry: false })) {
      if (identify(ws.root) !== ws.owner || regular(join(ws.root, 'generation')).toString() !== ws.generation) {
        throw new Error('Ownership changed');
      }
      rmSync(ws.root, { recursive: true });
    }
    if (readdirSync(join(ws.root, '..')).includes('workspace-' + ws.id)) throw new Error('Leftover');
    book.resource(ws.job, { ...r, state: 'released' });
    return true;
  } catch {
    book.resource(ws.job, { ...r, state: 'outstanding', reason: 'unverified_release' });
    return false;
  }
}

// Reconcile every allocation even when a crash occurred before the caller
// received its handle. A matching pathname alone never authorizes deletion.
export function releaseRegistered(book: Ledger, job: string, directory: string) {
  const parent = realpathSync(directory);
  for (const resource of book.resources(job)) {
    if (resource.state === 'released') continue;
    try {
      if (resource.kind !== 'workspace' || !/^[0-9a-f-]{36}$/.test(resource.id) ||
          resource.handle !== join(parent, 'workspace-' + resource.id)) throw new Error('Unknown resource');
      if (!lstatSync(resource.handle, { throwIfNoEntry: false }) && !readdirSync(parent).includes('workspace-' + resource.id)) {
        book.resource(job, { ...resource, state: 'released' });
        continue;
      }
      const ws = JSON.parse(resource.proof ?? 'null') as Workspace | null;
      if (!ws || ws.id !== resource.id || ws.job !== job || ws.root !== resource.handle ||
          resource.generation && ws.generation !== resource.generation) throw new Error('Ownership missing');
      releaseWorkspace(book, ws);
    } catch {
      book.resource(job, { ...resource, state: 'outstanding', reason: 'unverified_release' });
    }
  }
  return book.resources(job).every(r => r.state === 'released');
}

const guardian = fileURLToPath(new URL('../../../scripts/isolation/guardian.py', import.meta.url));
// Only bytes returned unchanged by the one-file sandbox carry a narrower
// readable scope. Serializing the result, rewriting it or attaching a list
// of claimed dependencies cannot transfer this proof.
const isolated = new WeakMap<object, { workspace: string; index: number }>();

export function workspaceSources(ws: Workspace, task: PublicTask, taskHash: string, output: unknown) {
  const proof = inspectWorkspace(ws);
  if (!proof || !matchesTask(ws, task, taskHash)) return null;
  const receipt = output && typeof output === 'object' ? isolated.get(output) : undefined;
  if (receipt && receipt.workspace !== proof) return null;
  const readable = receipt ? [task.materials[receipt.index]!] : task.materials;
  return readable.map(m => digest([m.name, m.text]));
}

// Use the same private backend at preflight, identity capture and execution.
// The guardian still validates the executable and clears the environment
// before starting the workspace process.
export function guardianPaths(bwrap?: string): NodeJS.ProcessEnv {
  const paths: NodeJS.ProcessEnv = {};
  if (bwrap) paths.CTF_BWRAP = bwrap;
  if (process.platform === 'linux' && process.env.CTF_BWRAP !== undefined) {
    const tmp = process.env.TMPDIR;
    if (!tmp || !process.env.CTF_BWRAP) throw new Error('Missing private isolation paths');
    identify(tmp);
    paths.TMPDIR = tmp;
    paths.CTF_BWRAP ??= process.env.CTF_BWRAP;
  }
  return paths;
}

// Only this fixed, trusted supervisor is spawned on the host. Keep the
// control pipe open after the complete frame. EOF requests cancellation.
function requestGuardian(mode: 'read' | 'compute' | 'work', frame: Buffer, maxOutput: number, signal: AbortSignal, bwrap?: string, started?:()=>void, watchdogMs=7000) {
  signal.throwIfAborted();
  return new Promise<Buffer>((resolve, reject) => {
    const child = spawn('/usr/bin/python3', ['-IBS', guardian, ...(mode === 'read' ? [] : [started?'metered':mode])], {
      env: { PATH: '/usr/bin:/bin', HOME: '/nonexistent', ...guardianPaths(bwrap) },
      cwd: '/', stdio: ['pipe', 'pipe', 'ignore'],
    });
    let cancelled = false;
    const cancel = () => {
      cancelled = true;
      child.stdin.destroy();
    };
    const timer = setTimeout(cancel, watchdogMs);
    signal.addEventListener('abort', cancel, { once: true });
    const chunks: Buffer[] = [];
    let length = 0, first=true, failed=false;
    child.stdout.on('data', (part: Buffer) => {
      if(first && started && part[0]===43) {
        // The trusted supervisor sends a single '+' after spawn, before
        // the JSON receipt. An incomplete frame can never produce it.
        try {started();} catch {failed=true;cancel();}
        part=part.subarray(1);
      }
      first=false;
      length += part.length;
      if (length > maxOutput) cancel();
      else if (!cancelled || started) chunks.push(part);
    });
    child.once('error', cancel);
    child.stdin.on('error', cancel);
    child.stdout.on('error', cancel);
    child.once('close', code => {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
      if (signal.aborted && !started) reject(signal.reason);
      else if (failed || code !== 0 || length>maxOutput || cancelled && !started) reject(new Error('Isolation or output verification failed'));
      else resolve(Buffer.concat(chunks));
    });
    child.stdin.write(frame);
  });
}

export function isolatedRead(ws: Workspace, index: number, signal: AbortSignal, bwrap?: string) {
  if (ws.raw) throw new Error('Raw material is not an inline text file');
  if (!Number.isSafeInteger(index) || !ws.files[index]) throw new Error('Workspace changed');
  signal.throwIfAborted();
  const bytes = verifiedInput(ws, index)!;
  const proof = digest(ws);
  const header = Buffer.alloc(4);
  header.writeUInt32BE(bytes.length);
  return requestGuardian('read', Buffer.concat([header, bytes]), bytes.length, signal, bwrap).then(output => {
    signal.throwIfAborted();
    if (!output.equals(bytes) || inspectWorkspace(ws) !== proof) throw new Error('Isolation or output verification failed');
    const result = Object.freeze({ text: bytes.toString('utf8') });
    isolated.set(result, { workspace: proof, index });
    return result;
  });
}

type Command = { command: string; args?: string[]; code?: string };
export function validCommand(spec: Command, script = false, shell = false) {
  try { encodeCommand(spec, script,shell); return true; }
  catch { return false; }
}
const commands:readonly string[] = commandNames;
function encodeCommand(spec: Command, script = false, shell = false) {
  const fields = readPlainObject(spec, Object.keys(spec));
  const command = fields.get('command');
  if ([...fields.keys()].some(k => !['command', 'args', 'code'].includes(k)) ||
      typeof command !== 'string' || !(shell ? command==='shell' : commands.includes(command))) throw new Error('Unsupported command');
  const values = fields.has('args') ? fields.get('args') : [];
  if (!Array.isArray(values) || Object.getPrototypeOf(values) !== Array.prototype || values.length > 64 ||
      Reflect.ownKeys(values).length !== values.length + 1) throw new Error('Invalid command arguments');
  const args = Array.from({ length: values.length }, (_, i) => {
    const arg: unknown = Object.getOwnPropertyDescriptor(values, i)?.value;
    if (typeof arg !== 'string' || !arg.isWellFormed() || arg.includes('\0') || Buffer.byteLength(arg) > 4096) {
      throw new Error('Invalid command argument');
    }
    return arg;
  });
  const code = fields.get('code');
  if (script && command !== 'python3' && !shell) throw new Error('Invalid script command');
  if ((command === 'python3' || shell) && !script ? (typeof code !== 'string' || !code || !code.isWellFormed() || code.includes('\0') ||
      Buffer.byteLength(code) > CAP) : fields.has('code')) throw new Error('Invalid command code');
  const encoded = Buffer.from(JSON.stringify({ command, args, code }));
  if (encoded.length > 2 * CAP) throw new Error('Command exceeds frame limit');
  return encoded;
}

export async function isolatedCommand(ws: Workspace, spec: Command, signal: AbortSignal, bwrap?: string): Promise<{
  exit: number; reason: string | null; output: string;
}> {
  signal.throwIfAborted();
  const encoded = encodeCommand(spec);
  if (ws.files.length > 1) throw new Error('Command requires a single input or none');
  const bytes = verifiedInput(ws, 0) ?? Buffer.alloc(0);
  const proof = digest(ws);
  const header = Buffer.alloc(8);
  header.writeUInt32BE(encoded.length);
  header.writeUInt32BE(bytes.length, 4);
  // JSON can represent a single control byte as six ASCII bytes.
  const response = await requestGuardian('compute', Buffer.concat([header, encoded, bytes]), 6 * CAP + 128, signal, bwrap);
  signal.throwIfAborted();
  if (inspectWorkspace(ws) !== proof) throw new Error('Workspace changed');
  let result: Map<string, unknown>;
  try {
    result = readPlainObject(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(response)), ['exit', 'reason', 'output']);
  } catch { throw new Error('Invalid command output'); }
  const exit = result.get('exit'), reason = result.get('reason'), output = result.get('output');
  // The supervisor replaces malformed UTF-8 after enforcing its byte cap.
  if (typeof exit !== 'number' || !Number.isInteger(exit) || exit < -128 || exit > 255 ||
      !(reason === null || typeof reason === 'string' && ['timeout', 'memory_limit', 'output_limit'].includes(reason)) ||
      typeof output !== 'string' || !output.isWellFormed() || Buffer.byteLength(output.replaceAll('\uFFFD', '?')) > CAP) {
    throw new Error('Invalid command output');
  }
  return { exit, reason, output };
}

// Only trusted snapshots live in the registered resource. No model-controlled
// name ever becomes a path here. Unreferenced files cannot become inputs.
export function snapshotBytes(ws: Workspace, hash: string, data?: Buffer) {
  if (!ws.workOwner || !inspectWorkspace(ws) || !/^[0-9a-f]{64}$/.test(hash)) throw new Error('Bad workspace');
  const file = join(ws.root, 'versions', hash);
  if (data) {
    if (sha256(data) !== hash || data.length > 2 << 20) throw new Error('Snapshot mismatch');
    writeFileSync(file, data, { mode: 0o400, flag: 'wx', flush: true });
  }
  const stored = regular(file, 2 << 20);
  if (sha256(stored) !== hash) throw new Error('Corrupt snapshot');
  return stored;
}

export async function workCommand(ws: Workspace, spec: Command, work: {
  files: Record<string, string>; writes: string[]; script?: string; kits?: KitMount; research?: ResearchMount;
}, signal: AbortSignal, meter?:{effective:Resources;started:()=>void;notStarted:()=>void;settle:(reading:Reading)=>void}) {
  if (work.kits && work.research || (work.kits || work.research) && !meter) throw new Error('Invalid command environment');
  if (!ws.workOwner || ws.files.length > 1 || !validCommand(spec, !!work.script, !!work.research)) throw new Error('No work grant');
  const input = verifiedInput(ws, 0) ?? Buffer.alloc(0);
  const proof = digest(ws);
  const encoded = Buffer.from(JSON.stringify({ ...spec, work:meter?{...work,resources:meter.effective}:work }));
  if (encoded.length > 2 << 20) throw new Error('Snapshot limit');
  const header = Buffer.alloc(8);
  header.writeUInt32BE(encoded.length);
  header.writeUInt32BE(input.length, 4);
  let spawned=false;
  const response = await requestGuardian('work', Buffer.concat([header, encoded, input]), 2 << 20, signal,undefined,
    meter && (()=>{spawned=true;meter.started();}),work.research?16000:work.kits && meter?14000:7000);
  const r = JSON.parse(new TextDecoder('utf8', { fatal: true }).decode(response));
  if (meter) {
    if (!spawned) {
      readPlainObject(r,['cancelledBeforeStart']);
      if(r.cancelledBeforeStart!==true)throw new Error('Missing execution receipt');
      meter.notStarted();
      signal.throwIfAborted();
      throw new Error('Supervisor stopped before launch');
    }
    readPlainObject(r.compute,['cpuMicros','peakBytes']);
    meter.settle({cpuMicros:r.compute.cpuMicros,peakBytes:r.compute.peakBytes,exit:r.exit,reason:r.reason});
  }
  signal.throwIfAborted();
  if (inspectWorkspace(ws) !== proof) throw new Error('Workspace changed');
  if (!Number.isInteger(r.exit) || r.exit < -128 || r.exit > 255 || typeof r.output !== 'string' ||
      ![null, 'timeout', 'memory_limit', 'output_limit'].includes(r.reason) ||
      Buffer.byteLength(r.output.replaceAll('\uFFFD', '?')) > CAP) throw new Error('Invalid work receipt');
  const status={exit:r.exit as number,reason:r.reason as string|null,output:r.output as string};
  // A verified length overflow can discard every output without losing the
  // measured execution. A missing or malformed file receipt remains fatal.
  if (Object.hasOwn(r,'publicationError')) {
    if (!work.research || !work.writes.length || r.publicationError!=='file_limit')
      throw new Error('Invalid work receipt');
    readPlainObject(r.files,[]);
    return {...status,publicationError:'file_limit' as const};
  }
  if (Object.keys(r.files).length !== work.writes.length ||
      !work.writes.every(name => typeof r.files[name] === 'string' &&
        Buffer.from(r.files[name], 'base64').toString('base64') === r.files[name] &&
        Buffer.byteLength(r.files[name], 'base64') <= CAP)) throw new Error('Invalid work receipt');
  return {...status,files:r.files as Record<string,string>};
}
