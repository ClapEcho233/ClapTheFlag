import { assertKits, kitMemoryNote, mountKits, selectKits, type KitMount } from './python-kits.js';
import {assertResearch,selectResearch,type ResearchMount} from './research.js';
import {environment} from './environment.js';
import type {ComputeRecord} from './compute.js';
import { createHash } from 'node:crypto';
import { fileDisplay } from '../evidence/capture.js';
import { byteSpan } from '../evidence/traces.js';
import type { Binding, Ledger, WorkChange } from './ledger.js';
import { digest } from './policy.js';
import { commandNames, workLimits as limits, type FileTool } from './work-policy.js';
import { inspectWorkspace, snapshotBytes, validCommand, workCommand, type Workspace } from './workspace.js';

type File = { path: string; version: string; sha256: string; action: string; incomplete: boolean;
  derivedFrom?: string; copiedFrom?:{branch:string;snapshot:string;version:string}; data: string };
type Snapshot = { format?: 'delta'; deleted?: string[]; exit: number; reason: string | null; branch: string; workspace: string; base: string; action: string; sources: string[]; files: File[] };
export type WorkReceipt = { compute?:{record:ComputeRecord;budget:ReturnType<Ledger['computeUsage']>}; output: string; exit: number | null; reason: string | null; change?: WorkChange; delta?:Pick<Snapshot,'deleted'|'files'>; summary?: { publication?: 'not_executed' | 'unchanged' | 'not_committed' | 'staged';
  historical?: boolean; reason?: string; changes?: FileChange[]; snapshot?: string } };
// Only the Solver's copy is shortened. The resource ledger still holds the
// full record and list_files reports the full trial budget, including the plan.
export function presentedCompute(receipt: WorkReceipt, enabled: boolean) {
  const {compute, exit, reason, summary} = receipt;
  if (!enabled || !compute || exit!==0 || reason!==null || summary?.reason!==undefined ||
      summary?.publication!=='unchanged' && summary?.publication!=='staged') return compute;
  const {record, budget} = compute;
  if (record.stage!=='settled' || !budget || budget.active) return compute;
  const {stage, effective, reading} = record;
  if (reading.exit!==0 || reading.reason!==null || reading.peakBytes>effective.memoryBytes ||
      reading.cpuMicros>effective.cpuSeconds*1e6) return compute;
  const {remainingCpuMicros, availableCpuSeconds, availableMemoryBytes} = budget;
  return {record:{stage,effective,reading}, budget:{remainingCpuMicros,availableCpuSeconds,availableMemoryBytes}};
}

type FileChange = { kind: string; path: string; version: string; incomplete?: boolean; derivedFrom?: string };
type Args = Record<string, unknown>;
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const describe = ({ data, ...meta }: File) => ({ ...meta, bytes: Buffer.byteLength(data, 'base64') });
const reply = (object: object): WorkReceipt => ({ output: JSON.stringify(object), exit: 0, reason: null });
const denied = (reason: string): WorkReceipt => ({ output: JSON.stringify({ rejected: reason }), exit: null, reason,
  summary: { publication: 'not_executed', reason } });
const validPath = (path: unknown): path is string => typeof path === 'string' && path.length <= limits.pathBytes &&
  path.startsWith('work/') && path.split('/').every(s => /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/.test(s));

function validNames(names: string[]) {
  const paths = names.map(s => s.toLowerCase());
  const prefixes = new Map<string, string>();
  return paths.every((path, i) => {
    if (!validPath(names[i]) || paths.some((other, j) => i !== j && (other === path || other.startsWith(path + '/')))) return false;
    // Reject spelling aliases also on case-insensitive host volumes.
    let prefix = '';
    for (const part of names[i]!.split('/')) {
      prefix += '/' + part;
      const key = prefix.toLowerCase();
      if (prefixes.has(key) && prefixes.get(key) !== prefix) return false;
      prefixes.set(key, prefix);
    }
    return true;
  });
}

type History = ReturnType<Ledger['workState']>;

// Legacy snapshots are immutable full images. New snapshots carry only
// this action's changed content. Identical bytes do not merge provenance.
export function loadWork(ws: Workspace, state: History) {
  let files = new Map<string, File>();
  const past = new Map<string, File>();
  const snapshots: Snapshot[] = [];
  for (const [i, ref] of state.branch.entries()) {
    const s = JSON.parse(snapshotBytes(ws, ref.hash).toString('utf8')) as Snapshot;
    const prior = state.branch[i - 1]?.hash ?? '';
    if (s.branch !== ref.branch || s.workspace !== ref.workspace || s.action !== ref.action ||
        s.base !== prior || ref.base !== prior || digest(s.sources) !== digest(state.versions) ||
        (s.format !== undefined && s.format !== 'delta') || !Array.isArray(s.files) ||
        s.files.length > limits.files || !validNames(s.files.map(f => f.path)) ||
        s.files.reduce((n, f) => n + Buffer.byteLength(f.data, 'base64'), 0) !== ref.bytes)
      throw new Error('Invalid work manifest');
    const next = s.format ? new Map(files) : new Map<string, File>();
    for (const path of s.deleted ?? []) {
      if (!s.format || !next.delete(path)) throw new Error('Invalid deletion');
    }
    for (const file of s.files) {
      const data = Buffer.from(file.data, 'base64');
      if (data.length > limits.fileBytes || data.toString('base64') !== file.data || sha(data) !== file.sha256 ||
          typeof file.incomplete !== 'boolean' ||
          file.version !== digest([s.branch, file.action, file.path, file.sha256]) ||
          (file.action !== ref.action && (s.format || digest(files.get(file.path) ?? null) !== digest(file))) ||
          (file.derivedFrom && files.get(file.path)?.version !== file.derivedFrom))
        throw new Error('Invalid work version');
      next.set(file.path, file);
      past.set(file.version, file);
    }
    if (next.size > limits.files || !validNames([...next.keys()])) throw new Error('Invalid work paths');
    files = next;
    snapshots.push(s);
  }
  return { files, past, snapshots };
}

function read(file: File, args: Args): WorkReceipt {
  const bytes = Buffer.from(file.data, 'base64');
  if ((args.start !== undefined && typeof args.start !== 'number') ||
      (args.end !== undefined && typeof args.end !== 'number')) return denied('range');
  let start = Number(args.start ?? 0);
  if (args.line !== undefined) {
    if (args.start !== undefined || args.end !== undefined || !Number.isSafeInteger(args.line) || Number(args.line) < 1)
      return denied('range');
    for (let n = 1; n < Number(args.line); n++) {
      start = bytes.indexOf(10, start) + 1;
      if (!start || start >= bytes.length) return denied('range');
    }
  }
  const lf = args.line !== undefined ? bytes.indexOf(10, start) : -1;
  const end = Number(args.end ?? Math.min(lf < 0 ? bytes.length : lf + 1, start + limits.readBytes));
  if (![start, end].every(Number.isSafeInteger) || start < 0 || end > bytes.length ||
      (end < start || (end === start && bytes.length > 0)) || end - start > limits.readBytes) return denied('range');
  const span = byteSpan(bytes, start, end);
  if (!Buffer.from(span.text).equals(bytes.subarray(span.start, span.end)) ||
      (end > start && !span.text)) return denied('invalid_utf8');
  return reply({ ...describe(file), ...fileDisplay(bytes, span), partial: !!span.start || span.end !== bytes.length });
}

export type Inheritance={branch:string;snapshot:string;versions?:string[]};

// Resolve an immutable point in the committed journal. A staged file, a
// version from another snapshot, or a newer head can never substitute for it.
function published(ws:Workspace,state:History,snapshot:string) {
  const at=state.branch.findIndex(c=>c.hash===snapshot);
  if (at<0) throw new Error('Unknown publication');
  return [...loadWork(ws,{...state,branch:state.branch.slice(0,at+1)}).files.values()];
}

export function readPublication(ws:Workspace,state:History,snapshot:string,args:Args) {
  const files=published(ws,state,snapshot);
  if (args.version===undefined) return {branch:state.head.branch,snapshot,files:files.map(describe)};
  const f=files.find(f=>f.version===args.version);
  if (!f) throw new Error('Unpublished version');
  const page=read(f,args);
  return JSON.parse(page.output) as object;
}

export function prepareInheritance(ws:Workspace,state:History,source:Inheritance) {
  if (source.branch!==state.head.branch) throw new Error('Branch mismatch');
  const files=published(ws,state,source.snapshot);
  const requested=source.versions??files.map(f=>f.version);
  const selected=files.filter(f=>requested.includes(f.version));
  const bytes=selected.reduce((sum,file)=>sum+describe(file).bytes,0);
  if (!selected.length || selected.length!==requested.length || state.count>=limits.snapshots ||
      state.used+bytes>limits.historyBytes) throw new Error('Copy unavailable');
  const inherited={branch:source.branch,snapshot:source.snapshot,versions:selected.map(f=>f.version)};
  return {inherited,copy(target:Workspace,head:History['head'],action:string,signal:AbortSignal) {
    if (head.base || head.workspace===state.head.workspace || head.branch===source.branch ||
        !head.workspace || inspectWorkspace(target)!==head.workspace || !target.workOwner)
      throw new Error('Expected a fresh workspace');
    const files=selected.map(({path,data,version,sha256,incomplete})=>({
      path,data,sha256,incomplete,action,version:digest([head.branch,action,path,sha256]),
      copiedFrom:{branch:source.branch,snapshot:source.snapshot,version},
    }));
    const snapshot:Snapshot={...head,exit:0,reason:null,action,sources:state.versions,format:'delta',files};
    const raw=Buffer.from(JSON.stringify(snapshot));
    if (raw.length>2<<20) throw new Error('Oversized snapshot');
    const hash=sha(raw);
    return {files:files.map(describe),change:{hash,bytes,save(){
      signal.throwIfAborted();
      snapshotBytes(target,hash,raw);
    }}};
  }};
}

// The caller registers the effect before entry and commits the returned
// change with its result reference. No process ever sees the archive.
export async function performWork(book: Ledger, binding: Binding, ws: Workspace, action: string,
  name: FileTool | 'run_command', args: Args, signal: AbortSignal): Promise<WorkReceipt> {
  signal.throwIfAborted();
  const state = book.workState(binding, inspectWorkspace(ws));
  const effect = book.effects(binding.job).find(e => e.id === action);
  if (!ws.workOwner || !effect || effect.state !== 'started' || effect.epoch !== binding.epoch ||
      effect.kind !== name || effect.hash !== digest(args) || digest(effect.work) !== digest(state.head))
    throw new Error('Work action mismatch');
  const { files, past } = loadWork(ws, state);
  const deleted: string[] = [];
  const changes: FileChange[] = [];
  let result: WorkReceipt = reply({});
  function put(path: string, bytes: Buffer, incomplete: boolean) {
    const old = files.get(path);
    const sha256 = sha(bytes);
    const file = { path, version: digest([state.head.branch, action, path, sha256]), action, incomplete,
      ...(old && name === 'edit_file' && { derivedFrom: old.version }),
      sha256, data: bytes.toString('base64') };
    files.set(path, file);
    changes.push({ kind: old ? 'modified' : 'added', ...describe(file) });
  }
  const scope=name==='list_files' || name==='run_command' ? book.state(binding.job).plan : undefined;
  const team=scope?.team,python=scope?.pythonKits,research=scope?.research;
  if (research) assertResearch(research);
  if (python) assertKits(python);
  if(team?.options.compute && (!team.environment ||
      environment().view.fingerprint!==team.environment.view.fingerprint))
    throw new Error('Execution environment changed');
  if (name === 'list_files') {
    const offset = Number(args.offset ?? 0);
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > files.size ||
        ((offset || args.snapshot !== undefined) && args.snapshot !== state.head.base)) return denied('version_conflict');
    return reply({ files: [...files.values()].slice(offset).map(describe), offset, snapshot: state.head.base, limits, snapshots: state.count,
      remainingBytes: limits.historyBytes - state.used,environment:team?.environment?.view,
      ...(research && {research:{command:research.command,packs:research.initial,versions:research.versions,tools:research.tools,
        pythonVersions:research.pythonVersions,selection:research.selection,wallSeconds:research.wallSeconds,
        maxProcesses:research.maxProcesses,maxStages:research.maxStages,temporaryBytes:research.temporaryBytes,network:false,
        privateLoopback:research.privateLoopback,persistentServices:false}}),
      ...(python && {python:{backend:python.backend,commands:commandNames,libraries:python.initial,selection:python.selection,
        versions:{runtime:python.versions.runtime,...Object.fromEntries(python.initial.map(k=>[k,python.versions[k]]))},
        wallSeconds:python.wallSeconds,network:false,memoryNote:kitMemoryNote(python)}}),compute:book.computeUsage(binding.job) });
  }
  if (name === 'run_command') {
    const { script, version, goal: _goal, writes = [],resources, ...command } = args;
    // Progress stays bound to the action hash and out of the subprocess.
    if(team?.options.signalProgress==='command')delete command.progress;
    const metered=research?.compute??python?.compute??team?.options.compute;
    let selected:ResearchMount|undefined;
    try { selected=selectResearch(research,args); }
    catch { return denied('invalid_command'); }
    if (selected) delete command.packs;
    let kits:KitMount|undefined;
    if (python) {
      // Only the enumerated library names come from the model. Paths and
      // content fingerprints come exclusively from the approved installation.
      let use;
      try { use=selectKits(python,String(command.command),args); }
      catch { return denied('invalid_command'); }
      if(use.length) kits=mountKits(python,use);
      delete command.libraries;
    }
    if(!metered && resources!==undefined)return denied('invalid_command');
    if (script !== undefined && (!validPath(script) || !selected && command.command !== 'python3' || command.code !== undefined ||
        !files.has(script) || files.get(script)?.version !== version)) return denied('script_version');
    if ((script === undefined && version !== undefined) ||
        !validCommand(command as { command: string }, !!script, !!selected)) return denied('invalid_command');
    if (!Array.isArray(writes) || writes.length > limits.files) return denied('file_limit');
    const data = Object.fromEntries([...files.values()].map(f => [f.path, f.data]));
    const paths: string[] = [];
    for (const item of writes) {
      if (!validPath(item?.path) || paths.includes(item.path) || item.path === script) return denied('path');
      if (files.get(item.path)?.version !== item.version) return denied('version_conflict');
      paths.push(item.path);
      data[item.path] ??= '';
    }
    if (Object.keys(data).length > limits.files || !validNames(Object.keys(data))) return denied('file_limit_or_path');
    if (paths.length && state.count >= limits.snapshots) return denied('history_limit');
    const reservation=metered && book.reserveCompute(binding,action,args);
    const hold=reservation?.record;
    if(reservation && hold?.stage==='rejected')return {...denied(hold.reason),compute:reservation};
    let record:ComputeRecord|undefined;
    const run = await workCommand(ws, command as { command: string }, { files: data, writes: paths,...(kits && {kits}),
      ...(selected && {research:selected}),
      ...(typeof script === 'string' && { script }) }, signal,hold?.stage==='held'?{
        effective:hold.effective,started:()=>book.launchCompute(binding,action,true),
        notStarted:()=>book.launchCompute(binding,action,false),settle:reading=>{record=book.settleCompute(binding,action,reading);}
      }:undefined);
    signal.throwIfAborted();
    if (digest(book.workState(binding, inspectWorkspace(ws)).head) !== digest(state.head)) throw new Error('Work changed');
    const metering=record && {compute:{record,budget:book.computeUsage(binding.job)}};
    if ('publicationError' in run) {
      const {publicationError,...status}=run;
      return {...status,...metering,summary:{publication:'not_committed',reason:publicationError}};
    }
    const {files:produced,...status}=run;
    result = { ...status,...metering,summary: { publication: 'unchanged' } };
    for (const path of paths) {
      if (files.get(path)?.data !== produced[path]) put(path, Buffer.from(produced[path]!, 'base64'),
        run.exit !== 0 || run.reason !== null);
    }
  } else {
    const path = args.path;
    if (!validPath(path)) return denied('path');
    const old = files.get(path);
    if (name === 'read_file') {
      if (args.version !== undefined && args.version !== old?.version) {
        const prior = past.get(String(args.version));
        if (prior?.path === path) {
          const page = read(prior, args);
          return { ...page, summary: { ...page.summary, historical: true } };
        }
        return denied('version_conflict');
      }
      return old ? read(old, args) : denied('missing');
    }
    if (old?.version !== args.version || (!old && name !== 'write_file')) return denied('version_conflict');
    if (name === 'delete_file' && old) {
      files.delete(path);
      deleted.push(path);
      changes.push({ kind: 'deleted', path, version: old.version });
    } else {
      let text = args.text;
      if (name === 'edit_file' && old) {
        const bytes = Buffer.from(old.data, 'base64');
        const source = bytes.toString('utf8');
        const needle = args.find;
        if (!Buffer.from(source).equals(bytes) || typeof needle !== 'string' || !needle || typeof text !== 'string')
          return denied('invalid_edit');
        const at = source.indexOf(needle);
        if (at < 0 || source.indexOf(needle, at + 1) >= 0) return denied('ambiguous_edit');
        text = source.slice(0, at) + text + source.slice(at + needle.length);
      }
      if (typeof text !== 'string' || !text.isWellFormed() || Buffer.byteLength(text) > limits.fileBytes)
        return denied('file_limit');
      const bytes = Buffer.from(text);
      if (old && old.data === bytes.toString('base64')) return reply({ unchanged: true, ...describe(old), changes: [] });
      put(path, bytes, name === 'edit_file' && !!old?.incomplete);
    }
  }
  if (!changes.length) return result;
  if (files.size > limits.files || !validNames([...files.keys()])) return denied('file_limit_or_path');
  if (result.exit === null) throw new Error('Rejected work cannot publish');
  const snapshot: Snapshot = { ...state.head, exit: result.exit, reason: result.reason, action, sources: state.versions, format: 'delta', deleted,
    files: [...files.values()].filter(file => file.action === action) };
  const bytes = snapshot.files.reduce((n, f) => n + describe(f).bytes, 0);
  const notPublished = (): WorkReceipt => name === 'run_command'
    ? { ...result, summary: { publication: 'not_committed', reason: 'history_limit' } } : denied('history_limit');
  if (state.count >= limits.snapshots || state.used + bytes > limits.historyBytes) return notPublished();
  const raw = Buffer.from(JSON.stringify(snapshot));
  if (raw.length > 2 << 20) return notPublished();
  const hash = sha(raw);
  const summary = { changes, snapshot: hash, publication: 'staged' as const };
  return { ...(name === 'run_command' ? result : reply({ changes, snapshot: hash })), summary,
    delta:{files:snapshot.files,deleted},
    change: { hash, bytes, save() { signal.throwIfAborted(); snapshotBytes(ws, hash, raw); } } };
}

// Stage command output before capturing its receipt. Known storage failures
// leave the old head intact. Integrity errors and uncertain commits stop the run.
export function stageCommand(ws: Workspace, receipt: WorkReceipt): WorkReceipt {
  const { change, output, exit, reason } = receipt;
  if (!change) return receipt;
  try {
    change.save();
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    if (!code || !['ENOSPC', 'EDQUOT', 'EROFS', 'EACCES'].includes(code)) throw error;
    return { output, exit, reason,...(receipt.compute && {compute:receipt.compute}), summary: { publication: 'not_committed', reason: 'storage_error' } };
  }
  return { ...receipt, change: { ...change, save() { snapshotBytes(ws, change.hash); } } };
}
