import {assertResearch,selectResearch,type ResearchPolicy} from './research.js';
import {assertKits,kitResources,selectKits,type KitPolicy} from './python-kits.js';
import { rotationDuration, rotationFor, solverRotation } from '../team/rotation.js';
import type { Agent, TeamPlan } from '../team/plan.js';
import { readText } from '../material.js';
import {allocation,computePlan,computeSummary,finish,type ComputeRecord,type Reading} from './compute.js';
import { loadWork, prepareInheritance, readPublication, type Inheritance } from './work.js';
import { inspectWorkspace, type Workspace } from './workspace.js';
import { fileTools, workLimits } from './work-policy.js';
import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { lstatSync } from 'node:fs';
import { resolve } from 'node:path';
import type { StopCause } from '../judging.js';
import { contestMemoryRecipient, isMemoryPurpose, memoryPurposes, teamPurposes, charge, digest, integer, parseEgressGrant, planOutbound, provisional, upperBound, usageFields, type UsageUpdate,
  isTurnSpace, type TurnSpace, type Amount, type Grant, type Item, type Purpose, type Quota, type Tariff, type Usage } from './policy.js';

export type Limits = {
  job: Quota; batch: Quota; global: Quota; maxRounds?: number; maxOutputTokens: number;
  contextWindow: number; cleanRoomRetries: number; minIntervalMs?: number;
};
export type Scope = {
  team?: TeamPlan;
  contestMemory?: true;
  trial: string; job: string; worker: string; batch: string; global: string;
  // A provider check holds the ceiling at the frozen tariff in the native
  // currency. It is not an invoice from the billing account.
  estimateCurrency?: 'CNY' | 'USD' | 'TOK';
  flexibleOutput?: boolean; offlineWork?: true; workIndex?: true;
  windowCut?: true;
  pageFirst?: true;
  waitForCompression?: true;
  summarySpace?: true;
  turnSpace?:TurnSpace;
  briefSummary?: true;
  pythonKits?: KitPolicy;
  research?: ResearchPolicy;
  compactReceipts?: true;
  features?: Pick<import('../preview.js').Resolved, 'memoryAgent' | 'intentView' | 'organize' | 'semantic' |
    'allowCompaction' | 'completionReview' | 'questions' | 'references' | 'commander'>;
  identity: string; taskHash?: string; judgeHash?: string; recipient: string; limits: Limits; price?: Tariff; grants: Grant[];
  solveAt: number; judgeAt: number; totalAt: number | null;
  retry?: { max: number; waitMs: number; faults: ('busy' | 'unavailable')[] };
  family?: { plan: string; id: string; freshOnly: boolean; developmentOf?:string;
    devSlot?: {order:'AB'|'BA';ordinal:number} };
};
export type Binding = { job: string; worker: string; epoch: number; branch: string };
type SessionLease = { agent:Agent; epoch:number; root:string; workspace?:string;
  phase:'running'|'paused'|'ended'; rounds:number; starts:number };
type TeamRuntime = {
  leases:SessionLease[];
  manager?:Agent;
  clean?:{by:Agent;revision:number};
  handoffs:{id:string;opened:number;until:number;session?:string;request?:string;started?:number;resumed?:boolean}[];
  peakInput:number; admissionWaitMs:number; wakeups:number;
};
type RecordState = {
  collaboration?:TeamRuntime;
  plan: Scope; active: Binding; phase: 'running' | 'pausing' | 'paused' | 'cancelled' | 'closed' | 'recovering';
  workspace: string; rounds: number; reminded: boolean; reviewReminded: boolean; rooms: number;
  grants: Grant[]; at: number; checkpoint: Checkpoint; ownerPid: number; parent?: string;
};
type Checkpoint = { evidence?: string; delivered?: string; history?: string; round?: string; concluded?: StopCause;
  tools?: { action: string; tool: string; result: string }[] };
type Submission = { brief?: string; inline?: { fieldHash: string; version: string; start: number; end: number }[] };
export type VisibilityReceipt = { request: string; payload: string; brief: string };
export type Request = {
  agent?: Agent; protectInput?: number;
  requiredCompression?: true;
  action: string; purpose: Purpose; manifest: Item[]; payload: string; input: number; output: number;
  delivery?: Submission;
};
export type Requote = (remaining: number) => Pick<Request, 'payload' | 'output'> | undefined;
export type Attempt = Request & {
  waitedForSlot?: true;
  waitedForAdvice?: true;
  id: string; job: string; epoch: number; branch: string; index: number; previous?: string;
  revision: string; upper: Amount; at: number; until: number; transportAt?: number; dispatchBoundAt?: number;
  stage: 'accepted' | 'reserved' | 'permitted' | 'sent' | 'pending_reconciliation' | 'released' | 'settled';
  actual?: Amount; usage?: Usage; delivered?: boolean; fault?: string; retryAt?: number; submitted?: boolean;
  archived?: boolean; visible?: boolean; partial?: Partial<Usage>; provisional?: { minimum: Amount; maximum: Amount };
};
export type Denial = 'inactive' | 'deadline' | 'authorization' | 'price' | 'round_limit' | 'window' |
  'exhausted' | 'pending_reconciliation' | 'contended' | 'conflict' | 'replay' | 'exposed' | 'waiting';
type Admission = { ok: true; request: Attempt } | { ok: false; reason: Denial; id?: string; waitMs?: number; waitForAdvice?: true };
export type WorkBase = { workspace: string; branch: string; base: string };
export type PublishedFile = {branch:string;snapshot:string;path:string;version:string};
export type WorkSettlement = {
  inherited?: {branch:string;snapshot:string;versions:string[]};
  index?: {
    goal?: { id: string; rev: number }; boardGoal?: true; scriptVersion?: string; base: string;
    changes: { kind: string; version: string; incomplete?: boolean; derivedFrom?: string }[];
  };
  traceId: string; version: number; exit: number | null; reason: string | null;
  publication: 'not_executed' | 'unchanged' | 'not_committed' | 'committed'; publicationReason?: string;
};
export type WorkChange = { hash: string; bytes: number; save: () => void };
type Effect = { compute?:ComputeRecord; agent?:Agent; work?: WorkBase & { shared?:PublishedFile; settlement?: WorkSettlement; commit?: { hash: string; bytes: number; sequence: number } }; id: string; kind: string; hash: string; epoch: number; state: 'started' | 'done'; result?: string };
type Resource = { id: string; kind: string; handle: string; proof?: string; generation?: string;
  state: 'planned' | 'held' | 'released' | 'outstanding'; reason?: string };
type Gate = { ok: false; reason: Denial } | { ok: true };
type Recheck = { workspace: string; identity: string; stopped: boolean; authorized: boolean; isolated: boolean;
  contextAvailable?: boolean };
const decode = <T>(raw: unknown) => JSON.parse(String(raw)) as T;
const keys = ['micros', 'tokens'] as const;
const levels = ['job', 'batch', 'global'] as const;
const pending = (r: Attempt) => ['permitted', 'sent', 'pending_reconciliation'].includes(r.stage);
const held = (r: Attempt) => pending(r) || r.stage === 'reserved';
function fileIdentity(path: string) {
  const s = lstatSync(path, { bigint: true });
  return s.isFile() ? [s.dev, s.ino, s.birthtimeNs].join('/') : '';
}
const same = (a: Binding, b: Binding) => a.job === b.job && a.worker === b.worker &&
  a.epoch === b.epoch && a.branch === b.branch;
function checkScope(p: Scope) {
  if (p.windowCut!==undefined && (p.windowCut!==true || p.estimateCurrency!=='TOK' ||
      !p.features?.allowCompaction || !p.grants.some(g=>g.purpose==='compression')))
    throw new Error('Invalid windowCut scope');
  const dev=p.family?.developmentOf;
  const {features:f,team}=p;
  // A benchmark's exposure and spending accounts share the frozen plan ID.
  // Standalone synthetic studies use their own evaluation ID for exposure.
  const benchmark=p.estimateCurrency!==undefined && p.family?.plan===p.global;
  if (p.contestMemory!==undefined || team?.contestMemory!==undefined ||
      (team || benchmark) && (team?.config.organize || team?.config.semantic || f?.organize || f?.semantic ||
        p.grants.some(g=>isMemoryPurpose(g.purpose)))) {
    const grants=(purpose:Purpose)=>p.grants.some(g=>g.purpose===purpose && g.recipient===p.recipient);
    if (p.contestMemory!==true || p.recipient!==contestMemoryRecipient || p.estimateCurrency!=='TOK' ||
        !p.flexibleOutput || p.retry || !benchmark || !p.family || p.family.freshOnly!==true && !dev ||
        !p.taskHash || (p.limits.minIntervalMs??0)<6000 || f?.memoryAgent!==true || !(f.organize || f.semantic) ||
        !grants('main') || !grants('review') || f.organize && (!f.allowCompaction || !grants('compression')) ||
        memoryPurposes.some(k=>f[k]!==grants(k) || team && team.config[k]!==f[k]) ||
        team && (team.contestMemory!==true || !team.config.memoryAgent || !team.review ||
          team.config.allowCompaction!==f.allowCompaction || team.options.solvers!==1 || team.options.requests!==1 ||
          team.roles.some(r=>isMemoryPurpose(r.purpose))))
      throw new Error('Invalid contest memory scope');
  }
  const slot=p.family?.devSlot;
  if (slot!==undefined && (!dev || p.family?.freshOnly!==false || !slot || slot.order!=='AB' && slot.order!=='BA' ||
      !Number.isSafeInteger(slot.ordinal) || slot.order[slot.ordinal]!==(p.team?'B':'A') ||
      p.recipient!==contestMemoryRecipient || !p.taskHash || p.retry || (p.limits.minIntervalMs??0)<6000))
    throw new Error('Invalid development slot scope');
  if (dev!==undefined && (!p.family || p.family.freshOnly || p.family.plan!==p.global || dev===p.global ||
      !/^[a-f0-9]{64}$/.test(dev) || !p.team && !slot ||
      p.team && (p.team.options.requests!==1 || p.team.options.solvers!==1) || p.estimateCurrency!=='TOK'))
    throw new Error('Invalid development scope');
  if (p.pageFirst!==undefined && (p.pageFirst!==true || !p.windowCut || !p.family || !p.family.freshOnly && !dev || p.family.plan!==p.global))
    throw new Error('Invalid pageFirst scope');
  if ((team?.options.signalProgress==='reply' || team?.options.signalProgress==='command') &&
      (team.options.signalProgress==='command' && !team.options.privateWork || !benchmark || p.estimateCurrency!=='TOK' ||
      p.recipient!==contestMemoryRecipient || !p.family || !p.family.freshOnly && !dev || (p.limits.minIntervalMs??0)<6000 ||
      team.options.passProposal!=='direct' || !team.options.handoffHints || !team.options.showAdvice ||
      !team.options.management || team.options.requests!==1 || team.options.solvers!==1 || !team.options.maxBranches))
    throw new Error('Invalid reply scope');
  if (team?.options.advicePages!==undefined && (team.options.advicePages!==true || !p.pageFirst ||
      p.recipient!==contestMemoryRecipient || !p.taskHash || (p.limits.minIntervalMs??0)<6000 || p.retry ||
      !team.options.showAdvice || !team.options.management || !team.options.planning || !team.options.independent ||
      team.options.requests!==1 || team.options.solvers!==1 || !team.options.maxBranches ||
      !team.config.maxSubmissions || String(team.config.maxSubmissions).length!==1))
    throw new Error('Invalid advicePages scope');
  if (team?.options.waitForAdvice!==undefined && (team.options.waitForAdvice!==true && team.options.waitForAdvice!=='measured' || !benchmark ||
      p.estimateCurrency!=='TOK' || p.recipient!==contestMemoryRecipient || !p.taskHash || !p.family ||
      !p.family.freshOnly && !dev || (p.limits.minIntervalMs??0)<6000 || p.retry ||
      team.options.requests!==1 || team.options.solvers!==1 || !team.options.maxBranches ||
      !team.options.management || !team.options.independent || !team.options.planning))
    throw new Error('Invalid waitForAdvice scope');
  if (p.waitForCompression!==undefined && (p.waitForCompression!==true || !p.pageFirst || p.team &&
      (p.team.options.requests!==1 || p.team.options.solvers!==1 || !p.team.options.solverRotation &&
       (!p.team.options.independent || !p.team.options.perspective &&
        (!p.team.options.maxBranches || !p.team.options.planning)))))
    throw new Error('Invalid waitForCompression scope');
  if (p.compactReceipts!==undefined && (p.compactReceipts!==true || !p.pythonKits ||
      p.recipient!==contestMemoryRecipient || !p.taskHash || team && (team.options.solvers!==1 || team.options.requests!==1)))
    throw new Error('Invalid compactReceipts scope');
  if (p.research) {
    assertResearch(p.research);
    if (!p.offlineWork || !p.workIndex || !p.estimateCurrency || !p.flexibleOutput || !p.taskHash || !p.family ||
        benchmark && (p.estimateCurrency!=='TOK' || !p.family.freshOnly && !dev) ||
        p.team && (!p.team.options.privateWork || p.team.options.compute ||
          digest(p.team.options.researchPacks??[])!==digest(p.research.initial)))
      throw new Error('Invalid research environment scope');
  } else if (p.team?.options.researchPacks) throw new Error('Missing research environment');
  if (p.pythonKits) {
    assertKits(p.pythonKits);
    if(!p.offlineWork || !p.workIndex || !p.estimateCurrency || p.team?.options.compute ||
       !p.family || !p.taskHash || !p.flexibleOutput ||
       benchmark && (p.estimateCurrency!=='TOK' || !p.family.freshOnly && !dev) ||
       p.team && (!p.team.options.privateWork || p.team.options.kitMemoryMiB!==p.pythonKits.kitMemoryMiB ||
         digest(p.team.options.pythonKits??[])!==digest(p.pythonKits.initial)))
      throw new Error('Invalid Python environment scope');
  } else if (p.team?.options.pythonKits || p.team?.options.kitMemoryMiB!==undefined) throw new Error('Missing Python environment');
  if (p.briefSummary!==undefined && (p.briefSummary!==true || !p.windowCut))
    throw new Error('Invalid briefSummary scope');
  if (p.turnSpace!==undefined && (!isTurnSpace(p.turnSpace) || !p.pageFirst || !p.summarySpace))
    throw new Error('Invalid turnSpace scope');
  if (p.summarySpace!==undefined && (p.summarySpace!==true || !p.windowCut))
    throw new Error('Invalid summarySpace scope');
  if (p.team) {
    const { hash, ...plan } = p.team;
    const o=plan.options;
    const work=!!(o.inheritWork || o.privateWork);
    if(o.solverRotation!==undefined || plan.rotation!==undefined){
      if(o.solverRotation!==true && o.solverRotation!=='once' || o.management!==false || o.pages!==false || o.independent!==false ||
         o.planning!==false || o.maxBranches!==solverRotation.branches || o.handoffSec!==solverRotation.windowSec || !o.privateWork || !o.sharePublished ||
         o.requests!==1 || o.solvers!==1 || plan.simulated || !benchmark || !p.family || !p.family.freshOnly && !dev ||
         !p.pageFirst || (p.limits.minIntervalMs??0)<6000 || p.estimateCurrency!=='TOK' ||
         p.recipient!==contestMemoryRecipient || p.limits.cleanRoomRetries!==0 || plan.config.maxDurationSec!==rotationDuration ||
         !plan.rotation || digest(plan.rotation)!==digest(rotationFor(o.solverRotation)) ||
         plan.roles.length!==1 || plan.roles[0]?.purpose!=='main' || plan.roles[0].tools.some(name=>
           ['signal','explore','arrange','consult','advice','board_read','goal','publish','share_fact'].includes(name)))
        throw new Error('Invalid Solver rotation scope');
    }
    if(o.perspective!==undefined && (o.perspective!==true || o.management!==false || o.pages!==false ||
        o.planning!==false || !o.independent || !o.showAdvice || o.requests!==1 || o.solvers!==1 ||
        o.inheritWork || o.sharePublished || o.maxBranches!==undefined && o.maxBranches!==1 ||
        plan.roles.length!==2 || plan.roles[0]?.purpose!=='main' || plan.roles[1]?.purpose!=='independent' ||
        plan.roles[1].tools.length!==1 || plan.roles[1].tools[0]!=='advice' || plan.perspective?.requests!==1 ||
        !plan.simulated && (!benchmark || !p.family || !p.family.freshOnly && !dev || !o.privateWork ||
          p.estimateCurrency!=='TOK' || p.recipient!==contestMemoryRecipient || (p.limits.minIntervalMs??0)<6000)))
      throw new Error('Invalid independent perspective scope');
    if (o.sharePublished!==undefined && (o.sharePublished!==true || !o.privateWork)) throw new Error('Invalid sharing grant');
    if (o.privateWork!==undefined && (o.privateWork!==true || o.inheritWork || o.compute || plan.simulated ||
        o.solvers!==1 || o.requests!==1 || !o.perspective && !o.solverRotation && (o.management!==true || !Number.isSafeInteger(o.maxBranches) ||
          (o.maxBranches??0)<1 || !plan.roles.some(r=>r.purpose==='management')) ||
        p.offlineWork!==true || p.workIndex!==true ||
        !plan.roles.some(r=>r.purpose==='main') || plan.roles.some(r=>
          ['publish_file','published_files'].some(name=>r.tools.includes(name)!==(!!o.sharePublished && r.purpose==='main')) ||
          [...fileTools,'run_command'].some(name=>r.tools.includes(name)!==(r.purpose==='main')))))
      throw new Error('Invalid private work scope');
    if(plan.options.compute) {
      computePlan(plan.options.compute);
      if(plan.simulated || !p.offlineWork)throw new Error('Invalid execution scope');
    }
    if (hash !== digest(plan) || p.recipient !== plan.adapter || p.retry ||
        plan.simulated !== (p.recipient==='faux/note@1') || plan.simulated===!!p.estimateCurrency ||
        plan.account?.currency!==p.estimateCurrency ||
        plan.account && levels.some(level=>p.limits[level].micros!==
          (level==='global'?plan.account!.totalMicros??plan.account!.capMicros:plan.account!.capMicros)) ||
        !plan.simulated && !p.flexibleOutput || plan.roles.some(r=>r.recipient!==p.recipient) ||
        p.grants.some(g=>g.purpose==='review'?!plan.review:g.purpose==='compression'?!plan.config.allowCompaction:
          isMemoryPurpose(g.purpose)?!plan.contestMemory || !plan.config[g.purpose]:!plan.roles.some(r=>r.purpose===g.purpose)) ||
        p.taskHash !== plan.task || p.limits.cleanRoomRetries!==plan.config.cleanRoomRetries ||
        !!p.offlineWork!==work || !!p.workIndex!==work || !!plan.work!==work ||
        work && digest(plan.work)!==digest(workLimits) ||
        p.limits.maxOutputTokens !== plan.limits.maxOutputTokens || p.limits.contextWindow !== plan.limits.contextWindow ||
        digest(p.price) !== digest(plan.price)) throw new Error('Collaboration scope drift');
  }
  if (!p.team && p.grants.some(g => teamPurposes.some(k => k === g.purpose))) throw new Error('Missing team plan');
  if (p.estimateCurrency !== undefined && !['CNY', 'USD', 'TOK'].includes(p.estimateCurrency)) throw new Error('Invalid currency');
  for (const id of [p.job, p.trial, p.worker, p.batch, p.global, p.recipient, p.identity]) {
    if (typeof id !== 'string' || !id.trim()) throw new Error('Missing scope');
  }
  if (integer(p.solveAt) > integer(p.judgeAt) || (p.totalAt !== null && p.judgeAt > integer(p.totalAt))) {
    throw new RangeError('Invalid deadlines');
  }
  for (const level of levels) for (const key of keys) {
    const v = p.limits[level][key];
    if (v !== undefined) integer(v, key === 'tokens' ? 1 : 0);
  }
  if (p.limits.maxRounds !== undefined) integer(p.limits.maxRounds, 1);
  if (p.limits.minIntervalMs !== undefined) {
    integer(p.limits.minIntervalMs, 1);
    if (p.team && p.team.options.requests !== 1) throw new Error('Pacing requires a serial plan');
  }
  integer(p.limits.cleanRoomRetries);
  integer(p.limits.contextWindow, 1);
  integer(p.limits.maxOutputTokens, 1);
  if (p.retry) {
    integer(p.retry.max);
    integer(p.retry.waitMs);
    if (p.retry.faults.some(f => !['busy', 'unavailable'].includes(f))) throw new Error('Invalid retry fault');
  }
  p.grants.forEach(parseEgressGrant);
  if (new Set(p.grants.map(g => g.purpose)).size !== p.grants.length) throw new Error('Ambiguous grant');
}

function mainAuthorized(w: RecordState, now: number) {
  const grant = w.grants.find(g => g.purpose === 'main');
  if (w.plan.offlineWork && (!grant || digest(grant) !== digest(w.plan.grants.find(g => g.purpose === 'main')))) return false;
  return !!grant && grant.expires > now && grant.versions.length > 0 && grant.recipient === w.plan.recipient &&
    grant.categories.includes('prompt') && grant.categories.includes('metadata');
}

export function planResume(w: RecordState, input: Recheck, now: number, unknownEffects: boolean) {
  const reasons: string[] = [];
  if (!input.stopped) reasons.push('old_execution');
  if (!input.authorized || !mainAuthorized(w, now)) reasons.push('authorization');
  if (!input.isolated) reasons.push('isolation');
  if (input.identity !== w.plan.identity) reasons.push('identity');
  if (now >= w.plan.solveAt) reasons.push('deadline');
  if (w.checkpoint.concluded) reasons.push('loop_ended');
  if (w.phase === 'closed' || w.phase === 'cancelled' || w.phase === 'pausing') reasons.push(w.phase);
  if (reasons.length) return { decision: 'blocked' as const, reasons };
  if (!w.workspace || w.workspace !== input.workspace) reasons.push('workspace');
  if (input.contextAvailable === false) reasons.push('context');
  if (unknownEffects) reasons.push('unknown_effect');
  return { decision: reasons.length ? 'reverify' as const : 'resume' as const, reasons };
}

export function requireExited(pid: number) {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error('Unverified execution owner');
  try {
    process.kill(pid, 0);
    throw new Error('Execution still alive');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error;
  }
}

// Called within the transaction that creates the job. Until the worker
// exists, epoch zero grants cleanup only, never permission to run the task.
export function beginPreparation(db: DatabaseSync, job: string, at: number, authority?: string) {
  if (!job || db.prepare('SELECT job FROM rt_workers WHERE job=?').get(job)) throw new Error('Invalid preparation');
  db.prepare('INSERT INTO rt_preparing VALUES(?,?)').run(job, at);
  db.prepare("INSERT INTO rt_audit(job,at,epoch,name,details) VALUES(?,?,0,'preparing',?)")
    .run(job, at, JSON.stringify({ ownerPid: process.pid, authority }));
}

// A crash or abort can omit the post-transport stamp. Until the slot is
// released, 'sent' excludes competing reservations. Both the judge and the
// ledger can close the slot, so both must retain a conservative upper bound.
export function closeDispatch(w: Pick<RecordState, 'at' | 'plan'>, r: Attempt) {
  if (w.plan.limits.minIntervalMs && r.transportAt !== undefined &&
      (r.stage === 'settled' || r.stage === 'pending_reconciliation')) r.dispatchBoundAt ??= w.at;
}

export class Ledger {
  readonly #db: DatabaseSync;
  readonly #now: () => number;
  readonly #file?: { path: string; identity: string };
  constructor(filename: string, now = Date.now, readOnly = false) {
    this.#now = now;
    const path = filename && filename !== ':memory:' ? resolve(filename) : filename;
    this.#db = new DatabaseSync(path, { readOnly });
    if (path && path !== ':memory:' && !readOnly) this.#file = { path, identity: fileIdentity(path) };
    this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    if (readOnly) return;
    this.#db.exec(`
      CREATE TABLE IF NOT EXISTS rt_workers(job TEXT PRIMARY KEY, data TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS rt_accounts(level TEXT, id TEXT, quota TEXT NOT NULL, frozen INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(level,id));
      CREATE TABLE IF NOT EXISTS rt_attempts(id TEXT PRIMARY KEY, job TEXT REFERENCES rt_workers, batch TEXT, global_id TEXT, data TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS rt_jobs ON rt_attempts(job);
      CREATE INDEX IF NOT EXISTS rt_batches ON rt_attempts(batch);
      CREATE INDEX IF NOT EXISTS rt_global ON rt_attempts(global_id);
      CREATE TABLE IF NOT EXISTS rt_audit(seq INTEGER PRIMARY KEY,job TEXT, at INTEGER, epoch INTEGER, name TEXT, details TEXT);
      CREATE TABLE IF NOT EXISTS rt_effects(job TEXT,id TEXT,data TEXT,PRIMARY KEY(job,id));
      CREATE TABLE IF NOT EXISTS rt_resources(job TEXT,id TEXT,data TEXT,PRIMARY KEY(job,id));
      CREATE TABLE IF NOT EXISTS rt_preparing(job TEXT PRIMARY KEY,started INTEGER);
      CREATE TABLE IF NOT EXISTS rt_family(family TEXT,plan TEXT,request TEXT PRIMARY KEY,state TEXT);
      CREATE TABLE IF NOT EXISTS rt_rounds(job TEXT,worker TEXT,action TEXT,number INTEGER,finished INTEGER,PRIMARY KEY(job,worker,action));`);
  }
  close() { this.#db.close(); }

  #write<T>(fn: () => T) {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const value = fn();
      this.#db.exec('COMMIT');
      return value;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }
  #log(w: RecordState, name: string, details: object = {}) {
    this.#db.prepare('INSERT INTO rt_audit(job,at,epoch,name,details) VALUES(?,?,?,?,?)')
      .run(w.plan.job, w.at, w.active.epoch, name, JSON.stringify(details));
  }
  #change<T>(job: string, fn: (w: RecordState) => T): T {
    return this.#write(() => {
      const w = this.state(job);
      w.at = integer(this.#now(), w.at);
      const result = fn(w);
      this.#db.prepare('UPDATE rt_workers SET data=? WHERE job=?').run(JSON.stringify(w), job);
      return result;
    });
  }

  // Register the resource owner before touching the filesystem. No account,
  // grant or execution binding exists until the workspace has been verified.
  prepare(job: string) {
    this.#write(() => beginPreparation(this.#db, job, integer(this.#now())));
  }
  claimPreparation(job: string, authority: string, command: string) {
    this.#write(() => {
      const last = this.#db.prepare(`SELECT a.at,a.details FROM rt_preparing p JOIN rt_audit a ON a.job=p.job
        WHERE p.job=? AND a.epoch=0 AND a.name IN ('preparing','preparation_takeover')
        AND NOT EXISTS(SELECT 1 FROM rt_workers WHERE job=p.job) ORDER BY a.seq DESC LIMIT 1`).get(job);
      if (!last || !command.trim() || !authority) throw new Error('No preparation to claim');
      const proof = decode<{ ownerPid: number; authority: string }>(last.details);
      if (proof.authority !== authority) throw new Error('Preparation conditions changed');
      requireExited(proof.ownerPid);
      this.#db.prepare("INSERT INTO rt_audit(job,at,epoch,name,details) VALUES(?,?,0,'preparation_takeover',?)")
        .run(job, integer(this.#now(), Number(last.at)), JSON.stringify({ ownerPid: process.pid, authority, command: digest(command) }));
    });
  }
  endPreparation(job: string) {
    this.#write(() => { this.#db.prepare('DELETE FROM rt_preparing WHERE job=?').run(job); });
  }
  open(plan: Scope, workspace: string) {
    checkScope(plan);
    if (!workspace) throw new Error('Missing workspace');
    const { job, worker } = plan;
    return this.#write(() => {
      if (this.#db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='outcomes'").get() &&
          this.#db.prepare('SELECT 1 FROM outcomes WHERE trial_id=?').get(plan.trial)) throw new Error('Closed trial');
      for (const level of levels) {
        const amounts = keys.map(k => plan.limits[level][k] ?? null);
        const quota = JSON.stringify(plan.estimateCurrency ? [plan.estimateCurrency, ...amounts] : amounts);
        const created=this.#db.prepare('INSERT OR IGNORE INTO rt_accounts(level,id,quota) VALUES(?,?,?)')
          .run(level, plan[level], quota).changes;
        // Preserve the original quota encoding, including older unpaced
        // accounts. A later Job on this same account must not bypass the gate.
        if (level==='global' && !created && this.#db.prepare(`SELECT 1 FROM rt_workers
          WHERE json_extract(data,'$.plan.global')=? AND json_extract(data,'$.plan.limits.minIntervalMs') IS NOT ?
          LIMIT 1`).get(plan.global,plan.limits.minIntervalMs??null)) throw new Error('Account limit drift');
        if (this.#db.prepare('SELECT quota FROM rt_accounts WHERE level=? AND id=?').get(level, plan[level])!.quota !== quota) {
          throw new Error('Account limit drift');
        }
      }
      const w: RecordState = { plan, active: { job, worker, epoch: 1, branch: randomUUID() }, phase: 'running',
        ...(plan.team && {collaboration:{leases:[],handoffs:[],peakInput:0,admissionWaitMs:0,wakeups:0}}),
        workspace, at: integer(this.#now()), checkpoint: {}, rounds: 0, reminded: false, reviewReminded: false,
        grants: plan.grants, rooms: 0, ownerPid: process.pid };
      this.#db.prepare('INSERT INTO rt_workers VALUES(?,?)').run(job, JSON.stringify(w));
      this.#db.prepare('DELETE FROM rt_preparing WHERE job=?').run(job);
      this.#log(w, 'prepared', { workspace, frozen: digest(plan) });
      return w.active;
    });
  }
  state(job: string) {
    const row = this.#db.prepare('SELECT data FROM rt_workers WHERE job=?').get(job);
    if (!row) throw new Error('Unknown job');
    return decode<RecordState>(row.data);
  }
  events(job: string) {
    return this.#db.prepare('SELECT * FROM rt_audit WHERE job=? ORDER BY seq').all(job)
      .map(r => ({ seq: Number(r.seq), name: String(r.name), at: Number(r.at), details: decode<object>(r.details) }));
  }
  commands(job: string) {
    const events = this.events(job);
    const commands = events.filter(e => e.name === 'command');
    if (!commands.length || !this.state(job).plan.offlineWork) return commands.map(e => e.details);
    const effects = new Map(this.effects(job).map(e => [e.id, e]));
    const finished = new Map(events.filter(e => e.name === 'effect_done').map(e => {
      const row = e.details as { id: string; resultRef: string; workHash?: string };
      return [row.id, { ...row, seq: e.seq }];
    }));
    return commands.map(({ seq, details }) => {
      // Ignore even legacy optimistic flags. Only the transaction binding
      // this exact execution to its receipt can attest to publication.
      const { publication: _prior, publicationReason: _reason, ...execution } = details as
        Record<string, unknown> & { action: string };
      const e = effects.get(execution.action), done = finished.get(execution.action);
      const receipt = e?.work?.settlement;
      if (!receipt || e.kind !== 'run_command' || e.state !== 'done' || !done || done.seq <= seq ||
          done.resultRef !== e.result || done.workHash !== digest(e.work) ||
          receipt.traceId !== execution.traceId || receipt.version !== execution.version ||
          receipt.exit !== execution.exit || receipt.reason !== execution.reason ||
          (receipt.publication === 'committed') !== !!e.work?.commit)
        return { ...execution, publication: 'unknown' };
      return { ...execution, publication: receipt.publication,
        ...(receipt.publicationReason && { publicationReason: receipt.publicationReason }) };
    });
  }
  attempts(job: string) {
    return this.#db.prepare('SELECT data FROM rt_attempts WHERE job=? ORDER BY rowid').all(job)
      .map(r => decode<Attempt>(r.data));
  }
  #attempt(job: string, id: string) {
    const row = this.#db.prepare('SELECT data FROM rt_attempts WHERE job=? AND id=?').get(job, id);
    if (!row) throw new Error('Unknown request');
    return decode<Attempt>(row.data);
  }
  #save(w: RecordState, r: Attempt, event: string) {
    closeDispatch(w,r);
    this.#db.prepare(`INSERT INTO rt_attempts VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data`)
      .run(r.id, r.job, w.plan.batch, w.plan.global, JSON.stringify(r));
    this.#log(w, event, { id: r.id, purpose: r.purpose, stage: r.stage, fault: r.fault });
  }
  #frozen(w: RecordState) {
    return levels.some(level => !!this.#db.prepare('SELECT frozen FROM rt_accounts WHERE level=? AND id=?')
      .get(level, w.plan[level])!.frozen);
  }
  standby(binding:Binding,manager:Agent) {
    this.#change(binding.job,w=>{
      const runtime=w.collaboration;
      if (!runtime || !this.#gate(w,binding).ok || !w.plan.team?.options.management ||
          manager.role!=='management' || runtime.manager && digest(runtime.manager)!==digest(manager))
        throw new Error('Invalid standby');
      runtime.manager=structuredClone(manager);
    });
  }
  // The job binding fences the process. These subordinate leases additionally
  // fence each Pi context and each worker, including parallel Solver sessions.
  enterSession(binding:Binding, agent:Agent, workspace?:string) {
    return this.#change(binding.job,w=>{
      const runtime=w.collaboration, plan=w.plan.team;
      if (!runtime || !plan || !this.#gate(w,binding).ok || !plan.roles.some(r=>r.purpose===agent.role))
        throw new Error('Inactive team');
      const {leases,handoffs}=runtime;
      const prior=leases.find(x=>x.agent.session===agent.session);
      if(plan.options.perspective && agent.role==='independent' && leases.some(l=>l.agent.role==='independent'))
        throw new Error('Perspective already attempted');
      if (!prior && agent.role==='main' && plan.options.maxBranches!==undefined &&
          leases.filter(x=>x.agent.role==='main').length>=plan.options.maxBranches)
        throw new Error('Frozen branch limit');
      const live=leases.filter(x=>x.epoch===binding.epoch && x.phase==='running');
      if (plan.work && agent.role==='main') {
        if (!workspace || prior && prior.workspace!==workspace ||
            (agent.branch===binding.branch)!==(workspace===w.workspace) ||
            leases.some(l=>l!==prior && (l.workspace===workspace || l.agent.branch===agent.branch)))
          throw new Error('Invalid workspace lease');
        this.#registeredWork(w,workspace);
      } else if (workspace) throw new Error('Unexpected workspace lease');
      if (prior && (prior.phase==='ended' || prior.agent.worker!==agent.worker || prior.agent.branch!==agent.branch ||
          prior.agent.role!==agent.role || live.includes(prior) || prior.root!==binding.branch && agent.role!=='management') ||
          live.some(x=>x.agent.worker===agent.worker || x.agent.branch===agent.branch) ||
          agent.role==='management' && (runtime.manager && digest(runtime.manager)!==digest(agent) ||
            leases.some(x=>x.agent.role==='management' && x!==prior)) ||
          agent.role==='main' && live.filter(x=>x.agent.role==='main').length>=plan.options.solvers)
        throw new Error('Conflicting session');
      if (agent.handoff) {
        const h=handoffs.find(h=>h.id===agent.handoff);
        if (agent.role!=='main' || !h || h.session && h.session!==agent.session ||
            !h.request && live.some(x=>x.agent.role==='main')) throw new Error('Stale handoff');
        if (!h.session) h.resumed=!!prior?.starts;
        h.session=agent.session;
      }
      if (agent.role==='management') runtime.wakeups++;
      const next:SessionLease={agent:structuredClone(agent),epoch:binding.epoch,phase:'running',root:binding.branch,
        ...(workspace && {workspace}),
        rounds:prior?.rounds??0,starts:prior?.starts??0};
      if (prior) Object.assign(prior,next);
      else leases.push(next);
      this.#log(w,'session_enter',{agent,...(workspace && {workspace})});
    });
  }
  leaveSession(binding:Binding, agent:Agent, phase:'paused'|'ended') {
    this.#change(binding.job,w=>{
      if (!same(w.active,binding)) return;
      const lease=w.collaboration?.leases.find(x=>x.agent.session===agent.session);
      if (!lease || lease.epoch!==binding.epoch || lease.phase!=='running') return;
      lease.phase=phase;
      this.#log(w,'session_leave',{agent,phase});
    });
  }
  // Only a resumed context rejected before its first main admission can
  // relinquish this handoff. Retire its lease in the same transaction.
  declineUnstartedResume(binding:Binding,agent:Agent) {
    return this.#change(binding.job,w=>{
      const runtime=w.collaboration;
      const h=runtime?.handoffs.find(h=>h.id===agent.handoff);
      const lease=runtime?.leases.find(l=>l.agent.session===agent.session);
      const main=w.grants.find(g=>g.purpose==='main');
      if(!this.#gate(w,binding).ok || !main || w.at>=main.expires ||
         !w.plan.team?.sources.every(v=>main.versions.includes(v)) ||
         !h?.resumed || h.session!==agent.session || h.request || h.started!==undefined || w.at>=h.until ||
         !lease || lease.epoch!==binding.epoch || lease.root!==binding.branch || lease.phase!=='running' ||
         agent.role!=='main' || digest(lease.agent)!==digest(agent) ||
         this.attempts(binding.job).some(r=>r.stage==='accepted' || held(r) ||
           r.agent?.handoff===h.id && r.purpose==='main'))return false;
      lease.phase='ended';
      delete h.session;
      delete h.resumed;
      this.#log(w,'session_leave',{agent,phase:'ended',unstarted:true});
      return true;
    });
  }
  handoff(binding:Binding) {
    return this.#change(binding.job,w=>{
      const runtime=w.collaboration;
      if (!runtime || !this.#gate(w,binding).ok ||
          runtime.leases.some(l=>l.epoch===binding.epoch && l.phase==='running' && l.agent.role==='main'))
        throw new Error('Cannot open handoff');
      const pending=runtime.handoffs.find(h=>!h.request);
      if (pending) return {id:pending.id,until:pending.until};
      const until=Math.min(w.plan.solveAt,w.at+w.plan.team!.options.handoffSec*1000);
      const h={id:randomUUID(),opened:w.at,until};
      runtime.handoffs.push(h);
      this.#log(w,'handoff_open',h);
      return {id:h.id,until};
    });
  }
  #gate(w: RecordState, binding: Binding, req?: Request): Gate {
    if (!same(w.active, binding) || w.phase !== 'running') return { ok: false, reason: 'inactive' };
    if (w.at >= w.plan.solveAt) return { ok: false, reason: 'deadline' };
    if (this.#frozen(w)) return { ok: false, reason: 'conflict' };
    if (req) {
      const team = w.plan.team;
      if (req.requiredCompression!==undefined) {
        const main=w.grants.find(g=>g.purpose==='main');
        if (req.requiredCompression!==true || !w.plan.waitForCompression || !team ||
            req.purpose!=='compression' || req.agent?.role!=='main' || req.protectInput===undefined ||
            !main || !planOutbound(req.manifest.map(item=>({...item,required:true})),main,
              w.plan.recipient,'main',w.at).ok) return { ok:false, reason:'authorization' };
      }
      const memory=w.plan.contestMemory && isMemoryPurpose(req.purpose);
      if(team?.options.perspective && req.agent?.role==='independent' &&
          (req.purpose!=='independent' || req.protectInput===undefined ||
           req.manifest.some(item=>!['metadata','prompt','attachment'].includes(item.category)) ||
           !planOutbound(req.manifest.map(item=>({...item,required:true})),w.grants.find(g=>g.purpose==='main'),
             w.plan.recipient,'main',w.at).ok))return {ok:false,reason:'authorization'};
      if (team && req.purpose !== 'review') {
        const a = req.agent;
        const lease=w.collaboration?.leases.find(l=>l.agent.session===a?.session);
        if (!lease || lease.epoch!==binding.epoch || lease.phase!=='running' || digest(lease.agent)!==digest(a) ||
            !a?.session || !a.worker || !a.branch || (memory ? a.role!=='main' || lease.root!==binding.branch :
              req.purpose==='compression' ? !team.config.allowCompaction : a.role !== req.purpose) ||
            !team.roles.some(r => r.purpose === a.role)) return { ok:false, reason:'authorization' };
      } else if (req.agent) return { ok:false, reason:'authorization' };
      if (memory) {
        // A memory packet cannot expose a new family or open a successor.
        // Pause/resume may update a handoff ID, but never the Solver identity.
        const a=req.agent;
        const started=this.#db.prepare(`SELECT 1 FROM rt_attempts WHERE job=? AND json_extract(data,'$.branch')=?
          AND json_extract(data,'$.purpose')='main' AND json_extract(data,'$.stage')='settled'
          AND json_extract(data,'$.delivered')=1 AND json_extract(data,'$.agent.session') IS ?
          AND json_extract(data,'$.agent.branch') IS ? AND json_extract(data,'$.agent.worker') IS ? LIMIT 1`)
          .get(binding.job,binding.branch,a?.session??null,a?.branch??null,a?.worker??null);
        const allows=(purpose:Purpose)=>planOutbound(req.manifest.map(i=>({...i,required:true})),
          w.grants.find(g=>g.purpose===purpose),w.plan.recipient,purpose,w.at).ok;
        if (!started || !allows('main') || req.purpose==='organize' && !allows('compression'))
          return {ok:false,reason:'authorization'};
      }
      const grant = w.grants.find(g => g.purpose === req.purpose);
      if (!grant || !req.manifest.some(item => item.category !== 'metadata') ||
          !planOutbound(req.manifest.map(item => ({ ...item, required: true })), grant,
            w.plan.recipient, req.purpose, w.at).ok) return { ok: false, reason: 'authorization' };
    }
    return { ok: true };
  }
  active(binding: Binding, req?: Request) {
    const w = this.state(binding.job);
    w.at = integer(this.#now(), w.at);
    return this.#gate(w, binding, req);
  }
  revoke(job: string, purpose: Purpose, version?: string) {
    this.#change(job, w => {
      w.grants = w.grants.flatMap(g => g.purpose !== purpose ? [g] : version === undefined ? [] :
        [{ ...g, versions: g.versions.filter(v => v !== version) }]);
      this.#log(w, 'revoked', { purpose, version });
    });
  }

  balance(job: string) {
    const { plan } = this.state(job);
    const result = { micros: {} as Record<string, number>, tokens: {} as Record<string, number> };
    for (const key of keys) {
      const totals = { settled: Infinity, reconciled: Infinity, available: Infinity };
      for (const level of levels) {
        const cap = plan.limits[level][key];
        if (cap === undefined) continue;
        const column = level === 'global' ? 'global_id' : level;
        let used = 0n, pendingAmount = 0n, reserved = 0n;
        for (const row of this.#db.prepare('SELECT data FROM rt_attempts WHERE ' + column + '=?').iterate(plan[level])) {
          const r = decode<Attempt>(row.data);
          if (r.actual) used += BigInt(r.actual[key]);
          else if (r.stage === 'pending_reconciliation') {
            const known = BigInt(r.provisional?.minimum[key] ?? 0);
            used += known;
            pendingAmount += BigInt(r.provisional?.maximum[key] ?? r.upper[key]) - known;
          }
          else if (held(r)) reserved += BigInt(r.upper[key]);
        }
        const left = BigInt(cap) - used;
        totals.settled = Math.min(totals.settled, Number(left));
        totals.reconciled = Math.min(totals.reconciled, Number(left - pendingAmount));
        totals.available = Math.min(totals.available, Number(left - pendingAmount - reserved));
      }
      result[key] = totals;
    }
    return result;
  }

  reserve(binding: Binding, req: Request, waiting?: { id: string; requote: Requote }): Admission {
    const { delivery } = req;
    if (delivery && (req.purpose !== 'main' || delivery.brief !== undefined && !delivery.brief ||
      delivery.inline?.some(s => !s.fieldHash || !s.version || s.start !== 0 || integer(s.end, 1) <= s.start))) {
      throw new Error('Invalid submission manifest');
    }
    req = { ...(req.agent && {agent:structuredClone(req.agent)}),
      ...(req.requiredCompression!==undefined && {requiredCompression:req.requiredCompression}),
      ...(req.protectInput !== undefined && {protectInput:integer(req.protectInput)}),
      action: req.action, purpose: req.purpose, input: req.input, output: req.output, payload: req.payload,
      ...(delivery ? { delivery: {
        ...(delivery.brief && { brief: delivery.brief }),
        ...(delivery.inline && { inline: delivery.inline.map(({ fieldHash, version, start, end }) =>
          ({ fieldHash, version, start, end })) }),
      } } : {}),
      manifest: req.manifest.map(({ category, versions }) => ({ category, versions })) };
    return this.#change<Admission>(binding.job, w => {
      const { plan } = w;
      const attempts = this.attempts(plan.job);
      const prior = attempts.findLast(a => a.action === req.action);
      const mayWaitForAdvice = !!plan.team?.options.waitForAdvice && req.agent?.role===req.purpose &&
        (req.purpose==='management' || req.purpose==='independent' || req.purpose==='planning') &&
        req.protectInput!==undefined;
      const deny = (reason: Denial): Admission => {
        this.#log(w, 'denied', { action: req.action, purpose: req.purpose, reason });
        if (prior?.stage === 'accepted') {
          prior.stage = 'released';
          prior.fault = reason;
          this.#save(w, prior, 'released');
        }
        return { ok: false, reason };
      };
      if (!req.action || !req.payload || (prior && (digest(prior.agent ?? null) !== digest(req.agent ?? null) || prior.payload !== req.payload || prior.purpose !== req.purpose ||
          digest(prior.manifest) !== digest(req.manifest) || prior.input !== req.input || prior.output !== req.output ||
          prior.requiredCompression !== req.requiredCompression || (req.requiredCompression || mayWaitForAdvice || prior.waitedForAdvice) && prior.protectInput !== req.protectInput ||
          digest(prior.delivery?.inline ?? null) !== digest(req.delivery?.inline ?? null) ||
          prior.branch !== binding.branch))) return { ok: false, reason: 'conflict' };
      const gate = this.#gate(w, binding, req);
      if (!gate.ok) return same(w.active, binding) ? deny(gate.reason) : gate;
      if(plan.team?.options.perspective && req.purpose==='independent' &&
          (attempts.some(a=>a.purpose==='independent' && a!==prior) ||
           !attempts.some(a=>a.purpose==='main' && a.stage==='settled' && a.delivered && a.branch===binding.branch)))
        return deny('replay');
      if (!plan.price) return deny('price');
      if (integer(req.output, 1) > plan.limits.maxOutputTokens ||
          integer(req.input) + req.output > plan.limits.contextWindow) return deny('window');
      const continuing = prior?.stage === 'released' && prior.fault === 'interrupted_unsent' &&
        prior.purpose === 'main' && prior.epoch < binding.epoch;
      if (prior && prior.stage !== 'accepted' && !continuing) {
        if (prior.retryAt === undefined || prior.stage !== 'settled' || prior.delivered) return deny('replay');
        if (w.at < prior.retryAt) return { ok: false, reason: 'waiting', id: prior.id };
      }
      let upper: Amount;
      try { upper = upperBound(plan.price, req.input, req.output); } catch { return deny('price'); }
      // One transaction checks concurrent reservations and leaves space for
      // open exploration. No second reservation or charge for the successor.
      // All purposes use the same global account. Read dispatch time and
      // occupancy in the reservation transaction, including across Jobs.
      const interval = plan.limits.minIntervalMs;
      const pace = interval === undefined ? undefined : this.#db.prepare(`
        SELECT max(coalesce(json_extract(data,'$.dispatchBoundAt'),json_extract(data,'$.transportAt'))) AS last,
          max(json_extract(data,'$.stage') IN ('reserved','permitted','sent')) AS busy
        FROM rt_attempts WHERE global_id=?`).get(plan.global);
      let slotBusy = !!pace?.busy;
      if (slotBusy && req.purpose !== 'main' && !req.requiredCompression && !mayWaitForAdvice) return deny('contended');
      if (plan.team) {
        const live = attempts.filter(a => ['reserved','permitted','sent'].includes(a.stage));
        const sameSession = !!req.agent && live.some(r => r.agent?.session === req.agent!.session);
        slotBusy ||= live.length >= plan.team.options.requests || sameSession ||
          req.purpose === 'main' && live.some(r => r.agent?.worker === req.agent!.worker);
        if (req.purpose !== 'main') {
          // Protect a queued Solver from an auxiliary chain. A compression
          // waiting for pacing alone has no priority, and never outranks main.
          const waiting = attempts.filter(a => a.stage === 'accepted' && a.id!==prior?.id &&
            (a.purpose === 'main' || a.waitedForSlot) &&
            a.epoch === binding.epoch && a.branch === binding.branch);
          if (mayWaitForAdvice) {
            // A waiting advisor has no priority over main or necessary compression.
            // Never let another action from the same session line up behind it.
            if (sameSession || attempts.some(a=>a.stage==='accepted' && a.id!==prior?.id &&
                a.agent?.session===req.agent!.session && a.epoch===binding.epoch)) return deny('contended');
            slotBusy ||= waiting.length>0;
          } else if (req.requiredCompression ? sameSession || waiting.length>0 :
              slotBusy || live.length + waiting.length >= plan.team.options.requests) return deny('contended');
        }
      }
      if (req.purpose !== 'main' && (plan.team && req.purpose !== 'review' || req.protectInput!==undefined)) {
        if (w.rounds >= (plan.limits.maxRounds ?? Infinity)) return deny('round_limit');
        // During an overlap the current branch, its history or submission status
        // can change. Protect one entire Solver window without reserving it.
        const cover = mayWaitForAdvice && (slotBusy || prior?.waitedForAdvice)
          ? plan.limits.contextWindow-plan.limits.maxOutputTokens : 0;
        const input = Math.max(cover, plan.team?.prefix ?? 0, req.protectInput ?? plan.team!.first);
        const floor = upperBound(plan.price, input, !plan.team && plan.flexibleOutput ? 1 : plan.limits.maxOutputTokens);
        const balance = this.balance(plan.job);
        if (floor.tokens > plan.limits.contextWindow ||
            keys.some(k => upper[k] > balance[k].available! - floor[k])) return deny('exhausted');
      }
      const existing = this.#db.prepare('SELECT number FROM rt_rounds WHERE job=? AND worker=? AND action=?')
        .get(plan.job, plan.worker, req.action);
      const start = !existing && req.purpose === 'main';
      if (start && w.rounds >= (plan.limits.maxRounds ?? Infinity)) return deny('round_limit');
      const r: Attempt = prior?.stage === 'accepted' ? prior : {
        ...req, job: plan.job, id: randomUUID(), index: continuing ? prior.index : (prior?.index ?? -1) + 1,
        ...(prior ? { previous: prior.id } : {}), epoch: binding.epoch, branch: binding.branch,
        at: w.at, until: plan.solveAt, stage: 'accepted', upper,
        revision: w.grants.find(g => g.purpose === req.purpose)!.revision,
      };
      if (prior !== r) this.#save(w, r, 'authorized');
      const balance = this.balance(plan.job);
      // A competing request may have settled during the wait. Reprice only
      // the accepted Solver's output, never against a provisional hold.
      let adjusted: ReturnType<Requote>;
      if (waiting && prior === r && r.id === waiting.id && r.epoch === binding.epoch &&
          plan.flexibleOutput && r.purpose === 'main' && upper.micros > balance.micros.settled!) {
        adjusted = waiting.requote(balance.micros.settled!);
        if (adjusted) {
          if (!Number.isSafeInteger(adjusted.output) || adjusted.output < 1 || adjusted.output >= req.output ||
              !adjusted.payload || adjusted.payload === req.payload) return deny('conflict');
          upper = upperBound(plan.price, req.input, adjusted.output);
        }
      }
      for (const [dimension, reason] of [['settled', 'exhausted'], ['reconciled', 'pending_reconciliation'],
        ['available', 'contended']] as const) {
        if (!(dimension === 'available' && slotBusy) && !keys.some(k => upper[k] > balance[k][dimension]!)) continue;
        if (reason === 'contended' && req.purpose === 'main') {
          if (r !== prior) this.#log(w, 'waiting', { id: r.id });
        } else if (reason === 'contended' && mayWaitForAdvice && slotBusy) {
          if (!r.waitedForAdvice) {
            r.waitedForAdvice=true;
            this.#save(w,r,'waiting');
          }
          return {ok:false,reason,id:r.id,waitForAdvice:true};
        } else if (reason === 'contended' && req.requiredCompression && slotBusy) {
          // The ordinary auxiliary floor and available balance passed above.
          // Persist one unreserved wait, including a race after pacing.
          if (!r.waitedForSlot) {
            r.waitedForSlot=true;
            this.#save(w,r,'waiting');
          }
        } else {
          r.stage = 'released';
          r.fault = reason;
          this.#save(w, r, 'denied');
        }
        return { ok: false, reason, id: r.id };
      }
      if (interval !== undefined && typeof pace?.last === 'number') {
        const waitMs = interval - (w.at - pace.last);
        if (waitMs > 0) {
          if (r !== prior) this.#log(w, 'pacing', { id: r.id, waitMs });
          return { ok: false, reason: 'waiting', id: r.id, waitMs };
        }
      }
      if (start) {
        if (plan.team && r.agent) {
          const worker = r.agent.worker;
          const leases=w.collaboration!.leases;
          leases.find(l=>l.agent.session===r.agent!.session)!.rounds++;
          const n=leases.reduce((n,l)=>n+(l.agent.worker===worker?l.rounds:0),0);
          this.#log(w, 'solver_round', { worker, session:r.agent.session, number:n, action:r.action });
          if (n === 60) { w.reminded=true;this.#log(w, 'round_reminder', { worker }); }
        }
        ++w.rounds;
        w.checkpoint.round = req.action;
        this.#db.prepare('INSERT INTO rt_rounds VALUES(?,?,?,?,0)').run(plan.job, plan.worker, req.action, w.rounds);
        this.#log(w, 'round_start', { round: w.rounds, action: req.action });
        if (!plan.team && w.rounds === 60 && !w.reminded) {
          w.reminded = true;
          this.#log(w, 'round_reminder');
        }
      }
      // Keep the original fingerprint during further contention and pacing.
      if (adjusted) {
        this.#log(w, 'output_adjusted', { id: r.id, from: r.output, to: adjusted.output, previousPayload: r.payload });
        r.output = adjusted.output;
        r.payload = adjusted.payload;
        r.upper = upper;
      }
      r.epoch = binding.epoch;
      r.stage = 'reserved';
      this.#save(w, r, 'reserved');
      return { ok: true, request: r };
    });
  }

  #ineligible(family: NonNullable<Scope['family']>) {
    // Both the permit and final dispatch transaction must see an earlier
    // confirmed exposure. Unknown or later unsent permits never qualify.
    if (family.developmentOf) return !this.#db.prepare(
      "SELECT 1 FROM rt_family WHERE family=? AND plan=? AND state='exposed' LIMIT 1").get(family.id,family.developmentOf);
    if (!family.freshOnly) return false;
    const first = this.#db.prepare("SELECT plan FROM rt_family WHERE family=? AND state<>'unsent' ORDER BY rowid LIMIT 1")
      .get(family.id);
    return !!(first && first.plan !== family.plan ||
      this.#db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='batch_taint'").get() &&
      this.#db.prepare("SELECT 1 FROM batch_taint WHERE family=? AND plan=?").get(family.id, family.plan));
  }
  markSent(binding: Binding, id: string, payload: string): Gate {
    return this.#change<Gate>(binding.job, w => {
      const r = this.#attempt(binding.job, id);
      if (r.epoch !== binding.epoch || r.stage !== 'reserved') return { ok: false, reason: 'replay' };
      const gate = this.#gate(w, binding, r);
      let reason: Denial | undefined = !gate.ok ? gate.reason : r.payload !== payload ? 'conflict' : undefined;
      const family = w.plan.family;
      if (!reason && family && r.purpose === 'main') {
        if (this.#ineligible(family)) reason = 'exposed';
        else this.#db.prepare("INSERT INTO rt_family VALUES(?,?,?,'unknown')").run(family.id, family.plan, id);
      }
      if (reason) {
        r.stage = 'released';
        r.fault = reason;
        this.#save(w, r, 'cancelled_before_send');
        return { ok: false, reason };
      }
      r.stage = 'permitted';
      this.#save(w, r, 'permit');
      return { ok: true };
    });
  }
  // At the local adapter boundary the controller can still prove that no
  // packet left. A later acknowledgement of past delivery has no such right.
  submitted(job: string, id: string, origin?: Binding, awaitingProvider = false): Gate {
    return this.#change<Gate>(job, w => {
      const r = this.#attempt(job, id);
      if (origin) {
        if (r.stage !== 'permitted' || r.epoch !== origin.epoch || r.submitted) return { ok: false, reason: 'replay' };
        const gate = this.#gate(w, origin, r);
        const invalid = r.purpose === 'main' && w.plan.family && this.#ineligible(w.plan.family);
        if (!gate.ok || invalid) {
          r.stage = 'released';
          r.fault = !gate.ok ? gate.reason : 'exposed';
          this.#db.prepare("UPDATE rt_family SET state='unsent' WHERE request=?").run(id);
          this.#save(w, r, 'cancelled_before_dispatch');
          return !gate.ok ? gate : { ok: false, reason: 'exposed' };
        }
      }
      if (r.submitted) return { ok: true };
      if (!pending(r) && r.stage !== 'settled') throw new Error('No permit');
      if (r.stage === 'permitted') r.stage = 'sent';
      if (w.plan.limits.minIntervalMs && !awaitingProvider && origin) r.transportAt=w.at;
      if (awaitingProvider) {
        if (!origin) throw new Error('Missing dispatch binding');
        r.transportAt=w.at;
        this.#save(w, r, 'transport_started');
        return { ok: true };
      }
      if (w.collaboration && r.agent && r.purpose!=='compression' && !isMemoryPurpose(r.purpose)) {
        const runtime=w.collaboration;
        // Confirmation may arrive after a slow response. Count only confirmed
        // starts, but use dispatch time for the admission and handoff metrics.
        const started=r.transportAt??w.at;
        const lease=runtime.leases.find(x=>x.agent.session===r.agent!.session)!;
        lease.starts++;
        runtime.peakInput=Math.max(runtime.peakInput,r.input);
        runtime.admissionWaitMs+=started-r.at;
        const h=runtime.handoffs.find(h=>h.id===r.agent!.handoff);
        if (h && !h.request) {
          if (h.session!==r.agent.session) throw new Error('Different successor');
          h.request=r.id;
          h.started=started;
          this.#log(w,'handoff_started',h);
        }
      }
      r.submitted = true;
      this.#db.prepare("UPDATE rt_family SET state='exposed' WHERE request=?").run(id);
      this.#save(w, r, 'submitted');
      return { ok: true };
    });
  }
  archived(job: string, id: string) {
    this.#change(job, w => {
      const r = this.#attempt(job, id);
      if (!r.delivery || !r.submitted) throw new Error('No confirmed submission');
      if (!r.archived) {
        r.archived = true;
        this.#save(w, r, 'archived');
      }
    });
  }
  confirmVisibility(binding: Binding, id: string, receipt: VisibilityReceipt) {
    return this.#change(binding.job, w => {
      const r = this.#attempt(binding.job, id);
      const brief = r.delivery?.brief;
      if (!brief || !r.submitted || !r.archived || !r.delivered || r.epoch !== binding.epoch ||
          !this.#gate(w, binding, r).ok || receipt.request !== id || receipt.payload !== r.payload ||
          receipt.brief !== brief) return;
      if (!r.visible) {
        r.visible = true;
        this.#save(w, r, 'visibility_confirmed');
      }
      return brief;
    });
  }
  cancelRetry(binding: Binding, id: string) {
    this.#change(binding.job, w => {
      if (!same(w.active, binding) || w.phase !== 'running') return;
      const r = this.#attempt(binding.job, id);
      if (r.retryAt === undefined || r.branch !== binding.branch) return;
      delete r.retryAt;
      this.#save(w, r, 'retry_cancelled');
    });
  }
  cancelWaiting(binding: Binding, id: string) {
    this.#change(binding.job, w => {
      const r = this.#attempt(binding.job, id);
      if (r.epoch !== binding.epoch || r.stage !== 'accepted' || !same(w.active, binding)) return;
      r.stage = 'released';
      this.#save(w, r, 'cancel_wait');
    });
  }
  cancel(job: string, id: string, confirmedUnsent = false) {
    this.#change(job, w => {
      const r = this.#attempt(job, id);
      if (r.stage === 'settled' || r.stage === 'released') return;
      if (confirmedUnsent && (r.submitted || r.stage === 'sent')) throw new Error('Already submitted');
      r.stage = pending(r) && !confirmedUnsent ? 'pending_reconciliation' : 'released';
      if (r.stage === 'released') this.#db.prepare("UPDATE rt_family SET state='unsent' WHERE request=?").run(id);
      this.#save(w, r, 'cancel_request');
    });
  }
  // A cancelled promise may still yield a bill. Only account against the
  // original ledger file, never a newly created or substituted database.
  lateUsage(job: string, id: string, update: UsageUpdate) {
    const reopen = !this.#db.isOpen;
    if (reopen) {
      const file = this.#file;
      if (!file?.identity || fileIdentity(file.path) !== file.identity) return;
      this.#db.open();
    }
    try {
      if (reopen) this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
      this.settle(job, id, update, 'aborted');
    } finally { if (reopen) this.#db.close(); }
  }
  settle(job: string, id: string, update: UsageUpdate | null, fault?: 'busy' | 'unavailable' | 'error' | 'aborted',
    dispatchBoundAt?: number) {
    return this.#change(job, w => {
      const r = this.#attempt(job, id);
      const freeze = () => {
        for (const level of levels) this.#db.prepare('UPDATE rt_accounts SET frozen=1 WHERE level=? AND id=?')
          .run(level, w.plan[level]);
        this.#log(w, 'billing_conflict', { id });
      };
      const fields = { ...r.partial, ...r.usage };
      for (const key of usageFields) {
        const observed = update?.[key];
        if (observed == null) continue;
        if (fields[key] !== undefined && fields[key] !== observed) { freeze(); return r; }
        fields[key] = integer(observed);
      }
      if (r.stage === 'settled') return r;
      if (!pending(r)) throw new Error('Unsent request');
      // Only the local call layer supplies this timestamp. Persist it in the
      // same transaction that frees the slot, never from a provider invoice.
      if (w.plan.limits.minIntervalMs && r.transportAt !== undefined && dispatchBoundAt !== undefined &&
          Number.isSafeInteger(dispatchBoundAt) && dispatchBoundAt >= r.transportAt && dispatchBoundAt <= w.at)
        r.dispatchBoundAt = Math.max(r.dispatchBoundAt ?? 0, dispatchBoundAt);
      if (fault) r.fault = fault;
      if (usageFields.some(key => fields[key] === undefined)) {
        r.stage = 'pending_reconciliation';
        if (Object.keys(fields).length) {
          r.partial = fields;
          r.provisional = provisional(w.plan.price!, fields, r.input, r.output);
          if (keys.some(k => r.provisional!.maximum[k] > r.upper[k]) ||
              (fields.output ?? 0) > r.output || r.provisional.minimum.tokens - (fields.output ?? 0) > r.input) freeze();
        }
        this.#save(w, r, 'usage_unknown');
        return r;
      }
      const usage = fields as Usage;
      delete r.partial;
      delete r.provisional;
      r.usage = usage;
      r.actual = charge(w.plan.price!, usage);
      const over = keys.some(k => r.actual![k] > r.upper[k]) || usage.output > r.output ||
        r.actual.tokens - usage.output > r.input;
      if (over) freeze();
      const retry = w.plan.retry;
      if (!over && fault && (fault === 'busy' || fault === 'unavailable') && retry?.faults.includes(fault) &&
          r.index < retry.max && r.purpose !== 'compression' && r.purpose !== 'organize' && r.purpose !== 'semantic' && w.phase === 'running' &&
          r.epoch === w.active.epoch && r.stage === 'sent' && w.at + retry.waitMs < w.plan.solveAt) {
        r.retryAt = w.at + retry.waitMs;
      }
      r.stage = 'settled';
      this.#save(w, r, 'settled');
      const cap = w.plan.limits.job.micros;
      if (r.purpose === 'review' && !w.reviewReminded && cap !== undefined && cap > 0) {
        const actual = this.attempts(job).filter(a => a.purpose === 'review')
          .reduce((n, a) => n + BigInt(a.actual?.micros ?? 0), 0n);
        if (actual * 100n >= BigInt(cap) * 15n) {
          w.reviewReminded = true;
          this.#log(w, 'review_reminder');
        }
      }
      return r;
    });
  }
  deliver(binding: Binding, id: string, result: string) {
    return this.#change(binding.job, w => {
      const r = this.#attempt(binding.job, id);
      if (r.epoch !== binding.epoch || r.delivered || r.fault || !r.submitted ||
          !['settled', 'pending_reconciliation'].includes(r.stage) || !this.#gate(w, binding, r).ok) return false;
      r.delivered = true;
      w.checkpoint.delivered = result;
      this.#save(w, r, 'delivered');
      return true;
    });
  }

  checkpoint(binding: Binding, workspace: string, snapshot: Checkpoint = {}) {
    this.#change(binding.job, w => {
      if (!this.#gate(w, binding).ok || !workspace || w.workspace !== 'preparing' && w.workspace !== workspace) {
        throw new Error('Invalid workspace checkpoint');
      }
      w.workspace = workspace;
      w.checkpoint = { ...w.checkpoint, ...snapshot };
      this.#log(w, 'checkpoint', { workspace, snapshot: w.checkpoint, rounds: w.rounds, rooms: w.rooms });
    });
  }
  notice(binding: Binding, name: string, details: object) {
    this.#change(binding.job, w => {
      if (same(w.active, binding)) this.#log(w, name, details);
    });
  }
  finishRound(binding: Binding, action: string, result: string, checkpoint: Checkpoint = {}) {
    return this.#change(binding.job, w => {
      if (!same(w.active, binding) || w.phase !== 'running') return false;
      const done = this.#db.prepare('UPDATE rt_rounds SET finished=1 WHERE job=? AND worker=? AND action=? AND finished=0')
        .run(binding.job, binding.worker, action);
      if (!done.changes) return false;
      w.checkpoint = { ...w.checkpoint, ...checkpoint };
      this.#log(w, 'round_end', { action, result, checkpoint: w.checkpoint });
      return true;
    });
  }
  conclude(binding: Binding, cause: StopCause) {
    this.#change(binding.job, w => {
      if (!same(w.active, binding) || w.phase !== 'running' || w.checkpoint.concluded) return;
      w.checkpoint.concluded = cause;
      this.#log(w, 'loop_concluded', { cause });
    });
  }
  // The evaluation transaction already fenced all sends. This CAS grants
  // only finalization and resource accounting to one recovery controller.
  claimCleanup(binding: Binding, command: string) {
    return this.#change(binding.job, w => {
      if (!same(w.active, binding) || !['closed', 'cancelled'].includes(w.phase)) throw new Error('Stale cleanup');
      w.active.epoch++;
      w.ownerPid = process.pid;
      this.#interrupt(w);
      this.#log(w, 'takeover', { command: digest(command), cleanupOnly: true });
      return w.active;
    });
  }
  unfinished(job: string) {
    return this.#db.prepare('SELECT action FROM rt_rounds WHERE job=? AND finished=0 ORDER BY number')
      .all(job).map(row => String(row.action));
  }
  effects(job: string) {
    return this.#db.prepare('SELECT data FROM rt_effects WHERE job=?').all(job).map(r => decode<Effect>(r.data));
  }
  #registeredWork(w:RecordState, proof:string) {
    const resource=this.resources(w.plan.job).find(r=>r.kind==='workspace' && r.state==='held' &&
      r.proof && digest(JSON.parse(r.proof))===proof);
    if (!resource?.proof) throw new Error('Unregistered workspace');
    const ws=JSON.parse(resource.proof) as Workspace;
    if (!ws.workOwner || ws.job!==w.plan.job || resource.handle!==ws.root || resource.id!==ws.id ||
        resource.generation!==ws.generation || inspectWorkspace(ws)!==proof) throw new Error('Invalid workspace');
    return ws;
  }
  // The root fences the whole execution. Each writable resource belongs to
  // just one Solver in that root, including across pause and takeover.
  workProof(binding:Binding,branch:string,worker:string) {
    const w=this.state(binding.job);
    if (!same(binding,w.active) || !w.plan.offlineWork) return;
    if (branch===binding.branch && worker===binding.worker) return w.workspace;
    return w.collaboration?.leases.find(l=>l.root===binding.branch && l.agent.branch===branch &&
      l.agent.role==='main' && l.agent.worker===worker)?.workspace;
  }
  solverWorkspace(binding:Binding,agent:Agent) {
    const proof=this.workProof(binding,agent.branch,agent.worker);
    if (!proof || agent.role!=='main' || !this.active(binding).ok) throw new Error('Unbound workspace');
    const w=this.state(binding.job);
    if (w.plan.team?.options.privateWork) {
      // Recovery selects an existing lease before entering its new epoch.
      // A worker ID alone is shared by the serial branches.
      const leases=w.collaboration!.leases.filter(l=>l.root===binding.branch && l.agent.role==='main');
      const owner=leases.find(l=>l.workspace===proof && l.agent.session===agent.session &&
        l.agent.branch===agent.branch && l.agent.worker===agent.worker);
      if (!owner || owner.phase==='ended' || leases.some(l=>l!==owner && l.epoch===binding.epoch && l.phase==='running'))
        throw new Error('Private workspace unavailable');
    }
    return this.#registeredWork(w,proof);
  }
  #canAct(w:RecordState,a:Agent|undefined,kind:string,work?:WorkBase) {
    const plan=w.plan.team;
    if (!plan) return !a;
    if (!a) return false;
    const lease=w.collaboration?.leases.find(l=>l.agent.session===a.session);
    const grant=w.grants.find(g=>g.purpose===a.role);
    if (!lease || lease.root!==w.active.branch || lease.epoch!==w.active.epoch || lease.phase!=='running' ||
        digest(lease.agent)!==digest(a) || !grant || grant.expires<=w.at ||
        !plan.sources.every(v=>grant.versions.includes(v))) return false;
    if (work && (a.role!=='main' || a.branch!==work.branch || lease.workspace!==work.workspace)) return false;
    if (kind==='inherit_work') return !!(plan.options.inheritWork || plan.options.sharePublished) && !!plan.work && !!work && !work.base;
    if (kind==='publish_file' || kind==='published_files' && plan.options.privateWork) {
      if (!plan.options.sharePublished || a.role!=='main' || Boolean(work)!==(kind==='publish_file')) return false;
    } else if (plan.options.privateWork &&
        Boolean(work)!==(kind==='run_command' || fileTools.some(name=>name===kind))) return false;
    return !!plan.roles.find(r=>r.purpose===a.role)?.tools.includes(kind);
  }
  // Re-check the complete original source grant under the same writer lock
  // as the effect and per-branch head CAS. Counters span all generations.
  workState(binding: Binding, workspace: string) {
    const w = this.state(binding.job);
    const at = integer(this.#now(), w.at);
    const grant = w.grants.find(g => g.purpose === 'main');
    const branch=w.workspace===workspace?binding.branch:w.collaboration?.leases.find(l=>
      l.root===binding.branch && l.agent.role==='main' && l.workspace===workspace)?.agent.branch;
    if (w.plan.team?.options.privateWork && !w.collaboration?.leases.some(l=>l.root===binding.branch &&
        l.epoch===binding.epoch && l.phase==='running' && l.agent.role==='main' &&
        l.workspace===workspace && l.agent.branch===branch)) throw new Error('Inactive private workspace');
    if (!w.plan.offlineWork || !this.active(binding).ok || !workspace || !branch ||
        !mainAuthorized(w, at) || !grant?.categories.includes('output')) throw new Error('Inactive work grant');
    return this.#workHistory({...binding,branch}, workspace, grant);
  }
  #workHistory(binding: Binding, workspace: string, grant: Grant) {
    const history = this.effects(binding.job).flatMap(e => e.state === 'done' && e.work?.commit ?
      [{ ...e.work.commit, base: e.work.base, branch: e.work.branch, workspace: e.work.workspace, action: e.id }] : [])
      .sort((a, b) => a.sequence - b.sequence);
    if (history.some((c, i) => c.sequence !== i + 1 || !Number.isSafeInteger(c.bytes) || c.bytes < 0) ||
        history.length > workLimits.snapshots || history.reduce((n,c) => n + c.bytes, 0) > workLimits.historyBytes)
      throw new Error('Invalid work log');
    const branch = history.filter(c => c.workspace === workspace && c.branch === binding.branch);
    const head: WorkBase = { workspace, branch: binding.branch, base: branch.at(-1)?.hash ?? '' };
    return { head, branch, versions: grant.versions, used: history.reduce((n, c) => n + c.bytes, 0), count: history.length };
  }
  // A publication is an audited pointer to one live version. Never give the
  // reader a suspended branch's workspace, manifest, or historical versions.
  publishable(binding:Binding,a:Agent,args:Record<string,unknown>):PublishedFile {
    const proof=this.workProof(binding,a.branch,a.worker);
    const w=this.state(binding.job);
    if (!proof || typeof args.path!=='string' || typeof args.version!=='string') throw new Error('Invalid file');
    const state=this.workState(binding,proof);
    if (!this.#canAct(w,a,'publish_file',state.head) || !state.head.base ||
        loadWork(this.#registeredWork(w,proof),state).files.get(args.path)?.version!==args.version)
      throw new Error('Unavailable file version');
    return {branch:a.branch,snapshot:state.head.base,path:args.path,version:args.version};
  }
  #shared(binding:Binding,a:Agent) {
    const w=this.state(binding.job);
    w.at=integer(this.#now(),w.at);
    if (!w.plan.team?.options.sharePublished || !this.#gate(w,binding).ok ||
        !this.#canAct(w,a,'published_files') || !this.#verifyWork(w)) throw new Error('No publication grant');
    const grant=w.grants.find(g=>g.purpose==='main')!;
    const published=this.effects(binding.job).filter(e=>e.kind==='publish_file' && e.state==='done' && e.work?.shared);
    return w.collaboration!.leases.flatMap(l=>{
      const {workspace,agent}=l;
      if (!workspace || l.root!==binding.branch || agent.role!=='main') return [];
      const records=published.filter(e=>e.work!.workspace===workspace && e.agent?.session===agent.session);
      if (!records.length) return [];
      const ws=this.#registeredWork(w,workspace);
      const state=this.#workHistory({...binding,branch:agent.branch},workspace,grant);
      const {files}=loadWork(ws,state);
      const current=new Map<string,PublishedFile>();
      for (const e of records) {
        const item=e.work!.shared!;
        if (item.branch===agent.branch && item.snapshot===e.work!.base && files.get(item.path)?.version===item.version)
          current.set(item.version,item);
      }
      return [...current.values()].map(item=>({item,ws,state}));
    });
  }
  readPublished(binding:Binding,a:Agent,args:Record<string,unknown>) {
    const allowed=this.#shared(binding,a).filter(({item})=>
      (args.branch===undefined || args.branch===item.branch) && (args.snapshot===undefined || args.snapshot===item.snapshot));
    if (args.version===undefined) return allowed.map(({item})=>item);
    const match=allowed.find(({item})=>item.branch===args.branch && item.snapshot===args.snapshot && item.version===args.version);
    if (!match) throw new Error('Unpublished version');
    // A prior revision and the writing action may describe private inputs.
    const {action,derivedFrom,copiedFrom,...page}=readPublication(match.ws,match.state,match.item.snapshot,args) as Record<string,unknown>;
    if (page.rejected) throw new Error('Invalid read range');
    return page;
  }
  preparePublished(binding:Binding,a:Agent,source:Inheritance) {
    if (!Array.isArray(source.versions) || source.versions.length!==1 || source.branch===a.branch)
      throw new Error('Expected a single external version');
    const match=this.#shared(binding,a).find(({item})=>item.version===source.versions![0] &&
      item.branch===source.branch && item.snapshot===source.snapshot);
    if (!match) throw new Error('Unpublished version');
    return prepareInheritance(match.ws,match.state,source);
  }
  #verifyWork(w: RecordState) {
    if (!w.plan.offlineWork) return !w.plan.workIndex;
    if (!mainAuthorized(w, w.at)) return false;
    try {
      const grant = w.grants.find(g => g.purpose === 'main')!;
      if (!grant.categories.includes('output')) return false;
      const owners=new Map([[w.workspace,w.active.branch]]);
      for (const l of w.collaboration?.leases??[]) {
        if (l.root!==w.active.branch || l.agent.role!=='main') continue;
        if (!l.workspace || owners.has(l.workspace) && owners.get(l.workspace)!==l.agent.branch) return false;
        owners.set(l.workspace,l.agent.branch);
      }
      // Cross-check the mutable effect rows against their append-only audit.
      // Older full images predate the completion digest and keep their original checks.
      const all = this.effects(w.plan.job);
      const explicit=w.plan.team?.options.sharePublished;
      if (w.plan.team?.options.privateWork && !explicit && all.some(e=>e.kind==='inherit_work' ||
          e.kind==='publish_file' || e.kind==='published_files' || e.work?.shared || e.work?.settlement?.inherited!==undefined)) return false;
      const effects = new Map(all.filter(e => e.work).map(e => [e.id, e]));
      const pending = new Set(effects.keys());
      const started = new Set<string>();
      for (const row of this.#db.prepare(`SELECT name,details FROM rt_audit
          WHERE job=? AND name IN ('effect_started','effect_done') ORDER BY seq`).all(w.plan.job)) {
        const record = decode<{ id: string; work?: WorkBase; resultRef?: string; workHash?: string }>(row.details);
        const e = effects.get(record.id);
        if (!e) {
          if (record.work || record.workHash) return false;
          continue;
        }
        if (row.name === 'effect_started') {
          const { workspace, branch, base } = e.work!;
          if (started.has(e.id) || digest(record) !== digest({ id: e.id, kind: e.kind, hash: e.hash,
            state: 'started', epoch: e.epoch, ...(e.agent && {agent:e.agent}), work: { workspace, branch, base } })) return false;
          started.add(e.id);
        } else if (!started.has(e.id) || !pending.delete(e.id) || e.state !== 'done' ||
            record.resultRef !== e.result || (record.workHash !== undefined || e.work!.settlement || e.work!.shared) &&
            record.workHash !== digest(e.work)) return false;
      }
      if (started.size !== effects.size || [...pending].some(id => effects.get(id)!.state === 'done')) return false;
      for (const [proof,branch] of owners) {
        const loaded=loadWork(this.#registeredWork(w,proof), this.#workHistory({...w.active,branch}, proof, grant));
        if (w.plan.team?.options.privateWork) for (const snapshot of loaded.snapshots) {
          const e=effects.get(snapshot.action)!;
          const origin=e.work!.settlement?.inherited;
          if (explicit && e.kind==='inherit_work') {
            const copy=snapshot.files[0]?.copiedFrom;
            if (snapshot.base || snapshot.files.length!==1 || !copy || !origin || origin.versions.length!==1 ||
                copy.branch!==origin.branch || copy.snapshot!==origin.snapshot || copy.version!==origin.versions[0] ||
                e.hash!==digest(origin)) return false;
          } else if (origin!==undefined || snapshot.files.some(f=>f.copiedFrom!==undefined)) return false;
        }
      }
      return true;
    } catch { return false; }
  }
  verifyWork(binding: Binding, expired?:()=>void) {
    const w = this.state(binding.job);
    w.at = integer(this.#now(), w.at);
    if(!same(binding,w.active))return false;
    if(expired && w.phase==='running' && w.at>=w.plan.solveAt){
      expired();
      return false;
    }
    return this.#verifyWork(w);
  }
  beginEffect(binding: Binding, id: string, kind: string, args: unknown, work?: WorkBase, agent?:Agent) {
    return this.#change(binding.job, w => {
      if (!id || !this.#gate(w, binding).ok || !this.#canAct(w,agent,kind,work)) throw new Error('Inactive effect');
      if(kind==='run_command' && args && typeof args==='object' && 'progress' in args){
        if(w.plan.team?.options.signalProgress!=='command' || !work || agent?.role!=='main')
          throw new Error('Command progress not authorized');
        readText(args.progress);
      }
      if (w.plan.team?.options.privateWork && (kind==='arrange' || kind==='explore') &&
          args && typeof args==='object' && Object.hasOwn(args,'inherit')) throw new Error('Inheritance disabled');
      const hash = digest(args);
      const prior = this.effects(binding.job).find(a => a.id === id);
      if (prior) {
        if (prior.hash !== hash || prior.kind !== kind || digest(prior.agent??null)!==digest(agent??null)) throw new Error('Effect conflict');
        return prior.state === 'done' ? 'committed' as const : 'unknown' as const;
      }
      if (work && digest(work) !== digest(this.workState(binding, work.workspace).head)) throw new Error('Work conflict');
      if (kind==='inherit_work' && w.plan.team?.options.sharePublished &&
          hash!==digest(this.preparePublished(binding,agent!,args as Inheritance).inherited))
        throw new Error('Invalid published version');
      const effect: Effect = { id, kind, hash, state: 'started', epoch: binding.epoch, ...(agent && {agent}), ...(work && { work }) };
      this.#db.prepare('INSERT INTO rt_effects VALUES(?,?,?)').run(binding.job, id, JSON.stringify(effect));
      this.#log(w, 'effect_started', effect);
      return 'execute' as const;
    });
  }
  computeUsage(job:string) {
    const scope=this.state(job).plan;
    const plan=scope.research?.compute??scope.pythonKits?.compute??scope.team?.options.compute;
    if(plan)return computeSummary(plan,this.effects(job).flatMap(e=>e.compute?[e.compute]:[]));
    return undefined;
  }
  reserveCompute(binding:Binding,id:string,args:Record<string,unknown>) {
    return this.#change(binding.job,w=>{
      const python=w.plan.pythonKits, research=w.plan.research;
      const selected=selectResearch(research,args);
      const use=python && !selected ? selectKits(python,String(args.command),args) : undefined;
      const plan=research && selected ? research.compute : python && use ? kitResources(python,use) :
        research ? kitResources(research,[]) : w.plan.team?.options.compute;
      const entries=this.effects(binding.job);
      const entry=entries.find(e=>e.id===id);
      if(!plan || !entry?.work || entry.kind!=='run_command' || entry.hash!==digest(args) ||
          entry.state!=='started' || entry.epoch!==binding.epoch || entry.compute ||
          !this.#gate(w,binding).ok || !this.#canAct(w,entry.agent,entry.kind,entry.work) ||
          digest(entry.work)!==digest(this.workState(binding,entry.work.workspace).head))
        throw new Error('Inactive compute action');
      const records=entries.flatMap(e=>e.compute?[e.compute]:[]);
      const resource=Object.hasOwn(args,'resources')?args.resources:{};
      const value=entry.compute=allocation(plan,records,resource,w.at);
      this.#db.prepare('UPDATE rt_effects SET data=? WHERE job=? AND id=?').run(JSON.stringify(entry),binding.job,id);
      this.#log(w,'compute_request',{id,...value,...(use && {libraries:use}),...(selected && {packs:selected.packs})});
      // A refusal must quote a valid retry in the selected environment.
      // The overall trial may also allow a higher ceiling for other commands.
      return {record:value,budget:value.stage==='rejected'?computeSummary(plan,[...records,value]):undefined};
    });
  }
  // Only the supervisor's acknowledgement can move a reservation into
  // execution or release one that never reached a child process.
  launchCompute(binding:Binding,id:string,started:boolean) {
    return this.#change(binding.job,w=>{
      const entry=this.effects(binding.job).find(e=>e.id===id);
      if(entry?.epoch!==binding.epoch || entry.compute?.stage!=='held' ||
          entry.compute.startedAt!==undefined || entry.state!=='started')
        throw new Error('No pending launch');
      entry.compute=started?{...entry.compute,startedAt:w.at}:
        {...entry.compute,stage:'cancelled_before_start',finished:w.at};
      this.#db.prepare('UPDATE rt_effects SET data=? WHERE job=? AND id=?').run(JSON.stringify(entry),binding.job,id);
      this.#log(w,started?'compute_started':'compute_cancelled_before_start',{id});
    });
  }
  // A cancellation or an elapsed deadline invalidates publication, but a
  // receipt from that same supervisor must still close out its reservation.
  settleCompute(binding:Binding,id:string,reading:Reading) {
    return this.#change(binding.job,w=>{
      const entry=this.effects(binding.job).find(e=>e.id===id);
      if(entry?.epoch!==binding.epoch || entry.compute?.stage!=='held' || entry.compute.startedAt===undefined || entry.state!=='started')
        throw new Error('No outstanding compute action');
      const value=entry.compute=finish(entry.compute,reading,w.at);
      this.#db.prepare('UPDATE rt_effects SET data=? WHERE job=? AND id=?').run(JSON.stringify(entry),binding.job,id);
      this.#log(w,'compute_settled',{id,...value});
      return value;
    });
  }
  endEffect(binding: Binding, id: string, resultRef: string, change?: WorkChange, settlement?: WorkSettlement, shared?:PublishedFile) {
    return this.#change(binding.job, w => {
      const entry = this.effects(binding.job).find(a => a.id === id);
      if (!entry || entry.epoch !== binding.epoch || !this.#gate(w, binding).ok) return false;
      if (w.plan.team?.options.privateWork && (settlement?.inherited!==undefined || entry.kind==='inherit_work') &&
          (!w.plan.team.options.sharePublished || entry.kind!=='inherit_work' || !change || !settlement?.inherited ||
            entry.hash!==digest(settlement.inherited))) return false;
      if (entry.state === 'done') return entry.result === resultRef;
      if (!this.#canAct(w,entry.agent,entry.kind,entry.work) || (change || settlement) && !entry.work) return false;
      if (entry.compute?.stage==='held' || entry.compute?.stage==='cancelled_before_start' ||
          entry.kind==='run_command' && (w.plan.team?.options.compute || w.plan.pythonKits || w.plan.research) &&
          (!settlement || (settlement.exit!==null)!==(entry.compute?.stage==='settled') ||
            entry.compute?.stage==='settled' && (entry.compute.reading.exit!==settlement.exit ||
              entry.compute.reading.reason!==settlement.reason || settlement.reason==='cancelled'))) return false;
      if (settlement && (settlement.publication === 'committed') !== !!change) return false;
      if (shared && entry.kind!=='publish_file' || entry.kind==='publish_file' && (change || settlement)) return false;
      if (entry.work) {
        const state = this.workState(binding, entry.work.workspace);
        if (digest(entry.work) !== digest(state.head)) return false;
        if (shared) {
          const args={path:shared.path,version:shared.version};
          if (entry.hash!==digest(args) || digest(shared)!==digest(this.publishable(binding,entry.agent!,args))) return false;
          entry.work.shared=shared;
        }
        if (w.plan.team?.options.sharePublished && settlement?.inherited) {
          // Regenerate only the authorized delta under the writer lock. A
          // correct origin label cannot legitimize a different staged file.
          const pinned=this.preparePublished(binding,entry.agent!,settlement.inherited);
          const target=this.#registeredWork(w,state.head.workspace);
          const expected=pinned.copy(target,state.head,id,new AbortController().signal).change;
          if (change?.hash!==expected.hash || change.bytes!==expected.bytes) return false;
        }
        if (settlement) entry.work.settlement = settlement;
        if (change) {
          if (!/^[0-9a-f]{64}$/.test(change.hash) || state.count >= workLimits.snapshots ||
              state.used + integer(change.bytes) > workLimits.historyBytes) return false;
          change.save();
          // An interruption before COMMIT leaves only an unreferenced file.
          if (digest(this.workState(binding, entry.work.workspace).head) !== digest(state.head))
            throw new Error('Work expired');
          entry.work.commit = { hash: change.hash, bytes: change.bytes, sequence: state.count + 1 };
        }
      }
      entry.state = 'done';
      entry.result = resultRef;
      this.#db.prepare('UPDATE rt_effects SET data=? WHERE job=? AND id=?').run(JSON.stringify(entry), binding.job, id);
      w.checkpoint.evidence = resultRef;
      this.#log(w, 'effect_done', { id, resultRef, ...(entry.work && { workHash: digest(entry.work) }) });
      return true;
    });
  }
  resources(job: string) {
    return this.#db.prepare('SELECT data FROM rt_resources WHERE job=?').all(job).map(r => decode<Resource>(r.data));
  }
  resource(job: string, resource: Resource) {
    this.#write(() => {
      const preparing = this.#db.prepare('SELECT started FROM rt_preparing WHERE job=?').get(job);
      const w = preparing ? undefined : this.state(job);
      const at = integer(this.#now(), w?.at ?? Number(preparing!.started));
      if (w) w.at = at;
      else if (resource.kind !== 'workspace') throw new Error('Only workspace preparation is allowed');
      const old = this.resources(job).find(r => r.id === resource.id);
      if (old && (old.kind !== resource.kind || old.handle !== resource.handle)) throw new Error('Resource conflict');
      if (old?.state === 'released') return;
      if (!old && resource.state !== 'planned') throw new Error('Not registered');
      if (w && ['planned', 'held'].includes(resource.state) && !this.#gate(w, w.active).ok) throw new Error('Inactive resource');
      this.#db.prepare('INSERT INTO rt_resources VALUES(?,?,?) ON CONFLICT(job,id) DO UPDATE SET data=excluded.data')
        .run(job, resource.id, JSON.stringify(resource));
      if (w) this.#db.prepare('UPDATE rt_workers SET data=? WHERE job=?').run(JSON.stringify(w), job);
      this.#db.prepare("INSERT INTO rt_audit(job,at,epoch,name,details) VALUES(?,?,?,'resource',?)")
        .run(job, at, w?.active.epoch ?? 0, JSON.stringify(resource));
    });
  }
  #interrupt(w: RecordState) {
    for (const r of this.attempts(w.plan.job)) {
      if (['released', 'settled', 'pending_reconciliation'].includes(r.stage)) continue;
      if (r.stage === 'reserved' && r.purpose === 'main' && (w.phase === 'pausing' || w.phase === 'recovering')) {
        r.fault = 'interrupted_unsent';
      }
      r.stage = pending(r) ? 'pending_reconciliation' : 'released';
      this.#save(w, r, 'interrupted');
    }
  }
  stop(job: string, phase: 'pausing' | 'closed' | 'cancelled', origin?: Binding) {
    this.#change(job, w => {
      if (origin && !same(w.active, origin)) return;
      if (w.phase === 'cancelled' || w.phase === 'closed' || w.phase === phase) return;
      w.phase = phase;
      this.#log(w, phase);
      this.#interrupt(w);
    });
  }
  paused(job: string, stopped: boolean, origin?: Binding) {
    this.#change(job, w => {
      if (origin && !same(w.active, origin)) return;
      if (w.phase !== 'pausing' || !stopped) throw new Error('Pause not confirmed');
      w.phase = 'paused';
      this.#log(w, 'paused', w.checkpoint);
    });
  }
  resume(job: string, expectedEpoch: number, check: Recheck) {
    return this.#change(job, w => {
      if (w.active.epoch !== expectedEpoch) throw new Error('Stale execution');
      const terminal = ['closed', 'cancelled', 'pausing'].includes(w.phase);
      if (!terminal) {
        w.phase = 'recovering';
        w.active.epoch++;
        w.ownerPid = process.pid;
      }
      this.#log(w, 'takeover');
      const unknown = this.effects(job).some(e => e.state === 'started') ||
        this.attempts(job).some(a => pending(a) && !a.delivered || a.stage === 'settled' && !a.delivered && !a.fault);
      this.#interrupt(w);
      const verified = this.#verifyWork(w);
      const result = planResume(w, verified ? check : { ...check, workspace: '', isolated: false },
        w.at, unknown || this.#frozen(w));
      if (result.decision === 'resume') w.phase = 'running';
      this.#log(w, result.decision, { reasons: result.reasons, checkpoint: w.checkpoint });
      return { ...result, binding: w.active };
    });
  }
  cleanRoom(binding: Binding, action: string, origin: 'solver' | 'manual' | 'forced',
    check: Recheck & { unsafe: boolean; handoff: string; input?: number; team?:{by:Agent;revision:number} }) {
    return this.#change(binding.job, w => {
      const prior = this.effects(binding.job).find(e => e.id === action);
      if (prior) {
        if (prior.kind !== 'clean_room' || prior.hash !== digest([origin, check])) throw new Error('Conflicting request');
        return { accepted: false, reason: 'replay', cause:'interrupted' } as const;
      }
      const available = this.balance(binding.job);
      const minimum = w.plan.price && upperBound(w.plan.price, integer(check.input ?? 0),
        w.plan.flexibleOutput ? 1 : w.plan.limits.maxOutputTokens);
      const team=check.team;
      const runtime=w.collaboration;
      const applicant=runtime?.leases.find(l=>l.root===binding.branch && l.agent.session===team?.by.session);
      const teamReady=!runtime ? !team : !!team && Number.isSafeInteger(team.revision) && team.revision>0 &&
        runtime.leases.filter(l=>l.agent.role==='main').length<(w.plan.team!.options.maxBranches??Infinity) &&
        !!applicant && applicant.agent.role==='main' && digest(applicant.agent)===digest(team.by) &&
        !runtime.leases.some(l=>l.root===binding.branch && l.phase==='running') &&
        !this.effects(binding.job).some(e=>e.state==='started') &&
        (origin!=='solver' || this.effects(binding.job).some(e=>e.kind==='request_clean_room' &&
          e.epoch===binding.epoch && e.agent?.session===team.by.session && e.state==='done' && action==='switch/'+e.id)) &&
        !!check.input && check.input>=w.plan.team!.prefix &&
        !runtime.leases.some(l=>l.workspace===check.workspace) && this.#verifyWork(w);
      const eligible = teamReady && action && mainAuthorized(w, w.at) && this.#gate(w, binding).ok && check.authorized && check.isolated && check.stopped &&
        check.identity === w.plan.identity && check.workspace && w.workspace !== check.workspace && check.handoff &&
        (origin !== 'forced' || check.unsafe) && w.rooms < w.plan.limits.cleanRoomRetries &&
        w.rounds < (w.plan.limits.maxRounds ?? Infinity) && minimum && minimum.tokens <= w.plan.limits.contextWindow &&
        keys.every(k => available[k].available! >= minimum[k]);
      if (!eligible) {
        if (origin === 'forced' && check.unsafe && same(w.active, binding) && w.phase === 'running') {
          w.phase = 'closed';
          this.#interrupt(w);
        }
        // The old handle has already been retired. A refusal here is a
        // termination cause, distinct from a declined, in-loop application.
        const cause:Exclude<StopCause,'completed'>=origin==='forced'?'safety_stop':
          !check.authorized || !mainAuthorized(w,w.at)?'permission_error':
          !check.isolated || !teamReady || !check.workspace || check.workspace===w.workspace ||
            check.identity!==w.plan.identity || !check.handoff?'safety_stop':
          w.rounds>=(w.plan.limits.maxRounds??Infinity)?'round_limit':
          !minimum?'metering_error':minimum.tokens>w.plan.limits.contextWindow?'window_exhausted':
          keys.some(k=>available[k].settled!<minimum[k])?'budget_exhausted':
          keys.some(k=>available[k].reconciled!<minimum[k])?'metering_error':'interrupted';
        this.#log(w, 'clean_room_denied', { origin,cause });
        return { accepted: false, reason: 'unavailable',cause } as const;
      }
      const effect: Effect = { id: action, hash: digest([origin, check]), epoch: binding.epoch,
        state: 'done', result: check.handoff, kind: 'clean_room' };
      this.#db.prepare('INSERT INTO rt_effects VALUES(?,?,?)').run(binding.job, action, JSON.stringify(effect));
      this.#interrupt(w);
      if (runtime && team) {
        runtime.clean=structuredClone(team);
        for (const l of runtime.leases) if (l.root===binding.branch && l.agent.role!=='management') l.phase='ended';
      }
      w.rooms++;
      w.parent = binding.branch;
      w.workspace = check.workspace;
      w.active = { ...binding, epoch: binding.epoch + 1, branch: randomUUID() };
      w.checkpoint = { evidence: check.handoff };
      this.#log(w, 'clean_room', { origin, action, previous: binding, rooms: w.rooms, intervention: origin === 'manual',
        ...(team && {team,handoff:check.handoff,workspace:check.workspace,discarded:w.parent,
          remaining:w.plan.limits.cleanRoomRetries-w.rooms}) });
      return { accepted: true, binding: w.active } as const;
    });
  }
}
