import { DatabaseSync } from 'node:sqlite';
import type { Evaluation } from '../evaluation.js';
import type { SolverMemory } from '../evidence/session.js';
import { OFFLINE_MODEL, type Calls } from '../runtime/calls.js';
import { checkConflictReview, operatorAnswer, questionRequest, questionVersion } from '../runtime/auxiliary.js';
import { digest, integer } from '../runtime/policy.js';

const operations = ['start', 'pause', 'resume', 'cancel', 'review', 'intervene', 'question'] as const;
export type Operation = typeof operations[number];
export type Operator = {
  id: string; role: 'operator' | 'approver' | 'reader' | 'commander'; targets: readonly string[];
};
export type Command = {
  id: string; target: string; version: string; operation: Operation; parameter: string;
  maxMicros: number;
};
export type Approval = {
  id: string; requester: string; operation: Operation; version: string; parameterHash: string;
  expires: number; maxMicros: number;
} & ({ mode?: 'once'; commandId: string; target: string } |
{ mode: 'scope'; targets: readonly string[]; count: number });
export type LiveState = {
  phase: 'planned' | 'running' | 'waiting' | 'pausing' | 'paused' | 'recovering' | 'finished'; blind: boolean;
  version: string; availableMicros: number; allowed: readonly Operation[];
};
const conflictReview = Symbol('conflict review');
type Dispatcher = {
  inspect: (target: string) => LiveState;
  commanderEnabled?: (target: string) => boolean;
  perform: (command: Readonly<Command>) => Promise<void | 'requested'>;
  canIntervene?: (command: Readonly<Command>) => boolean;
  recordIntervention?: (command: Readonly<Command>) => void;
  calls?: (target: string) => Calls | undefined;
  [conflictReview]?: {
    eligible(command: Command): boolean;
    run(command: Command, authorized: () => boolean): Promise<boolean>;
  };
};

function conflictTarget(command: Command, epoch: number) {
  const { id, rev, epoch: submitted } = JSON.parse(command.parameter);
  if (command.operation !== 'review' || !nonempty(id) || submitted !== epoch ||
      JSON.stringify({ id, rev, epoch }) !== command.parameter) throw new Error('Invalid conflict target');
  return { id, rev: integer(rev, 1) };
}

// Adapter for a running single trial. Only the project can supply the active
// calls binding. No permission to resume, change a plan or send an intervention
// follows from observing the trial or holding a role in the user interface.
export function liveDispatcher({ calls, evaluation, trialId, control, memory }: {
  calls: Calls; evaluation: Evaluation; trialId: string; memory?: SolverMemory;
  control?: {
    pause(id: string): void; resume(id: string): void;
    readonly canRequestRoom?: boolean; requestRoom?(id: string): void;
  };
}): Dispatcher {
  const { binding, book } = calls;
  const checked = (target: string) => {
    const worker = book.state(binding.job);
    if (target !== binding.job || worker.plan.trial !== trialId ||
      evaluation.worker(trialId).jobId !== target) throw new Error('Wrong command target');
    return worker;
  };
  const inspect = (target: string): LiveState => {
    const worker = checked(target);
    const report = evaluation.report(trialId);
    const { phase, blind } = report;
    const current = worker.active.epoch === binding.epoch && worker.active.branch === binding.branch &&
      worker.active.worker === binding.worker;
    const active = current && evaluation.acceptsRequests(trialId) && book.active(binding).ok && !calls.signal.aborted;
    const paused = current && evaluation.acceptsResumeRequest(trialId);
    const allowed: Operation[] = ['cancel'];
    if (active && !blind && worker.grants.some(g => g.purpose === 'question' && g.versions.length)) {
      allowed.push('question');
    }
    const options = memory?.options;
    if (active && !report.blind && report.simulated && report.task.source === 'synthetic' &&
        report.model === OFFLINE_MODEL && worker.plan.recipient === OFFLINE_MODEL && worker.plan.features?.memoryAgent &&
        worker.grants.some(g => g.purpose === 'review' && g.versions.length) &&
        options?.simulated && options.memoryAgent && options.call && options.trialId === trialId &&
        options.jobId === binding.job && options.workerId === binding.worker && options.branchId === binding.branch &&
        options.runId === evaluation.worker(trialId).host?.runId) allowed.push('review');
    if (control && active) allowed.push('pause');
    if (control && paused) allowed.push('resume');
    if (active && !blind && control?.requestRoom && control.canRequestRoom) allowed.push('intervene');
    return {
      version: worker.plan.identity, blind, allowed,
      availableMicros: Math.max(0, book.balance(target).micros.available ?? 0),
      phase: phase === 'waiting' ? 'waiting' :
        worker.phase === 'closed' || worker.phase === 'cancelled' ? 'finished' : worker.phase,
    };
  };
  const canIntervene = (command: Readonly<Command>) =>
    command.operation === 'intervene' && command.target === binding.job && command.maxMicros === 0 &&
    command.parameter === JSON.stringify({ action: 'clean_room', epoch: binding.epoch }) &&
    !!control?.requestRoom && !!control.canRequestRoom;
  return {
    inspect,
    commanderEnabled: target => checked(target).plan.features?.commander === true,
    canIntervene,
    recordIntervention(command) {
      if (!canIntervene(command) || !inspect(command.target).allowed.includes('intervene')) {
        throw new Error('Manual clean room unavailable');
      }
      control!.requestRoom!(command.id);
    },
    calls: target => target === binding.job ? calls : undefined,
    [conflictReview]: {
      eligible(command) {
        if (!memory || !memory.options.active()) return false;
        try {
          const ref = conflictTarget(command, binding.epoch);
          const preview = memory.store.previewConflict(memory.reader, ref);
          if (!preview) return false;
          checkConflictReview(calls, preview, command.maxMicros);
          return true;
        } catch { return false; }
      },
      async run(command, authorized) {
        if (!memory) return false;
        const ref = conflictTarget(command, binding.epoch);
        return memory.reviewConflict(ref, calls.signal, { maxMicros: command.maxMicros, authorized });
      },
    },
    async perform(command) {
      if (command.operation === 'intervene') return 'requested' as const;
      const state = inspect(command.target);
      if (control && (command.operation === 'pause' || command.operation === 'resume') &&
        state.allowed.includes(command.operation) && command.parameter === '' && command.maxMicros === 0) {
        control[command.operation](command.id);
        return 'requested' as const;
      }
      if (command.operation !== 'cancel') throw new Error('Action unavailable');
      evaluation.stop(trialId, 'cancelled');
      await calls.stop('cancelled');
    },
  };
}
type Setup = {
  actors: ReadonlyMap<symbol, Operator>; dispatcher: Dispatcher;
  commander?: 'approval' | 'autonomous'; now?: () => number;
};
type Decision = 'approval_required' | 'denied' | 'accepted' | 'requested' | 'done' | 'unknown';
type Accepted = { decision: Decision; replayed: boolean; answer?: string };
const nonempty = (v: unknown): v is string => typeof v === 'string' && !!v.trim();
const decode = <T>(value: unknown) => JSON.parse(String(value)) as T;

function validate(command: Command) {
  if (!command || ![command.id, command.target, command.version].every(nonempty) ||
    !operations.includes(command.operation) || typeof command.parameter !== 'string' ||
    (command.operation === 'question' && !nonempty(command.parameter)) ||
    Object.keys(command).sort().join(',') !== 'id,maxMicros,operation,parameter,target,version') {
    throw new Error('Malformed command');
  }
  integer(command.maxMicros);
}

export const commandHash = (c: Command) => digest([c.id, c.operation, c.target, c.version, c.parameter, c.maxMicros]);

// The caller holds an opaque actor capability. Clients cannot supply an
// approver identity, mutate a live state, select a provider or pass a handler.
export class Controls {
  readonly #db: DatabaseSync;
  readonly #actors: Map<symbol, Operator>;
  readonly #runtime: Dispatcher;
  readonly #mode: Setup['commander'];
  readonly #now: () => number;
  constructor(filename: string, setup: Setup) {
    this.#actors = new Map([...setup.actors].map(([token, actor]) => [token, structuredClone(actor)]));
    const ids = [...this.#actors.values()].map(actor => actor.id);
    if (new Set(ids).size !== ids.length || !ids.every(nonempty)) throw new Error('Ambiguous operator');
    if (setup.commander !== undefined && !['approval', 'autonomous'].includes(setup.commander)) {
      throw new Error('Invalid Commander mode');
    }
    for (const [token, actor] of this.#actors) {
      if (typeof token !== 'symbol' || !['operator', 'reader', 'approver', 'commander'].includes(actor.role) ||
        !Array.isArray(actor.targets) || !actor.targets.every(nonempty)) throw new Error('Invalid operator');
    }
    this.#mode = setup.commander;
    this.#runtime = setup.dispatcher;
    this.#now = setup.now ?? Date.now;
    this.#db = new DatabaseSync(filename);
    this.#db.exec(`PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS ctrl_grants(id TEXT PRIMARY KEY,approval TEXT NOT NULL,approver TEXT,
        remaining INTEGER,micros INTEGER,revoked INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE IF NOT EXISTS ctrl_commands(id TEXT PRIMARY KEY,actor TEXT,target TEXT,hash TEXT,decision TEXT,grant_id TEXT);
      CREATE TABLE IF NOT EXISTS ctrl_events(seq INTEGER PRIMARY KEY,at INTEGER,actor TEXT,target TEXT,name TEXT,details TEXT);`);
  }
  close() { this.#db.close(); }
  #write<T>(apply: (at: number) => T) {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const previous = this.#db.prepare('SELECT at FROM ctrl_events ORDER BY seq DESC LIMIT 1').get();
      const now = integer(this.#now(), Number(previous?.at ?? 0));
      const result = apply(now);
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }
  #log(at: number, actor: string, target: string, name: string, details: object) {
    this.#db.prepare('INSERT INTO ctrl_events(at,actor,target,name,details) VALUES(?,?,?,?,?)')
      .run(at, actor, target, name, JSON.stringify(details));
  }
  #actor(token: symbol, target?: string) {
    const actor = this.#actors.get(token);
    if (!actor || (target !== undefined && !actor.targets.includes(target)) ||
      (actor.role === 'commander' && (!this.#mode || !target || this.#runtime.commanderEnabled?.(target) === false))) {
      throw new Error('Access denied');
    }
    return actor;
  }
  status(token: symbol, target: string) {
    this.#actor(token, target);
    const { phase, blind } = this.#runtime.inspect(target);
    return { phase, blind };
  }
  requireCommander(token: symbol, target: string) {
    if (this.#actor(token, target).role !== 'commander') throw new Error('Commander access denied');
  }
  history(token: symbol, target: string) {
    this.#actor(token, target);
    if (this.#runtime.inspect(target).blind) throw new Error('Blind plan');
    return this.#db.prepare('SELECT at,actor,name,details FROM ctrl_events WHERE target=? ORDER BY seq').all(target)
      .map(row => ({ at: Number(row.at), actor: String(row.actor), name: String(row.name), details: decode<object>(row.details) }));
  }
  approve(token: symbol, value: Approval) {
    const g = structuredClone(value);
    const targets = g.mode === 'scope' ? g.targets : [g.target];
    const count = g.mode === 'scope' ? integer(g.count, 1) : 1;
    const issuer = this.#actor(token);
    const fields = ['id', 'requester', 'operation', 'version', 'parameterHash', 'expires', 'maxMicros', 'mode',
      ...(g.mode === 'scope' ? ['targets', 'count'] : ['commandId', 'target'])];
    if (issuer.role !== 'approver' || g.requester === issuer.id || !operations.includes(g.operation) ||
      Object.keys(g).some(k => !fields.includes(k)) ||
      ![g.id, g.requester, g.version, g.parameterHash].every(nonempty) ||
      !Array.isArray(targets) || !targets.length || targets.some(target => !nonempty(target) || !issuer.targets.includes(target)) ||
      (g.mode !== 'scope' && (!nonempty(g.commandId) || g.mode !== undefined && g.mode !== 'once')) ||
      !/^[a-f0-9]{64}$/.test(g.parameterHash)) throw new Error('Invalid approval');
    return this.#write(at => {
      const prior = this.#db.prepare('SELECT approval,approver FROM ctrl_grants WHERE id=?').get(g.id);
      if (prior) {
        if (prior.approval !== JSON.stringify(g) || prior.approver !== issuer.id) throw new Error('Approval conflict');
        return false;
      }
      if (integer(g.expires) <= at) throw new Error('Expired approval');
      this.#db.prepare('INSERT INTO ctrl_grants VALUES(?,?,?,?,?,0)').run(g.id, JSON.stringify(g), issuer.id, count, integer(g.maxMicros));
      for (const target of targets) this.#log(at, issuer.id, target, 'approved', {
        id: g.id, requester: g.requester, operation: g.operation, commandId: g.mode === 'scope' ? null : g.commandId,
        mode: g.mode ?? 'once', version: g.version, parameterHash: g.parameterHash, maxMicros: g.maxMicros, count, expires: g.expires,
      });
      return true;
    });
  }
  revoke(token: symbol, id: string) {
    const issuer = this.#actor(token);
    if (issuer.role !== 'approver') throw new Error('Access denied');
    this.#write(at => {
      const owned = this.#db.prepare('SELECT approval FROM ctrl_grants WHERE id=? AND approver=? AND revoked=0').get(id, issuer.id);
      if (!owned) throw new Error('Unknown approval');
      const g = decode<Approval>(owned.approval);
      this.#db.prepare('UPDATE ctrl_grants SET revoked=1 WHERE id=?').run(id);
      for (const target of g.mode === 'scope' ? g.targets : [g.target]) this.#log(at, issuer.id, target, 'revoked', { id });
    });
  }
  #grant(c: Command, actor: Operator, now: number) {
    for (const row of this.#db.prepare('SELECT * FROM ctrl_grants WHERE revoked=0 AND remaining>0 AND micros>=? ORDER BY rowid')
      .iterate(c.maxMicros)) {
      const g = decode<Approval>(row.approval);
      if (g.requester !== actor.id || g.operation !== c.operation || g.version !== c.version ||
        g.parameterHash !== digest(c.parameter) || now >= g.expires) continue;
      if (g.mode === 'scope') {
        if (!g.targets.includes(c.target)) continue;
        if (this.#db.prepare('SELECT 1 FROM ctrl_commands WHERE grant_id=? AND target=?').get(g.id, c.target)) continue;
      } else if (g.commandId !== c.id || g.target !== c.target) continue;
      return g.id;
    }
    return null;
  }
  #admit(actor: Operator, c: Command): Accepted {
    return this.#write(now => {
      const row = this.#db.prepare('SELECT actor,hash,decision FROM ctrl_commands WHERE id=?').get(c.id);
      if (row) {
        if (row.hash !== commandHash(c) || row.actor !== actor.id) throw new Error('Conflicting command');
        if (row.decision !== 'approval_required') return { decision: row.decision as Decision, replayed: true };
      }
      const live = this.#runtime.inspect(c.target);
      const humanCancel = actor.role === 'operator' && c.operation === 'cancel';
      const grant = humanCancel ? null : this.#grant(c, actor, now);
      let decision: Decision = 'accepted';
      if (humanCancel && (c.maxMicros !== 0 || c.parameter !== '')) decision = 'denied';
      else if (!humanCancel && (live.version !== c.version || !live.allowed.includes(c.operation) ||
        (['pause', 'resume'].includes(c.operation) && (c.maxMicros !== 0 || c.parameter !== '')) ||
        c.maxMicros > live.availableMicros || live.phase === 'finished' ||
        (c.operation === 'review' && (live.blind || live.phase !== 'running' ||
          this.#runtime[conflictReview]?.eligible(c) === false)) ||
        (c.operation === 'question' && (live.blind || live.phase !== 'running' ||
          actor.role !== 'operator' || !this.#canAsk(actor, c))) ||
        (c.operation === 'intervene' && (actor.role !== 'operator' || live.phase !== 'running' ||
          !this.#runtime.recordIntervention || this.#runtime.canIntervene?.(c) === false)) ||
        (live.blind && ['question', 'intervene'].includes(c.operation)))) decision = 'denied';
      else if (!humanCancel && !grant) decision = actor.role === 'commander' && this.#mode === 'autonomous'
        ? 'denied' : 'approval_required';
      if (decision === 'accepted' && grant) this.#db.prepare(
        'UPDATE ctrl_grants SET remaining=remaining-1,micros=micros-? WHERE id=?').run(c.maxMicros, grant);
      this.#db.prepare(`INSERT INTO ctrl_commands VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
        decision=excluded.decision,grant_id=excluded.grant_id`).run(c.id, actor.id, c.target, commandHash(c), decision,
        decision === 'accepted' ? grant : null);
      if (!row || row.decision !== decision) this.#log(now, actor.id, c.target, decision, {
        id: c.id, operation: c.operation, parameterHash: digest(c.parameter), version: c.version, maxMicros: c.maxMicros, grant,
      });
      return { decision, replayed: !!row && row.decision === decision };
    });
  }
  #canAsk(actor: Operator, c: Command) {
    const calls = this.#runtime.calls?.(c.target);
    if (!calls || calls.binding.job !== c.target || calls.signal.aborted || !calls.book.active(calls.binding).ok) return false;
    const version = questionVersion(actor.id, c.id, c.parameter);
    if (!calls.book.state(c.target).grants.some(g => g.purpose === 'question' && g.versions.includes(version))) return false;
    try {
      questionRequest(calls, {
        operator: actor.id, action: c.id, question: c.parameter,
        status: 'running', maxMicros: c.maxMicros
      });
      return true;
    } catch { return false; }
  }
  // A consumed grant remains bound to exactly one accepted command. Its
  // remaining allowance is for future commands and is never debited again.
  #stillApproved(actor: Operator, c: Command) {
    const row = this.#db.prepare(`SELECT g.approval FROM ctrl_commands c JOIN ctrl_grants g ON c.grant_id=g.id
      WHERE c.id=? AND c.actor=? AND c.hash=? AND c.decision='accepted' AND g.revoked=0`)
      .get(c.id, actor.id, commandHash(c));
    if (!row || integer(this.#now()) >= decode<Approval>(row.approval).expires) return false;
    const live = this.#runtime.inspect(c.target);
    return !live.blind && live.phase === 'running' && live.version === c.version && live.allowed.includes(c.operation);
  }
  async #ask(actor: Operator, command: Command) {
    const { target, parameter, id, maxMicros } = command;
    const calls = this.#runtime.calls?.(target);
    const live = this.#runtime.inspect(target);
    if (!calls || calls.binding.job !== target || live.phase !== 'running' || live.version !== command.version ||
      !live.allowed.includes('question')) throw new Error('Question unavailable');
    return operatorAnswer(calls, {
      operator: actor.id, action: id, question: parameter, authorized: true,
      blind: live.blind, status: live.phase, maxMicros, stillApproved: () => this.#stillApproved(actor, command),
    });
  }
  async execute(token: symbol, value: Command): Promise<Accepted> {
    const command = Object.freeze(structuredClone(value));
    validate(command);
    const actor = this.#actor(token, command.target);
    if (actor.role !== 'operator' && actor.role !== 'commander') throw new Error('Access denied');
    const acceptance = this.#admit(actor, command);
    if (acceptance.replayed || acceptance.decision !== 'accepted') return acceptance;
    // Intent is durable before the first external effect. On an ambiguous
    // failure nothing here can replay a provider request or start another job.
    let decision: Decision = 'done';
    let answer: string | undefined;
    try {
      if (command.operation === 'question') answer = await this.#ask(actor, command);
      else if (command.operation === 'review' && this.#runtime[conflictReview]) {
        const reviewed = await this.#runtime[conflictReview].run(command, () => this.#stillApproved(actor, command));
        if (!reviewed) decision = 'unknown';
      }
      else {
        if (command.operation === 'intervene') this.#runtime.recordIntervention!(command);
        if (await this.#runtime.perform(command) === 'requested') decision = 'requested';
      }
    } catch { decision = 'unknown'; }
    this.#write(now => {
      this.#db.prepare('UPDATE ctrl_commands SET decision=? WHERE id=?').run(decision, command.id);
      this.#log(now, actor.id, command.target, decision, { id: command.id });
    });
    return { decision, replayed: false, ...(answer === undefined ? {} : { answer }) };
  }
}
