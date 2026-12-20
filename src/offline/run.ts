import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { validateOfflineScope, type BatchTrial } from '../batch/index.js';
import { Evaluation } from '../evaluation.js';
import { inlineRange, retention } from '../evidence/materials.js';
import { SolverMemory } from '../evidence/session.js';
import { EvidenceStore } from '../evidence/store.js';
import { identify, requireSameVersion } from '../identity.js';
import type { Binding as Execution, Quality, StopCause } from '../judging.js';
import { prepareTask, type PublicTask } from '../material.js';
import { jobCostMicros, parseOptions, requestsFor, resolveOptions, toolsFor, type RuntimeOptions } from '../preview.js';
import { completionCheck, isolatedRequest, questionVersion } from '../runtime/auxiliary.js';
import { LocalTrace, tracePath, tracePolicy } from '../runtime/trace.js';
import { Calls, OFFLINE_MODEL, Refusal, type Probe, type Supplier } from '../runtime/calls.js';
import { Ledger, type Binding, type Scope } from '../runtime/ledger.js';
import { previewTeam, type TeamOptions } from '../team/plan.js';
import { executeTeam, teamCanRebuild, type BranchOutcome } from '../team/runtime.js';
import { executeBranch, type BranchParams, type Continuation } from '../runtime/loop.js';
import { initialInputSize } from '../runtime/initial.js';
import { PauseGate, previousExecution, reconcileArchive, resumeWorker } from '../runtime/recovery.js';
import { composeFirstTurn, digest, purposes, roleFor, type Purpose } from '../runtime/policy.js';
import { References, type ReferenceSnapshot } from '../runtime/reference.js';
import { inspectWorkspace, prepareWorkspace, releaseRegistered, type Workspace } from '../runtime/workspace.js';
import { fixture, note, type Scenario } from './fixtures.js';
import { meetingJudge } from './judge.js';
import { dataScope, effectiveLimits, features, price, retentionAfterJudgeMs } from './contract.js';

export { checks, scenarios, type Scenario } from './fixtures.js';
export const evidencePath = (filename: string) => join(dirname(filename), 'evidence.sqlite');
export const AUDITOR = 'offline-auditor';
type FixtureJudge = Omit<ReturnType<typeof meetingJudge>,'review'> & {
  review?:import('../evaluation.js').JudgeReview;
  nextDeliveryAt?:(after:number)=>number|undefined;
};
export type Ready = { calls: Calls; control: PauseGate; memory: SolverMemory; trialId: string; evaluation: Evaluation; workspace: Workspace };
export type NoteOptions = {
  team?:TeamOptions|false;
  config?: RuntimeOptions; batch?: BatchTrial; task?: PublicTask; supplier?: Supplier; probe?: Probe;
  now?: () => number;
  // The trusted test supervisor may retain the same independent mock judge
  // across a worker restart. Its private key never enters a checkpoint.
  mockJudge?: FixtureJudge;
  recovery?: { trialId: string; epoch: number; commandId: string };
  references?: { snapshot: ReferenceSnapshot; approvedHash: string };
  questions?: readonly { operator: string; action: string; question: string }[];
  denied?: Purpose[]; onReady?: (instance: Ready) => void | Promise<void>;
  onPaused?: (instance: Ready) => void | Promise<void>;
  onBoundary?: (instance: Ready) => void | Promise<void>;
  onBind?: (instance: Ready) => void | Promise<void>;
  observe?: (instance: Ready) => void; bwrap?: string;
  retry?: Scope['retry']; signal?: AbortSignal;
};
const execution = (binding: Binding): Execution => ({
  runId: randomUUID(), sessionId: binding.branch, agentSessionId: binding.worker,
});

// Only the in-process synthetic fixture can use this plan. It cannot configure
// a URL, credential, shell, remote workspace or external judge.
export async function runNote(filename: string, scenario: Scenario, options: NoteOptions = {}) {
  const { batch } = options;
  if (batch && !batch.contract) throw new Error('Frozen runtime contract required');
  const requested = batch ? parseOptions(options.config ?? {}) : options.config ?? {};
  if (batch?.contract) {
    for (const key of ['memoryAgent', 'intentView','organize','semantic'] as const) {
      if (requested[key] !== undefined && requested[key] !== batch.contract.config[key]) {
        throw new Error('Frozen memory configuration drift');
      }
    }
  }
  const config = resolveOptions(requested, batch?.settings ?? {});
  const team=options.team?previewTeam(options.team,requested,prepareTask(options.task??note).task):undefined;
  if (team && (batch || options.retry || options.questions || options.references ||
      options.denied?.includes('main') || team.options.solvers>1 && options.onBoundary))
    throw new Error('Unsupported collaboration entry');
  const tools = team?[...new Set(team.roles.flatMap(r=>r.tools))]:toolsFor(config);
  const identity = await identify(tools);
  const input = options.task ?? note;
  if (input.source !== 'synthetic') throw new Error('Synthetic fixtures only');
  const judge:FixtureJudge = options.mockJudge ?? meetingJudge();
  if (judge.identity.id !== 'mock-notes' || judge.identity.version !== '1') throw new Error('Not the offline judge');
  // These fixtures advance a synthetic clock. End within wall time so an
  // immediate read-only audit never encounters a future observation.
  const clock = options.now ?? Date.now;
  const offset = scenario === 'timeout' || scenario === 'solve-deadline'
    ? Math.min(clock(), (config.maxDurationSec + config.judgeWaitSec) * 1000) : 0;
  let time = clock() - offset;
  const now = () => Math.max(time, clock() - offset);
  using handles = new DisposableStack();
  const store = new Evaluation(filename, { now });
  handles.defer(() => store.close());
  const book = new Ledger(filename, now);
  handles.defer(() => book.close());
  const evidence = new EvidenceStore(evidencePath(filename), { now });
  handles.defer(() => evidence.close());
  const recovery = options.recovery;
  if (recovery && (!recovery.commandId.trim() || !options.mockJudge)) throw new Error('Missing recovery authority');
  const preparing = recovery?.epoch === 0;
  const previous = recovery && !preparing
    ? previousExecution(book, store.worker(recovery.trialId).jobId, recovery.epoch, dirname(filename)) : undefined;
  // A prior default may be absent from the explicit settings. Preserve the
  // frozen schema without changing the recorded fields or overriding a caller.
  // All identity and authorization checks below still apply.
  const frozenIntent = batch?.contract?.config.intentView ?? previous?.state.plan.features?.intentView;
  if (frozenIntent !== undefined && !config.explicit.includes('intentView')) config.intentView = frozenIntent;
  const { trialId, task, family } = recovery ? {
    trialId: recovery.trialId, task: prepareTask(input).task, family: previous?.state.plan.family,
  } : store.enroll(input, {
    identity, tools, judge: judge.identity, model: OFFLINE_MODEL, ...(batch ? { batch } : {}),
    ...(config.maxSubmissions !== undefined && {maxSubmissions:config.maxSubmissions}),
    timing: { maxDurationSec: config.maxDurationSec, judgeWaitSec: config.judgeWaitSec,
      ...(config.totalSec === undefined ? {} : { totalSec: config.totalSec }) },
  });
  const authority = digest([trialId, judge.identity, scenario, task, config, identity, batch?.conditions]);
  if (!recovery) store.start(trialId, authority);
  const { jobId: job, workerId } = store.worker(trialId);
  if (preparing) book.claimPreparation(job, authority, recovery.commandId);
  const createWorkspace = () => prepareWorkspace(book, job, dirname(filename), task.materials.map(m => m.text),undefined,!!team?.work);
  let trace:LocalTrace|undefined;
  function openTrace() {
    // Never create a second archive for a blind evaluation, external
    // reference grant or private operator conversation.
    if (batch?.blind || config.references || config.questions || options.questions?.length || filename===':memory:') return;
    trace=handles.use(new LocalTrace(dirname(filename),trialId,'',!!recovery));
    trace.write(recovery?'resume':'start',{jobId:job,model:OFFLINE_MODEL,policy:tracePolicy,config,...(team && {team}),
      simulated:true,task:{id:task.id,source:task.source,prompt:task.prompt,materials:task.materials}});
    evidence.recordChanges(trace);
  }
  if (!recovery || (preparing && existsSync(tracePath(dirname(filename),trialId)))) openTrace();
  let initialized = false;
  let failedCleanup = false;
  // A paused handle is barred from reading live files by design. Resume
  // verifies the registered manifests in Ledger, checks isolation here,
  // then validates each branch's evidence again before any actual send.
  const safeForResume=(binding:Binding)=>{
    evidence.purgeExpired(trialId);
    return !evidence.isolationPending(trialId,binding.branch) &&
      !book.state(job).collaboration?.leases.some(l=>l.root===binding.branch && l.agent.role==='main' &&
        evidence.isolationPending(trialId,l.agent.branch));
  };
  const receive = () => {
    if (scenario !== 'timeout') for (const reply of judge.deliver(now())) {
      const decision=store.receive(trialId, reply,judge.review);
      trace?.write('receipt',{...reply.receipt,decision});
    }
    return !store.acceptsRequests(trialId);
  };
  function awaitJudgment() {
    if (store.report(trialId).phase!=='waiting') return;
    const {judgeAt}=store.timing(trialId);
    // The synthetic clock can jump directly to scheduled deliveries. An
    // unscheduled fixture gets a last poll at the final admissible ms.
    while (scenario!=='timeout' && now()<judgeAt-1) {
      const after=now();
      const next=judge.nextDeliveryAt?.(after);
      time=next!==undefined && Number.isSafeInteger(next) && next>after && next<judgeAt ? next : judgeAt-1;
      receive();
      if (store.report(trialId).phase!=='waiting') return;
    }
    time=Math.max(now(),judgeAt);
    store.tick(trialId);
  }
  async function execute() {
    if (preparing) {
      store.stop(trialId, 'interrupted');
      return;
    }
    if (config.conflicts.length) throw new Error('Invalid runtime configuration');
    const references = config.references && options.references
      ? new References(options.references.snapshot, options.references.approvedHash) : undefined;
    if (config.references && !references) throw new Error('Missing reference approval');
    const workspace = previous ? previous.workspace : createWorkspace();
    const workspaceProof = workspace ? inspectWorkspace(workspace) : '';
    if (!previous && (!workspaceProof || !store.ready(trialId))) throw new Error('Preparation unavailable');
    const { solveAt, judgeAt, totalAt } = store.timing(trialId);
    const enabled = requestsFor(config);
    const questionVersions = batch?.blind ? [] :
      (options.questions ?? []).map(q => questionVersion(q.operator, q.action, q.question));
    const versions = [digest(task.prompt), ...task.materials.map(m => digest([m.name, m.text])),
      ...(references ? [options.references!.approvedHash] : [])];
    const authorized:Purpose[]=purposes.filter(p => enabled[p] && !options.denied?.includes(p) &&
      (p !== 'question' || questionVersions.length > 0));
    if (team) for (const {purpose} of team.roles)
      if (purpose!=='main' && !options.denied?.includes(purpose)) authorized.push(purpose);
    const scope: Scope = {
      ...(team && {team}), ...(team?.work && {offlineWork:true,workIndex:true}),
      job, worker: workerId, trial: trialId, batch: batch?.evalRunId ?? trialId, global: batch?.planId ?? job,
      identity: digest([identity, config]), taskHash: digest(task), judgeHash: digest([judge.identity, scenario]), recipient: OFFLINE_MODEL, solveAt, judgeAt, totalAt,
      limits: {
        job: { micros: jobCostMicros(config, batch?.maxMicros),
          ...(config.maxTokens ? { tokens: config.maxTokens } : {}) },
        batch: batch?.sharedMicros == null ? {} : { micros: batch.sharedMicros }, global: {},
        ...effectiveLimits(config),
        cleanRoomRetries: config.cleanRoomRetries, ...(config.maxRounds ? { maxRounds: config.maxRounds } : {}),
      },
      price, features: features(config),
      ...(family && { family }), ...(options.retry ? { retry: options.retry } : {}),
      grants: authorized.map(purpose => {
        const approved = purpose === 'question' ? questionVersions : versions;
        return { purpose, recipient: OFFLINE_MODEL, role: roleFor[purpose], versions: approved, categories: [...dataScope(purpose, config.references)],
          expires: solveAt, revision: digest([trialId, purpose, approved, config, solveAt]) };
      }),
    };
    if (batch) validateOfflineScope(batch, scope);
    let binding: Binding, host: Execution, restored: { history?: Continuation; tools?: string[]; action?: string } | undefined;
    if (previous && recovery) {
      if (digest(scope) !== digest(previous.state.plan)) throw new Error('Recovery conditions changed');
      const before = store.worker(trialId).host;
      // A controller may die after persisting the worker and before binding
      // the first host. No activity can be attributed to an absent host.
      if (!before && (previous.state.rounds || previous.state.rooms || book.effects(job).length ||
          book.attempts(job).length || previous.state.checkpoint.concluded)) throw new Error('Missing host');
      const prior = previous.state.active;
      const archive = (recovered: Binding) => {
        if (workspaceProof && workspaceProof === previous.state.workspace) {
          const reader = { trialId, workerId, branchId: prior.branch, id: 'solver:' + prior.branch };
          reconcileArchive(book, recovered, task, {
            markBrief: (id, status) => evidence.markBrief(trialId, id, status),
            inline: (id, parts, status) => {
              const policy = retention(now(), [{ retainUntil: judgeAt + retentionAfterJudgeMs }]);
              for (const part of parts) {
                const { material, field } = inlineRange(part, id, status, policy);
                evidence.putInline(reader, material, field, policy);
              }
            },
          });
        }
      };
      if (previous.finishing) {
        // A committed loop end, stop or terminal receipt must never lead to
        // another main request, even if normal cleanup was interrupted.
        const { phase, checkpoint } = previous.state;
        if (phase === 'running' && checkpoint.concluded && before) store.finish(trialId, before.runId, checkpoint.concluded);
        else store.stop(trialId, phase === 'cancelled' ? 'cancelled' : 'interrupted');
        const cleanup = book.claimCleanup(prior, recovery.commandId);
        initialized = true;
        openTrace();
        archive(cleanup);
        return;
      }
      if (!workspace) throw new Error('Missing workspace');
      if (previous.state.phase === 'pausing') book.paused(job, true, prior);
      const result = resumeWorker(book, prior, {
        task, workspace, identity: scope.identity, now: now(), stopped: true, reconstruct: true,
        ...(!team && {loadHistory:()=>{
          const body=evidence.solverCheckpoint(book,prior);
          return body===undefined?undefined:JSON.parse(body) as Continuation;
        }}),
        ...(team && {teamCheckpoint:evidence.pendingTeamReset(trialId,previous.state.collaboration?.clean?.revision) ||
          evidence.hasTeamCheckpoint(trialId)}),
        isolated: () => safeForResume(prior),
      });
      initialized = true;
      binding = result.binding;
      book.notice(binding, 'recovery_command', { command: digest(recovery.commandId) });
      if (result.decision === 'resume') openTrace();
      archive(binding);
      if (result.decision !== 'resume') {
        store.stop(trialId, result.reasons.some(r => r === 'workspace' || r === 'isolation') ?
          'safety_stop' : result.reasons.includes('authorization') ? 'permission_error' : 'interrupted');
        throw new Error('Recovery blocked');
      }
      host = execution(binding);
      if (before) store.rebind(trialId, before, host);
      else store.bind(trialId, host);
      restored = { ...(result.history && { history: result.history }), ...(result.tools && { tools: result.tools }), ...(result.action && { action: result.action }) };
    } else {
      // The worker becomes recoverable as soon as open commits, including
      // the gap before its first Pi branch creates the evidence session.
      evidence.registerTrial({ trialId, jobId: job });
      binding = book.open(scope, workspaceProof);
      initialized = true;
      book.checkpoint(binding, workspaceProof);
      host = execution(binding);
      store.bind(trialId, host);
    }
    if (!workspace) throw new Error('Missing workspace');
    const completed = previous ? book.events(job).filter(e => e.name === 'round_end').length : 0;
    const supplier = options.supplier ?? fixture(scenario, completed);
    let activeCalls: Calls | undefined;
    const cancel = () => {
      store.stop(trialId, 'cancelled');
      void activeCalls?.retire();
    };
    const ask: Supplier = packet => {
      if (scenario === 'cancel') cancel();
      if (scenario === 'solve-deadline') {
        time = solveAt;
        store.tick(trialId);
      }
      return supplier(packet);
    };
    type Branch = {
      binding: Binding; host: Execution; workspace: Workspace; parent?: string;
      resumed?: { history?: Continuation; action?: string; tools?: string[] };
    };
    async function branch({ binding: bound, host: current, workspace: ws, parent, resumed }: Branch): Promise<void> {
      const calls = new Calls(book, bound, ask, now, options.probe,trace);
      const control = new PauseGate(calls, now);
      activeCalls = calls;
      const memory = new SolverMemory(evidence, {
        trialId, jobId: job, workerId, branchId: bound.branch, workspace: ws.generation, runId: current.runId,
        ...(team?.work && {work:{book,binding:bound}}),
        ...(parent ? { parent } : {}), now, active: () => book.active(bound).ok && !calls.signal.aborted,
        // The note fixture explicitly authorizes a finite review period after the simulated deadline.
        retainUntil: judgeAt + retentionAfterJudgeMs, deadline: solveAt, simulated: true, memoryAgent: config.memoryAgent, intentView: config.intentView,
        organize: config.organize, semantic: config.semantic,
        call: (purpose, action, value, refs, signal, limit, protectInput) =>
          isolatedRequest(calls, purpose, action, value, refs.length ? refs : versions, signal, [], limit, protectInput),
      });
      const instance = { calls, control, memory, trialId, evaluation: store, workspace: ws };
      const check = calls.require(() => !memory.isolated() && inspectWorkspace(ws) === book.state(job).workspace);
      let next: Branch | undefined;
      try {
        if (resumed && !team) {
          reconcileArchive(book, bound, task, memory);
          if (resumed.tools) {
            const state = book.state(job);
            const outputs = state.checkpoint.tools?.filter(s => s.tool !== 'ctf_submit').map(s => s.action);
            if (!memory.canRebuild(composeFirstTurn(task, state.grants.find(g => g.purpose === 'main'),
                scope.recipient, now()).manifest.map(p => p.version)) ||
                (outputs?.length && !memory.validHistory(outputs, []))) {
              store.stop(trialId, 'safety_stop');
              return;
            }
            book.notice(bound, 'restored_tools', { count: resumed.tools.length });
          }
          if (receive()) return;
        }
        if (!parent && !resumed) await options.onReady?.(instance);
        await options.onBind?.(instance);
        if (!control.requested && !store.acceptsRequests(trialId)) return;
        const params:BranchParams = {
          calls, workspace: ws, memory, config, task, receive,
          ...(config.maxSubmissions !== undefined && {submissionStatus:()=>
            JSON.stringify({submissions:store.submissionBudget(trialId)})}),
          ...(options.onBoundary && { boundary: eligible => control.boundary(eligible, () => options.onBoundary!(instance)) }),
          ...(resumed?.history ? { continuation: resumed.history } : {}),
          ...(resumed?.action ? { unfinished: resumed.action } : {}),
          ...(!team && !references && !options.questions?.length && {stageHistory:(history:Continuation)=>
            evidence.stageSolver(book,bound,JSON.stringify(history),judgeAt+retentionAfterJudgeMs)}),
          ...(resumed?.tools && !resumed.history ? { recoveredTools: resumed.tools, initialBrief: memory.brief('compaction') } : {}),
          ...(parent && !resumed ? { initialBrief: memory.brief('cleanroom') } : {}),
          ...(references ? { references } : {}), ...(options.bwrap ? { bwrap: options.bwrap } : {}),
          submit: (candidate, proof) => {
            const registration = store.submit(trialId, current, { candidate }, true, proof);
            if (registration.status !== 'submitted') return registration.status === 'blocked' && registration.cause ? registration.cause : 'blocked';
            if (!registration.fresh && config.maxSubmissions !== undefined) return 'duplicate';
            if (registration.fresh) {
              trace?.write('submission',{action:proof.action,candidate,submission:registration.submission});
              judge.acceptSubmission(registration.submission, candidate);
            }
            return 'pending';
          },
        };
        const outcome:BranchOutcome = control.requested ? {
          cause: 'interrupted' as const, room: undefined, manualRoom: false, required: [], versions, continuation: resumed?.history,
        } : team ? await executeTeam({...params,memory,plan:team,now,ask,createWorkspace,recovered:!!resumed,
          ...(options.probe && {probe:options.probe}),remaining:()=>store.submissionBudget(trialId)?.remaining??Infinity})
          : await executeBranch(params);
        options.observe?.(instance);
        if (control.requested) {
          const commanded = await control.wait(ws, () => options.onPaused?.(instance), () => {
            receive();
            store.tick(trialId);
          });
          if (commanded && store.acceptsResumeRequest(trialId)) {
            const currentIdentity = await identify(tools);
            const result = resumeWorker(book, bound, {
              ...(team && {teamCheckpoint:evidence.hasTeamCheckpoint(trialId)}),
              task, workspace: ws, stopped: calls.signal.aborted, now: now(),
              identity: digest([currentIdentity, config]),
              isolated: () => safeForResume(bound),
              ...(outcome.continuation ? { history: outcome.continuation } : {}),
            });
            if (result.decision === 'resume') {
              const updated = execution(result.binding);
              store.rebind(trialId, current, updated);
              next = { binding: result.binding, host: updated, workspace: ws, ...(parent && { parent }),
                resumed: { ...(outcome.continuation && { history: outcome.continuation }),
                  ...(result.action && { action: result.action }) } };
            } else {
              store.stop(trialId, result.reasons.includes('authorization') ? 'permission_error' :
                result.reasons.some(r => r === 'workspace' || r === 'isolation') ? 'safety_stop' : 'interrupted');
            }
          } else if (store.report(trialId).phase === 'running') store.stop(trialId, 'interrupted');
        } else {
          const group=outcome.teamRoom;
          const forced = team ? !!group?.forced : memory.isolated() && memory.isolationReasons().length > 0;
          if ((outcome.room || forced) && book.active(bound).ok) {
            // Never use an unsafe branch to generate or approve a handoff.
            const action = !group && forced ? digest([bound, 'isolation']) : outcome.room!;
            const handoff = group ? {id:group.handoff} : forced ? { id: digest([action, 'empty']) } :
              await memory.handoff(action, 'cleanroom', [], calls.signal, outcome.required,
                initialInputSize(config,task,params.submissionStatus?.()));
            await calls.retire();
            requireSameVersion(identity, await identify(tools));
            const state = book.state(job);
            const first = composeFirstTurn(task, state.grants.find(g => g.purpose === 'main'), scope.recipient, now());
            const original = first.manifest.map(p => p.version);
            const authorized = first.ok && inspectWorkspace(ws) === state.workspace && digest(task) === state.plan.taskHash &&
              (group ? !first.omitted.length && teamCanRebuild(calls,memory,group) : forced ? memory.canRebuild(original) : !memory.isolated());
            const replacement = authorized && state.rooms < scope.limits.cleanRoomRetries ? createWorkspace() : undefined;
            const proof = replacement ? inspectWorkspace(replacement) : '';
            const origin = forced ? 'forced' : outcome.manualRoom ? 'manual' : 'solver';
            const switched = book.cleanRoom(bound, 'switch/' + action, origin, {
              workspace: proof, identity: scope.identity, authorized, isolated: !!proof,
              input: team?.first??initialInputSize(config, { ...task, materials: task.materials.filter(m =>
                first.allowed.some(p => p.category === 'attachment' && p.field === m.name)) },params.submissionStatus?.()),
              stopped: calls.signal.aborted, unsafe: forced, handoff: handoff.id,
              ...(group && {team:{by:group.by,revision:group.revision}}),
            });
            trace?.write('clean_room',{action,origin,accepted:switched.accepted,handoff});
            if (switched.accepted && replacement) {
              if(!team)evidence.clearSolver(trialId);
              const updated = execution(switched.binding);
              store.rebind(trialId, current, updated);
              next = { binding: switched.binding, host: updated, workspace: replacement, parent: bound.branch };
            } else {
              outcome.cause=switched.accepted?'safety_stop':switched.cause;
              store.stop(trialId,outcome.cause);
            }
          }
          if (!next) {
            if (book.state(job).rounds > 0 && outcome.cause === 'completed') {
              await completionCheck(calls, config.completionReview, outcome.versions, outcome.cause);
            }
            store.finish(trialId, current.runId, outcome.cause);
          }
        }
      } finally {
        await calls.retire();
        check();
        activeCalls = undefined;
        memory.close();
      }
      // Only an admitted switch or a separately authorized resume can rebind.
      if (next) await branch(next);
    }
    options.signal?.addEventListener('abort', cancel, { once: true });
    try {
      if (options.signal?.aborted) cancel();
      else await branch({ binding, host, workspace, ...(restored && { resumed: restored }),
        ...(previous?.state.parent && { parent: previous.state.parent }) });
    } finally { options.signal?.removeEventListener('abort', cancel); }
  }
  try {
    await execute();
    receive();
    awaitJudgment();
  } catch (error) {
    if (previous && !initialized) throw error;
    const cause: StopCause = error instanceof Refusal && error.reason === 'authorization' ? 'permission_error' : 'environment_error';
    store.stop(trialId, cause);
    try { awaitJudgment(); } catch {
      time=Math.max(now(),store.timing(trialId).judgeAt);
      store.tick(trialId);
    }
    if (initialized) book.notice(book.state(job).active, 'interrupted', { cause });
  } finally {
    if (!previous || initialized) {
      store.cleanup(trialId, 'releasing');
      if (initialized) book.stop(job, 'closed');
      try { failedCleanup = !releaseRegistered(book, job, dirname(filename)); }
      catch { failedCleanup = true; }
      let quality: (Quality & { lastEvent: number }) | undefined;
      try {
        evidence.registerTrial({ trialId, jobId: job });
        evidence.purgeExpired(trialId);
        if(!team)evidence.clearSolver(trialId);
        if (!batch) evidence.grantAccess(trialId, { readerId: AUDITOR, audit: true });
        quality = { ...evidence.quality(trialId, job),
          outstandingResources: book.resources(job).filter(r => r.state !== 'released').length };
      } catch { failedCleanup = true; }
      store.cleanup(trialId, failedCleanup ? 'outstanding' : 'released', quality);
      if (!initialized && !failedCleanup) book.endPreparation(job);
    }
  }
  const report = new Evaluation(filename, { readOnly: true });
  try {
    const result=report.report(trialId);
    if (!result.blind) trace?.write('end',{outcome:result.outcome,reason:result.reason,cleanup:result.cleanup,
      usage:result.usage,receipts:result.receipts,submissions:result.submissions,
      requests:initialized ? book.attempts(job).map(({id,stage,delivered,submitted,usage,actual,upper})=>
        ({id,stage,delivered,submitted,usage,actual,upper})) : []});
    return result;
  } finally { report.close(); }
}
