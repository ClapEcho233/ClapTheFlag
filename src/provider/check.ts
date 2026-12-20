import { beginCommand, commandStatus } from './command.js';
import { closeDeadlineTrace, deadlineProof } from './deadline.js';
import { Measurement } from '../experiment/measure.js';
import { authorizeBench, benchStopped, type BenchSlot } from '../experiment/bench.js';
import { authorizeExperiment, experimentRoot, stopped, type AuthorizedSlot } from '../experiment/plan.js';
import { SolverDiagnostics } from './diagnostics.js';
import { progress, type Verdict } from './study.js';
import { randomUUID } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync } from 'node:fs';
import { join } from 'node:path';
import { Evaluation } from '../evaluation.js';
import { SolverMemory } from '../evidence/session.js';
import { EvidenceStore } from '../evidence/store.js';
import { identify, requireSameVersion } from '../identity.js';
import { Calls } from '../runtime/calls.js';
import { Ledger, type Attempt, type Binding, type Scope } from '../runtime/ledger.js';
import { executeTeam, teamCanRebuild, type BranchOutcome } from '../team/runtime.js';
import { executeBranch, type BranchParams } from '../runtime/loop.js';
import { LocalTrace, tracePolicy } from '../runtime/trace.js';
import type { CandidateEvent } from '../runtime/drafts.js';
import { categories, charge, composeFirstTurn, digest, firstTurnParts, roleFor, upperBound, outputStatus, type Purpose } from '../runtime/policy.js';
import { inspectWorkspace, prepareWorkspace, releaseRegistered } from '../runtime/workspace.js';
import { workLimits } from '../runtime/work-policy.js';
import { diagnosticAdapter, type Observation } from './adapter.js';
import { isolatedRequest } from '../runtime/auxiliary.js';
import { features } from '../offline/contract.js';
import { bindSelection, maintainRetention, verifyPolicy } from './freeze.js';
import { localJudge } from './judge.js';
import { authorizePersonal, pairMicros, type PersonalCase } from './personal.js';
import { recoverFixture } from './personal-recovery.js';
import { authorizeTrio, publicRoot, trioDir, trioMicros, type TrioCase } from './trio.js';
import { authorizeRelay, relayCap, type Lab, type RelayCase } from './relay.js';
import { authorizeBlack, blackDir, blackCap, type BlackLab, type BlackCase } from './blackbox.js';
import { authorizeStatusPair, pairDir, type PairCase, type Comparison } from './status-pair.js';
import type { Exercise } from './synthetic-fixtures.js';
import { freeze, policySpec, profile, installedTools, lockedPractice, practiceEnvironment, type Practice, type Route } from './plan.js';
import {verifyResearch} from '../runtime/research.js';
import {verifyKits} from '../runtime/python-kits.js';

// A queued auxiliary may yield its slot before the transport is invoked.
// Keep its release in billing and the trace, but it cannot have a response.
function confirmedDeliveries(attempts: Attempt[], observations: Observation[]) {
  const sent = attempts.filter(a => !(a.stage === 'released' && a.purpose !== 'main' &&
    a.transportAt === undefined && !a.submitted && !a.actual && !a.usage && !a.delivered));
  return sent.length > 0 && sent.length === observations.length &&
    sent.every(a => a.stage === 'settled' && a.delivered && (!a.delivery || a.archived)) &&
    observations.every(o => !o.fault);
}

// A shared practice database sits outside the per-command private directory.
// Create it owner-only before SQLite opens it, and reject unsafe replacements.
function prepareDatabase(path: string) {
  const fd = openSync(path, constants.O_RDWR | constants.O_CREAT | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
  try {
    const file = fstatSync(fd);
    if (!file.isFile() || file.nlink !== 1 || (file.mode & 0o077) ||
        file.uid !== process.getuid?.() || lstatSync(path).ino !== file.ino) {
      throw new Error('Unsafe practice database');
    }
  } finally { closeSync(fd); }
}

export async function runCheck(root: string, route: Route, approval: string, key: string, signal: AbortSignal,
  practice?: Practice) {
  return executeCheck(root, route, approval, key, signal, undefined, practice);
}

// Simulated integrations never take an operator secret or pass a provider
// URL to a mock as the destination of an actual credentialled fetch.
export async function simulateCheck(root: string, route: Route, approval: string, signal: AbortSignal,
  mock: typeof fetch, practice?: Practice) {
  if (!mock || mock === globalThis.fetch) throw new Error('A mock is required');
  return executeCheck(root, route, approval, 'synthetic-auth-sentinel', signal, mock, practice);
}

export async function runPersonal(id: string, kind: Exercise, key: string, signal: AbortSignal) {
  const c = await authorizePersonal(id, kind);
  return executeCheck(c.root, 'sol', c.preview.approval, key, signal, undefined, undefined, c);
}

export async function simulatePersonal(root: string, id: string, kind: Exercise, signal: AbortSignal, mock: typeof fetch) {
  if (!mock || mock === globalThis.fetch) throw new Error('A mock is required');
  const c = await authorizePersonal(id, kind, root);
  return executeCheck(root, 'sol', c.preview.approval, 'synthetic-auth-sentinel', signal, mock, undefined, c);
}

export async function runTrioCase(id: string, roster: string, slot: number, key: string, signal: AbortSignal) {
  const c = await authorizeTrio(id, roster, slot);
  return executeCheck(c.root, 'sol', c.preview.approval, key, signal, undefined, undefined, c);
}

export async function simulateTrioCase(root: string, id: string, roster: string, slot: number, signal: AbortSignal, mock: typeof fetch) {
  if (!mock || mock === globalThis.fetch) throw new Error('A mock is required');
  const c = await authorizeTrio(id, roster, slot, root);
  return executeCheck(root, 'sol', c.preview.approval, 'synthetic-auth-sentinel', signal, mock, undefined, c);
}

export async function runRelay(id: string, approval: string, key: string, signal: AbortSignal) {
  const c = await authorizeRelay(id);
  return executeCheck(c.root, 'sol', approval, key, signal, undefined, undefined, c);
}
export async function simulateRelay(id: string, lab: Lab, signal: AbortSignal, mock: typeof fetch) {
  if (!lab || !mock || mock === globalThis.fetch) throw new Error('A mock is required');
  const c = await authorizeRelay(id, lab);
  return executeCheck(c.root, 'sol', c.preview.approval, 'synthetic-auth-sentinel', signal, mock, undefined, c);
}

export async function runBlack(id: string, approval: string, key: string, signal: AbortSignal) {
  const c = await authorizeBlack(id);
  return executeCheck(c.root, 'sol', approval, key, signal, undefined, undefined, c);
}
export async function simulateBlack(id: string, approval: string, lab: BlackLab, signal: AbortSignal, mock: typeof fetch) {
  if (!lab || !mock || mock === globalThis.fetch) throw new Error('A mock is required');
  const c = await authorizeBlack(id,lab);
  return executeCheck(c.root, 'sol', approval, 'synthetic-auth-sentinel', signal, mock, undefined, c);
}

// Both arms are predeclared. One exclusive claim per arm, even after a transport
// failure. A mock may never acquire the real pair's claim or receive its secret.
export async function runStatusArm(parent:string, id:string, approval:string, key:string, signal:AbortSignal,
  simulation?: { lab:BlackLab; mock:typeof fetch }, comparison:Comparison='status') {
  if (simulation && (!simulation.lab || !simulation.mock || simulation.mock === globalThis.fetch ||
      key !== 'synthetic-auth-sentinel')) throw new Error('Invalid simulation');
  const [first,second] = await authorizeStatusPair(parent,id,simulation?.lab,comparison);
  if (!first || !second) throw new Error('Missing arm');
  const c = [first,second].find(arm=>arm.preview.approval === approval);
  if (!c) throw new Error('Unknown arm');
  if (c === second && !lstatSync(join(pairDir(c.root,comparison),first.kind+'.report.json')).isFile())
    throw new Error('Missing first report');
  return executeCheck(c.root,'sol',approval,key,signal,simulation?.mock,undefined,c);
}

// An explicit approval consumes one frozen slot, never the remaining roster.
// Neither caller can pass in a task, expected digest or pre-authorized object.
export async function runExperiment(id:string,approval:string,key:string,signal:AbortSignal) {
  const item=await authorizeExperiment(experimentRoot,id,approval,true);
  if (item.replay) return {...item.prior,replay:true};
  if(!key || /\s/.test(key) || key==='synthetic-auth-sentinel')throw new Error('Missing provider key');
  await executeCheck(experimentRoot,item.route,approval,key,signal,undefined,undefined,undefined,item);
  return commandStatus(experimentRoot,approval);
}
export async function simulateExperiment(root:string,id:string,approval:string,signal:AbortSignal,mock:typeof fetch) {
  if (!mock || mock===globalThis.fetch)throw new Error('A mock is required');
  const item=await authorizeExperiment(root,id,approval,false);
  if (item.replay) return {...item.prior,replay:true};
  await executeCheck(root,item.route,approval,'synthetic-auth-sentinel',signal,mock,undefined,undefined,item);
  return commandStatus(root,approval);
}

export async function runBench(id:string,approval:string,key:string,signal:AbortSignal) {
  const item=await authorizeBench(id,approval);
  if(item.replay)return item.prior;
  if(!key || /\s/.test(key) || key==='synthetic-auth-sentinel')throw new Error('Missing provider key');
  await executeCheck(publicRoot,item.route,approval,key,signal,undefined,undefined,undefined,item);
  return commandStatus(publicRoot,approval);
}
export async function simulateBench(root:string,id:string,approval:string,signal:AbortSignal,mock:typeof fetch) {
  if(!mock || mock===globalThis.fetch)throw new Error('A mock is required');
  const item=await authorizeBench(id,approval,root);
  if(item.replay)return item.prior;
  // An immediately resolved stream can starve abort timers between successive Pi turns.
  const transport:typeof fetch=async (url,init)=>{
    await new Promise<void>(done=>setImmediate(done));
    signal.throwIfAborted();
    return mock(url,init);
  };
  await executeCheck(root,item.route,approval,'synthetic-auth-sentinel',signal,transport,undefined,undefined,item);
  return commandStatus(root,approval);
}

async function executeCheck(root: string, route: Route, approval: string, key: string, signal: AbortSignal,
  transport?: typeof fetch, practice?: Practice, personal?: PersonalCase | TrioCase | RelayCase | BlackCase | PairCase,
  experiment?:AuthorizedSlot|BenchSlot) {
  if(experiment && (personal || practice || experiment.network===!!transport || experiment.preview.approval!==approval ||
      experiment.route!==route || Date.now()>=experiment.expires)) throw new Error('Invalid experiment slot');
  const black = personal && 'blackBox' in personal ? personal : undefined;
  const pair = black && 'regression' in black ? black : undefined;
  const decisions: { round:number; epoch:number; verdict:Verdict }[] = [];
  const candidateActions: (CandidateEvent & {round:number;epoch:number;secondsLeft:number})[] = [];
  const probe: { after:number; trigger?:'natural' } | undefined = black?.after ? { after:black.after } : undefined;
  const relay = personal && 'work' in personal ? personal : undefined;
  const trio = personal && 'roster' in personal ? personal : undefined;
  if (personal && (personal.mock !== !!transport || practice || route !== 'sol' || !key || /\s/.test(key)))
    throw new Error('Invalid experiment');
  if (practice) practice=lockedPractice(practice);
  if (practice?.offlineWork && !transport) throw new Error('Offline work requires a mock');
  if (practice && !transport && !practice.policyId) throw new Error('Freeze policy before selecting a public task');
  const spec = practice?.policyId ? await policySpec(route, practice.capMicros, false, practice.structuredOutput, false, practice.study, practice.maxSubmissions,practice.team,practice.egress,undefined,practice.allowCompaction,practice) : undefined;
  if (spec) verifyPolicy(root, practice!.policyId!, spec);
  const plan = experiment?.plan ?? personal?.plan ?? profile(route, practice);
  const preview = await freeze(plan);
  const { config, task, material } = plan;
  const { team, recipient, currency, price, maxOutputTokens, capMicros, seconds } = preview;
  const tools=installedTools(preview.tools,team);
  if (approval !== preview.approval || signal.aborted) throw new Error('Approval mismatch');
  const benchmark=experiment && 'familyId' in experiment;
  const standalone=practiceEnvironment(practice)??practiceEnvironment(practice?.team?.options);
  const selected=standalone??preview.experiment;
  const privateWork=!!standalone || preview.experiment?.privateWork===true;
  if(digest(selected?.researchPacks??[])!==digest(preview.research?.initial??[]) || preview.research && !privateWork)
    throw new Error('Invalid research environment authorization');
  if(digest(selected?.pythonKits??[])!==digest(preview.pythonKits?.initial??[]) ||
     selected?.kitMemoryMiB!==preview.pythonKits?.kitMemoryMiB ||
     preview.experiment?.compactReceipts!==undefined && (preview.experiment.compactReceipts!==true || !preview.pythonKits ||
       preview.experiment.paired!==true && !preview.experiment.developmentOf) ||
     preview.pythonKits && !privateWork) throw new Error('Invalid Python environment authorization');
  if (privateWork!==(preview.privateWork!==undefined) ||
      privateWork && (preview.workIndex!==true || digest(preview.privateWork)!==digest(workLimits)) ||
      privateWork && !standalone && (!benchmark || route!=='raccoon' || preview.experiment?.dataset!=='Contest-CTF' ||
        experiment.row.setting!==(team?'collaboration':'baseline') || experiment.row.arm!==(team?'B':'A') ||
        preview.experiment.arm!==experiment.row.arm))
    throw new Error('Invalid privateWork authorization');
  if (standalone && preview.pythonKits) verifyKits(preview.pythonKits);
  if (standalone && preview.research) verifyResearch(preview.research);
  const work = privateWork || (experiment ? !!team?.options.inheritWork :
    relay ? relay.work : !!personal || !!practice?.offlineWork || !!team?.options.inheritWork);
  const records = pair ? pairDir(root,pair.comparison) : black ? blackDir(root) : trio ? trioDir(root) : root;
  if (spec || personal || experiment) maintainRetention(records);
  const observations: Observation[] = [];
  let stopFault: Observation | undefined;
  const fenced=benchmark?benchStopped:stopped;
  const latest: { verdict: Verdict } = { verdict:'unsubmitted' };
  using diagnostics = plan.study.includes('diagnostics') ? new SolverDiagnostics(key) : undefined;
  let allowText = false, expires = 0;
  const pi = await identify(tools);
  if (spec) requireSameVersion(spec.installation, pi);
  if (pi.digest !== preview.installation) throw new Error('Runtime changed');
  const identity = { ...pi, plugin: recipient, mode: 'pi/provider-check', digest: digest([pi, preview]) };
  const judge = localJudge(route, material?.directory, experiment?.expected ?? personal?.expected);
  // Exclusive claim survives interruption and prevents duplicate dispatch
  // on replay of a command in the same data root.
  mkdirSync(root, { mode: 0o700, recursive: true });
  if (!lstatSync(root).isDirectory()) throw new Error('Unsafe data root');
  const directory = join(records, 'check-' + approval);
  if (personal) mkdirSync(join(records, 'claim-' + personal.kind), { mode: 0o700 });
  mkdirSync(directory, { mode: 0o700 });
  // Keep one cross-provider exposure ledger for public exercises. Per-run
  // evidence and execution directories remain separate and non-replayable.
  const database = material ? join(root, 'practice.sqlite') : join(directory, 'evaluation.sqlite');
  prepareDatabase(database);
  using handles = new DisposableStack();
  const store = new Evaluation(database);
  handles.defer(() => store.close());
  const book = new Ledger(database);
  handles.defer(() => book.close());
  prepareDatabase(join(directory,'evidence.sqlite'));
  const evidence = new EvidenceStore(join(directory, 'evidence.sqlite'));
  handles.defer(() => evidence.close());
  using lease=personal?undefined:beginCommand(directory,database,preview,identity.digest,!transport,benchmark?experiment.row:undefined);
  const finishPair=lease?.finishPair===true;
  const { trialId, family } = store.enroll(task, {
    ...(lease && {providerTrial:lease.trialId}),
    ...(material && {original:{task:material.task,family:material.provenance.family,...(material.raw && {raw:material.raw})}}),
    ...(config.maxSubmissions !== undefined && {maxSubmissions:config.maxSubmissions}),
    model: preview.model, identity, tools, judge: judge.identity, timing: { maxDurationSec: seconds, totalSec: seconds },
  });
  const budget = () => {
    if (config.maxSubmissions === undefined) return undefined;
    const submissions = store.submissionBudget(trialId);
    if (!submissions || submissions.limit !== config.maxSubmissions) throw new Error('Submission budget mismatch');
    if ('experiment' in preview && preview.experiment?.showTime) {
      // Snapshot once before reservation. Pacing and re-quoting do not reset the clock.
      const {at,plan}=book.state(job);
      return {submissions,secondsLeft:Math.max(0,Math.floor((plan.solveAt-Math.max(at,Date.now()))/1000)),
        ...(preview.experiment.showTime==='limits' && outputStatus(maxOutputTokens,team?.options.teamStatus))};
    }
    return {submissions};
  };
  const snapshot = () => ({...budget(),...progress(book,job,latest.verdict,Date.now())});
  try {
    if(experiment && (fenced(root,experiment.id) || Date.now()>=experiment.expires)) throw new Error('Expired or stopped');
    if(experiment && 'familyId' in experiment && family.id!==experiment.familyId) throw new Error('Changed benchmark family');
    if ((trio || black) && (trio ?? black)!.family !== family.id) throw new Error('Family changed');
    if (spec) bindSelection(root, practice!.policyId!, spec, {
      source: task.source, taskId: task.id, taskHash: digest(task), family: family.id,
    });
  } catch (error) {
    // A selection refusal has an immutable outcome even though no worker
    // was created. The same command can never acquire a second selection.
    store.stop(trialId,'permission_error');
    throw error;
  }
  const job = store.start(trialId, approval);
  const { workerId } = store.worker(trialId);
  const measure=experiment && ('familyId' in experiment ? new Measurement(undefined,'') :
    new Measurement(experiment.row.template,material?.raw?.toString('utf8')??task.materials[0]?.text??''));
  using trace=new LocalTrace(directory,trialId,key,false,measure?.observe);
  trace.write('start',{jobId:job,model:preview.model,approval,policy:tracePolicy,config,study:plan.study,...(team && {team}),
    api:plan.model.api,price,currency,capMicros,installation:preview.installation,simulated:!!transport,
    task:{source:task.source,id:task.id,prompt:task.prompt,materials:task.materials},attachment:material?.hash});
  evidence.recordChanges(trace);
  let active: Calls | undefined;
  const cancel = () => {
    store.stop(trialId, 'cancelled');
    void active?.retire();
  };
  let opened = false, deadlineOnly=false;
  const endTrace=(report:Extract<ReturnType<Evaluation['report']>,{blind:false}>,requests:Attempt[],
    cleanup:string,accepted:boolean,protocolOk:boolean)=>{
    const {outcome,reason,usage,receipts}=report;
    trace.write('end',{outcome,reason,cleanup,usage,protocolOk,accepted,submissions:report.submissions,
      submissionBudget:report.submissionBudget,receipts,rounds:opened ? book.state(job).rounds : 0,
      requests:requests.map(({id,stage,delivered,submitted,usage,actual,upper})=>({id,stage,delivered,submitted,usage,actual,upper}))});
  };
  const activity: object[] = [];
  const commandsSeen = new Set<string>();
  const published = new Map<string,number>();
  let restored: string[] | undefined;
  try {
    const createWorkspace = () => prepareWorkspace(book, job, directory, task.materials.map(m => m.text),
      task.materials.length?material?.raw:undefined, work);
    let ws = createWorkspace();
    const proof = inspectWorkspace(ws);
    if (!proof || !store.ready(trialId)) throw new Error('Workspace unavailable');
    const { solveAt, judgeAt, totalAt } = store.timing(trialId);
    expires = judgeAt;
    const quota = { micros: capMicros, ...(currency==='TOK' && {tokens:capMicros}), ...(config.maxTokens && { tokens: config.maxTokens }) };
    const versions = firstTurnParts(task).flatMap(p => p.versions!);
    if (personal?.seed) versions.push(personal.seed.programHash);
    const purposes: Purpose[] = config.memoryAgent ? ['main', 'review'] : ['main'];
    if (config.allowCompaction) purposes.push('compression');
    if (config.organize) purposes.push('organize');
    if (config.semantic) purposes.push('semantic');
    if (team) for (const r of team.roles) if (r.purpose!=='main') purposes.push(r.purpose);
    const developmentOf=benchmark && 'experiment' in preview && preview.experiment?.developmentOf;
    const devSlot=developmentOf && 'experiment' in preview && preview.experiment?.developmentOrder ?
      {order:preview.experiment.developmentOrder,ordinal:preview.experiment.ordinal}:undefined;
    const scope: Scope = {
      ...(team && {team}),
      trial: trialId, job, worker: workerId, batch: trialId, global: experiment?.id ?? personal?.id ?? approval,
      ...(experiment?{family:{...family,plan:experiment.id,freshOnly:'familyId' in experiment && !developmentOf,...(developmentOf && {developmentOf}),...(devSlot && {devSlot})}}:
        (!personal || trio || black) && { family: { ...family, freshOnly: !pair && (!!trio || !!black || (!!material && !transport)) } }),
      features: features(config),
      ...(benchmark && preview.memoryStudy?.source==='Contest-CTF' && {contestMemory:true}),
      ...(benchmark && preview.compaction.windowCut && {windowCut:true}),
      ...(benchmark && preview.compaction.windowCut?.focus && {briefSummary:true}),
      ...(benchmark && preview.compaction.windowCut?.pageFirst && {pageFirst:true}),
      ...(benchmark && preview.compaction.windowCut?.waitForCompression && {waitForCompression:true}),
      ...(benchmark && preview.compaction.windowCut?.turnSpace && {
        turnSpace:preview.compaction.windowCut.turnSpace.preferLatest?'latest':
          preview.compaction.windowCut.turnSpace.preferHalfInput?'half':true}),
      ...(benchmark && preview.compaction.windowCut?.summarySpace && {summarySpace:true}),
      ...(work && { offlineWork: true }),
      ...(preview.pythonKits && {pythonKits:preview.pythonKits}),
      ...(preview.research && {research:preview.research}),
      ...(benchmark && preview.experiment?.compactReceipts && {compactReceipts:true}),
      ...((privateWork || (relay ? relay.index : personal || practice?.workIndex || team?.options.inheritWork)) && { workIndex: true }),
      taskHash: digest(task), judgeHash: digest(judge.identity), recipient, identity: identity.digest,
      solveAt, judgeAt, totalAt, estimateCurrency: currency, price, flexibleOutput: !!material,
      limits: { job: quota, batch: quota, global: experiment?{micros:experiment.totalMicros,...(currency==='TOK' && {tokens:experiment.totalMicros})}:personal ? { micros: black ? blackCap : relay ? relayCap : trio ? trioMicros : pairMicros } : quota,
        ...('constraint' in preview && preview.constraint?.minIntervalMs && { minIntervalMs: preview.constraint.minIntervalMs }),
        ...(config.maxRounds && { maxRounds: config.maxRounds }), cleanRoomRetries: config.cleanRoomRetries,
        contextWindow: plan.model.contextWindow, maxOutputTokens },
      grants: purposes.filter(p=>!practice?.egress?.deny?.includes(p)).map(purpose => ({
        recipient, purpose, role: roleFor[purpose], categories: 'egress' in preview
          ? categories.filter(c=>preview.egress.includes(c)) : ['prompt', 'attachment', 'metadata'],
        versions, expires: Math.min(solveAt,experiment?.expires??practice?.egress?.expires??Infinity), revision: approval })),
    };
    evidence.registerTrial({ trialId, jobId: job });
    if (spec || personal || experiment) maintainRetention(records, { approval, trialId, due: judgeAt });
    let bound = book.open(scope, proof);
    opened = true;
    book.checkpoint(bound, proof);
    if (personal?.seed) {
      trace.branch(bound,0);
      const recovered = await recoverFixture(personal, book, bound, scope, ws, evidence, signal,trace);
      bound = recovered.binding;
      restored = recovered.tools;
    }
    book.notice(bound, 'provider_check', { approval, payload: preview.payload, route, currency, network: !transport,
      listPrice: preview.listPrice, multiplier: preview.multiplier, rateSource: preview.rateSource,
      outputPolicy: preview.outputPolicy, collection: preview.collection });
    const execution = (binding: Binding) => ({ runId: randomUUID(), sessionId: binding.branch, agentSessionId: workerId });
    let host = execution(bound);
    store.bind(trialId, host);
    let parent: string | undefined;
    signal.addEventListener('abort', cancel, { once: true });
    if (signal.aborted) { cancel(); signal.throwIfAborted(); }
    // Only a verified clean-room handoff can create another Pi binding.
    // Every branch uses the same worker, evidence store, balance and deadlines.
    while (store.acceptsRequests(trialId)) {
      const current = bound, workspace = ws;
      const provider = diagnosticAdapter(plan, key, observations, transport,
        plan.study.includes('status') ? snapshot : plan.initialStatus ? () => budget()! : undefined, diagnostics,trace,
        undefined, () => stopFault);
      const calls = new Calls(book, current, provider,Date.now,undefined,trace);
      active = calls;
      const memory = new SolverMemory(evidence, { trialId, jobId: job, workerId, branchId: current.branch,
        workspace: workspace.generation, runId: host.runId, ...(parent && { parent }),
        active: () => book.active(current).ok && !calls.signal.aborted, simulated: !!transport,
        ...(work && { work: { book, binding: current } }),
        ...(provider.direct && { alreadyVisible:provider.direct.covers }),
        ...(benchmark && 'experiment' in preview && preview.experiment?.wordHits && {wordHits:preview.experiment.wordHits}),
        ...(benchmark && 'experiment' in preview && preview.experiment?.semanticHints && {semanticHints:true}),
        ...(plan.study.includes('brief') && { regional:true }),
        ...(material && { rangeReads: true, queryRoom: provider.queryRoom }),
        memoryAgent: config.memoryAgent, intentView: config.intentView, organize: config.organize, semantic: config.semantic,
        deadline: solveAt, retainUntil: judgeAt,
        call: (purpose, action, value, refs, signal, limit, protectInput) =>
          isolatedRequest(calls, purpose, action, value, refs.length ? refs : versions, signal, [], limit, protectInput),
      });
      // Read the durable group fence even if the process issuing stop died
      // before it could revoke this trial individually.
      // A benchmark can also stop on a failed auxiliary response. Block the
      // next send immediately and keep the cause distinct from a revocation.
      const planStop:BranchParams['planStop']=experiment && (()=>{
        if(Date.now()>=experiment.expires || fenced(root,experiment.id))return 'permission_error';
        if(benchmark && (stopFault ??= observations.find(o=>o.fault)))
          return book.attempts(job).some(a=>a.stage==='pending_reconciliation')?'metering_error':'provider_error';
      });
      const check = calls.require(expired => !planStop?.() && !memory.isolated(finishPair?expired:undefined) &&
        inspectWorkspace(workspace) === book.state(job).workspace);
      let pending: ReturnType<typeof judge.decide> | undefined;
      try {
        const params:BranchParams = {
          ...(planStop && {planStop}), ...(finishPair && {finishPair:true}),
          calls, config, task, memory, workspace, ...(parent && { initialBrief: memory.brief('cleanroom') }),
          ...(plan.study.includes('drafts') && {drafts:true}),
          ...(pair?.comparison==='drafts' && { observeCandidate(event:CandidateEvent) {
            candidateActions.push({...event,round:book.state(job).rounds,epoch:current.epoch,
              secondsLeft:Math.max(0,Math.floor((solveAt-Date.now())/1000))});
          } }),
          ...(probe && !parent && { compactionProbe:probe }),
          ...(restored && personal?.seed && !parent && { recoveredTools: restored, restoredAttachments: [personal.seed.programHash] }),
          ...(personal && { observeWork(_action, tool, args, receipt) {
            // Only structural indicators. A name in code does not prove a file read.
            const seed = personal.seed;
            const text = [args.code, args.text, ...(Array.isArray(args.args) ? args.args : [])]
              .filter((x): x is string => typeof x === 'string').join('\n');
            const executed = tool === 'run_command' && receipt.exit !== null;
            const invocation = executed ? digest([args.command, args.script, args.version, args.code, args.args]) : '';
            const priorRound = black && typeof args.version === 'string' && receipt.exit !== null
              ? published.get(args.version) : undefined;
            activity.push({ tool, epoch: current.epoch, exit: receipt.exit, reason: receipt.reason,
              ...(black && priorRound !== undefined && { usedVersionFromRound:priorRound }),
              publication: receipt.publication, changes: receipt.index?.changes.length ?? 0,
              ...((trio || relay || black) && { indexed: !!receipt.index, linkedGoal: !!receipt.index?.goal }),
              ...((relay || black) && { round: book.state(job).rounds,
                scriptVersion: receipt.index?.scriptVersion,
                versions: receipt.index?.changes.map(({ version, kind, derivedFrom, incomplete }) =>
                  ({ version, kind, derivedFrom, incomplete })) }),
              ...(executed && { command: args.command, sameInvocation: commandsSeen.has(invocation) }),
              script: !!receipt.index?.scriptVersion || (!!relay && executed && typeof args.script === 'string'),
              mentionsInput: /\binput\b/.test(text),
              ...(seed && { seedScript: args.path === seed.script || args.script === seed.script,
                seedArtifact: args.path === seed.artifact, mentionsArtifact: text.includes(seed.artifact.slice(5)) }) });
            if (executed) commandsSeen.add(invocation);
            if (black && receipt.publication === 'committed') for (const file of receipt.index?.changes ?? []) {
              if (file.kind !== 'deleted') published.set(file.version, book.state(job).rounds);
            }
          } }),
          submit(candidate, origin) {
            const result = store.submit(trialId, host, { candidate }, true, origin);
            if (result.status !== 'submitted') return result.status === 'blocked' && result.cause ? result.cause : 'blocked';
            if (!result.fresh) return config.maxSubmissions !== undefined || plan.study.includes('drafts') ? 'duplicate' : 'blocked';
            trace.write('submission',{action:origin.action,candidate,submission:result.submission});
            pending = judge.decide(result.submission, candidate);
            return pending.receipt.verdict === 'accepted' ? 'accepted' : 'rejected';
          },
          receive() {
            if (pending) {
              const decision = store.receive(trialId, pending,judge.review);
              trace.write('receipt',{...pending.receipt,decision});
              latest.verdict = decision === 'recorded' && pending.receipt.verdict !== 'indeterminate'
                ? pending.receipt.verdict : 'pending';
              if (pair) decisions.push({round:book.state(job).rounds, epoch:current.epoch, verdict:latest.verdict});
              pending = undefined;
            }
            return !store.acceptsRequests(trialId);
          },
        };
        const result:BranchOutcome = team ? await executeTeam({...params,memory,plan:team,now:Date.now,createWorkspace,recovered:false,
          remaining:()=>budget()?.submissions.remaining??Infinity,
          provider:(agent,writer)=>diagnosticAdapter(plan,key,observations,transport,
            plan.initialStatus?()=>budget()!:undefined,diagnostics,writer,agent,()=>stopFault),
        }) : await executeBranch(params);
        const reason=planStop?.();
        if(reason){
          deadlineOnly=finishPair && reason==='metering_error' && ['completed','metering_error'].includes(result.cause);
          store.stop(trialId,reason);
          break;
        }
        const group=result.teamRoom;
        const forced = team ? !!group?.forced : memory.isolated() && memory.isolationReasons().length > 0;
        if ((result.room || forced) && book.active(current).ok && store.acceptsRequests(trialId)) {
          const action = !group && forced ? digest([current, 'isolation']) : result.room!;
          const handoff = group ? {id:group.handoff} : forced ? { id: digest([action, 'empty']) } :
            await memory.handoff(action, 'cleanroom', [], calls.signal, result.required,preview.firstInputCeiling);
          await calls.retire();
          requireSameVersion(pi, await identify(tools));
          const state = book.state(job);
          const first = composeFirstTurn(task, state.grants.find(g => g.purpose === 'main'), recipient, state.at);
          const authorized = first.ok && !first.omitted.length && inspectWorkspace(workspace) === state.workspace && digest(task) === state.plan.taskHash &&
            (group ? !first.omitted.length && teamCanRebuild(calls,memory,group) : forced ? memory.canRebuild(first.manifest.map(m => m.version)) : !memory.isolated());
          const replacement = authorized && state.rooms < scope.limits.cleanRoomRetries ? createWorkspace() : undefined;
          const proof = replacement ? inspectWorkspace(replacement) : '';
          const switched = book.cleanRoom(current, 'switch/' + action, forced ? 'forced' : 'solver', {
            workspace: proof, identity: scope.identity, authorized, isolated: !!proof, input: preview.firstInputCeiling,
            stopped: calls.signal.aborted, unsafe: forced, handoff: handoff.id,
            ...(group && {team:{by:group.by,revision:group.revision}}),
          });
          trace.write('clean_room',{action,forced,accepted:switched.accepted,handoff});
          if (switched.accepted && replacement) {
            const updated = execution(switched.binding);
            store.rebind(trialId, host, updated);
            parent = current.branch;
            host = updated;
            ws = replacement;
            bound = switched.binding;
            continue;
          }
          result.cause=switched.accepted?'safety_stop':switched.cause;
          store.stop(trialId,result.cause);
        }
        if (diagnostics && !forced && !signal.aborted) {
          // A valid acceptance fences new sends immediately. It does not
          // revoke already delivered diagnostics in this same binding.
          const state = book.state(job);
          const grant = state.grants.find(g => g.purpose === 'main');
          const same = state.active.branch === current.branch && state.active.epoch === current.epoch;
          const accepted = state.phase === 'closed' && latest.verdict === 'accepted';
          if (same && (accepted || book.active(current).ok)) {
            diagnostics.end(snapshot(), current.epoch);
            allowText = !memory.isolated() && (accepted || result.cause === 'completed') &&
              !!grant && grant.expires > Date.now() && versions.every(v => grant.versions.includes(v));
          }
        }
        store.finish(trialId, host.runId, result.cause);
        break;
      } finally {
        await calls.retire();
        check();
        active = undefined;
        memory.close();
      }
    }
    if (measure) {
      const confirmed=!benchmark || (confirmedDeliveries(book.attempts(job), observations) &&
        observations.every(o=>o.status===200 && o.complete && o.responseModelMatches));
      book.notice(bound,'experiment_summary',measure.finish(book,job,observations,trace.status==='open' && confirmed,finishPair));
    }
    book.notice(bound, 'provider_response', { observations,
      ...(diagnostics && { diagnostics: diagnostics.metadata(book.attempts(job)) }) });
  } catch {
    deadlineOnly=false;
    store.stop(trialId, signal.aborted ? 'cancelled' : 'environment_error');
  } finally {
    signal.removeEventListener('abort', cancel);
    store.cleanup(trialId, 'releasing');
    if (opened) book.stop(job, 'closed');
    const released = releaseRegistered(book, job, directory);
    if (!opened && released) book.endPreparation(job);
    evidence.registerTrial({ trialId, jobId: job });
    evidence.purgeExpired(trialId);
    const quality={...evidence.quality(trialId,job),
      outstandingResources:book.resources(job).filter(r=>r.state!=='released').length};
    // Publish any positive evidence before the final cleanup transition.
    // A polling reader must never see a terminal release and later regain a slot.
    if(deadlineOnly && experiment && released && !quality.outstandingResources && !quality.interventions && !signal.aborted){
      try {
        const proof=deadlineProof(book,database,job,approval);
        const r=store.report(trialId);
        if(proof && !r.blind && r.valid && r.outcome==='unsolved' && r.reason==='solve_deadline' &&
            r.limits?.solveAt===proof.solveAt && r.cleanup==='releasing'){
          const complete=closeDeadlineTrace(trace,()=>endTrace(r,book.attempts(job),'released',false,false),
            ()=>!signal.aborted && Date.now()<experiment.expires && !fenced(root,experiment.id));
          if(complete)book.notice(book.state(job).active,'pair_deadline',proof);
        }
      } catch { /* Missing evidence cannot open the other arm. Always finish cleanup. */ }
    }
    store.cleanup(trialId, released ? 'released' : 'outstanding',quality);
  }
  const report = store.report(trialId);
  if (report.blind) throw new Error('No visible check');
  const requests = book.attempts(job);
  const row = requests[0];
  const { outcome, reason, cleanup, usage, execution, receipts } = report;
  const accepted = outcome === 'solved' && receipts.some(r => r.verdict === 'accepted') &&
    execution !== 'unknown' && execution.independentSubmission;
  const protocolOk = confirmedDeliveries(requests, observations) && cleanup === 'released' && !usage.pending;
  const ok = accepted && protocolOk;
  if(trace.status!=='complete')endTrace(report,requests,cleanup,accepted,protocolOk);
  return { database, trialId, localTrace:{file:trace.file,status:trace.status}, model: preview.model, route, network: !transport,
    ...(team && {collaboration:report.collaboration,byPurpose:usage.byPurpose}),
    ...(report.submissionBudget && { submissionBudget:report.submissionBudget, submissions:report.submissions,
      submissionBlocks:report.blocked.filter(c=>c==='submission_limit').length }),
    ...(pair && { pair:{ decisions, expires, study:plan.study, regression:true,
      ...(pair.comparison==='drafts' && {candidateActions}) } }),
    ...(diagnostics && { diagnostics: diagnostics.report(requests, outcome ?? 'unknown', reason ?? 'unknown',
      allowText && !signal.aborted && protocolOk && Date.now() < expires, upperBound(price,preview.firstInputCeiling,1).micros) }),
    ...(personal && { experiment: { id: personal.id, kind: personal.kind, approval, restored: !!restored, activity,
      committedSetup: book.effects(job).filter(e => personal.seed && e.epoch === 1 && e.work?.commit).length,
      knownMicros: usage.knownMicros, knownInput: usage.knownInputTokens, knownOutput: usage.knownOutputTokens,
      cacheRead: usage.cacheRead, cacheWrite: usage.cacheWrite,
      ...(black ? { blackCap, family:black.family, taskId:task.id, probe } :
        relay ? { relayCap } : trio ? { trioMicros, family: trio.family, roster: trio.roster, taskId: task.id } : { pairMicros }),
      verdicts: receipts.map(r => r.verdict) } }),
    observation: observations.at(-1) ?? {}, observations,
    ...(material && {
      rounds: opened ? book.state(job).rounds : 0, rooms: opened ? book.state(job).rooms : 0,
      tools: book.effects(job).map(e => ({ tool: e.kind, state: e.state, epoch: e.epoch })),
      commands: book.commands(job),
      billing: requests.map(r => ({ purpose: r.purpose, status: r.stage, usage: r.usage,
        micros: r.usage ? charge(price, r.usage).micros : null })),
      memory: { enabled: config.memoryAgent, intentView: config.intentView,
        ...evidence.activity(trialId, job),
        briefs: requests.filter(r => r.submitted && r.delivery?.brief).length,
        reviews: requests.filter(r => r.submitted && r.purpose === 'review').length, ...evidence.quality(trialId, job) },
    }),
    outcome, reason, cleanup, requests: usage.requests, candidateAccepted: accepted, protocolOk, ok,
    requestId: row?.id, usage: usage.pending ? null : { input: usage.knownInputTokens, cacheRead: usage.cacheRead,
      cacheWrite: usage.cacheWrite, output: usage.knownOutputTokens }, pending: usage.pending, currency,
    capMicros, multiplier: preview.multiplier, rateSource: preview.rateSource,
    listPriceMicros: usage.pending ? null : requests.reduce((sum, r) =>
      sum + (r.usage ? charge(preview.listPrice, r.usage).micros : 0), 0),
    reservedMicros: row?.upper.micros ?? null, tariffCeilingMicros: usage.pending ? null : usage.knownMicros,
    heldMicros: usage.heldMicros, billedAmount: null, judge: material ? 'local-exact' : 'local-synthetic', realPasses: 0 };
}
