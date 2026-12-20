import { randomUUID } from 'node:crypto';
import { normalizeContext, type Message } from '@earendil-works/pi-ai';
import { SolverMemory } from '../evidence/session.js';
import { readText } from '../material.js';
import type { StopCause } from '../judging.js';
import { Calls, Refusal, type Supplier, type DiagnosticAdapter, type Probe } from '../runtime/calls.js';
import { occupiedSolver, unavailableAssignment } from '../runtime/tools.js';
import { executeBranch, type BranchParams, type Continuation, type Resumption, type SessionPort } from '../runtime/loop.js';
import { isolatedRequest } from '../runtime/auxiliary.js';
import { derived, digest, integer, isMemoryPurpose, planOutbound, upperBound } from '../runtime/policy.js';
import { TeamFiles, workReadable } from './work.js';
import type { PublishedFile } from '../runtime/ledger.js';
import type { Inheritance } from '../runtime/work.js';
import { inspectWorkspace, type Workspace } from '../runtime/workspace.js';
import { sessionTrace, type TraceWriter } from '../runtime/trace.js';
import { Board, Inbox, emptyBoard, emptyInbox, reference, presented, type PresentedRef, type Ref, type Paragraph, type Change, type View } from './board.js';
import type { BoardScope, Checkpoint } from '../runtime/context.js';
import { rotationWindow, type RotationStep } from './rotation.js';
import { initialTeam, perspectiveMaterials, teamTools, type Agent, type Role, type TeamPlan, type TeamTool } from './plan.js';
import { advise } from './advisor.js';

// Keep references, never a duplicate of the returned text, with the owning
// Solver or manager checkpoint until that session actually sends the pair.
type ReadState={pendingReads?:[string,PresentedRef[]][]; retainedReads?:[string,Ref[]][]};
type Solver=ReadState & { proposal?:Ref; inherit?:Inheritance; snapshot?:string; agent:Agent; state:'running'|'paused'|'ended'; goal?:string; switch?:'pause'|'end';
  history?:Continuation; checksum?:string; started?:string; last?:string; pausedAt?:number };
type Consultation={id:string; mode:'planning'|'independent'; question:string; evidence:Ref[]; contested?:Ref; basis?:string;
  status:'queued'|'running'|'answered'|'unavailable'; preliminary?:string; answer?:Ref; reason?:string; author:string};
type Decision={inherit?:Inheritance;direct?:string;op:'start'|'pause'|'resume'|'end'|'wait'|'no_direction';session?:string;goal?:string;
  reason:string;subscribe?:string[];defer?:number[];afterSec?:number;afterMicros?:number};
type TeamState=ReadState & {
  rotation?:RotationStep;
  hash:string; root:string; solvers:Solver[]; manager:Agent; history:Message[]; checkpoint?:Checkpoint;
  board:ReturnType<typeof emptyBoard>; inbox:ReturnType<typeof emptyInbox>; consultations:Consultation[];
  gap?:{id:string;until:number;decided?:boolean;successor?:string}; pending?:Decision;
  checkpoints?:{id:string;session:string;goal?:string;inherit?:Inheritance}[];
  wake?:{ids:number[];action?:string;at:number;cost:number;arranged?:{effect:string;decision:Decision}};
};
type Params=BranchParams & {memory:SolverMemory; now:()=>number; ask?:Supplier; probe?:Probe;
  createWorkspace:()=>Workspace;
  provider?:(agent:Agent,writer?:TraceWriter)=>DiagnosticAdapter & {queryRoom:(brief:string)=>number};
  remaining:()=>number; plan:TeamPlan; recovered:boolean};
type ToolContext=ReadState & {agent:Agent; calls:Calls; action:()=>string; allowed:()=>boolean; resuming?:true;
  local?:SolverMemory; workspace?:Workspace;
  decision?:Decision; solver?:Solver; consultation?:Consultation; compared?:string; done?:boolean; reads:PresentedRef[]};
function visiblePairs<T extends Ref>(pairs:[string,T[]][]|undefined,messages:Message[]) {
  if(!pairs)return [];
  const ids=new Set(messages.flatMap(m=>m.role==='toolResult' && !m.isError?[m.toolCallId]:[]));
  return pairs.filter(([id])=>ids.has(id));
}
function visibleReads(owner:ReadState,messages:Message[]) {
  return visiblePairs(owner.pendingReads,messages).flatMap(([,refs])=>refs);
}
const agent=(role:Role,worker:string,branch:string=randomUUID()):Agent=>({role,worker,branch,session:randomUUID()});
const running=(a:Agent):Solver=>({agent:a,state:'running'});
const unknownGoal=new Error('Unknown goal');
const busySolver=new Error('No active Solver slot');
const errorResult=(text='操作不可用，请核对当前授权、修订及角色。')=>({content:[{type:'text' as const,text}],details:{},isError:true});
const teamResult=(value:unknown)=>({content:[{type:'text' as const,text:JSON.stringify(value)}],details:{}});

export type BranchOutcome=Awaited<ReturnType<typeof executeBranch>> & {teamRoom?:TeamRoom|undefined};
export type TeamRoom={by:Agent;revision:number;forced:boolean;handoff:string};
// The outer controller rechecks the old group after stopping every handle.
// A clean start may rebuild original inputs, never a withdrawn collaboration snapshot.
export function teamCanRebuild(calls:Calls,memory:SolverMemory,room:TeamRoom) {
  const {book,binding}=calls;
  const {store,options:{trialId}}=memory;
  const w=book.state(binding.job);
  const plan=w.plan.team!;
  const actors=w.collaboration!.leases.filter(l=>l.root===binding.branch && l.agent.role==='main');
  if (!actors.some(l=>l.agent.session===room.by.session) || actors.some(l=>l.phase==='running') ||
      !w.grants.some(g=>g.purpose==='main' && plan.sources.every(v=>g.versions.includes(v)))) return false;
  if (!room.forced) return store.validTeam(trialId,room.revision) && !memory.isolated() &&
    actors.every(l=>!store.isolationPending(trialId,l.agent.branch));
  const affected=store.isolation(trialId).filter(i=>i.confirmedAt===null &&
    actors.some(l=>l.agent.branch===i.branchId));
  if (!affected.length || affected.some(i=>!['tainted_trace','basis_withdrawn','usage_expired','access_revoked'].includes(i.reason)))
    return false;
  // The provider only inlines the prompt. The controller separately checks
  // the registered immutable attachment and the complete grant.
  return actors.filter(l=>affected.some(i=>i.branchId===l.agent.branch)).every(({agent:a})=>
    store.canRebuild({trialId,id:'solver:'+a.branch,workerId:a.worker,branchId:a.branch},
      calls.solver?plan.sources.slice(0,1):plan.sources));
}

export async function executeTeam(p:Params):Promise<BranchOutcome> {
  const {calls:root,plan,now,memory,task,receive}=p;
  const {book,binding,trace}=root;
  const {job}=binding;
  const {store,options}=memory;
  const {trialId}=options;
  const {options:o}=plan;
  const opened=book.state(job);
  const scope=opened.plan;
  if (root.diagnostic!==!!p.provider || plan.simulated!==!!p.ask || !!p.provider===!!p.ask ||
      scope.team?.hash!==plan.hash || plan.task!==digest(task)) throw new Refusal('authorization');
  if ((plan.contestMemory || scope.contestMemory || options.semantic || options.organize) &&
      (!scope.contestMemory || !plan.contestMemory || !p.provider || task.source!=='Contest-CTF' ||
       digest(scope.team)!==digest(plan) || !options.memoryAgent ||
       options.semantic!==plan.config.semantic || options.organize!==plan.config.organize))
    throw new Refusal('authorization');
  if ((o.privateWork || scope.team.options.privateWork) && (digest(scope.team)!==digest(plan) || !p.provider ||
      !plan.work || !scope.offlineWork || !scope.workIndex || options.work?.book!==book ||
      digest(options.work.binding)!==digest(binding))) throw new Refusal('authorization');
  const {clean,manager}=opened.collaboration!;
  const reset=store.pendingTeamReset(trialId,clean?.revision);
  if (reset && !opened.parent || clean && !p.recovered && !reset) throw new Refusal('authorization');
  const saved=reset?undefined:store.teamCheckpoint(trialId);
  if (!reset && p.recovered!==!!saved) throw new Refusal('authorization');
  const leader=clean?.by.worker??binding.worker;
  const s:TeamState=saved?JSON.parse(saved.body):initialTeam(task,plan,binding.branch,
    agent('main',leader,leader===binding.worker?binding.branch:randomUUID()),
    manager??agent('management',randomUUID()),now());
  if (s.hash!==plan.hash || s.root!==binding.branch || manager && digest(s.manager)!==digest(manager))
    throw new Refusal('authorization');
  const recoveredGap=s.gap?.id;
  // Reject stale transfer capabilities before replaying a wake or exposing
  // a checkpoint index, even if the stored object carries today's plan hash.
  if (o.privateWork && (s.solvers.some(x=>x.inherit!==undefined || x.snapshot!==undefined) ||
      s.checkpoints?.some(point=>Object.keys(point).some(k=>!['id','session','goal'].includes(k))) ||
      s.pending?.inherit!==undefined || s.wake?.arranged?.decision.inherit!==undefined ||
      s.inbox.events.some(e=>e.object?.startsWith('snapshot/')) ||
      s.board.records.some(r=>r.id.startsWith('snapshot/') || r.kind==='attempt' && r.title!=='ctf_material')))
    throw new Refusal('authorization');
  let revision=saved?.revision??0;
  if(p.finishPair)options.teamRevision=()=>revision;
  const board=new Board(s.board), inbox=new Inbox(s.inbox);
  const agents=()=>s.solvers.map(x=>x.agent);
  const files=o.inheritWork?new TeamFiles(root,memory,agents):undefined;
  const shared=o.sharePublished?new TeamFiles(root,memory,agents):undefined;
  const active=new Set<Calls>();
  const pending=new Set<Promise<void>>();
  let cause:StopCause|undefined;
  let switching:{action:string;by:Agent;manual:boolean;handoff?:string}|undefined;
  let draining:Promise<unknown>|undefined;
  let managing:Promise<void>|undefined;
  // Retain at most the preceding public request for each live context,
  // exclusively for diagnostics. Common bytes do not prove a cache hit.
  const previousInputs=new Map<string,Buffer>();
  const measure=(a:Agent,id:string,actual:Message[])=>{
    const bytes=Buffer.from(JSON.stringify(actual));
    const prior=previousInputs.get(a.session);
    let common=0;
    if (prior) while (common<bytes.length && bytes[common]===prior[common]) common++;
    previousInputs.set(a.session,bytes);
    trace?.write('team_context',{agent:a,requestId:id,inputBytes:bytes.length,commonPrefixBytes:common,
      tools:actual.flatMap(m=>m.role==='toolResult'?[m.toolCallId]:[])});
  };
  const sessionView=(a:Agent,blind=false):View=>({agent:a,versions:plan.sources,blind});
  const attempts=()=>book.attempts(job);
  const unsent=p.unfinished?attempts().findLast(r=>r.action===p.unfinished):undefined;
  if (p.unfinished && (!unsent?.agent || unsent.submitted || unsent.fault!=='interrupted_unsent' ||
      !s.solvers.some(x=>x.state==='running' && x.agent.session===unsent.agent!.session)))
    throw new Error('Undemonstrated recovery');
  const cost=()=>attempts().reduce((n,r)=>n+(r.actual?.micros??0),0);
  const state=()=>book.state(job);
  const log=(name:string,details:object)=>{
    trace?.write('collaboration',{name,...details});
    book.notice(binding,'collaboration',{name,digest:digest(details)});
  };
  const save=()=>{
    revision=store.saveTeam(trialId,revision,JSON.stringify(s),options.retainUntil!,o.storageBytes);
  };
  const sharedFacts=()=>o.shareFacts ? store.facts(memory.reader,clean?'cleanroom':'peer')
    .filter(f=>f.scope==='shared_ground_truth') : [];
  const corrections=()=>{
    const projected=s.board.records.filter(r=>r.kind==='fact' &&
      board.get(sessionView(s.manager),r.id)?.rev===r.rev);
    if (!projected.length) return [];
    const permitted=sharedFacts();
    const edits=[];
    for(const item of projected){
      const ref=JSON.parse(item.paragraphs[0]!.text) as Ref & {previous?:number};
      if (!item.archived && permitted.some(f=>f.id===ref.id && f.rev===ref.rev))continue;
      const correction=store.sharedCorrection(memory.reader,clean?'cleanroom':'peer',ref.id,ref.previous??ref.rev);
      if(!correction)return;
      if (!item.archived || correction.rev!==ref.rev)edits.push({item,correction});
    }
    return edits;
  };
  const permitted=(expired?:()=>void)=>{
    const w=state();
    const main=w.grants.find(g=>g.purpose==='main');
    if(root.signal.aborted || p.planStop?.())return false;
    const gate=book.active(binding);
    if(!gate.ok){
      if(gate.reason==='deadline')expired?.();
      return false;
    }
    if(!main || !plan.sources.every(v=>main.versions.includes(v)))return false;
    const clock=expired && main.expires===scope.solveAt?{book,binding,solveAt:scope.solveAt,expired}:undefined;
    const at=now();
    if(clock && store.stopAtDeadline(trialId,at,clock,revision))return false;
    return at<main.expires && inspectWorkspace(p.workspace)===w.workspace && !memory.isolated(expired) &&
      !s.solvers.some(x=>store.isolationPending(trialId,x.agent.branch)) &&
      store.validTeam(trialId,revision,clock) && !!corrections() && (!plan.work || workReadable(root,memory,agents(),expired));
  };
  const available=()=>!cause && !switching && !receive() && permitted();
  const ongoing=()=>s.solvers.filter(x=>x.state==='running');
  const solverSlots=()=>Math.max(0,o.solvers-ongoing().length);
  const branchSlots=()=>o.maxBranches===undefined?Infinity:o.maxBranches-
    state().collaboration!.leases.filter(l=>l.agent.role==='main').length;
  const paused=()=>s.solvers.filter(x=>x.state==='paused' && x.history)
    .sort((a,b)=>(a.pausedAt??0)-(b.pausedAt??0));
  const stop=(reason:StopCause)=>{
    cause??=reason;
    for (const c of active) void c.retire();
  };
  // Pause retains this session's verified wire transcript in memory. End,
  // cancellation and clean-room switches release it, including private continuations.
  const sessions=new Map<string,{writer:TraceWriter|undefined;
    adapter:ReturnType<NonNullable<Params['provider']>>|undefined}>();
  const newCalls=(a:Agent)=>{
    let session=sessions.get(a.session);
    if (!session) {
      const writer=trace && sessionTrace(trace,a);
      session={writer,adapter:p.provider?.(a,writer)};
      sessions.set(a.session,session);
    }
    const c=new Calls(book,binding,session.adapter??p.ask!,now,p.probe,session.writer);
    active.add(c);
    c.require(expired=>!cause && (!switching || switching.by.session===a.session) && permitted(p.finishPair?expired:undefined));
    return c;
  };
  const close=async(c:Calls)=>{await c.retire();active.delete(c);};
  const floor=()=>{
    if (root.diagnostic) return plan.first;
    const status=p.submissionStatus?.();
    return plan.prefix+(status?Buffer.byteLength(','+JSON.stringify({role:'user',timestamp:0,content:status})):0);
  };
  function resumeInput(x:Solver) {
    const {messages:history,checkpoint,outputs,briefs}=x.history!;
    const reader={...memory.reader,workerId:x.agent.worker,branchId:x.agent.branch,
      id:options.readerId??'solver:'+x.agent.branch};
    const invalid=checkpoint?.board && !currentRefs(sessionView(x.agent),checkpoint.board) ||
      !store.validHistory(reader,outputs,briefs);
    const messages=invalid?history.slice(0,2):history.slice();
    const brief=memory.previewBrief(reader,invalid?'compaction':'main');
    if (brief) messages.push({role:'user',timestamp:0,content:brief});
    const status=p.submissionStatus?.();
    if (status) messages.push({role:'user',timestamp:0,content:status});
    const notices=board.notices(x.agent.session,visibleReads(x,messages),sessionView(x.agent));
    if (notices.length) messages.push({role:'user',timestamp:0,content:JSON.stringify({notices})});
    const actual=normalizeContext({messages});
    const adapter=sessions.get(x.agent.session)?.adapter;
    if(invalid)adapter?.summary?.(undefined);
    return adapter?adapter.inputSize(actual):Buffer.byteLength(JSON.stringify(actual.messages));
  }
  function protectedInput() {
    if(o.perspective && s.solvers[0]?.history)return Math.max(floor(),resumeInput(s.solvers[0]));
    const candidate=branchSlots()<=0 && paused()[0];
    // When no fresh branch can be created the open-task prefix alone
    // underestimates the mandatory cost of resuming a paused transcript.
    return candidate ? Math.max(floor(),resumeInput(candidate)) : floor();
  }
  function openBlock(input=floor()):StopCause|undefined {
    if (!scope.price) return 'metering_error';
    if (state().rounds>=(scope.limits.maxRounds??Infinity)) return 'round_limit';
    const need=upperBound(scope.price,input,scope.flexibleOutput?1:scope.limits.maxOutputTokens);
    if (need.tokens>scope.limits.contextWindow) return 'window_exhausted';
    const balance=book.balance(job);
    for (const k of ['micros','tokens'] as const) {
      if (need[k]>balance[k].settled!) return 'budget_exhausted';
      if (need[k]>balance[k].reconciled!) return 'metering_error';
    }
    // Temporary contention is resolved by Calls under the original deadline.
  }
  function resumeBlock(x:Solver,allowTrim=true) {
    const blocked=openBlock(resumeInput(x));
    // A continuation can still trim its brief or compact an oversized window.
    // Leave that decision to Pi on paths which already allow it.
    return allowTrim && blocked==='window_exhausted'?undefined:blocked;
  }
  const event=(change:Change)=>{
    const seq=inbox.push(change);
    trace?.write('team_event',{seq,...change});
  };
  function notifyReaders() {
    for(const n of s.board.notices.filter(n=>!n.delivered)){
      // Automatic delivery owes the Solver a correction on its next turn,
      // but does not subscribe the manager to another wake.
      if(o.showAdvice && s.board.consumed.some(x=>x.session===n.session && x.advice==='auto' &&
          x.item.id===n.item.id && x.item.rev===n.item.rev))continue;
      const key=digest(n);
      if(!s.inbox.events.some(e=>e.key===key))event({key,kind:'invalidated',session:n.session,object:n.item.id});
    }
  }
  // Watchdogs only check permission. At a scheduling boundary retire the
  // exact projection, then let the normal revision and delivery rules run.
  function syncFacts() {
    if (!o.shareFacts)return;
    const edits=corrections();
    if(!edits)throw new Refusal('authorization');
    if(!edits.length)return;
    for(const {item,correction} of edits){
      const ref=board.write(sessionView(s.manager),{id:item.id,previous:item.rev,kind:'fact',archived:true,
        title:'待核对',paragraphs:[{text:JSON.stringify(correction),basis:[]}]});
      event({key:digest(ref),session:s.manager.session,kind:'fact',object:item.id});
    }
    notifyReaders();
    save();
  }
  function projectFacts(session:string) {
    for (const fact of sharedFacts()) {
      const object='fact/'+fact.id;
      const prior=board.get(sessionView(s.manager),object);
      const text=JSON.stringify({id:fact.id,rev:fact.rev,status:fact.status,assertion:fact.assertion,
        appliesTo:fact.conditions.appliesTo,reopenWhen:fact.conditions.reopenWhen,
        citations:fact.citations.map(({quote,...range})=>({...range,readable:!!quote}))});
      if (prior?.paragraphs[0]?.text===text) continue;
      const ref=board.write(sessionView(s.manager),{id:object,kind:'fact',title:fact.topic,
        previous:prior?.rev??0,paragraphs:[{text,basis:[]}]});
      event({key:digest(ref),session,kind:'fact',object});
    }
  }
  const queue=(author:string,mode:Consultation['mode'],question:string,evidence:Ref[],contested?:Ref)=>{
    const refs=[...new Map(evidence.map(r=>[digest(reference(r)),reference(r)])).values()]
      .sort((a,b)=>a.id.localeCompare(b.id)||a.rev-b.rev);
    const id=digest([mode,question,refs,...(contested?[contested]:[])]);
    const prior=s.consultations.find(c=>c.id===id);
    if (prior) return prior;
    const c:Consultation={id,author,mode,question,evidence:refs,status:'queued',...(contested && {contested})};
    if (!o[mode]) { c.status='unavailable'; c.reason='disabled'; }
    s.consultations.push(c);
    log('consultation',c);
    return c;
  };

  if (!saved) {
    if (o.management) {
      book.standby(binding,s.manager);
      if(reset)projectFacts(s.manager.session);
      log(reset?'manager_rebuilt':'standby',{agent:s.manager});
    }
    if (reset) {
      s.inbox.cost=cost();
      revision=store.startCleanTeam(book,binding,JSON.stringify(s),options.retainUntil!,o.storageBytes);
    } else save();
  } else {
    // A handed-off request is never repeated. The caller already fenced the
    // preceding epoch and reconciled effects before allowing a takeover.
    for (const c of s.consultations) if (c.status==='running') {
      c.status='unavailable'; c.reason='interrupted';
    }
    if (s.wake) {
      const {action,arranged}=s.wake;
      if (arranged && book.effects(job).some(e=>e.id===arranged.effect && e.kind==='arrange' && e.state==='done')) {
        finishWake(arranged.decision);
      } else if (action && attempts().some(a=>a.action===action && a.submitted)) {
        inbox.acknowledge(s.wake.ids,s.inbox.subscriptions,s.wake.ids,'interrupted',now(),cost());
      }
      delete s.wake;
    }
    for (const x of ongoing()) {
      // A committed summary belongs to this session but is not a Solver decision.
      // The ledger separately blocks takeover of any unresolved auxiliary request.
      const last=attempts().findLast(a=>a.purpose==='main' && a.agent?.session===x.agent.session && a.submitted);
      if (last && (last.action!==x.last || !last.delivered)) throw new Error('Incomplete decision');
    }
    save();
  }

  const readOwner=(t:ToolContext):ReadState=>t.solver??(t.agent.role==='management'?s:t);
  // A fact can be corrected while Pi is summarizing. Include pending
  // retirements in the read-only gate without publishing in a watchdog.
  function currentRefs(view:View,refs:Ref[]) {
    const edits=o.shareFacts?corrections():[];
    return !!edits && !board.stale(view,refs,edits.map(e=>e.item));
  }
  // Only the removed exchanges and the advisor index in the actual prefix
  // contribute board revisions. Prior summaries carry their own dependencies.
  function summaryScope(t:ToolContext,index:()=>PresentedRef[]=()=>[]):BoardScope {
    return {
      select:dropped=>[
        ...visiblePairs(readOwner(t).retainedReads,dropped).flatMap(([,refs])=>refs),
        ...(dropped.some(m=>m.role==='user')?index().filter(r=>!r.pending).map(reference):[]),
      ],
      current:refs=>currentRefs(sessionView(t.agent,t.agent.role==='independent' && !t.consultation?.preliminary),refs),
    };
  }
  function operate(t:ToolContext,name:TeamTool,args:Record<string,unknown>,action:string,id:string):unknown {
    const {agent:a,solver,consultation:c}=t;
    syncFacts();
    const v=sessionView(a,a.role==='independent' && !c?.preliminary);
    const stage=(refs:PresentedRef[])=>{
      if(refs.length)(readOwner(t).pendingReads??=[]).push([id,refs]);
    };
    // Authored text appears in the tool call even without a later read.
    // Pin it for compaction without counting publication as consumption.
    const retain=(ref:Ref)=>{
      if(scope.features?.allowCompaction)(readOwner(t).retainedReads??=[]).push([id,[ref]]);
    };
    const emit=(kind:Change['kind'],object?:string,detail?:string)=>
      event({key:action,kind,session:a.session,...(object && {object}),...(detail && {detail})});
    switch (name) {
      case 'board_read': {
        const rows=board.read(v,args);
        stage(rows.map(r=>({...presented(r),...(o.showAdvice && solver && r.kind==='advice' &&
          !r.pending && {advice:r.paragraphs?'read' as const:'index' as const})})));
        return rows;
      }
      case 'explore': {
        if (o.maxBranches===undefined || !solver || solver.switch || a.role!=='main')
          throw new Error('No serial exploration grant');
        const slots=branchSlots();
        const ready=paused().filter(x=>x.agent.worker===a.worker);
        if (args.op==='list') return {remaining:slots,checkpoints:s.checkpoints??[],
          paused:ready.map(x=>({session:x.agent.session,goal:x.goal}))};
        if (args.op==='checkpoint') {
          const publication=files?.index().findLast(item=>item.branch===a.branch);
          const point={id:action,session:a.session,...(solver.goal && {goal:solver.goal}),
            ...(publication && {inherit:{branch:a.branch,snapshot:publication.snapshot}})};
          (s.checkpoints??=[]).push(point);
          return point;
        }
        if (s.pending || p.remaining()<=0 || openBlock()) throw new Error('Switch unavailable');
        if (args.op==='fork') {
          const point=s.checkpoints?.find(c=>c.id===args.checkpoint);
          if (!point || !slots) throw new Error('Checkpoint unavailable');
          if (point.inherit) files!.prepare(point.inherit);
          s.pending={op:'start',direct:action,reason:'fork',...(point.inherit && {inherit:point.inherit}),
            ...(point.goal && {goal:point.goal})};
        } else if (args.op==='return') {
          const target=ready.find(x=>x.agent.session===args.session);
          if (!target || digest(target.history)!==target.checksum || resumeBlock(target)) throw new Error('Resume unavailable');
          s.pending={op:'resume',direct:action,session:target.agent.session,reason:'return'};
        } else throw new Error('Unknown operation');
        solver.switch='pause';
        return {registered:true,action};
      }
      case 'share_fact': {
        if (!o.shareFacts || !solver || a.role!=='main') throw new Error('Missing publication grant');
        const reader={trialId,id:'solver:'+a.branch,workerId:a.worker,branchId:a.branch};
        const fact=store.share(trialId,readText(args.id),a.session,{reader,rev:integer(args.rev,1),
          ...(o.privateWork && {originalSources:plan.sources})});
        projectFacts(a.session);
        return {...reference(fact),scope:fact.scope,object:'fact/'+fact.id};
      }
      case 'evidence_read': {
        if (!o.shareFacts) throw new Error('Missing publication grant');
        const item=board.require(v,{id:readText(args.id),rev:integer(args.rev,1)});
        if (item.kind!=='fact'||board.stale(v,[item])) throw new Error('Stale fact');
        const ref=JSON.parse(item.paragraphs[0]!.text) as Ref;
        const fact=sharedFacts().find(f=>f.id===ref.id && f.rev===ref.rev);
        const citation=fact?.citations[integer(args.citation)];
        if (!citation?.quote) throw new Error('Unavailable citation');
        stage([reference(item)]);
        return {...citation,fact:reference(ref)};
      }
      case 'published_files':
        if (shared && t.workspace && t.local && solver) return shared.selected(args,a,t.workspace,t.local);
        if (!files) throw new Error('Unavailable files');
        return files.read(args);
      case 'goal': {
        const basis=args.basis as Ref[];
        const ref=board.record(v,a.role==='main'?'goal':'proposal',readText(args.question),
          args.related?readText(args.related):'open',basis);
        if (solver) {solver.goal=ref.id;emit('goal',ref.id);}
        return ref;
      }
      case 'page_write': {
        const ref=board.write(v,{kind:'page',id:'page/'+readText(args.id).replace(/^page\//,''),
          previous:integer(args.previous),title:readText(args.title),paragraphs:args.paragraphs as Paragraph[],
          links:args.links as string[],archived:args.state==='archived'});
        if(args.state!=='archived')retain(ref);
        notifyReaders();
        return ref;
      }
      case 'publish': {
        const id='artifact/'+a.branch+'/'+readText(args.name);
        const from=args.from as Ref|undefined;
        let text=readText(args.content);
        if (from) {
          const item=board.require(v,from);
          if (item.kind!=='artifact' || item.archived) throw new Error('Unpublished');
          text=item.paragraphs[0]!.text;
        }
        const ref=board.write(v,{kind:'artifact',id,title:readText(args.name),previous:integer(args.previous),
          paragraphs:[{text,basis:[]}],...(from && {target:from})});
        retain(ref);
        emit('artifact',id);
        return {...ref,version:digest([ref,text]),publication:'committed',verified:false};
      }
      case 'signal': {
        if (!solver || solver.switch) throw new Error('Not active');
        if (args.kind==='progress') {
          if (!o.signalProgress) throw new Error('Unsupported progress update');
          // The author's explicit message is the entire disclosure. Do not
          // copy the private activity, goal, workspace or command result.
          event({key:action,kind:'progress',session:a.session,detail:readText(args.reason),classification:'author_opinion'});
          return {registered:true};
        }
        const kind=args.kind as 'help'|'handoff'|'end';
        emit(kind,solver.goal,readText(args.reason));
        if (kind!=='help') solver.switch=kind==='end'?'end':'pause';
        return {registered:true};
      }
      case 'dispute': {
        const target=args.target as Ref, refs=args.evidence as Ref[];
        const contested=board.require(v,target);
        if (!refs.length || refs.some(r=>!['fact','source','attempt','artifact'].includes(board.require(v,r).kind)))
          throw new Error('Missing evidence');
        const reason=readText(args.reason);
        const ref=board.record(v,'dispute',contested.title,reason,refs,target);
        const revision=reference(contested);
        const request=queue(a.session,'independent',JSON.stringify([revision,reason]),refs,revision);
        emit('dispute',ref.id);
        return {ref,id:request.id,status:request.status};
      }
      case 'consult': {
        const mode=args.mode as Consultation['mode'];
        if (!o[mode]) throw new Error('Unavailable');
        const refs=args.evidence as Ref[];
        refs.forEach(r=>board.require(v,r));
        const request=queue(a.session,mode,readText(args.question),refs);
        return {id:request.id,status:request.status};
      }
      case 'compare': {
        if (!c || c.preliminary) throw new Error('Already compared');
        c.preliminary=readText(args.preliminary);
        t.compared=t.action();
        const full=sessionView(a);
        const disputes=s.board.records.filter(r=>r.kind==='dispute' && r.target);
        const explanations=disputes.flatMap(r=>[...board.read(full,reference(r)),...board.read(full,r.target!)]);
        const interpretations=board.read(full);
        stage([...interpretations,...explanations].map(presented));
        return {question:c.question,evidence:c.evidence,interpretations,explanations};
      }
      case 'advice': {
        if (!c || c.mode==='independent' && !o.perspective && (!c.preliminary || t.compared===t.action()))
          throw new Error('Compare first');
        if(o.perspective)c.basis=readText(args.basis);
        // A review applies to the exact disputed revision. Keep that dependency
        // separate from the counterevidence until the blind comparison is over.
        const target=c.contested;
        const basis=target && !c.evidence.some(r=>r.id===target.id && r.rev===target.rev)
          ? [...c.evidence,target] : c.evidence;
        c.answer=board.record(v,'advice',readText(args.finding),readText(args.verify),basis);
        c.status='answered';
        t.done=true;
        return c.answer;
      }
      case 'disposition': {
        const record=s.consultations.find(x=>x.id===args.advice && x.status==='answered');
        if (!record?.answer) throw new Error('Unknown advice');
        return board.record(v,'disposition',readText(args.decision),readText(args.reason),[record.answer]);
      }
      case 'arrange': {
        const {proposal,...decision}=args;
        const d=decision as Decision;
        const direct=proposal as {question:string;basis?:Ref[]}|undefined;
        if (direct!==undefined && (o.passProposal!=='direct' || d.op!=='wait' || d.goal!==undefined))
          throw new Error('Unavailable proposal');
        if (!s.wake || s.wake.action!==t.action()) throw new Error('No active wake');
        if (d.op==='start' || d.op==='resume') {
          // A new branch allowance does not provide a concurrent Solver slot.
          // Reject before checkpointing an assignment that apply() would drop.
          if (!solverSlots()) throw busySolver;
          if (s.pending?.direct || p.remaining()<=0) throw new Error('Unavailable assignment');
        }
        if (d.op==='start' && branchSlots()<=0) throw new Error('Branch limit');
        readText(d.reason);
        d.subscribe?.forEach(readText);
        if (d.afterSec!==undefined) integer(d.afterSec*1000,1);
        if (d.afterMicros!==undefined) integer(d.afterMicros,1);
        if (d.inherit!==undefined) {
          if (!files || d.op!=='start') throw new Error('Unavailable inheritance');
          files.prepare(d.inherit);
        }
        if (d.goal && (!['goal','proposal'].includes(board.get(v,d.goal)?.kind??'') ||
            board.stale(v,[board.get(v,d.goal)!]))) throw unknownGoal;
        if (d.op==='resume' && !s.solvers.some(x=>x.agent.session===d.session && x.state==='paused' && x.history))
          throw new Error('Not resumable');
        if ((d.op==='pause'||d.op==='end') && !ongoing().some(x=>x.agent.session===d.session))
          throw new Error('Unknown solver');
        if (d.defer?.some(i=>!s.wake?.ids.includes(i))) throw new Error('Unknown event');
        let target:Solver|undefined;
        if (o.passProposal && d.op==='wait' && (d.goal || direct)) {
          target=ongoing()[0];
          if (!target || target.switch || d.session!==undefined && d.session!==target.agent.session)
            throw new Error('Unavailable proposal');
          if (direct) {
            // Check the intended reader and every dependency before publishing.
            // The durable decision keeps the same reference as a two-step wait.
            const basis=direct.basis??[];
            if (!currentRefs(v,basis) || !currentRefs(sessionView(target.agent),basis))
              throw new Error('Unavailable proposal');
            const ref=board.record(v,'proposal',readText(direct.question),'open',basis);
            retain(ref);
            d.goal=ref.id;
          } else {
            const item=board.get(v,d.goal!);
            if (item?.kind!=='proposal' || item.author!==a.session) throw new Error('Unavailable proposal');
          }
        }
        t.decision=structuredClone(d);
        // Bind at registration, so a later handoff cannot redirect this question.
        if(target)t.decision.session=target.agent.session;
        // Save the approved payload before the runtime commits its effect.
        // Recovery applies it only with the matching completed effect.
        s.wake.arranged={effect:action,decision:t.decision};
        t.done=true;
        return {registered:true};
      }
    }
  }

  // Recheck the complete unpaginated request, after every existing tail
  // and any summary. Leave the same main reservation as Ledger.reserve.
  function resumeMarker(t:ToolContext,hasHistory:boolean):{resumption?:Resumption} {
    const {role}=t.agent;
    if(!o.showResumption || !hasHistory || clean || (role!=='main' && role!=='management'))return {};
    t.resuming=true;
    return {resumption:(action,base,manifest,protectInput)=>{
      if(!t.resuming || !scope.price)return;
      const grant=state().grants.find(g=>g.purpose===role);
      if(!planOutbound([...manifest,{category:'metadata',versions:[]}],grant,scope.recipient,role,now()).ok)return;
      const content=JSON.stringify({resumed:true,role});
      const context=normalizeContext({messages:[...base.messages,{role:'user',timestamp:0,content}]});
      // An interrupted, demonstrably unsent action must keep its frozen
      // payload. The original marker may have preceded an advice appendix.
      if(unsent?.action===action && digest(context)!==unsent.payload &&
          !adviceAppendix(t).advice?.(action,context,manifest))return;
      const input=Math.max(t.calls.inputSize(context,false),t.calls.inputSize(context));
      const output=scope.limits.maxOutputTokens;
      const need=upperBound(scope.price,input,output);
      const reserve=role==='management'?upperBound(scope.price,Math.max(plan.prefix,protectInput??plan.first),output):
        {micros:0,tokens:0};
      const balance=book.balance(job);
      if(need.tokens>scope.limits.contextWindow || reserve.tokens>scope.limits.contextWindow ||
          need.tokens>balance.tokens.available!-reserve.tokens || need.micros>balance.micros.available!-reserve.micros)return;
      return {context,content};
    }};
  }
  // Project just the submission checkpoint, without consuming a reference,
  // touching a lease, marking a notice or holding space for future tool turns.
  function canRecordAdvice(t:ToolContext,view:View,actual:Message[],ref:Ref) {
    const x=t.solver!,session=t.agent.session;
    // Attempt and session IDs are both UUIDs. Use the identical encoded
    // width when the successor's first attempt has not been allocated yet.
    const owner={...x,started:x.started??session};
    const projected={...s,board:structuredClone(s.board),solvers:s.solvers.map(a=>a===x?owner:a)};
    if(projected.gap?.successor===session)delete projected.gap;
    const copy=new Board(projected.board);
    const visible=visibleReads(owner,actual);
    const issued=copy.notices(session,visible,view);
    recordReads(copy,owner,view,actual,[...t.reads,{...ref,advice:'auto'}],visible,issued);
    // A newly invalidated read may enqueue a wake, whose size is not part
    // of the optional appendix. Leave the whole turn to mandatory traffic.
    return projected.board.notices.length===s.board.notices.length &&
      Buffer.byteLength(JSON.stringify(projected))<=o.storageBytes;
  }
  function adviceAppendix(t:ToolContext):Pick<SessionPort,'advice'> {
    if(!o.showAdvice || clean || !t.solver || t.agent.role!=='main')return {};
    const view=sessionView(t.agent),session=t.agent.session;
    return {advice:(action,base,manifest)=>{
      if(!scope.price || managing || ongoing().length!==1)return;
      const items=[derived('brief',plan.sources),derived('output',plan.sources)];
      const grant=state().grants.find(g=>g.purpose==='main');
      if(!planOutbound([...manifest,...items,{category:'metadata',versions:[]}],grant,scope.recipient,'main',now()).ok)return;
      const pending=visibleReads(t.solver!,base.messages);
      const candidates=s.consultations.flatMap(c=>c.status==='answered' && c.answer && o[c.mode] ?
        [{ref:c.answer,proposal:false,...(o.perspective && c.basis && {basis:c.basis})}]:[]);
      // Existing consultant replies keep priority. The title is the full
      // question, including when it was already delivered in a board index.
      if(o.passProposal && t.solver?.proposal)candidates.push({ref:t.solver.proposal,proposal:true});
      for(const {ref,proposal,basis} of candidates) {
        if(pending.some(r=>(proposal || r.advice==='read') && r.id===ref.id && r.rev===ref.rev) ||
            s.board.consumed.some(x=>x.session===session && (proposal || x.advice) &&
              x.item.id===ref.id && x.item.rev===ref.rev))continue;
        const item=board.get(view,ref.id);
        if(!item || item.kind!==(proposal?'proposal':'advice') || proposal && item.author!==s.manager.session ||
            item.rev!==ref.rev || !item.paragraphs[0])continue;
        const valid=()=>!board.withheldAdvice(view,ref) && currentRefs(view,[ref]);
        if(!valid())continue;
        const message=proposal?{proposal:{...reference(item),classification:'author_opinion',
          author:'management',question:item.title,basis:item.paragraphs[0].basis}}:
          {advice:{...reference(item),classification:'author_opinion',
          finding:item.title,verify:item.paragraphs[0].text,basis:basis??item.paragraphs[0].basis}};
        // Keep the complete proposal if the optional reply hint does not fit.
        // Recovery may only replay the exact variant previously reserved.
        let selected;
        for(const reply of proposal && (o.signalProgress==='reply' || o.signalProgress==='command')?[false,true]:[false]){
          const content=JSON.stringify(reply?{...message,replyHint:
            '管理者看不到私有计算。可同轮用 signal，kind 选 progress，reason 简述核对结果、排除条件或疑点。'}:message);
          const context=normalizeContext({messages:[...base.messages,{role:'user',timestamp:0,content}]});
          if(unsent?.action===action && digest(context)!==unsent.payload)continue;
          let input=Math.max(t.calls.inputSize(context,false),t.calls.inputSize(context));
          if(o.advicePages && input+scope.limits.maxOutputTokens>scope.limits.contextWindow)
            input=sessions.get(session)?.adapter?.adviceSize?.(context)??input;
          const need=upperBound(scope.price,input,scope.limits.maxOutputTokens),balance=book.balance(job);
          if(need.tokens>scope.limits.contextWindow || need.tokens>balance.tokens.available! ||
              need.micros>balance.micros.available! || !canRecordAdvice(t,view,context.messages,ref))break;
          selected={context,content};
        }
        if(selected)return {...selected,items,valid,submitted:()=>t.reads.push({...ref,advice:'auto'})};
      }
    }};
  }
  function recordSent(t:ToolContext,id:string,actual:Message[],issued:typeof s.board.notices) {
    delete t.resuming;
    measure(t.agent,id,actual);
    const owner=readOwner(t), visible=visibleReads(owner,actual);
    const before=s.board.notices.length;
    const view=sessionView(t.agent,t.agent.role==='independent' && !t.consultation?.preliminary);
    const staged=t.reads.splice(0);
    recordReads(board,owner,view,actual,staged,visible,issued);
    if(s.board.notices.length!==before)notifyReaders();
    if(o.showAdvice && t.solver) {
      // Count a submitted request once per channel. The board also tracks
      // revisions for corrections, which is not a record of explicit reads.
      const proposal=o.passProposal && staged.some(r=>r.advice==='auto' && r.id===t.solver!.proposal?.id);
      return {...(proposal && {proposal:true}),automatic:!proposal && staged.some(r=>r.advice==='auto'),
        manual:visible.some(r=>r.advice==='read'),
        index:visible.some(r=>r.advice==='index')};
    }
  }
  function recordReads(target:Board,owner:ReadState,view:View,actual:Message[],reads:PresentedRef[],
      visible:PresentedRef[],issued:typeof s.board.notices) {
    target.consume(view.agent.session,[...reads,...visible],view,issued);
    if(scope.features?.allowCompaction && (owner.pendingReads || owner.retainedReads)){
      const retained=visiblePairs<PresentedRef>([...(owner.retainedReads??[]),...(owner.pendingReads??[])],actual)
        .map(([id,refs]):[string,Ref[]]=>[id,refs.filter(r=>!r.pending).map(reference)]).filter(([,refs])=>refs.length);
      if(retained.length)owner.retainedReads=retained;
      else delete owner.retainedReads;
    }
    delete owner.pendingReads;
  }
  function tools(t:ToolContext) {
    return teamTools(o,t.agent.role,async(name,id,args,signal)=>{
      if (!t.allowed() || t.done || signal?.aborted || !available()) return errorResult();
      if (o.privateWork && (name==='arrange'||name==='explore') && Object.hasOwn(args,'inherit')) return errorResult();
      const action=digest([t.agent.session,t.action(),id]);
      const publishing=name==='publish_file';
      if (publishing && (!shared || !t.workspace || !t.solver || Object.keys(args).length!==2)) return errorResult();
      const head=publishing?book.workState(binding,inspectWorkspace(t.workspace!)).head:undefined;
      const input=publishing?{path:args.path,version:args.version}:args;
      if (book.beginEffect(binding,action,name,input,head,t.agent)!=='execute') return errorResult();
      let result,publication:PublishedFile|undefined;
      try {
        if (publishing) publication=book.publishable(binding,t.agent,input);
        const value=publication??operate(t,name,args,action,id);
        result=teamResult(value);
      } catch (e) {
        // Only describe public arguments, never the existence of a hidden object.
        result=errorResult(o.handoffHints && name==='arrange' ?
          e===unknownGoal ? unavailableAssignment : e===busySolver ? occupiedSolver : undefined : undefined);
      }
      try {
        save();
        if (!book.endEffect(binding,action,digest(result),undefined,undefined,publication)) throw new Error('Unsettled effect');
      } catch {stop('safety_stop');return errorResult();}
      if (!('isError' in result)) t.calls.toolResult(id,result.content[0]!.text);
      t.calls.trace?.write('team_tool',{action,roundId:t.action(),name,args,result});
      return result;
    });
  }

  async function advisor(t:ToolContext,input:{index:PresentedRef[]}&Record<string,unknown>,deadline:number,history:Message[]) {
    let action='';
    t.action=()=>action;
    let issued:typeof s.board.notices=[];
    const notices=(messages:Message[])=>{
      if(o.perspective)return '';
      syncFacts();
      const view=sessionView(t.agent,t.agent.role==='independent' && !t.consultation?.preliminary);
      issued=board.notices(t.agent.session,visibleReads(readOwner(t),messages),view);
      return issued.length?JSON.stringify({notices:issued}):'';
    };
    const failure=await advise({calls:t.calls,agent:t.agent,tools:tools(t),task,input,history,notices,
      ...resumeMarker(t,history.length>0),
      board:summaryScope(t,()=>input.index),refresh:()=>{
        syncFacts();
        input.index=board.read(sessionView(t.agent,t.agent.role==='independent' && !t.consultation?.preliminary));
        t.reads=input.index.map(presented);
      },
      ...(t.agent.role==='management' && {manager:s}),stop:()=>!!t.done,floor:protectedInput,valid:()=>available() && t.allowed(),
      deadline,now,save,turn:id=>{
        action=id;
        t.calls.trace?.round(state().rounds,id);
        if (s.wake && t.agent.role==='management') s.wake.action=id;
        save();
      },submitted:(id,actual)=>{
        recordSent(t,id,actual,issued);
        trace?.write('team_delivery',{agent:t.agent,action,requestId:id});
        save();
      }});
    if (failure) log('auxiliary_failed',{agent:t.agent,failure});
    return failure;
  }

  async function consult(c:Consultation,deadline:number) {
    if (c.status!=='queued' || !available()) return;
    syncFacts();
    const a=agent(c.mode,randomUUID());
    const v=sessionView(a,c.mode==='independent');
    book.enterSession(binding,a);
    const calls=newCalls(a);
    const index=o.perspective?[]:board.read(v);
    const t:ToolContext={agent:a,calls,consultation:c,action:()=>'',reads:index.map(presented),
      allowed:()=>now()<deadline};
    c.status='running';
    save();
    try {
      const failure=await advisor(t,o.perspective?{index,publicText:perspectiveMaterials(task,!!p.workspace.raw)}:
        {index,...(files && {published:files.index()}),
        ...(c.mode==='planning' && {question:c.question,evidence:c.evidence})},deadline,[]);
      if (!c.answer) { c.status='unavailable'; c.reason=failure??'no_advice'; }
      log('consulted',{agent:a,...c});
      save();
    } finally {previousInputs.delete(a.session);sessions.delete(a.session);await close(calls);book.leaveSession(binding,a,'ended');}
  }

  async function wake(deadline:number,followup?:Consultation) {
    syncFacts();
    const changes=inbox.wake(now(),cost(),o);
    if ((!changes.length && !followup) || !available() || now()>=deadline) return;
    const a=s.manager;
    book.enterSession(binding,a);
    const calls=newCalls(a);
    const ids=changes.map(e=>e.seq);
    s.wake={ids,cost:cost(),at:now()};
    const index=board.read(sessionView(a));
    const t:ToolContext={agent:a,calls,action:()=>'',allowed:()=>now()<deadline,reads:index.map(presented)};
    log('wake',{agent:a,ids,deadline});
    save();
    try {
      const failure=await advisor(t,{changes,index,...(files && {published:files.index()}),
        ...(o.handoffHints && {branchSlots:Math.max(0,branchSlots()),solverSlots:solverSlots()}),
        solvers:s.solvers.map(x=>({session:x.agent.session,state:x.state,goal:x.goal,
          ...(o.handoffHints && {resumable:x.state==='paused' && !!x.history})})),
        // The question already names the disputed revision. The structured
        // copy is only for checking dependencies when recording the reply.
        consultations:s.consultations.map(({contested,...entry})=>entry),
        resources:{remaining:book.balance(job),solveAt:scope.solveAt,submissions:p.remaining()}},
        deadline,s.history);
      const d=t.decision;
      finishWake(d,d?undefined:failure);
      return d;
    } finally {await close(calls);book.leaveSession(binding,a,'paused');}
  }

  // One application of a structured decision, never a plan inferred from
  // text. A pause takes effect only after Pi has committed the whole turn.
  function finishWake(d:Decision|undefined,failure?:string) {
    const {ids,at,cost:before}=s.wake!;
    const subscriptions=d?.subscribe??s.inbox.subscriptions;
    inbox.acknowledge(ids,subscriptions,failure?ids:d?.defer??[],failure??d?.reason??'handled',at,before,d);
    delete s.wake;
    // The read cursor and the exact dispatch are one checkpoint revision.
    apply(d);
    save();
    log('wake_end',{ids,decision:d,subscriptions,failure});
  }
  function apply(d:Decision|undefined) {
    if (!d || !available() || s.pending?.direct) return;
    const x=s.solvers.find(x=>x.agent.session===d.session);
    if (o.passProposal && d.op==='wait' && d.goal && x?.state==='running' && !x.switch) {
      const item=board.get(sessionView(x.agent),d.goal);
      if (item?.kind==='proposal' && item.author===s.manager.session && currentRefs(sessionView(x.agent),[item]))
        x.proposal=reference(item);
    } else if (d.op==='pause'||d.op==='end') {
      if (x?.state==='running') x.switch=d.op;
    } else if (d.op==='resume' || d.op==='start') {
      if (solverSlots()>0 && p.remaining()>0) {
        s.pending=d;
      }
    }
  }
  async function manage(idle:boolean,deadline:number) {
    if (!o.management || !available()) return;
    const requests=s.consultations.filter(c=>c.status==='queued');
    for (const c of requests) await consult(c,deadline);
    const d=await wake(deadline);
    if (!available() || now()>=deadline) return;
    if (idle && d?.op==='no_direction' && o.independent && !requests.length &&
        !s.consultations.some(c=>c.status==='queued')) {
      const refs=board.read(sessionView(s.manager,true)).map(reference);
      queue(s.manager.session,'independent','开放探索',refs);
    }
    const added=s.consultations.filter(c=>c.status==='queued');
    for (const c of added) await consult(c,deadline);
    if (!available() || now()>=deadline) return;
    if (added.length && (!d || d.op==='no_direction')) await wake(deadline,added.at(-1));
  }

  function supervise(work:Promise<void>) {
    const done=work.catch(()=>stop('safety_stop')).finally(()=>pending.delete(done));
    pending.add(done);
    return done;
  }
  function dispatchManager() {
    if (!o.management || managing || !available() || !inbox.wake(now(),cost(),o).length) return;
    const observed=s.inbox.events.length;
    const until=Math.min(scope.solveAt,now()+o.handoffSec*1000);
    managing=supervise(manage(false,until).then(()=>{
      if (ongoing().length && s.pending && available()) startNext();
    })).finally(()=>{
      managing=undefined;
      // Match a newly installed subscription against the arrivals that
      // raced its snapshot. An unchanged queue, a deferral or the manager's
      // own activity must never turn into a polling loop.
      if (ongoing().length && s.inbox.events.slice(observed).some(e=>e.status==='pending' &&
          e.session!==s.manager.session && e.session!=='system')) dispatchManager();
    });
  }

  // The opportunity belongs to the original Job, never to a new session.
  // A missed or unaffordable turn is skipped. No timer, manager or new Pi loop
  // is started while a previous branch owns a live lease.
  function rotationDecision(x:Solver,direct:string):Decision|undefined {
    const step=rotationWindow(scope.solveAt,Math.max(now(),state().at),plan.rotation);
    const [original,alternate]=s.solvers;
    if(!step || !original || s.pending || s.gap || clean || !x.history || x.switch ||
        (step==='start' ? !!s.rotation || !!alternate || original!==x :
          s.rotation!=='start' || alternate!==x))return;
    s.rotation=step;
    if(!available() || p.remaining()<=0 || now()+(scope.limits.minIntervalMs??0)>=scope.solveAt || openBlock() ||
        book.effects(job).some(e=>e.state==='started') ||
        attempts().some(a=>a.stage!=='settled' && a.stage!=='released'))return;
    if(step==='start')return branchSlots()>0?{op:'start',direct,reason:'scheduled exploration'}:undefined;
    if(original.state!=='paused' || !original.history || original.agent.worker!==x.agent.worker ||
        digest(original.history)!==original.checksum || resumeBlock(original,false))return;
    return {op:'resume',session:original.agent.session,direct,reason:'scheduled return'};
  }

  function startNext() {
    if (!available() || ongoing().length>=o.solvers || p.remaining()<=0) return;
    const blocked=openBlock();
    if (blocked) {if (!ongoing().length) stop(blocked);return;}
    let d=s.pending;
    delete s.pending;
    if (d?.inherit) {
      try {files!.prepare(d.inherit);}
      catch {
        log('inherit_unavailable',{source:d.inherit});
        if (ongoing().length) {save();return;}
        d=undefined;
      }
    }
    const gap=s.gap;
    if (gap?.successor) return;
    if(o.solverRotation){
      // Only a committed, single-use pause permits a change of route. If a
      // checkpoint is restored after its window, resume the same author.
      const [first,other]=s.solvers;
      const fallback=d?.direct===gap?.id && gap?.decided && d?.session===other?.agent.session;
      const owner=d?.op==='start'?first:other;
      if(!gap || !d?.direct || !first || !owner || owner.state!=='paused' || !owner.history ||
          owner.agent.worker!==first.agent.worker || !fallback && (d.direct!==owner.last || d.op!==s.rotation) ||
          d.op==='start' && (other || branchSlots()<=0) ||
          d.op==='resume' && !fallback && d.session!==first.agent.session)
        throw new Refusal('authorization');
      if(!fallback && (rotationWindow(scope.solveAt,Math.max(now(),state().at),plan.rotation)!==d.op ||
          d.op==='resume' && first.history && resumeBlock(first,false)))
        d={op:'resume',session:owner.agent.session,direct:d.direct,reason:'continue same route'};
    }
    let x=d?.op==='resume'?paused().find(y=>y.agent.session===d?.session):undefined;
    if(o.solverRotation && d?.op==='resume' && !x)throw new Refusal('authorization');
    if (x && ongoing().some(y=>y.agent.worker===x!.agent.worker)) return;
    const full=branchSlots()<=0;
    if(x){
      const denied=resumeBlock(x,full || !!d?.direct);
      if(denied && o.solverRotation){stop(denied);return;}
      if(denied)x=undefined;
    }
    if (!x && full) {
      // Confirm a viable target before pinning the handoff to one session.
      let blocked:StopCause='branch_limit';
      for (const candidate of paused()) {
        const reason=resumeBlock(candidate);
        if (!reason) {x=candidate;break;}
        blocked=reason;
      }
      if (!x) {stop(blocked);return;}
      d={op:'resume',session:x.agent.session,reason:'oldest paused'};
    }
    if (x) {
      if (!x.history || digest(x.history)!==x.checksum) throw new Error('Invalid checkpoint');
      x.state='running';
      delete x.switch;
      delete x.pausedAt;
    } else {
      const busy=new Set(ongoing().map(y=>y.agent.worker));
      const worker=s.solvers.find(y=>!busy.has(y.agent.worker))?.agent.worker??randomUUID();
      x=running(agent('main',worker));
      if (d?.inherit) x.inherit=d.inherit;
      s.solvers.push(x);
    }
    if (d?.goal) x.goal=d.goal;
    if (gap) {
      gap.successor=x.agent.session;
      x.agent.handoff=gap.id;
    }
    log('assigned',{agent:x.agent,decision:d??'open'});
    save();
    supervise(solve(x));
  }

  async function idle() {
    if (!o.management && !(o.solverRotation && s.pending?.direct) ||
        !available() || ongoing().length || !p.remaining()) return;
    if (branchSlots()<=0 && !paused().length) {stop('branch_limit');return;}
    const blocked=openBlock();
    if (blocked) {stop(blocked);return;}
    const gap=s.gap??=book.handoff(binding);
    if (gap.successor) return;
    save();
    if (managing) await managing;
    if (!available() || ongoing().length || s.gap!==gap) return;
    if (!gap.decided && !s.pending) {
      gap.decided=true;
      save();
      // A pre-existing manager wake may have consumed this event. Never
      // extend the same handoff by waiting for another empty wake.
      if (scope.solveAt-now()>o.handoffSec*1000 && now()<gap.until) await manage(true,gap.until);
    }
    if (available() && !ongoing().length && s.gap===gap) startNext();
  }

  async function solve(x:Solver) {
    let transfer:Decision|undefined;
    const a=x.agent;
    const primary=a.branch===binding.branch;
    const workspace=primary || !plan.work ? p.workspace : book.workProof(binding,a.branch,a.worker)?
      book.solverWorkspace(binding,a):p.createWorkspace();
    book.enterSession(binding,a,plan.work?inspectWorkspace(workspace):undefined);
    const calls=newCalls(a);
    const {parent,...common}=options;
    const previous=clean?.by.worker===a.worker?clean.by.branch:a.worker===binding.worker?parent:undefined;
    const local=primary?memory:new SolverMemory(store,{
      ...common,...(previous && {parent:previous}),
      workerId:a.worker,branchId:a.branch,runId:randomUUID(),workspace:workspace.generation,
      active:()=>!cause && (!switching || switching.by.session===a.session) && permitted() &&
        !calls.signal.aborted && x.state==='running',
    });
    // A final optional handoff review must leave the successor admissible.
    // Bind even the primary reader to this session's authorization and trace.
    local.options.call=(purpose,action,value,refs,signal,limit)=>
      isolatedRequest(calls,purpose,action,value,refs.length?refs:plan.sources,signal,[],limit,
        switching?floor():undefined,isMemoryPurpose(purpose)?a:undefined);
    const adapter=sessions.get(a.session)?.adapter;
    if (adapter) local.options.queryRoom=adapter.queryRoom;
    let round='';
    const t:ToolContext={agent:a,calls,solver:x,...(shared && {workspace,local}),action:()=>round,reads:[],allowed:()=>x.state==='running' && !x.switch};
    const view=sessionView(a);
    // A visible assignment, proposal or inherited checkpoint alone does not
    // establish that this Solver created the goal in its current branch.
    const currentBoardGoal=(ref:Ref)=>{
      if (x.goal!==ref.id || !t.allowed() || !available() || scope.trial!==trialId ||
          a.role!=='main' || a.branch!==local.reader.branchId || a.worker!==local.reader.workerId) return false;
      const item=board.get(view,ref.id);
      if (item?.kind!=='goal' || item.author!==a.session || !currentRefs(view,[ref])) return false;
      const receipt=digest(teamResult(reference(item)));
      // A return changes the handoff ID, not the author of the settled goal.
      return book.effects(job).some(e=>e.kind==='goal' && e.state==='done' &&
        e.result===receipt && e.agent?.role===a.role && e.agent.session===a.session &&
        e.agent.worker===a.worker && e.agent.branch===a.branch);
    };
    // Project a reference, never the bytes or a success claim. Readers must
    // resolve the exact snapshot against current authorization on every read.
    const publishFiles=()=>{
      if (!files) return;
      for (const publication of files.index()) {
        if (publication.branch!==a.branch) continue;
        const id='snapshot/'+publication.snapshot;
        if (board.get(view,id)) continue;
        board.write(view,{kind:'artifact',id,previous:0,title:'work/'+publication.sequence,
          paragraphs:[{text:JSON.stringify(publication),basis:[]}]});
        event({key:publication.snapshot,kind:'artifact',session:a.session,object:id});
      }
    };
    let issuedNotices:typeof s.board.notices=[];
    const tail=(messages:Message[])=>{
      if (o.solverRotation) {
        // Recheck publications on arrival, including when the original
        // Solver returns. The private history only belongs to its author.
        const directory=s.gap?.successor===a.session?shared?.directory(a):undefined;
        return {required:'',optional:directory?.length?JSON.stringify({published_files:directory}):''};
      }
      if (!o.management) return {required:'',optional:''};
      const notices=issuedNotices=board.notices(a.session,visibleReads(x,messages),view);
      const index=board.read(view).filter(r=>['artifact','dispute','attempt','fact'].includes(r.kind))
        .map(r=>({id:r.id,rev:r.rev,kind:r.kind}));
      const assigned=x.goal && board.get(view,x.goal);
      const goal=assigned && !board.stale(view,[assigned]) ? assigned : undefined;
      const published=files?.index().filter(f=>f.branch!==a.branch);
      const directory=!x.started && shared ? shared.directory(a):undefined;
      return {required:notices.length?JSON.stringify({notices}):'',
        optional:index.length || goal || published?.length || directory?.length || x.snapshot ?
          JSON.stringify({index,goal:goal?{...reference(goal),question:goal.title}:undefined,
            ...(directory?.length && {published_files:directory}),...(published?.length && {published}),...(x.snapshot && {inheritedSnapshot:x.snapshot})}):''};
    };
    const unwatch=calls.require(expired=>x.state==='running' && !local.isolated(p.finishPair?expired:undefined));
    try {
      if (x.inherit) {
        x.snapshot=files!.inherit(x.inherit,a,workspace,local);
        delete x.inherit;
        publishFiles();
        save();
      }
      const {unfinished,initialBrief,...base}=p;
      const outcome=await executeBranch({...base,calls,workspace,memory:local,
        ...(x===s.solvers[0] && !x.started && (initialBrief || clean) &&
          {initialBrief:primary && initialBrief?initialBrief:local.brief('cleanroom')}),...(x.history && {continuation:x.history}),
        ...(unfinished && unsent?.agent?.session===a.session && {unfinished}),
        session:{agent:a,tools:tools(t),tail,board:summaryScope(t),syncFacts,
          ...(plan.work && p.config.intentView && {currentBoardGoal}),
          ...resumeMarker(t,!!x.history && !!x.started),
          ...adviceAppendix(t),
          checkpoint:history=>{x.history=history;x.checksum=digest(history);save();},...(x.checksum && {restored:x.checksum}),
          active:()=>x.state==='running' && !cause && !switching,
          ...(o.management && {attempted:(action,tool,trace,work,progress)=>{
            // A denied command has a trace too. Only an executed, settled
            // action can carry its author's explicit message to the inbox.
            if(progress && tool==='run_command' && o.signalProgress==='command' && o.privateWork &&
                work && work.exit!==null && (work.publication==='committed' || work.publication==='unchanged') &&
                t.allowed() && available()){
              event({key:action,kind:'progress',session:a.session,detail:progress,classification:'author_opinion'});
              save();
            }
            // Work receipts remain searchable from this branch's local
            // evidence index. The board and its readers span branches.
            if (o.privateWork && (work || tool!=='ctf_material')) return;
            // A committed tool reply can describe a failed process or a
            // denied operation. Never substitute the protocol success bit.
            board.record(view,'attempt',tool,JSON.stringify({action,...trace,
              publication:work?.publication,publicationReason:work?.publicationReason,
              scriptVersion:work?.index?.scriptVersion,changes:work?.index?.changes,goal:x.goal}));
          }}),
          canSwitch:()=>available() && p.remaining()>0 && branchSlots()>0 && !x.switch &&
            !book.effects(job).some(e=>e.state==='started' && e.kind!=='request_clean_room'),
          switchRoom:(action,manual)=>{
            if (switching || !available()) throw new Error('Room race');
            switching={action,manual,by:a};
            draining=Promise.all([...active].filter(c=>c!==calls).map(c=>c.retire()));
            log('isolation_requested',{action,agent:a,manual});
          },
          submitted:(id,sent,actual)=>{
            round=attempts().find(r=>r.id===id)!.action;
            x.started??=id;
            if (s.gap?.successor===a.session) {
              log('continued',{agent:a,requestId:id,handoff:s.gap.id});
              delete s.gap;
            }
            const advice=recordSent(t,id,actual,issuedNotices);
            trace?.write('team_delivery',{agent:a,requestId:id,action:round,tail:sent,...(advice && {advice})});
            save();
          },
          boundary:async(id,history,results)=>{
            const perspective=o.perspective && !x.last && !clean && !saved && !s.consultations.length;
            if (o.management && !x.last) event({key:'start/'+a.session,session:a.session,kind:'state',detail:'running'});
            x.last=id;
            if (history) { x.history=history;x.checksum=digest(history); }
            if (o.management) {
              event({key:id,kind:'activity',session:a.session});
              publishFiles();
              for (const r of results) if (r.role==='toolResult') {
                const key=digest([a.branch,id,r.toolCallId]);
                if (r.toolName==='ctf_submit') event({key,session:a.session,kind:'judgment'});
              }
            }
            if(o.solverRotation && history)transfer=rotationDecision(x,id);
            // A crash before the pause commits keeps the original decision
            // and consumes this opportunity, without a second live owner.
            save();
            if(transfer)return true;
            if (history && !x.switch && perspective && available() && p.remaining()>0 && !openBlock(protectedInput())) {
              // Use this existing Pi boundary. The consultation cannot overlap
              // or replace the next Solver decision, or run again on recovery.
              const spacing=scope.limits.minIntervalMs??0;
              const deadline=Math.min(scope.solveAt-spacing,now()+o.handoffSec*1000);
              if(now()+spacing<deadline)
                await consult(queue(a.session,'independent','独立视角',[]),deadline);
            } else if (history && !x.switch) dispatchManager();
            return !!x.switch || !available();
          },
        }});
      if (switching && outcome.room===switching.action && switching.by.session===a.session) {
        await draining;
        if (!cause && !receive() && permitted()) {
          const handoff=await local.handoff(switching.action,'cleanroom',[],calls.signal,outcome.required);
          switching.handoff=handoff.id;
        }
        return;
      }
      if (!available()) return;
      if (outcome.cause!=='completed') {
        const contextLimited=outcome.cause==='window_exhausted' || outcome.cause==='budget_exhausted';
        // A long transcript may no longer fit although the original task does.
        // Only a previously admitted exploration may relinquish its context.
        const returning=o.solverRotation && x===s.solvers[0] && s.rotation==='resume' && s.gap?.successor===a.session;
        if (!o.management && !returning || !contextLimited || !x.started || openBlock()) {
          if (ongoing().length<=1 || !contextLimited && outcome.cause!=='round_limit') stop(outcome.cause);
          if (cause) return;
        }
        // Brief trimming and Pi compaction may still fail after selection.
        // Reuse the original handoff without reopening its management turn.
        if(contextLimited && s.gap?.successor===a.session){
          if(s.gap.id===recoveredGap || s.gap.id!==a.handoff || p.remaining()<=0 ||
             branchSlots()<=0 && !paused().length || !book.declineUnstartedResume(binding,a)){
            stop(outcome.cause);
            return;
          }
          delete s.gap.successor;
          s.gap.decided=true;
          const alternate=s.solvers[1];
          if(returning && alternate?.state==='paused' && alternate.history)
            s.pending={op:'resume',direct:s.gap.id,session:alternate.agent.session,reason:'return unavailable'};
        }
        delete x.switch;
      }
      if(transfer && outcome.cause==='completed'){
        s.pending=transfer;
        x.switch='pause';
      }
      x.state=x.switch==='pause' && x.history?'paused':'ended';
      if(x.state==='paused')x.pausedAt=now();
      if (x.state==='ended') {
        previousInputs.delete(a.session);sessions.delete(a.session);
        delete x.history;delete x.checksum;delete x.pendingReads;delete x.retainedReads;
      }
      event({key:'state/'+a.session+'/'+x.last,session:a.session,kind:'state',detail:x.state});
      if (!s.pending?.direct) event({key:'exit/'+a.session+'/'+x.last,session:a.session,kind:x.state==='paused'?'handoff':'end'});
      log('session_end',{agent:a,state:x.state});
      save();
    } finally {
      unwatch();
      if (local!==memory) local.close();
      await close(calls);
      book.leaveSession(binding,a,x.state==='ended'?'ended':'paused');
    }
    if (!ongoing().length) await idle();
    else dispatchManager();
  }

  const cancel=()=>stop('interrupted');
  root.signal.addEventListener('abort',cancel,{once:true});
  try {
    if (ongoing().length) {
      for (const x of ongoing()) supervise(solve(x));
      if (s.pending) startNext();
    }
    else supervise(idle());
    // Drain only admitted work. Each Pi loop owns its own decisions. A
    // completed job, revoked binding or stop cannot create a new session.
    while (pending.size) await Promise.all([...pending]);
    const w=state();
    // Forced isolation requires an explicit evidence-layer finding. Never
    // reuse a revoked checkpoint to decide what a new Solver should see.
    const isolated=s.solvers.find(x=>store.isolationPending(trialId,x.agent.branch));
    const forced=!!isolated;
    const by=isolated?.agent??switching?.by;
    const room=forced?digest([binding,by,'isolation']):switching?.action;
    const handoff=forced?digest([room,'empty']):switching?.handoff;
    const teamRoom:TeamRoom|undefined=by && room && handoff && book.active(binding).ok &&
      !receive() && (forced || !cause && permitted()) ? {by,revision,forced,handoff} : undefined;
    const result=teamRoom?'completed':forced?'safety_stop':cause??(w.phase==='cancelled'?'cancelled':w.phase==='running' && now()<scope.solveAt &&
      !permitted()?p.planStop?.()??'permission_error':'completed');
    if (!teamRoom && w.phase==='running') book.conclude(binding,result);
    return {cause:result,room:teamRoom?room:undefined,teamRoom,manualRoom:!forced && !!switching?.manual,
      required:[],versions:plan.sources,continuation:undefined};
  } finally {
    root.signal.removeEventListener('abort',cancel);
    await Promise.all([...active].map(close));
  }
}
