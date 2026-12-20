import { convertToLlm } from '@earendil-works/pi-coding-agent';
import type { AgentTool } from '@earendil-works/pi-agent-core';
import type { Agent } from '../team/plan.js';
import type { Ref } from '../team/board.js';
import { fileTools, type FileTool } from './work-policy.js';
import { Drafts, candidateEvent, type CandidateEvent } from './drafts.js';
import { performWork, presentedCompute, stageCommand, type WorkReceipt } from './work.js';
import type { WorkChange, WorkSettlement } from './ledger.js';
import { randomUUID } from 'node:crypto';
import { runAgentLoop, runAgentLoopContinue, type AgentLoopConfig, type AgentToolResult } from '@earendil-works/pi-agent-core';
import { normalizeContext, type Message, type TranscriptContext } from '@earendil-works/pi-ai';
import { readText, type PublicTask } from '../material.js';
import { publicHistory } from './trace.js';
import { publicResult } from '../evidence/capture.js';
import type { StopCause } from '../judging.js';
import type { Resolved } from '../preview.js';
import { fits } from './auxiliary.js';
import { compactHistory, summaryText, type BoardScope, type Checkpoint } from './context.js';
import { initialInputSize, initialMaterials, initialMessages } from './initial.js';
import { Calls, Refusal, type Packet } from './calls.js';
import { composeFirstTurn, derived, digest, upperBound, type Item } from './policy.js';
import { buildTools, historyArguments, linksGoal, occupiedSolver, unavailableAssignment, unavailableWorkGoal, type ToolName } from './tools.js';
import { inspectWorkspace, isolatedCommand, isolatedRead, matchesTask, validCommand, workspaceSources, type Workspace } from './workspace.js';
import type { References } from './reference.js';

type Brief = { id: string; text: string; versions: string[] };
type Delivery = 'submitted' | 'unknown' | 'unsent';
export interface MemoryPort {
  isolated(expired?:()=>void): boolean;
  workGoal?(input: unknown, currentBoardGoal?: (ref: Ref) => boolean): (Ref & { boardGoal?: true }) | undefined;
  reconcileWork?(action?: string): void;
  validHistory?(outputs: readonly string[], briefs: readonly string[], pending?: string,clock?:import('../evidence/store.js').ReadDeadline): boolean;
  validOutput?(action: string): boolean;
  validBrief?(id: string, historical?: boolean): boolean;
  inline(id: string, parts: { field: string; text: string; version: string }[], status: Delivery): unknown;
  capture(action: string, result: { name: string; version: string; versions: string[]; args: unknown; tool?: 'run_command' | FileTool; staged?: boolean;
    result: string; exit: 'success' | 'error'; durationMs: number }): { traceId: string; version: number };
  tool(action: string, name: 'propose_note' | 'ask_memory' | 'read_trace', args: unknown, signal?: AbortSignal):
    Promise<{ text: string; versions: string[] }>;
  delivered(action: string, status: 'delivered' | 'unknown' | 'unsent', signal?: AbortSignal): Promise<unknown>;
  brief(purpose?: 'main' | 'compaction' | 'cleanroom', budget?: number): Brief;
  handoff(action: string, purpose: 'compaction' | 'cleanroom', dropping: string[], signal?: AbortSignal): Promise<Brief>;
  markBrief(id: string, status: Delivery | 'visible'): unknown;
}
export type Continuation = {
  messages: Message[]; versions: string[]; sources: Item[]; traces: [string, string][];
  outputs: string[]; briefs: string[]; checkpoint?: Checkpoint;
};
export type Resumption=(action:string,context:TranscriptContext,manifest:Item[],protectInput?:number)=>
  {context:TranscriptContext;content:string}|undefined;
export type SessionPort = {
  agent:Agent; tools:AgentTool[]; checkpoint?:(history:Continuation)=>void;
  resumption?:Resumption;
  advice?:(action:string,context:TranscriptContext,manifest:Item[])=>{
    context:TranscriptContext;content:string;items:Item[];valid:()=>boolean;submitted:()=>void;
  }|undefined;
  board:BoardScope; syncFacts:()=>void;
  currentBoardGoal?:(ref:Ref)=>boolean;
  tail:(messages:Message[])=>{optional:string;required:string}; submitted:(id:string,tail:string,actual:Message[])=>void;
  boundary:(round:string,history:Continuation|undefined,tools:Message[])=>Promise<boolean>;
  active:()=>boolean; restored?:string;
  attempted?:(action:string,tool:string,trace:{traceId:string;version:number;exit:number|null|'success'|'error';reason?:string|null},
    work?:WorkSettlement,progress?:string)=>void;
  canSwitch:()=>boolean;
  switchRoom:(action:string,manual:boolean)=>void;
};
export type BranchParams = {
  finishPair?:true;
  session?:SessionPort;
  stageHistory?:(history:Continuation)=>void;
  planStop?:()=> 'permission_error'|'metering_error'|'provider_error'|undefined;
  calls: Calls; workspace: Workspace; memory: MemoryPort; config: Resolved; task: PublicTask;
  submit: (candidate: string, proof: { action: string; round: string }) => 'accepted' | 'rejected' | 'pending' | 'blocked' | 'submission_limit' | 'duplicate';
  drafts?:true;
  observeCandidate?: (event:CandidateEvent)=>void;
  submissionStatus?:()=>string;
  receive: () => boolean;
  references?: References; bwrap?: string; initialBrief?: Brief;
  continuation?: Continuation; unfinished?: string;
  recoveredTools?: string[];
  compactionProbe?: { after: number; trigger?: 'natural' };
  restoredAttachments?: string[];
  observeWork?: (action: string, name: string, args: Record<string, unknown>, receipt: WorkSettlement) => void;
  boundary?: (eligible: () => boolean) => Promise<string | undefined>;
};
const missingFile = '文件不存在';
const unavailableRoom = '当前额度、轮数、窗口或重试次数不足';
export { publicResult };
const result = (text: string, isError = false): AgentToolResult => ({
  content: [{ type: 'text', text }], details: {}, isError,
});
function stopReason(error: Refusal | undefined, rounds: number, calls: Calls, round: string): StopCause {
  switch (error?.reason) {
    case undefined: return 'completed';
    case 'round_limit': return 'round_limit';
    case 'exhausted': {
      if (rounds) return 'budget_exhausted';
      // A full first request might fit the frozen plan but lose the last
      // available funds to another request as it waits. That is exhaustion.
      const job = calls.binding.job;
      const { limits } = calls.book.state(job).plan;
      const upper = calls.book.attempts(job).findLast(r => r.action === round && r.purpose === 'main')?.upper;
      return upper && [limits.job, limits.batch, limits.global].some(cap =>
        upper.micros > (cap.micros ?? Infinity) || upper.tokens > (cap.tokens ?? Infinity))
        ? 'budget_unavailable' : 'budget_exhausted';
    }
    case 'window': return rounds ? 'window_exhausted' : 'window_initial';
    case 'archive': return 'environment_error';
    case 'pending_reconciliation': case 'price': case 'conflict': return 'metering_error';
    case 'authorization': case 'exposed': return 'permission_error';
    case 'aborted': case 'inactive': return 'interrupted';
    case 'deadline': return 'completed';
    default: return 'provider_error';
  }
}

// Keep the tool protocol consistent but never put a previous candidate or a
// private reasoning block into a new model request.
export function sanitize(messages: Message[]) {
  return messages.map((message): Message => {
    // Pi's schema diagnostics may include "Received arguments" verbatim.
    if (message.role === 'toolResult' && message.isError) {
      const first = message.content[0];
      const text = message.toolName === 'ctf_material' && first?.type === 'text' && first.text === missingFile
        ? missingFile : message.toolName === 'request_clean_room' && first?.type === 'text' && first.text === unavailableRoom
        ? unavailableRoom : linksGoal(message.toolName) && first?.type === 'text' && first.text === unavailableWorkGoal
        ? unavailableWorkGoal : message.toolName==='arrange' && first?.type==='text' && first.text===unavailableAssignment
        ? unavailableAssignment : message.toolName==='arrange' && first?.type==='text' && first.text===occupiedSolver
        ? occupiedSolver : '工具参数无效或动作未获准。';
      return { ...message, content: [{ type: 'text', text }], details: {} };
    }
    if (message.role === 'toolResult') return { ...message, details: {} };
    if (message.role !== 'assistant') return message;
    return { ...message, content: message.content.filter(c => c.type !== 'thinking').map(c =>
      c.type === 'toolCall' ? { ...c, arguments: historyArguments(c.name,c.arguments) } : c) };
  });
}

export async function executeBranch(params: BranchParams) {
  const { calls, workspace, config, task, memory, session } = params;
  let checkpoint=params.continuation?.checkpoint;
  const currentSummary=()=>!checkpoint?.board?.length || !!session?.board.current(checkpoint.board);
  const { book, binding } = calls;
  using drafts = params.drafts ? new Drafts() : undefined;
  const current = () => book.state(binding.job);
  const w = current();
  if (!!session !== !!w.plan.team) throw new Refusal('authorization');
  if ((w.plan.contestMemory || calls.diagnostic && task.source!=='synthetic' && (config.semantic || config.organize)) &&
      (!w.plan.contestMemory || task.source!=='Contest-CTF' || w.plan.taskHash!==digest(task) ||
       !calls.solver || !config.memoryAgent || config.semantic!==w.plan.features?.semantic ||
       config.organize!==w.plan.features?.organize || config.allowCompaction!==w.plan.features?.allowCompaction))
    throw new Refusal('authorization');
  const work = !!w.plan.offlineWork;
  if (work) {
    if (!book.verifyWork(binding) || !memory.reconcileWork) throw new Refusal('authorization');
    memory.reconcileWork();
  }
  if (work !== !!workspace.workOwner || (work && !calls.solver && !w.plan.team?.work)) throw new Refusal('authorization');
  calls.source(digest(task.prompt), 'prompt');
  for (const item of task.materials) calls.source(digest([item.name, item.text]), 'attachment');
  const first = composeFirstTurn(task, w.grants.find(g => g.purpose === 'main'), w.plan.recipient, w.at);
  if (!first.ok || (calls.solver && first.omitted.length)) throw new Refusal('authorization');
  // With command access only the public prompt and file inventory are
  // inline. The original attachment is available through the workspace.
  const materials = initialMaterials(first.allowed.filter(p => !calls.solver || p.category === 'prompt'));
  const inherited = new Set([...first.manifest.map(m => m.version), ...params.continuation?.versions ?? []]);
  for (const version of params.restoredAttachments ?? []) {
    calls.source(version, 'attachment');
    inherited.add(version);
  }
  const sourceItems: Item[] = first.allowed.map(({ category, versions }) => ({ category, versions }));
  if (params.restoredAttachments?.length) sourceItems.push({ category: 'attachment', versions: params.restoredAttachments });
  const rawSources = new Map<string, Item>(params.continuation?.sources.map(item => [digest([item.category, item.versions]), item]));
  const toDeliver = new Map<string, string>();
  const traces = new Map<string, string>(params.continuation?.traces);
  const outputs = new Set(params.continuation?.outputs);
  const briefs = new Set(params.continuation?.briefs);
  let inFlight: string[] = [];
  let dependencies: string[] = [];
  const validHistory = (actions: readonly string[], ids: readonly string[], pending?: string,expired?:()=>void) => {
    if (!actions.length && !ids.length && pending === undefined) return true;
    if (memory.validHistory) return memory.validHistory(actions, ids, pending,
      expired && {book,binding,solveAt:w.plan.solveAt,expired});
    return actions.every(action => !memory.validOutput || memory.validOutput(action)) &&
      ids.every(id => !memory.validBrief || memory.validBrief(id, true)) &&
      (pending === undefined || !memory.validBrief || memory.validBrief(pending));
  };
  let round = '', firstSubmission = !params.continuation && (!params.recoveredTools || !!params.restoredAttachments), handoff = params.initialBrief ??
    (work && params.recoveredTools ? memory.brief('compaction') : undefined);
  let continuation = params.continuation, unfinished = params.unfinished;
  let prepared: Message[] = [], previousBrief = '';
  let stop: StopCause | undefined;
  let room: string | undefined;
  let manualRoom = false;
  let required: { id: string; rev: number }[] = [];
  let confirmed: { action: string; tool: string; result: string }[] = [];
  let closed = false;
  const verified = (expired?:()=>void) => {
    const reason = params.planStop?.();
    if (reason) {
      stop = reason;
      return false;
    }
    let deadline=false;
    const clock=params.finishPair && expired?()=>{deadline=true;expired();}:undefined;
    if ((work && !book.verifyWork(binding,clock)) || memory.isolated(clock) || !matchesTask(workspace, task, w.plan.taskHash ?? digest(task)) ||
        inspectWorkspace(workspace) !== (work && session ?
          book.workProof(binding,session.agent.branch,session.agent.worker) : current().workspace)) {
      if(!deadline)stop = 'safety_stop';
      return false;
    }
    return validHistory(inFlight, dependencies, previousBrief || undefined,clock);
  };
  const ready = (expired?:()=>void) => {
    if(session && !session.active() || closed || stop || room || calls.signal.aborted)return false;
    const gate=book.active(binding);
    if(!gate.ok){
      if(gate.reason==='deadline')expired?.();
      return false;
    }
    return verified(expired);
  };
  const roomAvailable = () => {
    if (!ready() || session && !session.canSwitch()) return false;
    const state = current();
    const { price, limits } = state.plan;
    if (!price || state.rooms >= limits.cleanRoomRetries || state.rounds >= (limits.maxRounds ?? Infinity)) return false;
    const next = composeFirstTurn(task, state.grants.find(g => g.purpose === 'main'), state.plan.recipient, state.at);
    if (!next.ok || (calls.solver && next.omitted.length)) return false;
    const minimum = upperBound(price, state.plan.team?.first ?? calls.firstInput ?? initialInputSize(config, { ...task, materials:
      task.materials.filter(m => next.allowed.some(p => p.category === 'attachment' && p.field === m.name)) },params.submissionStatus?.()),
      w.plan.flexibleOutput ? 1 : limits.maxOutputTokens);
    const remaining = book.balance(binding.job);
    return minimum.tokens <= limits.contextWindow && (remaining.micros.available ?? 0) >= minimum.micros &&
      (remaining.tokens.available ?? 0) >= minimum.tokens;
  };

  async function invoke(name: ToolName, id: string, args: Record<string, unknown>, signal?: AbortSignal) {
    const action = digest([session?.agent.branch??binding.branch, round, id]);
    if (!ready() || signal?.aborted) return result('inactive', true);
    const actionWork = work && (name === 'run_command' || fileTools.some(t => t === name));
    let progress:string|undefined;
    if(name==='run_command' && Object.hasOwn(args,'progress')){
      if(!actionWork || w.plan.team?.options.signalProgress!=='command' || session?.agent.role!=='main')
        return result('工具参数无效或动作未获准。',true);
      try{progress=readText(args.progress);}catch{return result('工具参数无效或动作未获准。',true);}
    }
    const linked = actionWork && w.plan.workIndex && config.intentView && linksGoal(name);
    const goal = linked && args.goal !== undefined ? memory.workGoal?.(args.goal,session?.currentBoardGoal) : undefined;
    if (actionWork && args.goal !== undefined && !goal) return result(linked ? unavailableWorkGoal : '工具参数无效或动作未获准。', true);
    const base = actionWork ? book.workState(binding, inspectWorkspace(workspace)).head : undefined;
    let change: WorkChange | undefined;
    let settlement: WorkSettlement | undefined;
    let attempt:Parameters<NonNullable<SessionPort['attempted']>>[2]|undefined;
    if (!work && name === 'run_command' && !validCommand(args as { command: string })) return result('invalid', true);
    // Resolve the handle once, before binding the execution hash to exactly
    // the candidate that will be registered by the independent judge.
    const byId = name === 'ctf_submit' && Object.hasOwn(args,'draftId');
    const resolved = byId && Object.keys(args).length === 1 ? drafts?.resolve(args.draftId) : undefined;
    const input = resolved !== undefined ? {candidate:resolved} : args;
    if (book.beginEffect(binding, action, name, input, base,session?.agent) !== 'execute') return result('duplicate', true);
    calls.trace?.write('tool_start',{action,tool:name,callId:id,args});
    let text = '', error = false, memoryTool = false, requestRoom = false;
    let delta:WorkReceipt['delta'];
    let versions = [...inherited];
    const started = performance.now();
    try {
      if (name === 'ctf_draft') {
        if (!drafts) throw new Error('Drafts disabled');
        text = JSON.stringify(drafts.execute(args));
      } else if (name === 'ctf_submit') {
        const status = byId && resolved === undefined ? 'draft_unavailable' :
          params.submit(String(input.candidate), { action, round });
        // The candidate itself is deliberately absent from replayed arguments.
        // A logical duplicate has no new submission, verdict or deadline.
        text = JSON.stringify(status==='duplicate' ? {status,newSubmission:false,
          meaning:'完全相同的候选已受理。本次未扣次数、未重新判定。历史不回显候选原文，请核对完整内容和格式。'} : {status});
        error = status === 'blocked';
      } else if (name === 'run_command' || name === 'list_files' || name === 'read_file' ||
          name === 'write_file' || name === 'edit_file' || name === 'delete_file') {
        if (!calls.solver && (!work || name==='run_command')) throw new Error('Unbound execution');
        const command = String(args.command);
        let output: WorkReceipt = work ? await performWork(book, binding, workspace, action, name, args, signal ?? calls.signal) :
          await isolatedCommand(workspace, args as { command: string }, signal ?? calls.signal, params.bwrap);
        // Preserve captured output separately from the filtered tool reply.
        // Publication is only known after endEffect succeeds.
        calls.trace?.write('execution',{action,tool:name,callId:id,output:output.output,
          exit:output.exit,reason:output.reason,elapsedMs:Math.ceil(performance.now()-started)});
        if (!ready() || signal?.aborted) return result('inactive', true);
        if (work && name === 'run_command') output = stageCommand(workspace, output);
        delta=output.delta;
        change = output.change;
        const failed = output.exit !== 0 || output.reason !== null;
        const trace = memory.capture(action, { tool: name, staged: !!change, name: task.materials[0]?.name ?? 'prompt',
          version: first.manifest.at(-1)!.version, versions, args, result: output.output,
          exit: failed ? 'error' : 'success', durationMs: Math.ceil(performance.now() - started) });
        traces.set(id, trace.traceId);
        // The committed form is delivered only after endEffect and reconciliation.
        const publication = output.summary?.publication === 'staged' ? 'committed' :
          output.summary?.publication ?? 'unchanged';
        const exit = output.exit;
        if(session?.attempted)attempt={traceId:trace.traceId,version:trace.version,exit,reason:output.reason};
        if (work) settlement = { ...trace, publication, exit, reason: output.reason,
          ...(w.plan.workIndex && { index: {
            base: base!.base, ...(goal && { goal:{id:goal.id,rev:goal.rev}, ...(goal.boardGoal && {boardGoal:true}) }),
            ...(exit !== null && name === 'run_command' && typeof args.script === 'string' && { scriptVersion: String(args.version) }),
            changes: (output.summary?.changes ?? []).map(({ kind, version, incomplete, derivedFrom }) =>
              ({ kind, version, ...(incomplete !== undefined && { incomplete }), ...(derivedFrom && { derivedFrom }) })),
          } }),
          ...(output.summary?.reason && { publicationReason: output.summary.reason }) };
        text = JSON.stringify({ ...trace, field: 'result', exit, reason: output.reason, result: publicResult(output.output, name),
          ...(output.compute && {compute:presentedCompute(output,w.plan.compactReceipts===true)}),
          ...(work && { work: { ...output.summary, publication } }) });
        if (name === 'run_command') book.notice(binding, 'command', { command, action, round, exit, reason: output.reason,
          // This event attests only to execution. It may outlive a cancelled endEffect.
          ...(work && { publication: 'unknown' }),
          bytes: exit === null ? 0 : Buffer.byteLength(output.output), codeBytes: Buffer.byteLength(String(args.code ?? '')),
          ...trace });
      } else if (name === 'ctf_material') {
        const index = task.materials.findIndex(m => m.name === args.name);
        const item = task.materials[index];
        if (!item) {
          text = missingFile;
          error = true;
        } else if (workspace.raw) {
          // Never turn binary data into lossy replacement characters.
          text = JSON.stringify({ name: item.name, index: item.text, path: 'input', access: 'run_command' });
          versions = [digest([item.name, item.text])];
        } else {
          // Only this one immutable file is passed into the isolated child.
          const read = await isolatedRead(workspace, index, calls.signal, params.bwrap);
          const sources = workspaceSources(workspace, task, w.plan.taskHash ?? digest(task), read);
          if (!sources || sources.length !== 1) throw new Error('Unverified read boundary');
          text = read.text;
          versions = sources;
        }
        calls.trace?.write('execution',{action,tool:name,callId:id,output:text,error});
        const trace = memory.capture(action, { name: String(args.name), args, result: text, versions,
          version: item ? versions[0]! : digest(['missing', args.name]), exit: error ? 'error' : 'success',
          durationMs: Math.ceil(performance.now() - started) });
        traces.set(id, trace.traceId);
        if(session?.attempted)attempt={traceId:trace.traceId,version:trace.version,exit:error?'error':'success'};
        if (calls.solver && !error) text = JSON.stringify({ ...trace, field: 'result', result: publicResult(text) });
      } else if (name === 'request_clean_room') {
        requestRoom = roomAvailable();
        if (requestRoom) required = (args.evidence ?? []) as typeof required;
        error = !requestRoom;
        text = requestRoom ? '已登记申请' : unavailableRoom;
      } else if (name === 'reference_lookup') {
        if (!params.references) throw new Error('Unavailable snapshot');
        const refs = params.references.lookup(String(args.query));
        calls.source(refs.hash, 'reference');
        book.notice(binding, 'reference_lookup', {
          action, hash: refs.hash, revision: refs.revision,
          results: refs.results.map(r => ({ id: r.id, version: r.version, source: digest(r.source), digest: r.digest })),
        });
        versions = [refs.hash];
        text = JSON.stringify(refs);
      } else {
        memoryTool = true;
        const response = await memory.tool(action, name, args, signal);
        text = response.text;
        if (response.versions.length) versions = response.versions;
      }
    } catch {
      if (memoryTool) { text = '记忆请求被拒绝'; error = true; memoryTool = false; }
      else {
        calls.trace?.write('tool_failed',{action,tool:name,callId:id,reason:'safety_stop'});
        stop = 'safety_stop'; return result('unsafe', true);
      }
    }
    const resultRef = digest({ text, versions, error });
    let committed = false;
    try {
      committed = ready() && !signal?.aborted && book.endEffect(binding, action, resultRef, change, settlement);
      if (committed && actionWork) memory.reconcileWork!(action);
    } catch (error) {
      if (!actionWork) throw error;
      committed = false;
      stop = 'safety_stop';
    }
    if (!committed) {
      calls.trace?.write('tool_failed',{action,tool:name,callId:id,reason:'not_committed'});
      if (actionWork && !stop && !calls.signal.aborted) stop = 'safety_stop';
      if (memoryTool) await memory.delivered(action, 'unsent', signal);
      return result('inactive', true);
    }
    calls.trace?.write('tool_result',{action,tool:name,callId:id,result:text,error,
      elapsedMs:Math.ceil(performance.now()-started),settlement,delta});
    if(attempt)session?.attempted?.(action,name,attempt,settlement,
      progress && !signal?.aborted && ready()?progress:undefined);
    if (settlement) params.observeWork?.(action, name, args, settlement);
    if (name==='ctf_draft' || name==='ctf_submit')
      params.observeCandidate?.(candidateEvent(name,args,text,prepared,drafts));
    confirmed.push({ action, tool: name, result: resultRef });
    for (const v of versions) inherited.add(v);
    if (!error && (name === 'reference_lookup' || name === 'ctf_material')) {
      const category = name === 'reference_lookup' ? 'reference' : 'attachment';
      rawSources.set(digest([category, versions]), { category, versions });
    }
    if (memoryTool) toDeliver.set(id, action);
    if (memoryTool || actionWork || name === 'ctf_material' || name === 'run_command') outputs.add(action);
    if (!error) calls.toolResult(id, text);
    if ((calls.solver || session) && name === 'ctf_submit' && params.receive()) closed = true;
    if (requestRoom) {
      room = action;
      session?.switchRoom(action,false);
    }
    return result(text, error);
  }

  const prepare = async (incoming: TranscriptContext): Promise<Packet> => {
    if (!ready()) throw new Refusal('inactive');
    // No compaction or organization for a decision that cannot start. An
    // unfinished, demonstrably unsent round has already paid this charge.
    if (!unfinished && current().rounds >= (w.plan.limits.maxRounds ?? Infinity)) throw new Refusal('round_limit');
    round = unfinished ?? randomUUID();
    calls.trace?.round(current().rounds+(unfinished ? 0 : 1),round);
    confirmed = [];
    unfinished = undefined;
    const items = [...sourceItems, ...rawSources.values()];
    let messages = sanitize(incoming.messages);
    // A later assistant turn can quote a prior tool result. Discard the entire
    // dependent history and rebuild from live references on any invalidation.
    session?.syncFacts();
    const invalid = !currentSummary() || !validHistory([...outputs], [...briefs]);
    if (invalid) {
      checkpoint=undefined;
      drafts?.clear();
      outputs.clear();
      briefs.clear();
      traces.clear();
      messages = messages.slice(0, 2);
      if(session && continuation){
        continuation={messages,versions:[...inherited],sources:[...rawSources.values()],traces:[],outputs:[],briefs:[]};
        session.checkpoint?.(continuation);
      }
      book.notice(binding, 'history_invalidated', { round });
    }
    inFlight = [...outputs];
    dependencies = [...briefs];
    let brief = invalid ? memory.brief('compaction') : handoff ?? memory.brief('main');
    handoff = undefined;
    const submissionStatus = params.submissionStatus?.();
    const update = session?.tail(messages);
    let tail = update?.optional ?? '';
    calls.summary(checkpoint && summaryText(checkpoint));
    const attach = (source: Message[], value: Brief) => normalizeContext({
      messages: [...source, ...[value.text,submissionStatus,update?.required,tail].flatMap(content=>content ?
        [{ role:'user' as const, timestamp:0, content }] : [])],
    });
    let context = attach(messages, brief);
    if (tail && w.plan.price) {
      const need=upperBound(w.plan.price,calls.inputSize(context),w.plan.limits.maxOutputTokens);
      const balance=book.balance(binding.job);
      if (!fits(context,calls) || need.micros>balance.micros.available! || need.tokens>balance.tokens.available!) {
        tail='';
        context=attach(messages,brief);
      }
    }
    const { limits }=w.plan;
    if (!fits(context,calls) && brief.text) {
      const base=attach(messages,{...brief,text:''});
      // Normal paging fills spare bytes with tool text. Budget the brief against
      // the smallest legal pages, then refit the complete outgoing transcript.
      const remaining=limits.contextWindow-limits.maxOutputTokens-calls.inputSize(base,'minimum');
      if (remaining>0) {
        try {
          const small=memory.brief(invalid?'compaction':'main',Math.min(1200,Math.max(1,Math.floor(remaining/4))));
          if (small.text && small.text.length<brief.text.length) {
            brief=small;
            context=attach(messages,brief);
          }
        } catch { /* Retain the full brief, including all mandatory notices. */ }
      }
    }
    const priorBrief=brief;
    const unpagedBytes=calls.inputSize(context,false);
    if (!invalid && !firstSubmission && config.allowCompaction) {
      const over=unpagedBytes+limits.maxOutputTokens>limits.contextWindow;
      // Measure the real page envelope. Minimum pages are only a brief-sizing probe.
      const pagedBytes=over && w.plan.windowCut ? calls.inputSize(context) : undefined;
      const pageFits=pagedBytes!==undefined && pagedBytes+limits.maxOutputTokens<=limits.contextWindow;
      const overflow=over && !(w.plan.pageFirst && pageFits);
      const manifest=[...items,derived('history',[...inherited]),derived('output',[...inherited]),derived('brief',[...inherited])];
      const compacted=await compactHistory({calls,messages,previous:checkpoint,manifest,overflow,enabled:config.allowCompaction,
        ...(w.plan.pageFirst && pageFits && {paging:{unpagedBytes,pagedBytes}}),
        ...(w.plan.windowCut && overflow && !pageFits && { windowCut:true }),
        ...(session && {agent:session.agent,board:session.board}),signal:calls.signal,valid:ready,...(params.finishPair && {finishPair:true}),
        protectInput:over ? (calls.firstInput??calls.inputSize(normalizeContext({messages:messages.slice(0,2)}))) : calls.inputSize(context),
        before:async cut=>{
          const ids=cut.dropped.flatMap(m=>m.role==='toolResult' && traces.has(m.toolCallId)?[traces.get(m.toolCallId)!]:[]);
          brief=await memory.handoff(cut.action,'compaction',ids,calls.signal);
        },
        size:source=>calls.inputSize(attach(source,brief),source!==messages),
        commit:(next,point)=>{
          if (!continuation) throw new Refusal('authorization');
          const updated={...continuation,messages:next,checkpoint:point};
          if (session) session.checkpoint?.(updated);
          else {
            params.stageHistory?.(updated);
            book.checkpoint(binding,current().workspace,{history:digest(updated)});
          }
          continuation=updated;
        }});
      if (compacted) {
        messages=compacted.messages;
        checkpoint=compacted.checkpoint;
        context=attach(messages,brief);
        if (params.compactionProbe) params.compactionProbe.trigger='natural';
      } else {
        // An unsuccessful summary must not replace the current incremental brief.
        brief=priorBrief;
      }
    }
    // A second session may have revised the page while Pi generated a summary.
    // Rebuild before admission. No main request or round has been reserved yet.
    if(!currentSummary())return prepare(incoming);
    if (!fits(context,calls)) throw new Refusal('window');
    if (brief.text) {
      const versions = brief.versions.length ? brief.versions : [...inherited];
      items.push(derived('brief', versions));
      versions.forEach(v => inherited.add(v));
    }
    if (!firstSubmission) {
      items.push(derived('history', [...inherited]));
      if (messages.some(m => m.role === 'toolResult')) items.push(derived('output', [...inherited]));
    }
    if (!ready()) throw new Refusal('inactive');
    if (tail || update?.required) items.push(derived('brief',[...inherited]));
    // The optional signal is outbound metadata only. Never include it in
    // the retained prefix, the compaction input or the brief budget.
    const marker=session?.resumption?.(round,context,items);
    if(marker)context=marker.context;
    // This one-shot appendix must never compete with mandatory content,
    // trigger a summary, or become a retained turn in the Pi history.
    const advice=session?.advice?.(round,context,items);
    if(advice){context=advice.context;items.push(...advice.items);}
    // Keep the accepted, possibly trimmed transcript for the next Pi turn.
    calls.trace?.write('context',{messages:publicHistory(context.messages),brief,invalidated:invalid,
      omittedMessages:Math.max(0,incoming.messages.length-messages.length)});
    // A submitted incremental brief is not a permanent conversational turn.
    if (calls.solver) calls.brief(brief.text,session?
      [submissionStatus,update?.required,tail,marker?.content,advice?.content].filter((v):v is string=>!!v):undefined);
    prepared = context.messages.slice(0, messages.length);
    previousBrief = brief.text ? brief.id : '';
    const inline = firstSubmission && materials.map(({ field, version, text }) =>
      ({ fieldHash: digest(field), version, start: 0, end: Buffer.byteLength(text) }));
    return { action: round, purpose: 'main', context, manifest: items,
      ...(session && {agent:session.agent,authorized:advice?()=>currentSummary() && advice.valid():currentSummary}),
      ...(inline || brief.text ? { delivery: { ...(inline && { inline }), ...(brief.text && { brief: brief.id }) } } : {}),
      onSubmission: attempt => {
        advice?.submitted();
        session?.submitted(attempt.id,tail,context.messages);
        if (inline) {
          memory.inline(attempt.id, materials, 'submitted');
          firstSubmission = false;
        }
        if (brief.text) {
          memory.markBrief(brief.id, 'submitted');
          briefs.add(brief.id);
        }
      },
      onVisible: id => memory.markBrief(id, 'visible'),
    };
  };

  const tools = buildTools(config, (name, id, args, signal) => calls.track(invoke(name, id, args,
    signal ? AbortSignal.any([signal, calls.signal]) : calls.signal)), calls.solver, work, !!w.plan.workIndex, !!drafts,w.plan.team?.options.compute,w.plan.pythonKits,
    w.plan.team?.options.signalProgress==='command',w.plan.research)
    .filter(tool => !calls.diagnostic || calls.solver && !calls.submitOnly || tool.name === 'ctf_submit');
  if (session) tools.push(...session.tools);
  const uncheck = calls.require(verified);
  const unwatch = calls.watch();
  try {
    const engine: AgentLoopConfig = {
      model: calls.piModel, toolExecution: 'sequential', convertToLlm,
      prepareRequest: ({ context }) => continuation
        ? { context: { ...context, messages: [...continuation.messages] } } : undefined,
      finishTurn: async turn => {
        inFlight = [];
        dependencies = [];
        const briefAtTurn = previousBrief;
        previousBrief = '';
        for (const message of turn.toolResults) {
          const action = toDeliver.get(message.toolCallId);
          if (!action) continue;
          toDeliver.delete(message.toolCallId);
          const delivered = !message.isError && !stop && !calls.signal.aborted && book.active(binding).ok && verified();
          await memory.delivered(action, delivered ? 'delivered' : 'unsent', calls.signal);
        }
        if (turn.toolResults.length && ready()) {
          continuation = { messages: [...prepared, ...sanitize([turn.message, ...turn.toolResults])],
            versions: [...inherited], sources: [...rawSources.values()], traces: [...traces],
            outputs: [...outputs], briefs: [...briefs], ...(checkpoint && {checkpoint}) };
          if (!session && !room) params.stageHistory?.(continuation);
        }
        book.finishRound(binding, round, turn.message.stopReason, {
          ...(!session && !room && !turn.toolResults.length && {
            concluded: stop ?? stopReason(calls.lastFailure, current().rounds, calls, round),
          }),
          ...(continuation && { history: digest(continuation) }), ...(briefAtTurn && { evidence: briefAtTurn }),
          tools: !room && confirmed.length === turn.toolResults.length ? confirmed : [],
        });
        calls.trace?.write('round_end',{stopReason:turn.message.stopReason,
          tools:turn.toolResults.map(m=>({callId:m.toolCallId,tool:m.toolName,error:m.isError,
            ...(m.isError && {result:m.content})})),confirmed});
        if (params.receive() || room || stop || !ready()) return { action: 'end' };
        if (session && !calls.lastFailure &&
            await session.boundary(round,turn.toolResults.length?continuation:undefined,turn.toolResults)) return {action:'end'};
        if (turn.toolResults.length && params.boundary) {
          const command = await params.boundary(roomAvailable);
          if (command && roomAvailable()) {
            room = digest([binding, round, 'manual', command]);
            manualRoom = true;
            session?.switchRoom(room,true);
          }
        }
        if (!ready()) return { action: 'end' };
        return undefined;
      },
    };
    if (continuation) {
      if ((session ? session.restored : w.checkpoint.history) !== digest(continuation)) throw new Refusal('authorization');
      calls.trace?.write('session_restored',{checkpoint:continuation.checkpoint?.action});
      await runAgentLoopContinue({ messages: [...continuation.messages], tools }, engine, () => {}, calls.signal, calls.stream(prepare));
    } else {
      await runAgentLoop([
        ...initialMessages(materials),
        ...(params.recoveredTools && !work ? [{ role: 'user' as const, timestamp: 0,
          content: JSON.stringify({ resumed: true, completed: params.recoveredTools,
            note: '仅恢复已确认动作和获准简报。未保留的原文按版本回查，勿重复已完成的提交。' }) }] : []),
      ], { messages: [], tools }, engine, () => {}, calls.signal, calls.stream(prepare));
    }
    const after = current();
    // A private workspace closes at solveAt. A confirmed request deadline
    // and a blocked read for that same reason do not constitute isolation.
    let expired=false;
    const clock=params.finishPair && calls.lastFailure?.reason==='deadline'?()=>{expired=true;}:undefined;
    const cause = stop ?? (memory.isolated(clock) && !expired ? 'safety_stop' : after.phase === 'cancelled' ? 'cancelled' :
      ['pausing','paused','recovering'].includes(after.phase) ? 'interrupted' : stopReason(calls.lastFailure, after.rounds, calls, round));
    if (!session && !room && !after.checkpoint.concluded && after.phase === 'running') book.conclude(binding, cause);
    return { cause, room, manualRoom, required, versions: [...inherited], continuation };
  } finally {
    unwatch();
    uncheck();
    closed = true;
    for (const action of toDeliver.values()) await memory.delivered(action, 'unknown', calls.signal);
  }
}
