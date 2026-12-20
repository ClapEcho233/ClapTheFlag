import { advisorMessages, advisorTask, perspectiveMaterials, declarations, type Agent } from '../team/plan.js';
import { DirectHistory } from './visibility.js';
import type { SolverDiagnostics } from './diagnostics.js';
import { statusMessage, type SolverStatus } from './study.js';
import { historyArguments, linksGoal, occupiedSolver, unavailableAssignment, unavailableWorkGoal } from '../runtime/tools.js';
import { experiment } from './output-mode.js';
import { fitFileOutputs, fitMaterialReplay, fitOutputs, onlyShorterPages, type OutputPage, type OutputSlot, type OutputTrial } from './output.js';
import { errorBody, eventResponse, receptionFault, type ClientEnd } from './sse.js';
import { protocolStages, retryAfterSeconds, streamReason, type Fault, type ProtocolCode, type ProtocolIssue, type StreamError } from './protocol.js';
import { streamSimple } from '@earendil-works/pi-ai/api/openai-completions';
import { streamSimple as responses } from '@earendil-works/pi-ai/api/openai-responses';
import { normalizeContext, type SimpleStreamOptions, type TranscriptContext } from '@earendil-works/pi-ai';
import { Refusal, type DiagnosticAdapter } from '../runtime/calls.js';
import { publicBlocks, type TraceWriter } from '../runtime/trace.js';
import { digest, integer, outputStatus, type Purpose, type Usage } from '../runtime/policy.js';
import type { TraceCitation } from '../evidence/traces.js';
import { parseCitation } from '../evidence/ledger.js';
import { measure, outputAllowance, memoryInstructions, reviewInstructions, withOutput, type Profile } from './plan.js';

export type Observation = { protocol?:ProtocolIssue; streamError?:StreamError; solverStatus?: SolverStatus; purpose?: Purpose; tools?: string[]; briefBytes?: number; status?: number; fault?: Fault; elapsedMs?: number; retryAfterSec?: number;
  localEnd?:{requestId:string;kind:'deadline';at:number};
  deadlineBlock?:NonNullable<ClientEnd['issue']>|'body_open'|'body_locked'|'partial_frame'|'invalid_body'|
    'other_signal'|'other_stop'|'unverified_event'|'prior_fault'|'response_fault'|'early';
  frame?: { bytes: number; reserve: number; visibleTurns: number; omittedTurns: number; removed: number;
    firstCommandVisible: boolean; branchStart: boolean; workHits: number; goalHits: number; reads: number; pages: number };
  reviewTrigger?: 'assess' | 'conflict'; responseBytes?: number; sseEvents?: number; limit?: 'event' | 'stream' | 'body';
  outputPages?: OutputPage[]; responseModelMatches?: boolean; complete?: boolean };

export function classify(status: number, message: string): Fault {
  if (status === 429) return 'rate_limited';
  if (status === 402) return 'quota';
  if (status === 401 || /invalid[_ -]?(?:api[_ -]?)?(?:key|token)|(?:key|token) (?:is )?invalid|令牌无效|无效的?令牌|token\s*无效|无效的?\s*token/i.test(message)) {
    return 'token_rejected';
  }
  if (status === 403) return 'access_denied';
  if (status >= 500) return 'upstream';
  return 'protocol';
}

// Read the provider's raw counters before Pi fills absent fields with zeros.
// The cache hit count is included in prompt_tokens, never added to it.
export function counters(value: unknown): Usage {
  if (!value || typeof value !== 'object') throw new Error('Missing usage');
  const u = value as Record<string, unknown>;
  const count = (n: unknown) => integer(n);
  const prompt = count(u.prompt_tokens ?? u.input_tokens), output = count(u.completion_tokens ?? u.output_tokens);
  const details = [u.prompt_tokens_details, u.input_tokens_details] as (Record<string, unknown> | undefined)[];
  const hits = [u.prompt_cache_hit_tokens, ...details.map(d => d?.cached_tokens), u.cached_tokens].filter(n => n != null).map(count);
  const cacheRead = hits[0] ?? 0;
  if (hits.some(n => n !== cacheRead) || cacheRead > prompt || count(u.total_tokens) !== prompt + output ||
      (u.prompt_cache_miss_tokens != null && count(u.prompt_cache_miss_tokens) !== prompt - cacheRead) ||
      [u.input_tokens, u.prompt_tokens].some(n => n != null && count(n) !== prompt) ||
      [u.output_tokens, u.completion_tokens].some(n => n != null && count(n) !== output) ||
      u.cache_creation_input_tokens || details.some(d => d?.cache_write_tokens)) throw new Error('Conflicting usage');
  return { input: prompt - cacheRead, cacheRead, output, cacheWrite: 0 };
}

type Step = { id: string; name: string; args: Record<string, unknown> };
type Turn = { steps: Step[]; continuation: string };

function toolFrame(plan: Profile, { steps, continuation }: Turn) {
  const calls = steps.map(({ id, name, args }) =>
    ({ id, type: 'function', function: { name, arguments: JSON.stringify(args) } }));
  return 'messages' in plan.body ? [{ role: 'assistant', content: null, tool_calls: calls,
    ...(['flash','raccoon'].includes(plan.preview.route) && { reasoning_content: continuation }) }] :
    calls.map(item => ({ type: 'function_call', call_id: item.id, ...item.function }));
}

function toolSlot(plan: Profile, id: string, output: string) {
  return 'messages' in plan.body ? { role: 'tool', tool_call_id: id, content: output } :
    { type: 'function_call_output', call_id: id, output };
}

// Build the wire transcript only from this invocation's public input and
// previously emitted, validated tool calls. Never serialize a Pi message
// wholesale, echo a submission, or trust extra fields from a response.
function transcript(plan: Profile, actual: TranscriptContext, turns: Turn[], outputs: Map<string, string>, tails: string[], pages?: OutputPage[], status?: SolverStatus, direct?: DirectHistory, summary?:string, paginate=true, minimum=false, materialReplayPages=false, trial?:OutputTrial[]) {
  const { context, body, material } = plan;
  const messages = actual.messages;
  let index = context.messages.length;
  const deny = (): never => { throw new Refusal('authorization'); };
  if (digest(messages.slice(0, index)) !== digest(context.messages)) return deny();
  direct?.reset();
  if (!turns.length && index === messages.length && !status && !tails.length) return body;
  if (!material) return deny();

  const history: object[] = [];
  if (summary) {
    const item=messages[index++];
    if (item?.role!=='user' || item.content!==summary || !plan.config.allowCompaction) return deny();
    history.push({role:'user',content:summary});
  }
  const visible: { step:Step; slot:OutputSlot }[] = [];
  const slots: OutputSlot[] = [], fileSlots: OutputSlot[] = [];
  const replays=materialReplayPages && paginate && !minimum ? new Map<number,string>() : undefined;
  // A summary may replace a prefix, never an interior exchange.
  // Revalidate each pair against this session in strictly increasing order.
  let previous=-1, count=0, priorFiles=0, priorCommands=0;
  while (messages[index]?.role==='assistant') {
    const assistant = messages[index++];
    const first=assistant?.role==='assistant'?assistant.content[0]:undefined;
    const id=first?.type==='toolCall'?first.id:undefined;
    const current=turns.findIndex(t=>t.steps[0]?.id===id);
    if (current<=previous || (previous>=0 && current!==previous+1)) return deny();
    previous=current;
    count++;
    const {steps,continuation}=turns[current]!;
    // Fit each outgoing copy against its own window. Restoring raw earlier
    // results unconditionally would make the very next range read impossible.
    // All calls and result metadata remain in order, including earlier pages.
    if (current===turns.length-1) {
      priorFiles=fileSlots.length;
      priorCommands=slots.length;
    }
    if (assistant?.role !== 'assistant' || assistant.content.length !== steps.length) return deny();
    for (const [i, { id, name, args }] of steps.entries()) {
      const call = assistant.content[i];
      if (call?.type !== 'toolCall' || call.name !== name || call.id !== id ||
          digest(call.arguments) !== digest(args)) return deny();
    }
    history.push(...toolFrame(plan, { steps, continuation }));
    for (const step of steps) {
      const { id, name } = step;
      const result = messages[index++];
      if (result?.role !== 'toolResult' || result.toolName !== name || result.toolCallId !== id ||
          result.content.length !== 1 || result.content[0]?.type !== 'text') return deny();
      const output = result.content[0].text;
      const goalError = output === unavailableWorkGoal && linksGoal(name) && Object.hasOwn(step.args,'goal') &&
        plan.config.intentView && (plan.preview.workIndex || plan.preview.team?.work);
      const assignmentError = name==='arrange' && plan.preview.team?.options.handoffHints===true &&
        (output===unavailableAssignment && Object.hasOwn(step.args,'goal') ||
          output===occupiedSolver && (step.args.op==='start' || step.args.op==='resume'));
      if (result.isError ? !goalError && !assignmentError && !['工具参数无效或动作未获准。','文件不存在','当前额度、轮数、窗口或重试次数不足'].includes(output) :
          digest(output) !== outputs.get(id)) return deny();
      const slot = toolSlot(plan, id, output);
      trial?.push({slot,name,original:output,prior:current<turns.length-1});
      history.push(slot);
      if (direct && !result.isError) visible.push({ step, slot });
      if (!result.isError && (name === 'read_file' || name === 'list_files')) fileSlots.push(slot);
      if (!result.isError && (name === 'run_command' || name === 'ctf_material')) {
        if (replays && name==='ctf_material' && current<turns.length-1) replays.set(slots.length,output);
        slots.push(slot);
      }
    }
  }
  if (count && previous!==turns.length-1) return deny();
  for (const content of tails) {
    const last = messages[index++];
    if (last?.role !== 'user' || last.content !== content) return deny();
    history.push({ role: 'user', content });
  }
  if (messages.length !== index) return deny();
  if (status) history.push(statusMessage(status));
  const template = 'messages' in body ? { ...body, messages: [...body.messages, ...history] } :
    { ...body, input: [...body.input, ...history] };
  const lastTurn = count > 0 && paginate;
  const structured = 'outputView' in plan.preview && plan.preview.outputView ? experiment(plan.preview.outputView.mode) : false;
  const over = () => minimum ? Infinity : measure(template) + plan.preview.maxOutputTokens - plan.model.contextWindow;
  // Keep a continuation read usable. Try to fit older pages first. If their
  // savings are insufficient, share space across all results of that type.
  if (slots.length && (lastTurn || structured)) {
    const excess=over();
    let shown:OutputPage[]=[];
    if (lastTurn && priorCommands && priorCommands<slots.length && !minimum && excess>0)
      shown=fitOutputs(slots.slice(0,priorCommands),excess,structured,true);
    if (!shown.length) shown=fitOutputs(slots,excess,structured,lastTurn,minimum);
    if (pages) pages.push(...shown);
  }
  if (lastTurn && fileSlots.length) {
    if (priorFiles) fitFileOutputs(fileSlots.slice(0,priorFiles),over());
    fitFileOutputs(fileSlots,over());
    // Both kinds of output may have to page before the envelope fits.
    if (slots.length && !minimum && over()>0) {
      const shown=fitOutputs(slots,over(),structured,true);
      if (pages) pages.push(...shown);
    }
  }
  if (replays && !structured) for (const [index,original] of replays) {
    const page=fitMaterialReplay(slots[index]!,original,index);
    if (page && pages) {
      const previous=pages.findIndex(p=>p.index===index);
      if (previous<0) pages.push(page);
      else pages[previous]=page;
    }
  }
  for (const { step, slot } of visible) direct!.add(step.name,step.args,slot);
  return template;
}

// Pi supplies both prompts. The compressor receives neither tools nor private continuation.
function compressionBody(plan: Profile, actual:TranscriptContext) {
  const [system,message]=actual.messages;
  if (!plan.material || !plan.config.allowCompaction || actual.messages.length!==2 ||
      system?.role!=='system' || typeof system.content!=='string' || !system.content ||
      message?.role!=='user' || !Array.isArray(message.content) || message.content.length!==1 ||
      message.content[0]?.type!=='text') throw new Refusal('authorization');
  const user={role:'user',content:message.content[0].text};
  const {tools: _tools,...body}=plan.body;
  const direct=plan.preview.experiment?.directSummary;
  if (plan.preview.compaction.thinking!==(direct?'disabled':undefined) ||
      direct && (plan.preview.route!=='raccoon' || !('messages' in body) || !plan.preview.compaction.windowCut?.pageFirst))
    throw new Refusal('authorization');
  // The summary envelope is a new object. Avoid sending effort when thinking
  // is disabled, and never mutate the following tool turn's base template.
  if (direct && 'reasoning_effort' in body) delete body.reasoning_effort;
  return 'messages' in body ? {...body,...(direct && {thinking:{type:'disabled'}}),
    messages:[{role:'system',content:system.content},user]} :
    {...body,instructions:system.content,input:[user]};
}

// The source table and ordinals belong to this one immutable packet.
// Never resolve them via a fresh lookup, a different branch or the latest version.
function organizerInput(records:TraceCitation[]) {
  const sources:Pick<TraceCitation,'traceId'|'version'|'field'>[]=[];
  const ids=new Map<string,number>();
  const slices=records.map(({traceId,version,field,start,end,quote},i)=>{
    const key=JSON.stringify([traceId,version,field]);
    if (!ids.has(key)) {
      ids.set(key,sources.length);
      sources.push({traceId,version,field});
    }
    return [i,ids.get(key),start,end,quote];
  });
  return JSON.stringify({sources,slices});
}

function memoryBody(plan: Profile, actual: TranscriptContext, purpose:'review'|'organize'|'semantic') {
  const msg = actual.messages[0];
  if (!plan.material || !plan.config.memoryAgent || actual.messages.length !== 1 ||
      msg?.role !== 'user' || typeof msg.content !== 'string') throw new Refusal('authorization');
  const snapshot = JSON.parse(msg.content);
  if (purpose==='review') {
    if (!snapshot || Object.keys(snapshot).sort().join() !== 'conflicts,evidence,requestId,target,trigger' ||
        !Array.isArray(snapshot.evidence) || !snapshot.evidence.length) throw new Refusal('authorization');
  } else {
    const {preview}=plan;
    const allowed=preview.collection==='synthetic-memory'?preview.memoryStudy?.source==='synthetic':
      preview.collection==='contest-benchmark' && preview.route==='raccoon' && preview.memoryStudy?.source==='Contest-CTF' &&
      preview.experiment?.[purpose]===true && preview.experiment.dataset==='Contest-CTF' &&
      (preview.experiment.paired===true || !!preview.experiment.developmentOf) && (!preview.team || preview.team.contestMemory);
    if (!allowed || !preview.memoryStudy?.purposes.includes(purpose) ||
        preview.memoryStudy.instructions[purpose]!==memoryInstructions[purpose] || !plan.config[purpose] ||
        !snapshot || Object.keys(snapshot).sort().join()!==(purpose==='semantic'?'entries,question,slices':'slices') ||
        !Array.isArray(snapshot.slices) || !snapshot.slices.length ||
        purpose==='semantic' && (!Array.isArray(snapshot.entries) || typeof snapshot.question!=='string' || !snapshot.question.trim()))
      throw new Refusal('authorization');
    try {
      for (const c of snapshot.slices) if (parseCitation(c).field!=='result') throw new Refusal('authorization');
    } catch { throw new Refusal('authorization'); }
  }
  const instructions=purpose==='review'?reviewInstructions:memoryInstructions[purpose];
  const { tools: _tools, ...body } = plan.body;
  const user = { role: 'user', content: purpose==='organize'?organizerInput(snapshot.slices):msg.content };
  return 'messages' in body ? { ...body, messages: [{ role: 'system', content: instructions }, user],
    response_format: { type: 'json_object' } } : { ...body, instructions, input: [user],
    text: { format: { type: 'json_object' } } };
}

// This layer checks the JSON envelope. The evidence ledger alone checks
// citations against the actual snapshot and the reader's current permissions.
function decodeMemoryReply(purpose:Purpose,text:string,context:TranscriptContext) {
  const value:unknown=JSON.parse(text);
  if (!value || typeof value!=='object' || Array.isArray(value)) return;
  const keys=Object.keys(value).sort().join();
  if (purpose==='review') return keys==='basis,citations,verdict'?text:undefined;
  if (purpose==='semantic') {
    if ((keys==='answers'||keys==='answers,conflict') && 'answers' in value && Array.isArray(value.answers)) return text;
    return;
  }
  if (purpose!=='organize' || keys!=='observations' && keys!=='explanation,observations' ||
      !('observations' in value) || !Array.isArray(value.observations)) return;
  const {slices}=JSON.parse(String(context.messages[0]!.content)) as {slices:TraceCitation[]};
  const ids=value.observations;
  if (ids.length>slices.length || new Set(ids).size!==ids.length ||
      !ids.every(i=>Number.isSafeInteger(i)&&i>=0&&i<slices.length)) return;
  return JSON.stringify({...value,observations:ids.map(i=>slices[i])});
}

type ToolDelta = { index: number; id?: string; type?: string; function?: { name?: string; arguments?: string } };
type OutputItem = { status?: string; phase?: string; role?: string; type?: string; id?: string; name?: string; call_id?: string; arguments?: string;
  content?: { type?: string; text?: string }[] };
type Event = { id?: string; usage?: unknown; model?: string; error?: unknown; type?: string; status?: string;
  response?: Event; output?: OutputItem[]; item?: OutputItem; output_index?: number;
  choices?: { index?: number; finish_reason?: string | null; delta?: { reasoning_content?: string; tool_calls?: ToolDelta[] } }[] };

// Only terminal counters can replace the reservation. This state belongs to
// one dispatch. It never authorizes a tool or produces a Pi message.
function reception(observation: Observation, model: Profile['model'], end?:ClientEnd) {
  const chat = model.api === 'openai-completions';
  let id: string | undefined, finished = false, conflict = false, tentative = false;
  let usage: Usage | null = null;
  const toolIds = new Set<string>();
  const tools = new Map<number, { id: string; name: string; hasArgs: boolean }>();
  const finishedCalls = new Map<number, OutputItem>();
  const openCalls = new Set<number>();
  let output: OutputItem[] = [];
  let terminalEvent:number | undefined;
  let first:Pick<ProtocolIssue,'stage'|'code'|'event'|'outputIndex'> | undefined;
  let inspecting = true;
  let identified=false;
  function protocol(code:ProtocolCode, outputIndex?:number) {
    observation.fault ??= 'protocol';
    if (first || observation.fault !== 'protocol') return;
    const event = inspecting ? observation.sseEvents : undefined;
    first = { stage:protocolStages[code], code,
      ...(event !== undefined && code !== 'invalid_utf8' && {event}),
      ...(outputIndex !== undefined && {outputIndex}) };
  }
  function account(raw: unknown, cancelled = false) {
    if (raw == null) return;
    try {
      const parsed = counters(raw);
      // A cancelled Pi reply cannot corroborate a new zero-output invoice.
      if ((cancelled && parsed.output === 0) || (usage && digest(usage) !== digest(parsed))) conflict = true;
      else {
        usage = parsed;
        tentative ||= cancelled;
      }
    } catch { conflict = true; }
  }
  // Pi assembles argument deltas by index. An index must never splice
  // together portions from different functions or calls.
  function checkTools(deltas: ToolDelta[]) {
    if (!Array.isArray(deltas)) return protocol('chat_tool_list');
    for (const part of deltas) {
      if (!part || !Number.isSafeInteger(part.index) || part.index < 0 ||
          (part.type != null && part.type !== 'function')) return protocol('chat_tool_index');
      const { name, arguments: args } = part.function ?? {};
      let tool = tools.get(part.index);
      if (!tool) {
        if (!part.id || typeof part.id !== 'string' || toolIds.has(part.id) ||
            !name || typeof name !== 'string') return protocol('chat_tool_start');
        toolIds.add(part.id);
        tool = { id: part.id, name, hasArgs: false };
        tools.set(part.index, tool);
      }
      if ((part.id && part.id !== tool.id) || (name && name !== tool.name) ||
          (args != null && typeof args !== 'string')) return protocol('chat_tool_delta');
      if (args?.trim()) tool.hasArgs = true;
    }
  }
  function emptyDelta(choice: NonNullable<Event['choices']>[number]) {
    return choice.index === 0 && Object.keys(choice).length === 3 &&
      choice.delta && typeof choice.delta === 'object' && !Array.isArray(choice.delta) &&
      Object.keys(choice.delta).length === 0;
  }
  function inspect(value: unknown, error: boolean, trailing: boolean, cancelled: boolean) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return protocol('event_shape');
    const chunk = value as Event;
    const data = chat ? chunk : chunk.response;
    const failed = error || chunk.error || data?.error || chunk.type === 'error' || chunk.type === 'response.failed' ||
      (!chat && data?.status === 'failed');
    const sameResponse = id !== undefined && data?.id === id &&
      observation.responseModelMatches === true && data.model === model.id;
    if (end && (failed || trailing || cancelled && (!sameResponse || usage && !tentative))) {
      end.invalid=true;
      end.issue??='suffix';
    }
    if (cancelled) {
      // Audit only the terminal envelope of an already identified response.
      // No tool assembly, output capture, confirmation or finish on this path.
      const raw = data?.usage ?? chunk.usage;
      if (usage && !tentative) {
        if ((data?.id != null && data.id !== id) || (data?.model != null && data.model !== model.id)) conflict = true;
        account(raw);
        return;
      }
      // A failed transfer with no invoice stays missing. A trailing
      // completion cannot supply it or invent a counter discrepancy.
      if (observation.fault || conflict) return;
      if (!sameResponse || trailing || failed) { conflict = true; return; }
      if (chat) {
        const choices = chunk.choices;
        if (!Array.isArray(choices) || choices.length > 1) { conflict = true; return; }
        const choice = choices[0];
        if (choices.length && (!choice || !emptyDelta(choice))) { conflict = true; return; }
        if (!finished) {
          if (choice?.finish_reason !== 'stop' && choice?.finish_reason !== 'tool_calls') { conflict = true; return; }
          finished = true;
        } else if (choice && !(model.provider === 'raccoon' && choice.finish_reason === null && raw != null)) {
          conflict = true; return;
        }
      } else if (finished || tentative || chunk.type !== 'response.completed' || data.status !== 'completed' ||
          !Array.isArray(data.output)) { conflict = true; return; }
      account(data.usage, true);
      return;
    }
    if (trailing || (!chat && finished)) {
      // A suffix cannot introduce a bill. Conflicting counters still
      // invalidate any previously received bill.
      if (usage) account(data?.usage ?? chunk.usage);
      return protocol(trailing ? 'after_sentinel' : 'after_terminal');
    }
    if (data?.id != null) {
      if (typeof data.id !== 'string' || !data.id || (id && id !== data.id)) {
        conflict = true;
        protocol('response_id');
      } else id = data.id;
    }
    if (data?.model != null) {
      const correct = data.model === model.id;
      observation.responseModelMatches = correct && observation.responseModelMatches !== false;
      if (!correct) observation.fault ??= 'model_mismatch';
    }
    if (failed) {
      const detail = data?.error ?? chunk.error ?? chunk;
      const kind = classify(observation.status ?? 200, JSON.stringify(detail));
      observation.fault ??= kind === 'protocol' ? 'provider_error' : kind;
      if (observation.sseEvents && !observation.streamError) {
        const source=chunk.type==='response.failed'?'response.failed':chunk.type==='error'?'error':error?'sse_error':'embedded';
        observation.streamError={source,reason:streamReason(detail),event:observation.sseEvents,
          partialTool:chat?tools.size>0 && !finished:openCalls.size>0,doneCalls:finishedCalls.size,usage:'missing'};
      }
      account(data?.usage ?? chunk.usage);
      // A failed response has ended. A later completed frame cannot fill
      // a missing invoice or revive a tool that was never delivered.
      if (!chat) finished = true;
      return;
    }
    if (chat) {
      if (!Array.isArray(chunk.choices) || chunk.choices.length > 1) {
        // A malformed envelope cannot establish a bill, but conflicting
        // counters must still invalidate one we already received.
        if (usage) account(chunk.usage);
        return protocol('chat_choices');
      }
      const choice = chunk.choices[0];
      if (chunk.choices.length && (!choice || typeof choice !== 'object' || Array.isArray(choice))) {
        protocol('chat_choices');
      } else if (choice) {
        if (end) {
          if (!choice.delta || typeof choice.delta!=='object' || Array.isArray(choice.delta) ||
              'content' in choice.delta && choice.delta.content!=null && typeof choice.delta.content!=='string' ||
              'role' in choice.delta && choice.delta.role!=='assistant' ||
              choice.finish_reason==null && chunk.usage!=null && !finished ||
              choice.finish_reason!=null && !['stop','tool_calls'].includes(choice.finish_reason)) {
            end.invalid=true;
            end.issue??='choice';
          }
          else if (id && observation.responseModelMatches) identified=true;
        }
        // This gateway puts a placeholder choice in the final usage chunk.
        // It cannot start or finish a turn, change a tool, or append text.
        if (model.provider === 'raccoon' && finished && sameResponse && chunk.usage != null &&
            choice.finish_reason === null && emptyDelta(choice)) return account(chunk.usage);
        if (finished || choice.index !== 0) protocol(finished ? 'chat_after_finish' : 'chat_choice_index');
        if (choice.delta?.tool_calls != null) checkTools(choice.delta.tool_calls);
        if (choice.finish_reason != null) {
          terminalEvent ??= observation.sseEvents;
          finished = true;
          if (choice.finish_reason === 'length') observation.fault ??= 'incomplete';
        }
      } else if (!finished && chunk.usage != null) protocol('chat_early_usage');
      if (finished) account(chunk.usage);
    } else {
      if (typeof chunk.type !== 'string') protocol('event_type');
      if (end && id && observation.responseModelMatches && chunk.type==='response.created') identified=true;
      if (((chunk.type==='response.output_item.added' && chunk.item?.type==='function_call') ||
        chunk.type==='response.function_call_arguments.delta') && Number.isSafeInteger(chunk.output_index))
        openCalls.add(chunk.output_index!);
      if (chunk.type === 'response.output_item.done' && chunk.item?.type === 'function_call') {
        const index = chunk.output_index;
        if (index === undefined || !Number.isSafeInteger(index)) protocol('done_index');
        else if (finishedCalls.has(index)) protocol('duplicate_done');
        else { finishedCalls.set(index, chunk.item); openCalls.delete(index); }
      }
      if (chunk.type === 'response.completed' || chunk.type === 'response.incomplete') {
        terminalEvent = observation.sseEvents;
        finished = true;
        account(data?.usage);
        if (chunk.type === 'response.incomplete') observation.fault ??= 'incomplete';
        else if (data?.status !== 'completed' || !Array.isArray(data.output)) protocol('terminal_shape');
        else {
          output = data.output;
          observation.complete = true;
        }
      }
    }
  }
  return {
    inspect, account, protocol,
    uncontested:(allowed:readonly string[])=>identified && !first && !conflict &&
      (!end?.sentinel || finished && !!usage) &&
      [...tools.values()].every(t=>allowed.includes(t.name) && (!finished || t.hasArgs)),
    audited() { if (!observation.fault) tentative = false; },
    report(stop:string, piCalls:number) {
      if (observation.fault !== 'protocol' || !first) return;
      const piStop = stop === 'stop' || stop === 'toolUse' || stop === 'length' || stop === 'error' || stop === 'aborted'
        ? stop : 'other';
      const terminal = !chat && observation.complete ? output.filter(o=>o?.type === 'function_call') : undefined;
      observation.protocol = { ...first, piStop, piCalls, doneCalls:finishedCalls.size,
        usage:conflict ? 'conflict' : usage ? 'confirmed' : 'missing',
        ...(terminalEvent !== undefined && { terminalEvent }),
        ...(terminal && { terminalCalls:terminal.length,
          terminalSubmission:terminal.some(c=>c.name === 'ctf_submit'),
          terminalRoom:terminal.some(c=>c.name === 'request_clean_room') }) };
    },
    finish() {
      if (chat && finished) observation.complete = true;
      else if (!finished) observation.fault ??= 'incomplete';
    },
    // Responses may also carry commentary and reasoning. Only release a
    // public assistant message corroborated by Pi's ordinary text blocks.
    finalText(piText: string) {
      if (chat) return piText;
      const last = output.findLast(o => o.type === 'message' && o.role === 'assistant' &&
        (o.phase == null || o.phase === 'final_answer') && (o.status == null || o.status === 'completed'));
      if (!Array.isArray(last?.content)) return undefined;
      const text = last.content.filter(p => p.type === 'output_text' && typeof p.text === 'string')
        .map(p => p.text).join('');
      return text && piText.endsWith(text) ? text : undefined;
    },
    usage(nonempty: boolean) {
      inspecting = false;
      if (tentative || (nonempty && usage?.output === 0)) conflict = true;
      if (conflict) observation.fault ??= 'usage_conflict';
      if (observation.streamError) observation.streamError.usage=conflict?'conflict':usage?'confirmed':'missing';
      return conflict ? null : usage;
    },
    // Keep the two public function-call representations on failure. No
    // private output items, response bodies or unverified actions reach Pi.
    conflictingCalls() {
      if (chat || !observation.fault) return undefined;
      function select(item:OutputItem,index:number) {
        return {index, name:typeof item.name==='string' ? item.name : null,
          id:typeof item.id==='string' ? item.id : null,
          callId:typeof item.call_id==='string' ? item.call_id : null,
          arguments:typeof item.arguments==='string' ? item.arguments : null};
      }
      return {done:Array.from(finishedCalls,([i,item])=>select(item,i)),
        terminal:output.flatMap((item,i)=>item?.type==='function_call' ? [select(item,i)] : [])};
    },
    verify(calls: Step[], reviewText?: string) {
      if (observation.fault) return;
      if (chat) {
        if (tools.size !== calls.length) return protocol('chat_tool_count');
        for (const [i, tool] of tools) {
          if (!tool.hasArgs) return protocol('chat_empty_arguments');
          if (calls[i]?.id !== tool.id || calls[i]?.name !== tool.name) return protocol('chat_tool_identity');
        }
        return;
      }
      // Responses repeats the final output. Don't deliver a different call
      // assembled from the deltas, or silently drop an unfinished call.
      try {
        let count = 0;
        for (const [i, item] of output.entries()) {
          // A malformed content block must fail inside the invoice path.
          // Throwing later in finalText would discard a confirmed bill.
          if (!item || typeof item !== 'object' || Array.isArray(item) ||
              (item.type === 'message' && Array.isArray(item.content) &&
                item.content.some(p => !p || typeof p !== 'object' || Array.isArray(p))))
            return protocol('output_item',i);
          if (item.type !== 'function_call') continue;
          const call = calls[count++], done = finishedCalls.get(i);
          if (!done) return protocol('missing_done',i);
          if (!item.id || !item.call_id) return protocol('missing_identity',i);
          if (toolIds.has(item.call_id)) return protocol('duplicate_id',i);
          if ((item.status != null && item.status !== 'completed') || (done.status != null && done.status !== 'completed'))
            return protocol('item_status',i);
          if (done.name !== item.name || done.id !== item.id || done.call_id !== item.call_id)
            return protocol('done_identity',i);
          if (typeof item.arguments !== 'string' || done.arguments !== item.arguments)
            return protocol('done_arguments',i);
          if (!call) return protocol('pi_count',i);
          if (call.id !== item.call_id + '|' + item.id || item.name !== call.name)
            return protocol('pi_identity',i);
          try {
            if (digest(JSON.parse(item.arguments)) !== digest(call.args)) return protocol('pi_arguments',i);
          } catch { return protocol('arguments_json',i); }
          toolIds.add(item.call_id);
        }
        if (finishedCalls.size !== count) return protocol('done_count');
        if (count !== calls.length) return protocol('pi_count');
        if (reviewText !== undefined && output.filter(item => item.type === 'message')
          .flatMap(item => item.content ?? []).filter(p => p.type === 'output_text').map(p => p.text).join('') !== reviewText) protocol('review_text');
      } catch { protocol('output_item'); }
    },
  };
}

// Build a fresh prefix for each authorized wake. Only the adapter's own
// validated exchanges may follow it.
function advisorFrame(plan:Profile,agent:Agent,value:string):Profile {
  const team=plan.preview.team;
  const role=team?.roles.find(r=>r.purpose===agent.role);
  if (!team || !role || agent.role==='main' || digest(plan.task)!==team.task ||
      digest(JSON.parse(value).task)!==digest(advisorTask(plan.task)))
    throw new Refusal('authorization');
  const tools=declarations(team.options,plan.config,agent.role,true);
  if (team.options.perspective) {
    // Rebuild the entire independent frame. Even an extra field could reveal a Solver hypothesis.
    const show=plan.preview.experiment?.showTime==='limits';
    const secondsLeft=show?JSON.parse(value).callLimits?.secondsLeft:undefined;
    if (agent.role!=='independent' || show && (!Number.isSafeInteger(secondsLeft) ||
        secondsLeft<0 || secondsLeft>plan.preview.seconds) ||
        value!==JSON.stringify({task:advisorTask(plan.task),index:[],
          publicText:perspectiveMaterials(plan.task,!!plan.material?.raw),
          ...(show && {callLimits:{secondsLeft,...outputStatus(plan.preview.maxOutputTokens)}})}))
      throw new Refusal('authorization');
  }
  const [system,prompt]=advisorMessages(agent.role,value,team.options.perspective);
  const instructions=system.content;
  if (digest(tools)!==role.schema || instructions!==role.instructions) throw new Refusal('authorization');
  const user={role:'user' as const,content:value};
  const context=normalizeContext({messages:[{...system,toolsAdded:tools},prompt]});
  const base=plan.body;
  const body='messages' in base ? {...base,messages:[{role:'system' as const,content:instructions},user],
    tools:tools.map(fn=>({type:'function',function:fn}))} :
    {...base,instructions,input:[user],tools:tools.map(fn=>({type:'function',...fn,strict:false}))};
  return {...plan,context,body};
}

export function diagnosticAdapter(plan: Profile, credential: string, observations: Observation[],
  transport: typeof fetch = globalThis.fetch, snapshot?: () => SolverStatus,
  diagnostics?: SolverDiagnostics, trace?: TraceWriter, agent?:Agent,
  stoppedOn?: () => Observation | undefined): DiagnosticAdapter & { queryRoom(brief: string): number; direct: DirectHistory | undefined } {
  const { preview, model, material } = plan;
  const role=preview.team?.roles.find(r=>r.purpose===agent?.role);
  if (agent && (!role || role.recipient!==preview.recipient)) throw new Refusal('authorization');
  const advisor=agent && agent.role!=='main';
  const materialReplayPages=!advisor && !!material && !material.raw && preview.experiment?.materialReplayPages===true;
  let frame=plan, extra:string[]=[], summary:string|undefined;
  const drafts = plan.study.includes('drafts');
  if (!credential || /\s/.test(credential)) throw new Refusal('authorization');
  if (!advisor && plan.initialStatus && !snapshot) throw new Refusal('authorization');
  let status: SolverStatus | undefined;
  const turns: Turn[] = [];
  let priorOffset = 0;
  const sent = new Set<string>(), outputs = new Map<string, string>();
  let brief = '', priorOutputBytes = 0, historyBytes=0;
  const direct = plan.study.includes('recall') ? new DirectHistory(plan.task.prompt) : undefined;
  const tails=(actual:TranscriptContext)=>{
    const appended:string[]=[];
    for (const m of actual.messages.slice(frame.context.messages.length+(summary?1:0)).reverse()) {
      if (m.role!=='user' || typeof m.content!=='string') break;
      appended.unshift(m.content);
      if (!preview.team) break;
    }
    return appended;
  };
  // In this mode the complete validated snapshot is the only allowed user input.
  const independentFrame = (actual: TranscriptContext) => {
    if (advisor && preview.team?.options.perspective && (frame===plan || actual.messages.length!==2 ||
        turns.length || summary || brief || extra.length)) throw new Refusal('authorization');
  };
  const assemble = (actual: TranscriptContext, purpose: Purpose, visible?: DirectHistory) => {
    independentFrame(actual);
    if (advisor && preview.team?.options.perspective && purpose!=='independent')
      throw new Refusal('authorization');
    if (purpose==='compression') {
      const template=compressionBody(plan,actual);
      return {template,pages:[],input:measure(template)};
    }
    if (purpose==='review'||purpose==='organize'||purpose==='semantic') {
      if (advisor) throw new Refusal('authorization');
      const template=memoryBody(plan,actual,purpose);
      return {template,pages:[],input:measure(template)};
    }
    if (preview.team ? purpose!==agent?.role || advisor && frame===plan : purpose!=='main')
      throw new Refusal('authorization');
    const pages: OutputPage[] = [];
    const template = transcript(frame, actual, turns, outputs, [...brief?[brief]:[],...extra], pages, status, visible, summary,true,false,materialReplayPages);
    return { template, pages, input: material ? measure(template) : preview.firstInputCeiling };
  };
  return {
    ...(preview.memoryStudy && {memoryPurposes:preview.memoryStudy.purposes}),
    ...(preview.memoryStudy?.source==='Contest-CTF' && {contestMemory:true as const}),
    ...(preview.team && {team:{hash:preview.team.hash,...(agent && {agent}),
      ...(advisor && preview.experiment?.showTime==='limits' && {showAdvisorLimits:true as const}),
      ...(advisor && {advisorInput(value:string){
        if (preview.team?.options.perspective) frame=plan;
        frame=advisorFrame(plan,agent,value);
      }})}}),
    model, recipient: preview.recipient, maxRounds: plan.config.maxRounds, solver: !!material,
    ...('constraint' in preview && preview.constraint?.mode==='prompt-only' && {submitOnly:true}),
    firstInput: preview.firstInputCeiling, direct,
    summary(text) {summary=text;},
    inputSize(actual, paginate: boolean|'minimum'=true) {
      independentFrame(actual);
      return measure(transcript(frame, actual, turns, outputs, tails(actual), undefined, advisor?undefined:plan.initialStatus,
        undefined,summary,paginate!==false,paginate==='minimum',materialReplayPages));
    },
    ...(agent?.role==='main' && preview.team?.options.advicePages && {
      adviceSize(trial:TranscriptContext) {
        if(trial.messages.at(-1)?.role!=='user')return;
        const base=normalizeContext({messages:trial.messages.slice(0,-1)});
        const project=(context:TranscriptContext,budget:SolverStatus)=>{
          const slots:OutputTrial[]=[];
          const input=measure(transcript(frame,context,turns,outputs,tails(context),undefined,budget,
            undefined,summary,true,false,materialReplayPages,slots));
          return {input,slots};
        };
        // Never take a second live status snapshot. Single-digit submission
        // counts have fixed width. Try each possible width of the countdown.
        let budget=plan.initialStatus;
        if(!budget || 'currency' in budget || String(budget.submissions.limit).length!==1)return;
        let size=0;
        for(;;) {
          const before=project(base,budget),after=project(trial,budget);
          if(after.input>before.input || !onlyShorterPages(before.slots,after.slots))return;
          size=Math.max(size,after.input);
          if(budget.secondsLeft===undefined || budget.secondsLeft<10)return size;
          budget={...budget,secondsLeft:Math.floor(budget.secondsLeft/10)};
        }
      }
    }),
    toolResult(id, text) {
      diagnostics?.result(id, text);
      outputs.set(id, digest(text));
      priorOutputBytes += Buffer.byteLength(JSON.stringify(text)) - 2;
    },
    // A memory reply must be clipped before its receipt and any review.
    // Measure the shortest legal transcript with all current calls and
    // empty output slots. Each appended array item costs one comma.
    queryRoom(brief) {
      const turn = turns.at(-1);
      if (!turn) throw new Refusal('authorization');
      const frame = [...toolFrame(plan, turn), ...turn.steps.map(step => toolSlot(plan, step.id, ''))];
      const remaining = model.contextWindow - preview.maxOutputTokens - measure(plan.body) - (plan.initialStatus ? measure(statusMessage(plan.initialStatus))+1 : 0) - priorOutputBytes - historyBytes -
        frame.reduce((n, item) => n + measure(item) + 1, 0) -
        (brief ? measure({ role: 'user', content: brief }) + 1 : 0);
      const queries = turn.steps.filter(s => s.name === 'ask_memory' && !outputs.has(s.id));
      return Math.floor(remaining / Math.max(1, queries.length));
    },
    brief(text, tails=[]) {
      if (tails.length && !agent) throw new Refusal('authorization');
      brief = text;
      extra = tails.slice();
    },
    authorize(actual, remaining, purpose) {
      if (purpose === 'main' && plan.initialStatus) status = snapshot!();
      const { input, template } = assemble(actual, purpose);
      const output = material ? outputAllowance(preview.price, input, preview.maxOutputTokens, remaining) :
        preview.maxOutputTokens;
      if (!output) throw new Refusal('exhausted');
      const payload = digest(withOutput(template, output));
      return { payload, input, output, ...(material && purpose === 'main' && {
        // Preserve the original status snapshot, history, tools and inputs.
        requote(remaining: number) {
          if (digest(withOutput(template, output)) !== payload) throw new Refusal('authorization');
          const limit = outputAllowance(preview.price, input, output, remaining);
          return limit ? { payload: digest(withOutput(template, limit)), output: limit } : undefined;
        },
      }) };
    },
    async send(actual, request, signal, dispatch, afterDispatch, localDeadline, confirmSubmission) {
      if (sent.has(request.id)) throw new Refusal('replay');
      const review = request.purpose === 'review';
      const compression = request.purpose==='compression';
      const memory=request.purpose==='organize' || request.purpose==='semantic';
      const auxiliary = review || compression || memory;
      if (!review && preview.team && (!request.agent || !agent || digest(request.agent)!==digest(agent)))
        throw new Refusal('authorization');
      const { template, input, pages } = assemble(actual, request.purpose, direct);
      const body = withOutput(template, request.output);
      if (request.payload !== digest(body) || request.output > preview.maxOutputTokens || request.input !== input ||
          measure(body) > input) throw new Refusal('authorization');
      sent.add(request.id);
      const wire = JSON.stringify(body);
      if (wire.includes(credential)) throw new Refusal('authorization');
      const observation: Observation = { ...(!auxiliary && status && { solverStatus: status }), purpose: request.purpose, briefBytes: auxiliary ? 0 : Buffer.byteLength(brief) };
      if ('longTask' in preview && preview.longTask && !auxiliary) {
        // transcript() validated this exact suffix against the adapter's own
        // turns. Count only newly delivered lookup results, never the whole replay.
        const visibleTurns = actual.messages.filter(m => m.role === 'assistant').length;
        const omittedTurns = turns.length - visibleTurns;
        const first = turns.findIndex(t => t.steps.some(s => s.name === 'run_command'));
        const frame = { bytes: Buffer.byteLength(wire), reserve: request.output, visibleTurns, omittedTurns,
          removed: Math.max(0, omittedTurns - priorOffset), firstCommandVisible: first >= omittedTurns,
          branchStart: !turns.length, workHits: 0, goalHits: 0, reads: 0, pages: pages.length };
        priorOffset = omittedTurns;
        for (const m of actual.messages.slice(actual.messages.findLastIndex(v => v.role === 'assistant') + 1)) {
          if (m.role !== 'toolResult' || m.isError || m.content[0]?.type !== 'text' ||
              !['ask_memory','read_trace'].includes(m.toolName)) continue;
          try {
            const v = JSON.parse(m.content[0].text);
            if (m.toolName === 'ask_memory') {
              if (Array.isArray(v.work)) frame.workHits += v.work.length;
              if (Array.isArray(v.intents)) frame.goalHits += v.intents.length;
            } else if (v.status === 'ok' && typeof v.text === 'string') frame.reads++;
          } catch { /* A refused lookup supplies no usable evidence. */ }
        }
        observation.frame = frame;
      }
      if (pages.length) observation.outputPages = pages;
      if (diagnostics && !auxiliary) {
        for (const m of actual.messages) {
          if (m.role === 'toolResult' && !m.isError && m.toolName === 'ask_memory')
            diagnostics.presented(m.toolCallId, request.id);
        }
      }
      const start = performance.now();
      const end:ClientEnd|undefined=preview.experiment?.finishPair===true && localDeadline?{}:undefined;
      let transportSignal:AbortSignal|undefined;
      const received = reception(observation, model, end);
      const receipt=end && request.purpose==='main' && request.delivery ? confirmSubmission : undefined;
      let acknowledged=false;
      const inspectFrame:typeof received.inspect=(event,error,trailing,cancelled)=>{
        received.inspect(event,error,trailing,cancelled);
        // A permit, HTTP headers and cancelled suffixes do not establish
        // receipt. A later protocol fault still invalidates the deadline.
        if (!receipt || acknowledged || error || trailing || cancelled || end?.invalid ||
            observation.status!==200 || observation.fault || !received.uncontested(role?.tools??preview.tools)) return;
        acknowledged=true;
        receipt();
      };
      if (review) {
        const trigger = JSON.parse(String(actual.messages[0]!.content)).trigger;
        if (trigger === 'assess' || trigger === 'conflict') observation.reviewTrigger = trigger;
      }
      let invoked = false;
      let refused: Refusal | undefined;
      let continuation = '';
      const inspect = (event: unknown) => {
        if (!event || typeof event !== 'object') return;
        const chunk = event as Event;
        // DeepSeek requires the exact provider continuation on tool turns.
        // Keep it transient and scoped to this same model/session. Never
        // persist, display, interpret or consult it for control decisions.
        if (material && !auxiliary && ['flash','raccoon'].includes(preview.route)) {
          const part = chunk.choices?.[0]?.delta?.reasoning_content;
          if (typeof part === 'string') continuation += part;
        }
      };
      const options: SimpleStreamOptions = {
        apiKey: 'handled-at-dispatch', env: {}, signal, maxTokens: request.output,
        maxRetries: 0, cacheRetention: 'none', timeoutMs: preview.seconds * 1000,
        onPayload: () => body, onProviderStreamEvent: inspect,
        fetch: async (input, init) => {
          if (invoked || String(input) !== preview.url || init?.method !== 'POST' || init.body !== wire) {
            throw (refused = new Refusal('authorization'));
          }
          invoked = true;
          signal.throwIfAborted();
          try { dispatch(); }
          catch (e) { throw (refused = e instanceof Refusal ? e : new Refusal('authorization')); }
          // A permit can expire while Pi prepares the request. Count only
          // dispatches, including transports that fail on the first call.
          observations.push(observation);
          const combined = init.signal ? AbortSignal.any([signal, init.signal]) : signal;
          if (end) transportSignal=combined;
          const submit = () => transport(preview.url, {
              method: 'POST', body: wire, redirect: 'error', credentials: 'omit',
              headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + credential },
              signal: combined,
            });
          try {
            let pending:Promise<Response>;
            try { pending = submit(); }
            finally {
              afterDispatch?.();
              // This is the actual, post-fit payload. Keep credentials, headers
              // and DeepSeek's transient private continuation out of the file.
              if (trace) {
                const copy = JSON.parse(wire);
                for (const m of copy.messages ?? []) delete m.reasoning_content;
                trace.request(request,copy);
              }
            }
            const response = await pending;
            observation.status = response.status;
            const retry = retryAfterSeconds(response.headers.get('retry-after'));
            if (retry!==undefined) observation.retryAfterSec=retry;
            if (!response.ok || response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'text/event-stream') {
              const raw = await errorBody(response, combined, observation);
              observation.fault = classify(response.status, raw);
              if (observation.fault === 'protocol') received.protocol(response.ok ? 'content_type' : 'http_status');
              try { received.account(JSON.parse(raw)?.usage); } catch { /* Non-JSON diagnostic. */ }
              return new Response('{}', { status: response.ok ? 502 : response.status });
            }
            return eventResponse(response, combined, observation, receipt ? inspectFrame : received.inspect, received.finish,
              (fault,code) => {
                if (fault === 'protocol') received.protocol(code ?? 'event_decode');
                else observation.fault ??= fault;
              }, received.audited,end);
          } catch (error) {
            observation.fault ??= observation.status === undefined ? (signal.aborted ? 'aborted' : 'network') :
              receptionFault(error, signal);
            if (observation.fault === 'protocol') received.protocol('body_decode');
            throw new Error('Transport unavailable');
          }
        },
      };
      const stream = model.api === 'openai-responses'
        ? responses(model, actual, options) : streamSimple(model, actual, options);
      // result() alone leaves Pi's partial-event queue populated.
      for await (const _ of stream) { /* Only release the validated final result. */ }
      const reply = await stream.result();
      observation.elapsedMs = Math.ceil(performance.now() - start);
      if (refused) throw refused;
      const prior=observation.fault;
      // Stopping on this very response may abort its still-open stream.
      // Keep the fault that triggered the stop, never a sibling's fault.
      if (signal.aborted && (!prior || stoppedOn?.() !== observation)) observation.fault = 'aborted';
      const usage = received.usage(reply.content.some(b => b.type === 'toolCall' || (b.type === 'text' && b.text.length > 0)));
      if (end && signal.aborted) {
        // Record only the first failed condition. No provider fields, exception text or partial content.
        if (!end.closed) observation.deadlineBlock='body_open';
        else if (!end.unlocked) observation.deadlineBlock='body_locked';
        else if (!end.boundary) observation.deadlineBlock='partial_frame';
        else if (end.invalid) observation.deadlineBlock=end.issue??'invalid_body';
        else if (!(signal.reason instanceof Refusal) || signal.reason.reason!=='deadline' ||
            transportSignal?.reason!==signal.reason || !localDeadline?.()) observation.deadlineBlock='other_signal';
        else if (reply.stopReason!=='aborted') observation.deadlineBlock='other_stop';
        else if (observation.status!==200 || !observation.responseModelMatches ||
            !received.uncontested(auxiliary?[]:role?.tools??preview.tools)) observation.deadlineBlock='unverified_event';
        else if (observations.at(-1)!==observation || observations.some(o=>o!==observation &&
            (o.fault || o.status!==200 || !o.complete || !o.responseModelMatches))) observation.deadlineBlock='prior_fault';
        else if (prior && prior!=='aborted' || observation.streamError || observation.limit) observation.deadlineBlock='response_fault';
        else {
          const at=Date.now();
          if (at>=request.until) observation.localEnd={requestId:request.id,kind:'deadline',at};
          else observation.deadlineBlock='early';
        }
      }
      if (!observation.complete) observation.fault ??= 'incomplete';
      if (!usage) observation.fault ??= 'usage_missing';
      if (!observation.responseModelMatches) observation.fault ??= 'model_mismatch';
      const calls = reply.content.filter(b => b.type === 'toolCall');
      const record = (toolIds:string[]) => trace?.write('response',{
        requestId:request.id,purpose:request.purpose,stopReason:reply.stopReason,
        content:publicBlocks(reply),toolIds, status:observation.status,complete:!!observation.complete,
        fault:observation.fault,protocol:observation.protocol,streamError:observation.streamError,elapsedMs:observation.elapsedMs,
        frame:observation.frame,pages:observation.outputPages,reviewTrigger:observation.reviewTrigger,
        responseBytes:observation.responseBytes,sseEvents:observation.sseEvents,limit:observation.limit,
        unverifiedCalls:received.conflictingCalls(),
      });
      const reviewText = auxiliary ? reply.content.filter(b => b.type === 'text').map(b => b.text).join('') : undefined;
      received.verify(calls.map(c => ({ id: c.id, name: c.name, args: c.arguments })), reviewText);
      const ended = material && reply.stopReason === 'stop' && !calls.length;
      if (!observation.fault && !ended) {
        if (reply.stopReason !== 'toolUse') received.protocol(reply.stopReason === 'error' ? 'pi_decode' : 'pi_stop');
        else if (calls.length < 1 || (!material && calls.length !== 1)) received.protocol('tool_count');
        else for (const c of calls) {
          if (c.argumentsError) received.protocol('pi_arguments_error');
          else if (!(role?.tools??preview.tools).includes(c.name)) received.protocol('tool_not_declared');
          else if (JSON.stringify(c.arguments).includes(credential)) received.protocol('protected_value');
          else if (c.name === 'ctf_submit') {
            const candidate = drafts && Object.hasOwn(c.arguments,'draftId') ? c.arguments.draftId : c.arguments.candidate;
            if (typeof candidate !== 'string' || !candidate.trim() || Object.keys(c.arguments).length !== 1)
              received.protocol('submission_shape');
            else if (!material && !/^[A-Z]{1,8}$/.test(candidate)) received.protocol('submission_format');
          }
          if (observation.fault) break;
        }
      }
      if (compression && !observation.fault) {
        const text=reviewText!;
        if (text.includes(credential)) received.protocol('protected_value');
        else if (!ended || !text.trim() || !text.isWellFormed()) received.protocol('pi_stop');
        else {
          record([]);
          return { usage, confirmed:true, reply:{...reply,content:[{type:'text',text}]} };
        }
      }
      if ((review || memory) && !observation.fault) {
        const text = reviewText!;
        try {
          const content=decodeMemoryReply(request.purpose,text,actual);
          if (text.includes(credential)) received.protocol('protected_value');
          else if (!ended || !content)
            received.protocol(review?'review_shape':'memory_shape');
          else {
            record([]);
            return { usage, confirmed: true, reply: { ...reply, content: [{ type: 'text', text:content }] } };
          }
        } catch { received.protocol(review?'review_json':'memory_json'); }
      }
      received.report(reply.stopReason,calls.length);
      const content = observation.fault ? [] : calls.map((c, i) => ({
        type: 'toolCall' as const, name: c.name, arguments: c.arguments, id: request.id + '_' + i,
      }));
      record(content.map(c=>c.id));
      if (diagnostics && !observation.fault && !auxiliary) {
        if (ended) diagnostics.final(request.id,
          received.finalText(reply.content.filter(b => b.type === 'text').map(b => b.text).join('')));
        for (const c of content) if ((c.name === 'ctf_submit' || c.name === 'ctf_draft') &&
            typeof c.arguments.candidate === 'string') diagnostics.candidate(c.arguments.candidate);
        for (const c of content) if (c.name === 'ask_memory') diagnostics.query(c.id, request.id, c.arguments);
      }
      if (material && !observation.fault && content.length) {
        priorOutputBytes = 0;
        historyBytes=0;
        // Quote lookup replies before registering their evidence/review. Even
        // the shortest legal replay must retain all uncompressed exchanges.
        if (content.some(c=>c.name==='ask_memory')) {
          const tails=[...brief?[brief]:[],...extra];
          const skeleton=transcript(frame,actual,turns,outputs,tails,undefined,undefined,undefined,summary,true,true);
          historyBytes=measure(skeleton)-measure(frame.body)-tails.reduce((n,content)=>n+measure({role:'user',content})+1,0);
        }
        turns.push({ continuation, steps: content.map(c => ({ id: c.id, name: c.name,
          args: structuredClone(historyArguments(c.name,c.arguments)) })) });
        observation.tools = content.map(c => c.name);
      }
      return { usage, confirmed: receipt ? acknowledged : observation.responseModelMatches === true, reply: {
        api: model.api, provider: model.provider, model: model.id, role: 'assistant', content,
        stopReason: observation.fault ? 'error' : ended ? 'stop' : 'toolUse', timestamp: Date.now(), usage: reply.usage,
      } };
    },
  };
}
