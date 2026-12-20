import { setTimeout as delay } from 'node:timers/promises';
import { createAssistantMessageEventStream, createFauxCore, fauxAssistantMessage, normalizeContext,
  type AssistantMessage, type Model, type TranscriptContext } from '@earendil-works/pi-ai';
import type { StreamFn } from '@earendil-works/pi-agent-core';
import { digest, isMemoryPurpose, localFlash, memoryPurposes, type Item, type Purpose, type UsageUpdate } from './policy.js';
import { Ledger, type Attempt, type Binding, type Denial, type Request, type Requote, type VisibilityReceipt } from './ledger.js';
import { publicBlocks, publicHistory, type TraceWriter } from './trace.js';
import type { Agent } from '../team/plan.js';

export const OFFLINE_MODEL = 'faux/note@1';
const createAdapter = () => createFauxCore({ provider: 'faux', models: [{ id: 'note@1' }] });
export const model = createAdapter().getModel();
export type Invoice = {
  reply: AssistantMessage; usage?: UsageUpdate | null; transient?: 'busy' | 'unavailable';
  // Trusted adapter metadata only. Never derive acknowledgement from model text.
  visible?: VisibilityReceipt;
  confirmed?: boolean;
};
export type Supplier = (packet: { context: TranscriptContext; request: Attempt; signal: AbortSignal }) =>
  Invoice | Promise<Invoice>;
export type DiagnosticAdapter = {
  submitOnly?:boolean;
  contestMemory?: true;
  memoryPurposes?: readonly ('organize'|'semantic')[];
  team?: {hash:string; agent?:Agent; showAdvisorLimits?:true; advisorInput?:(value:string)=>void};
  model: Model<'openai-completions'> | Model<'openai-responses'>; recipient: string; maxRounds: number | undefined;
  solver: boolean;
  firstInput: number;
  inputSize(context: TranscriptContext, paginate?:boolean|'minimum'): number;
  adviceSize?(trial:TranscriptContext):number|undefined;
  toolResult(id: string, text: string): void;
  brief(text: string, extra?:string[]): void;
  summary?(text:string|undefined):void;
  authorize(context: TranscriptContext, remaining: number, purpose: Purpose):
    { payload: string; input: number; output: number; requote?: Requote };
  send(context: TranscriptContext, request: Attempt, signal: AbortSignal, dispatch: () => void,
    afterDispatch?: () => void, localDeadline?:()=>boolean, confirmSubmission?:()=>void): Promise<Invoice>;
};
export type Phase = 'reserved' | 'permitted' | 'received' | 'streaming' | 'reply' | 'settled' | 'delivered';
export type Probe = (phase: Phase, request: Attempt) => void;
export type Packet = {
  agent?: Agent; protectInput?: number;
  requiredCompression?:true;
  adviceWindow?:{deadline:number;longestMs:number};
  authorized?:()=>boolean;
  purpose: Purpose; action: string; context: TranscriptContext; manifest: Item[];
  delivery?: Request['delivery'];
  onSubmission?: (attempt: Attempt) => void;
  onVisible?: (briefId: string) => void;
};
export class Refusal extends Error {
  constructor(readonly reason: Denial | 'provider' | 'aborted' | 'unverified_adapter' | 'archive' | 'advice_time') { super(reason); }
}

export const inputSize = (context: TranscriptContext) => Buffer.byteLength(JSON.stringify(context.messages));
export function snapshot(purpose: Exclude<Purpose, 'main'>, action: string, value: unknown, manifest: Item[]): Packet {
  return { action, purpose, manifest, context: normalizeContext({
    messages: [{ role: 'user', content: JSON.stringify(value), timestamp: 0 }],
  }) };
}

function remember(origins: Map<string, Item['category']>, version: string, category: 'prompt' | 'attachment' | 'reference') {
  const prior = origins.get(version);
  if (prior && prior !== category) throw new Refusal('authorization');
  origins.set(version, category);
}

export function resultStream(message: AssistantMessage) {
  const stream = createAssistantMessageEventStream();
  if (message.stopReason === 'error' || message.stopReason === 'aborted') {
    stream.push({ type: 'error', reason: message.stopReason, error: message });
  } else if (message.stopReason === 'stop' || message.stopReason === 'toolUse') {
    stream.push({ type: 'start', partial: { ...message, content: [] } });
    stream.push({ type: 'done', reason: message.stopReason, message });
  } else throw new Refusal('provider');
  stream.end(message);
  return stream;
}

function clean(message: AssistantMessage, context: TranscriptContext) {
  const seen = new Set(context.messages.flatMap(m => m.role === 'toolResult' ? [m.toolCallId] : []));
  const content = message.content.flatMap<AssistantMessage['content'][number]>(block => {
    if (block.type === 'text') return [{ type: 'text', text: block.text }];
    if (block.type !== 'toolCall') return [];
    if (block.argumentsError || typeof block.id !== 'string' || !block.id.trim() || seen.has(block.id)) {
      throw new Refusal('provider');
    }
    seen.add(block.id);
    return [{ type: 'toolCall', id: block.id, name: block.name, arguments: block.arguments }];
  });
  return { ...fauxAssistantMessage(content, { stopReason: message.stopReason, timestamp: message.timestamp }),
    api: message.api, provider: message.provider, model: message.model, usage: message.usage };
}

async function abortable<T>(work: Promise<T>, signal: AbortSignal) {
  let end!: () => void;
  const stopped = new Promise<never>((_, reject) => {
    end = () => reject(new Refusal('aborted'));
    if (signal.aborted) end();
    else signal.addEventListener('abort', end, { once: true });
  });
  try { return await Promise.race([work, stopped]); }
  finally { signal.removeEventListener('abort', end); }
}

type RequestCheck = (expired?:()=>void) => boolean;

// Only the separate diagnostic entry point can supply the restricted
// Pi transport. Offline suppliers cannot acquire a network target.
export class Calls {
  readonly #abort = new AbortController();
  readonly #active = new Set<Promise<unknown>>();
  readonly #checks = new Set<RequestCheck>();
  readonly #origins = new Map<string, Item['category']>();
  lastFailure: Refusal | undefined;
  constructor(readonly book: Ledger, readonly binding: Binding, private supplier: Supplier | DiagnosticAdapter,
    private now = Date.now, private probe?: Probe, readonly trace?:TraceWriter) {
    trace?.branch(binding,book.state(binding.job).rounds);
  }
  get diagnostic() { return typeof this.supplier !== 'function'; }
  get submitOnly() { return typeof this.supplier!=='function' && !!this.supplier.submitOnly; }
  get solver() { return typeof this.supplier !== 'function' && this.supplier.solver; }
  get firstInput() { return typeof this.supplier !== 'function' && this.supplier.solver ? this.supplier.firstInput : undefined; }
  inputSize(context: TranscriptContext, paginate?:boolean|'minimum') {
    return typeof this.supplier !== 'function' && this.supplier.solver ?
      this.supplier.inputSize(context,paginate) : inputSize(context);
  }
  toolResult(id: string, text: string) {
    if (typeof this.supplier !== 'function') this.supplier.toolResult(id, text);
  }
  summary(text:string|undefined) {
    if (typeof this.supplier!=='function') this.supplier.summary?.(text);
  }
  brief(text: string, extra?:string[]) {
    if (typeof this.supplier !== 'function') this.supplier.brief(text, extra);
  }
  get showAdvisorLimits() { return typeof this.supplier!=='function' && this.supplier.team?.showAdvisorLimits===true; }
  advisorInput(agent:Agent,value:string) {
    if (typeof this.supplier === 'function') return;
    const team=this.supplier.team;
    if (!team?.advisorInput || !team.agent || team.agent.session!==agent.session ||
        agent.role==='main' || agent.role!==team.agent.role) throw new Refusal('authorization');
    team.advisorInput(value);
  }
  get piModel() { return typeof this.supplier === 'function' ? model : this.supplier.model; }
  get signal() { return this.#abort.signal; }
  source(version: string, category: 'prompt' | 'attachment' | 'reference') {
    remember(this.#origins, version, category);
  }
  require(check: RequestCheck) {
    this.#checks.add(check);
    return () => { this.#checks.delete(check); };
  }
  #denial(authorized?: RequestCheck, watching=false, summary=false) {
    try {
      // A live summary also rechecks the source Solver's binding and files.
      // Carry its explicit deadline through the same path as the other guards.
      const nested=watching && summary && authorized;
      if (authorized && !nested && !authorized()) return 'authorization';
      for(const check of nested?[nested,...this.#checks]:this.#checks){
        let expired=false;
        const ok=check(watching?()=>{expired=true;}:undefined);
        if(!ok || expired)return expired?'deadline':'authorization';
      }
    } catch { return 'authorization'; }
  }
  #valid(authorized?:RequestCheck) {
    return !this.#denial(authorized);
  }
  #blocked(req?: Request, authorized?: RequestCheck, watching=false) {
    const gate = this.book.active(this.binding, req);
    if (!gate.ok) return new Refusal(gate.reason === 'inactive' ? 'aborted' : gate.reason);
    const denied=this.#denial(authorized,watching,req?.purpose==='compression');
    // Only an explicit nested deadline can request a fresh ledger check.
    // Never infer the cause of a failed check from the clock afterwards.
    if(denied==='deadline'){
      const current=this.book.active(this.binding,req);
      if(!current.ok && current.reason==='deadline')return new Refusal('deadline');
    }
    if(denied)return new Refusal('authorization');
  }
  #guard(controller: AbortController, req?: Request, authorized?: RequestCheck) {
    const timer = setInterval(() => {
      try {
        const refusal = this.#blocked(req, authorized, true);
        if (refusal) controller.abort(refusal);
      } catch { controller.abort(); }
    }, 20);
    return () => clearInterval(timer);
  }

  // A stop can be committed by a second SQLite connection (control plane or
  // judge). Keep tool execution under the same cancellation scope as streams.
  watch() { return this.#guard(this.#abort); }

  async retire() {
    this.#abort.abort();
    while (this.#active.size) await Promise.allSettled([...this.#active]);
  }

  async stop(phase: 'cancelled' | 'closed' | 'pausing') {
    this.book.stop(this.binding.job, phase, this.binding);
    await this.retire();
    if (phase === 'pausing') this.book.paused(this.binding.job, true, this.binding);
  }

  track<T>(task: Promise<T>) {
    this.#active.add(task);
    const drop = () => this.#active.delete(task);
    void task.then(drop, drop);
    return task;
  }

  call(packet: Packet, external?: AbortSignal, authorized?: RequestCheck) {
    return this.track(this.#send(packet, external, authorized));
  }

  #assemble(packet: Packet, origins: Map<string, Item['category']>) {
    const { book, binding } = this;
    const { plan } = book.state(binding.job);
    const adapter = typeof this.supplier !== 'function' ? this.supplier : undefined;
    const contestMemory=plan.contestMemory && isMemoryPurpose(packet.purpose);
    const timed=plan.team?.options.waitForAdvice==='measured' &&
      (packet.purpose==='management'||packet.purpose==='planning'||packet.purpose==='independent');
    if(timed!==!!packet.adviceWindow || packet.adviceWindow &&
       (!Number.isSafeInteger(packet.adviceWindow.deadline) ||
        !Number.isSafeInteger(packet.adviceWindow.longestMs) || packet.adviceWindow.longestMs<0))
      throw new Refusal('authorization');
    const allowed=(purpose:Purpose)=>purpose==='main' ||
      adapter?.solver && (plan.features?.allowCompaction && purpose==='compression' || plan.features?.memoryAgent && purpose==='review' ||
        (!plan.team || plan.contestMemory && plan.team.contestMemory) && isMemoryPurpose(purpose) && plan.features?.memoryAgent && plan.features[purpose] &&
          adapter.memoryPurposes?.includes(purpose) ||
        plan.team?.roles.some(r=>r.purpose===purpose && r.recipient===adapter.recipient));
    if (plan.recipient !== (adapter?.recipient ?? OFFLINE_MODEL) ||
      (adapter && (!allowed(packet.purpose) || plan.retry || !plan.estimateCurrency ||
        adapter.contestMemory!==plan.contestMemory || plan.contestMemory &&
          (adapter.model.id!==localFlash.id || adapter.model.baseUrl!==localFlash.baseUrl ||
           adapter.model.provider!=='raccoon' || adapter.model.api!=='openai-completions' ||
           adapter.memoryPurposes?.length!==memoryPurposes.filter(k=>plan.features?.[k]).length) ||
        plan.limits.maxRounds !== adapter.maxRounds || plan.limits.maxOutputTokens !== adapter.model.maxTokens ||
        adapter.team?.hash!==plan.team?.hash || plan.grants.some(g => !allowed(g.purpose)))))
      throw new Refusal('unverified_adapter');
    const context = normalizeContext({ messages: structuredClone(packet.context.messages) });
    if (packet.agent && (!plan.team || adapter && (!adapter.team?.agent ||
        digest(packet.agent)!==digest(adapter.team.agent)))) throw new Refusal('authorization');
    if (contestMemory && plan.team && packet.agent?.role!=='main') throw new Refusal('authorization');
    if (packet.purpose==='compression' && context.messages.length===2) {
      if (context.messages[0]?.role!=='system' || context.messages[1]?.role!=='user') throw new Refusal('authorization');
    } else if ((!packet.agent || contestMemory) && packet.purpose !== 'main' && (context.messages.length !== 1 || context.messages[0]?.role !== 'user')) {
      throw new Refusal('authorization');
    }
    const { input, output, payload, requote } = adapter?.authorize(context, book.balance(binding.job).micros.settled!, packet.purpose) ??
      { input: inputSize(context), payload: digest(context), output: plan.limits.maxOutputTokens };
    const req: Request = {
      ...(packet.agent && {agent:structuredClone(packet.agent)}),
      ...(packet.requiredCompression && {requiredCompression:true}),
      ...(packet.protectInput !== undefined && {protectInput:packet.protectInput}),
      action: packet.action, purpose: packet.purpose, manifest: structuredClone(packet.manifest),
      input, output, payload,
      ...(packet.delivery && { delivery: structuredClone(packet.delivery) }),
    };
    if (contestMemory && adapter) req.protectInput=Math.max(req.protectInput??0,adapter.firstInput);
    if (req.purpose === 'review' || req.purpose === 'semantic') {
      // Assertions and queries are free text from the solver. A citation
      // narrows the evidence to check, never the material the author could
      // have copied. Use the actual submitted branch even after a restart.
      const readable = new Set<string>();
      for (const prior of book.attempts(binding.job)) {
        if (prior.purpose !== 'main' || !prior.submitted || prior.branch !== binding.branch) continue;
        // Team attempts share a job root. Only the issuing Solver's history
        // is a source for this question, including earlier resumed turns.
        if (contestMemory && req.agent && (prior.agent?.session!==req.agent.session ||
            prior.agent.branch!==req.agent.branch || prior.agent.worker!==req.agent.worker)) continue;
        for (const item of prior.manifest) {
          if (!item.versions) throw new Refusal('authorization');
          for (const version of item.versions) {
            readable.add(version);
            if (item.category === 'prompt' || item.category === 'attachment' || item.category === 'reference') {
              remember(origins, version, item.category);
            }
          }
        }
      }
      if (readable.size) req.manifest.push({ category: 'brief', versions: [...readable].sort() });
    }
    if (['review', 'organize', 'semantic', 'compression'].includes(req.purpose)) {
      const versions = [...new Set(req.manifest.flatMap(item => item.versions ?? []))];
      if (versions.length && !req.manifest.some(i => i.category === 'output')) {
        req.manifest.push({ category: 'output', versions });
      }
      for (const version of versions) {
        const category = origins.get(version);
        if (category && !req.manifest.some(i => i.category === category && i.versions?.includes(version))) {
          req.manifest.push({ category, versions: [version] });
        }
      }
    }
    req.manifest.push({ category: 'metadata', versions: [] });
    return { context, req, requote, paced:plan.limits.minIntervalMs !== undefined };
  }

  // No reservations or changes to the branch's origin map during approval.
  preflight(packet: Packet) {
    const { req } = this.#assemble(packet, new Map(this.#origins));
    const gate = this.book.active(this.binding, req);
    if (this.signal.aborted || !gate.ok) throw new Refusal(gate.ok ? 'aborted' : gate.reason);
  }

  async #send(packet: Packet, external?: AbortSignal, authorized?: RequestCheck): Promise<AssistantMessage> {
    const { book, binding } = this;
    const { context, req, requote, paced } = this.#assemble(packet, this.#origins);
    const expiry = new AbortController();
    const signals = [this.signal, expiry.signal, ...(external ? [external] : [])];
    const signal = AbortSignal.any(signals);
    const unguard = this.#guard(expiry, req, authorized);
    const adviceWindow=packet.adviceWindow;
    // This estimate can decline an optional follow-up only before transport.
    // Passing the estimate in flight must never cancel or extend a request.
    const checkRoom=()=>{
      if (adviceWindow && adviceWindow.longestMs>0 && this.now()>=adviceWindow.deadline-adviceWindow.longestMs)
        throw new Refusal('advice_time');
    };
    const blocked = () => signal.aborted ? new Refusal('aborted') : this.#blocked(req, authorized);
    let current: Attempt | undefined;
    let lastRequest:string|undefined;
    let waitingId: string | undefined;
    let retryId: string | undefined;
    try {
      for (;;) {
        if (signal.aborted) throw new Refusal('aborted');
        if (!this.#valid(authorized)) throw new Refusal('authorization');
        if (adviceWindow) checkRoom();
        const admission = book.reserve(binding, req, waitingId && requote ? { id: waitingId, requote } : undefined);
        if (!admission.ok) {
          if (admission.reason === 'waiting' || (admission.reason === 'contended' &&
              (req.purpose === 'main' || (req.requiredCompression || admission.waitForAdvice) && admission.id))) {
            if (admission.reason === 'contended' || admission.waitMs !== undefined) waitingId = admission.id;
            else retryId = admission.id;
            if (signal.aborted) throw new Refusal('aborted');
            await delay(Math.min(admission.waitMs ?? 10, 0x7fff_ffff), undefined, { signal });
            continue;
          }
          throw new Refusal(admission.reason);
        }
        waitingId = undefined;
        retryId = undefined;
        current = admission.request;
        lastRequest=current.id;
        const request = current;
        const payload = request.payload;
        this.probe?.('reserved', request);
        if (signal.aborted) throw new Refusal('aborted');
        if (!this.#valid(authorized)) throw new Refusal('authorization');
        const permit = book.markSent(binding, request.id, payload);
        if (!permit.ok) throw new Refusal(permit.reason);
        this.probe?.('permitted', request);
        const refusal = blocked();
        if (refusal) {
          book.cancel(binding.job, request.id, true);
          throw refusal;
        }
        let dispatched = false;
        // The pre-send permit may take time to commit. Sample only after
        // invoking the transport, before awaiting its response.
        let dispatchBoundAt: number | undefined;
        const afterDispatch = paced ? () => { dispatchBoundAt = this.now(); } : undefined;
        const dispatch = () => {
          const denied = blocked();
          if (dispatched || denied) throw denied ?? new Refusal('replay');
          if (adviceWindow) checkRoom();
          const submission = book.submitted(binding.job, request.id, binding, typeof this.supplier !== 'function');
          if (!submission.ok) throw new Refusal(submission.reason);
          dispatched = true;
        };
        const archive = () => {
          this.probe?.('received', request);
          packet.onSubmission?.(request);
          if (request.delivery && packet.onSubmission) book.archived(binding.job, request.id);
        };
        const supplier = this.supplier;
        let reply: AssistantMessage;
        let invoice: Invoice | undefined;
        let archiveFailure: Refusal | undefined;
        if (typeof supplier !== 'function') {
          // A response may outlive the brief and collaboration checkpoint.
          // Record its authenticated receipt once, without consuming the reply
          // or interrupting the independent invoice path on a local failure.
          let acknowledged=false;
          const confirm = (streaming:boolean) => {
            if (acknowledged) return;
            acknowledged=true;
            try {
              if (!dispatched) { archiveFailure=new Refusal('unverified_adapter'); return; }
              if (streaming) {
                archiveFailure=signal.aborted ? new Refusal('aborted') : this.#blocked(req,authorized,true);
                if (archiveFailure) return;
              }
              book.submitted(binding.job, request.id);
              archive();
            } catch { archiveFailure=new Refusal('archive'); }
          };
          // Pi constructs its HTTP request asynchronously. The last gate is
          // inside the single-use fetch callback, immediately before handoff.
          try {
            // External AbortSignals can carry arbitrary reasons. Only our own
            // project guards can attest a local solve deadline.
            invoice = await supplier.send(context, request, signal, dispatch, afterDispatch, () => {
              const reason=signal.reason;
              return signal.aborted && reason instanceof Refusal && reason.reason==='deadline' &&
                (reason===expiry.signal.reason || reason===this.signal.reason);
            },request.delivery && packet.onSubmission ? ()=>confirm(true) : undefined);
            if (!dispatched) throw new Refusal('unverified_adapter');
            if (invoice.confirmed) confirm(false);
            reply = invoice.reply;
          } catch (error) {
            if (!dispatched) book.cancel(binding.job, request.id, true);
            throw error;
          }
        } else {
          const adapter = createAdapter();
          const holder: { invoice?: Invoice; refused?: Refusal } = {};
          adapter.setResponses([async received => {
            try {
              if (digest(received) !== req.payload) throw new Refusal('authorization');
              dispatch();
              this.trace?.request(request,{...received,messages:publicHistory(received.messages)});
            } catch (error) {
              book.cancel(binding.job, request.id, true);
              holder.refused = error instanceof Refusal ? error : new Refusal('provider');
              throw error;
            }
            // Pi has acknowledged submission. Preserve the hold on archive
            // failure, giving any concurrent stop or revocation precedence.
            try { archive(); } catch { archiveFailure = new Refusal('archive'); }
            const stopped = blocked() ?? archiveFailure;
            if (stopped) {
              holder.refused = stopped;
              throw stopped;
            }
            const work = Promise.resolve(supplier({ context: received, request: structuredClone(request), signal }));
            afterDispatch?.();
            try { holder.invoice = await abortable(work, signal); }
            catch (error) {
              if (signal.aborted) {
                // A reply is no longer admissible. An explicitly attributed
                // invoice can arrive even after the execution handle is closed.
                void work.then(({ usage }) => {
                  if (usage) book.lateUsage(binding.job, request.id, usage);
                }).catch(() => { /* No verified bill, keep the durable hold. */ });
              }
              throw error;
            }
            return holder.invoice.reply;
          }]);
          const stream = adapter.streamSimple(adapter.getModel(), context, {
            signal, maxTokens: req.output, cacheRetention: 'none',
          });
          for await (const event of stream) {
            if (event.type === 'start') this.probe?.('streaming', request);
          }
          reply = await stream.result();
          if (holder.refused) throw holder.refused;
          invoice = adapter.state.callCount === 1 ? holder.invoice : undefined;
          this.trace?.write('response',{requestId:request.id, purpose:request.purpose,
            stopReason:reply.stopReason, content:publicBlocks(reply)});
        }
        this.probe?.('reply', request);
        const ok = reply.stopReason === 'stop' || reply.stopReason === 'toolUse';
        const fault = signal.aborted ? 'aborted' : !invoice || archiveFailure ? 'error' :
          invoice.transient ?? (ok ? undefined : 'error');
        const usage = !invoice ? null : invoice.usage !== undefined ? invoice.usage : {
          input: reply.usage.input, output: reply.usage.output, cacheRead: reply.usage.cacheRead, cacheWrite: reply.usage.cacheWrite,
        };
        const settled = book.settle(binding.job, request.id, usage, fault, dispatchBoundAt);
        current = undefined;
        this.trace?.write('settlement',{requestId:request.id, purpose:request.purpose,
          stage:settled.stage, usage:settled.usage, actual:settled.actual, fault, retryAt:settled.retryAt});
        if (settled.retryAt !== undefined) retryId = request.id;
        this.probe?.('settled', settled);
        if (archiveFailure) throw archiveFailure;
        if (signal.aborted) throw new Refusal('aborted');
        if (settled.retryAt !== undefined) {
          const wait = settled.retryAt - this.now();
          if (wait > 0) await delay(wait, undefined, { signal });
          continue;
        }
        if ((typeof supplier !== 'function' || request.agent || (req.purpose==='compression' && context.messages.length===2)) && settled.stage !== 'settled') throw new Refusal('pending_reconciliation');
        if (fault || !ok || !invoice) throw new Refusal('provider');
        if (!this.#valid(authorized)) throw new Refusal('authorization');
        const message = clean(reply, context);
        if (!book.deliver(binding, request.id, digest(message))) {
          const gate = book.active(binding, req);
          throw new Refusal(gate.ok ? 'inactive' : gate.reason);
        }
        if (invoice.visible && packet.onVisible) {
          const brief = book.confirmVisibility(binding, request.id, invoice.visible);
          if (brief) packet.onVisible(brief);
        }
        if (adviceWindow && settled.transportAt!==undefined)
          adviceWindow.longestMs=Math.max(adviceWindow.longestMs,this.now()-settled.transportAt);
        this.probe?.('delivered', settled);
        this.trace?.write('delivered',{requestId:request.id, purpose:request.purpose});
        return message;
      }
    } catch (error) {
      if (retryId && (external?.aborted || authorized)) book.cancelRetry(binding, retryId);
      if (current) book.cancel(binding.job, current.id);
      else if (waitingId) book.cancelWaiting(binding, waitingId);
      this.trace?.write('request_failed',{requestId:lastRequest, purpose:req.purpose, action:req.action,
        reason:signal.aborted ? 'aborted' : error instanceof Refusal ? error.reason : 'provider'});
      if (signal.aborted) {
        // A transport abort is also how the controller interrupts an in-flight
        // request or retry on revocation, expiry or a billing conflict. Only
        // trust a refusal created by one of our own guards.
        const reason = signal.reason;
        if (reason instanceof Refusal && (reason === expiry.signal.reason || reason === this.signal.reason)) throw reason;
        throw new Refusal('aborted');
      }
      if (error instanceof Refusal) throw error;
      throw new Refusal('provider');
    } finally { unguard(); }
  }

  stream(prepare: (context: TranscriptContext) => Packet | Promise<Packet>): StreamFn {
    return async (_model, context, options) => {
      try {
        this.lastFailure = undefined;
        const packet=await prepare(context);
        return resultStream(await this.call(packet,options?.signal,packet.authorized));
      } catch (error) {
        this.lastFailure = error instanceof Refusal ? error : new Refusal('provider');
        return resultStream(fauxAssistantMessage([], {
          stopReason: this.lastFailure.reason === 'aborted' ? 'aborted' : 'error', errorMessage: this.lastFailure.reason,
        }));
      }
    };
  }
}
