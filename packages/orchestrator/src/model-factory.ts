import { ModelRuntime } from "@earendil-works/pi-coding-agent";
import {
  createAssistantMessageEventStream,
  type Api,
  type AssistantMessage,
  type AssistantMessageEventStream,
  type Model,
} from "@earendil-works/pi-ai";
import type { AvailableModelOption, ModelRef, ModelsConfig } from "@claptheflag/core";

export { ModelRuntime } from "@earendil-works/pi-coding-agent";
export { fauxAssistantMessage, fauxProvider, fauxToolCall } from "@earendil-works/pi-ai";

export interface ProviderConcurrencyPolicy {
  maxConcurrent: number;
  minIntervalMs?: number;
}

export interface ProviderLimiterTimeouts {
  /** Max silence after acquiring concurrency slot before first stream event (default: 120_000) */
  firstEventTimeoutMs?: number;
  /** Max silence between consecutive SSE stream events once streaming started (default: 75_000) */
  idleChunkTimeoutMs?: number;
  /** Default HTTP request timeout passed to provider SDK if caller omitted timeoutMs (default: 90_000) */
  requestTimeoutMs?: number;
}

interface QueuedWaiter {
  priority: number;
  enqueuedAt: number;
  resolve: () => void;
  reject: (err: Error) => void;
  cleanupAbort?: () => void;
}

interface ProviderBucket {
  maxConcurrent: number;
  effectiveMaxConcurrent: number;
  minIntervalMs: number;
  active: number;
  peakActive: number;
  totalAcquired: number;
  lastLaunchAt: number;
  cooldownUntil: number;
  consecutiveRateLimits: number;
  lastRateLimitAt: number;
  lastRecoveryAt: number;
  spacingTimer: NodeJS.Timeout | null;
  recoveryTimer: NodeJS.Timeout | null;
  queue: QueuedWaiter[];
}

/**
 * Global per-provider async semaphore coordinating concurrent in-flight LLM API streams
 * across Solvers, Racers, Sub-Agents, Memory Agents, Injection Classifiers, and Commander.
 * Supports abort-safe waiting, optional launch pacing, and starvation-free priority
 * (foreground solver turns ahead of background async memory curation).
 */
export class ProviderConcurrencyLimiter {
  private readonly buckets = new Map<string, ProviderBucket>();
  private readonly defaultPolicy?: ProviderConcurrencyPolicy;

  constructor(
    policies: Record<string, ProviderConcurrencyPolicy> = {},
    defaultPolicy?: ProviderConcurrencyPolicy,
  ) {
    this.defaultPolicy = defaultPolicy;
    for (const [provider, policy] of Object.entries(policies)) {
      this.setPolicy(provider, policy);
    }
  }

  setPolicy(provider: string, policy: ProviderConcurrencyPolicy): void {
    const existing = this.buckets.get(provider);
    if (existing) {
      existing.maxConcurrent = Math.max(1, Math.floor(policy.maxConcurrent));
      existing.effectiveMaxConcurrent = Math.min(existing.effectiveMaxConcurrent, existing.maxConcurrent);
      existing.minIntervalMs = Math.max(0, Math.floor(policy.minIntervalMs ?? 0));
      this.drain(existing);
      return;
    }
    const maxC = Math.max(1, Math.floor(policy.maxConcurrent));
    this.buckets.set(provider, {
      maxConcurrent: maxC,
      effectiveMaxConcurrent: maxC,
      minIntervalMs: Math.max(0, Math.floor(policy.minIntervalMs ?? 0)),
      active: 0,
      peakActive: 0,
      totalAcquired: 0,
      lastLaunchAt: 0,
      cooldownUntil: 0,
      consecutiveRateLimits: 0,
      lastRateLimitAt: 0,
      lastRecoveryAt: 0,
      spacingTimer: null,
      recoveryTimer: null,
      queue: [],
    });
  }

  hasPolicy(key: string): boolean {
    return this.buckets.has(key) || this.defaultPolicy !== undefined;
  }

  hasExplicitPolicy(key: string): boolean {
    return this.buckets.has(key);
  }

  /**
   * Acquires BOTH an optional per-model bucket (`provider/model`) and the provider bucket
   * in a deterministic lock order (`model -> provider`), releasing the model bucket cleanly
   * if acquiring the provider bucket fails or aborts.
   */
  async acquireForModel(
    provider: string,
    modelId: string,
    options?: { signal?: AbortSignal; priority?: number },
  ): Promise<() => void> {
    const modelKey = `${provider}/${modelId}`;
    const hasModelCap = this.hasExplicitPolicy(modelKey);
    const hasProviderCap = this.hasPolicy(provider);

    if (!hasModelCap && !hasProviderCap) {
      return () => {};
    }

    let releaseModel: (() => void) | undefined;
    let releaseProvider: (() => void) | undefined;
    try {
      if (hasModelCap) {
        releaseModel = await this.acquire(modelKey, options);
      }
      if (hasProviderCap) {
        releaseProvider = await this.acquire(provider, options);
      }
    } catch (err) {
      releaseModel?.();
      throw err;
    }

    let released = false;
    return () => {
      if (released) return;
      released = true;
      releaseProvider?.();
      releaseModel?.();
    };
  }

  private getOrCreateBucket(provider: string): ProviderBucket | undefined {
    const existing = this.buckets.get(provider);
    if (existing) return existing;
    if (!this.defaultPolicy) return undefined;
    this.setPolicy(provider, this.defaultPolicy);
    return this.buckets.get(provider);
  }

  private pickNextWaiterIndex(queue: QueuedWaiter[]): number {
    if (queue.length <= 1) return 0;
    const now = Date.now();
    let bestIdx = 0;
    let bestEffectivePriority = -Infinity;
    for (let i = 0; i < queue.length; i++) {
      const w = queue[i]!;
      // Graduated aging (+1 per 15s, max +2): prevents starvation for background async Memory
      // while ensuring it never preempts active foreground Solver/Racer/Oracle turns on short queues.
      const agingBoost = Math.min(2, Math.floor(Math.max(0, now - w.enqueuedAt) / 15_000));
      const agedPriority = w.priority + agingBoost;
      if (agedPriority > bestEffectivePriority) {
        bestEffectivePriority = agedPriority;
        bestIdx = i;
      }
    }
    return bestIdx;
  }

  private maybeRecoverConcurrency(bucket: ProviderBucket, now: number): void {
    if (bucket.effectiveMaxConcurrent >= bucket.maxConcurrent) return;
    const reference = Math.max(bucket.lastRateLimitAt, bucket.lastRecoveryAt);
    const steps = Math.floor((now - reference) / 45_000);
    if (steps >= 1) {
      bucket.effectiveMaxConcurrent = Math.min(bucket.maxConcurrent, bucket.effectiveMaxConcurrent + steps);
      bucket.lastRecoveryAt = reference + steps * 45_000;
    }
  }

  private drain(bucket: ProviderBucket): void {
    if (bucket.spacingTimer) return;
    this.maybeRecoverConcurrency(bucket, Date.now());
    while (bucket.active < bucket.effectiveMaxConcurrent && bucket.queue.length > 0) {
      const now = Date.now();
      const waitForSpacing = bucket.minIntervalMs > 0 ? bucket.lastLaunchAt + bucket.minIntervalMs - now : 0;
      const waitForCooldown = bucket.cooldownUntil - now;
      const waitMs = Math.max(waitForSpacing, waitForCooldown);
      if (waitMs > 0) {
        bucket.spacingTimer = setTimeout(() => {
          bucket.spacingTimer = null;
          this.drain(bucket);
        }, waitMs);
        bucket.spacingTimer.unref?.();
        return;
      }
      const nextIdx = this.pickNextWaiterIndex(bucket.queue);
      const waiter = bucket.queue.splice(nextIdx, 1)[0]!;
      waiter.cleanupAbort?.();
      bucket.active += 1;
      bucket.totalAcquired += 1;
      if (bucket.active > bucket.peakActive) {
        bucket.peakActive = bucket.active;
      }
      bucket.lastLaunchAt = Date.now();
      waiter.resolve();
    }
    // If AIMD stepped down `effectiveMaxConcurrent` and waiters are still queued, schedule a separate
    // recovery wake-up at the 45s boundary (NEVER reusing `spacingTimer`, which gates release draining!).
    if (bucket.queue.length === 0 || bucket.effectiveMaxConcurrent >= bucket.maxConcurrent) {
      if (bucket.recoveryTimer) {
        clearTimeout(bucket.recoveryTimer);
        bucket.recoveryTimer = null;
      }
    } else if (!bucket.recoveryTimer) {
      const now = Date.now();
      const reference = Math.max(bucket.lastRateLimitAt, bucket.lastRecoveryAt);
      const recoveryWaitMs = Math.max(50, reference + 45_000 - now);
      bucket.recoveryTimer = setTimeout(() => {
        bucket.recoveryTimer = null;
        this.drain(bucket);
      }, recoveryWaitMs);
      bucket.recoveryTimer.unref?.();
    }
  }

  async acquire(
    provider: string,
    options?: { signal?: AbortSignal; priority?: number },
  ): Promise<() => void> {
    const bucket = this.getOrCreateBucket(provider);
    if (!bucket) {
      return () => {};
    }
    if (options?.signal?.aborted) {
      throw new Error(`Aborted before acquiring concurrency slot for provider '${provider}'`);
    }

    const now = Date.now();
    this.maybeRecoverConcurrency(bucket, now);
    const spacingReady =
      (bucket.minIntervalMs === 0 || now - bucket.lastLaunchAt >= bucket.minIntervalMs) &&
      now >= bucket.cooldownUntil;

    if (bucket.active < bucket.effectiveMaxConcurrent && bucket.queue.length === 0 && spacingReady) {
      bucket.active += 1;
      bucket.totalAcquired += 1;
      if (bucket.active > bucket.peakActive) {
        bucket.peakActive = bucket.active;
      }
      bucket.lastLaunchAt = now;
    } else {
      await new Promise<void>((resolve, reject) => {
        const waiter: QueuedWaiter = {
          priority: options?.priority ?? 1,
          enqueuedAt: Date.now(),
          resolve,
          reject,
        };
        if (options?.signal) {
          const onAbort = () => {
            const idx = bucket.queue.indexOf(waiter);
            if (idx >= 0) {
              bucket.queue.splice(idx, 1);
            }
            reject(new Error(`Aborted while queued for provider '${provider}' concurrency slot`));
          };
          options.signal.addEventListener("abort", onAbort, { once: true });
          waiter.cleanupAbort = () => {
            options.signal?.removeEventListener("abort", onAbort);
          };
        }
        bucket.queue.push(waiter);
        this.drain(bucket);
      });
    }

    let released = false;
    return () => {
      if (released) return;
      released = true;
      bucket.active = Math.max(0, bucket.active - 1);
      this.drain(bucket);
    };
  }

  notifyRateLimit(key: string, baseCooldownMs = 2500, reduceConcurrency = true): void {
    const bucket = this.buckets.get(key);
    if (!bucket) return;
    const now = Date.now();
    // Exponential cooldown + AIMD concurrency step-down on clustered 429s, recovering after 45s clean traffic
    if (now - bucket.lastRateLimitAt > 30_000) {
      bucket.consecutiveRateLimits = 1;
    } else {
      bucket.consecutiveRateLimits = Math.min(4, bucket.consecutiveRateLimits + 1);
    }
    bucket.lastRateLimitAt = now;
    if (reduceConcurrency && bucket.effectiveMaxConcurrent > 1) {
      bucket.effectiveMaxConcurrent = Math.max(1, bucket.effectiveMaxConcurrent - 1);
    }
    const scaledCooldown = Math.min(
      12_000,
      Math.max(250, baseCooldownMs) * 2 ** (bucket.consecutiveRateLimits - 1),
    );
    const until = now + scaledCooldown;
    if (until > bucket.cooldownUntil) {
      bucket.cooldownUntil = until;
    }
  }

  getStats(): Record<
    string,
    {
      maxConcurrent: number;
      effectiveMaxConcurrent: number;
      inCooldown: boolean;
      active: number;
      queued: number;
      peakActive: number;
      totalAcquired: number;
    }
  > {
    const now = Date.now();
    const out: Record<
      string,
      {
        maxConcurrent: number;
        effectiveMaxConcurrent: number;
        inCooldown: boolean;
        active: number;
        queued: number;
        peakActive: number;
        totalAcquired: number;
      }
    > = {};
    for (const [provider, b] of this.buckets.entries()) {
      this.maybeRecoverConcurrency(b, now);
      out[provider] = {
        maxConcurrent: b.maxConcurrent,
        effectiveMaxConcurrent: b.effectiveMaxConcurrent,
        inCooldown: now < b.cooldownUntil,
        active: b.active,
        queued: b.queue.length,
        peakActive: b.peakActive,
        totalAcquired: b.totalAcquired,
      };
    }
    return out;
  }
}

function extractSystemPromptFromContext(context: unknown): string {
  if (!context || typeof context !== "object") return "";
  const ctxObj = context as {
    systemPrompt?: unknown;
    messages?: Array<{
      role?: unknown;
      content?: unknown;
      sections?: Record<string, unknown>;
    }>;
  };
  if (typeof ctxObj.systemPrompt === "string" && ctxObj.systemPrompt.length > 0) {
    return ctxObj.systemPrompt;
  }
  // Pi runtime passes normalized TranscriptContext (`{ messages }`) where custom system prompts live
  // in `messages[0]` with `role === "system"` and either string/array `content` or `sections.preamble`.
  if (Array.isArray(ctxObj.messages)) {
    for (const msg of ctxObj.messages) {
      if (!msg || msg.role !== "system") continue;
      if (typeof msg.content === "string" && msg.content.length > 0) {
        return msg.content;
      }
      if (Array.isArray(msg.content)) {
        const joined = msg.content
          .map((p) => (p && typeof p === "object" && typeof (p as { text?: unknown }).text === "string" ? (p as { text: string }).text : ""))
          .filter(Boolean)
          .join("\n");
        if (joined.length > 0) return joined;
      }
      if (msg.sections && typeof msg.sections === "object") {
        if (typeof msg.sections.preamble === "string" && msg.sections.preamble.length > 0) {
          return msg.sections.preamble;
        }
        const secJoined = Object.values(msg.sections)
          .filter((v): v is string => typeof v === "string" && v.length > 0)
          .join("\n");
        if (secJoined.length > 0) return secJoined;
      }
    }
  }
  return "";
}

function isWatchdogRecoveryTurn(context: unknown): boolean {
  if (!context || typeof context !== "object") return false;
  const msgs = (context as { messages?: Array<{ role?: unknown; content?: unknown }> }).messages;
  if (!Array.isArray(msgs)) return false;
  for (let i = msgs.length - 1; i >= 0; i--) {
    const m = msgs[i];
    if (!m || m.role === "system") continue;
    // Skip trailing `custom` memory_alert messages (before convertToLlm) and converted `[MEMORY AGENT UPDATE]`
    // user messages injected by `before_agent_start`, so a recovery turn stays P1 even when an alert landed.
    if (m.role === "custom") {
      if ((m as { customType?: unknown }).customType === "memory_alert") continue;
      return false;
    }
    // Stop at the first assistant/toolResult message: once a worker recovers and executes a tool
    // inside the same `session.prompt()` run, subsequent follow-up turns return immediately to P2!
    if (m.role !== "user") return false;
    let firstText = "";
    if (typeof m.content === "string") {
      firstText = m.content;
    } else if (Array.isArray(m.content)) {
      for (const part of m.content) {
        if (
          part &&
          typeof part === "object" &&
          (part as { type?: unknown }).type !== "image" &&
          typeof (part as { text?: unknown }).text === "string"
        ) {
          const txt = (part as { text: string }).text;
          if (txt.trim().length > 0) {
            firstText = txt;
            break;
          }
        }
      }
    }
    const trimmed = firstText.trimStart();
    if (trimmed === "[MEMORY AGENT UPDATE]" || trimmed.startsWith("[MEMORY AGENT UPDATE]\n")) continue;
    return trimmed.startsWith("[TURN WATCHDOG]");
  }
  return false;
}

export function inferRequestPriority(context: unknown): number {
  const sys = extractSystemPromptFromContext(context).trimStart();
  // 4-tier priority hierarchy preventing priority inversion on constrained Flash concurrency caps:
  //   3 = Urgent blocking single-shot calls (Oracle, Mid-Race Micro-Oracle, Stage-2 Classifier, Sync Memory gates)
  //   2 = Healthy foreground interactive workers (Primary L0 Solver & Swarm Racers)
  //   1 = Delegated Sub-Agents & `[TURN WATCHDOG]` post-spiral recovery turns (so repeat spirals never starve healthy sibling jobs)
  //   0 = Background async Memory Agent curation (fills idle slots during bash/ghidra, never delays foreground turns)
  if (
    sys.startsWith("You are the Senior CTF Architect Oracle") ||
    sys.startsWith("You are a concise Senior CTF Debugger") ||
    sys.startsWith("You are a fast mechanical ") ||
    sys.startsWith("[PRIORITY:SYNC_MEMORY]") ||
    sys.startsWith("You are a security classifier") ||
    sys.slice(0, 400).toLowerCase().includes("prompt injection")
  ) {
    return 3;
  }
  if (sys.startsWith("[PRIORITY:ASYNC_MEMORY]")) {
    return 0;
  }
  if (sys.startsWith("You are a focused, context-isolated CTF Sub-Agent")) {
    return 1;
  }
  if (sys.startsWith("You are the dedicated Memory Agent")) {
    return 0;
  }
  if (isWatchdogRecoveryTurn(context)) {
    return 1;
  }
  return 2;
}

const CONCURRENCY_WRAPPED = Symbol("claptheflag.concurrencyWrapped");

function createSyntheticErrorMessage(
  model: Model<Api>,
  errorText: string,
  startedAt: number,
  stopReason: "aborted" | "error",
  partial?: AssistantMessage,
): AssistantMessage {
  if (partial) {
    return {
      ...partial,
      stopReason,
      errorMessage: errorText,
    };
  }
  return {
    role: "assistant",
    content: [],
    api: model.api,
    provider: model.provider,
    model: model.id,
    usage: {
      input: 0,
      output: 0,
      cacheRead: 0,
      cacheWrite: 0,
      totalTokens: 0,
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
    },
    stopReason,
    errorMessage: errorText,
    timestamp: startedAt,
  };
}

export function attachProviderConcurrencyLimiter(
  runtime: ModelRuntime,
  limiter: ProviderConcurrencyLimiter,
  timeouts?: ProviderLimiterTimeouts,
): void {
  const markerHost = runtime as unknown as Record<symbol, boolean>;
  if (markerHost[CONCURRENCY_WRAPPED]) return;
  markerHost[CONCURRENCY_WRAPPED] = true;

  const origStream = runtime.stream.bind(runtime);
  const origStreamSimple = runtime.streamSimple.bind(runtime);
  const firstEventTimeoutMs = Math.max(50, timeouts?.firstEventTimeoutMs ?? 120_000);
  const idleChunkTimeoutMs = Math.max(50, timeouts?.idleChunkTimeoutMs ?? 75_000);
  const requestTimeoutMs = Math.max(50, timeouts?.requestTimeoutMs ?? 90_000);
  const abortForceGraceMs = Math.min(1_500, Math.max(50, Math.floor(idleChunkTimeoutMs / 2)));

  const checkRateLimitResult = (provider: string, modelKey: string, result: unknown) => {
    if (!result || typeof result !== "object") return;
    const msg = result as { stopReason?: string; errorMessage?: string };
    if (
      msg.stopReason === "error" &&
      typeof msg.errorMessage === "string" &&
      /(?:429|\b503\b|\b1302\b|rate.?limit|service.?unavailable|overloaded|速率限制)/i.test(msg.errorMessage)
    ) {
      // Step down offending per-model concurrency & apply brief provider spacing nudge on account-wide 429/1302
      if (limiter.hasExplicitPolicy(modelKey)) {
        limiter.notifyRateLimit(modelKey, 2500, true);
        limiter.notifyRateLimit(provider, 1200, false);
      } else {
        limiter.notifyRateLimit(provider, 2500, true);
      }
    }
  };

  const createGuardedStream = <TOpts extends { signal?: AbortSignal; timeoutMs?: number } | undefined>(
    model: Model<Api>,
    context: unknown,
    options: TOpts,
    launch: (guardedOpts: TOpts) => AssistantMessageEventStream,
  ): AssistantMessageEventStream => {
    const modelKey = `${model.provider}/${model.id}`;
    const startedAt = Date.now();
    const outer = createAssistantMessageEventStream();
    const extSignal = options?.signal;
    const requestAbort = new AbortController();

    let releaseFn: (() => void) | undefined;
    let finalized = false;
    let lastPartial: AssistantMessage | undefined;
    let activeIter: AsyncIterator<any> | undefined;
    let idleTimer: NodeJS.Timeout | undefined;
    let forceAbortTimer: NodeJS.Timeout | undefined;

    const releaseOnce = () => {
      const fn = releaseFn;
      releaseFn = undefined;
      fn?.();
    };

    const clearTimers = () => {
      if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = undefined;
      }
      if (forceAbortTimer) {
        clearTimeout(forceAbortTimer);
        forceAbortTimer = undefined;
      }
    };

    const cleanupListeners = () => {
      clearTimers();
      extSignal?.removeEventListener("abort", onExtAbort);
    };

    const finalizeWithError = (errorText: string, reason: "aborted" | "error") => {
      if (finalized) return;
      finalized = true;
      cleanupListeners();
      releaseOnce();
      try {
        void activeIter?.return?.()?.catch?.(() => {});
      } catch {
        // ignore
      }
      const msg = createSyntheticErrorMessage(model, errorText, startedAt, reason, lastPartial);
      checkRateLimitResult(model.provider, modelKey, msg);
      outer.push({ type: "error", reason, error: msg });
      outer.end(msg);
    };

    const triggerForcedAbort = (reason: "aborted" | "error", errorText: string) => {
      if (finalized) return;
      if (!requestAbort.signal.aborted) {
        try {
          requestAbort.abort(new Error(errorText));
        } catch {
          // ignore
        }
      }
      // Give native provider abort a brief grace window to deliver clean usage/partial metadata,
      // then force-terminate the stream and release the concurrency slot even if fetch/socket is wedged!
      if (!forceAbortTimer) {
        forceAbortTimer = setTimeout(() => {
          finalizeWithError(errorText, reason);
        }, abortForceGraceMs);
        forceAbortTimer.unref?.();
      }
    };

    let internalAbortReason: string | undefined;
    const armIdleTimer = (ms: number, phase: "first_event" | "stream_idle") => {
      if (idleTimer) clearTimeout(idleTimer);
      if (finalized) return;
      idleTimer = setTimeout(() => {
        const label =
          phase === "first_event"
            ? `LLM stream timed out waiting for first event after ${Math.round(ms / 1000)}s (connection/TTFB stall)`
            : `LLM stream idle timeout after ${Math.round(ms / 1000)}s without chunks`;
        internalAbortReason = label;
        triggerForcedAbort("error", label);
      }, ms);
      idleTimer.unref?.();
    };

    const onExtAbort = () => {
      triggerForcedAbort("aborted", "Request was aborted");
    };

    if (extSignal) {
      if (extSignal.aborted) {
        finalizeWithError("Request was aborted before acquiring concurrency slot", "aborted");
        return outer;
      }
      extSignal.addEventListener("abort", onExtAbort, { once: true });
    }

    void (async () => {
      try {
        const acquiredRelease = await limiter.acquireForModel(model.provider, model.id, {
          signal: extSignal,
          priority: inferRequestPriority(context),
        });
        if (finalized || extSignal?.aborted || requestAbort.signal.aborted) {
          acquiredRelease();
          finalizeWithError("Request was aborted", "aborted");
          return;
        }
        releaseFn = acquiredRelease;

        // Start first-event timer ONLY after acquiring concurrency slot (queue wait is never penalized)
        armIdleTimer(firstEventTimeoutMs, "first_event");

        const guardedOpts = {
          ...(options ?? {}),
          signal: requestAbort.signal,
          timeoutMs: options?.timeoutMs ?? requestTimeoutMs,
        } as TOpts;
        const inner = launch(guardedOpts);
        const iter = inner[Symbol.asyncIterator]();
        activeIter = iter;

        let terminalResult: AssistantMessage | undefined;
        while (!finalized) {
          const step = await iter.next();
          if (finalized) {
            void iter.return?.()?.catch?.(() => {});
            return;
          }
          if (step.done) break;
          const event = step.value;
          armIdleTimer(idleChunkTimeoutMs, "stream_idle");

          let isTerminal = false;
          if (event && typeof event === "object") {
            const evObj = event as { type?: string; partial?: AssistantMessage; message?: AssistantMessage; error?: AssistantMessage };
            if (evObj.partial) {
              lastPartial = evObj.partial;
            }
            if (evObj.type === "done" && evObj.message) {
              terminalResult = evObj.message;
              isTerminal = true;
            } else if (evObj.type === "error" && evObj.error) {
              terminalResult = evObj.error;
              isTerminal = true;
            }
          }
          if (isTerminal) {
            // If our internal idle/first-event timer aborted the stream (while the caller did NOT abort),
            // report `reason: "error"` / `stopReason: "error"` so Pi auto-retry treats it as transient!
            let outEvent = event;
            let outResult = terminalResult;
            if (
              internalAbortReason &&
              !extSignal?.aborted &&
              outResult &&
              outResult.stopReason === "aborted"
            ) {
              outResult = {
                ...outResult,
                stopReason: "error",
                errorMessage: outResult.errorMessage || internalAbortReason,
              };
              outEvent = { type: "error", reason: "error", error: outResult };
            }
            // Release concurrency slot & record rate-limit state BEFORE pushing the terminal event
            // so callers waking from `await stream.result()` immediately observe `active === 0`!
            finalized = true;
            cleanupListeners();
            checkRateLimitResult(model.provider, modelKey, outResult);
            releaseOnce();
            outer.push(outEvent);
            outer.end(outResult);
            return;
          }
          outer.push(event);
        }

        if (finalized) return;

        let syntheticFallback = false;
        if (!terminalResult && typeof inner.result === "function") {
          let resultGraceTimer: NodeJS.Timeout | undefined;
          const innerResultPromise = inner.result().catch((err: unknown) => {
            syntheticFallback = true;
            const msgText = err instanceof Error ? err.message : String(err);
            return createSyntheticErrorMessage(
              model,
              internalAbortReason ?? msgText,
              startedAt,
              extSignal?.aborted ? "aborted" : "error",
              lastPartial,
            );
          });
          terminalResult = await Promise.race([
            innerResultPromise,
            new Promise<AssistantMessage>((resolve) => {
              resultGraceTimer = setTimeout(() => {
                syntheticFallback = true;
                resolve(
                  createSyntheticErrorMessage(
                    model,
                    internalAbortReason ??
                      (requestAbort.signal.aborted ? "Request was aborted" : "Stream ended without final result"),
                    startedAt,
                    extSignal?.aborted ? "aborted" : "error",
                    lastPartial,
                  ),
                );
              }, abortForceGraceMs);
              resultGraceTimer.unref?.();
            }),
          ]);
          if (resultGraceTimer) clearTimeout(resultGraceTimer);
        }

        if (finalized) return;
        finalized = true;
        cleanupListeners();
        checkRateLimitResult(model.provider, modelKey, terminalResult);
        releaseOnce();
        if (syntheticFallback && terminalResult) {
          const reason = terminalResult.stopReason === "aborted" ? "aborted" : "error";
          outer.push({ type: "error", reason, error: terminalResult });
        }
        outer.end(terminalResult);
      } catch (err) {
        const msgText = err instanceof Error ? err.message : String(err);
        finalizeWithError(msgText, extSignal?.aborted ? "aborted" : "error");
      }
    })();

    return outer;
  };

  runtime.stream = ((model, context, options) => {
    const modelKey = `${model.provider}/${model.id}`;
    if (!limiter.hasPolicy(model.provider) && !limiter.hasExplicitPolicy(modelKey)) {
      return origStream(model, context, options);
    }
    return createGuardedStream(model, context, options, (guardedOpts) =>
      origStream(model, context, guardedOpts),
    );
  }) as typeof runtime.stream;

  runtime.streamSimple = ((model, context, options) => {
    const modelKey = `${model.provider}/${model.id}`;
    if (!limiter.hasPolicy(model.provider) && !limiter.hasExplicitPolicy(modelKey)) {
      return origStreamSimple(model, context, options);
    }
    return createGuardedStream(model, context, options, (guardedOpts) =>
      origStreamSimple(model, context, guardedOpts),
    );
  }) as typeof runtime.streamSimple;
}

export type ModelTier = "fast" | "memory" | "standard" | "commander" | "frontier";

export type ThinkingLevel = "off" | "minimal" | "low" | "medium" | "high" | "xhigh";

export interface ResolvedModelSelection {
  model: Model<Api>;
  thinkingLevel: ThinkingLevel;
  label: string;
}

export interface ModelPoolOverrides {
  modelRuntime?: ModelRuntime;
  fast?: ResolvedModelSelection;
  memory?: ResolvedModelSelection;
  standard?: ResolvedModelSelection;
  commander?: ResolvedModelSelection;
  frontier?: ResolvedModelSelection[];
  /** Optional explicit per-provider concurrency caps (used by tests or custom runtimes) */
  providerConcurrencyLimits?: Record<string, ProviderConcurrencyPolicy>;
  /** Optional stream guard timeouts (used by tests or custom runtimes) */
  providerLimiterTimeouts?: ProviderLimiterTimeouts;
}

export class ModelPool {
  private readonly frontierRacerLeases = new Set<string>();

  constructor(
    readonly runtime: ModelRuntime,
    private readonly config: ModelsConfig,
    private readonly overrides: ModelPoolOverrides = {},
    readonly concurrencyLimiter?: ProviderConcurrencyLimiter,
  ) {}

  /**
   * Fleet-wide lease gating adaptive interactive Frontier racers so concurrent jobs leave headroom
   * (default `max(1, modelMaxConcurrent - 1)`) for urgent P3 Oracle #1 / Mid-Race Micro-Oracle calls
   * and immediately hold off if the Frontier bucket is AIMD-degraded, cooling down, or queued.
   */
  tryAcquireFrontierRacerLease(jobId: string, modelKey: string, maxOverride?: number): boolean {
    if (this.frontierRacerLeases.has(jobId)) return true;
    const allStats = this.concurrencyLimiter?.getStats();
    const providerKey = modelKey.includes("/") ? modelKey.slice(0, modelKey.indexOf("/")) : "";
    const modelStats = allStats?.[modelKey];
    const providerStats = providerKey ? allStats?.[providerKey] : undefined;
    for (const st of [modelStats, providerStats]) {
      if (!st) continue;
      if (st.effectiveMaxConcurrent < st.maxConcurrent || st.inCooldown) {
        return false;
      }
    }
    const primaryStats = modelStats ?? providerStats;
    if (primaryStats && primaryStats.queued > 0) {
      return false;
    }
    const maxLeases = maxOverride ?? (primaryStats ? Math.max(1, primaryStats.maxConcurrent - 1) : 1);
    if (this.frontierRacerLeases.size >= maxLeases) {
      return false;
    }
    this.frontierRacerLeases.add(jobId);
    return true;
  }

  releaseFrontierRacerLease(jobId: string): void {
    this.frontierRacerLeases.delete(jobId);
  }

  getActiveFrontierRacerLeaseCount(): number {
    return this.frontierRacerLeases.size;
  }

  static async create(
    config: ModelsConfig,
    overrides: ModelPoolOverrides = {},
  ): Promise<ModelPool> {
    const runtime =
      overrides.modelRuntime ??
      (await ModelRuntime.create({
        refreshOnCreate: false,
        allowModelNetwork: false,
        modelsPath: null,
      }));

    const policies: Record<string, ProviderConcurrencyPolicy> = {
      ...(overrides.providerConcurrencyLimits ?? {}),
    };

    // Register any user-configured custom OpenAI-compatible gateways
    for (const custom of config.customProviders) {
      const apiKey = process.env[custom.apiKeyEnv] || custom.apiKeyEnv;
      runtime.registerProvider(custom.name, {
        name: custom.name,
        baseUrl: custom.baseUrl,
        apiKey,
        api: custom.api as Api,
        models: custom.models?.map((m) => ({
          id: m.id,
          name: m.name ?? m.id,
          reasoning: m.reasoning,
          // Default custom models to text-only unless `input` explicitly declares image/vision support
          // so reading PNGs in CTF challenges never crashes text-only OpenAI-compat APIs (e.g. BigModel 400/1210)!
          input: (m.input && m.input.length > 0 ? m.input : ["text"]) as ("text" | "image")[],
          contextWindow: m.contextWindow,
          maxTokens: m.maxTokens,
          cost: m.cost ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
          ...(m.compat ? { compat: m.compat } : {}),
          ...(m.thinkingLevelMap ? { thinkingLevelMap: m.thinkingLevelMap } : {}),
        })),
      });
      if (custom.maxConcurrentRequests && !policies[custom.name]) {
        policies[custom.name] = {
          maxConcurrent: custom.maxConcurrentRequests,
          minIntervalMs: custom.minRequestIntervalMs,
        };
      }
      for (const m of custom.models ?? []) {
        const modelKey = `${custom.name}/${m.id}`;
        if (m.maxConcurrentRequests && !policies[modelKey]) {
          policies[modelKey] = {
            maxConcurrent: m.maxConcurrentRequests,
            minIntervalMs: m.minRequestIntervalMs ?? custom.minRequestIntervalMs,
          };
        }
      }
    }

    const envCapRaw = Number(process.env.CLAPTHEFLAG_MAX_CONCURRENT_LLM_REQUESTS || "0");
    const defaultPolicy =
      Number.isFinite(envCapRaw) && envCapRaw >= 1
        ? { maxConcurrent: Math.floor(envCapRaw), minIntervalMs: 50 }
        : undefined;

    let limiter: ProviderConcurrencyLimiter | undefined;
    if (Object.keys(policies).length > 0 || defaultPolicy) {
      limiter = new ProviderConcurrencyLimiter(policies, defaultPolicy);
      attachProviderConcurrencyLimiter(runtime, limiter, overrides.providerLimiterTimeouts);
    }

    return new ModelPool(runtime, config, overrides, limiter);
  }

  private resolveRef(ref: ModelRef, defaultThinking: ResolvedModelSelection["thinkingLevel"]): ResolvedModelSelection {
    const model = this.runtime.getModel(ref.provider, ref.model);
    if (!model) {
      throw new Error(
        `Model '${ref.provider}/${ref.model}' not found in pi-ai catalog or customProviders. ` +
          `Check config/models.yaml or register it under customProviders.`,
      );
    }
    return {
      model,
      thinkingLevel: ref.thinkingLevel ?? defaultThinking,
      label: `${ref.provider}/${ref.model}`,
    };
  }

  getTier(tier: "fast" | "memory" | "standard"): ResolvedModelSelection {
    const override = this.overrides[tier];
    if (override) return override;
    const defaultThinking = tier === "standard" ? "medium" : "off";
    return this.resolveRef(this.config.tiers[tier], defaultThinking);
  }

  getFrontierPool(): ResolvedModelSelection[] {
    if (this.overrides.frontier && this.overrides.frontier.length > 0) {
      return this.overrides.frontier;
    }
    return this.config.tiers.frontier.map((ref) => this.resolveRef(ref, "high"));
  }

  getCommanderSelection(): ResolvedModelSelection {
    if (this.overrides.commander) return this.overrides.commander;
    if (this.config.tiers.commander) {
      return this.resolveRef(this.config.tiers.commander, "medium");
    }
    return this.getTier("standard");
  }

  listAvailableModels(): AvailableModelOption[] {
    const out: AvailableModelOption[] = [];
    const seen = new Set<string>();
    const push = (tier: string, ref: ModelRef, defaultThinking: ThinkingLevel) => {
      const id = `${ref.provider}/${ref.model}`;
      const key = `${tier}:${id}:${ref.thinkingLevel ?? defaultThinking}`;
      if (seen.has(key)) return;
      seen.add(key);
      out.push({
        id,
        provider: ref.provider,
        model: ref.model,
        tier,
        thinkingLevel: ref.thinkingLevel ?? defaultThinking,
      });
    };

    push("fast", this.config.tiers.fast, "off");
    push("memory", this.config.tiers.memory, "off");
    push("standard", this.config.tiers.standard, "medium");
    if (this.config.tiers.commander) {
      push("commander", this.config.tiers.commander, "medium");
    }
    this.config.tiers.frontier.forEach((ref, idx) =>
      push(idx === 0 ? "frontier" : `frontier:${idx}`, ref, "high"),
    );
    return out;
  }

  /**
   * Resolves a tier name (`fast`, `memory`, `standard`, `commander`, `frontier`, `frontier:1`)
   * or explicit `provider/model` string into a `ResolvedModelSelection`.
   */
  resolveSelection(target: string, thinkingOverride?: ThinkingLevel): ResolvedModelSelection {
    const clean = target.trim();
    let sel: ResolvedModelSelection;
    if (clean === "fast" || clean === "memory" || clean === "standard") {
      sel = this.getTier(clean);
    } else if (clean === "commander") {
      sel = this.getCommanderSelection();
    } else if (clean === "frontier" || clean.startsWith("frontier:")) {
      const pool = this.getFrontierPool();
      const idx = clean.includes(":") ? Number(clean.split(":")[1]) : 0;
      const chosen = pool[Number.isFinite(idx) && idx >= 0 ? idx : 0] ?? pool[0];
      if (!chosen) throw new Error("No frontier models configured");
      sel = chosen;
    } else if (clean.includes("/")) {
      const slashIdx = clean.indexOf("/");
      const provider = clean.slice(0, slashIdx);
      const modelId = clean.slice(slashIdx + 1);
      // Match existing overrides first (useful for fauxProvider tests)
      const allOverrides = [
        this.overrides.fast,
        this.overrides.memory,
        this.overrides.standard,
        this.overrides.commander,
        ...(this.overrides.frontier ?? []),
      ].filter((x): x is ResolvedModelSelection => Boolean(x));
      const matchedOverride = allOverrides.find((o) => o.label === clean);
      if (matchedOverride) {
        sel = matchedOverride;
      } else {
        sel = this.resolveRef({ provider, model: modelId }, thinkingOverride ?? "medium");
      }
    } else {
      throw new Error(
        `Unknown model target '${target}'. Use a tier (fast/standard/frontier) or 'provider/model'.`,
      );
    }
    return thinkingOverride ? { ...sel, thinkingLevel: thinkingOverride } : sel;
  }
}
