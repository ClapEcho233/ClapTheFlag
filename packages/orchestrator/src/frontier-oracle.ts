import {
  createAgentSession,
  DefaultResourceLoader,
  SessionManager,
  SettingsManager,
} from "@earendil-works/pi-coding-agent";
import type {
  ChallengeSpec,
  ReconReport,
  Repositories,
} from "@claptheflag/core";
import type { MemoryAgentRuntime } from "@claptheflag/memory";
import type { SandboxHandle } from "@claptheflag/sandbox";
import type { ModelPool, ResolvedModelSelection, ThinkingLevel } from "./model-factory.js";

const ORACLE_SYSTEM_PROMPT = `You are the Senior CTF Architect Oracle for an autonomous Jeopardy CTF solver fleet.
Your role is STRICTLY ONE-SHOT strategic consultation: you will be called ONCE when a fast low-cost solver stalls, and multiple parallel low-cost execution workers will immediately implement your blueprints in isolated containers.

Rules:
- Base your diagnosis ONLY on the empirical recon, source code snippets, verified Memory facts, and recent tool outputs provided below. Never fabricate file contents or flags.
- Identify the exact technical blind spot, subtle bug, cryptographic/mathematical reduction, protocol quirk, or binary exploitation primitive the fast solver missed.
- Provide concrete, immediately executable blueprints (exact math equations, payload structures, command/script skeletons, offsets/gadgets/endpoints to verify) — NOT vague advice like "analyze the binary more carefully".
- Keep internal reasoning brief and direct — emit the compact JSON object immediately without exhaustive step-by-step mental enumeration.
- Output ONLY a single valid JSON object (no markdown fences, no surrounding prose) matching this exact schema:
{
  "diagnosis": "Concise 2-3 sentence root-cause & vulnerability insight",
  "deadEnds": ["Failed hypothesis or pitfall 1 to strictly avoid"],
  "plans": [
    {
      "title": "Short plan title",
      "angle": "Distinct attack vector / methodology",
      "steps": ["Concrete step 1", "Concrete step 2", "Concrete step 3"],
      "verifyCheck": "Exact empirical signal confirming this path works"
    }
  ]
}
- Provide as many genuinely ORTHOGONAL plans as requested (Plan 1 = highest-probability primary exploit; Plan 2 = distinct alternative bug class / mathematical formulation / entry surface; Plan 3 = independent creative/tooling/automation path). Keep each step concise (<= 160 chars) so the JSON stays compact and fast.`;

export interface FrontierOraclePlan {
  title: string;
  angle: string;
  steps: string[];
  verifyCheck: string;
}

export interface FrontierOracleBrief {
  diagnosis: string;
  deadEnds: string[];
  plans: FrontierOraclePlan[];
  modelLabel: string;
  rawFallback?: string;
}

export interface FrontierOracleOptions {
  jobId: string;
  workerId: string;
  spec: ChallengeSpec;
  reconReport: ReconReport;
  sandbox?: SandboxHandle;
  memory: MemoryAgentRuntime;
  repos: Repositories;
  modelPool: ModelPool;
  stallReason: string;
  desiredPlans: number;
  /** Max time waiting BEFORE first JSON text token arrives (default: 40_000) */
  timeoutMs?: number;
  /** Extra streaming grace once first text token arrives (default: 30_000) */
  streamFinishGraceMs?: number;
  maxThinkingChars?: number;
}

export interface FrontierOracleResult {
  brief?: FrontierOracleBrief;
  costUsd: number;
  inputTokens: number;
  outputTokens: number;
  modelLabel?: string;
  elapsedMs: number;
  skippedReason?: string;
}

function capOracleThinkingLevel(level: ThinkingLevel): ThinkingLevel {
  // Keep 1-shot text-only Oracle crisp & fast:
  // On BigModel glm-5.3, "low" has median 6.7s whereas "off" omits reasoning_effort and triggers 37.5% aborts!
  if (level === "xhigh" || level === "high" || level === "medium") return "low";
  return level;
}

async function harvestWorkspaceSourceSnippets(
  sandbox: SandboxHandle | undefined,
  maxTotalBytes = 8_500,
): Promise<string> {
  if (!sandbox) return "";
  try {
    const cmd = [
      "python3 - <<'PY'",
      "import os",
      `MAX_TOTAL = ${maxTotalBytes}`,
      "MAX_PER_FILE = 3000",
      "EXTS = {'.py','.js','.ts','.mjs','.cjs','.java','.c','.cc','.cpp','.h','.hpp','.go','.rs','.php','.rb','.sh','.sage','.sql','.yml','.yaml','.json','.xml','.toml','.cfg','.ini','.conf','.txt','.md','.html','.sol'}",
      "NAMES = {'Dockerfile','Makefile','docker-compose.yml','compose.yml','requirements.txt','package.json','pom.xml','go.mod','Cargo.toml','Gemfile'}",
      "SKIP_DIRS = {'.orig','.logs','.sub','.prior_solver','node_modules','.git','__pycache__','venv','.venv','dist','build','target'}",
      "cands = []",
      "for root, dirs, files in os.walk('/work'):",
      "    dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]",
      "    for fn in sorted(files):",
      "        p = os.path.join(root, fn)",
      "        _, ext = os.path.splitext(fn.lower())",
      "        if fn not in NAMES and ext not in EXTS:",
      "            continue",
      "        try:",
      "            sz = os.path.getsize(p)",
      "        except OSError:",
      "            continue",
      "        if sz == 0 or sz > 64_000:",
      "            continue",
      "        prio = 0 if (fn in NAMES or ext in {'.py','.js','.ts','.java','.c','.cpp','.go','.rs','.php','.sage'}) else 1",
      "        cands.append((prio, sz, p))",
      "cands.sort()",
      "out = []",
      "used = 0",
      "for _, _, p in cands:",
      "    if used >= MAX_TOTAL:",
      "        break",
      "    try:",
      "        raw = open(p, 'rb').read(MAX_PER_FILE + 256)",
      "    except OSError:",
      "        continue",
      "    if b'\\x00' in raw:",
      "        continue",
      "    txt = raw.decode('utf-8', errors='replace')",
      "    if len(txt) > MAX_PER_FILE:",
      "        txt = txt[:MAX_PER_FILE] + '\\n... [truncated]'",
      "    block = f'=== {p} ===\\n{txt}\\n'",
      "    if used + len(block) > MAX_TOTAL and out:",
      "        break",
      "    out.append(block[:MAX_TOTAL - used])",
      "    used += len(block)",
      "print(''.join(out))",
      "PY",
    ].join("\n");
    const res = await sandbox.exec(cmd, { timeoutMs: 8_000 });
    return (res.stdout ?? "").trim();
  } catch {
    return "";
  }
}

function harvestRecentTraces(repos: Repositories, jobId: string, maxTotalChars = 4_500): string {
  try {
    const traces = repos.toolTraces.listByJob(jobId, 40, 0);
    const metaTools = new Set(["propose_note", "ask_memory", "read_trace"]);
    const interesting = traces.filter(
      (t) => !metaTools.has(t.toolName) && (t.rawOutput?.trim().length ?? 0) > 0,
    );
    const recent = interesting.slice(-5);
    const parts: string[] = [];
    let used = 0;
    for (const t of recent) {
      const raw = (t.rawOutput ?? "").trim();
      const perTraceCap = 1_050;
      const snippet =
        raw.length > perTraceCap
          ? `${raw.slice(0, 620)}\n...\n${raw.slice(-360)}`
          : raw;
      const argsPreview = (t.argsJson ?? "").slice(0, 140);
      const entry = `[Trace #${t.id} ${t.toolName} rc=${t.exitCode ?? "?"}] ${argsPreview}\n${snippet}`;
      if (used + entry.length > maxTotalChars && parts.length > 0) break;
      parts.push(entry.slice(0, Math.max(200, maxTotalChars - used)));
      used += entry.length;
    }
    return parts.join("\n\n");
  } catch {
    return "";
  }
}

function normalizeParsedPlans(rawPlans: unknown): FrontierOraclePlan[] {
  if (!Array.isArray(rawPlans)) return [];
  return rawPlans
    .map((p): FrontierOraclePlan | null => {
      if (!p || typeof p !== "object") return null;
      const obj = p as Record<string, unknown>;
      const title = typeof obj.title === "string" ? obj.title.trim() : "";
      const angle = typeof obj.angle === "string" ? obj.angle.trim() : "";
      const steps = Array.isArray(obj.steps)
        ? obj.steps
            .filter((s): s is string => typeof s === "string" && s.trim().length > 0)
            .map((s) => s.trim())
            .slice(0, 8)
        : [];
      const verifyCheck =
        typeof obj.verifyCheck === "string"
          ? obj.verifyCheck.trim()
          : typeof obj.VerifyCheck === "string"
            ? obj.VerifyCheck.trim()
            : "";
      if (!title && !angle && steps.length === 0) return null;
      return {
        title: title || "Attack Blueprint",
        angle: angle || title || "Independent angle",
        steps,
        verifyCheck: verifyCheck || "Verify recovered flag empirically",
      };
    })
    .filter((p): p is FrontierOraclePlan => p !== null)
    .slice(0, 4);
}

/**
 * Attempts light structural repair of common LLM JSON glitches:
 * 1) Key placed inside `steps` array: `"steps": ["...", "VerifyCheck": "..."]` -> `"steps": ["..."], "verifyCheck": "..."`
 * 2) Trailing commas before `]` or `}`
 * 3) Salvaging complete plan objects & diagnosis from a truncated JSON stream
 */
function repairAndParseOracleJson(
  candidate: string,
): { diagnosis?: unknown; deadEnds?: unknown; plans?: unknown } | null {
  const start = candidate.indexOf("{");
  if (start < 0) return null;
  const end = candidate.lastIndexOf("}");
  const slice = end > start ? candidate.slice(start, end + 1) : candidate.slice(start);

  const attemptParse = (text: string) => {
    try {
      return JSON.parse(text) as { diagnosis?: unknown; deadEnds?: unknown; plans?: unknown };
    } catch {
      return null;
    }
  };

  // Pass 1: direct parse
  const direct = attemptParse(slice);
  if (direct) return direct;

  // Pass 2: fix common key-inside-steps-array typo & trailing commas
  const repaired = slice
    .replace(/,\s*"(verifyCheck|VerifyCheck|angle|title)"\s*:\s*("(?:[^"\\]|\\.)*")\s*\]/g, '], "$1": $2')
    .replace(/,\s*([}\]])/g, "$1");
  const parsedRepaired = attemptParse(repaired);
  if (parsedRepaired) return parsedRepaired;

  // Pass 3: salvage diagnosis + complete `{ ... }` plan objects from a truncated stream
  const diagMatch = repaired.match(/"diagnosis"\s*:\s*"((?:[^"\\]|\\.)*)"/);
  const deadEndsMatch = repaired.match(/"deadEnds"\s*:\s*\[([\s\S]*?)\]/);
  let diagnosis = "";
  if (diagMatch?.[1]) {
    try {
      diagnosis = JSON.parse(`"${diagMatch[1]}"`) as string;
    } catch {
      diagnosis = diagMatch[1];
    }
  }
  const deadEnds: string[] = [];
  if (deadEndsMatch?.[1]) {
    for (const m of deadEndsMatch[1].matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
      try {
        deadEnds.push(JSON.parse(`"${m[1]!}"`) as string);
      } catch {
        deadEnds.push(m[1]!);
      }
    }
  }
  const plans: unknown[] = [];
  const plansIdx = repaired.indexOf('"plans"');
  if (plansIdx >= 0) {
    const arrStart = repaired.indexOf("[", plansIdx);
    if (arrStart >= 0) {
      let depth = 0;
      let inStr = false;
      let escaped = false;
      let objStart = -1;
      for (let i = arrStart + 1; i < repaired.length; i++) {
        const ch = repaired[i]!;
        if (inStr) {
          if (escaped) escaped = false;
          else if (ch === "\\") escaped = true;
          else if (ch === '"') inStr = false;
          continue;
        }
        if (ch === '"') {
          inStr = true;
        } else if (ch === "{") {
          if (depth === 0) objStart = i;
          depth += 1;
        } else if (ch === "}") {
          depth -= 1;
          if (depth === 0 && objStart >= 0) {
            const objText = repaired.slice(objStart, i + 1);
            const obj = attemptParse(objText);
            if (obj) plans.push(obj);
            objStart = -1;
          }
        }
      }
    }
  }
  if (diagnosis || plans.length > 0) {
    return { diagnosis, deadEnds, plans };
  }
  return null;
}

export function parseFrontierOracleResponse(
  raw: string,
  modelLabel: string,
): FrontierOracleBrief | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced?.[1]?.trim() ?? trimmed;
  const parsed = repairAndParseOracleJson(candidate);

  if (parsed) {
    const diagnosis =
      typeof parsed.diagnosis === "string" && parsed.diagnosis.trim().length > 0
        ? parsed.diagnosis.trim()
        : "";
    const deadEnds = Array.isArray(parsed.deadEnds)
      ? parsed.deadEnds
          .filter((d): d is string => typeof d === "string" && d.trim().length > 0)
          .map((d) => d.trim())
          .slice(0, 6)
      : [];
    const rawPlans =
      parsed.plans ??
      (parsed as Record<string, unknown>).blueprints ??
      (parsed as Record<string, unknown>).strategies ??
      (parsed as Record<string, unknown>).approaches;
    const plans = normalizeParsedPlans(rawPlans);

    if (diagnosis || plans.length > 0) {
      return {
        diagnosis: diagnosis || plans[0]?.angle || "Oracle analysis available below.",
        deadEnds,
        plans,
        modelLabel,
      };
    }
  }

  // Never store raw broken JSON fragments as prose fallback if it looks like half-written JSON
  if (trimmed.startsWith("{") || trimmed.startsWith("```json")) {
    return null;
  }

  // Graceful fallback when model genuinely replied in clean prose instead of JSON
  const cleanText = trimmed.slice(0, 3600);
  return {
    diagnosis: cleanText.slice(0, 600),
    deadEnds: [],
    plans: [
      {
        title: "Oracle Guidance",
        angle: "Follow the architectural diagnosis below",
        steps: [cleanText],
        verifyCheck: "Empirically test and verify the authentic flag",
      },
    ],
    modelLabel,
    rawFallback: cleanText,
  };
}

export function formatOraclePlanForRacer(
  brief: FrontierOracleBrief,
  racerIdx: number,
): string {
  const assignedPlan =
    brief.plans[racerIdx] ??
    brief.plans[racerIdx % Math.max(1, brief.plans.length)];
  const lines: string[] = [
    `## Senior Architect Oracle Brief (1-Shot Consultation via ${brief.modelLabel})`,
    `> Treat this as an expert HYPOTHESIS to verify empirically via tools — never blindly trust unverified assumptions.`,
    ``,
    `**Root-Cause Diagnosis**: ${brief.diagnosis}`,
  ];

  if (brief.deadEnds.length > 0) {
    lines.push(``, `**Dead Ends to Avoid**:`);
    for (const d of brief.deadEnds) {
      lines.push(`- ${d}`);
    }
  }

  if (assignedPlan) {
    lines.push(
      ``,
      `### Your Assigned Blueprint (Worker #${racerIdx + 1}: ${assignedPlan.title})`,
      `- **Angle**: ${assignedPlan.angle}`,
    );
    if (assignedPlan.steps.length > 0) {
      lines.push(`- **Execution Steps**:`);
      assignedPlan.steps.forEach((step, idx) => {
        lines.push(`  ${idx + 1}. ${step}`);
      });
    }
    if (assignedPlan.verifyCheck) {
      lines.push(`- **Verification Signal**: ${assignedPlan.verifyCheck}`);
    }
  }

  return lines.join("\n");
}

/**
 * Restrained 1-shot high-cost model consultation:
 * Fires AT MOST ONCE when low-cost exploration stalls, producing structured orthogonal blueprints
 * that parallel low-cost Flash workers immediately execute & verify.
 */
export async function consultFrontierOracle(
  opts: FrontierOracleOptions,
): Promise<FrontierOracleResult> {
  const startedAt = Date.now();
  const frontierSel = opts.modelPool.getFrontierPool()[0];
  const stdSel = opts.modelPool.getTier("standard");
  if (!frontierSel) {
    return {
      costUsd: 0,
      inputTokens: 0,
      outputTokens: 0,
      elapsedMs: Date.now() - startedAt,
      skippedReason: "no_frontier_model_configured",
    };
  }
  if (
    frontierSel.label === stdSel.label &&
    frontierSel.thinkingLevel === stdSel.thinkingLevel
  ) {
    return {
      costUsd: 0,
      inputTokens: 0,
      outputTokens: 0,
      elapsedMs: Date.now() - startedAt,
      skippedReason: "frontier_same_as_standard",
    };
  }

  const desiredPlans = Math.max(2, Math.min(opts.desiredPlans, 3));
  const preTextTimeoutMs = opts.timeoutMs ?? 40_000;
  const streamFinishGraceMs = opts.streamFinishGraceMs ?? 30_000;
  const maxThinkingChars = opts.maxThinkingChars ?? 9_500;

  const priorWorkerScopes = opts.repos.workers
    .listByJob(opts.jobId)
    .filter((w) => w.role === "solver")
    .map((w) => `worker:${w.id}` as const);
  const handoffScopes: Array<"shared_ground_truth" | `worker:${string}`> = [
    "shared_ground_truth",
    ...priorWorkerScopes,
  ];
  const ledgerBrief = opts.memory.ledger.renderDeterministicBrief(opts.jobId, handoffScopes, 1500);
  const [sourceSnippets, recentTraces] = await Promise.all([
    harvestWorkspaceSourceSnippets(opts.sandbox, 8_500),
    Promise.resolve(harvestRecentTraces(opts.repos, opts.jobId, 4_500)),
  ]);

  const userPrompt = [
    `# Challenge Context`,
    `- Name: ${opts.spec.name} (${opts.spec.category}${opts.spec.difficulty ? `, ${opts.spec.difficulty}` : ""})`,
    `- Flag Pattern: /${opts.spec.flagPattern}/`,
    `- Stall Trigger: ${opts.stallReason}`,
    `- Requested Orthogonal Blueprints: ${desiredPlans}`,
    opts.spec.description ? `\n## Description\n${opts.spec.description.slice(0, 1200)}` : "",
    `\n## Phase 0 Recon Summary\n${opts.reconReport.summary.slice(0, 3500)}`,
    ledgerBrief ? `\n## Verified Ground Truth & Prior Attempts\n${ledgerBrief}` : "",
    sourceSnippets ? `\n## Workspace Source Snippets\n${sourceSnippets}` : "",
    recentTraces ? `\n## Most Recent Tool Outputs\n${recentTraces}` : "",
    `\nReturn ONLY the valid JSON object with "diagnosis", "deadEnds", and ${desiredPlans} genuinely orthogonal, concrete "plans" for parallel execution workers.`,
  ]
    .filter(Boolean)
    .join("\n");

  const runOracleAttempt = async (
    targetSel: ResolvedModelSelection,
    thinkingLevel: ThinkingLevel,
    attemptPreTextMs: number,
    attemptFinishGraceMs: number,
    attemptThinkingCap: number,
  ): Promise<{
    reply: string;
    costUsd: number;
    inputTokens: number;
    outputTokens: number;
    aborted: boolean;
    error?: boolean;
    isRateLimit?: boolean;
    errorMessage?: string;
    modelLabel: string;
  }> => {
    const loader = new DefaultResourceLoader({
      cwd: process.cwd(),
      agentDir: process.cwd(),
      noExtensions: true,
      noSkills: true,
      noPromptTemplates: true,
      noThemes: true,
      noContextFiles: true,
      systemPrompt: ORACLE_SYSTEM_PROMPT,
    });
    await loader.reload();

    const { session } = await createAgentSession({
      cwd: process.cwd(),
      modelRuntime: opts.modelPool.runtime,
      model: targetSel.model,
      thinkingLevel,
      noTools: "builtin",
      customTools: [],
      resourceLoader: loader,
      sessionManager: SessionManager.inMemory(),
      settingsManager: SettingsManager.inMemory({
        compaction: { enabled: false, reserveTokens: 4096, keepRecentTokens: 4096 },
        retry: { enabled: true, maxRetries: 3, baseDelayMs: 2500, maxAgentDelayMs: 12_000 },
      }),
    });

    let thinkingChars = 0;
    let sawTextDelta = false;
    let aborted = false;
    let timer: NodeJS.Timeout | undefined;
    const armTimer = (ms: number) => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        aborted = true;
        try {
          void session.abort();
        } catch {
          // ignore
        }
      }, ms);
    };
    armTimer(attemptPreTextMs);

    const unsub = session.subscribe((ev) => {
      if (aborted) return;
      if (ev.type === "message_update") {
        const ame = (ev as { assistantMessageEvent?: { type?: string; delta?: string } })
          .assistantMessageEvent;
        if (ame?.type === "text_delta" && ame.delta) {
          if (!sawTextDelta) {
            sawTextDelta = true;
            // Once JSON output starts streaming, switch to a generous stream-finish grace timer
            // so healthy responses never get aborted mid-JSON!
            armTimer(attemptFinishGraceMs);
          }
        } else if (ame?.type === "thinking_delta" && ame.delta && !sawTextDelta) {
          thinkingChars += ame.delta.length;
          if (thinkingChars >= attemptThinkingCap) {
            aborted = true;
            try {
              void session.abort();
            } catch {
              // ignore
            }
          }
        }
      }
    });

    try {
      await session.prompt(userPrompt);
      const stats = session.getSessionStats();
      // Check for resolved non-throwing provider error (`stopReason === "error"`, e.g. HTTP 429/1302)
      const msgs = session.state.messages as Array<{
        role?: string;
        stopReason?: string;
        errorMessage?: string;
      }>;
      const lastAsst = [...msgs].reverse().find((m) => m?.role === "assistant");
      const isErr = lastAsst?.stopReason === "error";
      const errMsg = typeof lastAsst?.errorMessage === "string" ? lastAsst.errorMessage : undefined;
      const isRateLimit = Boolean(
        isErr && errMsg && /(?:429|\b1302\b|rate.?limit|速率限制)/i.test(errMsg),
      );
      return {
        reply: session.getLastAssistantText() ?? "",
        costUsd: stats.cost ?? 0,
        inputTokens: stats.tokens.input ?? 0,
        outputTokens: stats.tokens.output ?? 0,
        aborted,
        error: isErr,
        isRateLimit,
        errorMessage: errMsg,
        modelLabel: targetSel.label,
      };
    } catch (err) {
      const stats = session.getSessionStats();
      const errMsg = err instanceof Error ? err.message : String(err);
      return {
        reply: "",
        costUsd: stats.cost ?? 0,
        inputTokens: stats.tokens.input ?? 0,
        outputTokens: stats.tokens.output ?? 0,
        aborted,
        error: true,
        isRateLimit: /(?:429|\b1302\b|rate.?limit|速率限制)/i.test(errMsg),
        errorMessage: errMsg,
        modelLabel: targetSel.label,
      };
    } finally {
      if (timer) clearTimeout(timer);
      unsub();
      session.dispose();
    }
  };

  const initialThinking = capOracleThinkingLevel(frontierSel.thinkingLevel);
  let totalCostUsd = 0;
  let totalInputTokens = 0;
  let totalOutputTokens = 0;
  let usedModelLabel = frontierSel.label;

  const first = await runOracleAttempt(
    frontierSel,
    initialThinking,
    preTextTimeoutMs,
    streamFinishGraceMs,
    maxThinkingChars,
  );
  totalCostUsd += first.costUsd;
  totalInputTokens += first.inputTokens;
  totalOutputTokens += first.outputTokens;
  let brief = first.reply ? parseFrontierOracleResponse(first.reply, frontierSel.label) : null;

  // Smart fallback:
  // 1) If Attempt 1 hit HTTP 429/1302 rate limit -> brief 3s cooldown then retry ONCE on frontier (low).
  // 2) If Attempt 1 timed out / hit CoT cap / returned unusable JSON -> fast 25s fallback on low-cost standard (low)
  //    (NEVER pass thinking="off" to glm-5.3, which omits reasoning_effort and triggers worse CoT spirals!).
  if (!brief || brief.plans.length < 2) {
    if (first.isRateLimit) {
      await new Promise((r) => setTimeout(r, 3_000));
      const retry = await runOracleAttempt(
        frontierSel,
        initialThinking,
        35_000,
        25_000,
        maxThinkingChars,
      );
      totalCostUsd += retry.costUsd;
      totalInputTokens += retry.inputTokens;
      totalOutputTokens += retry.outputTokens;
      const retryBrief = retry.reply
        ? parseFrontierOracleResponse(retry.reply, frontierSel.label)
        : null;
      if (retryBrief && (!brief || retryBrief.plans.length > brief.plans.length)) {
        brief = retryBrief;
        usedModelLabel = frontierSel.label;
      }
    } else if (first.aborted || first.error || !brief || brief.plans.length === 0) {
      const fbThinking = capOracleThinkingLevel(stdSel.thinkingLevel);
      const fallback = await runOracleAttempt(stdSel, fbThinking, 22_000, 18_000, 6_000);
      totalCostUsd += fallback.costUsd;
      totalInputTokens += fallback.inputTokens;
      totalOutputTokens += fallback.outputTokens;
      const fbBrief = fallback.reply
        ? parseFrontierOracleResponse(fallback.reply, stdSel.label)
        : null;
      if (fbBrief && (!brief || fbBrief.plans.length > brief.plans.length)) {
        // Keep flagship diagnosis if Attempt 1 already nailed root cause and only omitted plans!
        brief =
          brief && brief.diagnosis && fbBrief.plans.length > 0
            ? { ...fbBrief, diagnosis: brief.diagnosis, modelLabel: `${brief.modelLabel}+${stdSel.label}` }
            : fbBrief;
        usedModelLabel = brief.modelLabel;
      }
    }
  }

  if (brief) {
    // Persist diagnosis as an unverified inferred lead in Memory Ledger for auditability
    try {
      opts.memory.ledger.upsertEntry({
        jobId: opts.jobId,
        scope: "shared_ground_truth",
        epistemicStatus: "inferred",
        kind: "hint",
        topic: "oracle:diagnosis",
        claim: `[Oracle ${brief.modelLabel}] ${brief.diagnosis.slice(0, 700)}`,
        citations: [],
        sourceWorkerId: opts.workerId,
        actor: "memory_agent",
      });
    } catch {
      // Non-fatal
    }
  }

  return {
    brief: brief ?? undefined,
    costUsd: totalCostUsd,
    inputTokens: totalInputTokens,
    outputTokens: totalOutputTokens,
    modelLabel: usedModelLabel,
    elapsedMs: Date.now() - startedAt,
    skippedReason: brief
      ? undefined
      : first.isRateLimit
        ? "oracle_rate_limited_429"
        : first.error
          ? `oracle_api_error:${(first.errorMessage ?? "unknown").slice(0, 60)}`
          : first.aborted
            ? "oracle_timeout_or_thinking_cap"
            : "empty_oracle_reply",
  };
}
