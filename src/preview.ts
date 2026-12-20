import { compactionPolicy } from './runtime/context.js';
import { model } from './runtime/calls.js';
import { tracePolicy } from './runtime/trace.js';
import { identify, PI_VERSION } from './identity.js';
import { assessRealRun, digest, integer, micros, purposes, roleFor, upperBound } from './runtime/policy.js';

const DEFAULTS = {
  maxCostUsd: 3.5, solveSeconds: 900, judgeWaitSeconds: 0, roundReminder: 60, memoryShareReminder: 0.15,
  briefTokens: 1200, cleanRoomRetries: 1,
} as const;
const flags = {
  memoryAgent: true, autoSwarm: false, intentView: true, organize: false, semantic: false,
  allowCompaction: false, completionReview: false, questions: false, references: false,
  commander: false, dashboard: false,
};
type Switches = { [K in keyof typeof flags]: boolean };
export type HardLimits = {
  maxTokens?: number; maxRounds?: number; maxCostUsd?: number; maxOutputTokens?: number; maxSubmissions?: number;
  maxDurationSec?: number; totalSec?: number; contextWindow?: number;
};
export type RuntimeOptions = Partial<Switches> & HardLimits & { judgeWaitSec?: number; cleanRoomRetries?: number };
const limits = ['maxTokens', 'maxRounds', 'maxCostUsd', 'maxOutputTokens', 'maxDurationSec', 'totalSec', 'contextWindow', 'maxSubmissions'] as const;

export function parseOptions(input: unknown) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(input))) throw new Error('预览选项必须是普通对象。');
  const result: RuntimeOptions = {};
  for (const key of Reflect.ownKeys(input)) {
    if (typeof key !== 'string') throw new Error('不支持 Symbol 字段。');
    const descriptor = Object.getOwnPropertyDescriptor(input, key)!;
    if (!descriptor.enumerable || !('value' in descriptor)) throw new Error('无效字段 ' + key);
    const value = descriptor.value;
    if (Object.hasOwn(flags, key)) {
      if (typeof value !== 'boolean') throw new Error(key + ' 必须是布尔值。');
      result[key as keyof Switches] = value;
    } else if ((limits as readonly string[]).includes(key) || key === 'judgeWaitSec' || key === 'cleanRoomRetries') {
      try {
        if (key === 'maxCostUsd') micros(value);
        else integer(value, ['judgeWaitSec', 'cleanRoomRetries', 'maxDurationSec', 'totalSec', 'maxSubmissions'].includes(key) ? 0 : 1);
      } catch { throw new Error(key + ' 数值无效。'); }
      result[key as keyof HardLimits] = value;
    } else throw new Error('未知选项 ' + key);
  }
  return result;
}

export function resolveOptions(...layers: unknown[]) {
  const config: RuntimeOptions = {};
  for (const layer of layers) {
    const next = parseOptions(layer);
    for (const name of [...limits, 'cleanRoomRetries', 'judgeWaitSec'] as const) {
      const current = config[name], value = next[name];
      if (current !== undefined && value !== undefined) next[name] = Math.min(value, current);
    }
    Object.assign(config, next);
  }
  const hardLimits: HardLimits = {};
  for (const name of limits) if (config[name] !== undefined) hardLimits[name] = config[name];
  // A frozen policy must survive a round trip through a JSON editor that
  // reorders fields. Only the order of configuration layers is significant.
  const canonical: RuntimeOptions = Object.fromEntries(Object.entries(config).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
  const merged = { ...flags, ...canonical };
  const conflicts: string[] = [];
  if (merged.autoSwarm) conflicts.push('autoSwarm 与关闭的并行和子任务冲突，未启用。');
  for (const name of ['semantic', 'organize'] as const) {
    if (!merged.memoryAgent && merged[name]) conflicts.push(name + ' 需要启用 memoryAgent。');
  }
  return {
    ...merged, hardLimits, conflicts, organize: merged.memoryAgent && merged.organize,
    semantic: merged.memoryAgent && merged.semantic, maxCostUsd: merged.maxCostUsd ?? DEFAULTS.maxCostUsd,
    maxDurationSec: merged.maxDurationSec ?? DEFAULTS.solveSeconds, judgeWaitSec: merged.judgeWaitSec ?? 0,
    cleanRoomRetries: merged.cleanRoomRetries ?? 1, explicit: Object.keys(config).sort(),
  };
}
export type Resolved = ReturnType<typeof resolveOptions>;

// A plan cap or a frozen trial cap is already an upper bound. Only an
// explicit setting can tighten it. Apply the preview default once, when
// neither source supplies a limit.
export function jobCostMicros(config?: Resolved, ceiling?: number) {
  if (ceiling === undefined) return micros(config?.maxCostUsd ?? DEFAULTS.maxCostUsd);
  const explicit = config?.hardLimits.maxCostUsd;
  return Math.min(integer(ceiling), explicit === undefined ? Infinity : micros(explicit));
}

export function toolsFor(config: Resolved) {
  return ['ctf_submit', 'ctf_material', 'ask_memory', 'read_trace', 'propose_note',
    ...(config.cleanRoomRetries > 0 ? ['request_clean_room'] : []), ...(config.references ? ['reference_lookup'] : [])];
}
export function requestsFor(config: Resolved) {
  return {
    main: true, review: config.memoryAgent, organize: config.organize, semantic: config.semantic,
    compression: config.allowCompaction, completion: config.completionReview, question: config.questions,
  };
}
const trigger = {
  main: '由 Pi 请求一次新决策', review: '实际交付合格推论或独立核验需求',
  organize: '同分支交接前有本地简报遗漏的新记录', semantic: 'Solver 显式查询且本地无法直接回答',
  compression: 'Pi 用量超过窗口减去保留余量，或实际载荷和输出预留超窗', completion: '循环结束后复核一次',
  question: '获准操作者显式提问',
};
const initiatedBy = {
  main: 'Pi', review: '证据账本按需求登记', organize: '受限的同分支交接或压缩',
  semantic: '当前 Solver', compression: '项目上下文管理', completion: '项目收尾', question: '获准操作者',
};
const inputs = {
  main: '公开题面、获准材料与可见历史', review: '单次核验的断言、引文与冲突',
  organize: '本地简报遗漏的可读工具记录', semantic: '明确问题和本次获准的检索快照',
  compression: '同会话的获准公开历史与有效前次摘要', completion: '循环结束状态', question: '逐项授权的问题和运行状态',
};
export function preview(input: unknown = {}) {
  const config = resolveOptions(input);
  const enabled = requestsFor(config);
  const real = assessRealRun('', 0, {});
  const blockers = [...config.conflicts, '尚未授权真实任务、判题、外发或 maxCostUsd 支出。',
    '仅有离线模型适配，未验证真实供应商、当前环境与隔离证明。'];
  if (config.references) blockers.push('参考库需要独立授权的只读快照。');
  for (const key of Object.keys(config.hardLimits)) blockers.push('未验证真实适配能落实 ' + key + '。');
  return {
    mode: 'pi/offline', compaction:compactionPolicy(Math.min(config.contextWindow??Infinity,model.contextWindow), config.allowCompaction,model.id), localTrace: config.references || config.questions ? null : tracePolicy, defaults: { ...DEFAULTS }, memoryAgent: config.memoryAgent,
    reviewStatus: config.memoryAgent ? '按需审校，普通配置下没有获准的独立审校，推论保持未审' : '已关闭，推论保持未审',
    hardLimits: config.hardLimits,
    source: { defaults: '项目预览值，仅供核对，不构成授权', explicit: config.explicit },
    plannedPermissions: { tools: toolsFor(config), workspaceNetwork: false, externalModel: false, dataExport: false,
      externalSubmission: false, remoteExecution: false, swarm: false, references: config.references },
    experiments: { intentView: config.intentView, organize: config.organize, semantic: config.semantic },
    limits: { solveSeconds: config.maxDurationSec, judgeWaitSeconds: config.judgeWaitSec, totalSeconds: config.totalSec ?? null,
      ...(config.maxSubmissions !== undefined && {maxSubmissions:config.maxSubmissions}),
      cleanRoomRetries: config.cleanRoomRetries, maxCostUsd: config.maxCostUsd, remindersOnly: [60, 0.15] },
    model: { runtime: 'pi-agent-core', adapter: 'pi-ai/faux', version: PI_VERSION, realProvider: null,
      retry: false, autoContinue: false, sharedBudget: true, perRequest: true },
    requests: purposes.map(purpose => ({ purpose, role: roleFor[purpose], enabled: enabled[purpose],
      initiator: initiatedBy[purpose], inputs: inputs[purpose],
      trigger: trigger[purpose], recipient: null, authorizedVersions: [], authorized: false, retries: 0,
      maximum: purpose === 'main' ? '每轮一次' : purpose==='compression'?'每次最多两笔，按序发送':'每个合格动作一次',
      fallback: purpose === 'main' ? '停止并核对待判候选' : '记录限制，只保留获准的本地结果' })),
    control: { commander: config.commander, dashboard: config.dashboard, automaticInspection: false },
    retention: { authorized: false, versions: [], cleanup: '运行中按期清理，可写启动与恢复时补清，收尾核查',
      limits: '缺少来源授权不保存原文。不能保证停机期间准时物理删除，不能保证擦除备份或作者自述。' },
    isolation: { platform: process.platform, backend: process.platform === 'darwin' ? 'Seatbelt' :
      process.platform === 'linux' ? 'bubblewrap' : 'unsupported',
      verifiedHere: false, scope: '单个无子进程的离线材料读取工具' },
    blockers, missingProofs: real.reasons, realRunAllowed: real.allowed,
  };
}

// Discovery is read-only. Missing distributions leave the policy preview
// usable without importing the run controller or requesting a workspace.
export async function previewOffline(input: unknown = {}) {
  const plan = preview(input);
  const config = resolveOptions(input);
  try {
    const identity = await identify(plan.plannedPermissions.tools);
    const [{ note }, { initialInputSize }, { capacities, effectiveLimits, features, price, retentionAfterJudgeMs, dataScope }] =
      await Promise.all([import('./offline/fixtures.js'), import('./runtime/initial.js'), import('./offline/contract.js')]);
    const limits = effectiveLimits(config);
    const required = upperBound(price, initialInputSize(config, note), limits.maxOutputTokens);
    const blockers = [...config.conflicts];
    if (config.references) blockers.push('references 需要调用方提供获准快照。');
    if (config.questions) blockers.push('questions 需要独立的操作者及逐项授权。');
    if (config.commander || config.dashboard) blockers.push('控制入口须单独创建，单题演示不启动控制服务。');
    if (required.tokens > limits.contextWindow) blockers.push('contextWindow 无法同时容纳首轮材料、工具和输出预留。');
    if (required.tokens > (config.maxTokens ?? Infinity)) blockers.push('maxTokens 不足以预留首笔请求。');
    if (required.micros > jobCostMicros(config)) blockers.push('maxCostUsd 不足以预留首笔请求。');
    if (!config.maxDurationSec || config.totalSec === 0) blockers.push('计划期限不允许发出首笔请求。');
    const materials = [{ field: 'prompt', version: digest(note.prompt), bytes: Buffer.byteLength(note.prompt) },
      ...note.materials.map(m => ({ field: m.name, version: digest([m.name, m.text]), bytes: Buffer.byteLength(m.text) }))];
    return { ...plan, offline: {
      installed: true as const, simulated: true, identity, policyHash: digest([identity, config]), features: features(config),
      recipient: identity.plugin, price, capacities, effective: limits, firstReservation: required, materials,
      requests: plan.requests.filter(p => p.enabled).map(p => ({
        purpose: p.purpose, categories: dataScope(p.purpose, config.references), authorized: false,
      })),
      retentionAfterJudgeMs, useUntil: null, blockers,
    } };
  } catch {
    return { ...plan, offline: { installed: false as const, blockers: ['本地 Pi 版本、安装文件或项目摘要无法核验。'] } };
  }
}
