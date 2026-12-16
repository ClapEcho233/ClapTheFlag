const DEFAULTS = {
  maxCostUsd: 3.5,
  solveSeconds: 900,
  judgeWaitSeconds: 0,
  roundReminder: 60,
  memoryShareReminder: 0.15,
  briefTokens: 1200,
  cleanRoomRetries: 1,
} as const;

const BASE_BLOCKERS = [
  '工作区隔离和网络限制尚未验证。',
  '无法保证所有请求在发送前都受 maxCostUsd 约束。',
  '未授权模型通信、材料外发或真实支出。',
] as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function readBool(field: string, value: unknown): boolean {
  if (typeof value !== 'boolean') throw new Error(`${field} 必须是布尔值。`);
  return value;
}

function readPosInt(field: string, value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${field} 必须是正安全整数。`);
  }
  return value;
}

export function preview(input: unknown = {}, offlineSubmission = false, offlineMemory = false) {
  if (!isPlainObject(input)) throw new Error('预览选项必须是普通对象。');
  if (Object.getOwnPropertySymbols(input).length > 0) throw new Error('不支持 Symbol 字段。');
  let memoryAgent = true;
  let autoSwarm = false;
  const hardLimits: { maxTokens?: number; maxRounds?: number } = {};
  for (const [key, value] of Object.entries(input)) {
    if (key === 'memoryAgent') memoryAgent = readBool(key, value);
    else if (key === 'autoSwarm') autoSwarm = readBool(key, value);
    else if (key === 'maxTokens') hardLimits.maxTokens = readPosInt(key, value);
    else if (key === 'maxRounds') hardLimits.maxRounds = readPosInt(key, value);
    else throw new Error(`未知选项 ${JSON.stringify(key)}。`);
  }
  const blockers: string[] = [...BASE_BLOCKERS];
  if (autoSwarm) blockers.push('autoSwarm 与关闭的并行、子任务和 Commander 冲突，未启用。');
  for (const key of Object.keys(hardLimits)) {
    blockers.push(`尚不能在全部请求与恢复路径执行 ${key} 硬上限。`);
  }
  const tools = [
    ...(offlineSubmission ? ['ctf_submit'] : []),
    ...(offlineMemory ? ['ctf_material', 'ask_memory', 'read_trace', 'propose_note'] : []),
  ];
  return {
    mode: 'claptheflag@1',
    defaults: { ...DEFAULTS },
    memoryAgent,
    // Ordinary configurations have no authorized independent reviewer; the offline memory profile
    // only ever uses the simulated reviewer inside the controller, reported as simulated.
    reviewStatus: !memoryAgent ? '已关闭，推论保持未审'
      : offlineMemory ? '按需审校，离线配置只使用模拟审校器，结果单列为模拟'
      : '按需审校，普通配置下没有获准的独立审校，推论保持未审',
    hardLimits,
    source: {
      defaults: '项目预览值，仅供核对，不构成授权',
      explicit: Object.keys(input).sort(),
    },
    plannedPermissions: {
      mode: tools.length ? 'default' : 'strict',
      tools: tools.length ? tools : ['ctf_status'],
      workspaceNetwork: false, dataExport: false,
      externalModel: false, externalSubmission: false, swarm: false,
    },
    host: {
      effectivePermissions: 'unknown',
      effectiveLimits: 'unknown',
      possibleRequests: ['主会话', '技术重试', '压缩', '完成复核', '临时问答'],
    },
    blockers,
    realRunAllowed: false as const,
  };
}
