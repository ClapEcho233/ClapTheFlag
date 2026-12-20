import type {ResearchPolicy} from './research.js';
import {kitMemoryNote,type KitPolicy} from './python-kits.js';
import type { ToolCall } from '@earendil-works/pi-ai';
import { fileJSON } from '../evidence/capture.js';
import type { ComputePlan } from './compute.js';
import { commandNames, fileTools } from './work-policy.js';
import { PAGE_BYTES } from '../evidence/traces.js';
import type { AgentTool, AgentToolResult } from '@earendil-works/pi-agent-core';
import { arr, bool, int, lit, obj, oneOf, opt, str, union } from '@earendil-works/pi-schema';
import { KINDS } from '../evidence/ledger.js';
import { toolsFor, type Resolved } from '../preview.js';

export const occupiedSolver = '未登记，Solver 名额已满。start、resume 都需要空位。可 wait 保持当前探索，或 pause 指定运行中的 session 后再交接。';
export const unavailableAssignment = '请省略 goal，或传可见且有效的 goal/ 或 proposal/ 完整 id。可先用 goal 工具登记新目标。';
export const unavailableWorkGoal = 'goal 引用无效或不可用，未执行。可省略 goal。';
export const linksGoal = (name: string) => ['write_file','edit_file','run_command'].includes(name);

// Replay and Pi summarization must agree on the same public arguments, including
// byte offsets. Keep the original arguments only for the executing tool.
export function historyArguments(name:string, args:ToolCall['arguments']):ToolCall['arguments'] {
  if (name==='ctf_submit' || name==='ctf_draft') return {};
  if (name==='write_file' || name==='edit_file') return JSON.parse(fileJSON(args).text);
  return args;
}

const text = str({ minLength: 1 });
// The baseline, preview and Pi all use the same optional field. Preserve
// required parameters and the closed object schema of the command itself.
export function withCommandProgress<T extends {name:string;description:string;parameters:object}>(tool:T):T {
  if(tool.name!=='run_command')return tool;
  const schema=tool.parameters;
  if(!('properties' in schema) || !schema.properties || typeof schema.properties!=='object' ||
     'progress' in schema.properties)throw new Error('Invalid command schema');
  return {...tool,description:tool.description+
    ' 可选 progress 用一句话简述已有进展，供管理者下次醒来时查看。仅转达这句自述，私有代码、文件和输出不会转发。',
    parameters:{...schema,properties:{...schema.properties,progress:text}}};
}
const revision = int({ minimum: 1 });
const ref = obj({ id: text, rev: revision });
const range = { start: int({ minimum: 0 }), end: revision, quote: text };
const pointer = obj({ traceId: text, version: revision, field: oneOf(['arguments', 'result']), ...range });
const material = obj({ name: text, version: text, field: lit('result'), ...range });
// candidate_flag is ledger-only. It takes a submission reference and forbids an assertion.
const noteKinds = KINDS.filter(kind => kind !== 'candidate_flag');
const note = obj({ kind: oneOf(noteKinds), topic: text, assertion: text, citations: opt(arr(pointer)),
  appliesTo: opt(text), reopenWhen: opt(text), scope: opt(oneOf(['branch', 'worker'])), verify: opt(bool()) });
const observe = obj({ kind: lit('observe'), citation: union([material, pointer]) });

function schemas(config: Resolved, commands: boolean, work: boolean, index: boolean, drafts:boolean, compute?:ComputePlan, python?:KitPolicy, research?:ResearchPolicy) {
  const link = work && index && config.intentView ? { goal: opt(ref) } : {};
  const proposals = [note, observe] as object[];
  if (config.intentView) proposals.push(obj({
    kind: lit('intent'), goal: text, basis: arr(ref, { minItems: 1 }), id: opt(text), rev: opt(revision),
    state: opt(oneOf(['open', 'testing', 'confirmed', 'refuted', 'abandoned'])),
    results: opt(arr(ref)), method: opt(text), condition: opt(text), appliesTo: opt(text),
    reopenWhen: opt(text), reopened: opt(text), relation: opt(obj({ type: oneOf(['refines', 'replaces']), id: text, rev: revision })),
  }));
  return {
    list_files: obj({ offset: opt(int({ minimum: 0 })), snapshot: opt(text) }),
    read_file: obj({ path: text, version: opt(text), line: opt(revision),
      start: opt(int({ minimum: 0 })), end: opt(revision) }),
    write_file: obj({ ...link, path: text, version: opt(text), text: str() }),
    edit_file: obj({ ...link, path: text, version: text, find: text, text: str() }),
    delete_file: obj({ path: text, version: text }),
    run_command: obj({ ...link, ...(research && {packs:opt(arr(oneOf(research.initial),{maxItems:research.initial.length}))}),
      ...(python && {libraries:opt(arr(oneOf(python.initial),{maxItems:python.initial.length}))}),
      ...(compute && {resources:opt(obj({
      cpuSeconds:opt(int({minimum:1})),memoryBytes:opt(int({minimum:1}))}))}), ...(work && { script: opt(text), version: opt(text),
      writes: opt(arr(obj({ path: text, version: opt(text) }), { maxItems: 16 })) }), command: oneOf(research?[...commandNames,'shell']:commandNames),
      args: opt(arr(str({ maxLength: 4096 }), { maxItems: 64 })), code: opt(str({ minLength: 1, maxLength: 65536 })) }),
    ctf_submit: drafts ? { type:'object', anyOf:[obj({candidate:text}),obj({draftId:text})] } : obj({ candidate: text }),
    ctf_draft: {type:'object',anyOf:[
      obj({action:lit('save'),candidate:text,basis:opt(text),doubts:opt(text)}),
      obj({action:lit('list'),offset:opt(int({minimum:0}))}),
      obj({action:lit('read'),draftId:text}), obj({action:lit('discard'),draftId:text}),
      obj({action:lit('compare'),draftId:text,candidate:text}),
    ]},
    ctf_material: obj({ name: text }),
    read_trace: commands ? { type: 'object', anyOf: [pointer, obj({ traceId: text, version: revision, field: lit('result'),
      start: int({ minimum: 0 }), end: revision })] } : pointer,
    propose_note: { type: 'object', anyOf: proposals },
    ask_memory: obj({ query: opt(text), topic: opt(text), id: opt(text), name: opt(text), version: opt(text),
      limit: opt(revision), ...(config.semantic ? { semantic: opt(bool()) } : {}) }),
    request_clean_room: obj({ evidence: opt(arr(ref)) }),
    reference_lookup: obj({ query: text }),
  };
}
export type ToolName = keyof ReturnType<typeof schemas>;
type Run = (name: ToolName, id: string, args: Record<string, unknown>, signal?: AbortSignal) => Promise<AgentToolResult>;
const commandInput = '若有附件，它是当前目录的单个只读文件 input，原名只用于 ctf_material。用 open("input","rb") 直接读取。' +
  '非 Python 命令的 args 只含参数，如 {"command":"wc","args":["-c","input"]}。';
const labels: Record<ToolName, string> = {
  list_files: '列出本分支 work/ 文件、版本、生成动作、是否可能不完整及存储限制。返回 next 时传 offset=next 及原 snapshot 续读。',
  read_file: '读取 work/ 的 UTF-8 文件，按行号（从 1 开始）或字节范围 [start,end)，每次最多 2000 字节。可指定历史 version。start/end 和 redactions 均为原文件字节范围，按 end 续读。displayBytes 为脱敏展示字节数。',
  write_file: '写入 work/ 下的 UTF-8 文件。创建省略 version，替换必须传当前 version。目录自动建立，路径分量用字母、数字、下划线开头，可含点和短横线。',
  edit_file: '按当前 version 精确替换 work/ 文件中唯一的 find，text 为新文本。',
  delete_file: '按当前 version 删除本分支 work/ 文件，旧版本仍占配额。',
  run_command: '在独立离线工作区执行一个命令。' + commandInput +
    'python3 时将完整 Python 源码写入 code 字段作为 main.py 运行，可用标准库和 print。' +
    '没有 shell、网络、子进程或跨调用存储。CPU 2 秒、墙钟 5 秒、64 MiB 内存、输出 65536 字节。',
  ctf_submit: '提交一个候选，等待独立判定', ctf_material: '读取本题清单中的材料',
  ctf_draft: '本分支私有暂存，不判题、不扣次数。save 保存 candidate 及可选依据 basis、疑点 doubts（各最多 2000 字节），返回 draftId。list 列编号，按 next 续传 offset。read 只读脱敏说明。compare 比较新算出的 candidate 与暂存值是否相同，不判断正确性。discard 删除。净室或退出后失效。',
  ask_memory: '按版本、主题或关键词查找可见的证据与尝试', read_trace: '按版本及字节范围核对原文',
  propose_note: '提议便签、直接观察或带依据的核验请求', request_clean_room: '申请使用剩余次数重建干净分支',
  reference_lookup: '查询获准的只读资料快照，结果仅供参考',
};

function researchCommand(policy:ResearchPolicy, python?:KitPolicy) {
  return '离线命令。附件文件为 input，已提交的 work/ 文件可读。shell、python3 用 code 或 work/ 下的 script 和当前 version。'+
    '用 writes 声明持久写入，逐项指定 path 和现有文件 version，新增文件省略 version。单文件和输出各限 65536 字节。'+
    'command="shell" 支持分号、换行、&&、||、管道和 <、>、>>。args 对应 $1 等。每段独立执行，不继承 cd、变量，程序不能另启进程。'+
    '用 packs 选本次环境，可组合，省略用全部，[] 仅 linux。在 shell 内执行 python3 可直接导入所选包的库。'+
    policy.initial.map(p=>p+' ('+policy.tools[p]+')').join('；')+'。'+
    (policy.privateLoopback?'仅 web 开放本命令内的私有回环。':'')+
    '无外网。shell 的 /tmp 临时盘限 8 MiB，仅本次可用。work/ 仍按声明版本写回。'+
    'shell 默认及最高 8 CPU 秒、256 MiB、墙钟 12 秒，最多 64 段、4 并行，管道均分，& 后台预留剩余一半直至 wait，单段 CPU 至少 1 整秒。'+
    (python?'独立 python3 命令用 libraries 选 '+python.initial.join(',')+'，省略用全部，[] 用轻量环境。选库默认 '+
      python.compute.cpuSeconds+' CPU 秒、'+python.compute.memoryBytes/(1<<20)+' MiB，上限 8 CPU 秒、256 MiB、墙钟 12 秒。'+(kitMemoryNote(python)??''):'')+
    '其余命令和轻量 python3 限 2 CPU 秒、64 MiB、墙钟 5 秒。可按次指定 resources={cpuSeconds,memoryBytes}。'+
    '全题共享 900 CPU 秒，list_files 可查可用工具和余量。';
}

export function buildTools(config: Resolved, run: Run, commands = false, work = false, index = false, drafts = false, compute?:ComputePlan, python?:KitPolicy,commandProgress=false,research?:ResearchPolicy): AgentTool[] {
  if(python && (!work || !commands || compute))throw new Error('Incompatible Python command plan');
  if(research && (!work || !index || !commands || compute))throw new Error('Incompatible research command plan');
  const schema = schemas(config,commands,work,index,drafts,research?.compute??python?.compute??compute,python,research);
  const tools:AgentTool[]=[...toolsFor(config), ...(commands ? ['run_command'] : []), ...(work ? fileTools : []), ...(drafts ? ['ctf_draft'] : [])].map(tool => {
    const name = tool as ToolName;
    const label = research && name==='list_files' ? labels.list_files+' 另列 research 中获准环境、可用工具和 compute 余量。' :
      research && name==='run_command' ? researchCommand(research,python) :
      work && name === 'run_command' ?
      '独立离线进程。' + commandInput + 'python3 用 code 或已有 work/ 脚本 script 和当前 version。写入前用 writes 指定目标列表，每项含 path 和已有文件的 version；新文件预建为空。其余只读。没有 shell、网络、子进程。' +
      (python?'预装 Python '+python.versions.runtime+'，可导入 '+
        python.initial.map(k=>k==='misc'?'PIL（Pillow '+python.versions.misc+'，misc）':'numpy（'+python.versions.scientific+'，scientific）').join(' 和 ')+
        '。省略 libraries 启用全部获准库，显式列表仅启用所列库，[] 使用基础环境。各命令不继承上次选择。'+
        '可用 sys.path.insert(0,"work") 导入自己的模块，标准库 wave 读写 PCM WAV，csv 和 json 处理数据。'+
        '启用预装库时默认 '+python.compute.cpuSeconds+' CPU 秒、'+python.compute.memoryBytes/(1<<20)+
        ' MiB，resources={cpuSeconds,memoryBytes} 上限 '+python.compute.maxCpuSeconds+' 秒、'+python.compute.maxMemoryBytes/(1<<20)+
        ' MiB，墙钟 '+python.wallSeconds+' 秒。基础环境及非 Python 命令上限 2 CPU 秒、64 MiB、墙钟 5 秒。共享 '+
        python.compute.totalCpuSeconds+' CPU 秒，list_files 可查余量。'+(kitMemoryNote(python)??''):
       compute?'可选 resources={cpuSeconds,memoryBytes}。默认 '+compute.cpuSeconds+' 秒、'+compute.memoryBytes+
        ' 字节。上限 '+compute.maxCpuSeconds+' 秒、'+compute.maxMemoryBytes+' 字节。全题共享 '+compute.totalCpuSeconds+
        ' CPU 秒，命令并发 1。用 list_files 查询当前环境、命令及可用整数配额。墙钟 5 秒、':'CPU 2 秒、墙钟 5 秒、64 MiB 内存、')+
      '输出和单文件各 65536 字节。' : labels[name];
    const description = drafts && name === 'ctf_submit' ? '正式提交。传完整 candidate 或当前分支的 draftId，二选一。暂存和验证均可选。' :
      work && index && name === 'ask_memory' ? label +
      '。单独传 id 为动作、文件版本或目标 ID，按新到旧查历史执行与发布记录。当前状态请核对 list_files。' :
      work && index && config.intentView && linksGoal(name) ?
      label + ' 可选 goal={id,rev} 关联本分支 open/testing 意图，或协作时由本会话用 goal 声明且仍有效的当前黑板目标。' : commands && name === 'read_trace' ? label +
      '。本分支命令和材料工具的 result 可省略 quote，给出 traceId、version、field、start、end。' +
      '按 UTF-8 字节 [start,end) 读取，每次至多 ' + PAGE_BYTES + ' 字节，边界向内对齐。partial 表示仅展示首尾，omitted 可回读。'
      : commands && name === 'propose_note' ? label +
      '。工具返回的 traceId/version 和 result 原文可供引用，start/end 为 UTF-8 字节半开区间。' +
      (config.intentView ? '可用 kind=intent、goal 和 basis 中的可见事实 id/rev 建立' +
        (work && index ? '本分支意图。' : '黑板目标。') : '') +
      (config.memoryAgent ? '核验有引文支持的推论可传 verify=true，独立审校按需执行。' : '') : label;
    const detail = name === 'ask_memory' && config.semantic && config.memoryAgent ? description +
      '。query 传问题。普通回查在本地匹配。按含义归纳时显式传 semantic=true，建议用 id 指定 traceId，或用 name、version 限定材料。' +
      '存在依据且本地未直接命中时才另计一次模型请求，归纳结果须核对引文。' : description;
    return { name, label, description: detail, parameters: schema[name], executionMode: 'sequential',
      execute: (id, args, signal) => run(name, id, args as Record<string, unknown>, signal) };
  });
  return commandProgress?tools.map(withCommandProgress):tools;
}
