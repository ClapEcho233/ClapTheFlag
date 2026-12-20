import { statusMessage, type SolverStatus } from '../provider/study.js';
import { protocolStages, type ProtocolCode } from '../provider/protocol.js';
import { fileTools } from '../runtime/work-policy.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { charge, digest, integer, purposes, usageFields, type Tariff, type Usage } from '../runtime/policy.js';

// Render only fixed vocabulary and checked counters. No interpolation of
// task names, provider messages, tool arguments, output or trace descriptions.
type Fields = Record<string, unknown>;
function check(ok: unknown): asserts ok {
  if (!ok) throw new Error('轨迹字段缺失或不一致');
}
function fields(value: unknown): Fields {
  check(value && typeof value === 'object' && !Array.isArray(value));
  return value as Fields;
}
function list(value: unknown) {
  check(Array.isArray(value));
  return value as unknown[];
}
function label(value: unknown, choices: readonly string[]) {
  return choices.find(c => c === value) ?? '未识别';
}
const tools = [...fileTools, 'ctf_submit', 'ctf_draft', 'ctf_material', 'run_command', 'ask_memory', 'read_trace', 'propose_note', 'request_clean_room'];
const faults = ['protocol', 'aborted', 'network', 'incomplete', 'usage_missing', 'model_mismatch', 'rate_limited',
  'token_rejected', 'quota', 'access_denied', 'upstream', 'response_limit', 'provider_error', 'usage_conflict'];
const outcomes = ['solved', 'unsolved', 'metering_error', 'provider_error', 'interrupted', 'not_started',
  'environment_error', 'judge_error', 'permission_error', 'safety_stop', 'cancelled'];
const fmt = (n: number) => integer(n).toLocaleString('en-US');
const money = (n: number) => (integer(n) / 1e6).toFixed(6);
const seconds = (n: number) => (integer(n) / 1000).toFixed(3);
const enabled = (value: unknown) => value === true ? '开启' : value === false ? '关闭' : '未知';

function protocolSummary(m:Fields) {
  if (m.fault !== 'protocol' || !m.protocol) return '';
  const p = fields(m.protocol);
  if (typeof p.code !== 'string' || !Object.hasOwn(protocolStages,p.code)) return ' · 未识别的校验项';
  const code = p.code as ProtocolCode;
  const parts = [protocolStages[code] + '/' + code];
  if (p.event != null) parts.push('事件 ' + fmt(integer(p.event,1)));
  if (p.terminalEvent != null) parts.push('终态事件 ' + fmt(integer(p.terminalEvent,1)));
  if (p.outputIndex != null) parts.push('输出下标 ' + fmt(integer(p.outputIndex)));
  if (p.terminalCalls != null) parts.push('工具结束项 / 终态 / Pi ' +
    [p.doneCalls,p.terminalCalls,p.piCalls].map(x=>fmt(integer(x))).join(' / '));
  if (p.terminalSubmission === true) parts.push('终态含未交付的候选调用');
  if (p.terminalRoom === true) parts.push('终态含未交付的净室调用');
  return ' · ' + parts.join(' · ');
}

function command(value: unknown, original: unknown) {
  const c = fields(value);
  for (const [k, v] of Object.entries(fields(original))) check(isDeepStrictEqual(c[k], v));
  const publication = c.publication == null ? '' : label(c.publication, ['not_executed', 'unchanged', 'committed', 'not_committed', 'unknown']);
  const skipped = publication === 'not_executed' || (publication === 'unknown' && c.exit === null);
  check(skipped === (c.exit === null));
  const exit = skipped ? '未执行' : integer(c.exit, -128);
  const failure = c.publicationReason == null ? '' : label(c.publicationReason, ['history_limit', 'storage_error',
    'version_conflict', 'script_version', 'invalid_command', 'path', 'file_limit', 'file_limit_or_path']);
  const reason = skipped || c.reason == null ? '' : label(c.reason, ['timeout', 'output_limit', 'memory_limit', 'cpu_limit']);
  return { exit, reason, publication, failure, skipped, failed: exit !== 0 || reason !== '', ms: integer(c.durationMs),
    name: label(c.command, ['python3', 'wc', 'head', 'tail', 'od', 'sort', 'uniq', 'cut', 'shell']),
    code: integer(c.codeBytes), bytes: integer(c.bytes) };
}

// A status-enabled approval freezes a ceiling. Check the actual request
// against its own ledger digest, then restore only the two variable fields
// to verify the approved template. A status frame cannot change the task.
function approvedFirst(preview: Fields, first: Fields, result: Fields) {
  if (!preview.statusTemplate) {
    check(preview.maxSubmissions === undefined);
    return digest(first);
  }
  const template = fields(preview.statusTemplate);
  const limit = preview.maxSubmissions === undefined ? undefined : integer(preview.maxSubmissions);
  const budget = limit === undefined ? undefined : {submissions:{limit,remaining:limit,pending:0}};
  const initial:SolverStatus | undefined = list(preview.study ?? []).includes('status') ?
    { ...budget, currency: preview.currency === 'TOK' ? 'TOK' : preview.currency === 'USD' ? 'USD' : 'CNY',
    availableMicros: integer(preview.capMicros), secondsLeft: integer(preview.seconds),
    cleanRoomsLeft: integer(preview.cleanRoomRetries), verdict:'unsubmitted' } : budget;
  check(initial && isDeepStrictEqual(template, initial));
  const state = fields(fields(list(result.observations)[0]).solverStatus);
  const actual = 'secondsLeft' in initial ? {...initial,secondsLeft:integer(state.secondsLeft)} : initial;
  check(!('secondsLeft' in initial) || integer(state.secondsLeft) <= initial.secondsLeft);
  check(isDeepStrictEqual(state, actual));
  const copy = structuredClone(first);
  const messages = list(copy.messages ?? copy.input);
  check(isDeepStrictEqual(messages.at(-1), statusMessage(actual)));
  messages[messages.length - 1] = statusMessage(initial);
  const cap = 'max_output_tokens' in copy ? 'max_output_tokens' :
    'max_completion_tokens' in copy ? 'max_completion_tokens' : 'max_tokens';
  check(integer(copy[cap], 1) >= integer(preview.firstOutput, 1) && integer(copy[cap]) <= integer(preview.maxOutputTokens));
  copy[cap] = preview.firstOutput;
  return digest(copy);
}

function readTrace(directory: string) {
  const load = (name: string) => {
    try { return fields(JSON.parse(readFileSync(join(directory, name + '.json'), 'utf8'))); }
    catch { throw new Error('无法读取 ' + name + '.json'); } // A parser error may quote private input.
  };
  const preview = load('preview'), first = load('first-request'), result = load('result'), trace = load('timeline');
  const payload = digest(first);
  check(preview.practiceOnly === true && preview.externalSubmission === false &&
    preview.payload === approvedFirst(preview, first, result) && trace.verifiedFirstPayload === payload &&
    first.model === preview.model && result.model === preview.model &&
    result.route === preview.route && result.currency === preview.currency && result.capMicros === preview.capMicros);
  const trial = trace.trial;
  check(typeof trial === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(trial) && trial === result.trialId);
  const memory = fields(result.memory);
  check(isDeepStrictEqual(memory, trace.memory) && memory.enabled === preview.memoryAgent && memory.intentView === preview.intentView);
  const timeline = list(trace.timeline), billing = list(result.billing), responses = list(result.observations);
  const commands = list(result.commands);
  check(timeline.length && timeline.length === billing.length && timeline.length === responses.length &&
    timeline.length === result.requests && fields(timeline[0]).payload === payload);
  const ids = new Set<string>();
  const total: Usage = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
  let known = 0, held = 0, pending = 0, commandIndex = 0;
  const rows = timeline.map((entry, i) => {
    const row = fields(entry), m = fields(row.modelResponse), a = fields(row.accounting);
    check(typeof row.request === 'string' && row.request && !ids.has(row.request));
    ids.add(row.request);
    check(isDeepStrictEqual(m, responses[i]) && isDeepStrictEqual(a, billing[i]) &&
      row.purpose === a.purpose && row.purpose === m.purpose);
    const upper = integer(row.upperMicros);
    let usage: Usage | undefined;
    if (a.status === 'settled') {
      // charge validates all tariff and usage fields in integer micro-units.
      usage = fields(a.usage) as Usage;
      check(charge(fields(preview.price) as Tariff, usage).micros === a.micros);
      for (const k of usageFields) total[k] = integer(total[k] + usage[k]);
      known = integer(known + a.micros);
    } else {
      check(a.status === 'pending_reconciliation' && a.usage == null && a.micros == null);
      held = integer(held + upper);
      pending++;
    }
    const b = row.brief == null ? null : fields(row.brief);
    const brief = b && { entries: integer(b.entries), omitted: integer(b.omitted), tokens: integer(b.estimatedTokens),
      visibility: label(b.visibility, ['submitted', 'generated', 'visible']) };
    const pages = list(m.outputPages ?? []).map(value => {
      const page = fields(value);
      const bytes = integer(page.bytes);
      if (page.folds !== undefined) {
        const folds = integer(page.folds);
        check(folds > 0 && folds * 2 <= bytes && row.purpose === 'main');
        return '结果 ' + (integer(page.index) + 1) + ' 共 ' + fmt(bytes) + ' B，无损折叠 ' + fmt(folds) + ' 段';
      }
      const start = integer(page.start), end = integer(page.end);
      check(start < end && end <= bytes && row.purpose === 'main');
      return '结果 ' + (integer(page.index) + 1) + ' 共 ' + fmt(bytes) + ' B，省略 [' + fmt(start) + ', ' + fmt(end) + ')';
    });
    const trigger = m.reviewTrigger === 'assess' ? '依据核验' : m.reviewTrigger === 'conflict' ? '冲突' : '原因未导出';
    return { pages, round: integer(row.round), offset: integer(row.offsetMs), ms: integer(m.elapsedMs),
      purpose: row.purpose === 'review' ? '审校 · ' + trigger : label(row.purpose, purposes),
      http: m.status == null ? '—' : integer(m.status), fault: m.fault == null ? '' : label(m.fault, faults) + protocolSummary(m),
      events: m.sseEvents == null ? '—' : fmt(integer(m.sseEvents)),
      responseBytes: m.responseBytes == null ? '—' : fmt(integer(m.responseBytes)),
      complete: m.complete === true, bytes: integer(m.briefBytes), brief, usage, upper,
      input: usage && integer(usage.input + usage.cacheRead + usage.cacheWrite),
      micros: usage ? integer(a.micros) : null, limit: integer(row.outputLimit),
      tools: list(m.tools ?? []).map(t => label(t, tools)).join(' · '),
      command: row.tool == null ? null : command(row.tool, commands[commandIndex++]) };
  });
  check(commandIndex === commands.length && pending === result.pending && held === result.heldMicros &&
    held === trace.pendingMicros && known === trace.amountKnownMicros &&
    rows.filter(r => r.brief?.visibility === 'submitted').length === memory.briefs);
  return { trial, preview, result, trace, memory, rows, total, known, held, pending };
}

const style = `
*{box-sizing:border-box}body{margin:auto;max-width:1320px;color:#193444;background:#f4f7f8;padding:3% 2%;
font:15px/1.65 system-ui,sans-serif;font-variant-numeric:tabular-nums}
h1,h2,p{margin:0 0 .6em}h1{font-size:28px}h2{font-size:20px;margin-top:1.5em}
header{background:#133745;color:white;border-radius:12px;padding:24px}
header small{color:#b2e8dc;letter-spacing:.1em}header p{overflow-wrap:anywhere;margin:0}
section,article{background:white;border-radius:10px;border:1px solid #dfe7ea;padding:16px}
article{display:grid;gap:3px}article b{font-size:23px}small,.muted{color:#476374}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(215px,1fr));gap:12px;margin:16px 0}
.scroll{overflow:auto;padding:0}table{width:100%;white-space:nowrap;font-size:14px;border-collapse:collapse}
th,td{text-align:right;padding:8px 10px;border-bottom:1px solid #e4ecef}
th{color:#395767;background:#eaf0f3;font-size:13px}th:first-child,td:first-child{position:sticky;left:0;background:#eaf0f3;z-index:1}
tr:hover{background:#eff9f8}.warn{color:#9e390b;background:#fff4ea}i{display:block;background:#157b73;height:5px;border-radius:2px}
.track{display:flex;background:#e5ecf0;border-radius:4px;height:9px;min-width:100px;overflow:hidden}
.track i{height:100%;border-radius:0}.amber{background:#db763c}.blue{background:#4f7fad}
footer{margin:24px 0} @media print{body{padding:0}table,th{font-size:9px}th,td{padding:3px}.scroll{overflow:visible}
tr{break-inside:avoid}*{print-color-adjust:exact}}
`;
const bar = (n: number, scale: number, color = '') =>
  `<i class="${color}" style="width:${100 * n / Math.max(1, scale)}%"></i>`;
const card = (title: string, value: string, note: string) =>
  `<article>${title}<b>${value}</b><small>${note}</small></article>`;
const table = (headers: string[], rows: string[]) =>
  `<section class="scroll" tabindex="0"><table><thead><tr>${headers.map(h => `<th>${h}</th>`).join('')}</tr></thead>
  <tbody>${rows.join('')}</tbody></table></section>`;

export function traceReport(directory: string) {
  const { trial, preview: p, result: r, memory: m, trace: t, rows, total, known, held, pending } = readTrace(directory);
  const attempted = rows.flatMap(x => x.command ? [x.command] : []);
  const commands = attempted.filter(c => !c.skipped);
  const peakTime = rows.reduce((n, x) => Math.max(n, x.ms), 0);
  const peakInput = rows.reduce((n, x) => Math.max(n, x.input ?? 0), 0);
  const cap = integer(p.capMicros, 1);
  const currency = label(p.currency, ['USD', 'CNY', 'TOK']);
  const entries = fields(m.entries);
  const intents = Object.values(fields(m.intents)).reduce<number>((n, v) => integer(n + integer(v)), 0);
  const model = label(r.model, ['deepseek-flash', 'gpt-6-luna', 'gpt-6.2-sol']);
  return `<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>ClapTheFlag · 单题轨迹</title><style>${style}</style>
<header><small>CLAPTHEFLAG　/　公开单题　·　${r.network === true ? '供应商调用' : '模拟传输'}</small>
<h1>${model}　·　${label(r.outcome, outcomes)}</h1>
<p>试验 ${trial}</p><p>本地判题回执 ${integer(t.receiptCount)} 份，${r.candidateAccepted === true ? '有候选通过' : '未确认通过'}。资源状态 ${label(r.cleanup, ['released', 'held', 'releasing', 'outstanding'])}。无外部提交。</p></header>
<div class="grid">
${card('总耗时', seconds(integer(t.elapsedMs)) + ' 秒', `求解期限 ${integer(p.seconds)} 秒 · 净室切换 ${integer(r.rooms)} 次`)}
${card('求解轮次', integer(r.rounds) + ' 轮', `${rows.length} 次请求 · ${rows.length - pending} 次已结算`)}
${card('命令执行', commands.length + ' 次', `${commands.filter(c => !c.failed).length} 次成功 · ${commands.filter(c => c.failed).length} 次失败${attempted.length > commands.length ? ' · ' + (attempted.length - commands.length) + ' 次未执行' : ''}`)}
${card('已结算估算 · ' + currency, money(known), '待对账占用 ' + money(held) + ' · 实付未知')}
</div>
<section><p>预算 ${money(cap)} ${currency}　绿色为冻结费率估算，橙色为 ${pending} 笔待对账占用。占用不计入实耗。</p>
<div class="track">${bar(known, cap)}${bar(held, cap, 'amber')}</div>
<p>已确认 token　非缓存输入 ${fmt(total.input)}　缓存读 ${fmt(total.cacheRead)}　缓存写 ${fmt(total.cacheWrite)}　输出 ${fmt(total.output)}</p>
${rows.filter(x => x.fault).map(x => `<p class="warn">第 ${x.round} 轮 · HTTP ${x.http} · ${seconds(x.ms)} 秒 · ${x.fault} · ${x.usage ? '用量已确认' : '用量未知'}。故障分类沿用原记录，不能单凭状态码或耗时判定根因。</p>`).join('')}</section>
<h2>01　请求、上下文与计量</h2>
<p class="muted">相对开始时刻和模型耗时以秒计。输入条按本次峰值缩放，绿为非缓存，蓝为缓存读写。输出显示实际量与上限。响应字节或数据事件数缺失时用横线标出。</p>
${table(['轮', '用途', '开始 +', '模型耗时', 'HTTP', '响应', '响应 B / SSE', '输入合计', '缓存读 / 写', '输出 / 上限', '预留', '结算估算'],
    rows.map(x => `<tr><td>${x.round}</td><td>${x.purpose}</td><td>${seconds(x.offset)}</td>
<td>${seconds(x.ms)}${bar(x.ms, peakTime, x.fault ? 'amber' : '')}</td><td>${x.http}</td>
<td class="${x.fault ? 'warn' : ''}">${x.fault || (x.complete ? '完整' : '未确认')}</td>
<td>${x.responseBytes} / ${x.events}</td>
<td>${x.usage && x.input != null ? fmt(x.input) + '<div class="track">' + bar(x.usage.input, peakInput) +
  bar(x.usage.cacheRead + x.usage.cacheWrite, peakInput, 'blue') + '</div>' : '未知'}</td>
<td>${x.usage ? fmt(x.usage.cacheRead) + ' / ' + fmt(x.usage.cacheWrite) : '未知'}</td>
<td>${x.usage ? fmt(x.usage.output) : '未知'} / ${fmt(x.limit)}</td><td>${money(x.upper)}</td>
<td>${x.micros == null ? '待对账' : money(x.micros)}</td></tr>`))}
${rows.some(x => x.pages.length) ? '<section><b>本轮请求中的工具结果节选</b>' +
  rows.flatMap(x => x.pages.map(page => '<p>第 ' + x.round + ' 轮 · ' + page + '</p>')).join('') +
  '<small>按脱敏后的 UTF-8 字节计。省略只影响模型输入，命令输出超限另见执行状态。</small></section>' : ''}
<h2>02　工具执行与记忆</h2>
<section><p>按需独立审校${enabled(m.enabled)}，提交 ${integer(m.reviews)} 次，应用 ${integer(m.reviewsApplied)} 次，待审 ${integer(m.pendingReviews)} 次。事实–意图黑板${enabled(m.intentView)}。</p>
<p>观察 ${integer(entries.observed ?? 0)}　推论 ${integer(entries.inferred ?? 0)}　未核验推论 ${integer(m.outstandingInferences)}　意图 ${intents}　简报生成 ${rows.filter(x => x.brief).length}　已提交 ${integer(m.briefs)}</p>
<small>推论存在本身不会触发审校。审校请求有触发字段时在用途栏列出。导出未记录未触发的逐项原因，无法由汇总还原每条事实、裁剪或模型是否采纳。</small></section>
<p class="muted">每行先列本次模型输入中的简报，再列本次响应请求的工具和实际命令。仅生成不等于已提交。B 表示字节，简报 token 为估算。</p>
${table(['轮', '简报', '条目 / 省略', '简报 B / token', '请求工具', '命令', '代码 B', '输出 B', '耗时 ms', '退出码 / 文件发布'],
    rows.map(({ round, brief: b, bytes, tools, command: c }) => `<tr><td>${round}</td>
<td>${!b ? '—' : b.visibility === 'submitted' ? '已提交' : b.visibility === 'generated' ? '仅生成' : b.visibility}</td>
<td>${b ? b.entries + ' / ' + b.omitted : '—'}</td><td>${b ? fmt(bytes) + ' / ' + fmt(b.tokens) : '—'}</td>
<td>${tools || '—'}</td>${c ? `<td>${c.name}</td><td>${fmt(c.code)}</td><td>${fmt(c.bytes)}</td><td>${fmt(c.ms)}</td>
<td class="${c.failed ? 'warn' : ''}">${c.exit} ${c.reason} ${c.publication} ${c.failure}</td>` : '<td colspan="5">—</td>'}</tr>`))}
<footer class="muted">首轮载荷摘要已与预览和轨迹比对。已按预览价格逐笔复算。仅使用四份本地导出，一致性检查无法验证供应商账单或证明导出来源。</footer></html>`;
}

if (import.meta.main) {
  try {
    check(process.argv.length === 3);
    process.stdout.write(traceReport(process.argv[2]!));
  } catch {
    console.error('无法核对单题轨迹。请提供同一次公开练习的四份完整 JSON 导出目录。');
    process.exitCode = 1;
  }
}
