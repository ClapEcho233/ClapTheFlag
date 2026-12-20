import type { Batch } from './store.js';
import type { Command, Controls, Operation } from './control.js';

type Report = ReturnType<Batch['report']>;
type Variant = Extract<Report, { blind: false }>['variants'][number];
type Scores = Variant['scores'];
const escapeHtml = (value: unknown) => String(value).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
const rate = ({ value, status }: { value: number | null; status: string }) => value === null ?
  (status === 'unknown' ? '未知' : '无可用样本') : (100 * value).toFixed(1) + '%';
const money = (value: number | null) => value === null ? '—' : '$' + value.toFixed(6).replace(/0{1,4}$/, '');
const points = (value: number | null) => value === null ? '无可用样本' :
  (value > 0 ? '+' : '') + (100 * value).toFixed(1) + ' 个百分点';
const qualification = { fresh: '新题', unknown: '未知', regression: '回归' };
const purposeName = {
  management: '连续记忆管理', planning: '规划咨询', independent: '独立复核',
  main: '主请求', review: '独立审校', organize: '主动整理', semantic: '语义回查',
  compression: '模型压缩', completion: '完成复核', question: '临时问答',
};
const phaseName = {
  queue: '排队', preparation: '准备', solving: '求解', judging: '判定', cleanup: '清理', total: '全程（不含排队）',
};

function policySummary({ contract, maxMicros }: Variant) {
  if (typeof contract === 'string') return '未记录适配器详情';
  const { config: c, timing, modelLimits } = contract;
  const output = Math.min(c.maxOutputTokens ?? Infinity, modelLimits.maxOutputTokens);
  const limits = [
    `单次试验上限 ${money(maxMicros / 1e6)}`,
    `单次输出上限 ${output} token`,
    c.maxTokens && `试验上限 ${c.maxTokens} token`, c.maxRounds && `最多 ${c.maxRounds} 轮`,
    `求解时限 ${timing.maxDurationSec} 秒`, `额外等待 ${timing.judgeWaitSec} 秒`,
    timing.totalSec !== undefined && `全程时限 ${timing.totalSec} 秒`,
  ].filter(Boolean).join('，');
  const purposes = contract.purposes.map(p => purposeName[p]).join('、');
  const enabled = (value: boolean) => value ? '开启' : '关闭';
  return `模型 ${escapeHtml(contract.model)}，获准用途 ${escapeHtml(purposes)}。
    事实–意图视图${enabled(c.intentView)}，主动整理${enabled(c.organize)}，语义回查${enabled(c.semantic)}。
    ${escapeHtml(limits)}`;
}

function measurements({ times, byPurpose }: Scores) {
  const phases = Object.entries(phaseName).map(([phase, name]) => {
    const stat = times[phase]!;
    return `<tr><th scope="row">${name}</th><td>${stat.count}</td><td>${stat.count ? stat.total : '—'}</td>
      <td>${stat.median ?? '—'}</td><td>${stat.p95 ?? '—'}</td></tr>`;
  }).join('');
  const usage = byPurpose.map(u => `<tr><th scope="row">${escapeHtml(purposeName[u.purpose])}</th><td>${u.requests}</td><td>${u.confirmed}</td><td>${u.pending}</td>
    <td>${u.tokens.total}</td><td>${money(u.micros.total / 1e6)}</td>
    <td>${money(u.minimumMicros / 1e6)}</td><td>${money(u.unconfirmedMicros === null ? null : u.unconfirmedMicros / 1e6)}</td>
    </tr>`).join('');
  return `<section><table><caption>阶段用时（毫秒）</caption>
    <thead><tr><th>阶段</th><th>已测次数</th><th>合计</th><th>中位数</th><th>P95</th></tr></thead>
    <tbody>${phases}</tbody></table></section>
    <section><table><caption>用途摘要（含干预试验）</caption>
    <thead><tr><th>用途</th><th>请求</th><th>确认提交</th><th>待核对</th><th>已知 token</th>
    <th>已知费用</th><th>费用下限</th><th>未确认余额占用</th></tr></thead>
    <tbody>${usage || '<tr><td colspan="8">尚无请求记录</td></tr>'}</tbody></table></section>`;
}

function qualitySummary({ quality: q }: Scores) {
  if (!q.recorded) return '<p>尚无收尾质量记录。</p>';
  return `<p>收尾记录 ${q.recorded} 份，缺少记录 ${q.unknown} 份。拒绝引文 ${q.rejectedCitations} 次，
    争议修订 ${q.contested} 次，撤销通知 ${q.revocations} 次，待审请求 ${q.pendingReviews} 项，
    未审推论 ${q.outstandingInferences} 条。触发隔离 ${q.isolationRequired} 次，安全停止 ${q.safetyStops} 次，
    人工提示 ${q.interventions} 次，未释放资源 ${q.outstandingResources} 项。</p>`;
}

function repetitions({ stability, assisted, allKnownMicros }: Scores) {
  const rows = stability.map(group =>
    `每题 ${group.repetitions} 次，完整重复 ${group.complete} 题，全部通过 ${group.allPassed} 题，
    部分通过 ${group.partial} 题，全部未过 ${group.allFailed} 题，未完整 ${group.incomplete} 题。`);
  const { count, solved, successes, cost } = assisted;
  return `<p>${rows.join(' ') || '每题单次试验。'}</p>
    <p>辅助组 ${count} 次，成功 ${successes} 次，解出 ${solved} 题，
    已知费用 ${money(cost.knownMicros / 1e6)}${cost.status === 'pending' ? '（未结清）' : ''}。
    合计已知费用 ${money(allKnownMicros / 1e6)}。</p>`;
}

// No JavaScript, remote assets, candidate details or runtime handles in this snapshot.
export function dashboard(report: Report) {
  const { progress: p } = report;
  const summary = [
    ['计划', p.planned], ['运行中', p.running - p.waiting], ['待判定', p.waiting],
    ['已结束', p.finished], ['未启动', p.notStarted], ['排队', p.queued],
    ...(!report.blind ? [['待核对请求', report.variants.reduce((n, { scores: s }) =>
      n + s.cost.pending + s.assisted.cost.pending, 0)]] : []),
  ].map(([text, n]) => `<div><dt>${text}</dt><dd>${n}</dd></div>`).join('');
  let body = '<p>盲测尚未揭晓，当前仅显示运行状态。</p>';
  if (!report.blind) {
    const { comparison: c, plan } = report;
    const scores = report.variants.map(({ version, settings, scores: s }) => {
      const cost = s.cost.status === 'pending' ? '未结清' :
        s.cost.status === 'not_applicable' ? '不适用' : money(s.cost.perSolveUsd);
      const setting = Object.hasOwn(settings, plan.variable) ? settings[plan.variable] : '未显式设置';
      const value = typeof setting === 'boolean' ? (setting ? '开启' : '关闭') : escapeHtml(setting);
      return `<tr><th scope="row">${escapeHtml(version)}</th><td>${value}</td><td>${rate(s.fresh.passAt1)}</td>
        <td>${s.solved}/${s.tasks}</td><td>${s.successes}/${s.planned}</td>
        <td>${s.missing}</td><td>${s.cancelled}</td><td>${s.assisted.count}</td>
        <td>${s.incomplete}</td><td>${money(s.cost.knownMicros / 1e6)}</td><td>${cost}</td></tr>`;
    }).join('');
    const changes = new Map<string, string>();
    const mark = (keys: readonly string[], label: string) => {
      for (const key of keys) changes.set(key, label);
    };
    if (c) {
      mark(c.first.both, '同过');
      mark(c.first.neither, '同败');
      mark(c.first.improved, '新过');
      mark(c.first.regressed, '退步');
      mark([...c.leftOnly, ...c.rightOnly], '未配对');
      mark(c.different.filter(k => k.endsWith('/1')).map(k => k.slice(0, -2)), '条件不同');
    }
    const pairing = c ? `<h2>首试配对</h2>
      <p>有效配对 ${c.first.paired}，新过 ${c.first.improved.length}，退步 ${c.first.regressed.length}，
      同过 ${c.first.both.length}，同败 ${c.first.neither.length}。</p>
      <p>以 ${escapeHtml(report.variants[0]!.version)} 为基线，${escapeHtml(report.variants[1]!.version)}
      的新题首试配对 ${c.first.freshPaired} 题，通过率差 ${points(c.first.freshDelta)}。
      完整配对重复 ${c.repeats.length} 题，平均通过率差 ${points(c.meanRepeatDelta)}。</p>
      <p>两侧独有 ${c.leftOnly.length} / ${c.rightOnly.length}，条件不同 ${c.different.length}，
      缺测 ${c.missing.length}。解出题数差 ${c.deltaSolved}，费用差 ${c.deltaMicros === null ? '未结清' : money(c.deltaMicros / 1e6)}。</p>` : '';
    const details = report.variants.map(variant => {
      const { version, scores: s, trials } = variant;
      const rows = trials.map(r => `<tr><th scope="row"><code>${escapeHtml(r.fingerprint.slice(0, 12))}</code></th>
        <td><code>${escapeHtml(r.family.slice(0, 12))}</code></td>
        <td>${r.ordinal ?? '未知'}/${r.repetitions}</td><td>${qualification[r.qualification]}</td>
        <td>${c && r.ordinal === 1 ? changes.get(r.fingerprint) ?? '缺测' : '—'}</td>
        <td>${escapeHtml(r.outcome)}</td><td>${escapeHtml(r.reason)}</td><td>${r.interventions.length}</td>
        <td>${money(r.availableMicros === undefined ? null : r.availableMicros / 1e6)}</td>
        <td>${money(r.knownMicros / 1e6)}</td><td>${r.pending}</td><td>${escapeHtml(r.cleanup)}</td></tr>`).join('');
      return `<details><summary>${escapeHtml(version)} · ${s.tasks} 题，${s.valid} 次有效试验</summary>
        <p>${policySummary(variant)}。</p><p>计划首试 ${rate(s.passAt1)}，有效首试 ${rate(s.validPassAt1)}，
        端到端通过率 ${rate(s.endToEnd)}，题目覆盖率 ${rate(s.coverage)}。</p>
        <p>新题族 ${s.fresh.families}，资格未知 ${s.fresh.unknown.length}，冻结后失效或未知 ${s.fresh.lost.length}。
        额度不足 ${s.unavailable}，待对账阻塞 ${s.blockedByPending}，资源未释放 ${s.unreleased}。</p>
        ${repetitions(s)}${qualitySummary(s)}${measurements(s)}
        <section tabindex="0" aria-label="逐次试验"><table><caption>逐次试验</caption><thead><tr><th>题目指纹</th><th>题族指纹</th>
        <th>序号</th><th>资格</th><th>首试配对</th><th>结果</th><th>原因</th>
        <th>干预</th><th>启动前可用额度</th><th>已知费用</th><th>待对账</th><th>回收</th></tr></thead>
        <tbody>${rows}</tbody></table></section></details>`;
    }).join('');
    const allocation = plan.sharedMicros === null ? '各次试验独立计费' : `每版共享上限 ${money(plan.sharedMicros / 1e6)}`;
    body = `<h2>冻结计划</h2>
      <p>控制变量 <code>${escapeHtml(plan.variable)}</code>，每题每版计划 ${plan.repeats} 次。
      计划单次预算上限 ${money(plan.maxMicros / 1e6)}，${allocation}。</p>
      <p>每个 Worker 达到 ${plan.reminders.rounds} 轮或审校占比达到 ${100 * plan.reminders.reviewShare}% 时仅提醒。</p>
      <h2>模拟成绩</h2>
      <p>主指标为${plan.mode === 'solved' ? '固定总额下解出的唯一题数' : '独立新题族首试通过率'}。真实通过 0 题，泛化未测。</p>
      <section tabindex="0" aria-label="独立试验成绩"><table><thead><tr><th>版本</th><th>变量值</th><th>新题首试</th><th>解出题数</th><th>成功试验</th>
      <th>缺测</th><th>取消</th><th>干预</th><th>未完整重复</th><th>独立组已知费用</th><th>每解成本</th>
      </tr></thead><tbody>${scores}</tbody></table></section>${pairing}<h2>试验明细</h2>${details}`;
  }
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>ClapTheFlag · 评测进度</title><style>
body{font:16px/1.7 system-ui,sans-serif;color:#163634;background:#f6f8f7;margin:0}
main{max-width:1120px;margin:6vh auto;padding:0 5vw}h1{font-size:2rem}h2{margin:2em 0 .3em}
small,dt{color:#456760}dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(7rem,1fr));gap:1rem;border-block:1px solid #bbcec8;padding:1rem 0}
dd{margin:0;font-size:1.8rem;font-weight:600;color:#006957}section{overflow:auto}table{border-collapse:collapse;width:100%}
td,th{padding:1em .8em;border-bottom:1px solid #cadaD6;white-space:nowrap;text-align:right}
td,dd{font-variant-numeric:tabular-nums}th:first-child{text-align:left}thead{background:#deeee8}
caption{text-align:left;font-weight:600;padding:1em 0 .5em}p,summary{overflow-wrap:anywhere}
details{border-top:1px solid #bbcec8;padding:1em 0}summary{cursor:pointer;color:#006957;font-weight:600}
section:focus-visible,summary:focus-visible{outline:3px solid #006957;outline-offset:3px}
tbody tr:hover{background:#edf4f1}th:first-child{position:sticky;left:0;background:#f6f8f7}
thead th:first-child{background:#deeee8}code{font: .92em ui-monospace,monospace}
@media(max-width:720px){main{margin:2rem auto}dl{grid-template-columns:repeat(3,minmax(0,1fr));gap:.6rem}
body{font-size:15px}td,th{padding:.8em .6em}dd{font-size:1.5rem}h2{font-size:1.25rem}}
</style></head><body><main><small>ClapTheFlag · 离线评测</small><h1>批次进度</h1>
<dl>${summary}</dl>${body}</main></body></html>`;
}

const commands = new Map<string, Operation>([
  ['启动', 'start'], ['暂停', 'pause'], ['恢复', 'resume'], ['取消', 'cancel'],
]);

// Match a single sentence about the bound target. A question about taking
// action, a negation or a second instruction must never count as that action.
function intent(text: string) {
  if (typeof text !== 'string' || /[\r\n\u2028\u2029]/u.test(text)) throw new Error('Invalid command');
  const sentence = text.trim().replace(/^(?:(?:请|麻烦)(?:帮我)?|帮我) */u, '');
  if (/^(?:问|查看|查询|显示|报告)?(?:(?:当前|这个|本次|该)?任务的?|当前|现在)?(?:运行状态|状态|进度)(?:如何|怎样|怎么样|是什么)?[。？?]?$/u
    .test(sentence)) return 'status';
  if (/^(?:(?:发起|进行)(?:一次)?审校|审校(?:(?:当前|这个|本次|该)?任务)?)。?$/u.test(sentence)) return 'review';
  const action = /^(启动|暂停|恢复|取消)(?:(?:当前|这个|本次|该)?任务|运行)?。?$/u.exec(sentence);
  const operation = action && commands.get(action[1]!);
  if (!operation) throw new Error('Unknown command');
  return operation;
}

// Explicitly opened by the control surface. Free text never becomes a tool,
// model question, implicit approval, budget increase or automatic intervention.
export function commander(controls: Controls, token: symbol, text: string, context: Omit<Command, 'operation' | 'parameter'> &
  { review?: { id: string; rev: number; epoch: number } }) {
  controls.requireCommander(token, context.target);
  if (typeof context.target !== 'string' || !context.target.trim()) throw new Error('Invalid command target');
  const operation = intent(text);
  const { review, ...binding } = context;
  if (review !== undefined && (operation !== 'review' || !review ||
      Object.keys(review).sort().join(',') !== 'epoch,id,rev')) throw new Error('Invalid review target');
  if (operation === 'status') return controls.status(token, context.target);
  const parameter = review ? JSON.stringify({ id: review.id, rev: review.rev, epoch: review.epoch }) : '';
  return controls.execute(token, { ...binding, operation, parameter });
}
