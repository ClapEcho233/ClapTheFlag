import type { Entry, Purpose } from './ledger.js';
import { byteLength, type TraceCitation } from './traces.js';

export const DEFAULT_BUDGET = 1200;
export const TOKEN_METHOD = 'estimate:ceil(utf8_bytes/3)';
export const estimateTokens = (text: string) => Math.ceil(byteLength(text) / 3);

export type Visibility = 'generated' | 'submitted' | 'visible' | 'unknown';
export type Notice = { seq: number; entryId: string; rev: number; topic: string; reason: string };
export type LivingBrief = {
  id: string | null; trialId: string; readerId: string; purpose: Purpose;
  branchId: string | null; workspace: string | null; ledgerRev: number;
  budget: number; tokens: number; tokenMethod: string;
  entries: { id: string; rev: number }[]; notices: number[];
  pendingReviews: number; omitted: number; text: string; visibility: Visibility;
};
export type CitationView = {
  citation: TraceCitation; quote: boolean; restricted: boolean; truncated: boolean; withdrawn: boolean;
  expired?: boolean;
};
export type Block = { priority: number; text: string; ref: { id: string; rev: number } | null; notice: number | null };

const LABEL = {
  verified: '已核验', observed: '直接观察', inferred: '推测·未核验', contested: '受质疑', superseded: '已替代',
} as const;

// One block per entry: assertion, citations and conditions stay together or are omitted together.
export function entryBlock(entry: Entry, citations: CitationView[], operator: boolean) {
  const label = operator ? '人工信息·未核验' : LABEL[entry.status];
  const lines = [`- [${label}] ${entry.kind} · ${entry.topic}：${entry.assertion}`];
  for (const { citation: c, quote, restricted, truncated, withdrawn, expired = false } of citations) {
    // Truncation, expiry, withdrawal and purge all limit re-checking (§5.2); explicit flags name each reason.
    const reasons = [
      ...(truncated ? ['原文已截断'] : []),
      ...(withdrawn ? ['原文已撤回'] : []),
      ...(expired ? ['原文已到期'] : []),
    ];
    const limit = restricted || truncated || withdrawn || expired ? ` 复核受限${reasons.length ? `（${reasons.join('；')}）` : ''}` : '';
    const text = withdrawn || expired ? '' : quote ? ` 「${c.quote}」` : ' 原文未授权';
    lines.push(`  引文 ${c.traceId}@v${c.version} ${c.field}[${c.start},${c.end})${limit}${text}`);
  }
  const { branchId, workspace, appliesTo, reopenWhen } = entry.conditions;
  const conditions = [`分支 ${branchId}`, `工作区 ${workspace}`];
  if (appliesTo) conditions.push(`范围 ${appliesTo}`);
  if (reopenWhen) conditions.push(`重开条件 ${reopenWhen}`);
  lines.push(`  适用：${conditions.join(' · ')}`);
  return lines.join('\n');
}

export const noticeBlock = (n: Notice) => `! 撤销 条目 ${n.entryId} 修订 ${n.rev}（${n.topic}）：${n.reason}`;

export function priorityOf(entry: Entry, operator: boolean) {
  if (operator) return 2;
  if (entry.status === 'inferred') return 3;
  return entry.kind === 'attempt_failed' || entry.kind === 'ruled_out' ? 2 : 1;
}

// Drop whole low-priority blocks first and report how many were left out. Never cut inside a block.
export function fit(header: string, blocks: Block[], budget: number) {
  const ordered = [...blocks].sort((a, b) => a.priority - b.priority);
  const footer = (n: number) => `\n（另有 ${n} 条记录因预算省略）`;
  let used = estimateTokens(header) + estimateTokens(footer(9999));
  const kept: Block[] = [];
  let omitted = 0;
  let cutoff = Infinity;
  for (const block of ordered) {
    const cost = estimateTokens('\n' + block.text);
    if (block.priority <= cutoff && used + cost <= budget) {
      kept.push(block);
      used += cost;
    } else {
      // Once a block is left out, nothing of lower priority may take its place.
      omitted++;
      cutoff = Math.min(cutoff, block.priority);
    }
  }
  const text = [header, ...kept.map(b => b.text)].join('\n') + (omitted ? footer(omitted) : '');
  return {
    text, omitted, tokens: estimateTokens(text),
    entries: kept.flatMap(b => b.ref ? [b.ref] : []),
    notices: kept.flatMap(b => b.notice === null ? [] : [b.notice]),
  };
}

export function header(purpose: Purpose, ledgerRev: number, pending: number) {
  return `ClapTheFlag 证据简报 · 用途 ${purpose} · 账本修订 ${ledgerRev} · 待审 ${pending}` +
    '\n简报不是引文来源；事实只引用工具轨迹。';
}
