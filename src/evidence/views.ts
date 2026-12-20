import type { Entry, Purpose } from './ledger.js';
import { byteLength, type TraceCitation } from './traces.js';

export const DEFAULT_BUDGET = 1200;
export const TOKEN_METHOD = 'estimate:ceil(utf8_bytes/3)';
export const estimateTokens = (text: string) => Math.ceil(byteLength(text) / 3);

export type Visibility = 'generated' | 'submitted' | 'visible' | 'unknown' | 'uncertain' | 'unsent';
export type Notice = { seq: number; entryId: string; rev: number; topic: string; reason: string };
export type LivingBrief = {
  id: string | null; trialId: string; readerId: string; purpose: Purpose;
  branchId: string | null; workspace: string | null; ledgerRev: number;
  budget: number; tokens: number; tokenMethod: string;
  entries: { id: string; rev: number }[]; notices: number[];
  workRefs?: { traceId: string; version: number }[];
  lookup?: { id: string; rev: number; intent?: true };
  intents?: { id: string; rev: number }[];
  pendingReviews: number; omitted: number; text: string; visibility: Visibility;
};
export type CitationView = {
  citation: TraceCitation; quote: boolean; restricted: boolean; truncated: boolean; withdrawn: boolean;
  expired?: boolean; material?: { name: string; version: string };
};
type Quotes = { earlier: ReadonlySet<string>; current: string[] };
export type Block = {
  priority: number; text: string | ((quotes: Quotes) => string);
  ref: { id: string; rev: number } | null; notice: number | null; intent?: boolean;
};

const LABEL = {
  verified: '已核验', observed: '直接观察', inferred: '推测·未核验', contested: '受质疑', superseded: '已替代',
} as const;

// One block per entry: assertion, citations and conditions stay together or are omitted together.
export function entryBlock(entry: Entry, citations: CitationView[], operator: boolean, quotes?: Quotes) {
  const label = operator ? '人工信息·未核验' : LABEL[entry.status];
  // The program assertion repeats its exact quote. Keep the text once, next
  // to the byte range. Never rewrite an author's words or a restricted view.
  const first = citations[0];
  let assertion = entry.assertion;
  if (entry.author === 'program' && citations.length === 1 && first?.quote && !first.withdrawn && !first.expired) {
    const suffix = '「' + first.citation.quote + '」';
    if (assertion.endsWith(suffix)) assertion = assertion.slice(0, -suffix.length) + '如下';
  }
  const lines = [`- [${label}] ${entry.kind} · ${entry.topic}：${assertion}`];
  for (const { citation: c, quote, restricted, truncated, withdrawn, expired = false, material } of citations) {
    // Truncation, expiry, withdrawal and purge all limit re-checking (§5.2); explicit flags name each reason.
    const reasons = [
      ...(truncated ? ['原文已截断'] : []),
      ...(withdrawn ? ['原文已撤回'] : []),
      ...(expired ? ['原文已到期'] : []),
    ];
    const limit = restricted || truncated || withdrawn || expired ? ` 复核受限${reasons.length ? `（${reasons.join('；')}）` : ''}` : '';
    let text = withdrawn || expired ? '' : quote ? ` 「${c.quote}」` : ' 原文未授权';
    // Never treat an assertion or a redacted pointer as the original excerpt.
    // Only the literal quote can be shared. Keep the complete pointer and limits.
    if (quotes && quote && c.quote && !restricted && !withdrawn && !expired) {
      const key = JSON.stringify([c.traceId, c.version, c.field, c.start, c.end, c.quote]);
      if (quotes.earlier.has(key)) text = ' 见上';
      else quotes.current.push(key);
    }
    const source = material ? `${material.name}@${material.version} ` : '';
    lines.push(`  引文 ${source}${c.traceId}@v${c.version} ${c.field}[${c.start},${c.end})${limit}${text}`);
  }
  const { branchId, workspace, appliesTo, reopenWhen } = entry.conditions;
  if (entry.status === 'verified' && entry.verification) lines.push(`  核验 ${entry.verification.basis}`);
  const conditions = [`分支 ${branchId}`, `工作区 ${workspace}`];
  if (appliesTo) conditions.push(`范围 ${appliesTo}`);
  if (reopenWhen) conditions.push(`重开条件 ${reopenWhen}`);
  lines.push(`  适用：${conditions.join(' · ')}`);
  return lines.join('\n');
}

export const noticeBlock = (n: Notice) => `! 撤销 条目 ${n.entryId} 修订 ${n.rev}（${n.topic}）：${n.reason}`;

export function priorityOf(entry: Entry, operator: boolean, supportsWork = false) {
  if (entry.status === 'verified' || supportsWork || entry.scope === 'shared_ground_truth') return 1;
  if (operator || entry.kind === 'attempt_failed' || entry.kind === 'ruled_out' ||
      entry.kind === 'note' && (entry.conditions.reopenWhen || entry.conditions.appliesTo || entry.citations.length)) return 2;
  return entry.status === 'observed' ? 3 : 4;
}

// Drop whole low-priority blocks first and report how many were left out. Never cut inside a block.
export function fit(header: string, blocks: Block[], budget: number, queryable?: ReadonlySet<string>) {
  let candidate: LivingBrief['lookup'];
  const ordered = [...blocks].sort((a, b) => a.priority - b.priority);
  const footer = (n: number) => `\n（另有 ${n} 条记录因预算省略）`;
  let used = estimateTokens(header) + estimateTokens(footer(9999));
  const kept: (Block & { text: string })[] = [];
  const earlier = new Set<string>();
  let omitted = 0;
  let cutoff = Infinity;
  for (const block of ordered) {
    // Price in display order. A rejected block cannot supply a later quote.
    const current: string[] = [];
    const rendered = typeof block.text === 'string' ? block.text : block.text({ earlier, current });
    const cost = estimateTokens('\n' + rendered);
    if (block.priority <= cutoff && used + cost <= budget) {
      kept.push({ ...block, text: rendered });
      for (const key of current) earlier.add(key);
      used += cost;
    } else {
      omitted++;
      if (!candidate && block.ref && queryable?.has(block.ref.id)) {
        candidate = { ...block.ref, ...(block.intent && { intent: true }) };
      }
      // Keep looking for whole blocks of equal importance, but don't fill
      // their place with unrelated observations or unsupported speculation.
      cutoff = Math.min(cutoff, Math.max(2, block.priority));
    }
  }
  const text = [header, ...kept.map(b => b.text)].join('\n') + (omitted ? footer(omitted) : '');
  return {
    text, omitted, tokens: estimateTokens(text), candidate,
    entries: kept.flatMap(b => b.ref && !b.intent ? [b.ref] : []),
    intents: kept.flatMap(b => b.ref && b.intent ? [b.ref] : []),
    notices: kept.flatMap(b => b.notice === null ? [] : [b.notice]),
  };
}

export function header(purpose: Purpose, ledgerRev: number, pending: number) {
  return `ClapTheFlag 证据简报 · 用途 ${purpose} · 账本修订 ${ledgerRev} · 待审 ${pending}` +
    '\n请引用材料或工具原文，简报仅供查找。';
}

// Replace only boilerplate after fitting all evidence and work references.
// A retrieval ID must never enlarge the serialized request or reserve extra space.
export function lookupHeading(purpose: Purpose, ledgerRev: number, pending: number, ref: NonNullable<LivingBrief['lookup']>) {
  return '证据简报 ' + purpose + ' 账本r' + ledgerRev + ' 待审' + pending + '，引用原文' +
    '\n回查 r' + ref.rev + ' 用 ask_memory id=' + ref.id;
}
