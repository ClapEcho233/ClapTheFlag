import { createHash } from 'node:crypto';
import type { PublicTask } from '../material.js';

export const purposes = ['main', 'review', 'organize', 'semantic', 'compression', 'completion', 'question'] as const;
export const teamPurposes = ['management', 'planning', 'independent'] as const;
export const allPurposes = [...purposes, ...teamPurposes] as const;
export type Purpose = typeof allPurposes[number];
export const localFlash = Object.freeze({ id:'sn-deepseek-v4-1-flash-1214', baseUrl:'http://127.0.0.1:7863/v1' });
export const contestMemoryRecipient = localFlash.baseUrl + '/chat/completions#' + localFlash.id;
export type TurnSpace = true|'half'|'latest';
export const isTurnSpace=(v:unknown):v is TurnSpace=>v===true || v==='half' || v==='latest';

export const memoryPurposes = ['organize','semantic'] as const;
export const isMemoryPurpose = (p: Purpose) => p === 'organize' || p === 'semantic';
export const categories = ['prompt', 'attachment', 'output', 'brief', 'metadata', 'history', 'reference'] as const;
export type Category = typeof categories[number];
export const roleFor = {
  management: 'memory', planning: 'reasoner', independent: 'reasoner',
  main: 'solver', review: 'reviewer', organize: 'organizer', semantic: 'retriever',
  compression: 'compressor', completion: 'checker', question: 'operator',
} as const;

// A plan ceiling, never a promise of how much output fits the remaining balance.
export function outputStatus(outputTokenCeiling:number,teamStatus=false) {
  return {outputTokenCeiling,truncatedReply:'discarded' as const,
    ...(teamStatus && {teamStatus:'管理者看不到私有计算。取得关键进展、排除一种解释或回应提问时，可在 run_command 的 progress 写一句观察和疑点，供下次复查。需立即协助可用 signal 的 help 说明要复核的问题，自己继续求解。'})};
}

export function digest(input: unknown) {
  return createHash('sha256').update(JSON.stringify(input)).digest('hex');
}

export function integer(n: unknown, min = 0): number {
  if (typeof n !== 'number' || !Number.isSafeInteger(n) || n < min) throw new RangeError('Invalid integer');
  return n;
}

export type Grant = {
  recipient: string; purpose: Purpose; role: string; categories: Category[];
  versions: string[]; revision: string; expires: number;
};
export type Item = { category: Category; versions: readonly string[] | null; required?: boolean };
export type Part = Item & { text: string; field: string };

export function parseEgressGrant(value: unknown): Grant {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).sort().join(',') !== 'categories,expires,purpose,recipient,revision,role,versions') {
    throw new TypeError('Invalid egress grant');
  }
  const g = value as Grant;
  if (![g.recipient, g.revision].every(x => typeof x === 'string' && x.trim()) ||
      !allPurposes.includes(g.purpose) || g.role !== roleFor[g.purpose] ||
      !Array.isArray(g.categories) || !g.categories.every(x => categories.includes(x)) ||
      !Array.isArray(g.versions) || !g.versions.every(x => typeof x === 'string' && x.trim())) {
    throw new TypeError('Invalid egress scope');
  }
  integer(g.expires, 1);
  return structuredClone(g);
}

export function planOutbound<T extends Item>(items: readonly T[], grant: Grant | undefined,
  recipient: string, purpose: Purpose, now: number) {
  const usable = !!grant && grant.purpose === purpose && grant.recipient === recipient &&
    grant.role === roleFor[purpose] && integer(now) < grant.expires;
  const allowed: T[] = [], omitted: T[] = [], blocked: T[] = [];
  for (const item of items) {
    const eligible = usable && grant.categories.includes(item.category) && item.versions !== null &&
      (item.category === 'metadata' || item.versions.length > 0) &&
      item.versions.every(v => grant.versions.includes(v));
    (eligible ? allowed : item.required === false ? omitted : blocked).push(item);
  }
  return { allowed, omitted, blocked, ok: usable && !blocked.length };
}

// Derived records inherit the full readable set at execution, never tool arguments.
export function derived(category: 'output' | 'history' | 'brief', ...origins: (readonly string[] | null)[]): Item {
  return { category, versions: !origins.length || origins.includes(null) ? null :
    [...new Set(origins.flatMap(origin => origin ?? []))].sort() };
}

export function firstTurnParts(task: PublicTask): Part[] {
  return [{ field: 'prompt', text: task.prompt, category: 'prompt', versions: [digest(task.prompt)] },
    ...task.materials.map(({ name, text }) => ({
      field: name, text, category: 'attachment' as const, versions: [digest([name, text])], required: false,
    }))];
}

export function composeFirstTurn(task: PublicTask, grant: Grant | undefined, recipient: string, now: number) {
  const plan = planOutbound(firstTurnParts(task), grant, recipient, 'main', now);
  const manifest = plan.allowed.map(p => ({
    field: p.field, version: p.versions![0]!, start: 0, end: Buffer.byteLength(p.text), category: p.category,
  }));
  return { ...plan, manifest };
}

export type Quota = { micros?: number; tokens?: number };
export type Amount = Required<Quota>;
export type Tariff = { input: number; output: number; cacheRead: number; cacheWrite: number; unit: number };
export type Usage = { input: number; output: number; cacheRead: number; cacheWrite: number };
export type UsageUpdate = { [K in keyof Usage]?: number | null };
export const usageFields = ['input', 'output', 'cacheRead', 'cacheWrite'] as const;
export function charge(price: Tariff, usage: Usage): Amount {
  const unit = BigInt(integer(price.unit, 1));
  let numerator = 0n, tokens = 0n;
  for (const k of usageFields) {
    const count = BigInt(integer(usage[k]));
    tokens += count;
    numerator += BigInt(integer(price[k])) * count;
  }
  return { micros: integer(Number((numerator + unit - 1n) / unit)), tokens: integer(Number(tokens)) };
}

// The disjoint input and cache buckets share one ceiling. Assign the
// remaining units to the dearest unknown bucket. Round the whole invoice once.
export function provisional(price: Tariff, partial: Partial<Usage>, input: number, output: number) {
  const confirmed = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, ...partial };
  const minimum = charge(price, confirmed);
  const remaining = Math.max(0, input - (minimum.tokens - confirmed.output));
  const unreported = (['input','cacheRead','cacheWrite'] as const)
    .filter(key => partial[key] === undefined).sort((a,b) => price[b] - price[a]);
  const upper = { ...confirmed, output: partial.output ?? output };
  if (unreported[0]) upper[unreported[0]] = remaining;
  return { minimum, maximum: charge(price, upper) };
}

export function upperBound(price: Tariff, input: number, output: number) {
  return charge({ ...price, input: Math.max(price.input, price.cacheWrite, price.cacheRead) },
    { input, output, cacheRead: 0, cacheWrite: 0 });
}

export function micros(usd: number) {
  if (!Number.isFinite(usd) || usd < 0) throw new RangeError('maxCostUsd');
  const [whole, fraction = ''] = String(usd).split('.');
  if (!whole || !/^\d+$/.test(whole) || !/^\d{0,6}$/.test(fraction)) throw new RangeError('maxCostUsd precision');
  return integer(Number(BigInt(whole) * 1_000_000n + BigInt(fraction.padEnd(6, '0'))));
}

export const requirements = ['identity', 'metering', 'abort', 'workspace', 'isolation', 'reclaim',
  'provider', 'egress', 'payment', 'task', 'judge', 'authorization'] as const;
type Proof = { verified: boolean; fingerprint: string; expires: number };
export function assessRealRun(current: string, now: number, proofs: Partial<Record<typeof requirements[number], Proof>>) {
  const reasons = requirements.filter(item => {
    const proof = proofs[item];
    return !current || proof?.verified !== true || proof.fingerprint !== current ||
      !Number.isSafeInteger(proof.expires) || !(integer(now) < proof.expires);
  });
  return { allowed: !reasons.length, reasons };
}
