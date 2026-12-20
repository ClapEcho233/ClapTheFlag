import type { DatabaseSync } from 'node:sqlite';
import type { PublicTask } from '../material.js';
import { digest } from '../runtime/policy.js';
import type { Qualification } from './types.js';

const normalize = (s: string) => s.normalize('NFC').replaceAll('\r\n', '\n');

// Stable IDs and equivalent materials are independent positive links. Different
// materials alone cannot establish independence without a known source family.
export function registerFamily(db: DatabaseSync, task: PublicTask, declared: string | null) {
  if (declared !== null && (typeof declared !== 'string' || !declared.trim())) throw new Error('Invalid family');
  const materials = task.materials.map(m => digest(normalize(m.text))).sort();
  const fingerprint = digest([normalize(task.prompt), materials]);
  const aliases = [digest(['source', task.source, task.id]), ...materials.map(m => digest(['material', m])),
    ...(!materials.length ? [digest(['prompt', fingerprint])] : []),
    ...(declared === null ? [] : [digest(['family', declared])])];
  const select = db.prepare('SELECT family FROM batch_alias WHERE alias=?');
  const found = [...new Set(aliases.flatMap(alias => {
    const row = select.get(alias);
    return row ? [String(row.family)] : [];
  }))];
  // A later bridge between already-frozen groups needs explicit review.
  // Never silently merge their historical permissions or grant a third identity.
  if (found.length > 1) throw new Error('Conflicting family links');
  const id = found[0] ?? aliases.at(-1)!;
  const insert = db.prepare('INSERT OR IGNORE INTO batch_alias VALUES(?,?)');
  for (const alias of aliases) insert.run(alias, id);
  return { fingerprint, id };
}

export function qualification(db: DatabaseSync, id: string, plan: string, known = true,
  through = Number.MAX_SAFE_INTEGER): Qualification {
  if (!known) return 'unknown';
  if (db.prepare('SELECT 1 FROM batch_taint WHERE plan=? AND family=?').get(plan, id)) return 'regression';
  const first = db.prepare("SELECT plan FROM rt_family WHERE family=? AND state<>'unsent' AND rowid<=? ORDER BY rowid LIMIT 1")
    .get(id, through);
  if (!first) return 'fresh';
  const confirmed = db.prepare("SELECT 1 FROM rt_family WHERE family=? AND plan=? AND state='exposed' AND rowid<=?")
    .get(id, first.plan!, through);
  if (!confirmed) return 'unknown';
  return first.plan === plan ? 'fresh' : 'regression';
}
