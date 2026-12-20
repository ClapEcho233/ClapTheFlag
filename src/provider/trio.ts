import { execFileSync } from 'node:child_process';
import { lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { registerFamily } from '../batch/families.js';
import { digest } from '../runtime/policy.js';
import { workLimits } from '../runtime/work-policy.js';
import { bindSelection, freezePolicy, verifyPolicy } from './freeze.js';
import { localJudge } from './judge.js';
import { freeze, policySpec, profile } from './plan.js';
import { dataset, eligibility, sourceTasks, trioCatalog } from './trio-source.js';

const project = fileURLToPath(new URL('../../../', import.meta.url));
export const publicRoot = join(project, 'data');
export const trioMicros = 1_500_000;
const capMicros = 500_000;
export const trioDir = (root: string) => join(root, 'sol-public-three');
function roots(mockRoot?: string) {
  const root = mockRoot ?? publicRoot;
  if (resolve(root) !== realpathSync(root) || (mockRoot !== undefined && resolve(root) === publicRoot))
    throw new Error('Invalid data root');
  const ledger = join(root, 'practice.sqlite');
  const s = lstatSync(ledger, { bigint: true });
  if (!s.isFile() || s.nlink !== 1n || Number(s.uid) !== process.getuid?.() || (s.mode & 0o077n))
    throw new Error('Unsafe practice ledger');
  return { root, ledger, dbIdentity: [s.dev,s.ino,s.birthtimeNs].join('/'), dir: trioDir(root),
    source: mockRoot === undefined ? undefined : join(root, 'fixtures') };
}
async function policy(mockRoot?: string, test = false) {
  const { dbIdentity } = roots(mockRoot);
  const mock = mockRoot !== undefined;
  const p = await policySpec('sol', capMicros, test && !mock, false, true);
  const git = (...args: string[]) => execFileSync('git', ['-C', project, ...args], { maxBuffer: 16 << 20, encoding: 'utf8' });
  if (p.model.id !== 'gpt-6.2-sol' || p.model.api !== 'openai-responses' ||
      p.baseUrl !== 'https://api.s0uthw1n6.top/v1' || p.config.maxDurationSec !== 900 ||
      p.model.contextWindow !== 128000 || p.maxOutputTokens !== 16384 || p.config.maxRounds || p.config.maxTokens ||
      !p.config.intentView || !p.config.memoryAgent || p.config.organize || p.config.semantic ||
      p.config.allowCompaction || p.config.completionReview || p.config.maxCostUsd !== 0.5 ||
      p.technicalRetries || p.workspaceNetwork || p.externalSubmission) throw new Error('Unauthorized configuration');
  return { ...p, mock, dbIdentity, head: git('rev-parse','HEAD').trim(),
    diff: digest(git('diff','--no-ext-diff','HEAD','--','src','scripts','package.json','package-lock.json')),
    work: workLimits, workIndex: true, selection: eligibility, totalMicros: trioMicros, trials: 3,
    repetitions: 1, concurrency: 1, order: 'sealed roster', retention: 'judge deadline', freshOnly: true,
    metric: 'local independent acceptance / 3, effective trials per DESIGN 6.3 and 10.3; report missing separately' };
}

export async function freezeTrio(mockRoot?: string, supersedes?: string) {
  const { dir } = roots(mockRoot);
  const spec = await policy(mockRoot, true);
  if (supersedes) {
    if (realpathSync(dir) !== dir || readdirSync(dir).join() !== 'provider-policies')
      throw new Error('Cannot replace a selected roster');
    using db = new DatabaseSync(join(dir,'provider-policies','records.sqlite'), { readOnly: true });
    if (db.prepare('SELECT 1 FROM selections').get() ||
        db.prepare('SELECT id FROM policies ORDER BY rowid DESC LIMIT 1').get()?.id !== supersedes)
      throw new Error('Expected one unselected freeze');
    writeFileSync(join(dir,'superseded.json'), JSON.stringify({ supersedes, reason: 'unused host metadata', sent: 0 }),
      { flag: 'wx', mode: 0o600 });
  } else mkdirSync(dir, { mode: 0o700 });
  return { ...freezePolicy(dir, spec), head: spec.head, diff: spec.diff, model: spec.model.id,
    recipient: spec.baseUrl + '/responses', installation: spec.installation.digest, isolation: spec.isolation.policy,
    tools: spec.declarations.map(x => x.name), price: spec.price, capMicros, trioMicros, selection: spec.selection, sent: 0 };
}
async function verify(id: string, mockRoot?: string) {
  const paths = roots(mockRoot);
  const st = lstatSync(paths.dir);
  if (!st.isDirectory() || st.uid !== process.getuid?.() || (st.mode & 0o077)) throw new Error('Unsafe experiment');
  const spec = await policy(mockRoot);
  verifyPolicy(paths.dir, id, spec);
  using db = new DatabaseSync(join(paths.dir,'provider-policies','records.sqlite'), { readOnly: true });
  if (db.prepare('SELECT id FROM policies ORDER BY rowid DESC LIMIT 1').get()?.id !== id)
    throw new Error('Superseded policy');
  return { ...paths, spec };
}

export function exposed(db: DatabaseSync, family: string) {
  return !!db.prepare("SELECT 1 FROM rt_family WHERE family=? AND state<>'unsent'").get(family) ||
    !!(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='batch_taint'").get() &&
      db.prepare('SELECT 1 FROM batch_taint WHERE family=?').get(family));
}
export async function catalogTrio(id: string, mockRoot?: string) {
  const { ledger, source } = await verify(id, mockRoot);
  using db = new DatabaseSync(ledger, { readOnly: true });
  const alias = db.prepare('SELECT family FROM batch_alias WHERE alias=?');
  return trioCatalog(source).filter(m => {
    const found = alias.get(digest(['source', dataset, m.id]));
    return !found || !exposed(db, String(found.family));
  });
}

async function prepareTrio(id: string, ids: string[], create: boolean, mockRoot?: string) {
  const { root, ledger, dir, spec, source } = await verify(id, mockRoot);
  const items = sourceTasks(ids, source);
  const cases = [];
  for (const [i, { meta, raw, expected }] of items.entries()) {
    const slot = String(i + 1);
    const path = join(dir, slot);
    const { asset, prompt, sha256 } = meta;
    if (create) {
      mkdirSync(path, { mode: 0o700 });
      mkdirSync(join(path, 'private'), { mode: 0o700 });
      const opts = { flag: 'wx', mode: 0o400 };
      writeFileSync(join(path, 'task.json'), JSON.stringify({ source: dataset, id: meta.id, prompt, asset, sha256,
        category: meta.category, index: meta.split, origin: eligibility.revision }), opts);
      writeFileSync(join(path, asset), raw, opts);
      writeFileSync(join(path, 'private', 'expected.sha256'), expected, opts);
    }
    const plan = profile('sol', { root: dir, directory: slot, capMicros }, 'public-trio');
    const preview = await freeze(plan);
    if (preview.installation !== spec.installation.digest || plan.material?.hash !== sha256 ||
        plan.material.task.prompt !== prompt || plan.task.source !== dataset || plan.task.id !== meta.id ||
        plan.task.materials[0]?.name !== asset || digest(preview.tools) !== digest(spec.declarations.map(x => x.name)) ||
        digest(plan.config) !== digest(spec.config) || digest(preview.price) !== digest(spec.price) ||
        preview.url !== spec.baseUrl + '/responses' || !preview.workIndex) throw new Error('Plan mismatch');
    localJudge('sol', path, expected);
    cases.push({ id, slot, root, kind: 'public-' + slot, mock: spec.mock, plan, preview, expected, meta });
  }
  // The same aliases and ledger are used by the existing single-task route.
  // markSent/submitted recheck atomically even after this preliminary check.
  using db = new DatabaseSync(ledger, { timeout: 5000 });
  db.exec('BEGIN IMMEDIATE');
  const rows = cases.map(c => {
    const family = registerFamily(db, c.plan.task, null, c.plan.material?.raw);
    if (create && exposed(db, family.id)) throw new Error('Previously exposed family');
    const { prompt: _prompt, ...metadata } = c.meta;
    return { ...metadata, family: family.id, fingerprint: family.fingerprint, approval: c.preview.approval,
      judge: digest(c.expected), slot: c.slot, reserve: c.preview.reserve };
  });
  if (new Set(rows.map(c => c.family)).size !== 3) throw new Error('Related tasks');
  const approval = digest([id, rows]);
  bindSelection(dir, id, spec, { source: dataset, taskId: digest(ids), taskHash: approval, family: digest(rows.map(c => c.family)) });
  db.exec('COMMIT');
  if (create) writeFileSync(join(dir,'roster.json'), JSON.stringify({ id, ids, rows, approval }, null, 2),
    { flag: 'wx', mode: 0o600 });
  return { approval, rows, cases };
}

export async function selectTrio(id: string, ids: string[], mockRoot?: string) {
  const { approval, rows } = await prepareTrio(id, ids, true, mockRoot);
  return { id, approval, rows };
}
export async function authorizeTrio(id: string, approval: string, slot: number, mockRoot?: string) {
  const { dir } = await verify(id, mockRoot);
  const record = JSON.parse(readFileSync(join(dir,'roster.json'),'utf8'));
  if (record.id !== id || record.approval !== approval || ![1,2,3].includes(slot)) throw new Error('Missing roster');
  const checked = await prepareTrio(id, record.ids, false, mockRoot);
  if (checked.approval !== approval || digest(record.rows) !== digest(checked.rows)) throw new Error('Roster changed');
  const c = checked.cases[slot - 1]!;
  const family = checked.rows[slot - 1]!.family;
  using db = new DatabaseSync(join(c.root,'practice.sqlite'), { readOnly: true });
  if (exposed(db, family)) throw new Error('Exposed');
  return { ...c, family, seed: undefined, roster: approval };
}
export type TrioCase = Awaited<ReturnType<typeof authorizeTrio>>;
