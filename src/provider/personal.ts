import { lstatSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../runtime/policy.js';
import { freezePolicy, verifyPolicy } from './freeze.js';
import { localJudge } from './judge.js';
import { freeze, isolation, profile, reviewInstructions } from './plan.js';
import { exercises, fixture, type Exercise } from './synthetic-fixtures.js';

export const personalRoot = fileURLToPath(new URL('../../../data/personal-sol-work', import.meta.url));
const capMicros = 500_000;
export const pairMicros = 2 * capMicros;

function checkRoot(root: string, mock: boolean) {
  if (mock === (resolve(root) === personalRoot) || realpathSync(root) !== resolve(root)) throw new Error('Invalid experiment location');
  const stat = lstatSync(root);
  if (!stat.isDirectory() || stat.uid !== process.getuid?.() || (stat.mode & 0o077)) throw new Error('Unsafe experiment root');
}

async function prepare(root: string, kind: Exercise, create: boolean) {
  const { input, manifest, seed, expected } = fixture(kind);
  const path = join(root, kind);
  if (create) {
    mkdirSync(path, { mode: 0o700 });
    mkdirSync(join(path, 'private'), { mode: 0o700 });
    const options = { mode: 0o400, flag: 'wx' };
    writeFileSync(join(path, 'task.json'), JSON.stringify(manifest), options);
    writeFileSync(join(path, manifest.asset), input, options);
    writeFileSync(join(path, 'private', 'expected.sha256'), expected, options);
  }
  const plan = profile('sol', { root, directory: kind, capMicros, offlineWork: true, workIndex: true }, true);
  const preview = await freeze(plan);
  const cfg = plan.config;
  if (plan.material?.hash !== manifest.sha256 || plan.material.task.prompt !== manifest.prompt ||
      plan.material.task.id !== manifest.id || plan.material.task.materials[0]?.name !== manifest.asset ||
      preview.model !== 'gpt-6.2-sol' || preview.url !== 'https://api.s0uthw1n6.top/v1/responses' ||
      preview.currency !== 'USD' || preview.seconds !== 900 || preview.maxOutputTokens !== 16384 ||
      plan.model.contextWindow !== 128000 || preview.requests !== null || preview.maxTokens !== null ||
      !cfg.intentView || !cfg.memoryAgent || cfg.organize || cfg.semantic || cfg.allowCompaction ||
      cfg.completionReview || preview.retries || preview.externalSubmission || preview.workspaceNetwork)
    throw new Error('Unapproved experiment');
  localJudge('sol', plan.material.directory, expected);
  const policy = { kind, preview, config: cfg, model: plan.model, judge: digest(expected),
    seed: seed ? digest(seed) : null };
  return { kind, plan, preview, seed, expected, policy };
}

// Reconstruct both cases from the installed version. Neither a user-supplied
// task directory nor a mutable preview object is a model authorization.
async function pair(root: string, mock: boolean, create: boolean) {
  checkRoot(root, mock);
  const { work, ...proof } = isolation(create && !mock);
  if (create && !mock && (!work || Object.keys(work).length < 13 ||
      Object.values(work).some(x => x !== true))) throw new Error('Work isolation failed');
  const cases = await Promise.all(exercises.map(kind => prepare(root, kind, create)));
  const spec = { mock, pairMicros, proof, purposes: ['main', 'review'], reviewInstructions,
    repetitions: 1, metric: 'independent exact receipt per synthetic case; descriptive tool use only',
    stop: 'receipt, loop end, quota, deadline, cancellation or failure', cases: cases.map(c => c.policy) };
  return { cases, spec: JSON.parse(JSON.stringify(spec)) as typeof spec };
}

export async function freezePersonal(mockDirectory?: string) {
  const mock = mockDirectory !== undefined;
  const root = mockDirectory ?? personalRoot;
  if (realpathSync(dirname(root)) !== resolve(dirname(root)) || mock === (resolve(root) === personalRoot))
    throw new Error('Invalid parent');
  mkdirSync(root, { mode: 0o700 });
  const { spec } = await pair(root, mock, true);
  return freezePolicy(root, spec);
}
async function verify(root: string, id: string, mock: boolean) {
  const pairData = await pair(root, mock, false);
  verifyPolicy(root, id, pairData.spec);
  return pairData;
}
export async function previewPersonal(id: string, mockDirectory?: string) {
  const { cases, spec } = await verify(mockDirectory ?? personalRoot, id, mockDirectory !== undefined);
  return { id, mock: spec.mock, pairMicros, isolation: spec.proof, purposes: spec.purposes,
    cases: cases.map(c => ({ kind: c.kind, recovery: !!c.seed, contextWindow: c.plan.model.contextWindow, ...c.preview })) };
}
export async function authorizePersonal(id: string, kind: Exercise, mockDirectory?: string) {
  const root = mockDirectory ?? personalRoot;
  const { cases, spec } = await verify(root, id, mockDirectory !== undefined);
  const selected = cases.find(c => c.kind === kind);
  if (!selected) throw new Error('Unknown case');
  return { ...selected, id, root, proof: spec.proof, mock: spec.mock };
}
export type PersonalCase = Awaited<ReturnType<typeof authorizePersonal>>;
