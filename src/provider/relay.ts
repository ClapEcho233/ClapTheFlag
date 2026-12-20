import { lstatSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../runtime/policy.js';
import { freezePolicy, verifyPolicy } from './freeze.js';
import { localJudge } from './judge.js';
import { freeze, isolation, profile, reviewInstructions } from './plan.js';
import { relayFixture } from './relay-fixture.js';

export const relayRoot = fileURLToPath(new URL('../../../data/sol-buoy-archive', import.meta.url));
export const relayCap = 1000000;
export type Lab = { root: string; variant: 'plain' | 'files' | 'index' | 'linked' | 'no-goal' };

async function prepare(create: boolean, lab?: Lab) {
  const root = lab?.root ?? relayRoot;
  const mock = !!lab;
  if (mock === (resolve(root) === relayRoot) || realpathSync(dirname(root)) !== resolve(dirname(root)))
    throw new Error('Invalid experiment location');
  const { work: checks, ...proof } = isolation(create && !mock);
  if (create && !mock && (!checks || Object.keys(checks).length < 13 || Object.values(checks).some(v => v !== true)))
    throw new Error('Failed isolation');
  const group = mock ? 'development' : 'held-out';
  const { input, manifest, expected } = relayFixture(group);
  const path = join(root,'archive');
  if (create) {
    mkdirSync(root, { mode: 0o700 });
    mkdirSync(path, { mode: 0o700 });
    mkdirSync(join(path,'private'), { mode: 0o700 });
    const opts = { flag:'wx', mode:0o400 };
    writeFileSync(join(path,'task.json'),JSON.stringify(manifest),opts);
    writeFileSync(join(path,manifest.asset),input,opts);
    writeFileSync(join(path,'private','expected.sha256'),expected,opts);
  }
  const stat = lstatSync(root);
  if (!stat.isDirectory() || stat.uid !== process.getuid?.() || (stat.mode & 0o077)) throw new Error('Invalid root');
  const work = lab?.variant !== 'plain';
  const index = work && lab?.variant !== 'files';
  const plan = profile('sol', { root, directory:'archive', capMicros:relayCap,
    ...(work && {offlineWork:true}), ...(index && {workIndex:true}) }, 'relay');
  const preview = await freeze(plan);
  const cfg = plan.config;
  if (plan.material?.hash !== manifest.sha256 || plan.material.task.prompt !== manifest.prompt ||
      plan.material.task.source !== manifest.source || plan.material.task.id !== manifest.id ||
      plan.material.task.materials[0]?.name !== manifest.asset || preview.model !== 'gpt-6.2-sol' ||
      preview.url !== 'https://api.s0uthw1n6.top/v1/responses' || preview.currency !== 'USD' ||
      preview.capMicros !== relayCap || cfg.maxCostUsd !== 1 || preview.seconds !== 900 || preview.maxOutputTokens !== 16384 ||
      plan.model.contextWindow !== 128000 || preview.requests !== null || preview.maxTokens !== null ||
      !cfg.intentView || !cfg.memoryAgent || cfg.organize || cfg.semantic || cfg.allowCompaction ||
      cfg.completionReview || preview.retries || preview.externalSubmission || preview.workspaceNetwork)
    throw new Error('Unauthorized plan');
  localJudge('sol',path,expected);
  const spec = JSON.parse(JSON.stringify({ group, mock, variant:lab?.variant ?? 'autonomous',
    preview, model:plan.model, config:cfg, proof, judge:digest(expected), repetitions:1, purposes:['main','review'],
    reviewInstructions, retention:'judge deadline', budget:'one shared USD account, conservative reserve, no retries',
    metric:'exact independent receipt, wire bytes per turn, dropped history, script versions, index hits, evidence reads',
    stop:'independent acceptance, Pi end, deadline, cancellation, quota, or failure' }));
  return { root, mock, work, index, spec, plan, expected, preview, proof, seed:undefined, kind:'buoys' as const };
}
export async function freezeRelay(lab?: Lab) {
  const c = await prepare(true,lab);
  return { ...freezePolicy(c.root,c.spec), preview:c.preview, isolation:c.proof.policy };
}
export async function authorizeRelay(id: string, lab?: Lab) {
  const c = await prepare(false,lab);
  verifyPolicy(c.root,id,c.spec);
  return { ...c, id };
}
export type RelayCase = Awaited<ReturnType<typeof authorizeRelay>>;
