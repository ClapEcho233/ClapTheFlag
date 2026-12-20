import { lstatSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isDeepStrictEqual } from 'node:util';
import { digest } from '../runtime/policy.js';
import { blackCap, blackPolicy, type BlackLab } from './blackbox.js';
import { bindSelection, freezePolicy, priorSelection, verifyPolicy } from './freeze.js';
import { freeze, profile } from './plan.js';
import { localJudge } from './judge.js';
import { publicRoot } from './trio.js';
import { identify } from '../identity.js';
import type { Study } from './study.js';

export type Comparison = 'status' | 'drafts';
export const pairDir = (root = publicRoot, comparison:Comparison='status') =>
  join(root, comparison==='drafts' ? 'sol-blackbox-drafts' : 'sol-blackbox-status');
const capMicros = 500_000;

function privateDirectory(path: string) {
  const s = lstatSync(path);
  if (!s.isDirectory() || s.uid !== process.getuid?.() || (s.mode & 0o077)) throw new Error('Unsafe pair directory');
}

async function prepare(parent: string, lab: BlackLab | undefined, comparison: Comparison, test = false) {
  const { spec: base, root, dir: source, ledger } = await blackPolicy(lab, test);
  privateDirectory(source);
  const dir = pairDir(root,comparison);
  if (!test) privateDirectory(dir);
  const { spec: prior, selection } = priorSelection(source, parent);
  // Match the previous policy, allowing only a new build. Check the prior
  // selection against its original approval without opening any old evidence.
  const install = prior.installation as typeof base.installation;
  // A parent predating local JSONL must match its own exact schema. The
  // new arms always bind the current archive policy in their own approvals.
  const legacy=!Object.hasOwn(prior,'localTrace');
  const versioned=Object.hasOwn(prior,'revision');
  const {revision:_revision,...previousBuild}=base;
  const {localTrace:_,...previousBase}=previousBuild;
  const parentBase=versioned?{...base,revision:prior.revision}:legacy?previousBase:previousBuild;
  if (base.after !== 4 || !isDeepStrictEqual(prior, { ...parentBase, head: prior.head, diff: prior.diff,
      installation: { ...base.installation, digest: install.digest } })) throw new Error('Prior policy differs');
  const choice = JSON.parse(readFileSync(join(source,'selected.json'),'utf8'));
  const material = { root:source, directory:'material' };
  const old = profile('sol', { ...material, capMicros:blackCap }, 'blackbox');
  if (!('provenance' in old.preview)) throw new Error('Missing source version');
  const {provenance:_source,...unversioned}=old.preview;
  const {localTrace:_trace,...previousPreview}=unversioned;
  // Reconstruct the original envelope, including its own source revision.
  // A current build can authorize only the separately frozen new arms.
  const approval = versioned ? digest([install.digest,prior.revision,old.preview])
    : digest([install.digest,legacy ? previousPreview : unversioned]);
  if (selection.taskHash !== digest([choice, approval]) || selection.source !== old.task.source ||
      selection.taskId !== old.task.id || choice.id !== old.task.id || !old.material || old.material.hash !== choice.sha256)
    throw new Error('Prior material changed');
  localJudge('sol', old.material.directory, choice.expected);
  using db = new DatabaseSync(ledger, { readOnly:true });
  if (!db.prepare("SELECT 1 FROM rt_family WHERE family=? AND state='exposed'").get(selection.family) ||
      db.prepare('SELECT family FROM batch_alias WHERE alias=?').get(digest(['source',selection.source,selection.taskId]))?.family !== selection.family)
    throw new Error('Expected a previously exposed family');

  const draftPair = comparison==='drafts';
  const limit = draftPair ? {maxSubmissions:1} : {};
  const config = { ...base.config, ...limit, maxCostUsd:0.5,
    ...(draftPair && {explicit:[...base.config.explicit,'maxSubmissions'].sort()}),
    hardLimits:{ ...base.config.hardLimits, maxCostUsd:0.5, ...limit } };
  const arms = draftPair ? ['direct','drafts'] as const : ['diagnostics','diagnostics-status'] as const;
  const cases = await Promise.all(arms.map(async kind => {
    const status = draftPair || kind === 'diagnostics-status';
    const enabled = kind === 'drafts';
    const study:Study[] = ['diagnostics'];
    if (status) study.push('status');
    if (enabled) study.push('drafts');
    const plan = profile('sol', { ...material, capMicros, ...limit, study }, draftPair ? 'draft-pair' : 'status-pair');
    const preview = await freeze(plan);
    // The installation identity includes tool names. Bind each arm separately
    // and compare the entire request except for the two draft interfaces.
    const tools = [...old.preview.tools, ...(enabled ? ['ctf_draft'] : [])];
    const installation = enabled ? (await identify(tools)).digest : base.installation.digest;
    const comparable = (body:typeof plan.body) => enabled ? {...body, tools:body.tools.filter(t=>
      'name' in t && t.name!=='ctf_submit' && t.name!=='ctf_draft')} : body;
    if (!isDeepStrictEqual(comparable(plan.body),comparable(old.body)) || !isDeepStrictEqual(config,plan.config) ||
        !isDeepStrictEqual(preview.tools,tools) || preview.installation !== installation || digest(plan.task) !== digest(old.task) ||
        !preview.workIndex || preview.firstOutput !== base.maxOutputTokens || preview.currency !== 'USD' ||
        !!preview.statusTemplate !== status || !isDeepStrictEqual(preview.price,base.price))
      throw new Error('Unexpected comparison change');
    return { kind, comparison, plan, preview, root, family:selection.family, after:base.after, mock:base.mock,
      expected:String(choice.expected), seed:undefined, blackBox:true as const, regression:true as const };
  }));
  if (draftPair && (!isDeepStrictEqual(cases[0]?.preview.statusTemplate,cases[1]?.preview.statusTemplate) ||
      cases.some(c=>c.preview.statusTemplate?.submissions?.remaining!==1 || c.preview.maxSubmissions!==1)))
    throw new Error('Unexpected initial submission budget');
  const roster = cases.map(({kind,preview}) => ({kind, study:preview.study, approval:preview.approval,
    ...(draftPair && {installation:preview.installation,tools:preview.tools,maxSubmissions:preview.maxSubmissions}),
    reserve:preview.reserve, payload:preview.payload, capMicros}));
  const spec = { ...base, config, capMicros, totalMicros:blackCap, parent, roster, freshOnly:false,
    selection, metric:draftPair ? 'paired regression: verdict, draft use, comparison, candidate checks, submission timing and stop' :
      'paired regression: verdict, post-rejection actions, room requests and switches, stop and remaining resources' };
  return { dir, spec, cases };
}

export async function freezeStatusPair(parent: string, lab?: BlackLab, comparison:Comparison='status') {
  const { dir, spec } = await prepare(parent,lab,comparison,true);
  mkdirSync(dir,{mode:0o700});
  const frozen = freezePolicy(dir,spec);
  bindSelection(dir,frozen.id,spec,spec.selection);
  return { ...frozen, parent, task:spec.selection.taskId, family:spec.selection.family, freshOnly:false,
    installation:spec.installation.digest, head:spec.head, model:spec.model.id, after:spec.after, roster:spec.roster,
    seconds:spec.config.maxDurationSec, tools:spec.declarations.map(t=>t.name), totalMicros:spec.totalMicros, sent:0 };
}

export async function authorizeStatusPair(parent: string, id: string, lab?: BlackLab, comparison:Comparison='status') {
  const { dir, spec, cases } = await prepare(parent,lab,comparison);
  verifyPolicy(dir,id,spec);
  bindSelection(dir,id,spec,spec.selection);
  return cases.map(c => ({ ...c, id }));
}
export type PairCase = Awaited<ReturnType<typeof authorizeStatusPair>>[number];
