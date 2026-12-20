import { lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { digest } from '../runtime/policy.js';
import { freeze, policySpec, profile } from '../provider/plan.js';
import { bindSelection, freezePolicy, priorSelection, verifyPolicy } from '../provider/freeze.js';
import { localJudge } from '../provider/judge.js';
import { commandStatus, revokeCommand } from '../provider/command.js';
import { generate, generator, sha } from './cases.js';
import { expected, judgeVersion } from './oracle.js';
import { recipe, schedule, type Recipe, type Slot } from './recipe.js';

export const experimentRoot=fileURLToPath(new URL('../../../data/experiments',import.meta.url));
const opts={mode:0o400,flag:'wx'};
const grant=({expires,minIntervalMs}:Recipe)=>({mode:'task' as const,expires,...(minIntervalMs && {minIntervalMs})});

function directory(path:string) {
  const st=lstatSync(path);
  if(!st.isDirectory() || st.uid!==process.getuid?.() || (st.mode&0o077) || realpathSync(path)!==resolve(path))
    throw new Error('Unsafe experiment directory');
}
function folder(root:string,id:string) {
  directory(root);
  if(!/^[0-9a-f]{64}$/.test(id)) throw new Error('Invalid experiment id');
  return join(root,'suite-'+id);
}
async function policies(input:Recipe,network:boolean,probe:boolean) {
  const {recipe:r,arms}=recipe(input);
  const selected=Math.max(0,arms.findIndex(a=>a.team?.options.inheritWork));
  const specs=await Promise.all(arms.map(({limits,team},i)=>
    policySpec(r.route,r.capMicros,probe && selected===i,false,false,[],r.maxSubmissions,team,grant(r),limits)));
  const first=specs[0]!;
  if (specs.some(s=>s.revision.code!==first.revision.code || s.recipient!==first.recipient ||
    !isDeepStrictEqual(s.isolation,first.isolation)|| !isDeepStrictEqual(s.price,first.price)))
    throw new Error('Comparison drift');
  return {kind:'synthetic-records',generator,judgeVersion,recipe:r,network,
    split:network?'reserve' as const:'development' as const,policies:specs,concurrency:1,technicalRetries:0,
    primary:'independent signed completion per scheduled input; incomplete pairs reported separately',
    order:r.change?.option==='solvers'?'serial before parallel':'alternating by seed and input',
    stop:'one approval per slot; stop on missing receipt chain, unknown charges, failed cleanup or infrastructure fault',
    externalSubmission:false,independentFamilies:0};
}
type Plan=Awaited<ReturnType<typeof policies>>;

async function member(root:string,id:string,spec:Plan,slot:Slot,create:boolean) {
  const {recipe:r,network}=spec;
  const {template,repeat,arm,ordinal,pair,team}=slot;
  const {manifest,input}=generate(template,spec.split,r.seed,repeat);
  const answer=expected(template,input);
  const dir=folder(root,id);
  const location=join(dir,String(pair));
  if(create){
    mkdirSync(location,{mode:0o700});
    mkdirSync(join(location,'private'),{mode:0o700});
    writeFileSync(join(location,'task.json'),JSON.stringify(manifest),opts);
    writeFileSync(join(location,manifest.asset),input,opts);
    writeFileSync(join(location,'private','expected.sha256'),answer,opts);
  }
  directory(location);
  directory(join(location,'private'));
  const plan=profile(r.route,{capMicros:r.capMicros,directory:String(pair),root:dir,policyId:id,
      maxSubmissions:r.maxSubmissions,...(team && {team}),egress:grant(r)},false,
    {...slot.limits,ordinal,network,template,repeat,arm});
  const material=plan.material;
  if(!material || material.hash!==manifest.sha256 || material.provenance.manifest!==sha(JSON.stringify(manifest)))
    throw new Error('Changed synthetic material');
  localJudge(r.route,material.directory,answer);
  const preview=await freeze(plan);
  const policy=spec.policies[arm==='A'?0:1]!;
  if (preview.installation!==policy.installation.digest || !isDeepStrictEqual(preview.revision,policy.revision) ||
      !isDeepStrictEqual(preview.team?.environment,policy.team?.environment) ||
      preview.recipient!==policy.recipient || !isDeepStrictEqual(plan.config,policy.config) ||
      !isDeepStrictEqual(preview.tools,policy.declarations.map(t=>t.name)) || preview.workspaceNetwork ||
      preview.externalSubmission || preview.retries || !preview.simulatedJudge)
    throw new Error('Frozen policy drift');
  const row={ordinal,pair,arm,template,repeat,approval:preview.approval,input:manifest.sha256,
    firstInputCeiling:preview.firstInputCeiling,reserve:preview.reserve,task:digest(plan.task),payload:preview.payload};
  return {plan,preview,row,expected:answer};
}
type Row=Awaited<ReturnType<typeof member>>['row'];
function selection(id:string,rows:Row[]) {
  return {source:'synthetic',taskId:id,taskHash:digest(rows),family:digest(rows.map(x=>x.template))};
}

// Lock both task-independent policies before any inputs are materialized.
// Only a fully committed roster is eligible to start. A freeze sends nothing.
export async function freezeExperiment(root:string,input:Recipe,network=false) {
  root=resolve(root);
  if(!lstatSync(root,{throwIfNoEntry:false})){
    const parent=resolve(root,'..');
    if(!lstatSync(parent,{throwIfNoEntry:false})) mkdirSync(parent,{recursive:true,mode:0o700});
    if (realpathSync(parent)!==parent) throw new Error('Unsafe parent');
    mkdirSync(root,{mode:0o700});
  }
  directory(root);
  const spec=await policies(input,network,network);
  const {id}=freezePolicy(root,spec);
  const dir=folder(root,id);
  mkdirSync(dir,{mode:0o700});
  const rows:Row[]=[];
  for (const slot of schedule(spec.recipe)) {
    const item=await member(root,id,spec,slot,rows.at(-1)?.pair!==slot.pair);
    rows.push(item.row);
  }
  writeFileSync(join(dir,'roster.json'),JSON.stringify(rows),opts);
  bindSelection(root,id,spec,selection(id,rows));
  return previewExperiment(root,id,false);
}

export function readExperiment(root:string,id:string) {
  const dir=folder(root,id);
  directory(dir);
  const record=priorSelection(root,id);
  const spec=record.spec as Plan;
  if(spec.kind!=='synthetic-records' || typeof spec.network!=='boolean' ||
    spec.split!==(spec.network?'reserve':'development')) throw new Error('Not an experiment');
  const file=join(dir,'roster.json');
  const st=lstatSync(file);
  if (!st.isFile() || st.nlink!==1 || st.uid!==process.getuid?.() || (st.mode&0o077)) throw new Error('Unsafe roster');
  const rows=JSON.parse(readFileSync(file,'utf8')) as Row[];
  if(!Array.isArray(rows) || !isDeepStrictEqual(selection(id,rows),record.selection) ||
     !Array.isArray(spec.recipe.templates) || !Number.isSafeInteger(spec.recipe.repeats) ||
     rows.length!==spec.recipe.templates.length * spec.recipe.repeats * (spec.recipe.change ? 2 : 1) || new Set(rows.map(r=>r.approval)).size!==rows.length)
    throw new Error('Roster mismatch');
  return {spec,rows};
}

export async function previewExperiment(root:string,id:string,verify=true) {
  const {spec,rows}=readExperiment(root,id);
  if(verify) {
    verifyPolicy(root,id,await policies(spec.recipe,spec.network,false));
    for(const slot of schedule(spec.recipe)){
      const current=await member(root,id,spec,slot,false);
      if(!isDeepStrictEqual(current.row,rows[slot.ordinal])) throw new Error('Changed member');
    }
  }
  const {policies:plans,...summary}=spec;
  const first=plans[0]!;
  return {id,...summary,model:first.model.id,compaction:first.compaction,currency:first.currency,recipient:first.recipient,
    revision:first.revision,isolation:first.isolation,price:first.price,localTrace:first.localTrace,
    arms:plans.map((p,i)=>({arm:i?'B':'A',installation:p.installation.digest,tools:p.declarations.map(t=>t.name),
      purposes:p.purposes,egress:p.egress,reminders:p.reminders,team:p.team,limits:p.experiment,stop:p.stop,
      memoryAgent:p.config.memoryAgent,intentView:p.config.intentView,maxOutputTokens:p.maxOutputTokens})),
    rows,sent:0};
}
export function memberStatus(root:string,row:Row,network:boolean) {
  if (!lstatSync(join(root,'check-'+row.approval),{throwIfNoEntry:false})) return;
  const result=commandStatus(root,row.approval);
  if (result.command.network!==network) throw new Error('Transport mismatch');
  return result;
}
export function stopped(root:string,id:string) {
  return !!lstatSync(join(folder(root,id),'stopped'),{throwIfNoEntry:false});
}
export function stopExperiment(root:string,id:string) {
  const {rows}=readExperiment(root,id);
  // Persist the stop before examining the live slots. A process racing
  // enrollment must check this marker again after its trial is registered.
  try {
    writeFileSync(join(folder(root,id),'stopped'),JSON.stringify({at:Date.now(),actor:'local:'+process.getuid?.(),id}),opts);
  } catch(error){if((error as NodeJS.ErrnoException).code!=='EEXIST')throw error;}
  const unresolved:string[]=[];
  for(const {approval} of rows)if(lstatSync(join(root,'check-'+approval),{throwIfNoEntry:false})) {
    try {revokeCommand(root,approval);} catch {unresolved.push(approval);}
  }
  return {id,stopped:true,unresolved};
}
export function validResult(s:ReturnType<typeof commandStatus>) {
  return s.eligible && !s.intervened && (s.outcome==='unsolved' || s.outcome==='solved' && s.accepted && s.independent);
}

export function clearToContinue(s:ReturnType<typeof commandStatus>) {
  // A metered auxiliary failure can leave the current result valid, but
  // the suite must stop before another slot can send.
  return validResult(s) && !s.responseFault && !!s.measured?.complete && s.cleanup==='released' && !s.compute?.active &&
    !s.pending && !s.heldMicros && s.requests>0 && !!s.quality && s.quality!=='unknown' && !s.quality.outstandingResources;
}
export async function authorizeExperiment(root:string,id:string,approval:string,network:boolean) {
  const {spec,rows}=readExperiment(root,id);
  const row=rows.find(x=>x.approval===approval);
  if(!row || network!==spec.network)throw new Error('Approval or transport mismatch');
  const prior=memberStatus(root,row,network);
  if(prior)return {replay:true as const,prior};
  if(stopped(root,id))throw new Error('Stopped experiment');
  for(const other of rows){
    if(other===row)break;
    const state=memberStatus(root,other,network);
    if(!state || !clearToContinue(state))throw new Error('Prior slot incomplete');
  }
  verifyPolicy(root,id,await policies(spec.recipe,network,false));
  const slot=[...schedule(spec.recipe)][row.ordinal]!;
  const item=await member(root,id,spec,slot,false);
  if(!isDeepStrictEqual(item.row,row)) throw new Error('Slot changed');
  if(Date.now()>=spec.recipe.expires)throw new Error('Expired experiment');
  return {...item,id,route:spec.recipe.route,network,expires:spec.recipe.expires,
    totalMicros:spec.recipe.totalMicros,replay:false as const};
}
export type AuthorizedSlot=Extract<Awaited<ReturnType<typeof authorizeExperiment>>,{replay:false}>;
