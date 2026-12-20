import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { registerFamily } from '../batch/families.js';
import { digest } from '../runtime/policy.js';
import { workLimits } from '../runtime/work-policy.js';
import { bindSelection, freezePolicy, verifyPolicy } from './freeze.js';
import { localJudge } from './judge.js';
import { freeze, policySpec, profile } from './plan.js';
import { exposed, publicRoot } from './trio.js';
import { candidates, criteria, official, type Source } from './blackbox-source.js';

export const blackCap=1_000_000;
export const blackDir=(root=publicRoot)=>join(root,'sol-blackbox');
export type BlackLab={root:string; source:Source; control?:true};
export async function blackPolicy(lab?:BlackLab,test=false) {
  const root=lab?.root??publicRoot;
  if(realpathSync(root)!==resolve(root) || (lab && (resolve(root)===publicRoot || !lab.source || lab.source===official)))
    throw new Error('Invalid lab');
  const dir=blackDir(root);
  if(!test) {
    const stat=lstatSync(dir);
    if(!stat.isDirectory()||stat.uid!==process.getuid?.()||(stat.mode&0o077))throw new Error('Unsafe experiment root');
  }
  const ledger=join(root,'practice.sqlite');
  const st=lstatSync(ledger,{bigint:true});
  if(!st.isFile()||st.nlink!==1n||Number(st.uid)!==process.getuid?.()||(st.mode&0o077n))throw new Error('Unsafe ledger');
  const p=await policySpec('sol',blackCap,test&&!lab,false,'blackbox');
  if(p.model.id!=='gpt-6.2-sol'||p.model.api!=='openai-responses'||p.baseUrl!=='https://api.s0uthw1n6.top/v1'||
     p.model.contextWindow!==128000||p.maxOutputTokens!==16384||p.config.maxDurationSec!==900||p.config.maxCostUsd!==1||
     !p.config.intentView||!p.config.memoryAgent||p.config.maxRounds||p.config.maxTokens||p.config.organize||p.config.semantic||
     p.workspaceNetwork||p.externalSubmission||p.technicalRetries||p.config.allowCompaction||p.config.completionReview)
    throw new Error('Unexpected model configuration');
  const git=(...args:string[])=>execFileSync('git',['-C',dirname(publicRoot),...args],{encoding:'utf8',maxBuffer:16<<20});
  const spec={...p,mock:!!lab,dbIdentity:[st.dev,st.ino,st.birthtimeNs].join('/'),head:git('rev-parse','HEAD').trim(),
    diff:digest(git('diff','--no-ext-diff','HEAD','--','src','scripts','package.json','package-lock.json')),
    work:workLimits,workIndex:true,selection:criteria,repetitions:1,concurrency:1,after:lab?.control?null:4,
    retention:'judge deadline',metric:'one signed exact decision, direct history removed, recovery, work versions and recall'};
  return {spec,root,dir,ledger};
}
export async function freezeBlack(lab?:BlackLab){
  const {spec,dir}=await blackPolicy(lab,true);
  mkdirSync(dir,{mode:0o700});
  return {...freezePolicy(dir,spec),head:spec.head,installation:spec.installation.digest,model:spec.model.id,
    after:spec.after,limit:spec.capMicros,selection:criteria,tools:spec.declarations.map(t=>t.name),isolation:spec.isolation.policy,sent:0};
}
async function verify(id:string,lab?:BlackLab){
  const p=await blackPolicy(lab);
  verifyPolicy(p.dir,id,p.spec);
  return p;
}
export async function catalogBlack(id:string,lab?:BlackLab){
  const {ledger}=await verify(id,lab);
  using db=new DatabaseSync(ledger,{readOnly:true});
  const alias=db.prepare('SELECT family FROM batch_alias WHERE alias=?');
  return (await candidates(lab?.source??official)).flatMap(({meta})=>{
    const existing=alias.get(digest(['source',criteria.source,meta.id]));
    return existing&&exposed(db,String(existing.family))?[]:[meta];
  });
}
export async function selectBlack(id:string,task:string,lab?:BlackLab){
  const {dir}=await verify(id,lab);
  const matches=await candidates(lab?.source??official,task);
  if(matches.length!==1)throw new Error('Ineligible selection');
  const {meta,expected,download}=matches[0]!;
  const raw=await download();
  if(raw.subarray(0,64).toString().startsWith('version https://git-lfs.github.com')) throw new Error('LFS pointer');
  const sha256=createHash('sha256').update(raw).digest('hex');
  const path=join(dir,'material'), opts={flag:'wx',mode:0o400};
  mkdirSync(path,{mode:0o700});
  mkdirSync(join(path,'private'),{mode:0o700});
  writeFileSync(join(path,'task.json'),JSON.stringify({source:criteria.source,id:meta.id,category:meta.category,
    prompt:meta.prompt,asset:meta.asset,origin:meta.revision,index:meta.path,sha256}),opts);
  writeFileSync(join(path,meta.asset),raw,opts);
  writeFileSync(join(path,'private','expected.sha256'),expected,opts);
  const {prompt:_prompt,...publicFields}=meta;
  writeFileSync(join(dir,'selected.json'),JSON.stringify({...publicFields,sha256,expected}),opts);
  const c=await authorizeBlack(id,lab);
  return {...publicFields,sha256,family:c.family,approval:c.preview.approval,reserve:c.preview.reserve,
    policy:id,after:c.after,installation:c.preview.installation};
}
export async function authorizeBlack(id:string,lab?:BlackLab){
  const {dir,root,spec,ledger}=await verify(id,lab);
  const choice=JSON.parse(readFileSync(join(dir,'selected.json'),'utf8'));
  const plan=profile('sol',{root:dir,directory:'material',capMicros:blackCap},'blackbox');
  const preview=await freeze(plan);
  if(plan.task.source!==criteria.source||plan.task.id!==choice.id||!plan.material||plan.material.hash!==choice.sha256||
      preview.installation!==spec.installation.digest||digest(plan.config)!==digest(spec.config)||
      digest(preview.price)!==digest(spec.price)||digest(preview.tools)!==digest(spec.declarations.map(t=>t.name))||
      preview.url!==spec.baseUrl+'/responses'||!preview.workIndex)throw new Error('Invalid frozen case');
  localJudge('sol',plan.material.directory,choice.expected);
  using db=new DatabaseSync(ledger,{timeout:5000});
  db.exec('BEGIN IMMEDIATE');
  const family=registerFamily(db,plan.task,null,plan.material.raw).id;
  if(exposed(db,family))throw new Error('Prior exposure');
  bindSelection(dir,id,spec,{source:criteria.source,taskId:plan.task.id,family,taskHash:digest([choice,preview.approval])});
  db.exec('COMMIT');
  return {id,root,plan,preview,family,expected:String(choice.expected),seed:undefined,kind:'blackbox' as const,
    after:spec.after,mock:spec.mock,blackBox:true as const};
}
export type BlackCase=Awaited<ReturnType<typeof authorizeBlack>>;
