import { lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isDeepStrictEqual } from 'node:util';
import { registerFamily } from '../batch/families.js';
import { readPlainObject } from '../material.js';
import { fileTools, workLimits } from '../runtime/work-policy.js';
import { digest, integer } from '../runtime/policy.js';
import { benchmarkTask, benchCategories, dataset, eligibility } from '../provider/trio-source.js';
import { contestSnapshot,contestTask,contests } from '../provider/contest-source.js';
import { intercode,intercodeTask } from '../provider/intercode-source.js';
import { exposed, publicRoot } from '../provider/trio.js';
import { bindSelection, freezePolicy, priorSelection, readPolicy, verifyPolicy } from '../provider/freeze.js';
import { freeze, policySpec, profile, localFlash, type ProviderTeam } from '../provider/plan.js';
import { localJudge } from '../provider/judge.js';
import { commandStatus, revokeCommand } from '../provider/command.js';
import { clearToContinue, validResult } from './plan.js';
import { sha } from './cases.js';
import { sessionStats } from './measure.js';

// Each contrast belongs to one distinct task. A single observation and an A/B pair
// have different denominators. No policy here can authorize an open-ended batch.
type Setting = 'baseline' | 'management' | 'collaboration';
export type BenchRecipe = {
  route: 'sol' | 'raccoon'; settings: Setting[]; paired: boolean; capMicros: number; totalMicros: number;
  expires: number; minIntervalMs?: number; maxSubmissions: number; reviewSec?: number; allowCompaction?: boolean;
  privateWork?: boolean; showAdvice?: boolean; showTime?: boolean; windowCut?: boolean; pageFirst?: boolean; summarySpace?: boolean; contestRevision?:string;
  dataset?: typeof intercode.dataset | typeof contests.dataset;
};

export function benchRecipe(input: BenchRecipe) {
  const fields=readPlainObject(input, ['route','settings','paired','capMicros','totalMicros','expires','maxSubmissions',
    ...['reviewSec','allowCompaction','windowCut','pageFirst','summarySpace','dataset','minIntervalMs','showTime','showAdvice','contestRevision','privateWork'].filter(k=>Object.hasOwn(input,k))]);
  if (!['sol','raccoon'].includes(input.route) || typeof input.paired !== 'boolean' || !Array.isArray(input.settings) ||
      !input.settings.length || (input.route==='sol' && input.settings.length > 2) ||
      [...input.settings].some(s => !['baseline','management','collaboration'].includes(s) || input.paired && s === 'baseline') ||
      input.settings.includes('collaboration') && (input.route!=='raccoon' || !input.paired ||
        input.settings.some(s=>s!=='collaboration')))
    throw new Error('Invalid public comparison');
  const capMicros = integer(input.capMicros, 1);
  const count = input.settings.length * (input.paired ? 2 : 1);
  if (integer(input.totalMicros, 1) !== count * capMicros) throw new Error('Inconsistent total cap');
  const r: BenchRecipe = {route:input.route, settings:[...input.settings], paired:input.paired, capMicros,
    totalMicros:input.totalMicros, expires:integer(input.expires,1), maxSubmissions:integer(input.maxSubmissions,1)};
  if (fields.has('minIntervalMs')) r.minIntervalMs=integer(input.minIntervalMs,1);
  if (fields.has('dataset')) {
    if((input.dataset!==intercode.dataset && input.dataset!==contests.dataset) || input.route!=='raccoon') throw new Error('Invalid benchmark dataset');
    r.dataset=input.dataset;
  }
  if (fields.has('contestRevision')) {
    if (r.dataset!==contests.dataset || typeof input.contestRevision!=='string')
      throw new Error('Invalid contest revision');
    const {revision}=contestSnapshot(input.contestRevision);
    if(revision!==contests.revision)r.contestRevision=revision;
  }
  if (fields.has('allowCompaction')) {
    if (typeof input.allowCompaction !== 'boolean') throw new Error('Invalid compression grant');
    r.allowCompaction=input.allowCompaction;
  }
  if (fields.has('windowCut')) {
    if (typeof input.windowCut !== 'boolean' || input.windowCut && (r.route!=='raccoon' || !r.allowCompaction))
      throw new Error('windowCut requires local Flash and authorized compression');
    if (input.windowCut) r.windowCut=true;
  }
  if (fields.has('pageFirst')) {
    if (typeof input.pageFirst !== 'boolean' || input.pageFirst && (!r.windowCut || !r.paired || r.dataset!==contests.dataset))
      throw new Error('pageFirst requires paired Flash contest trials with windowCut');
    if (input.pageFirst) r.pageFirst=true;
  }
  if (fields.has('summarySpace')) {
    if (typeof input.summarySpace !== 'boolean' || input.summarySpace && !r.windowCut)
      throw new Error('summarySpace requires windowCut');
    if (input.summarySpace) r.summarySpace=true;
  }
  if(fields.has('showAdvice')){
    if(typeof input.showAdvice!=='boolean' || input.showAdvice && !r.settings.includes('collaboration'))
      throw new Error('showAdvice requires paired Flash collaboration');
    if(input.showAdvice)r.showAdvice=true;
  }
  if (fields.has('privateWork')) {
    if (typeof input.privateWork!=='boolean' || input.privateWork && (r.dataset!==contests.dataset ||
        r.route!=='raccoon' || !r.paired || !r.settings.every(s=>s==='collaboration')))
      throw new Error('privateWork requires paired Flash contest collaboration');
    if (input.privateWork) r.privateWork=true;
  }
  if(fields.has('showTime')){
    if(typeof input.showTime!=='boolean' || input.showTime && input.route!=='raccoon')
      throw new Error('Countdown requires a local Flash benchmark');
    if(input.showTime)r.showTime=true;
  }
  if(fields.has('reviewSec')){
    if(!r.settings.some(s=>s!=='baseline'))throw new Error('Review interval requires management');
    r.reviewSec=integer(fields.get('reviewSec'),1);
    integer(r.reviewSec*1000);
  }
  return r;
}

function schedule(r: BenchRecipe) {
  return r.settings.flatMap((setting, pair) => {
    const arms = r.paired ? ['baseline',setting] as Setting[] : [setting];
    if (pair % 2) arms.reverse();
    return arms.map(setting => ({pair,setting,arm:!r.paired ? 'single' : setting === 'baseline' ? 'A' : 'B'}));
  }).map((slot,ordinal)=>({...slot,ordinal}));
}

// The real path cannot accept a different database or local challenge directory.
// Integration fixtures are confined to an isolated ledger and a fake transport.
function paths(lab?: string) {
  const root = lab === undefined ? publicRoot : resolve(lab);
  // A clean checkout may not have the private data directory yet.
  if ((lab !== undefined && root === publicRoot) || realpathSync(root) !== root) throw new Error('Invalid benchmark root');
  const file = join(root, 'practice.sqlite');
  const stat = lstatSync(file, {bigint:true});
  if (!stat.isFile() || stat.nlink !== 1n || Number(stat.uid) !== process.getuid?.() || stat.mode & 0o077n)
    throw new Error('Unsafe practice ledger');
  return {root, file, network:lab === undefined, fixture:lab === undefined ? undefined : join(root,'fixtures'),
    ledger:[stat.dev,stat.ino,stat.birthtimeNs].join('/')};
}
type Paths = ReturnType<typeof paths>;
const opts = {mode:0o400,flag:'wx'};
const grant = (r:BenchRecipe) => ({mode:'task' as const,expires:r.expires,...(r.minIntervalMs && {minIntervalMs:r.minIntervalMs})});
function catalog(r:BenchRecipe) {
  if(r.dataset===intercode.dataset) return {kind:'intercode-static',selection:intercode,load:intercodeTask};
  if(r.dataset===contests.dataset) return {kind:'contest-static',selection:contestSnapshot(r.contestRevision),
    load:(id:string,fixture?:string)=>contestTask(id,fixture,r.contestRevision)};
  if(r.dataset!==undefined) throw new Error('Unknown benchmark source');
  return {kind:'nyu-static',selection:{...eligibility,categories:benchCategories},load:benchmarkTask};
}
function source(recipe:BenchRecipe) {
  const {dataset,revision}=catalog(recipe).selection;
  return {dataset,revision};
}
const limits = (r:BenchRecipe) => ({dataset:r.dataset??dataset,maxDurationSec:900,cleanRoomRetries:0,totalMicros:r.totalMicros,
  ...(r.allowCompaction && {allowCompaction:true}),...(r.windowCut && {windowCut:true}),
  ...(r.pageFirst && {pageFirst:true,paired:true as const}),
  ...(r.privateWork && {privateWork:true as const}),...(r.summarySpace && {summarySpace:true}),...(r.showTime && {showTime:true as const})} as const);
function team(setting: Setting, r:BenchRecipe): ProviderTeam | undefined {
  if (setting === 'baseline') return;
  const full=setting==='collaboration';
  return {options:{management:true,pages:full,planning:full,
    independent:full,solvers:1,requests:1,handoffSec:full?180:60,reviewSec:r.reviewSec??300,
    reviewMicros:r.capMicros,storageBytes:2000000,
    ...(full && {shareFacts:true,showResumption:true,maxBranches:3,...(r.privateWork && {privateWork:true}),...(r.showAdvice && {showAdvice:true})})},
    cleanRoomRetries:0};
}
function directory(path:string) {
  const s=lstatSync(path);
  if (!s.isDirectory() || s.uid!==process.getuid?.() || s.mode & 0o077 || realpathSync(path)!==path)
    throw new Error('Untrusted benchmark directory');
}

// The shared practice root may be readable (0755). Only its owner may replace a suite.
// The suite itself contains the stop fence, protected material and roster, all owner-only.
export function benchStopped(root:string,id:string) {
  const base=lstatSync(root);
  if(!/^[a-f0-9]{64}$/.test(id) || !base.isDirectory() || base.uid!==process.getuid?.() ||
      base.mode & 0o022 || realpathSync(root)!==root)throw new Error('Unsafe practice root');
  const path=join(root,'suite-'+id);
  directory(path);
  return !!lstatSync(join(path,'stopped'),{throwIfNoEntry:false});
}

async function policy(input:BenchRecipe, local:Paths, probe:boolean) {
  const recipe=benchRecipe(input);
  const settings=[...new Set(schedule(recipe).map(s=>s.setting))];
  const policies=await Promise.all(settings.map(async (setting,i)=>({setting,
    spec:await policySpec(recipe.route,recipe.capMicros,probe && local.network && !i,false,false,[],
      recipe.maxSubmissions,team(setting,recipe),grant(recipe),limits(recipe))})));
  const first=policies[0]!.spec;
  for(const {setting,spec} of policies) {
    // Private work is paired. Neither participant may inherit files or
    // authorize an advisor to operate on a Solver's workspace.
    if (!isDeepStrictEqual(spec.privateWork,recipe.privateWork?workLimits:undefined) ||
        spec.workIndex!==recipe.privateWork || recipe.privateWork && (
          !fileTools.every(name=>spec.declarations.some(d=>d.name===name)) ||
          spec.declarations.some(d=>d.name==='published_files') ||
          spec.team?.roles.some(role=>role.tools.some(name=>name==='published_files' ||
            role.purpose!=='main' && (name==='run_command' || fileTools.some(tool=>tool===name))))))
      throw new Error('Incompatible private workspace policy');
    // Only the coordination tools may extend the original Solver's capabilities.
    if(setting==='collaboration' && (!spec.team || spec.team.options.inheritWork || spec.team.options.compute ||
        spec.team.options.privateWork!==recipe.privateWork || !isDeepStrictEqual(spec.team.work,spec.privateWork) ||
        !isDeepStrictEqual(spec.config,first.config) || !isDeepStrictEqual(spec.compaction,first.compaction) ||
        !isDeepStrictEqual(spec.declarations.slice(0,first.declarations.length),first.declarations)))
      throw new Error('Incompatible collaboration baseline');
    if (spec.workspaceNetwork || spec.externalSubmission || spec.technicalRetries || spec.model.id!==(recipe.route==='raccoon'?localFlash.id:'gpt-6.2-sol') ||
        spec.recipient!==first.recipient || spec.config.cleanRoomRetries!==first.config.cleanRoomRetries ||
        !isDeepStrictEqual(spec.revision,first.revision) || !isDeepStrictEqual(spec.isolation,first.isolation) ||
        !isDeepStrictEqual(spec.price,first.price)) throw new Error('Incompatible policies');
  }
  return {kind:catalog(recipe).kind, recipe, network:local.network, ledger:local.ledger, policies,
    selection:catalog(recipe).selection, concurrency:1, freshOnly:true,
    order:'one attempt per setting and task, alternating A/B then B/A',
    metric:'independent local exact-match acceptance per task and setting, no substitution',
    stop:'no retry, stop on incomplete accounting, infrastructure fault, revocation or expiry'};
}
type Plan=Awaited<ReturnType<typeof policy>>;

// The task-bound team also contains source identifiers. Project only the
// authorized options and tool names in both preflight views.
function collaborationView(setting:Setting, team:Plan['policies'][number]['spec']['team']) {
  if(setting!=='collaboration')return {};
  if(!team)throw new Error('Missing collaboration policy');
  return {team:{options:team.options,workspace:team.workspace,
    roles:team.roles.map(({purpose,role,tools})=>({purpose,role,tools}))}};
}

export async function freezeBench(input:BenchRecipe,lab?:string) {
  const local=paths(lab);
  const p=await policy(input,local,true);
  const {id,at}=freezePolicy(local.root,p);
  return {id,at,recipe:p.recipe,selection:p.selection,network:p.network,order:p.order,metric:p.metric,stop:p.stop,
    arms:p.policies.map(({setting,spec})=>({setting,compaction:spec.compaction,model:spec.model.id,recipient:spec.recipient,
      revision:spec.revision,price:spec.price,tools:spec.declarations.map(t=>t.name),installation:spec.installation.digest,
      isolation:spec.isolation.policy,purposes:spec.purposes,maxDurationSec:spec.config.maxDurationSec,
      ...(p.recipe.settings.includes('collaboration') && {memoryAgent:spec.config.memoryAgent,intentView:spec.config.intentView}),
      ...(spec.privateWork && {privateWork:spec.privateWork,workIndex:spec.workIndex}),
      ...collaborationView(setting,spec.team),
      ...(spec.team?.options.management && {reviewSec:spec.team.options.reviewSec}),
      cleanRoomRetries:spec.config.cleanRoomRetries,reminders:spec.reminders,workspaceNetwork:spec.workspaceNetwork,
      externalSubmission:spec.externalSubmission,technicalRetries:spec.technicalRetries})),sent:0};
}

function readPlan(id:string,local:Paths) {
  const p=readPolicy(local.root,id) as Plan;
  if(p.kind!==catalog(p.recipe).kind || p.network!==local.network || p.ledger!==local.ledger)
    throw new Error('Wrong benchmark or ledger');
  // Reporting and cancellation must work on signed historical schedules,
  // including retired settings. Every fresh authorization rebuilds policy().
  if (!Array.isArray(p.recipe?.settings) || !p.recipe.settings.length || typeof p.recipe.paired !== 'boolean')
    throw new Error('Malformed benchmark schedule');
  return p;
}

// A conservative alias for sequels and old "nyuctf:year:event:category:name" records.
// An absent legacy match is not proof of independence outside this checkout.
function alias(name:string) {
  return name.toLowerCase().normalize('NFKC').replace(/[^a-z0-9]/g,'').replace(/\d+$/,'');
}
function series(id:string) {
  const s=alias(id.replace(/^\d{4}[qf]-[a-z]+-/i,''));
  if(!s)throw new Error('Unknown task series');
  return s;
}
function checkHistory(local:Paths,ids:string[],recipe:BenchRecipe) {
  const legacy=join(local.root,'claptheflag.db');
  if (!local.network && !lstatSync(legacy,{throwIfNoEntry:false})) return;
  if(!lstatSync(legacy).isFile()) throw new Error('Missing historical task metadata');
  using db=new DatabaseSync(legacy,{readOnly:true});
  if(recipe.dataset===contests.dataset){
    const seen=db.prepare('SELECT DISTINCT challenge_id AS id FROM challenge_jobs').all();
    const names=seen.flatMap(x=>[String(x.id),String(x.id).split(/[:/]/).at(-1)!]);
    const used=new Set(names.map(alias));
    // An imported folder or ID can differ from the original title. Keep
    // Unicode letters and numbers in titles, and leave them off the roster.
    const titleKey=(s:string)=>s.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu,'');
    const titles=new Set(names.map(titleKey).filter(Boolean));
    for(const id of ids){
      const {meta,title}=contestTask(id,local.fixture,recipe.contestRevision);
      if(used.has(alias(id)) || used.has(alias(meta.origin.split('/').at(-1)!)) || titles.has(titleKey(title)))
        throw new Error('Prior benchmark exposure');
    }
    return;
  }
  if(recipe.dataset===intercode.dataset){
    const old=db.prepare("SELECT DISTINCT challenge_id AS id FROM challenge_jobs j JOIN eval_runs r ON r.id=j.eval_run_id WHERE lower(r.source) IN ('intercode-ctf','intercode','picoctf')").all();
    const numbers=new Set(old.map(x=>String(x.id).match(/\d+$/)?.[0]));
    if(ids.some(id=>numbers.has(id.slice(3)) || numbers.has(intercodeTask(id,local.fixture).meta.origin)))
      throw new Error('Prior benchmark exposure');
    return;
  }
  const seen=db.prepare("SELECT DISTINCT challenge_id AS id FROM challenge_jobs j JOIN eval_runs r ON r.id=j.eval_run_id WHERE r.source='nyuctf'").all();
  const used=new Set(seen.map(x=>alias(String(x.id).split(':').at(-1)!)));
  if(ids.some(id=>used.has(series(id))))throw new Error('Prior benchmark exposure');
}

type Slot=ReturnType<typeof schedule>[number];
async function materialize(local:Paths,id:string,p:Plan,taskId:string,s:Slot,create:boolean) {
  const {dataset,revision}=source(p.recipe);
  const data=catalog(p.recipe).load(taskId,local.fixture);
  const {meta,raw,expected}=data;
  const {prompt,...publicMeta}=meta;
  const manifest={source:dataset,id:meta.id,origin:revision,index:meta.split,category:meta.category,
    family:dataset+'/'+('origin' in meta?meta.origin:series(meta.id)),prompt,asset:meta.asset,sha256:meta.sha256};
  const root=join(local.root,'suite-'+id);
  directory(root);
  const path=join(root,String(s.pair));
  if(create){
    mkdirSync(path,{mode:0o700});
    mkdirSync(join(path,'private'),{mode:0o700});
    writeFileSync(join(path,'task.json'),JSON.stringify(manifest),opts);
    if(meta.asset && raw)writeFileSync(join(path,meta.asset),raw,opts);
    writeFileSync(join(path,'private','expected.sha256'),expected,opts);
  }
  directory(path);
  directory(join(path,'private'));
  const r=p.recipe,option=team(s.setting,r);
  const plan=profile(r.route,{root,directory:String(s.pair),policyId:id,capMicros:r.capMicros,
    egress:grant(r),maxSubmissions:r.maxSubmissions,...(option && {team:option})},false,
    {...limits(r),ordinal:s.ordinal,network:p.network,template:meta.id,repeat:0,arm:s.arm});
  const m=plan.material;
  if(!m || m.hash!==meta.sha256 || m.provenance.manifest!==sha(JSON.stringify(manifest)))
    throw new Error('Changed benchmark material');
  localJudge(r.route,path,expected);
  const preview=await freeze(plan);
  const spec=p.policies.find(v=>v.setting===s.setting)!.spec;
  if(preview.installation!==spec.installation.digest || preview.recipient!==spec.recipient ||
      !isDeepStrictEqual(plan.config,spec.config) || !isDeepStrictEqual(preview.revision,spec.revision) ||
      !isDeepStrictEqual(preview.compaction,spec.compaction) ||
      !isDeepStrictEqual(preview.tools,spec.declarations.map(t=>t.name)) || !isDeepStrictEqual(preview.price,spec.price) ||
      !isDeepStrictEqual(preview.privateWork,spec.privateWork) || preview.workIndex!==spec.workIndex ||
      !isDeepStrictEqual(preview.team?.options,spec.team?.options) ||
      !isDeepStrictEqual(preview.team?.environment,spec.team?.environment) || preview.workspaceNetwork ||
      preview.externalSubmission || preview.retries || !preview.simulatedJudge)
    throw new Error('Frozen benchmark policy changed');
  const row={...s,...publicMeta,approval:preview.approval,reserve:preview.reserve,task:digest(plan.task)};
  return {row,plan,preview,expected,material:m};
}

type Row=Awaited<ReturnType<typeof materialize>>['row'] & {family:string};
const selection=(id:string,rows:Row[],r:BenchRecipe)=>({source:r.dataset??dataset,taskId:id,taskHash:digest(rows),family:digest(rows.map(t=>t.family))});

export async function selectBench(id:string,ids:string[],lab?:string) {
  const local=paths(lab),p=readPlan(id,local);
  verifyPolicy(local.root,id,await policy(p.recipe,local,false));
  if (!Array.isArray(ids) || ids.length!==p.recipe.settings.length || !ids.every(t=>typeof t==='string') ||
      new Set(p.recipe.dataset?ids:ids.map(series)).size!==ids.length) throw new Error('Expected distinct benchmark tasks');
  checkHistory(local,ids,p.recipe);
  const dir=join(local.root,'suite-'+id);
  mkdirSync(dir,{mode:0o700});
  const items: Awaited<ReturnType<typeof materialize>>[]=[];
  for (const slot of schedule(p.recipe)) {
    items.push(await materialize(local,id,p,ids[slot.pair]!,slot,items.at(-1)?.row.pair!==slot.pair));
  }
  using db=new DatabaseSync(local.file,{timeout:5000});
  db.exec('BEGIN IMMEDIATE');
  const rows:Row[]=items.map(({row,material})=>{
    const {id:family}=registerFamily(db,material.task,material.provenance.family,material.raw);
    if(exposed(db,family))throw new Error('Task family is not fresh');
    return {...row,family};
  });
  if(new Set(rows.map(r=>r.family)).size!==ids.length || new Set(rows.map(r=>r.approval)).size!==rows.length)
    throw new Error('Related tasks or duplicate approvals');
  db.exec('COMMIT');
  writeFileSync(join(dir,'roster.json'),JSON.stringify(rows),opts);
  bindSelection(local.root,id,p,selection(id,rows,p.recipe));
  return {id,recipe:p.recipe,...source(p.recipe),rows,sent:0};
}

function roster(local:Paths,id:string) {
  const p=readPlan(id,local),dir=join(local.root,'suite-'+id);
  directory(dir);
  const file=join(dir,'roster.json'),s=lstatSync(file);
  if (!s.isFile() || s.nlink!==1 || s.uid!==process.getuid?.() || s.mode & 0o077)
    throw new Error('Untrusted benchmark roster');
  const rows=JSON.parse(readFileSync(file,'utf8')) as Row[];
  if(!Array.isArray(rows) || rows.length!==schedule(p.recipe).length ||
      !isDeepStrictEqual(priorSelection(local.root,id).selection,selection(id,rows,p.recipe)))
    throw new Error('Invalid benchmark roster');
  return {p,rows};
}
function state(local:Paths,id:string,row:Row) {
  if(!lstatSync(join(local.root,'check-'+row.approval),{throwIfNoEntry:false})) return;
  const s=commandStatus(local.root,row.approval);
  if(s.command.network!==local.network || s.command.policy!==id)throw new Error('Different approval');
  return s;
}

export async function previewBench(id:string,lab?:string) {
  const local=paths(lab),{p,rows}=roster(local,id);
  verifyPolicy(local.root,id,await policy(p.recipe,local,false));
  const slots=schedule(p.recipe);
  const trials=[];
  for (const [i,row] of rows.entries()) {
    const item=await materialize(local,id,p,row.id,slots[i]!,false);
    if(!isDeepStrictEqual({...item.row,family:row.family},row))throw new Error('Changed trial');
    if(!('policyId' in item.preview) || item.preview.policyId!==id)throw new Error('Expected a bound public task');
    const {model,recipient,tools,revision:build,installation,price,seconds,workspaceNetwork,externalSubmission,
      maxOutputTokens,retries,memoryAgent,intentView,cleanRoomRetries}=item.preview;
    const options=item.preview.team?.options;
    trials.push({...row,compaction:item.preview.compaction,model,recipient,tools,build,installation,price,seconds,workspaceNetwork,externalSubmission,
      ...(item.preview.privateWork && {privateWork:item.preview.privateWork,workIndex:item.preview.workIndex}),
      ...collaborationView(row.setting,item.preview.team),
      ...(p.recipe.showTime && {showTime:true}),
      ...(options?.management && {reviewSec:options.reviewSec}),
      maxOutputTokens,retries,memoryAgent,intentView,cleanRoomRetries});
  }
  return {id,recipe:p.recipe,...source(p.recipe),network:p.network,trials,sent:0};
}

// An unconfirmed permit can still be released. Only confirmed exposure in
// another plan permanently blocks this slot. Dispatch rechecks atomically.
function familyConflict(local:Paths,id:string,row:Row) {
  using db=new DatabaseSync(local.file,{readOnly:true});
  const other=db.prepare(`SELECT state FROM rt_family WHERE family=? AND state<>'unsent' AND plan<>?
    ORDER BY (state='exposed') DESC LIMIT 1`).get(row.family,id);
  return other && (other.state==='exposed'?'exposed':'unknown');
}

export async function authorizeBench(id:string,approval:string,lab?:string) {
  const local=paths(lab),{p,rows}=roster(local,id);
  const ordinal=rows.findIndex(t=>t.approval===approval);
  const row=rows[ordinal];
  if(!row)throw new Error('Unknown benchmark approval');
  const prior=state(local,id,row);
  if(prior)return {replay:true as const,prior};
  if(benchStopped(local.root,id) || Date.now()>=p.recipe.expires)throw new Error('Inactive benchmark');
  for(const previous of rows.slice(0,ordinal)) {
    const s=state(local,id,previous);
    if(!s || !clearToContinue(s))throw new Error('Prior trial incomplete');
  }
  verifyPolicy(local.root,id,await policy(p.recipe,local,false));
  checkHistory(local,[row.id],p.recipe);
  const slot=schedule(p.recipe)[ordinal]!;
  const item=await materialize(local,id,p,row.id,slot,false);
  if(!isDeepStrictEqual({...item.row,family:row.family},row))throw new Error('Changed trial');
  if(familyConflict(local,id,row))throw new Error('Family claimed by another plan');
  return {id,plan:item.plan,preview:item.preview,expected:item.expected,row,route:p.recipe.route,
    familyId:row.family,network:local.network,expires:p.recipe.expires,totalMicros:p.recipe.totalMicros,replay:false as const};
}
export type BenchSlot=Extract<Awaited<ReturnType<typeof authorizeBench>>,{replay:false}>;

export function stopBench(id:string,lab?:string) {
  const local=paths(lab),{rows}=roster(local,id);
  try {
    writeFileSync(join(local.root,'suite-'+id,'stopped'),JSON.stringify({id,at:Date.now()}),opts);
  } catch (e) { if ((e as NodeJS.ErrnoException).code!=='EEXIST') throw e; }
  const unresolved=[];
  for(const row of rows) {
    try {if(state(local,id,row))revokeCommand(local.root,row.approval);}
    catch {unresolved.push(row.approval);}
  }
  return {id,stopped:true,unresolved};
}

// Independent tasks, one predeclared attempt per arm. Unknown outcomes may
// vary only in this diagnostic, never in the original score or denominator.
function pairedSummary(pairs:{result:string}[],trials:{arm:string;valid?:boolean;completed?:boolean}[]) {
  const count=(result:string)=>pairs.filter(p=>p.result===result).length;
  const missingPairs=count('missing'),completePairs=pairs.length-missingPairs;
  const gains=count('gain'),regressions=count('regression');
  const a=trials.filter(t=>t.arm==='A'),b=trials.filter(t=>t.arm==='B');
  const observed=b.filter(t=>t.completed).length-a.filter(t=>t.completed).length;
  return {completePairs,missingPairs,gains,regressions,both:count('both'),neither:count('neither'),
    pairedDelta:completePairs?gains-regressions:null,
    missingBounds:{minDelta:observed-a.filter(t=>!t.valid).length,maxDelta:observed+b.filter(t=>!t.valid).length}};
}

// Expose only the health and spending fields while another arm can still run.
export function benchReport(id:string,lab?:string) {
  const local=paths(lab),{p,rows}=roster(local,id);
  const states=rows.map(t=>state(local,id,t));
  const expired=Date.now()>=p.recipe.expires,revoked=benchStopped(local.root,id);
  const next=states.findIndex(s=>!s || !clearToContinue(s));
  const complete=next<0;
  const current=states[next];
  const unclaimed=!complete && !revoked && !expired && !current;
  const conflict=unclaimed?familyConflict(local,id,rows[next]!):undefined;
  const canStart=unclaimed && !conflict;
  // A verdict is durable before measurements and cleanup. A valid trial
  // can become eligible for continuation as soon as its resources are released.
  const reveal=complete || expired || revoked || conflict==='exposed' || current?.phase==='not_started' ||
    current?.phase==='finished' && current.cleanup==='released';
  const accepted=new Set<string>();
  const trials=rows.map((row,i)=>{
    const s=states[i], valid=!!s && validResult(s);
    if(valid && s?.accepted)accepted.add(row.id);
    return {...row,phase:s?.phase??'unclaimed',requests:s?.requests??0,knownMicros:s?.knownMicros??0,
      heldMicros:s?.heldMicros??0,pending:s?.pending??0,cleanup:s?.cleanup??null,
      accounted:!!s && clearToContinue(s),
      ...(reveal && {valid,outcome:s?.outcome??null,reason:s?.reason??(i===next?conflict??null:null),
        completed:valid && s?.accepted===true,intervened:s?.intervened??false,rounds:s?.rounds??0,
        submissions:s?.submissions??0,totalMs:s?.times?.total??null,usage:s?.usage?.byPurpose,
        ...(s?.responseFault && {responseFault:s.responseFault}),measurements:s?.measured,collaboration:s?.collaboration})};
  });
  const planned=rows.length,valid=trials.filter(t=>t.valid).length;
  const pairs=p.recipe.paired?trials.filter(t=>t.arm==='A').map(a=>{
    const b=trials.find(t=>t.arm==='B' && t.pair===a.pair)!;
    return {id:a.id,setting:b.setting,result:!a.valid || !b.valid?'missing':a.completed?
      b.completed?'both':'regression':b.completed?'gain':'neither',
      deltaMicros:a.accounted && b.accounted?b.knownMicros-a.knownMicros:null};
  }):[];
  const arms=reveal?[...new Set(trials.map(t=>t.setting))].map(setting=>{
    const group=trials.filter(t=>t.setting===setting);
    const valid=group.filter(t=>t.valid).length;
    const usage=group.flatMap(t=>t.usage??[]);
    const completed=group.filter(t=>t.completed).length;
    const knownTokens=usage.reduce((s,t)=>s+t.knownTokens,0);
    const pending=group.reduce((s,t)=>s+t.pending,0);
    return {setting,planned:group.length,valid,missing:group.length-valid,completed,
      requests:group.reduce((s,t)=>s+t.requests,0),knownTokens,pending,
      heldMicros:group.reduce((s,t)=>s+t.heldMicros,0),knownMicros:group.reduce((s,t)=>s+t.knownMicros,0),
      elapsedTrials:group.filter(t=>t.totalMs!=null).length,elapsedMs:group.reduce((s,t)=>s+(t.totalMs??0),0),
      sessions:sessionStats(group.map(t=>t.measurements)),
      byPurpose:[...new Set(usage.map(u=>u.purpose))].map(purpose=>{
        const records=usage.filter(u=>u.purpose===purpose);
        return {purpose,requests:records.reduce((s,t)=>s+t.requests,0),pending:records.reduce((s,t)=>s+t.pending,0),
          knownTokens:records.reduce((s,t)=>s+t.knownTokens,0),cacheRead:records.reduce((s,t)=>s+t.cacheRead,0),
          cacheWrite:records.reduce((s,t)=>s+t.cacheWrite,0)};
      })};
  }):[];
  return {id,...source(p.recipe),network:p.network,recipe:p.recipe,complete,expired,revoked,
    ...(conflict && {familyConflict:conflict}),
    nextApproval:canStart?rows[next]!.approval:null,blockedBy:!complete && !canStart?rows[next]!.approval:null,
    planned,unclaimed:trials.filter(t=>t.phase==='unclaimed').length,plannedTasks:p.recipe.settings.length,
    currency:p.policies[0]!.spec.currency,billedAmount:null,externalSubmission:false,
    requests:trials.reduce((s,t)=>s+t.requests,0),knownMicros:trials.reduce((s,t)=>s+t.knownMicros,0),
    heldMicros:trials.reduce((s,t)=>s+t.heldMicros,0),pending:trials.reduce((s,t)=>s+t.pending,0),
    ...(reveal && {valid,missing:planned-valid,completed:trials.filter(t=>t.completed).length,
      uniqueSolved:accepted.size,pairs,arms,...(p.recipe.paired && {comparison:pairedSummary(pairs,trials)}),
      knownTokens:arms.reduce((n,a)=>n+a.knownTokens,0)}),trials};
}
