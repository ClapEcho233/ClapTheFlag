import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { benchRecipe, freezeBench, type BenchRecipe } from '../src/experiment/bench.js';
import { acceptDevelopment, createDevelopmentChallenge, developmentItem, freezeDevelopment,
  verifiedDevelopment } from '../src/experiment/delegation.js';
import { contests } from '../src/provider/contest-source.js';
import { contestMemoryRecipient, digest } from '../src/runtime/policy.js';

const sum=(b:Buffer)=>createHash('sha256').update(b).digest('hex');
function setup(t:TestContext,order:'AB'|'BA'='BA') {
  const root=mkdtempSync(join(tmpdir(),'transfer-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const challenge=createDevelopmentChallenge(root);
  const raw=Buffer.concat([Buffer.from('89504e470d0a1a0a','hex'),Buffer.alloc(32),Buffer.from('49454e44ae426082','hex')]);
  const id='synthetic-sketch',sourceId=digest('synthetic policy'),family=digest('synthetic family');
  const record={id,event:'Imaginary',year:2024,category:'misc',points:null,title:'Sketch',
    description:'Inspect a drawing.',format:'note',repo:'fictional/drawings',commit:'b'.repeat(40),
    metadata:'sketch/challenge.yaml',metadataGit:'d'.repeat(40),path:'sketch/drawing.png',
    assetGit:createHash('sha1').update('blob '+raw.length+'\0').update(raw).digest('hex'),
    bytes:raw.length,sha256:sum(raw),expected:digest('synthetic judge')};
  const proof={version:1,challenge,sourceId,revision:contests.revision,order,expires:Date.now()+60000,
    id,family,task:digest('synthetic task'),sha256:record.sha256,bytes:raw.length,asset:'drawing.png',
    commit:record.commit,category:record.category,recipient:contestMemoryRecipient,last:Date.now()-10000,
    held:123,pending:1,reportHash:digest('report'),rosterHash:digest('roster'),
    original:{family,plan:sourceId,request:'synthetic-request',state:'exposed'},
    aliases:[{alias:digest(['source',contests.dataset,id]),family}],
    sealed:{trial:'synthetic-trial',approval:digest('approval'),released:true,valid:true,requests:1,legacyClear:true}};
  const pack=()=>Buffer.from(JSON.stringify({proof,record,asset:raw.toString('base64')}));
  const pin=sum(pack());
  const recipe:BenchRecipe={dataset:contests.dataset,route:'raccoon',settings:['collaboration'],paired:true,
    developmentOf:sourceId,developmentOrder:order,developmentProof:pin,minIntervalMs:6100,
    expires:proof.expires-1000,maxSubmissions:3,capMicros:1000000,totalMicros:2000000};
  const freeze=()=>({id:digest('new synthetic policy'),at:Date.now()});
  return {root,proof,record,recipe,pack,pin,freeze};
}

for(const order of ['BA','AB'] as const)test('T31 delegated '+order+' is one-use and only for the exported family',async t=>{
  const {root,proof,recipe,pack,pin,freeze,record}=setup(t,order);
  assert.equal(benchRecipe(recipe).developmentProof,pin);
  assert.throws(()=>createDevelopmentChallenge(root));
  const view=acceptDevelopment(root,pack(),pin);
  assert.equal(view.id,proof.id);
  assert.equal(view.pending,1);
  assert.equal(view.held,123);
  assert.ok(!JSON.stringify(view).includes(record.expected));
  assert.throws(()=>acceptDevelopment(root,pack(),pin));
  await assert.rejects(freezeBench(recipe,root),/No delegated fixture/);
  const plan=freezeDevelopment(root,recipe,freeze);
  assert.throws(()=>freezeDevelopment(root,recipe,freeze));
  assert.deepEqual(verifiedDevelopment(root,recipe,plan.id),view);
  assert.throws(()=>verifiedDevelopment(root,{...recipe,developmentOrder:order==='AB'?'BA':'AB'}));
  assert.throws(()=>verifiedDevelopment(root,{...recipe,developmentOf:digest('other')}));
  assert.throws(()=>verifiedDevelopment(root,{...recipe,expires:proof.expires+1}));
  assert.throws(()=>developmentItem(root,recipe,digest('different plan'),proof.id));
  assert.throws(()=>developmentItem(root,recipe,plan.id,'other-sketch'));
  assert.equal(developmentItem(root,recipe,plan.id,proof.id).meta.sha256,proof.sha256);
  using db=new DatabaseSync(join(root,'practice.sqlite'));
  assert.equal(db.prepare('SELECT request FROM rt_family').get()?.request,proof.original.request);
  for(const table of ['trials','rt_accounts','rt_attempts','rt_workers'])
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM '+table).get()?.n,0);
  db.exec("UPDATE rt_family SET state='unknown'");
  assert.throws(()=>verifiedDevelopment(root,recipe,plan.id));
});

for(const order of ['AB','BA'] as const)test('T31 solverRotation once respects the one-use '+order+' proof',t=>{
  const {root,proof,recipe,pack,pin,freeze}=setup(t,order);
  const e=benchRecipe({...recipe,solverRotation:'once',allowCompaction:true,windowCut:true,pageFirst:true,
    privateWork:true,sharePublished:true,pythonKits:['misc','scientific'],kitMemoryMiB:256});
  assert.equal(e.solverRotation,'once');
  assert.equal(e.developmentProof,pin);
  assert.throws(()=>verifiedDevelopment(root,e));
  const view=acceptDevelopment(root,pack(),pin);
  const plan=freezeDevelopment(root,e,freeze);
  assert.deepEqual(verifiedDevelopment(root,e,plan.id),view);
  assert.throws(()=>verifiedDevelopment(root,{...e,developmentOrder:order==='AB'?'BA':'AB'},plan.id));
  assert.throws(()=>developmentItem(root,e,plan.id,'other-sketch'));
  assert.equal(developmentItem(root,e,plan.id,proof.id).meta.sha256,proof.sha256);
  assert.throws(()=>freezeDevelopment(root,{...e,solverRotation:true},freeze));
});

test('T25 T31 reject copied, changed, unsealed and mislabelled sources before transfer',t=>{
  const {root,proof,recipe,pack,pin,record}=setup(t);
  const other=setup(t);
  assert.throws(()=>acceptDevelopment(other.root,pack(),pin));
  const {developmentOf,developmentOrder,...fresh}=recipe;
  assert.throws(()=>benchRecipe(fresh));
  assert.throws(()=>benchRecipe({...recipe,developmentProof:'unknown'}));
  record.description='Changed';
  assert.throws(()=>acceptDevelopment(root,pack(),pin));
  proof.sealed.legacyClear=false;
  assert.throws(()=>acceptDevelopment(root,pack(),sum(pack())));
  proof.sealed.legacyClear=true;
  proof.original.state='unknown';
  assert.throws(()=>acceptDevelopment(root,pack(),sum(pack())));
  proof.original.state='exposed';
  proof.sha256=digest('wrong asset');
  assert.throws(()=>acceptDevelopment(root,pack(),sum(pack())));
});

test('T31 freeze rechecks the actual protected bytes and rolls back failed reservations',t=>{
  const {root,recipe,pack,pin,freeze}=setup(t);
  acceptDevelopment(root,pack(),pin);
  assert.throws(()=>freezeDevelopment(root,recipe,()=>{throw new Error('simulated failure');}));
  const dir=join(root,'development-source.json');
  const prior=readFileSync(dir);
  chmodSync(dir,0o600);
  writeFileSync(dir,Buffer.concat([prior,Buffer.from(' ')]));
  let called=false;
  assert.throws(()=>freezeDevelopment(root,recipe,()=>{called=true;return freeze();}));
  assert.equal(called,false);
  writeFileSync(dir,prior);
  assert.equal(freezeDevelopment(root,recipe,freeze).id,freeze().id);
});
