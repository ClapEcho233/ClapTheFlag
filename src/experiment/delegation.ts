import { createHash, randomUUID } from 'node:crypto';
import { closeSync, constants, lstatSync, mkdirSync, openSync, realpathSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isDeepStrictEqual } from 'node:util';
import { Evaluation } from '../evaluation.js';
import { contestSnapshot, contests, validateContestItem } from '../provider/contest-source.js';
import { datasetFile } from '../provider/dataset-file.js';
import { Ledger } from '../runtime/ledger.js';
import { contestMemoryRecipient, integer } from '../runtime/policy.js';
import type { BenchRecipe } from './bench.js';

// This is an operator-to-operator transfer. Its digest comes independently
// from the trusted read-only exporter, never from the transferred document.
const filename='development-source.json';
const maxSize=8*1024*1024;
type Challenge={nonce:string;ledger:string};
type Proof={
  version:1;challenge:Challenge;sourceId:string;revision:string;order:'AB'|'BA';expires:number;
  id:string;family:string;task:string;sha256:string;asset:string;bytes:number;commit:string;category:string;
  recipient:string;last:number;held:number;pending:number;reportHash:string;rosterHash:string;
  original:{family:string;plan:string;request:string;state:'exposed'};
  aliases:{alias:string;family:string}[];
  sealed:{trial:string;approval:string;released:true;valid:true;requests:number;legacyClear:true};
};
const hash=(s:Buffer)=>createHash('sha256').update(s).digest('hex');
const hex=(x:unknown):x is string=>typeof x==='string' && /^[a-f0-9]{64}$/.test(x);
function insist(ok:unknown):asserts ok { if (!ok) throw new Error('Unverified development transfer'); }
function file(root:string) {
  const dir=lstatSync(root);
  insist(dir.isDirectory() && realpathSync(root)===root && dir.uid===process.getuid?.() && !(dir.mode&0o077));
  return join(root,'practice.sqlite');
}
function identity(path:string) {
  const s=lstatSync(path,{bigint:true});
  insist(s.isFile() && s.nlink===1n && Number(s.uid)===process.getuid?.() && !(s.mode&0o077n));
  return [s.dev,s.ino,s.birthtimeNs].join('/');
}
function handoff(db:DatabaseSync,path:string) {
  const row=db.prepare('SELECT * FROM dev_transfer WHERE id=1').get();
  insist(row && row.ledger===identity(path) && typeof row.nonce==='string');
  return {nonce:row.nonce,ledger:row.ledger,pin:row.pin,plan:row.plan};
}

// Only a never-used dedicated database can receive a transfer. The old
// command receipts, database identity and all execution rights stay behind.
export function createDevelopmentChallenge(root:string) {
  mkdirSync(root,{recursive:true,mode:0o700});
  const path=file(root);
  closeSync(openSync(path,constants.O_CREAT|constants.O_EXCL|constants.O_RDWR|constants.O_NOFOLLOW,0o600));
  const challenge={nonce:randomUUID(),ledger:identity(path)};
  new Evaluation(path).close();
  new Ledger(path).close();
  using db=new DatabaseSync(path);
  db.exec('BEGIN IMMEDIATE; CREATE TABLE dev_transfer(id INTEGER PRIMARY KEY CHECK(id=1),nonce TEXT NOT NULL,ledger TEXT NOT NULL,pin TEXT,plan TEXT)');
  db.prepare('INSERT INTO dev_transfer VALUES(1,?,?,NULL,NULL)').run(challenge.nonce,challenge.ledger);
  db.exec('COMMIT');
  return challenge;
}

function decode(input:Buffer,pin:string) {
  insist(input.length<=maxSize && hex(pin) && hash(input)===pin);
  const {proof:p,record,asset}=JSON.parse(new TextDecoder('utf8',{fatal:true}).decode(input)) as
    {proof:Proof;record:unknown;asset:string};
  insist(p.version===1 && p.recipient===contestMemoryRecipient && (p.order==='AB'||p.order==='BA') &&
    [p.sourceId,p.family,p.task,p.sha256,p.reportHash,p.rosterHash,p.sealed.approval].every(hex) &&
    p.revision===contestSnapshot(p.revision).revision && p.sealed.released===true && p.sealed.valid===true &&
    p.sealed.legacyClear===true && integer(p.sealed.requests,1) && integer(p.expires,1)>Date.now() &&
    integer(p.last,1)<=Date.now() && typeof p.sealed.trial==='string' && p.sealed.trial.length>0 &&
    p.original.state==='exposed' && p.original.family===p.family && p.original.plan===p.sourceId &&
    typeof p.original.request==='string' && p.original.request.length>0 && Array.isArray(p.aliases) &&
    p.aliases.length>0 && p.aliases.every(a=>a.family===p.family && hex(a.alias)));
  integer(p.held);integer(p.pending);
  const item=validateContestItem(p.id,record,()=>Buffer.from(asset,'base64'));
  const {meta}=item;
  insist(meta.asset.toLowerCase().endsWith('.png') && meta.sha256===p.sha256 && meta.bytes===p.bytes &&
    meta.asset===p.asset && meta.category===p.category && meta.commit===p.commit);
  return {p,item};
}

function view(p:Proof) {
  const {id,family,task,sha256,asset,bytes,commit,category,last,held,pending}=p;
  return {id,family,task,sha256,asset,bytes,commit,category,last,held,pending};
}

export function acceptDevelopment(root:string,input:Buffer,pin:string) {
  const {p}=decode(input,pin);
  const path=file(root);
  identity(path);
  using db=new DatabaseSync(path);
  db.exec('BEGIN IMMEDIATE');
  const row=handoff(db,path);
  insist(row.pin===null && row.plan===null && isDeepStrictEqual(p.challenge,{nonce:row.nonce,ledger:row.ledger}));
  for(const table of ['rt_workers','rt_accounts','rt_family','batch_alias','trials'])
    insist(!db.prepare('SELECT 1 FROM '+table+' LIMIT 1').get());
  // Preserve the exact source row, including its original request ID.
  // No historical trial, invoice, private key or account is reconstructed.
  const a=p.original;
  db.prepare('INSERT INTO rt_family(family,plan,request,state) VALUES(?,?,?,?)').run(a.family,a.plan,a.request,a.state);
  const alias=db.prepare('INSERT INTO batch_alias(alias,family) VALUES(?,?)');
  for(const entry of p.aliases)alias.run(entry.alias,entry.family);
  writeFileSync(join(root,filename),input,{mode:0o400,flag:'wx'});
  db.prepare('UPDATE dev_transfer SET pin=? WHERE id=1').run(pin);
  db.exec('COMMIT');
  return view(p);
}

function read(root:string,r:BenchRecipe,plan?:string) {
  const pin=r.developmentProof;
  insist(hex(pin) && r.dataset===contests.dataset && r.route==='raccoon' && r.paired && r.developmentOf &&
    r.settings.length===1 && r.settings[0]==='collaboration' && (r.minIntervalMs??0)>=6000);
  const path=file(root);
  identity(path);
  using db=new DatabaseSync(path,{readOnly:true});
  db.exec('BEGIN');
  const row=handoff(db,path);
  insist(row.pin===pin && (plan===undefined || row.plan===plan));
  const result=decode(datasetFile(root,filename,maxSize),pin);
  const {p}=result;
  insist(p.challenge.nonce===row.nonce && p.challenge.ledger===row.ledger && p.sourceId===r.developmentOf &&
    p.order===r.developmentOrder && p.revision===contestSnapshot(r.contestRevision).revision &&
    integer(r.expires,1)<=p.expires && r.expires>Date.now());
  insist(db.prepare("SELECT 1 FROM rt_family WHERE family=? AND plan=? AND request=? AND state='exposed'")
    .get(p.family,p.sourceId,p.original.request));
  const alias=db.prepare('SELECT family FROM batch_alias WHERE alias=?');
  for(const a of p.aliases)insist(alias.get(a.alias)?.family===p.family);
  return result;
}
export function verifiedDevelopment(root:string,r:BenchRecipe,plan?:string) {
  return view(read(root,r,plan).p);
}
export function developmentItem(root:string,r:BenchRecipe,plan:string,id:string) {
  const {p,item}=read(root,r,plan);
  insist(p.id===id);
  return item;
}
export function freezeDevelopment(root:string,r:BenchRecipe,freeze:()=>{id:string;at:number}) {
  const path=file(root);
  identity(path);
  using db=new DatabaseSync(path);
  db.exec('BEGIN IMMEDIATE');
  const row=handoff(db,path);
  insist(row.plan===null && row.pin===r.developmentProof);
  verifiedDevelopment(root,r);
  const frozen=freeze();
  insist(hex(frozen.id));
  db.prepare('UPDATE dev_transfer SET plan=? WHERE id=1').run(frozen.id);
  db.exec('COMMIT');
  return frozen;
}
