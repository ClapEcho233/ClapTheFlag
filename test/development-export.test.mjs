import assert from 'node:assert/strict'
import { createHash,randomUUID } from 'node:crypto'
import { lstatSync,mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { acquireLane, exportDevelopment } from '../scripts/development-export.mjs'

const hash=v=>createHash('sha256').update(v).digest('hex')
const digest=v=>hash(JSON.stringify(v))
function fixture(t) {
  const root=mkdtempSync(join(tmpdir(),'origin-'))
  t.after(()=>rmSync(root,{recursive:true,force:true}))
  function folder(...p) {
    const path=join(root,...p)
    mkdirSync(path,{recursive:true,mode:0o700})
    return path
  }
  const put=(path,bytes)=>writeFileSync(path,bytes,{mode:0o600,flag:'wx'})
  function sqlite(path,sql) {
    put(path,'')
    const db=new DatabaseSync(path)
    db.exec(sql)
    return db
  }
  function identity(path) {
    const f=lstatSync(path,{bigint:true})
    return [f.dev,f.ino,f.birthtimeNs].join('/')
  }
  const data=folder('data')
  const book=join(data,'practice.sqlite')
  const recipient='http://127.0.0.1:7863/v1/chat/completions#sn-deepseek-v4-1-flash-1214'
  const db=sqlite(book,`
    CREATE TABLE rt_family(family,plan,request,state);
    CREATE TABLE rt_workers(job,data);
    CREATE TABLE rt_resources(job,data);
    CREATE TABLE rt_preparing(job);
    CREATE TABLE rt_attempts(id,job,global_id,data);
    CREATE TABLE jobs(id,trial_id,data);
    CREATE TABLE outcomes(trial_id);
    CREATE TABLE batch_alias(alias,family)`)
  const task='fictional-drizzle',asset='cloud.png',raw=Buffer.from('fictional body')
  const family=digest('one fictional family'),approval=digest('one fictional approval')
  const record={id:task,sha256:hash(raw),bytes:raw.length,commit:'a'.repeat(40),category:'misc',
    path:'cloud/'+asset,metadata:'cloud/metadata.yaml',title:'Drizzle',expected:digest('fictional')}
  const catalog=JSON.stringify([record,{id:'excluded-record'}])
  const revision=hash(catalog),dataset='Contest-CTF'
  const dir=folder('benchmarks','contest-static-'+revision.slice(0,10))
  put(join(dir,'catalog.json'),catalog)
  put(join(dir,task+'.asset'),raw)
  const recipe={paired:true,route:'raccoon',settings:['collaboration']}
  const spec=JSON.stringify({kind:'contest-static',network:true,ledger:identity(book),recipe,selection:{revision,dataset}})
  const header={at:1,nonce:randomUUID(),spec},sourceId=digest(header)
  const first={id:task,approval,pair:0,family,task:digest('fictional task'),asset,
    commit:record.commit,category:record.category,sha256:record.sha256,bytes:raw.length}
  const roster=[first,{...first,approval:digest('second approval')}]
  const suite='suite-'+sourceId
  put(join(folder('data',suite),'roster.json'),JSON.stringify(roster))
  put(join(folder('data',suite,'0','private'),'expected.sha256'),record.expected)
  const policies=sqlite(join(folder('data','provider-policies'),'records.sqlite'),
    'CREATE TABLE policies(id,at,nonce,spec);CREATE TABLE selections(policy,at,selection)')
  policies.prepare('INSERT INTO policies VALUES(?,?,?,?)').run(sourceId,1,header.nonce,spec)
  policies.prepare('INSERT INTO selections VALUES(?,?,?)').run(sourceId,2,JSON.stringify({
    taskHash:digest(roster),family:digest(roster.map(r=>r.family)),source:dataset,taskId:sourceId}))
  policies.close()
  const reportPath=join(folder('.tmp','flash-hard'),'synthetic-report.json')
  const report=JSON.stringify({id:sourceId,network:true,recipe,dataset,revision,nextApproval:null,pairs:[{}],
    trials:roster.map(r=>({...r,phase:'finished',valid:true,cleanup:'released',requests:1}))})
  put(reportPath,report)
  const commandDir=folder('data','check-'+approval)
  const evidence=join(commandDir,'evidence.sqlite')
  put(evidence,'')
  const actor='local:'+process.getuid(),trialId=randomUUID()
  const body={trialId,identity:digest('identity'),database:identity(book),evidence:identity(evidence),shared:true,
    command:{id:approval,policy:sourceId,recipient,applicant:actor,approver:actor,decision:'approved',action:'run',route:'raccoon',network:true}}
  const cmd=sqlite(join(commandDir,'command.sqlite'),'CREATE TABLE receipt(id,body,hash)')
  cmd.prepare('INSERT INTO receipt VALUES(1,?,?)').run(JSON.stringify(body),digest(body))
  cmd.close()
  db.prepare('INSERT INTO rt_family VALUES(?,?,?,?)').run(family,sourceId,'fictional-request','exposed')
  db.prepare('INSERT INTO rt_workers VALUES(?,?)').run('j',JSON.stringify({phase:'closed',plan:{recipient,
    identity:body.identity,taskHash:first.task}}))
  db.prepare('INSERT INTO rt_attempts VALUES(?,?,?,?)').run('fictional-request','j',sourceId,JSON.stringify({
    purpose:'main',stage:'settled',submitted:true,transportAt:100}))
  db.prepare('INSERT INTO rt_attempts VALUES(?,?,?,?)').run('unresolved','j',sourceId,JSON.stringify({
    purpose:'review',stage:'pending_reconciliation',transportAt:200,dispatchBoundAt:240,upper:{micros:320}}))
  db.prepare('INSERT INTO jobs VALUES(?,?,?)').run('j',trialId,JSON.stringify({cleanup:'released'}))
  db.prepare('INSERT INTO outcomes VALUES(?)').run(trialId)
  db.prepare('INSERT INTO batch_alias VALUES(?,?)').run(digest(['source',dataset,task]),family)
  db.close()
  sqlite(join(data,'claptheflag.db'),'CREATE TABLE challenge_jobs(challenge_id)').close()
  return {root,book,options:{challenge:{nonce:randomUUID(),ledger:'1/2/3'},task,reportPath,reportHash:hash(report),
    sourceId,order:'BA',expires:Date.now()+60000}}
}

test('T25 T31 read-only export retains the previous reservation, omits unrelated records and holds the lane',t=>{
  const {root,book,options}=fixture(t)
  const before=hash(readFileSync(book)),lane=acquireLane(root)
  try {
    assert.throws(()=>acquireLane(root))
    const out=exportDevelopment(lane,options)
    assert.equal(out.pin,hash(out.bytes))
    assert.equal(out.summary.id,options.task)
    assert.equal(out.summary.last,240)
    assert.equal(out.summary.held,320)
    assert.equal(out.summary.pending,1)
    assert.ok(!out.bytes.includes('excluded-record') && !out.bytes.includes('unresolved'))
    assert.ok(!JSON.stringify(out.summary).includes('expected'))
    assert.throws(()=>exportDevelopment(lane,options))
    assert.equal(hash(readFileSync(book)),before)
  } finally {lane.close()}
  assert.throws(()=>exportDevelopment(lane,options))
})

test('T31 an unknown exposure, occupied lane or conflicting legacy title denies export',t=>{
  const {root,book,options}=fixture(t)
  const lane=acquireLane(root)
  const update=(file,sql)=>{const db=new DatabaseSync(file);try{db.exec(sql)}finally{db.close()}}
  try {
    update(book,"UPDATE rt_family SET state='unknown'")
    assert.throws(()=>exportDevelopment(lane,options),/confirmed exposure/)
    update(book,"UPDATE rt_family SET state='exposed';INSERT INTO rt_preparing VALUES('j')")
    assert.throws(()=>exportDevelopment(lane,options),/provider occupancy/)
    update(book,"DELETE FROM rt_preparing")
    update(join(root,'data','claptheflag.db'),"INSERT INTO challenge_jobs VALUES('fictional:drizzle')")
    assert.throws(()=>exportDevelopment(lane,options),/legacy source/)
  } finally {lane.close()}
})
