// Trusted controller library. It has no CLI, network access, model imports or
// stdout. All existing project databases are opened read-only. The original
// lane is the only writable object, and carries no task or billing records.
import { createHash } from 'node:crypto'
import { closeSync,constants,fstatSync,lstatSync,openSync,readFileSync,realpathSync } from 'node:fs'
import { join,posix } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

const lanes=new WeakMap()
const hash=b=>createHash('sha256').update(b).digest('hex')
const digest=v=>hash(JSON.stringify(v))
const hex=v=>typeof v==='string' && /^[0-9a-f]{64}$/.test(v)
const valid=(v,min=0)=>Number.isSafeInteger(v) && v>=min
const recipient='http://127.0.0.1:7863/v1/chat/completions#sn-deepseek-v4-1-flash-1214'
function check(ok) {if(!ok)throw new Error('Unavailable development origin')}
function identity(path,privateFile=true) {
  const s=lstatSync(path,{bigint:true})
  check(s.isFile() && s.nlink===1n && s.uid===BigInt(process.getuid()) &&
    !(s.mode&(privateFile?0o077n:0o022n)) && realpathSync(path)===path)
  return [s.dev,s.ino,s.birthtimeNs].join('/')
}
function read(path,max) {
  const before=identity(path)
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
  try {
    const s=fstatSync(fd,{bigint:true})
    check(s.size>0n && s.size<=BigInt(max) && before===[s.dev,s.ino,s.birthtimeNs].join('/'))
    const data=readFileSync(fd)
    check(BigInt(data.length)===s.size && identity(path)===before)
    return data
  } finally {closeSync(fd)}
}
export function acquireLane(repoRoot) {
  check(realpathSync(repoRoot)===repoRoot)
  const dir=join(repoRoot,'.tmp','flash-hard')
  const s=lstatSync(dir)
  check(s.isDirectory() && s.uid===process.getuid() && !(s.mode&0o077) && realpathSync(dir)===dir)
  const file=join(dir,'.flash-7863.lock')
  const fd=openSync(file,constants.O_CREAT|constants.O_RDWR|constants.O_NOFOLLOW|constants.O_NONBLOCK,0o600)
  closeSync(fd)
  const lock=identity(file)
  const db=new DatabaseSync(file,{timeout:0})
  try {
    db.exec('BEGIN IMMEDIATE')
    const lane={close(){if(lanes.delete(lane))db.close()}}
    lanes.set(lane,{repoRoot,file,lock,db,used:false})
    return Object.freeze(lane)
  } catch {db.close();throw new Error('The provider lane is busy')}
}

function idle(db) {
  check(!db.prepare(`SELECT 1 FROM rt_workers w WHERE json_extract(w.data,'$.plan.recipient')=? AND
    (json_extract(w.data,'$.phase') NOT IN ('closed','cancelled') OR EXISTS
      (SELECT 1 FROM rt_resources r WHERE r.job=w.job AND json_extract(r.data,'$.state')<>'released') OR EXISTS
      (SELECT 1 FROM rt_preparing p WHERE p.job=w.job) OR EXISTS
      (SELECT 1 FROM rt_attempts a WHERE a.job=w.job AND json_extract(a.data,'$.stage') IN ('reserved','permitted','sent')))
    LIMIT 1`).get(recipient))
  const {last,held,pending}=db.prepare(`
    SELECT max(coalesce(json_extract(a.data,'$.dispatchBoundAt'),json_extract(a.data,'$.transportAt'))) AS last,
      sum(CASE WHEN json_extract(a.data,'$.stage')='pending_reconciliation' THEN json_extract(a.data,'$.upper.micros') ELSE 0 END) AS held,
      count(*) FILTER(WHERE json_extract(a.data,'$.stage')='pending_reconciliation') AS pending
    FROM rt_attempts a JOIN rt_workers w ON w.job=a.job WHERE json_extract(w.data,'$.plan.recipient')=?`).get(recipient)
  check(valid(last,1) && last<=Date.now() && valid(pending) && valid(held,pending))
  return {last,held,pending}
}

// The legacy catalog stays on its original machine. Only the boolean
// result of the same title and alias comparisons is exported.
function legacyCheck(db,item) {
  const alias=s=>s.toLowerCase().normalize('NFKC').replace(/[^a-z0-9]/g,'').replace(/\d+$/,'')
  const title=s=>s.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu,'')
  const selected=[alias(item.id),alias(posix.basename(posix.dirname(item.metadata)))]
  const name=title(item.title)
  db.function('matches_selected',v=>Number([String(v),String(v).split(/[:/]/).at(-1)]
    .some(s=>selected.includes(alias(s)) || name && title(s)===name)))
  check(!db.prepare('SELECT 1 FROM challenge_jobs WHERE matches_selected(challenge_id) LIMIT 1').get())
}

export function exportDevelopment(lane,{challenge,sourceId,reportHash,reportPath,task,order,expires}) {
  let stage='scope'
  const readers=[]
  const open=(path,privateFile=true)=>{
    const before=identity(path,privateFile)
    const db=new DatabaseSync(path,{readOnly:true,timeout:5000})
    readers.push({db,path,before,privateFile})
    db.exec('PRAGMA query_only=ON; BEGIN')
    const [entry]=readers.slice(-1)
    entry.version=db.prepare('PRAGMA data_version').get().data_version
    return db
  }
  try {
    const state=lanes.get(lane)
    check(state && !state.used && state.db.isTransaction && identity(state.file)===state.lock)
    const {repoRoot}=state
    const root=join(repoRoot,'data')
    check(hex(sourceId) && hex(reportHash) && /^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$/.test(task) &&
      ['AB','BA'].includes(order) && valid(expires,Date.now()+1) && expires<=Date.now()+3600000 &&
      /^[0-9a-f-]{36}$/.test(challenge.nonce) && /^\d+\/\d+\/\d+$/.test(challenge.ledger))
    stage='sealed report'
    const rawReport=read(reportPath,64<<20)
    check(hash(rawReport)===reportHash)
    const report=JSON.parse(rawReport)
    check(report.id===sourceId && report.network===true && report.dataset==='Contest-CTF' &&
      report.recipe.route==='raccoon' && !report.recipe.developmentOf && report.recipe.paired===true &&
      report.nextApproval===null && Array.isArray(report.pairs) && hex(report.revision))
    const t=report.trials.find(s=>s.id===task && s.valid===true && !s.intervened &&
      s.phase==='finished' && s.cleanup==='released' && valid(s.requests,1))
    check(t && [t.approval,t.family,t.task,t.sha256].every(hex) && /\.png$/i.test(t.asset))
    const {revision}=report
    stage='original frozen policy'
    const path=join(root,'practice.sqlite')
    const ledger=identity(path)
    const db=open(path)
    const policies=open(join(root,'provider-policies','records.sqlite'))
    const row=policies.prepare('SELECT p.at,p.nonce,p.spec,s.selection,s.at AS bound FROM policies p JOIN selections s ON s.policy=p.id WHERE p.id=?').get(sourceId)
    check(row && row.bound>=row.at && digest({at:row.at,nonce:row.nonce,spec:row.spec})===sourceId)
    const spec=JSON.parse(row.spec)
    const binding=JSON.parse(row.selection)
    check(spec.network===true && spec.ledger===ledger && spec.kind==='contest-static' &&
      spec.selection.revision===revision && spec.selection.dataset===report.dataset &&
      digest(spec.recipe)===digest(report.recipe) && binding.source===report.dataset && binding.taskId===sourceId)
    const dir=join(root,'suite-'+sourceId)
    const roster=JSON.parse(read(join(dir,'roster.json'),8<<20))
    const rosterHash=digest(roster)
    check(rosterHash===binding.taskHash && digest(roster.map(s=>s.family))===binding.family &&
      roster.length===2*spec.recipe.settings.length && roster.length===report.trials.length &&
      roster.every((s,i)=>Object.keys(s).every(k=>digest(s[k])===digest(report.trials[i][k]))))
    stage='original admission'
    const originalDir=join(root,'check-'+t.approval)
    const receipt=open(join(originalDir,'command.sqlite')).prepare('SELECT body,hash FROM receipt WHERE id=1').get()
    const action=JSON.parse(receipt.body)
    const c=action.command
    check(receipt.hash===digest(action) && c.policy===sourceId && c.id===t.approval && c.recipient===recipient &&
      c.applicant==='local:'+process.getuid() && c.approver===c.applicant && c.network===true && c.decision==='approved' &&
      c.action==='run' && c.route==='raccoon' && action.shared && action.database===ledger &&
      action.evidence===identity(join(originalDir,'evidence.sqlite')))
    stage='confirmed exposure'
    const original=db.prepare(`SELECT f.family,f.plan,f.request,f.state FROM rt_family f
      JOIN rt_attempts a ON a.id=f.request JOIN rt_workers w ON w.job=a.job
      JOIN jobs j ON j.id=w.job JOIN outcomes o ON o.trial_id=j.trial_id
      WHERE f.family=? AND f.plan=? AND f.state='exposed' AND a.global_id=f.plan
      AND j.trial_id=? AND json_extract(j.data,'$.cleanup')='released'
      AND json_extract(w.data,'$.phase')='closed' AND json_extract(w.data,'$.plan.recipient')=?
      AND json_extract(w.data,'$.plan.taskHash')=? AND json_extract(w.data,'$.plan.identity')=?
      AND json_extract(a.data,'$.purpose')='main' AND json_extract(a.data,'$.submitted')=1
      ORDER BY f.rowid LIMIT 1`).get(t.family,sourceId,action.trialId,recipient,t.task,action.identity)
    check(original)
    const aliases=db.prepare('SELECT alias,family FROM batch_alias WHERE family=? ORDER BY alias').all(t.family)
    check(aliases.some(a=>a.alias===digest(['source',report.dataset,task])))
    stage='protected selection'
    const source=join(repoRoot,'benchmarks','contest-static-'+revision.slice(0,10))
    const catalog=read(join(source,'catalog.json'),1<<20)
    check(hash(catalog)===revision)
    const matches=JSON.parse(catalog).filter(item=>item.id===task)
    check(matches.length===1)
    const [record]=matches
    const raw=read(join(source,task+'.asset'),4<<20)
    check(record.sha256===t.sha256 && hash(raw)===t.sha256 && record.bytes===t.bytes && raw.length===t.bytes &&
      record.commit===t.commit && record.category===t.category && posix.basename(record.path)===t.asset &&
      hex(record.expected) && valid(t.pair) &&
      read(join(dir,String(t.pair),'private','expected.sha256'),64).toString()===record.expected)
    stage='legacy source'
    legacyCheck(open(join(root,'claptheflag.db'),false),record)
    stage='provider occupancy'
    const counters=idle(db)
    const proof={version:1,challenge:{nonce:challenge.nonce,ledger:challenge.ledger},sourceId,revision,order,expires,
      id:task,family:t.family,task:t.task,sha256:t.sha256,asset:t.asset,bytes:t.bytes,commit:t.commit,category:t.category,
      recipient,...counters,reportHash,rosterHash,original,aliases,
      sealed:{trial:action.trialId,approval:t.approval,released:true,valid:true,requests:t.requests,legacyClear:true}}
    stage='stable read'
    for(const row of readers) {
      row.db.exec('COMMIT')
      check(identity(row.path,row.privateFile)===row.before && row.db.prepare('PRAGMA data_version').get().data_version===row.version)
    }
    check(Date.now()<expires && state.db.isTransaction && identity(state.file)===state.lock)
    const bytes=Buffer.from(JSON.stringify({proof,record,asset:raw.toString('base64')}))
    state.used=true
    const summary={id:task,family:t.family,task:t.task,sha256:t.sha256,asset:t.asset,bytes:t.bytes,
      commit:t.commit,category:t.category,...counters}
    return {bytes,pin:hash(bytes),summary}
  } catch {throw new Error('Development export refused at '+stage)}
  finally {for(const row of readers.reverse())row.db.close()}
}
