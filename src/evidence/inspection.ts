import {lstatSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import type {Evaluation} from '../evaluation.js';
import {STATUSES,KINDS} from './ledger.js';
import {FIELD_NAMES} from './traces.js';

type Report=ReturnType<Evaluation['report']>;
const numberOrNull=(n:unknown)=>n===null?null:Number(n);
const numericId=(id:unknown)=>typeof id==='string' && /^[0-9a-f-]{32,64}$/.test(id)?id:null;
const label=(v:unknown,allowed:readonly string[])=>typeof v==='string' && allowed.includes(v)?v:'unknown';

// A local operator can correlate revisions with their source versions after
// reveal. Never open an archived field, request text, quote, human reason,
// trace file, or a judge record. This view cannot grant raw audit privileges.
export function inspectMetadata(path:string,report:Report|undefined) {
  if(!report || report.blind || !report.jobId || !report.outcome || report.cleanup!=='released')
    throw new Error('Inspection unavailable');
  const {trialId,jobId}=report;
  const file=lstatSync(path);
  if(!file.isFile() || file.nlink!==1 || file.uid!==process.getuid?.())throw new Error('Untrusted evidence');
  using db=new DatabaseSync(path,{readOnly:true,timeout:5000});
  db.exec('BEGIN');
  const trial=db.prepare('SELECT ledger_rev,last_at FROM ev_trials WHERE id=? AND job_id=?').get(trialId,jobId);
  if(!trial)throw new Error('Evidence job mismatch');
  const now=Math.max(Date.now(),Number(trial.last_at));
  const fields=db.prepare(`SELECT field,state,truncated,purged_at FROM ev_fields
    WHERE trace_id=? AND version=? ORDER BY field`);
  const sources=db.prepare(`SELECT t.id,t.version,t.captured_at,t.retain_until,t.tainted IS NOT NULL AS tainted,
    t.withdrawn IS NOT NULL AS withdrawn,u.use_until,json_extract(t.meta,'$.material.version') AS material,
    json_type(t.meta,'$.material.inline')='object' AS inline
    FROM ev_traces t LEFT JOIN ev_trace_usage u ON u.trace_id=t.id AND u.version=t.version AND u.trial_id=t.trial_id
    WHERE t.trial_id=? ORDER BY t.rowid`).all(trialId).map(r=>({
      id:numericId(r.id),version:Number(r.version),material:numericId(r.material),inline:!!r.inline,
      capturedAt:Number(r.captured_at),retainUntil:numberOrNull(r.retain_until),useUntil:numberOrNull(r.use_until),
      withdrawn:!!r.withdrawn,tainted:!!r.tainted,expired:r.retain_until!==null && now>=Number(r.retain_until),
      useExpired:r.use_until!==null && now>=Number(r.use_until),
      fields:fields.all(r.id!,r.version!).map(f=>({name:label(f.field,FIELD_NAMES),
        stored:f.state==='stored' && f.purged_at===null,truncated:!!f.truncated,purgedAt:numberOrNull(f.purged_at)}))
    }));
  const citations=db.prepare(`SELECT json_extract(c.value,'$.traceId') AS traceId,
    json_extract(c.value,'$.version') AS version,json_extract(c.value,'$.field') AS field,
    json_extract(c.value,'$.start') AS start,json_extract(c.value,'$.end') AS end
    FROM ev_entries AS e, json_each(e.data,'$.citations') AS c
    WHERE e.trial_id=? AND e.id=? AND e.rev=? ORDER BY c.key`);
  const revisions=db.prepare(`SELECT id,rev,ledger_rev,json_extract(data,'$.status') AS status,
    json_extract(data,'$.kind') AS kind,json_extract(data,'$.at') AS at FROM ev_entries
    WHERE trial_id=? ORDER BY ledger_rev,id,rev`).all(trialId).map(r=>({
      id:numericId(r.id),rev:Number(r.rev),ledgerRev:Number(r.ledger_rev),at:Number(r.at),
      status:label(r.status,STATUSES),kind:label(r.kind,KINDS),
      sources:citations.all(trialId,r.id!,r.rev!).map(c=>({id:numericId(c.traceId),version:Number(c.version),
        field:label(c.field,FIELD_NAMES),start:Number(c.start),end:Number(c.end)}))
    }));
  const briefs=db.prepare(`SELECT visibility,COUNT(*) AS n FROM ev_briefs WHERE trial_id=?
    GROUP BY visibility ORDER BY visibility`).all(trialId).map(r=>({
      visibility:label(r.visibility,['generated','submitted','visible','unknown','uncertain','unsent']),count:Number(r.n)
    }));
  db.exec('COMMIT');
  return {trialId,jobId,access:'metadata' as const,ledgerRev:Number(trial.ledger_rev),sources,revisions,briefs,
    interventions:report.interventions.length,quality:report.quality,outcome:report.outcome};
}
