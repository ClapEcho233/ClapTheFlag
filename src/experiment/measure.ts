import type { Ledger } from '../runtime/ledger.js';
import { digest, allPurposes } from '../runtime/policy.js';
import type { Template } from './cases.js';
import type { Observation } from '../provider/adapter.js';

const counts=()=>({tools:0,commands:0,failedCommands:0,successfulAfterFailure:0,repeatedCommands:0,
  published:0,scriptRuns:0,versionReads:0,versionConflicts:0,edits:0,removedBytes:0,insertedBytes:0,
  inherited:0,checkpoints:0,forks:0,returns:0,consultations:0,adviceAdopted:0,adviceRejected:0,adviceDeferred:0,
  boardReads:0,pageRevisions:0,shares:0,sharedReads:0,publishedReads:0,
  lookups:0,workHits:0,goalHits:0,goalDeclarations:0,reviewDisputes:0,
  traceReads:0,deliveredRanges:0,verifiedRanges:0,matchingRanges:0,rangeBytes:0,
  compactions:0,summaryRequests:0,successfulCompactions:0,sessionRestores:0,windowOmissions:0,focusOperations:0,focusCompactions:0,archived:0,restored:0,invalidationNotices:0,
  solverRequests:0,resultsDue:0,resultsOmitted:0,
  prefixPairs:0,sharedPrefixBytes:0,peakPublicBytes:0,clues:0,clueRequests:0,firstVisible:0,everVisible:0,cluePresentations:0});

type Message={type?:string;role?:string;content?:string;output?:string;call_id?:string;tool_call_id?:string};
type AdviceDelivery={automatic:number;manual:number;index:number};
type SolverCompaction={committed:number;followedByMain:number;oneTurnToNext:number};
type Event={type:string;requestId?:string;config?:{allowCompaction?:boolean};team?:{options?:{showAdvice?:boolean;sharePublished?:true}};
  advice?:{[K in keyof AdviceDelivery]?:boolean};accepted?:boolean;callId?:string;tool?:string;action?:string;name?:string;result?:unknown;error?:boolean;
  args?:Record<string,unknown>;agent?:{session:string;role?:string};branchId?:string;epoch?:number;purpose?:string;
  body?:{messages?:Message[];input?:Message[]};focus?:{omitted?:string;id:string}[]};
type Value={traceId?:string;version?:number;status?:string;result?:string;text?:string;start?:number;end?:number;
  exit?:number;reason?:string|null;work?:unknown;intents?:unknown;partial?:boolean;field?:string;read?:string};
const decode=(s:string|undefined):Value|undefined=>{
  if(!s?.startsWith('{'))return;
  try{return JSON.parse(s);}catch{return;}
};

// This reducer only sees the redacted public events as they are written.
// Never reopen the operator's trace, expose a candidate, persist a snippet,
// or infer that a model acted on a passage that happened to be visible.
export class Measurement {
  readonly #n=counts();
  readonly #clues:string[];
  readonly #visibility:{firstRequest:number;position:number;presentations:number}[];
  readonly #due=new Map<string,Set<string>>();
  readonly #sources=new Map<string,Buffer>();
  readonly #reads=new Map<string,{checked:boolean;matches:boolean;bytes:number;sent:boolean}[]>();
  readonly #invocations=new Set<string>();
  readonly #started=new Map<string,Record<string,unknown>>();
  readonly #previous=new Map<string,Buffer>();
  readonly #omitted=new Set<string>();
  #first=true;
  readonly #failures=new Set<string>();
  #complete=true;
  #solverCompaction?:SolverCompaction;
  readonly #afterCommit=new Map<string,'waiting'|'once'>();
  #advice?:AdviceDelivery;
  #fileSharing?:{published:number;listed:number};
  #awaitingAdvice:string|undefined;
  constructor(template:Template|undefined,attachment:string) {
    this.#clues=template==='C01'?attachment.split('\n').filter(r=>r.includes('\tKEEP\t')):[];
    this.#visibility=this.#clues.map(()=>({firstRequest:0,position:0,presentations:0}));
    this.#n.clues=this.#clues.length;
  }
  observe=(event:object)=>{
    try {this.#event(event as Event);}catch {this.#complete=false;}
  };
  #event(e:Event) {
    const v=this.#n;
    const session=e.agent?.session??e.branchId??'root';
    if (e.type==='start' && e.config?.allowCompaction===true)
      this.#solverCompaction??={committed:0,followedByMain:0,oneTurnToNext:0};
    // Count committed checkpoints followed by a main request in the same
    // session, then another summary request after just one decision. This
    // measures the order of requests, not use of the checkpoint's text.
    const solver=this.#solverCompaction;
    if(solver && (!e.agent || e.agent.role==='main')){
      if(e.type==='compaction_committed'){
        solver.committed++;
        this.#afterCommit.set(session,'waiting');
      }
      if(e.type==='request' && this.#afterCommit.has(session)){
        const once=this.#afterCommit.get(session)==='once';
        if(e.purpose==='main' && !once){
          solver.followedByMain++;
          this.#afterCommit.set(session,'once');
        }else if(e.purpose==='main' || e.purpose==='compression'){
          if(once && e.purpose==='compression')solver.oneTurnToNext++;
          this.#afterCommit.delete(session);
        }
      }
    }
    if (e.type==='start' && e.team?.options?.sharePublished===true)
      this.#fileSharing??={published:0,listed:0};
    if (e.type==='start' && e.team?.options?.showAdvice===true)
      this.#advice??={automatic:0,manual:0,index:0};
    if (this.#advice && e.requestId) {
      // showAdvice is serial. Keep only the current request binding,
      // never an opinion, its identifier, or a tool's proposed output.
      if (e.type==='request' && e.purpose==='main' && e.body)
        this.#awaitingAdvice=digest([session,e.requestId]);
      if (e.type==='team_delivery' && this.#awaitingAdvice===digest([session,e.requestId])) {
        this.#awaitingAdvice=undefined;
        for(const key of ['automatic','manual','index'] as const)
          if(e.advice?.[key]===true)this.#advice[key]++;
      }
    }
    if(e.type==='clean_room' && e.accepted) {
      this.#awaitingAdvice=undefined;
      this.#afterCommit.clear();
      this.#sources.clear();this.#reads.clear();this.#previous.clear();this.#started.clear();
      this.#due.clear();this.#failures.clear();this.#invocations.clear();
    }
    if(e.type==='collaboration' && e.name==='session_end' && e.agent)this.#previous.delete(digest([e.agent.session,e.purpose??'main']));
    if(e.type==='compaction')v.compactions++;
    if(e.type==='request' && e.purpose==='compression')v.summaryRequests++;
    if(e.type==='compaction_committed')v.successfulCompactions++;
    if(e.type==='session_restored')v.sessionRestores++;
    if(e.type==='work_inherited')v.inherited++;
    if(e.type==='team_event' && (e as {kind?:string}).kind==='invalidated')v.invalidationNotices++;
    if(e.type==='team_delivery')for(const t of e.focus??[])if(t.omitted==='window')this.#omitted.add(digest([session,t.id]));
    if(e.type==='team_tool') {
      v.tools++;
      if((e.result as {isError?:boolean})?.isError)return;
      if(e.name==='dispute')v.reviewDisputes++;
      if(e.name==='goal')v.goalDeclarations++;
      if(e.name==='board_read')v.boardReads++;
      if(e.name==='page_write')v.pageRevisions++;
      if(e.name==='share_fact')v.shares++;
      if(e.name==='evidence_read')v.sharedReads++;
      if(this.#fileSharing && e.name==='publish_file')this.#fileSharing.published++;
      if(this.#fileSharing && e.name==='published_files' && !e.args?.version)this.#fileSharing.listed++;
      if(e.name==='published_files' && e.args?.version && e.args.inherit!==true)v.publishedReads++;
      if(e.name==='consult')v.consultations++;
      if(e.name==='disposition'){
        if(e.args?.decision==='adopt')v.adviceAdopted++;
        if(e.args?.decision==='reject')v.adviceRejected++;
        if(e.args?.decision==='defer')v.adviceDeferred++;
      }
      if(e.name==='context_view'){
        v.focusOperations++;
        if(e.args?.op==='compact')v.focusCompactions++;
        if(e.args?.op==='archive')v.archived++;
        if(e.args?.op==='restore')v.restored++;
      }
      if(e.name==='explore' && e.args?.op==='return')v.returns++;
      if(e.name==='explore' && e.args?.op==='checkpoint')v.checkpoints++;
      if(e.name==='explore' && e.args?.op==='fork')v.forks++;
    }
    if(e.type==='tool_start' && e.action && e.args) {
      // Retain only the attributes required for linking the next receipt.
      const {version,field,traceId,script,find,text,start,end,quote}=e.args;
      // Quoted read receipts carry the text and context only. Retain the
      // requested byte interval until the receipt, never the quoted text.
      const quoted=e.tool==='read_trace' && typeof quote==='string' && typeof start==='number' &&
        typeof end==='number' && Number.isSafeInteger(start) && Number.isSafeInteger(end);
      this.#started.set(e.action,{version,field,traceId,...(quoted && {start,end}),script:!!script,hash:digest([session,e.args]),
        removed:typeof find==='string'?Buffer.byteLength(find):0,inserted:typeof text==='string'?Buffer.byteLength(text):0});
    }
    if(e.type==='tool_result' && e.action) {
      v.tools++;
      const a=this.#started.get(e.action);
      this.#started.delete(e.action);
      if(e.tool==='read_trace')v.traceReads++;
      if(e.tool==='ask_memory')v.lookups++;
      if(e.error || typeof e.result!=='string')return;
      const x=decode(e.result);
      if(!x)return;
      if(x.reason==='version_conflict' || x.reason==='script_version')v.versionConflicts++;
      if(e.tool==='read_file' && a?.version && x.exit===0)v.versionReads++;
      if(e.tool==='edit_file' && x.exit===0 && (x.work as {publication?:string})?.publication==='committed'){
        v.edits++;v.removedBytes+=Number(a?.removed??0);v.insertedBytes+=Number(a?.inserted??0);
      }
      if(x.traceId && x.version && typeof x.result==='string') {
        const due=this.#due.get(session)??new Set<string>();
        due.add(digest([x.traceId,x.version]));
        this.#due.set(session,due);
      }
      if(e.tool==='run_command' && x.exit!==null && x.exit!==undefined) {
        v.commands++;
        if(a){
          if(a.script)v.scriptRuns++;
          if(this.#invocations.has(String(a.hash)))v.repeatedCommands++;
          this.#invocations.add(String(a.hash));
        }
        if(x.exit!==0 || x.reason!=null){v.failedCommands++;this.#failures.add(session);}
        else if(this.#failures.delete(session))v.successfulAfterFailure++;
      }
      if((x.work as {publication?:string})?.publication==='committed')v.published++;
      if(e.tool==='ask_memory') {
        if(Array.isArray(x.work))v.workHits+=x.work.length;
        if(Array.isArray(x.intents))v.goalHits+=x.intents.length;
      }
      if ((e.tool==='run_command' || e.tool==='ctf_material') && x.traceId && x.version && typeof x.result==='string')
        this.#sources.set(digest([x.traceId,x.version]),Buffer.from(x.result));
      if(e.tool==='read_trace' && x.status==='ok' && typeof x.text==='string') {
        const implicit=x.traceId===undefined && x.version===undefined && x.start===undefined && x.end===undefined;
        const ref=implicit?a:x;
        if(!ref?.traceId || !ref.version || typeof ref.start!=='number' || typeof ref.end!=='number' ||
            !Number.isSafeInteger(ref.start) || !Number.isSafeInteger(ref.end))return;
        const source=this.#sources.get(digest([a?.traceId,a?.version]));
        const checked=!!source && a?.field==='result' && ref.start>=0 && ref.end>ref.start && ref.end<=source.length;
        const matches=checked && ref.traceId===a?.traceId && ref.version===a?.version &&
          source!.subarray(ref.start,ref.end).equals(Buffer.from(x.text));
        const key=digest([session,e.callId,e.result]),arr=this.#reads.get(key)??[];
        arr.push({checked,matches,bytes:Buffer.byteLength(x.text),sent:false});
        this.#reads.set(key,arr);
      }
    }
    if(e.type!=='request' || !e.body)return;
    const channel=digest([session,e.purpose]);
    const bytes=Buffer.from(JSON.stringify(e.body));
    const previous=this.#previous.get(channel);
    if(previous) {
      let i=0;
      while(i<bytes.length && bytes[i]===previous[i])i++;
      v.prefixPairs++;
      v.sharedPrefixBytes+=i;
    }
    this.#previous.set(channel,bytes);
    v.peakPublicBytes=Math.max(v.peakPublicBytes,bytes.length);
    if(e.purpose!=='main')return;
    v.solverRequests++;
    const due=this.#due.get(session)??new Set<string>();
    v.resultsDue+=due.size;
    const presented=new Set<number>();
    let hasOutput=false;
    for(const m of e.body.input??e.body.messages??[]) {
      if(m.role!=='tool' && m.type!=='function_call_output')continue;
      const text=m.output??m.content;
      const x=decode(text);
      if(!x || !text)continue;
      // Head/tail and structured views replace result, but preserve its
      // receipt. A read_trace reply never substitutes for that receipt.
      const paged=x.partial===true && x.field==='result' && x.read==='read_trace';
      if(x.traceId && x.version && (typeof x.result==='string' || paged))due.delete(digest([x.traceId,x.version]));
      const read=this.#reads.get(digest([session,m.call_id??m.tool_call_id,text]))?.find(r=>!r.sent);
      if(read){
        read.sent=true;
        v.deliveredRanges++;v.rangeBytes+=read.bytes;
        if(read.checked)v.verifiedRanges++;
        if(read.matches)v.matchingRanges++;
      }
      const output=x.result??x.text;
      if(!this.#clues.length || typeof output!=='string')continue;
      hasOutput=true;
      // Require an identified KEEP row, or the complete ordered output vector.
      // A bare number can refer to a HOLD row or several identical KEEP values.
      const vector=this.#clues.map(row=>row.split('\t')[2]).join(',');
      for(const line of output.split(/\r?\n/)){
        const index=this.#clues.indexOf(line.trim());
        if(index>=0)presented.add(index);
        else if(line.trim()===vector)for(const i of this.#clues.keys())presented.add(i);
      }
    }
    v.resultsOmitted+=due.size;
    this.#due.delete(session);
    let position=0;
    for(const i of presented){
      const obs=this.#visibility[i]!;
      position++;
      if(!obs.presentations++){
        obs.firstRequest=v.solverRequests;obs.position=position;
      }
    }
    v.cluePresentations+=presented.size;
    if(hasOutput) {
      v.clueRequests++;
      if(this.#first) {v.firstVisible=presented.size;this.#first=false;}
    }
  }
  finish(book:Pick<Ledger,'attempts'>,job:string,observations:Observation[],complete:boolean,finishPair=false) {
    this.#afterCommit.clear();this.#sources.clear();this.#previous.clear();this.#reads.clear();this.#started.clear();
    const attempts=book.attempts(job);
    const latency=allPurposes.flatMap(purpose=>{
      const timed=observations.filter(o=>o.purpose===purpose && o.elapsedMs!==undefined);
      const admissions=attempts.filter(a=>a.purpose===purpose && a.transportAt!==undefined && a.submitted);
      const inputs=admissions.flatMap(a=>a.usage?[a.usage.input+a.usage.cacheRead+a.usage.cacheWrite]:[]);
      return !timed.length && !admissions.length?[]:[{purpose,responses:timed.length,
        meteredInputs:inputs.length,peakInputTokens:inputs.reduce((n,tokens)=>Math.max(n,tokens),0),
        responseMs:timed.reduce((n,o)=>n+o.elapsedMs!,0),admissions:admissions.length,
        waitMs:admissions.reduce((n,a)=>n+a.transportAt!-a.at,0)}];
    });
    // Keep the transport-inclusive gate unchanged. A paired deadline can
    // only use the independent local observer when its own trace is intact.
    return {complete:complete && this.#complete,...(finishPair && {localComplete:this.#complete}),visibility:this.#visibility.map(row=>({...row})),
      counts:{...this.#n,everVisible:this.#visibility.filter(x=>x.presentations).length,
      windowOmissions:this.#omitted.size},latency,
      ...(this.#solverCompaction && {solverCompaction:{...this.#solverCompaction}}),
      ...(this.#fileSharing && {fileSharing:{...this.#fileSharing}}),
      ...(this.#advice && {adviceDelivery:{...this.#advice}})};
  }
}
export type Measurements=ReturnType<Measurement['finish']> & {piMeasured?:false};

// Pre-Pi reports do not establish that a session performed zero summaries.
// An attempt, a billed request, and a committed checkpoint are distinct events.
export function sessionStats(rows:readonly (Measurements|null|undefined)[]) {
  const records=rows.flatMap(m=>m?.complete && m.piMeasured!==false?[m.counts]:[]);
  const sum=(key:'compactions'|'summaryRequests'|'successfulCompactions'|'sessionRestores')=>
    records.length?records.reduce((n,v)=>n+v[key],0):null;
  const solver=rows.flatMap(m=>m?.complete && m.piMeasured!==false && m.solverCompaction?[m.solverCompaction]:[]);
  const total=(key:keyof SolverCompaction)=>solver.reduce((n,v)=>n+v[key],0);
  return {measuredTrials:records.length,attempts:sum('compactions'),summaryRequests:sum('summaryRequests'),
    committed:sum('successfulCompactions'),restores:sum('sessionRestores'),
    ...(solver.length && {solverCompaction:{measuredTrials:solver.length,committed:total('committed'),
      followedByMain:total('followedByMain'),oneTurnToNext:total('oneTurnToNext')}})};
}

// Only numeric fields from the frozen measurement schema can enter reports.
export function measurements(raw:unknown):Measurements|undefined {
  const m=raw as Measurements;
  if (!m || typeof m.complete!=='boolean' || !Array.isArray(m.latency) || !m.counts) return;
  const n=counts();
  const pi=['summaryRequests','successfulCompactions','sessionRestores'];
  const legacy=pi.every(key=>!Object.hasOwn(m.counts,key)) || m.piMeasured===false;
  for (const key of Object.keys(n) as (keyof typeof n)[]) {
    const v=m.counts[key];
    if (v===undefined && legacy && pi.includes(key)) continue;
    if(!Number.isSafeInteger(v) || v<0)return;
    n[key]=v;
  }
  if(!Array.isArray(m.visibility) || m.visibility.length!==n.clues || n.firstVisible>n.everVisible ||
      n.clueRequests>n.solverRequests || n.everVisible>n.clues || n.resultsOmitted>n.resultsDue || n.matchingRanges>n.verifiedRanges ||
      n.verifiedRanges>n.deliveredRanges || n.deliveredRanges>n.traceReads)return;
  const visibility:Measurements['visibility']=[];
  for(const v of m.visibility){
    if(!v)return;
    const {firstRequest,position,presentations}=v;
    if(![firstRequest,position,presentations].every(x=>Number.isSafeInteger(x) && x>=0) ||
        firstRequest>n.solverRequests || position>n.clues || presentations>n.solverRequests ||
        !!presentations!==!!firstRequest || !!presentations!==!!position)return;
    visibility.push({firstRequest,position,presentations});
  }
  if(visibility.filter(v=>v.presentations).length!==n.everVisible ||
      visibility.reduce((sum,v)=>sum+v.presentations,0)!==n.cluePresentations)return;
  const latency:Measurements['latency']=[];
  for(const item of m.latency) {
    if(!item)return;
    const {purpose,responses,responseMs,admissions,waitMs,meteredInputs,peakInputTokens}=item;
    if(!allPurposes.includes(purpose) || ![responses,responseMs,admissions,waitMs,meteredInputs,peakInputTokens].every(v=>Number.isFinite(v)&&v>=0) || meteredInputs>admissions)return;
    latency.push({purpose,responses,responseMs,admissions,waitMs,meteredInputs,peakInputTokens});
  }
  if (n.successfulCompactions>n.compactions || n.successfulCompactions>n.summaryRequests ||
      n.summaryRequests>2*n.compactions || legacy && (n.summaryRequests || n.successfulCompactions || n.sessionRestores)) return;
  // A missing or malformed diagnostic is not a zero and cannot change
  // the validity of an already adjudicated trial.
  const s=m.solverCompaction;
  const progress=s && !legacy && [s.committed,s.followedByMain,s.oneTurnToNext].every(v=>Number.isSafeInteger(v) && v>=0) &&
    s.committed<=n.successfulCompactions && s.followedByMain<=s.committed && s.followedByMain<=n.solverRequests &&
    s.oneTurnToNext<=s.followedByMain && s.oneTurnToNext<=Math.max(0,n.summaryRequests-1);
  const f=m.fileSharing;
  const sharing=f && [f.published,f.listed].every(v=>Number.isSafeInteger(v) && v>=0) && f.published+f.listed<=n.tools;
  const d=m.adviceDelivery;
  const shown=d && [d.automatic,d.manual,d.index].every(v=>Number.isSafeInteger(v) && v>=0 && v<=n.solverRequests);
  return {complete:m.complete,counts:n,visibility,latency,
    ...(!legacy && typeof m.localComplete==='boolean' && {localComplete:m.localComplete}),...(legacy && {piMeasured:false as const}),
    ...(progress && {solverCompaction:{committed:s.committed,followedByMain:s.followedByMain,oneTurnToNext:s.oneTurnToNext}}),
    ...(sharing && {fileSharing:{published:f.published,listed:f.listed}}),
    ...(shown && {adviceDelivery:{automatic:d.automatic,manual:d.manual,index:d.index}})};
}
