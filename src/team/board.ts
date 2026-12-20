import { digest, integer } from '../runtime/policy.js';
import { readText } from '../material.js';
import { byteSpan, PAGE_BYTES } from '../evidence/traces.js';
import type { Agent } from './plan.js';

export type Ref={id:string;rev:number};
type Range={start:number;end:number};
export type PresentedRef=Ref & {pending?:boolean;advice?:'auto'|'read'|'index';sourceRanges?:Range[]};
export const presented=({id,rev,pending,source}:Ref & {pending?:boolean;source?:{range?:Range}}):PresentedRef=>
  ({id,rev,...(pending && {pending}),...(source && {sourceRanges:source.range?[source.range]:[]})});
export type Paragraph={text:string;basis:Ref[]};
type Kind='source'|'artifact'|'page'|'goal'|'proposal'|'advice'|'dispute'|'disposition'|'attempt'|'fact';
export type RecordItem=Ref & {
  kind:Kind; author:string; title:string; paragraphs:Paragraph[]; links:string[];
  versions:string[]; archived:boolean; branch?:string; target?:Ref; paged?:true;
};
export type View={agent:Agent; versions:string[]; blind?:boolean};
export type BoardState={records:RecordItem[]; consumed:{session:string;item:Ref;advice?:'auto'|'read';sourceRanges?:Range[]}[];
  notices:{session:string;item:Ref;cause:Ref;delivered?:boolean}[]};
export const emptyBoard=():BoardState=>({records:[],consumed:[],notices:[]});
export const reference=({id,rev}:Ref):Ref=>({id,rev});
const equal=(a:Ref,b:Ref)=>a.id===b.id && a.rev===b.rev;
// An authored publication can contain the very interpretation being
// challenged. Only the runtime creates the immutable snapshot namespace.
const objective=(r:RecordItem)=>['source','attempt','fact'].includes(r.kind) ||
  r.kind==='artifact' && r.id.startsWith('snapshot/');
function visible(r:RecordItem,v:View) {
  return (!v.blind || objective(r)) && (!r.branch || r.branch===v.agent.branch) &&
    r.versions.every(x=>v.versions.includes(x));
}

export class Board {
  constructor(readonly state:BoardState) {}
  get(v:View,id:string,rev?:number) {
    const item=this.state.records.findLast(r=>r.id===id && (rev===undefined || r.rev===rev));
    return item && visible(item,v)?item:undefined;
  }
  // A disposition never removes the authored record from manual lookup.
  // Mixed instructions still need a human or agent to inspect the reasons.
  withheldAdvice(v:View,ref:Ref) {
    return this.state.records.some(r=>r.kind==='disposition' && visible(r,v) &&
      (r.title==='reject' || r.title==='defer') && r.paragraphs.some(p=>p.basis.some(x=>equal(x,ref))));
  }
  require(v:View,ref:Ref) {
    const item=this.get(v,readText(ref.id),integer(ref.rev,1));
    if (!item) throw new Error('Unavailable reference');
    return item;
  }
  // Dependencies are pinned. Navigation links resolve on read and cannot
  // grant access or propagate evidence status.
  stale(v:View,refs:Ref[],retiring?:Ref[]) { return !!this.#outdated(v,refs,retiring); }
  #outdated(v:View,refs:Ref[],retiring?:Ref[]) {
    const pending=[...refs],seen=new Set<string>();
    while (pending.length) {
      const ref=pending.pop()!;
      const item=this.get(v,ref.id);
      if (!item || item.rev!==ref.rev || item.archived || retiring?.some(r=>equal(r,ref))) return ref;
      if (seen.has(ref.id)) continue;
      seen.add(item.id);
      for (const p of item.paragraphs) pending.push(...p.basis);
    }
    return undefined;
  }
  write(v:View, input:{kind:Kind;id:string;previous:number;title:string;paragraphs:Paragraph[];
      links?:string[];archived?:boolean;target?:Ref;private?:boolean;paged?:boolean}) {
    const {kind,paragraphs}=input;
    const id=readText(input.id);
    const prior=this.state.records.findLast(r=>r.id===id);
    if (integer(input.previous)!==(prior?.rev??0) || prior && (!visible(prior,v) || prior.kind!==kind ||
        prior.author!==v.agent.session)) throw new Error('Revision conflict');
    if (kind==='page' && v.agent.role!=='management' ||
        ['artifact','dispute'].includes(kind) && v.agent.role!=='main') throw new Error('Role mismatch');
    const refs=paragraphs.flatMap(p=>p.basis);
    for (const ref of [...refs,...(input.target?[input.target]:[])]) {
      const item=this.require(v,ref);
      if (item.branch && !input.private) throw new Error('Restricted basis');
    }
    const item:RecordItem={id,rev:input.previous+1,kind,author:v.agent.session,title:readText(input.title),
      paragraphs:paragraphs.map(p=>({text:kind==='source' || kind==='artifact'?p.text:readText(p.text),
        basis:p.basis.map(reference)})),
      versions:[...v.versions],links:[...new Set(input.links??[])].map(readText),archived:!!input.archived,
      ...(kind==='source' && (prior?.paged || input.paged) && {paged:true}),
      ...(input.private && {branch:v.agent.branch}),...(input.target && {target:reference(input.target)})};
    this.state.records.push(item);
    if (prior) {
      const invalid=[reference(prior)];
      for (const record of this.state.records) {
        if (record===item) continue;
        if (record.paragraphs.some(p=>p.basis.some(r=>invalid.some(x=>equal(x,r))))) invalid.push(reference(record));
      }
      for (const use of this.state.consumed) if (invalid.some(x=>equal(x,use.item)))
        this.state.notices.push({session:use.session,item:use.item,cause:reference(prior)});
    }
    return reference(item);
  }
  record(v:View,kind:Kind,title:string,text:string,basis:Ref[]=[],target?:Ref,paged=false) {
    const id=kind+'/'+digest([v.agent.session,title,text,basis,target]);
    const prior=this.get(v,id);
    return prior?reference(prior):this.write(v,{kind,id,previous:0,title,paragraphs:[{text,basis}],paged,...(target&&{target})});
  }
  read(v:View,query:{id?:string;rev?:number;query?:string;start?:number;end?:number;full?:boolean}={}) {
    const range=query.start!==undefined || query.end!==undefined;
    const explicit=range || query.full===true;
    if(explicit && (!query.id || query.query || range && query.full))throw new Error('Invalid source request');
    const items:RecordItem[]=[];
    const seen=new Set<string>();
    const queue=query.id?[query.id]:[...new Set(this.state.records.map(r=>r.id))];
    for (const id of queue) {
      if (seen.has(id)) continue;
      seen.add(id);
      const item=this.get(v,id,id===query.id?query.rev:undefined);
      if (!item || !query.id && item.archived) continue;
      if (query.id) queue.push(...item.links);
      items.push(item);
    }
    return items.flatMap(item=>{
      const {paragraphs,versions,branch,links,paged,...meta}=item;
      const history=query.rev!==undefined && query.id===item.id;
      const body=paragraphs.map(p=>{
        const stale=this.stale(v,p.basis);
        return stale && !history?{pending:true}:{...p,pending:stale};
      });
      if (query.query && !JSON.stringify([meta.title,body]).includes(query.query)) return [];
      const pending=body.some(p=>p.pending) || history && this.stale(v,[item]);
      const direct=explicit && query.id===item.id;
      if(direct && !paged)throw new Error('Not a paged source');
      let source:{encoding:'utf-8';bytes:number;pageBytes:number;range?:Range}|undefined;
      if(paged){
        const p=body[0];
        if(!p || !('text' in p) || body.length!==1)throw new Error('Source unavailable');
        // Offsets refer only to the approved, redacted text on this board.
        const bytes=Buffer.byteLength(p.text);
        if(bytes>PAGE_BYTES || direct){
          source={encoding:'utf-8',bytes,pageBytes:PAGE_BYTES};
          if(direct && range){
            const start=query.start??0,end=query.end??Math.min(bytes,start+PAGE_BYTES);
            if(!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start<0 || end<=start ||
               end>bytes || end-start>PAGE_BYTES)throw new Error('Invalid source range');
            const page=byteSpan(Buffer.from(p.text),start,end);
            if(!page.text)throw new Error('Empty source range');
            source.range={start:page.start,end:page.end};
            p.text=page.text;
          }else if(direct)source.range={start:0,end:bytes};
        }
      }
      const result={...meta,...(pending && !history && {title:'待核对'}),pending,history,links:links.filter(id=>!!this.get(v,id)),
        ...(source && {source}),...(query.id && (!source || source.range) && {paragraphs:body}),
        classification:objective(item)?item.kind:'author_opinion'};
      return [result];
    });
  }
  #newReads(session:string,refs:PresentedRef[],view?:View) {
    const consumed:BoardState['consumed']=[],notices:BoardState['notices']=[];
    for(const r of refs) {
      if(this.state.consumed.some(x=>x.session===session && equal(x.item,r)) ||
          consumed.some(x=>equal(x.item,r)))continue;
      const user={session,item:reference(r)};
      consumed.push(user);
      // A request can wait for admission after the payload was assembled.
      // Only its confirmed delivery makes it a consumer of that revision.
      // An explicitly historical read already warns about stale evidence.
      // Keep its consumer, without manufacturing a new invalidation.
      const changed=view && !r.pending && this.#outdated(view,[r]);
      if(changed && view && this.get(view,changed.id,changed.rev))
        notices.push({...user,cause:reference(changed)});
    }
    return {consumed,notices};
  }
  // A paused reader may first receive the old revision after it changed.
  // Preview corrections without acknowledging a request that might never leave.
  notices(session:string,refs:PresentedRef[],view:View) {
    return [...this.state.notices.filter(n=>n.session===session && !n.delivered),
      ...this.#newReads(session,refs,view).notices];
  }
  consume(session:string,refs:PresentedRef[],view?:View,issued:BoardState['notices']=[]) {
    const delta=this.#newReads(session,refs,view);
    this.state.consumed.push(...delta.consumed);
    // Keep the revision for invalidation even when only its index arrived.
    for(const r of refs)if(r.sourceRanges){
      const use=this.state.consumed.find(x=>x.session===session && equal(x.item,r))!;
      const ranges:Range[]=[];
      for(const span of [...(use.sourceRanges??[]),...r.sourceRanges].sort((a,b)=>a.start-b.start)){
        const last=ranges.at(-1);
        if(last && span.start<=last.end)last.end=Math.max(last.end,span.end);
        else ranges.push({...span});
      }
      use.sourceRanges=ranges;
    }
    // A title in the index is not the body. Upgrade a prior read only after
    // the complete answer was present in an actually submitted request.
    for (const r of refs) if (r.advice) {
      const use=this.state.consumed.find(x=>x.session===session && equal(x.item,r))!;
      if(r.advice==='index'){
        if(use.advice==='auto')use.advice='read';
      }else use.advice=r.advice==='auto' && delta.consumed.includes(use)?'auto':'read';
    }
    this.state.notices.push(...delta.notices);
    for(const n of this.state.notices) if(n.session===session && !n.delivered &&
        issued.some(i=>i.session===session && equal(i.item,n.item) && equal(i.cause,n.cause)))n.delivered=true;
  }
}

export type EventKind='help'|'handoff'|'end'|'dispute'|'invalidated'|'judgment'|'goal'|'artifact'|'fact'|'state'|'activity'|'review'|'progress';
export type Change={key:string;kind:EventKind;session:string;object?:string;detail?:string;classification?:'author_opinion'};
export type InboxState={events:(Change & {seq:number;status:'pending'|'handled'|'deferred';reason?:string})[];
  subscriptions:string[]; afterSec?:number; afterMicros?:number; at:number; cost:number; activity:number; checked:number};
export const emptyInbox=(at:number):InboxState=>({events:[],subscriptions:[],at,cost:0,activity:0,checked:0});
export class Inbox {
  constructor(readonly state:InboxState) {}
  push(change:Change) {
    const s=this.state;
    const prior=s.events.find(e=>e.key===change.key);
    if (prior) return prior.seq;
    const seq=s.events.length+1;
    if (change.kind==='activity') s.activity=seq;
    s.events.push({...change,seq,status:'pending'});
    return seq;
  }
  wake(now:number,cost:number,o:{reviewSec:number;reviewMicros:number}) {
    const s=this.state;
    const elapsed=now-s.at,spent=cost-s.cost;
    const subscribed=elapsed>=(s.afterSec??Infinity)*1000 || spent>=(s.afterMicros??Infinity);
    if (s.activity>s.checked && (subscribed || elapsed>=o.reviewSec*1000 || spent>=o.reviewMicros))
      this.push({key:'review/'+s.checked,kind:'review',session:'system',detail:subscribed?'subscription':'interval'});
    const pending=s.events.filter(e=>e.status==='pending');
    // Explicit progress rides the next wake. Even a matching subscription
    // cannot turn a status update into an extra management request.
    const needed=pending.some(e=>e.kind!=='progress' && (['help','handoff','end','dispute','invalidated','review'].includes(e.kind) ||
      s.subscriptions.includes(e.kind) || e.object && s.subscriptions.includes(e.object)));
    return needed?[...pending,...s.events.filter(e=>e.status==='deferred')]:[];
  }
  // Only acknowledge the actual snapshot. Events committed while processing
  // it remain pending and are matched against the new subscriptions.
  acknowledge(ids:number[],subscriptions:string[],defer:number[],reason:string,now:number,cost:number,progress?:{afterSec?:number;afterMicros?:number}) {
    const s=this.state;
    const seen=new Set(ids);
    if (defer.some(i=>!seen.has(i)) || defer.length && !reason.trim()) throw new Error('Invalid deferral');
    for (const e of s.events) if (seen.has(e.seq)) {
      if (defer.includes(e.seq)) { e.status='deferred'; e.reason=reason; }
      else { e.status='handled'; delete e.reason; }
      s.checked=Math.max(s.checked,e.seq);
    }
    s.subscriptions=[...new Set(subscriptions)];
    if (progress) {
      delete s.afterSec;delete s.afterMicros;
      if (progress.afterSec) s.afterSec=integer(progress.afterSec,1);
      if (progress.afterMicros) s.afterMicros=integer(progress.afterMicros,1);
    }
    s.at=now;
    s.cost=cost;
  }
}
