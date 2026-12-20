import { calculateContextTokens, compact, convertToLlm, DEFAULT_COMPACTION_SETTINGS, estimateTokens,
  findCutPoint, getLastAssistantUsage, shouldCompact, type SessionMessageEntry } from '@earendil-works/pi-coding-agent';
import type { StreamFn } from '@earendil-works/pi-agent-core';
import type { Message } from '@earendil-works/pi-ai';
import { PI_VERSION } from '../identity.js';
import type { Agent } from '../team/plan.js';
import type { Ref } from '../team/board.js';
import { Calls, Refusal, resultStream } from './calls.js';
import { digest, planOutbound, type Item } from './policy.js';

const settings = Object.freeze({ ...DEFAULT_COMPACTION_SETTINGS });
export function compactionPolicy(contextWindow: number, authorized: boolean, model: string, windowCut=false, summarySpace=false, pageFirst=false) {
  return { pi: PI_VERSION, model, contextWindow, authorized, reserveTokens: settings.reserveTokens,
    keepRecentTokens: settings.keepRecentTokens, maxRequests: 2,
    ...(windowCut && authorized && { windowCut:{purpose:'main',when:'no-cut-after-paging',target:'longest-fitting-pi-suffix',
      ...(pageFirst && {pageFirst:true as const}),
      ...(summarySpace && {summarySpace:{preferredBytes:'maxOutputTokens',fallback:'minimum-envelope'}})} }),
    ...(contextWindow <= settings.reserveTokens + settings.keepRecentTokens &&
      { warning: 'Pi 触发余量与近期消息目标合计不小于窗口，可能没有可移出的完整历史。' }) };
}

// The two fixed prefix messages are always reconstructed by the caller. The
// previous summary is a projection, never a raw entry in the next cut.
export type Checkpoint = {
  session: string; summary: string; firstKeptEntryId: string; offset: number;
  versions: string[]; tokensBefore: number; action: string; board?: Ref[];
};
export type BoardScope = {
  select:(dropped:Message[])=>Ref[];
  current:(refs:Ref[])=>boolean;
};
export function summaryText(checkpoint: Pick<Checkpoint,'summary'|'tokensBefore'>) {
  const { summary, tokensBefore } = checkpoint;
  const item = convertToLlm([{ role:'compactionSummary', summary, tokensBefore, timestamp:0 }])[0];
  const text = item?.role==='user' && Array.isArray(item.content) && item.content[0];
  if (!text || text.type!=='text') throw new Refusal('unverified_adapter');
  return text.text;
}
function entries(messages: Message[], session: string, offset: number) {
  const rows: SessionMessageEntry[] = [];
  for (const [i,message] of messages.entries()) {
    rows.push({type:'message', message, id:digest([session,offset+i,message]),
      timestamp:new Date(message.timestamp).toISOString(), parentId:rows.at(-1)?.id ?? null});
  }
  return rows;
}

// Pi 1.10 exports the usage and estimate primitives, but not estimateContextTokens
// or prepareCompaction. Use the newest billable turn and estimate its suffix.
export function contextTokens(messages: Message[]) {
  const usage = getLastAssistantUsage(entries(messages, '', 0));
  const last = usage ? messages.findLastIndex(m=>m.role==='assistant' && m.usage===usage) : -1;
  return messages.slice(last+1).reduce((n,m)=>n+estimateTokens(m),usage ? calculateContextTokens(usage) : 0);
}

export function cutHistory(messages: Message[], session: string, window: number, overflow: boolean, previous?: Checkpoint,
  fitsSuffix?: (kept: Message[],tokensBefore: number)=>boolean|'minimum', onFit?:()=>void) {
  if (previous && (previous.session!==session || messages[2]?.content!==summaryText(previous)))
    throw new Refusal('authorization');
  const tokensBefore = contextTokens(messages);
  if (!overflow && !shouldCompact(tokensBefore,window,settings)) {
    onFit?.();
    return;
  }
  const start = previous ? 3 : 1;
  const offset = previous?.offset ?? 0;
  const rows = entries(messages.slice(start), session, offset);
  if (previous && rows[0]?.id!==previous.firstKeptEntryId) throw new Refusal('authorization');
  if (!rows.length) return;
  const earliest=rows.findIndex(e=>e.message.role==='assistant');
  const useful=(i:number)=>earliest>=0 && i>earliest && !!rows[i] && rows[i]!.message.role!=='toolResult';
  let point=findCutPoint(rows,0,rows.length,settings.keepRecentTokens);
  let target:number|undefined;
  let minimum=false;
  if (overflow && fitsSuffix && !useful(point.firstKeptEntryIndex) && earliest>=0) {
    // Try the public Pi suffix estimates from longest to shortest. Only Pi
    // chooses the boundary. No monotonicity assumption about wire paging.
    const costs=rows.map(e=>estimateTokens(e.message));
    let recent=costs.reduce((n,c)=>n+c,0);
    const seen=new Set<number>();
    // A split with preceding history makes Pi request a second summary.
    // Never change the number of requests of the first feasible boundary.
    const twoParts=(p:typeof point)=>p.isSplitTurn && p.turnStartIndex>0;
    for (let i=1;i<rows.length;i++) {
      recent-=costs[i-1]!;
      if (!useful(i) || recent<1 || recent>=settings.keepRecentTokens) continue;
      const candidate=findCutPoint(rows,0,rows.length,recent);
      const index=candidate.firstKeptEntryIndex;
      if (!useful(index) || seen.has(index)) continue;
      seen.add(index);
      if (target!==undefined && twoParts(point)!==twoParts(candidate)) continue;
      const fit=fitsSuffix(messages.slice(start+index),tokensBefore);
      if (!fit) continue;
      // Keep the longest minimum fit as a fallback until a preferred fit.
      if (target===undefined || fit===true) {
        point=candidate;
        target=recent;
        minimum=fit==='minimum';
      }
      if (fit===true) break;
    }
  }
  const {firstKeptEntryIndex:cut,turnStartIndex,isSplitTurn}=point;
  const first = rows[cut];
  // The fixed task by itself cannot free space. A tool result is never a boundary.
  if (!first || !useful(cut)) return;
  const dropped = messages.slice(start,start+cut);
  const split = isSplitTurn ? turnStartIndex : cut;
  const action = digest(['pi-summary',session,previous?.action,first.id,rows.slice(0,cut).map(e=>e.id)]);
  return { action, session, offset:offset+cut, dropped, kept:messages.slice(start+cut),...(target!==undefined && {target}),
    ...(minimum && {minimum:true}),
    preparation: { firstKeptEntryId:first.id, tokensBefore,
      settings:target===undefined?settings:{...settings,keepRecentTokens:target}, ...(previous && {previousSummary:previous.summary}),
      messagesToSummarize:dropped.slice(0,split), turnPrefixMessages:dropped.slice(split), isSplitTurn,
      // No Pi filesystem tools are registered. Project file versions live in the evidence ledger.
      fileOps:{read:new Set<string>(), written:new Set<string>(), edited:new Set<string>()} } };
}
type Cut = NonNullable<ReturnType<typeof cutHistory>>;
type Input = {
  calls:Calls; messages:Message[]; previous?:Checkpoint | undefined; agent?:Agent;
  board?:BoardScope; windowCut?:true;
  paging?:{unpagedBytes:number;pagedBytes:number};
  manifest:Item[]; overflow:boolean; enabled:boolean; signal:AbortSignal; protectInput:number;
  valid:()=>boolean; before?:(cut:Cut)=>Promise<void>;
  size:(messages:Message[])=>number;
  commit?:(messages:Message[],checkpoint:Checkpoint)=>void;
};

export async function compactHistory(p:Input) {
  const {calls,agent,previous,messages,signal,manifest,paging}=p;
  const {book,binding}=calls;
  const session=agent?.session??binding.branch;
  const scope=()=>book.state(binding.job);
  const {limits,summarySpace,windowCut,pageFirst}=scope().plan;
  const refs=new Map((previous?.board??[]).map(r=>[digest(r),r]));
  const current=()=>!refs.size || !!p.board?.current([...refs.values()]);
  const permitted=()=>{
    const w=scope();
    return !signal.aborted && p.valid() && current() && book.active(binding).ok && w.rounds < (limits.maxRounds??Infinity) &&
      [agent?.role??'main','compression'].every(purpose=> {
        const grant=w.grants.find(g=>g.purpose===purpose);
        return grant && planOutbound(manifest,grant,w.plan.recipient,grant.purpose,w.at).ok;
      });
  };
  calls.summary(previous && summaryText(previous));
  if (!p.enabled || !permitted() || !messages.some(m=>m.role==='assistant')) return;
  const main=!agent || agent.role==='main';
  const canCut=p.windowCut && windowCut && main;
  const onFit=pageFirst && main && paging ? ()=>calls.trace?.write('paging_before_compaction',
    {session,unpagedBytes:paging.unpagedBytes,pagedBytes:paging.pagedBytes}) : undefined;
  let preferred:string|undefined;
  const cut=cutHistory(messages,session,limits.contextWindow,p.overflow,previous,canCut ? (kept,tokensBefore)=>{
    const fits=(summary:string)=>{
      const content=summaryText({summary,tokensBefore});
      calls.summary(content);
      try {
        return p.size([...messages.slice(0,2),{role:'user',content,timestamp:0},...kept])+limits.maxOutputTokens<=limits.contextWindow;
      } finally { calls.summary(previous && summaryText(previous)); }
    };
    // Retain the original minimum gate even when paging is non-monotonic.
    // One ASCII byte per allowed output token is a local preference only.
    // Neither probe is sent. The actual summary and brief must fit below.
    if (!fits('x')) return false;
    if (!summarySpace) return true;
    preferred??='x'.repeat(limits.maxOutputTokens);
    return fits(preferred) || 'minimum';
  } : undefined,onFit);
  if (!cut) return;
  for (const r of p.board?.select(cut.dropped)??[]) refs.set(digest(r),r);
  if (!current()) return;
  const prefix='compression/'+cut.action+'/';
  if (book.attempts(binding.job).some(a=>a.action.startsWith(prefix))) return;
  const meta={session,action:cut.action,firstKeptEntryId:cut.preparation.firstKeptEntryId,
    ...(cut.target!==undefined && {windowCut:true,keepRecentTokens:cut.target,
      ...(summarySpace && {preferredSummaryBytes:limits.maxOutputTokens,summarySpace:cut.minimum?'minimum':'preferred'})}),
    tokensBefore:cut.preparation.tokensBefore,removed:cut.offset-(previous?.offset??0),
    reason:p.overflow?'window':'threshold'};
  calls.trace?.write('compaction',meta);
  await p.before?.(cut);
  const oldSize=p.size(messages);
  let parts=0;
  const streamFn:StreamFn=async (_model,context)=>{
    if (!permitted() || ++parts>2) throw new Refusal('authorization');
    const reply=await calls.call({action:prefix+parts,purpose:'compression',context,manifest,
      ...(agent && {agent}),protectInput:p.protectInput},signal,permitted);
    if (reply.stopReason!=='stop' || !reply.content.length ||
        reply.content.some(b=>b.type!=='text') || !reply.content.some(b=>b.type==='text' && b.text.trim()))
      throw new Refusal('provider');
    return resultStream(reply);
  };
  let committed=false, committing=false;
  try {
    const result=await compact(cut.preparation,calls.piModel,undefined,undefined,undefined,signal,undefined,
      streamFn,{}, {enabled:false,maxRetries:0,baseDelayMs:0});
    if (!permitted() || !result.summary.trim() || !result.summary.isWellFormed() ||
        result.firstKeptEntryId!==meta.firstKeptEntryId) throw new Refusal('authorization');
    const checkpoint:Checkpoint={session,action:cut.action,offset:cut.offset,firstKeptEntryId:result.firstKeptEntryId,
      tokensBefore:result.tokensBefore,summary:result.summary,
      ...(refs.size && {board:[...refs.values()]}),
      versions:[...new Set([...(previous?.versions??[]),...manifest.flatMap(m=>m.versions??[])])].sort()};
    const content=summaryText(checkpoint);
    const next:Message[]=[...messages.slice(0,2),{role:'user',content,timestamp:0},...cut.kept];
    calls.summary(content);
    const size=p.size(next);
    if (size>=oldSize || size+limits.maxOutputTokens>limits.contextWindow) throw new Refusal('window');
    if (!permitted()) throw new Refusal('authorization');
    committing=true;
    p.commit?.(next,checkpoint);
    committed=true;
    calls.trace?.write('compaction_committed',{...meta,parts,bytes:size,checkpoint:digest(checkpoint)});
    return {messages:next,checkpoint};
  } catch(error) {
    calls.trace?.write('compaction_failed',{...meta,parts,reason:error instanceof Refusal?error.reason:'summary'});
    if (committing || signal.aborted || !book.active(binding).ok || !p.valid() ||
        error instanceof Refusal && ['pending_reconciliation','conflict','archive'].includes(error.reason)) throw error;
    // Only a still-authorized, complete previous transcript may be retried by the caller.
    return;
  } finally {
    if (!committed) calls.summary(previous && summaryText(previous));
  }
}
