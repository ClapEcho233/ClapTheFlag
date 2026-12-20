import { calculateContextTokens, compact, convertToLlm, DEFAULT_COMPACTION_SETTINGS, estimateTokens,
  findCutPoint, getLastAssistantUsage, shouldCompact, type SessionMessageEntry } from '@earendil-works/pi-coding-agent';
import type { StreamFn } from '@earendil-works/pi-agent-core';
import type { Message } from '@earendil-works/pi-ai';
import { PI_VERSION } from '../identity.js';
import type { Agent } from '../team/plan.js';
import type { Ref } from '../team/board.js';
import { Calls, Refusal, resultStream } from './calls.js';
import { digest, planOutbound, type TurnSpace, type Item } from './policy.js';

const settings = Object.freeze({ ...DEFAULT_COMPACTION_SETTINGS });
// The local brief's 1,200-token target is advisory. Pi keeps its own
// format, segment boundaries and output allowance.
const focus='为接手的求解者写短摘要，尽量控制在 1200 token 内。保留关键观察的数值与来源标识、失败条件、未验证的假设和下一项能区分假设的检查。合并历史中的重复信息，省略逐轮复述、长输出和可回查的源码。';
export function compactionPolicy(contextWindow: number, authorized: boolean, model: string, windowCut=false, summarySpace=false, pageFirst=false, briefSummary=false,turnSpace:TurnSpace|false=false,waitForCompression=false,directSummary=false) {
  return { pi: PI_VERSION, model, contextWindow, authorized, reserveTokens: settings.reserveTokens,
    keepRecentTokens: settings.keepRecentTokens, maxRequests: 2,
    ...(directSummary && authorized && {thinking:'disabled' as const}),
    ...(windowCut && authorized && { windowCut:{purpose:'main',when:turnSpace?'overflow-after-paging':'no-cut-after-paging',target:turnSpace==='latest'?'shortest-half-fitting-pi-suffix':'longest-fitting-pi-suffix',
      ...(pageFirst && {pageFirst:true as const}),...(briefSummary && {focus}),
      ...(pageFirst && waitForCompression && {waitForCompression:true as const}),
      ...(turnSpace && {turnSpace:{additionalBytes:'maxOutputTokens',normalCut:true,
        ...(turnSpace!==true && {preferHalfInput:true as const}),
        ...(turnSpace==='latest' && {preferLatest:true as const})}}),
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

type SuffixFit=boolean|'minimum'|'standard';
export function cutHistory(messages: Message[], session: string, window: number, overflow: boolean, previous?: Checkpoint,
  fitsSuffix?: (kept: Message[],tokensBefore: number)=>SuffixFit, onFit?:()=>void, turnSpace:TurnSpace|false=false) {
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
  const latest=turnSpace==='latest' && overflow && !!fitsSuffix;
  const last=latest?rows.findLastIndex(e=>e.message.role==='assistant'):rows.length-1;
  const useful=(i:number)=>earliest>=0 && i>earliest && i<=last && rows[i]!.message.role!=='toolResult';
  let point=findCutPoint(rows,0,rows.length,settings.keepRecentTokens);
  let target:number|undefined;
  const normal=useful(point.firstKeptEntryIndex);
  let fitNormal:SuffixFit|undefined;
  if (turnSpace && overflow && fitsSuffix && normal) {
    fitNormal=fitsSuffix(messages.slice(start+point.firstKeptEntryIndex),tokensBefore);
  }
  let best=fitNormal;
  if (overflow && fitsSuffix && (!normal || latest || turnSpace && fitNormal!==true) && earliest>=0) {
    // Try the public Pi suffix estimates from longest to shortest. Only Pi
    // chooses the boundary. No monotonicity assumption about wire paging.
    const costs=rows.map(e=>estimateTokens(e.message));
    let recent=costs.reduce((n,c)=>n+c,0);
    const seen=new Set<number>();
    // A split with preceding history makes Pi request a second summary.
    // Never change the number of requests of the first feasible boundary.
    const twoParts=(p:typeof point)=>p.isSplitTurn && p.turnStartIndex>0;
    // A valid default cut stays the fallback if it fits. Examine shorter
    // tails only, with the same Pi summary shape and at least one full turn.
    const boundary=normal?point.firstKeptEntryIndex:0;
    for (let i=1;i<rows.length;i++) {
      recent-=costs[i-1]!;
      if (i<=boundary || !useful(i) || recent<1 || recent>=settings.keepRecentTokens) continue;
      const candidate=findCutPoint(rows,0,rows.length,recent);
      const index=candidate.firstKeptEntryIndex;
      if (index<=boundary || !useful(index) || seen.has(index)) continue;
      seen.add(index);
      if ((normal || target!==undefined) && twoParts(point)!==twoParts(candidate)) continue;
      const fit=fitsSuffix(messages.slice(start+index),tokensBefore);
      if (!fit) continue;
      // Only shorten a half-fitting cut when the last complete exchange
      // stays in the suffix. All fallback levels keep the old longest fit.
      if (latest && fit===true && best===true && index<=point.firstKeptEntryIndex) continue;
      if (!best || fit===true || best==='minimum' && fit==='standard') {
        point=candidate;
        target=recent;
        best=fit;
      }
      if (fit===true && !latest) break;
    }
    if (normal && !fitNormal && target===undefined) return;
  }
  const {firstKeptEntryIndex:cut,turnStartIndex,isSplitTurn}=point;
  const first = rows[cut];
  // The fixed task by itself cannot free space. A tool result is never a boundary.
  if (!first || !useful(cut)) return;
  const dropped = messages.slice(start,start+cut);
  const split = isSplitTurn ? turnStartIndex : cut;
  const action = digest(['pi-summary',session,previous?.action,first.id,rows.slice(0,cut).map(e=>e.id)]);
  return { action, session, offset:offset+cut, dropped, kept:messages.slice(start+cut),...(target!==undefined && {target}),
    ...(best==='minimum' && {minimum:true}),...(best==='standard' && {standard:true}),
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
  valid:(expired?:()=>void)=>boolean; finishPair?:true; before?:(cut:Cut)=>Promise<void>;
  size:(messages:Message[])=>number;
  commit?:(messages:Message[],checkpoint:Checkpoint)=>void;
};

export async function compactHistory(p:Input) {
  const {calls,agent,previous,messages,signal,manifest,paging}=p;
  const {book,binding}=calls;
  const session=agent?.session??binding.branch;
  const scope=()=>book.state(binding.job);
  const {limits,summarySpace,windowCut,pageFirst,briefSummary,turnSpace,waitForCompression}=scope().plan;
  const refs=new Map((previous?.board??[]).map(r=>[digest(r),r]));
  const current=()=>!refs.size || !!p.board?.current([...refs.values()]);
  const permitted=(expired?:()=>void)=>{
    const w=scope();
    const clock=p.finishPair?expired:undefined;
    if(signal.aborted || !p.valid(clock) || !current())return false;
    const gate=book.active(binding);
    if(!gate.ok){
      if(gate.reason==='deadline')clock?.();
      return false;
    }
    return w.rounds < (limits.maxRounds??Infinity) &&
      [agent?.role??'main','compression'].every(purpose=> {
        const grant=w.grants.find(g=>g.purpose===purpose);
        return grant && planOutbound(manifest,grant,w.plan.recipient,grant.purpose,w.at).ok;
      });
  };
  calls.summary(previous && summaryText(previous));
  if (!p.enabled || !permitted() || !messages.some(m=>m.role==='assistant')) return;
  const main=!agent || agent.role==='main';
  const canCut=p.windowCut && windowCut && main;
  // The Solver supplies windowCut only after legal pages and the trimmed
  // brief still exceed the real window. Threshold-only summaries stay optional.
  const requiredCompression=waitForCompression && pageFirst && canCut && p.overflow && agent?.role==='main';
  const onFit=pageFirst && main && paging ? ()=>calls.trace?.write('paging_before_compaction',
    {session,unpagedBytes:paging.unpagedBytes,pagedBytes:paging.pagedBytes}) : undefined;
  // An additional output-sized ASCII placeholder tests the space for
  // another exchange under the same wire bound. This is not a token estimate.
  const standardBytes=limits.maxOutputTokens*(turnSpace?2:1);
  // A long tool exchange can consume more than the allowed model output.
  // Split the conservative input allowance between context and new work.
  const preferredBytes=turnSpace==='half' || turnSpace==='latest'?
    Math.max(standardBytes,Math.floor((limits.contextWindow-limits.maxOutputTokens)/2)):standardBytes;
  let preferred:string|undefined,standard:string|undefined;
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
    preferred??='x'.repeat(preferredBytes);
    if (fits(preferred)) return true;
    if (preferredBytes>standardBytes && fits(standard??='x'.repeat(standardBytes))) return 'standard';
    return 'minimum';
  } : undefined,onFit,turnSpace);
  if (!cut) return;
  for (const r of p.board?.select(cut.dropped)??[]) refs.set(digest(r),r);
  if (!current()) return;
  const prefix='compression/'+cut.action+'/';
  if (book.attempts(binding.job).some(a=>a.action.startsWith(prefix))) return;
  const meta={session,action:cut.action,firstKeptEntryId:cut.preparation.firstKeptEntryId,
    ...(turnSpace && canCut && {turnSpace,preferredSummaryBytes:cut.standard?standardBytes:preferredBytes,
      summarySpace:cut.minimum?'minimum':'preferred'}),
    ...(cut.target!==undefined && {windowCut:true,keepRecentTokens:cut.target,
      ...(summarySpace && !turnSpace && {preferredSummaryBytes:limits.maxOutputTokens,summarySpace:cut.minimum?'minimum':'preferred'})}),
    tokensBefore:cut.preparation.tokensBefore,removed:cut.offset-(previous?.offset??0),
    reason:p.overflow?'window':'threshold'};
  calls.trace?.write('compaction',meta);
  await p.before?.(cut);
  const oldSize=p.size(messages);
  let parts=0;
  const streamFn:StreamFn=async (_model,context)=>{
    if (!permitted() || ++parts>2) throw new Refusal('authorization');
    const reply=await calls.call({action:prefix+parts,purpose:'compression',context,manifest,
      ...(agent && {agent}),...(requiredCompression && {requiredCompression:true}),protectInput:p.protectInput},signal,permitted);
    if (reply.stopReason!=='stop' || !reply.content.length ||
        reply.content.some(b=>b.type!=='text') || !reply.content.some(b=>b.type==='text' && b.text.trim()))
      throw new Refusal('provider');
    return resultStream(reply);
  };
  let committed=false, committing=false;
  try {
    const result=await compact(cut.preparation,calls.piModel,undefined,undefined,
      briefSummary && main ? focus : undefined,signal,undefined,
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
