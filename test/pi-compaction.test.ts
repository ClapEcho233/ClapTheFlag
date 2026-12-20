import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DEFAULT_COMPACTION_SETTINGS, findCutPoint, shouldCompact, type SessionMessageEntry} from '@earendil-works/pi-coding-agent';
import {normalizeContext,fauxAssistantMessage, fauxToolCall} from '@earendil-works/pi-ai';
import {Calls, type Supplier} from '../src/runtime/calls.js';
import {compactHistory, contextTokens, cutHistory, summaryText} from '../src/runtime/context.js';
import {preview, resolveOptions} from '../src/preview.js';
import {check,lab, scope, usage} from './runtime-lab.js';
import {digest} from '../src/runtime/policy.js';
import {benchRecipe} from '../src/experiment/bench.js';
import {localFlash,profile} from '../src/provider/plan.js';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {start,turn,large,split,options,user,size} from './compaction-crash.js';
import {Ledger} from '../src/runtime/ledger.js';

test('T42 Pi preview pins settings and old options cannot enable real sends',()=>{
  assert.deepEqual(preview().compaction,{authorized:false,contextWindow:128000,model:'note@1',pi:'1.10.0',
    reserveTokens:16384,keepRecentTokens:20000,maxRequests:2});
  assert.ok(preview({contextWindow:16000,allowCompaction:true}).compaction.warning);
  assert.throws(()=>resolveOptions({modelCompression:false}));
  assert.throws(()=>benchRecipe({settings:['context'],route:'raccoon',paired:false,totalMicros:1,
    capMicros:1,expires:2000000000000,maxSubmissions:1} as unknown as Parameters<typeof benchRecipe>[0]));
  const plan=profile('raccoon');
  assert.equal(plan.preview.model,'sn-deepseek-v4-1-flash-1214');
  assert.equal(plan.preview.recipient,'http://127.0.0.1:7863/v1/chat/completions#sn-deepseek-v4-1-flash-1214');
  assert.equal(plan.preview.recipient,localFlash.baseUrl+'/chat/completions#'+localFlash.id);
  assert.equal(plan.preview.currency,'TOK');
  assert.equal(plan.preview.reserve.micros,plan.preview.reserve.tokens);
});

test('T42 Pi usage plus trailing results, exact threshold, actual window and complete pairing',()=>{
  const messages=structuredClone(large);
  const assistant=messages.findLast(m=>m.role==='assistant')!;
  assistant.usage.totalTokens=42000;
  const tokens=contextTokens(messages);
  assert.equal(tokens,42000+2*Math.ceil(('recent '.length+40200)/4));
  const boundary=tokens+DEFAULT_COMPACTION_SETTINGS.reserveTokens;
  for(const delta of [-1,0,1]){
    assert.equal(!!cutHistory(messages,'s',boundary+delta,false),
      shouldCompact(tokens,boundary+delta,DEFAULT_COMPACTION_SETTINGS));
  }
  const cut=cutHistory(messages,'s',boundary,true)!;
  const entries:SessionMessageEntry[]=messages.slice(1).map((message,i)=>({
    id:digest(['s',i,message]),type:'message',parentId:null,message,timestamp:new Date(0).toISOString()}));
  const ref=findCutPoint(entries,0,entries.length,20000);
  assert.equal(cut.preparation.firstKeptEntryId,entries[ref.firstKeptEntryIndex]!.id);
  assert.deepEqual(cut.kept,messages.slice(-3));
  assert.deepEqual(cut.preparation.turnPrefixMessages,messages.slice(1,-3));
  assert.equal(cutHistory(start,'s',1,true),undefined);
  assert.equal(cutHistory([...start,...turn('only',86000)],'s',1,true),undefined);
});

test('T42 windowCut tests only complete Pi suffixes, longest first, after the normal cut fails',()=>{
  const rows=[...start,...turn('first',10),...turn('middle',10,2),...turn('last',10,2)];
  const never=()=>assert.fail('Unexpected fallback');
  assert.equal(cutHistory(rows,'s',128000,true),undefined);
  assert.equal(cutHistory(rows,'s',128000,false,undefined,never),undefined);
  assert.equal(cutHistory([...start,...turn('only',10)],'s',128000,true,undefined,never),undefined);
  assert.deepEqual(cutHistory(large,'s',128000,true,undefined,never),cutHistory(large,'s',128000,true));
  for(const max of [0,3,6]){
    const sizes:number[]=[];
    const cut=cutHistory(rows,'s',128000,true,undefined,kept=>{
      sizes.push(kept.length);
      assert.deepEqual(kept,rows.slice(-kept.length));
      assert.equal(kept[0]!.role,'assistant');
      return kept.length<=max;
    });
    assert.deepEqual(sizes,max===6?[6]:[6,3]);
    if(!max){assert.equal(cut,undefined);continue;}
    assert.ok(cut && cut.target && cut.target<20000);
    assert.deepEqual(cut.kept,rows.slice(-max));
    const entries:SessionMessageEntry[]=rows.slice(1).map((message,i)=>({
      id:String(i),type:'message',parentId:null,message,timestamp:new Date(0).toISOString()}));
    assert.equal(findCutPoint(entries,0,entries.length,cut.target).firstKeptEntryIndex,cut.offset);
  }
});

test('T42 summarySpace prefers a fitting Pi suffix without changing a split request count',()=>{
  const rows=[...start,...turn('first',10),...turn('middle',10,2),...turn('last',10,2)];
  const baseline=cutHistory(rows,'s',128000,true,undefined,()=>true)!;
  const fallback=cutHistory(rows,'s',128000,true,undefined,()=>'minimum')!;
  assert.equal(fallback.action,baseline.action);
  assert.deepEqual(fallback.preparation,baseline.preparation);
  assert.deepEqual(fallback.kept,rows.slice(-6));
  const smaller=cutHistory(rows,'s',128000,true,undefined,kept=>kept.length===3 || 'minimum')!;
  assert.deepEqual(smaller.kept,rows.slice(-3));
  assert.deepEqual(smaller.dropped,rows.slice(1,-3));
  // A later user turn can turn a one-part cut into two Pi requests. Even
  // when that later cut would have room, preserve the one-part baseline.
  const next=[...start,...turn('first',10),user('later'),...turn('second',10),...turn('last',10)];
  const normal=cutHistory(next,'s',128000,true,undefined,()=>true)!;
  const result=cutHistory(next,'s',128000,true,undefined,kept=>kept[0]?.role==='user'?'minimum':true)!;
  assert.equal(normal.kept[0]?.role,'user');
  assert.equal(result.action,normal.action);
  assert.equal(result.preparation.isSplitTurn,false);
});

test('P1 T42 summarySpace rechecks the byte boundary, handoff, grant and protected balance',async t=>{
  const rows=[...start,...turn('first',10),...turn('middle',10),...turn('last',10)];
  for (const mode of ['exact','one-over','changed-brief','withdrawn','budget'] as const) {
    const plan=scope();
    plan.estimateCurrency='TOK';
    plan.features=resolveOptions({allowCompaction:true});
    plan.summarySpace=plan.windowCut=true;
    const {maxOutputTokens:output,contextWindow:window}=plan.limits;
    if(mode==='budget')plan.limits.job.micros=output+500;
    const {book,binding}=lab(t,plan);
    let sends=0,commits=0,extra=0;
    const calls=new Calls(book,binding,({request})=>{
      assert.equal(request.purpose,'compression');
      assert.equal(request.output,output);
      sends++;
      return {reply:fauxAssistantMessage('short'),usage:usage(7)};
    });
    const full=summaryText({summary:'x'.repeat(output),tokensBefore:contextTokens(rows)});
    const run=()=>compactHistory({...options(calls,rows),windowCut:true,
      size:messages=>{
        if(messages===rows)return window;
        const difference=Buffer.byteLength(String(messages[2]!.content))-Buffer.byteLength(full);
        const change=messages.length===5?-output:mode==='one-over'?1:0;
        return window-output+difference+change+extra;
      },
      before:async()=>{
        if(mode==='changed-brief')extra=2*output;
        if(mode==='withdrawn')book.revoke(binding.job,'compression');
      },
      commit:()=>{commits++;}});
    const result=await run();
    if(mode==='exact'||mode==='one-over') {
      assert.deepEqual(result?.messages.slice(3),rows.slice(mode==='exact'?-4:-2));
      assert.equal(commits,1);
      assert.equal(await run(),undefined);
    } else {
      assert.equal(result,undefined);
      assert.equal(commits,0);
    }
    assert.equal(sends,mode==='withdrawn'||mode==='budget'?0:1);
    assert.equal(book.state(binding.job).rounds,0);
    assert.equal(book.balance(binding.job).micros.available,plan.limits.job.micros!-7*sends);
  }
});

test('P1 T42 split summary requests are sequential, separately charged and merged once',async t=>{
  const {book,reader,binding}=lab(t);
  const sent:Parameters<Supplier>[0][]=[];
  const calls=new Calls(book,binding,p=>{
    sent.push(p);
    const rows=reader.attempts(binding.job);
    assert.equal(rows.length,sent.length);
    assert.equal(rows.at(-1)?.stage,'sent');
    assert.ok(rows.slice(0,-1).every(r=>r.stage==='settled' && r.delivered));
    return {reply:fauxAssistantMessage('checkpoint '+sent.length),usage:usage(10)};
  });
  const result=await compactHistory(options(calls,split));
  assert.equal(sent.length,2);
  assert.ok(result);
  for (const {context,request} of sent) {
    assert.deepEqual(context.messages.map(m=>m.role),['system','user']);
    assert.equal(request.purpose,'compression');
    assert.doesNotMatch(JSON.stringify(context),/recent|Fixed task constraints|toolsAdded/);
  }
  assert.match(JSON.stringify(sent[0]!.context),/early/);
  assert.doesNotMatch(JSON.stringify(sent[0]!.context),/new question/);
  assert.match(JSON.stringify(sent[1]!.context),/new question/);
  assert.doesNotMatch(JSON.stringify(sent[1]!.context),/Original question/);
  assert.match(result.checkpoint.summary,/checkpoint 1[\s\S]*Turn Context[\s\S]*checkpoint 2/);
  assert.equal(result.messages[2]?.content,summaryText(result.checkpoint));
  assert.deepEqual(result.messages.slice(3),split.slice(-3));
  assert.equal(reader.state(binding.job).rounds,0);
  assert.equal(reader.balance(binding.job).micros.settled,3500000-20);
  assert.equal(await compactHistory(options(calls,split)),undefined);
  assert.equal(sent.length,2);
});

test('T42 repeated compaction consumes the previous tail and summary, never a different session',async t=>{
  const {book,binding}=lab(t);
  const sent:string[]=[];
  const calls=new Calls(book,binding,({context})=>{
    sent.push(JSON.stringify(context));
    return {reply:fauxAssistantMessage('proof '+sent.length),usage:usage(5)};
  });
  const first=await compactHistory(options(calls,large));
  assert.ok(first);
  const next=[...first.messages,...turn('another',40200,2)];
  const second=await compactHistory(options(calls,next,first.checkpoint));
  assert.ok(second);
  assert.equal(sent.length,2);
  assert.match(sent[1]!,/previous-summary/);
  assert.match(sent[1]!,/proof 1/);
  assert.match(sent[1]!,/recent/);
  assert.doesNotMatch(sent[1]!,/another|early/);
  assert.equal(second.messages[1]?.content,start[1]?.content);
  assert.deepEqual(second.messages.slice(3),next.slice(-3));
  assert.throws(()=>cutHistory(next,'wrong',100000,true,first.checkpoint),/authorization/);
  const changed=structuredClone(next);
  changed.splice(3,1);
  assert.throws(()=>cutHistory(changed,binding.branch,100000,true,first.checkpoint),/authorization/);
});

for (const mode of ['off','denied','source','capped','cancel','revoked','blank','tool','too-big','unknown','no-saving','commit'] as const)
test('P2 T42 incomplete summaries never advance the checkpoint / '+mode,async t=>{
  const plan=scope();
  if(mode==='denied')plan.grants=plan.grants.filter(g=>g.purpose!=='compression');
  if(mode==='source')plan.grants.find(g=>g.purpose==='compression')!.versions=[];
  if(mode==='capped')plan.limits.maxRounds=1;
  const {book,binding}=lab(t,plan);
  let sends=0,committed=false;
  const calls=new Calls(book,binding,({request})=>{
    if(request.purpose==='main')return {reply:fauxAssistantMessage('done'),usage:usage()};
    sends++;
    if(sends===2 && mode==='revoked')book.revoke(binding.job,'compression');
    if(sends===2 && mode==='cancel')book.stop(binding.job,'cancelled');
    if(sends===2 && mode==='tool')return {reply:fauxAssistantMessage(fauxToolCall('bad',{}),{stopReason:'toolUse'}),usage:usage()};
    return {reply:fauxAssistantMessage(sends===2 && mode==='blank'?'   ':'draft'),usage:sends===2 && mode==='unknown'?null:usage(8)};
  });
  if (mode==='capped')await calls.call({purpose:'main',action:'paid',manifest:[{category:'prompt',versions:['v1']}],
    context:normalizeContext({messages:[user('task')]})});
  const run=()=>compactHistory({...options(calls,split),enabled:mode!=='off',
    size:ms=>ms===split?size(ms):mode==='too-big'?100000:mode==='no-saving'?size(split):size(ms),
    commit:()=>{if(mode==='commit')throw new Error('storage failure');committed=true;}});
  if(mode==='cancel'||mode==='unknown'||mode==='commit')await assert.rejects(run());
  else assert.equal(await run(),undefined);
  assert.equal(committed,false);
  assert.equal(sends,['off','denied','source','capped'].includes(mode)?0:2);
  if(sends) {
    assert.equal(book.attempts(binding.job)[0]?.actual?.micros,8);
    if(mode==='unknown')assert.equal(book.attempts(binding.job)[1]?.stage,'pending_reconciliation');
    assert.equal(await run(),undefined);
    assert.equal(sends,2);
  }
});

for (const at of ['first','in-flight','pre-commit','committed']) {
  test('P2 T42 SIGKILL at split Pi summary / '+at,async t=>{
    const {db,plan,binding}=lab(t);
    const child=spawnSync(process.execPath,[fileURLToPath(new URL('./compaction-crash.js',import.meta.url)),db,plan.job,at],
      {encoding:'utf8',timeout:15000});
    assert.ifError(child.error);
    assert.equal(child.signal,'SIGKILL',child.stderr);
    const book=new Ledger(db,()=>102);
    t.after(()=>book.close());
    const resume=book.resume(plan.job,binding.epoch,check);
    const rows=book.attempts(plan.job);
    const pending=at==='in-flight';
    assert.equal(resume.decision,pending?'reverify':'resume');
    assert.equal(rows.length,at==='first'?1:2);
    assert.ok(rows.every((a,i)=>a.purpose==='compression' && a.action.endsWith('/'+(i+1))));
    assert.equal(rows[0]!.actual?.micros,10);
    assert.equal(rows[0]!.delivered,true);
    assert.equal(rows.at(-1)?.stage,pending?'pending_reconciliation':'settled');
    assert.equal(book.balance(plan.job).micros.available,3500000-10-(pending?rows[1]!.upper.micros:rows.length===2?10:0));
    const state=book.state(plan.job);
    assert.equal(state.rounds,0);
    assert.equal(!!state.checkpoint.history,at==='committed');
    const refused=new Calls(book,resume.binding,()=>assert.fail('replayed part'),()=>102);
    assert.equal(await compactHistory(options(refused,split)),undefined);
    assert.equal(book.attempts(plan.job).length,rows.length);
    assert.equal(book.state(plan.job).checkpoint.history,state.checkpoint.history);
  });
}

test('T42 briefSummary adds only an optional focus to both Pi segments',async t=>{
  const seen:string[][]=[];
  for (const on of [false,true]){
    const plan=scope();
    plan.estimateCurrency='TOK';
    plan.features=resolveOptions({allowCompaction:true});
    plan.windowCut=true;
    if (on) Object.assign(plan,{briefSummary:true});
    const {book,binding}=lab(t,plan);
    const sent:string[]=[];
    const calls=new Calls(book,binding,({context,request})=>{
      assert.equal(request.purpose,'compression');
      assert.equal(request.output,plan.limits.maxOutputTokens);
      sent.push(JSON.stringify(context.messages.map(m=>m.content)));
      return {reply:fauxAssistantMessage('checkpoint '+sent.length),usage:usage(11)};
    });
    const result=await compactHistory(options(calls,split));
    assert.ok(result);
    assert.equal(sent.length,2);
    assert.ok(sent.every(m=>m.includes('失败条件')===on));
    assert.doesNotMatch(JSON.stringify(result.messages),/失败条件/);
    seen.push(sent);
  }
  assert.ok(seen[1]!.every((m,i)=>m.length>seen[0]![i]!.length));
});

test('T42 turnSpace checks even a useful Pi boundary and leaves the old switch untouched',()=>{
  const many=[...start,...turn('old',39000),...turn('wide',25000),...turn('tail',38000)];
  const normal=cutHistory(many,'s',128000,true)!;
  assert.deepEqual(normal.kept,many.slice(-4));
  assert.deepEqual(cutHistory(many,'s',128000,true,undefined,()=>assert.fail('old path')),normal);
  const calls:number[]=[];
  const next=cutHistory(many,'s',128000,true,undefined,kept=>{
    calls.push(kept.length);
    return kept.length===2 || 'minimum';
  },undefined,true)!;
  assert.deepEqual(calls,[4,2]);
  assert.deepEqual(next.kept,many.slice(-2));
  assert.ok(next.target && next.target<20000);
  assert.deepEqual(next.dropped,many.slice(1,-2));
  assert.equal(next.preparation.isSplitTurn,normal.preparation.isSplitTurn);
  assert.equal(cutHistory(many,'s',128000,true,undefined,()=>false,undefined,true),undefined);
  const fallback=cutHistory(many,'s',128000,true,undefined,()=>'minimum',undefined,true)!;
  assert.equal(fallback.action,normal.action);
  const later=[...start,...turn('old',39000),user('more'),...turn('wide',25000),...turn('tail',38000)];
  const original=cutHistory(later,'s',128000,true)!;
  const preferred=cutHistory(later,'s',128000,true,undefined,()=>true,undefined,true)!;
  assert.equal(original.action,preferred.action);
  assert.deepEqual(original.kept,preferred.kept);
});

test('T42 latest keeps the shortest fitting complete Pi suffix without dropping the final exchange',()=>{
  const rows=[...start,...turn('old',39000),...turn('middle',25000),...turn('tail',19000,2)];
  const cut=(mode:'half'|'latest',fits:(kept:typeof rows)=>boolean|'standard'|'minimum')=>
    cutHistory(rows,'s',128000,true,undefined,fits,undefined,mode)!;
  const half=cut('half',()=>true);
  const latest=cut('latest',()=>true);
  assert.ok(half.kept.length>latest.kept.length);
  assert.deepEqual(latest.kept,rows.slice(-3));
  assert.deepEqual(latest.dropped,rows.slice(1,-3));
  assert.equal(latest.preparation.isSplitTurn,half.preparation.isSplitTurn);
  for(const fallback of [false,'minimum','standard'] as const){
    const trial=cut('latest',kept=>kept.length===3?fallback:true);
    assert.equal(trial.action,half.action);
  }
  assert.equal(cut('latest',()=>'standard').action,cut('half',()=>'standard').action);
  assert.equal(cut('latest',()=>false),undefined);
  const extra=[...rows,user('x'.repeat(85000))];
  assert.equal(cutHistory(extra,'s',128000,true,undefined,()=>true,undefined,'half')?.kept[0]?.role,'user');
  assert.equal(cutHistory(extra,'s',128000,true,undefined,()=>true,undefined,'latest'),undefined);
  const later=[...start,...turn('old',39000),user('next'),...turn('middle',25000),...turn('tail',38000)];
  const old=cutHistory(later,'s',128000,true,undefined,()=>true,undefined,'half')!;
  const same=cutHistory(later,'s',128000,true,undefined,()=>true,undefined,'latest')!;
  assert.equal(old.action,same.action);
});

test('P1 T42 latest fits another synthetic exchange with one Pi summary and the same output allowance',async t=>{
  const rows=[...start,...turn('older',36000),...turn('prior',36000),...turn('middle',16000),...turn('tail',16000)];
  for(const mode of ['half','latest'] as const){
    const p=scope();
    p.features=resolveOptions({allowCompaction:true});
    p.estimateCurrency='TOK';
    p.grants=p.grants.filter(g=>g.purpose==='main'||g.purpose==='compression');
    Object.assign(p.limits,{contextWindow:128000,maxOutputTokens:16384});
    p.windowCut=p.summarySpace=p.pageFirst=true;
    p.turnSpace=mode;
    p.family={id:'family',plan:p.global,freshOnly:true};
    const {book,binding}=lab(t,p);
    let sends=0;
    const calls=new Calls(book,binding,({request})=>{
      assert.equal(request.purpose,'compression');
      assert.equal(request.output,16384);
      assert.ok(request.output+request.input<=128000);
      sends++;
      return {reply:fauxAssistantMessage('s'.repeat(4000)),usage:usage(5)};
    });
    const bytes=(messages:typeof rows)=>size(messages)+12000;
    const fits=(messages:typeof rows)=>bytes(messages)+16384<=128000;
    assert.ok(!fits(rows));
    const result=await compactHistory({...options(calls,rows),windowCut:true,size:bytes});
    assert.ok(result);
    assert.equal(sends,1);
    assert.deepEqual(result.messages.slice(3),rows.slice(mode==='latest'?-2:-4));
    assert.ok(fits(result.messages));
    assert.equal(fits([...result.messages,...turn('next',68000)]),mode==='latest');
    assert.equal(book.state(binding.job).rounds,0);
    assert.equal(book.attempts(binding.job)[0]!.stage,'settled');
  }
});

test('P1 T42 turnSpace prefers one extra output envelope and still checks actual bytes after handoff',async t=>{
  const rows=[...start,...turn('old',39000),...turn('wide',25000),...turn('tail',38000)];
  for(const mode of ['exact','over','late','all-tight'] as const){
    const p=scope();
    p.features=resolveOptions({allowCompaction:true});
    p.estimateCurrency='TOK';
    p.grants=p.grants.filter(g=>g.purpose==='main'||g.purpose==='compression');
    p.windowCut=p.summarySpace=p.pageFirst=p.turnSpace=true;
    p.family={id:'family',plan:p.global,freshOnly:true};
    const {book,binding}=lab(t,p);
    const {contextWindow:window,maxOutputTokens:output}=p.limits;
    let sends=0,extra=0,commits=0;
    const calls=new Calls(book,binding,({request})=>{
      assert.equal(request.output,output);
      sends++;
      return {reply:fauxAssistantMessage('compact'),usage:usage(5)};
    });
    const full=summaryText({summary:'x'.repeat(2*output),tokensBefore:contextTokens(rows)});
    const candidate=await compactHistory({...options(calls,rows),windowCut:true,
      size:m=>{
        if(m===rows)return window;
        const d=Buffer.byteLength(String(m[2]!.content))-Buffer.byteLength(full);
        const delta=mode==='all-tight'?1:m.length===5?-output:mode==='exact'?0:1;
        return window-output+d+delta+extra;
      },
      before:async()=>{if(mode==='late')extra=window;},
      commit:()=>{commits++;}});
    assert.equal(sends,1);
    assert.equal(commits,mode==='late'?0:1);
    if(mode!=='late')assert.deepEqual(candidate?.messages.slice(3),rows.slice(mode==='over'?-2:-4));
    assert.equal(book.state(binding.job).rounds,0);
  }
});

test('P1 T42 half input space can host another long exchange and falls back to the previous reserve',async t=>{
  const rows=[...start,...turn('old',39000),...turn('wide',25000),...turn('tail',38000)];
  for(const [mode,fixed,kept] of [[true,12000,4],['half',12000,2],['half',25500,2],['half',43000,4]] as const){
    const p=scope();
    p.features=resolveOptions({allowCompaction:true});
    p.estimateCurrency='TOK';
    p.grants=p.grants.filter(g=>g.purpose==='main'||g.purpose==='compression');
    Object.assign(p.limits,{contextWindow:128000,maxOutputTokens:16384});
    p.windowCut=p.summarySpace=p.pageFirst=true;
    p.turnSpace=mode;
    p.family={id:'family',plan:p.global,freshOnly:true};
    const {book,binding}=lab(t,p);
    let sends=0;
    const calls=new Calls(book,binding,({request})=>{
      assert.equal(request.output,p.limits.maxOutputTokens);
      sends++;
      return {reply:fauxAssistantMessage('compact'),usage:usage(5)};
    });
    const bytes=(m:typeof rows)=>size(m)+fixed;
    const fits=(m:typeof rows)=>bytes(m)+p.limits.maxOutputTokens<=p.limits.contextWindow;
    assert.equal(fits(rows),false);
    const cut=await compactHistory({...options(calls,rows),windowCut:true,size:bytes,commit:()=>{}});
    assert.equal(sends,1);
    assert.ok(cut);
    assert.deepEqual(cut.messages.slice(3),rows.slice(-kept));
    assert.ok(fits(cut.messages));
    if(fixed===12000)assert.equal(fits([...cut.messages,...turn('next',40000)]),mode==='half');
    assert.equal(book.state(binding.job).rounds,0);
  }
});
