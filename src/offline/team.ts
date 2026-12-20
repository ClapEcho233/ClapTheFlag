import { prepareTask } from '../material.js';
import { previewTeam, type TeamOptions } from '../team/plan.js';
import { note, answer, tool, lastTool } from './fixtures.js';
import { runNote } from './run.js';
import { identify } from '../identity.js';

// Frozen E1 fixtures only. None of these values are fallback production limits.
export function example(name:string) {
  if (!['direct','handoff','consult','parallel','inherit','clean'].includes(name)) throw new Error('Unknown collaboration fixture');
  const team:TeamOptions={...(name==='inherit' && {inheritWork:true}),management:true,pages:false,planning:false,independent:name==='consult',
    solvers:name==='parallel'?2:1,requests:3,handoffSec:2,reviewSec:300,reviewMicros:300000,storageBytes:2_000_000};
  const config={maxDurationSec:60,maxRounds:6,maxOutputTokens:512,cleanRoomRetries:name==='clean'?1:0,maxSubmissions:1};
  return {team,config};
}

export async function collaborationExample(name:string,create?:()=>Promise<string>) {
  const {team,config}=example(name);
  const plan=previewTeam(team,config,prepareTask(note).task);
  const identity=await identify([...new Set(plan.roles.flatMap(r=>r.tools))]);
  const preview={name,identity,plan,judge:'mock-notes@1',metric:'independent acceptance',repetitions:1,
    stop:'receipt or frozen hard limit',comparison:'synthetic regression only'};
  if (!create) return preview;
  const database=await create();
  let first='',turns=0;
  const started=Promise.withResolvers<void>();
  const release=()=>started.resolve();
  const report=await runNote(database,'accepted',{team,config,supplier:async({request,signal,context})=>{
    if (name==='inherit') {
      const path='work/extract.txt';
      if (request.purpose==='management') {
        const {branch,snapshot}=JSON.parse(String(context.messages[1]!.content)).published[0];
        return tool('arrange',{op:'start',reason:'核对已提交摘录',inherit:{branch,snapshot}});
      }
      const parts=JSON.parse(String(context.messages[1]!.content));
      switch (++turns) {
        case 1:return tool('write_file',{path,text:parts[1].text.split('\n').at(-1)});
        case 2:return tool('signal',{kind:'handoff',reason:'请按版本复查'});
        case 3:return tool('read_file',{path});
        case 4:return tool('ctf_submit',{candidate:JSON.parse(JSON.parse(lastTool(context)).result).text.replace(/^确认改用/,'').trim()});
      }
    }
    if (name==='clean') {
      if (request.epoch===1) return ++turns===1?
        tool('publish',{name:'旧假设',previous:0,content:'待核对'}):tool('request_clean_room',{});
      return tool('ctf_submit',{candidate:'B 室'});
    }
    if (request.purpose==='management') return tool('arrange',{
      op:name==='consult'?'no_direction':name==='parallel'?'start':'wait',reason:'合成交接对照'});
    if (request.purpose==='independent') return answer('暂无新建议');
    first||=request.agent!.session;
    if (name!=='direct' && first===request.agent!.session) {
      if (name==='parallel' && ++turns===1) return tool('signal',{kind:'help',reason:'请求独立检查'});
      if (name==='parallel') {
        const timeout=setTimeout(release,team.handoffSec*1000);
        signal.addEventListener('abort',release,{once:true});
        try {await started.promise;}
        finally {clearTimeout(timeout);signal.removeEventListener('abort',release);}
      }
      return answer('暂无思路');
    }
    started.resolve();
    return tool('ctf_submit',{candidate:'B 室'});
  }});
  return {database,preview,report};
}
