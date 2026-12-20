import {researchNames,researchPolicy,type ResearchPack} from '../runtime/research.js';
import {kitMemory,kitNames,kitPolicy,type PythonKit} from '../runtime/python-kits.js';
import { toToolDeclaration, normalizeContext, type SystemMessage, type UserMessage } from '@earendil-works/pi-ai';
import type { AgentTool, AgentToolResult } from '@earendil-works/pi-agent-core';
import { arr, bool, int, obj, oneOf, opt, str } from '@earendil-works/pi-schema';
import { PI_VERSION } from '../identity.js';
import { readPlainObject, type PublicTask } from '../material.js';
import { resolveOptions, type Resolved, type RuntimeOptions } from '../preview.js';
import { OFFLINE_MODEL, inputSize } from '../runtime/calls.js';
import { initialMaterials, initialMessages, initialStatus } from '../runtime/initial.js';
import { contestMemoryRecipient, digest, firstTurnParts, integer, memoryPurposes, roleFor, type Tariff } from '../runtime/policy.js';
import { computePlan, type ComputePlan } from '../runtime/compute.js';
import { environment } from '../runtime/environment.js';
import { workLimits } from '../runtime/work-policy.js';
import { buildTools } from '../runtime/tools.js';
import { effectiveLimits, price } from '../offline/contract.js';
import { MAX_FIELD_BYTES, publicResult } from '../evidence/capture.js';
import { byteSpan, PAGE_BYTES } from '../evidence/traces.js';
import { Board, emptyBoard, emptyInbox } from './board.js';

import { rotationDuration, rotationFor, solverRotation, type RotationMode } from './rotation.js';

export type TeamOptions = {
  solverRotation?:RotationMode;
  perspective?:boolean;
  sourcePages?:boolean;
  advicePages?:boolean;
  signalProgress?:boolean|'reply'|'command';
  teamStatus?:boolean;
  kitMemoryMiB?:number;
  researchPacks?:ResearchPack[];
  pages: boolean; management: boolean; planning: boolean; independent: boolean;
  solvers: number; requests: number; handoffSec: number; reviewSec: number; reviewMicros: number;
  storageBytes: number; inheritWork?: boolean; privateWork?:boolean; sharePublished?:true; pythonKits?:PythonKit[]; shareFacts?:boolean; showResumption?:boolean; showAdvice?:boolean; handoffHints?:boolean; waitForAdvice?:boolean|'measured'; passProposal?:boolean|'direct'; maxBranches?:number; compute?:ComputePlan;
};
export type Role = 'main' | 'management' | 'planning' | 'independent';
export type Agent = { session: string; worker: string; branch: string; role: Role; handoff?: string };
const text = str({ minLength: 1 });
const natural = int({ minimum: 0 });
const positive = int({ minimum: 1 });
const ref = obj({ id:text, rev:positive });
const inherit = obj({ branch:text, snapshot:text, versions:opt(arr(text,{minItems:1,maxItems:workLimits.files})) });
const consultation = (modes:['planning','independent'] | ['planning'|'independent']) =>
  obj({mode:oneOf(modes), question:text, evidence:arr(ref)});
const arrangement = {
  op:oneOf(['start','pause','resume','end','wait','no_direction']), session:opt(text),
  goal:opt(text), reason:text, subscribe:opt(arr(text)), defer:opt(arr(positive)),
  afterSec:opt(positive), afterMicros:opt(positive),
};
const boardQuery={id:opt(text),rev:opt(positive),query:opt(text)};
const schema = {
  board_read: obj(boardQuery),
  share_fact: ref,
  evidence_read: obj({id:text,rev:positive,citation:natural}),
  explore: obj({op:oneOf(['list','checkpoint','fork','return']),checkpoint:opt(text),session:opt(text)}),
  page_write: obj({ id:text, previous:natural, title:text, paragraphs:arr(obj({ text, basis:arr(ref) })),
    links:arr(text), state:oneOf(['active','archived']) }),
  goal: obj({ question:text, basis:arr(ref), related:opt(text) }),
  signal: obj({ kind:oneOf(['help','handoff','end']), reason:text }),
  dispute: obj({ target:ref, reason:text, evidence:arr(ref,{minItems:1}) }),
  arrange: obj(arrangement),
  publish_file: obj({path:text,version:text}),
  published_files: obj({branch:opt(text), snapshot:opt(text), version:opt(text), start:opt(natural), end:opt(positive)}),
  consult: consultation(['planning','independent']),
  compare: obj({ preliminary:text }),
  advice: obj({ finding:text, verify:text }),
  disposition: obj({ advice:text, decision:oneOf(['adopt','defer','reject']), reason:text }),
  publish: obj({ name:text, previous:natural, content:text, from:opt(ref) }),
};
export type TeamTool = keyof typeof schema;
const descriptions:Record<TeamTool,string> = {
  board_read:'列出获准材料、成果和协作记录，按 id、可选 rev 展开，或用 query 检索。意见不等于事实。',
  share_fact:'按证据 id 和当前 rev 显式共享自己分支可核对的观察或已核验事实，供本题同伴及适用的净室读取。不会晋升推论。',
  evidence_read:'按黑板 fact/ 编号 id、黑板修订 rev 和从 0 起算的 citation 序号核对共享事实的单条获准引文。不读取相邻内容。',
  explore:'串行探索。list 查看可用检查点、暂停会话和剩余额度。checkpoint 固定当前已发布版本。fork 传 checkpoint 派生独立分支，return 传 session 返回暂停会话。切换在本轮结束后生效，保留原分支，不合并文件。',
  page_write:'按前一修订写知识页面。逐段列出依据，links 引用当前页面。新建 previous=0。',
  goal:'声明自己的目标或提出建议。可关联目标和依据，不改变事实等级。',
  signal:'向长期记忆请求帮助、暂停交接或结束自己的探索。',
  dispute:'针对修订登记异议和可核对的反证，独立复核无需管理者批准。',
  arrange:'安排新探索、暂停、恢复或结束指定会话，也可等待或表示无方向。可订阅 goal、artifact、fact、state 或具体对象 ID。可另设新增秒数或用量（TOK 按整数 token，其余按货币单位的百万分之一），按事件序号推迟。',
  publish_file:'将本分支 work/ 文件的当前版本显式发布给本题同隔离组的 Solver。必须指定 path 和 version。新分支可在首次简报看到有效版本的目录。覆盖或删除后该版本不再可取，其他文件仍私有。',
  published_files:'只读列出获准分支和已提交快照。传 branch、snapshot 查看当时的文件版本，另传 version 和可选字节范围精读文本，单次最多 2000 字节。生成状态不代表内容正确。',
  consult:'就当前理解请求规划咨询，或请求先独立阅读原始依据再对照的复核。',
  compare:'记录独立初判后查看原解释和待复核的问题。',
  advice:'给出建议与验证条件，结束咨询。不能判分或修改事实。',
  disposition:'记录采纳、推迟或拒绝建议的原因。advice 填状态为 answered 的咨询单 id（consultations[].id）。',
  publish:'在本分支发布不可变文本成果，previous 为前版修订，新建为 0。from 可引用已发布版本独立复制。',
};
export function names(o:TeamOptions, role:Role):TeamTool[] {
  if (o.solverRotation) return role==='main'?['publish_file','published_files']:[];
  if (o.perspective) return role==='independent'?['advice']:[];
  const list:TeamTool[] = [];
  if (!o.management) return list;
  list.push('board_read','goal');
  if (o.shareFacts) {
    if (role==='main') list.push('share_fact');
    list.push('evidence_read');
  }
  if (o.inheritWork) list.push('published_files');
  if (o.sharePublished && role==='main') list.push('publish_file','published_files');
  if (role==='main' && o.maxBranches!==undefined) list.push('explore');
  if (role==='main') list.push('signal','dispute','publish');
  else if (role==='management') {
    list.push('arrange');
    if (o.pages) list.push('page_write');
    if (o.planning || o.independent) list.push('consult','disposition');
  } else {
    if (role==='independent') list.push('compare');
    list.push('advice');
  }
  return list;
}
export function teamTools(o:TeamOptions, role:Role,
  run:(name:TeamTool,id:string,args:Record<string,unknown>,signal?:AbortSignal)=>Promise<AgentToolResult>):AgentTool[] {
  return names(o,role).map(name=>{
    let description=descriptions[name];
    let parameters:AgentTool['parameters']=schema[name];
    if(o.solverRotation && name==='publish_file'){
      description+=o.solverRotation==='once'?' 同一题按原求解时钟在约 1/3 时换人。':
        ' 同一题按原求解时钟在约 1/3 和 2/3 时换人、再回到原分支。';
      description+='两条路线共用所有限额。可发布可复核的中间成果供同伴选择使用，未发布内容只留本分支。';
    }
    if (name==='published_files' && o.sharePublished) {
      description='列出同隔离组 Solver 显式发布且有效的文件，可按 branch、snapshot 筛选。传 branch、snapshot、version 读取最多 2000 字节，start/end 可选。另传 inherit=true 将指定的单个版本复制到尚未写入的本分支 work/，产生独立版本。';
      parameters=obj({branch:opt(text),snapshot:opt(text),version:opt(text),start:opt(natural),end:opt(positive),inherit:opt(bool())});
    } else if (name==='explore' && o.sharePublished) {
      description='串行探索。list 查看检查点、暂停会话和剩余额度。checkpoint 登记检查点，fork 传 checkpoint 派生空白分支，return 传 session 恢复原分支及其目录。切换在本轮结束后生效，文件不自动共享或合并。';
    } else if (name==='arrange' && o.inheritWork) {
      description+=' 仅 start 可用 inherit={branch,snapshot,versions?} 独立复制已发布快照，省略 versions 复制全部当前文件。';
      parameters=obj({...arrangement,inherit:opt(inherit)});
    } else if (o.privateWork && (name==='arrange' || name==='explore')) {
      description+=' work/ 仅本分支可用，新分支从空目录开始，恢复原会话时保留原目录。';
    } else if (o.privateWork && name==='share_fact') {
      description+=' 只允许本题原始材料的引文，不能共享工作区记录。';
    } else if (name==='consult' && (!o.planning || !o.independent)) {
      description=o.planning?'就当前理解请求规划咨询。':'请求先独立阅读原始依据再对照的复核。';
      parameters=consultation([o.planning?'planning':'independent']);
    } else if (name==='dispute' && !o.independent) {
      description='针对修订登记异议和可核对的反证。';
    }
    if(o.perspective && name==='advice'){
      parameters=obj({finding:text,basis:text,verify:text});
      description='提交一个可证伪的独立视角。finding 写假设，basis 写可见依据和信息局限，verify 写如何验证或排除。';
    }
    if (name==='consult') description+='咨询异步处理，返回咨询单 id 和状态。本次唤醒结束前不会收到新答复。';
    if (o.sourcePages && name==='board_read') {
      description+=' 长附件默认只列 source 的字节数和编码。用附件 id 加 start、可选 end 按 UTF-8 字节读取左闭右开区间，'+
        '每次最多 '+PAGE_BYTES+' 字节。续读从 source.range.end 开始。需要全文时用附件 id 加 full=true。';
      parameters=obj({...boardQuery,start:opt(natural),end:opt(positive),full:opt(bool())});
    }
    if (o.passProposal && role==='management') {
      if (name==='arrange') description+=' 有 Solver 在运行时，可用 wait 加 goal 传递自己已登记的 proposal/ 编号。该问题仅作为建议，保留当前会话和目标。';
      if (name==='goal') description+=o.passProposal==='direct' ?
        ' 只登记提议。转达已登记的问题可在 arrange 的 wait 中指定返回的 id。' :
        ' 只登记提议。向当前 Solver 转达须用 arrange 的 wait 和返回的 id。';
    }
    if (o.passProposal==='direct') {
      if (name==='arrange' && role==='management') {
        parameters=obj({...arrangement,...(o.inheritWork && {inherit:opt(inherit)}),
          proposal:opt(obj({question:text,basis:opt(arr(ref))}))});
        description+=' wait 也可直接带 proposal={question,basis?} 登记并转达一个可核对的问题，与 goal 二选一。'+
          '活动记录只表明仍在工作。可询问已有进展，同一时间只能一方请求模型。';
      }
      if (name==='publish' && role==='main') description+=' 可与其他工具同轮简述已有进展、排除依据或待核对的问题，供管理者和后继会话查阅。';
    }
    if (o.handoffHints) {
      if (name==='arrange') description+=' 可省略 goal。若指定，仅填当前黑板 goal/ 或 proposal/ 的完整 id。'+
        '新目标先用 goal 登记，说明写 reason。solverSlots 是空闲 Solver 数，start、resume 均需空位。start 还需剩余新建名额 branchSlots。'+
        'resume 指定 paused 且 resumable 的 session，不消耗新名额。pause 可保留会话，end 不可恢复。';
      if (name==='signal') description+=' help 保持运行，handoff 暂停供恢复，end 结束本分支且不可恢复。';
      if (name==='board_read') description+=' query 按连续文本匹配，不展开正文。'+(o.sourcePages?'':'传 id 才返回段落。')+
        (o.privateWork?'黑板不含私有命令记录、未发布的工作文件或运行输出。':'');
      if (name==='publish') description+=' 显式发布的文字供获准的同题管理者和其他 Solver 通过 board_read 按 id 读取，'+
        '可交接方法、观察和疑点。内容是作者陈述，不自动成为事实。';
      if (name==='board_read' && role==='main') description+=' read_trace 分页仅限本分支。'+
        (o.shareFacts?'共享事实可用 evidence_read 按引文核对。':'')+
        (o.sharePublished?'同伴明确发布的文件请用 published_files。':'');
      if (name==='consult' && o.independent) description+=' independent 先独立检查再对照。evidence 传可见黑板的 id 与 rev。';
    }
    if (o.signalProgress && name==='signal') {
      parameters=obj({kind:oneOf(['progress','help','handoff','end']),reason:text});
      description='管理者看不到你的私有尝试。可同轮用 progress 在 reason 中显式分享已验证的进展、排除条件或疑点，'+
        '供管理者下次醒来时参考，不暂停、不唤醒。需立即协助用 help 说明要核对的问题，自己继续工作。'+
        'handoff 暂停供恢复，end 结束本分支且不可恢复。';
    }
    if (o.signalProgress && name==='arrange') description+=' changes 中的 progress 是 Solver 自述。'+
      '若只有活动记录，可在 wait 时询问进展。意见可附具体核验方法。';
    return {name,label:name,description,parameters,executionMode:'sequential',
      execute:(id,args,signal)=>run(name,id,args as Record<string,unknown>,signal)};
  });
}

export const advisorInstructions = (role:Role,perspective=false) => perspective && role==='independent' ?
  '独立只读咨询，仅一次回复，用 advice 提交建议。仅依据题面和展示的公开文本。未展示的附件内容未查看，不得虚构。仅有题面也可提出可证伪的假设。' :
  role==='management' ?
  '维护全局目标和依据。仅通过获准工具安排会话，不能代替 Solver 提交或判定。' :
  '只读咨询。区分观察、假设与验证建议。'+(role==='independent'?'独立复核先提交初判，再对照已有解释。':'');

// Keep an attachment out of automatic advisor inputs. An authorized reader
// can select its source record through board_read just as a Solver can.
export function advisorTask(task:PublicTask) {
  const {source,id,prompt,materials}=task;
  return {source,id,prompt,materials:materials.map(({name,text})=>({name,version:digest([name,text])}))};
}

// Share one page across all public text attachments. Raw workspaces carry
// metadata in task.materials and must never be read to populate this frame.
export function perspectiveMaterials(task:PublicTask,raw:boolean) {
  let left=PAGE_BYTES;
  return task.materials.map(({name,text})=>{
    if(raw || !left || Buffer.byteLength(text)>MAX_FIELD_BYTES || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u.test(text))
      return {name,viewed:false};
    const bytes=Buffer.from(publicResult(text));
    const page=byteSpan(bytes,0,Math.min(bytes.length,left));
    if(!page.end)return {name,viewed:false};
    left-=page.end;
    return {name,viewed:true,encoding:'utf-8',bytes:bytes.length,...page};
  });
}

export function advisorMessages(role:Role,value:string,perspective=false):[SystemMessage,UserMessage] {
  return [{role:'system',timestamp:0,content:advisorInstructions(role,perspective)},
    {role:'user',timestamp:0,content:value}];
}

const unused = async ():Promise<never>=>{ throw new Error('Preview only'); };
export function declarations(o:TeamOptions, cfg:Resolved, role:Role, provider:boolean) {
  const work=!!(o.inheritWork || o.privateWork);
  const main=role==='main'?buildTools(cfg,unused,provider,work,work,false,o.compute,
    o.pythonKits && kitPolicy(o.pythonKits,o.kitMemoryMiB),o.signalProgress==='command',
    o.researchPacks && researchPolicy(o.researchPacks)):[];
  return [...main,...teamTools(o,role,unused)].map(toToolDeclaration);
}

export function teamOptions(options:TeamOptions) {
  const switches = ['pages','management','planning','independent'] as const;
  const numbers = ['solvers','requests','handoffSec','reviewSec','reviewMicros','storageBytes'] as const;
  const optional=['inheritWork','privateWork','sharePublished','shareFacts','showResumption','showAdvice','advicePages','handoffHints','waitForAdvice','passProposal','sourcePages','signalProgress','teamStatus','perspective','solverRotation'] as const;
  const fields = readPlainObject(options,[...switches,...numbers,...optional.filter(k=>Object.hasOwn(options,k)),
    ...['maxBranches','compute','pythonKits','kitMemoryMiB','researchPacks'].filter(k=>Object.hasOwn(options,k))]);
  // An explicitly disabled marker freezes exactly the original plan.
  if (fields.get('solverRotation')===false) fields.delete('solverRotation');
  if (fields.get('perspective')===false) fields.delete('perspective');
  if (fields.get('sourcePages')===false) fields.delete('sourcePages');
  if (fields.get('teamStatus')===false) fields.delete('teamStatus');
  if (fields.get('signalProgress')===false) fields.delete('signalProgress');
  if (fields.get('showResumption')===false) fields.delete('showResumption');
  if (fields.get('passProposal')===false) fields.delete('passProposal');
  if (fields.get('waitForAdvice')===false) fields.delete('waitForAdvice');
  if (fields.get('handoffHints')===false) fields.delete('handoffHints');
  if (fields.get('showAdvice')===false) fields.delete('showAdvice');
  if (fields.get('advicePages')===false) fields.delete('advicePages');
  if (fields.get('privateWork')===false) fields.delete('privateWork');
  if (fields.get('sharePublished')===false) fields.delete('sharePublished');
  if (fields.has('researchPacks')) {
    const packs=researchNames(fields.get('researchPacks'));
    if(!packs.length)fields.delete('researchPacks');
    else if(!fields.get('privateWork') || fields.has('compute'))throw new Error('Research packs require private work');
    else fields.set('researchPacks',packs);
  }
  if (fields.has('pythonKits')) {
    const kits=kitNames(fields.get('pythonKits'));
    if(!kits.length)fields.delete('pythonKits');
    else if (!fields.get('privateWork') || fields.has('compute')) throw new Error('Python kits need an isolated private workspace');
    else fields.set('pythonKits',kits);
  }
  if(fields.has('kitMemoryMiB') && !kitMemory(fields.get('kitMemoryMiB'),fields.has('pythonKits')))
    fields.delete('kitMemoryMiB');
  if (fields.has('compute')) {
    if (fields.get('inheritWork')!==true) throw new Error('Execution quotas require a command workspace');
    fields.set('compute',computePlan(fields.get('compute') as ComputePlan));
  }
  const o = Object.freeze(Object.fromEntries(fields) as TeamOptions);
  for (const k of switches) if (typeof o[k]!=='boolean') throw new Error('Invalid switch');
  for (const k of optional) if (fields.has(k) && typeof o[k]!=='boolean' &&
      !(k==='solverRotation' && o[k]==='once') &&
      !(k==='passProposal' && o[k]==='direct') && !(k==='waitForAdvice' && o[k]==='measured') &&
      !(k==='signalProgress' && (o[k]==='reply' || o[k]==='command'))) throw new Error('Invalid collaboration switch');
  for (const k of numbers) integer(o[k],1);
  if (fields.has('maxBranches')) {
    integer(o.maxBranches,1);
    if (!o.management && !o.perspective && !o.solverRotation || o.solvers!==1) throw new Error('Serial exploration requires one active Solver');
  }
  integer(o.handoffSec*1000);
  integer(o.reviewSec*1000);
  if(o.solverRotation){
    if(o.management || o.pages || o.planning || o.independent || !o.privateWork || !o.sharePublished ||
        o.solvers!==1 || o.requests!==1 || o.maxBranches!==solverRotation.branches ||
        o.handoffSec!==solverRotation.windowSec || optional.some(k=>k!=='solverRotation' && k!=='privateWork' &&
          k!=='sharePublished' && o[k]))throw new Error('Invalid serial Solver rotation');
    return o;
  }
  if(o.perspective){
    if(o.management || o.pages || o.planning || !o.independent || !o.showAdvice || o.solvers!==1 || o.requests!==1 ||
        o.maxBranches!==undefined && o.maxBranches!==1 || optional.some(k=>k!=='perspective' && k!=='showAdvice' &&
        k!=='privateWork' && o[k]))throw new Error('Invalid independent perspective');
    return o;
  }
  if (
      o.sharePublished && !o.privateWork ||
      o.privateWork && (o.inheritWork || o.compute || !o.management || o.requests!==1 || o.solvers!==1 || o.maxBranches===undefined) ||
      !o.management && (o.pages || o.independent || o.planning || o.inheritWork || o.shareFacts || o.sourcePages || o.showResumption || o.solvers!==1) ||
      o.passProposal && (!o.handoffHints || !o.showAdvice) ||
      o.advicePages && (!o.showAdvice || !o.maxBranches || !o.planning || !o.independent) ||
      o.signalProgress && o.passProposal!=='direct' ||
      o.signalProgress==='command' && !o.privateWork ||
      o.teamStatus && (o.signalProgress!=='command' || !o.independent || !o.planning) ||
      o.waitForAdvice && (o.maxBranches===undefined || o.requests!==1 || o.solvers!==1 || !o.planning || !o.independent) ||
      o.handoffHints && (o.maxBranches===undefined || o.requests!==1 || o.solvers!==1) ||
      o.showAdvice && (o.requests!==1 || o.solvers!==1 || !o.planning && !o.independent) ||
      o.requests<o.solvers) throw new Error('Unsupported collaboration plan');
  return o;
}

// Shared by the task-independent policy, the approval preview and the runtime.
export function teamPolicy(options:TeamOptions, cfg:Resolved, recipient:string, contestMemory?:true) {
  const o=teamOptions(options);
  if (o.waitForAdvice && recipient!==contestMemoryRecipient) throw new Error('Unsupported advisor wait');
  if ((o.signalProgress==='reply' || o.signalProgress==='command') && recipient!==contestMemoryRecipient) throw new Error('Unsupported reply recipient');
  if (o.advicePages && (recipient!==contestMemoryRecipient || !cfg.allowCompaction ||
      !cfg.maxSubmissions || String(cfg.maxSubmissions).length!==1)) throw new Error('Unsupported advicePages plan');
  if (!o.management && !o.perspective && !o.solverRotation) throw new Error("Disabled collaboration");
  if (o.solverRotation && (recipient!==contestMemoryRecipient || cfg.maxDurationSec!==rotationDuration ||
      cfg.cleanRoomRetries!==0 || !cfg.maxSubmissions)) throw new Error('Unsupported rotation plan');
  const provider=recipient!==OFFLINE_MODEL;
  if(o.perspective && provider && (recipient!==contestMemoryRecipient || !o.privateWork))
    throw new Error('Unsupported perspective recipient');
  if (o.passProposal && provider && recipient!==contestMemoryRecipient) throw new Error('Unsupported proposal recipient');
  if (o.sourcePages && provider && recipient!==contestMemoryRecipient) throw new Error('Unsupported source page recipient');
  if (o.privateWork && !provider) throw new Error('Private work requires a provider plan');
  if (o.compute && !provider) throw new Error('Resource requests require the command adapter');
  if (contestMemory!==undefined || cfg.organize || cfg.semantic) {
    if (contestMemory!==true || recipient!==contestMemoryRecipient || o.requests!==1 || o.solvers!==1 ||
        !cfg.memoryAgent || !(cfg.organize || cfg.semantic) || cfg.organize && !cfg.allowCompaction ||
        memoryPurposes.some(key=>cfg[key] && !cfg.explicit.includes(key)))
      throw new Error('Unsupported contest memory plan');
  }
  if (!cfg.explicit.includes('cleanRoomRetries') || cfg.references || cfg.questions ||
      cfg.autoSwarm || cfg.completionReview ||
      cfg.commander || cfg.conflicts.length) throw new Error('Unsupported collaboration plan');
  const roles:Role[] = ['main'];
  if (o.management) roles.push('management');
  if (o.planning) roles.push('planning');
  if (o.independent) roles.push('independent');
  return { options:o, pi:PI_VERSION, adapter:recipient, simulated:!provider,
    ...(contestMemory && {contestMemory}),
    roles:roles.map(purpose=>{
      const tools=declarations(o,cfg,purpose,provider);
      return {purpose,role:roleFor[purpose],recipient,tools:tools.map(t=>t.name),schema:digest(tools),
        ...(provider && purpose!=='main' && {instructions:advisorInstructions(purpose,o.perspective)})};
    }),
    review:cfg.memoryAgent, independence:provider?'separate contexts, same recipient':'separate faux contexts only',
    share:o.perspective?'original prompt and one authorized public UTF-8 page only':
      provider?'authorized task and published records only':'published synthetic records only',
    ...(o.shareFacts && {sharedFacts:'explicit same-branch facts and authorized citation ranges only'}),
    workspace:o.sharePublished?'branch-private work, Solver-only explicit publication and copy by version':
      o.privateWork?'branch-private work, no publication or inheritance':
      o.inheritWork?'independent work, copy committed snapshots':'immutable input, branch-local text revisions',
    ...(o.compute && {environment:environment()}),
    ...((o.inheritWork || o.privateWork) && {work:workLimits}), ...(cfg.cleanRoomRetries && {cleanRoom:'job-wide, shared facts only'}),
    ...(o.perspective && {perspective:{after:'first continuing Solver turn',requests:1,publicTextBytes:PAGE_BYTES}}),
    ...(o.solverRotation && {rotation:rotationFor(o.solverRotation)}),
    fallback:o.solverRotation?'continue current Solver if the next session cannot be started':o.perspective?'continue current Solver':'open exploration, then oldest paused',
    subscriptions:o.perspective || o.solverRotation?[]:['goal','artifact','fact','state','object id','afterSec','afterMicros'], localTrace:'owner',
    submissions:cfg.maxSubmissions??null, retry:false, reconciliation:'retain unknown usage' };
}

export function initialTeam(task:PublicTask,plan:{sources:string[];hash:string;simulated:boolean;options:TeamOptions},
    root:string,solver:Agent,manager:Agent,at:number) {
  const board=new Board(emptyBoard());
  if (plan.options.management) for(const part of firstTurnParts(task)) {
    board.record({agent:manager,versions:plan.sources},'source',part.field,
      !plan.simulated && part.category==='attachment'?publicResult(part.text):part.text,
      [],undefined,plan.options.sourcePages && part.category==='attachment');
  }
  return {hash:plan.hash,root,solvers:[{agent:solver,state:'running' as const}],
    manager,history:[],board:board.state,inbox:emptyInbox(at),consultations:[]};
}

export function bindTeam(policy:ReturnType<typeof teamPolicy>, config:Resolved, task:PublicTask,
    pricing:Tariff, limits:ReturnType<typeof effectiveLimits>, prefix:number, first:number,
    account?:{currency:'USD'|'CNY'|'TOK';capMicros:number;totalMicros?:number}) {
  if (first+limits.maxOutputTokens>limits.contextWindow) throw new Error('Solver window too small');
  if (policy.simulated===!!account) throw new Error('Invalid collaboration account');
  if(policy.options.solverRotation && (policy.simulated || task.source!=='Contest-CTF' || account?.currency!=='TOK'))
    throw new Error('Invalid Solver rotation binding');
  if(policy.options.perspective && (policy.simulated?task.source!=='synthetic':
      task.source!=='Contest-CTF' || account?.currency!=='TOK'))throw new Error('Invalid perspective binding');
  if ((policy.options.signalProgress==='reply' || policy.options.signalProgress==='command') && (task.source!=='Contest-CTF' || account?.currency!=='TOK'))
    throw new Error('Invalid reply binding');
  if (policy.options.advicePages && (task.source!=='Contest-CTF' || account?.currency!=='TOK'))
    throw new Error('Invalid advicePages binding');
  if ((policy.contestMemory || config.organize || config.semantic) &&
      (task.source!=='Contest-CTF' || account?.currency!=='TOK' || !policy.contestMemory ||
       digest(teamPolicy(policy.options,config,policy.adapter,true))!==digest(policy)))
    throw new Error('Invalid contest memory binding');
  const {maxCostUsd: _offlineDefault,...settings}=config;
  const sources=firstTurnParts(task).map(p=>p.versions![0]!);
  // UUIDs and SHA-256 identifiers are fixed width. Include the first
  // submission marker and reserve the largest supported clock encoding.
  const uuid='0'.repeat(36),agent={worker:uuid,branch:uuid,session:uuid};
  const initial=initialTeam(task,{...policy,sources,hash:'0'.repeat(64)},uuid,{...agent,role:'main'},
    {...agent,role:'management'},Number.MAX_SAFE_INTEGER);
  const initialStorageBytes=Buffer.byteLength(JSON.stringify({...initial,solvers:[{...initial.solvers[0],started:uuid}]}));
  if(policy.options.storageBytes<initialStorageBytes)throw new Error('Insufficient initial collaboration storage');
  const plan={...policy,price:pricing,limits,...(account && {account}),config:account?settings:config,task:digest(task),
    sources,prefix,first,initialStorageBytes};
  return {...plan,hash:digest(plan)};
}

export function previewTeam(options:TeamOptions, config:RuntimeOptions, task:PublicTask) {
  if (task.source!=='synthetic') throw new Error('Synthetic fixtures only');
  const cfg=resolveOptions(config);
  const policy=teamPolicy(options,cfg,OFFLINE_MODEL);
  const [system,user] = initialMessages(initialMaterials(firstTurnParts(task)));
  const base = normalizeContext({messages:[{...system,toolsAdded:declarations(policy.options,cfg,'main',false)},user]});
  const status = initialStatus(cfg.maxSubmissions);
  const prefix = inputSize(base);
  const first = status===undefined?prefix:inputSize(normalizeContext({messages:[...base.messages,
    {role:'user',timestamp:0,content:status}]}));
  return bindTeam(policy,cfg,task,price,effectiveLimits(cfg),prefix,first);
}
export type TeamPlan = ReturnType<typeof bindTeam>;
