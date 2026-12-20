import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';
import { runBench, runExperiment } from '../provider/check.js';
import { authorizeBench, benchReport, freezeBench, previewBench, selectBench, stopBench } from './bench.js';
import { publicRoot } from '../provider/trio.js';
import { cleanupCommand,inspectCommand } from '../provider/command.js';
import { authorizeExperiment, experimentRoot as root, freezeExperiment, previewExperiment, readExperiment, stopExperiment } from './plan.js';
import { rehearse } from './rehearse.js';
import { experimentReport } from './report.js';

async function main() {
  const args=process.argv.slice(2);
  const bench=args[0]==='nyu'||args[0]==='bench';
  if (bench) args.shift();
  const [op,id,approval,...extra]=args;
  if(!id || extra.length || (!!approval)!==(op==='run'||op==='cleanup'||op==='inspect'||bench && op==='select'))
    throw new Error('Invalid command');
  if(bench && op==='select')return selectBench(id,JSON.parse(approval!));
  if(bench && (op==='develop'||op==='rehearse'))throw new Error('No rehearsal on benchmark tasks');
  if(bench && op==='freeze')return freezeBench(JSON.parse(id));
  if(op==='freeze'||op==='develop')return freezeExperiment(root,JSON.parse(id),op==='freeze');
  if(op==='preview')return bench?previewBench(id):previewExperiment(root,id);
  if(op==='report')return bench?benchReport(id):experimentReport(root,id);
  if(op==='stop')return bench?stopBench(id):stopExperiment(root,id);
  if(op==='cleanup'||op==='inspect'){
    const rows=bench?benchReport(id).trials:readExperiment(root,id).rows;
    if (!rows.some(r=>r.approval===approval))throw new Error('Unknown approval');
    return (op==='inspect'?inspectCommand:cleanupCommand)(bench?publicRoot:root,approval!);
  }
  const controller=new AbortController();
  const cancel=()=>controller.abort();
  process.once('SIGINT',cancel);
  process.once('SIGTERM',cancel);
  try {
    if (op==='rehearse') {
      await rehearse(root,id,controller.signal);
      const report=experimentReport(root,id);
      if (!report.complete || report.totals.completed!==report.totals.planned) process.exitCode=2;
      return report;
    }
    if(op!=='run')throw new Error('Unknown operation');
    const item=bench?await authorizeBench(id,approval!):await authorizeExperiment(root,id,approval!,true);
    if(item.replay) return {...(bench?benchReport(id):item.prior),replay:true};
    controller.signal.throwIfAborted();
    const input=createInterface({input:process.stdin,terminal:!!process.stdin.isTTY,signal:controller.signal,
      output:new Writable({write(_chunk,_encoding,done){done();}})});
    input.once('SIGINT',cancel);
    if(process.stdin.isTTY)console.error('请通过标准输入提供 '+item.preview.model+' 的专用密钥（不回显）');
    try {
      for await (const line of input) {
        input.close();
        if (bench) {
          await runBench(id,approval!,line.trim(),controller.signal);
          const report=benchReport(id);
          if (!report.trials.find(t=>t.approval===approval)?.accounted) process.exitCode=2;
          return report;
        }
        const result=await runExperiment(id,approval!,line.trim(),controller.signal);
        if(!result.accepted || !result.independent || result.pending || result.cleanup!=='released')process.exitCode=2;
        return result;
      }
      throw new Error('Missing key');
    } finally {input.close();}
  } finally {
    process.off('SIGINT',cancel);
    process.off('SIGTERM',cancel);
  }
}
try{console.log(JSON.stringify(await main(),null,2));}
catch {
  console.error('试验操作未完成。请核对冻结条件、审批摘要、单次记录与有效期。结果不明时先用 report 核对。');
  process.exitCode=1;
}
