import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {simulateCheck} from '../src/provider/check.js';
import {previewCheck} from '../src/provider/plan.js';

function sample(t:TestContext) {
  const root=mkdtempSync(join(tmpdir(),'provider-command-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const dir=join(root,'fixture');
  mkdirSync(join(dir,'private'),{recursive:true});
  writeFileSync(join(dir,'task.json'),JSON.stringify({id:'exercise',source:'synthetic',prompt:'pick a color',
    origin:'local',category:'practice',index:'local'}));
  writeFileSync(join(dir,'private','expected.sha256'),createHash('sha256').update('blue').digest('hex'),{mode:0o400});
  return {root,directory:'fixture',capMicros:500000};
}
for(const stage of ['preparation','unknown','settled','releasing'])test('T07 T25 T42 provider cleanup only / '+stage,async t=>{
  const practice=sample(t);
  const {root}=practice;
  const child=spawnSync(process.execPath,[fileURLToPath(new URL('./provider-crash.js',import.meta.url)),root,stage],
    {encoding:'utf8',timeout:15000});
  assert.equal(child.signal,'SIGKILL',child.stderr);
  const approval=child.stdout;
  const {commandStatus,cleanupCommand}=await import('../src/provider/command.js');
  const before=commandStatus(root,approval);
  assert.equal(before.command.network,false);
  assert.notEqual(before.cleanup,'released');
  const done=cleanupCommand(root,approval);
  assert.equal(done.cleanup,'released');
  assert.equal(done.pending,Number(stage==='unknown'));
  assert.equal(done.requests,Number(stage!=='preparation'));
  assert.equal(done.heldMicros>0,stage==='unknown');
  assert.equal(done.knownMicros>0,stage==='settled'||stage==='releasing');
  if(stage!=='releasing')assert.equal(done.outcome,'interrupted');
  assert.deepEqual(cleanupCommand(root,approval),done);
  assert.deepEqual(commandStatus(root,approval),done);
  assert.deepEqual(readdirSync(join(root,'check-'+approval)).filter(f=>f.startsWith('workspace-')),[]);
  let calls=0;
  await assert.rejects(simulateCheck(root,'flash',approval,new AbortController().signal,async()=>{calls++;throw new Error();},practice));
  assert.equal(calls,0);
});

test('T07 T25 live provider writer excludes cleanup and supports immediate grant withdrawal',async t=>{
  const practice=sample(t);
  const {root}=practice;
  const p=await previewCheck('flash',practice);
  const {commandStatus,cleanupCommand,revokeCommand}=await import('../src/provider/command.js');
  let checked=false;
  const result=await simulateCheck(root,'flash',p.approval,new AbortController().signal,async()=>{
    assert.throws(()=>cleanupCommand(root,p.approval),/active|alive/i);
    assert.equal(commandStatus(root,p.approval).phase,'running');
    revokeCommand(root,p.approval);
    checked=true;
    throw new Error('interrupted');
  },practice);
  assert.equal(checked,true);
  assert.equal(result.outcome,'permission_error');
  const done=commandStatus(root,p.approval);
  assert.equal(done.requests,1);
  assert.equal(done.cleanup,'released');
  assert.equal(done.pending,1);
});

test('T25 T32 provider replays are read-only, bound to transport and files',async t=>{
  const practice=sample(t), {root}=practice;
  const p=await previewCheck('flash',practice);
  const {commandStatus,replayCommand,cleanupCommand}=await import('../src/provider/command.js');
  const {copyFileSync,renameSync}=await import('node:fs');
  assert.equal(replayCommand(root,p,false),undefined);
  const r=await simulateCheck(root,'flash',p.approval,new AbortController().signal,async()=>{throw new Error('failed');},practice);
  const again=replayCommand(root,p,false)!;
  assert.equal(again.trialId,r.trialId);
  assert.equal(again.replay,true);
  assert.throws(()=>replayCommand(root,p,true),/Different/);
  assert.throws(()=>replayCommand(root,{...p,capMicros:9999999},false),/Different/);
  assert.throws(()=>commandStatus(root,'../'),/Unknown/);
  const f=join(root,'check-'+p.approval,'evidence.sqlite');
  renameSync(f,f+'.saved');
  copyFileSync(f+'.saved',f);
  assert.throws(()=>commandStatus(root,p.approval),/Changed/);
  assert.throws(()=>cleanupCommand(root,p.approval),/Changed/);
});
