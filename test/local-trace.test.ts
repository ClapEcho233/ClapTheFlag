import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import type { AssistantMessage } from '@earendil-works/pi-ai';
import { LocalTrace, publicBlocks, tracePath, withdrawLocalTrace } from '../src/runtime/trace.js';

function fixture(t:TestContext) {
  const root=mkdtempSync(join(tmpdir(),'ctf-trace-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const id=randomUUID();
  return {root,id,file:tracePath(root,id)};
}

test('local JSONL retains challenge data and public output without host authentication or private blocks',t=>{
  const {root,id,file}=fixture(t);
  const credential='synthetic-only-transport';
  const reply={content:[
    {type:'thinking',thinking:'internal-details'},
    {type:'text',text:'draft{first}<think>internal-details</think>\nflag{public}',textSignature:'private-signature'},
    {type:'toolCall',id:'id',name:'run_command',arguments:{code:'print("token=for-the-puzzle")'}},
  ]} as AssistantMessage;
  {
    using trace=new LocalTrace(root,id,credential);
    assert.ok(!JSON.stringify(trace).includes(credential));
    trace.write('start');
    trace.write('response',{content:publicBlocks(reply),echo:credential});
    trace.write('end');
    assert.equal(trace.status,'complete');
  }
  const text=readFileSync(file,'utf8');
  assert.doesNotMatch(text,/internal-details|synthetic-only-transport|private-signature/);
  const rows=text.trimEnd().split('\n').map(s=>JSON.parse(s));
  assert.equal(rows.length,3);
  assert.equal(rows[1].content[0].text,'draft{first}[private]\nflag{public}');
  assert.equal(rows[1].content[1].arguments.code,'print("token=for-the-puzzle")');
});

test('local JSONL refuses aliases, replacement files and accidental overwrite on resume or withdrawal',t=>{
  const {root,id,file}=fixture(t);
  const original=join(root,'unrelated');
  writeFileSync(original,'unrelated',{mode:0o600});
  symlinkSync(original,file);
  t.mock.method(console,'error',()=>{});
  for (const resume of [false,true]) {
    using writer=new LocalTrace(root,id,'',resume);
    assert.equal(writer.status,'incomplete');
    assert.throws(()=>withdrawLocalTrace(root,id));
  }
  const other=randomUUID();
  const replaced=tracePath(root,other);
  writeFileSync(replaced,'unrelated\ntrailing partial',{mode:0o600});
  using writer=new LocalTrace(root,other,'',true);
  assert.equal(writer.status,'incomplete');
  assert.throws(()=>withdrawLocalTrace(root,other));
  assert.equal(readFileSync(replaced,'utf8'),'unrelated\ntrailing partial');
  assert.equal(readFileSync(original,'utf8'),'unrelated');
});

test('local JSONL stops on permission change and cannot recreate a withdrawn copy',t=>{
  const {root,id,file}=fixture(t);
  t.mock.method(console,'error',()=>{});
  using writer=new LocalTrace(root,id);
  writer.write('start');
  chmodSync(file,0o640);
  writer.write('response',{text:'unsafe-write'});
  assert.equal(writer.status,'incomplete');
  assert.doesNotMatch(readFileSync(file,'utf8'),/unsafe-write/);
  withdrawLocalTrace(root,id);
  using resumed=new LocalTrace(root,id,'',true);
  assert.equal(resumed.status,'incomplete');
  assert.equal(existsSync(file),false);
});
