import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { Batch } from '../src/batch/store.js';
import { Evaluation } from '../src/evaluation.js';
import { registerFamily } from '../src/batch/families.js';
import { Ledger } from '../src/runtime/ledger.js';
import { scope, usage } from './runtime-lab.js';

const task = {
  id: 'sample', source: 'synthetic', prompt: 'Compare the labels.',
  materials: [{ name: 'record', text: 'Two labels, paper and tape.' }]
};

if (isMainThread) {
  test('T31 two independent writers freeze one family, synchronize after reserve and compete for the first permit',
    { timeout: 15000 }, async t => {
      const path = mkdtempSync(join(tmpdir(), 'ctf-family-'));
      const file = join(path, 'trials.sqlite');
      new Batch(file).close();
      new Ledger(file).close();
      const writers = [1, 2].map(() => new Worker(import.meta.filename, { workerData: file }));
      t.after(async () => {
        await Promise.all(writers.map(w => w.terminate()));
        rmSync(path, { recursive: true, force: true });
      });
      const barrier = () => Promise.all(writers.map(async writer => (await once(writer, 'message'))[0]));
      const signal = () => writers.forEach(writer => writer.postMessage('continue'));
      assert.deepEqual(await barrier(), ['ready', 'ready']);
      const prepared = barrier();
      signal();
      assert.deepEqual(await prepared, ['fresh', 'fresh']);
      const winners = barrier();
      signal();
      assert.deepEqual((await winners).sort(), ['exposed', 'sent']);
      const db = new DatabaseSync(file, { readOnly: true });
      try {
        assert.equal(db.prepare("SELECT count(*) AS n FROM rt_family WHERE state='exposed'").get()!.n, 1);
        assert.equal(db.prepare("SELECT count(*) AS n FROM batch_trials WHERE phase='finished'").get()!.n, 2);
      } finally { db.close(); }
    });
} else {
  const port = parentPort!;
  const now = () => 100;
  const file = workerData as string;
  const batch = new Batch(file, { now });
  const ledger = new Ledger(file, now);
  const evaluation = new Evaluation(file, { now });
  const identity = { host: 'pi', sdk: 'unit', plugin: 'note', mode: 'offline', digest: 'synthetic' };
  const { publicKey } = generateKeyPairSync('ed25519');
  const judge = { id: 'judge', version: 'test', publicKey: publicKey.export({ format: 'pem', type: 'spki' }).toString() };
  port.postMessage('ready');
  await once(port, 'message');
  const id = batch.freeze({
    tasks: [{ task, family: 'group' }], variable: 'schema',
    variants: [{ version: 'test', settings: {} }]
  });
  let result = 'not_started';
  await batch.run(id, async trial => {
    const { trialId, family } = evaluation.enroll(task, { identity, judge, batch: trial });
    const job = evaluation.start(trialId);
    evaluation.ready(trialId);
    const worker = evaluation.worker(trialId).workerId;
    const binding = ledger.open({ ...scope(job), trial: trialId, worker, batch: trial.evalRunId, family }, 'generation');
    const runId = randomUUID();
    evaluation.bind(trialId, { runId, sessionId: binding.branch, agentSessionId: worker });
    const request = ledger.reserve(binding, {
      action: 'first', purpose: 'main', payload: 'record',
      input: 10, output: 1, manifest: [{ category: 'prompt', versions: ['v1'] }]
    });
    assert.ok(request.ok);
    port.postMessage(trial.qualification);
    await once(port, 'message');
    const permit = ledger.markSent(binding, request.request.id, 'record');
    if (permit.ok) {
      ledger.submitted(job, request.request.id);
      ledger.settle(job, request.request.id, usage(10));
    }
    evaluation.finish(trialId, runId, permit.ok ? 'completed' : 'permission_error');
    evaluation.cleanup(trialId, 'released');
    result = permit.ok ? 'sent' : permit.reason;
  });
  evaluation.close();
  ledger.close();
  batch.close();
  port.postMessage(result);
}

if (isMainThread) test('T31 a prompt-only family cannot regain freshness by changing identifiers', async () => {
  using db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE batch_alias(alias TEXT PRIMARY KEY, family TEXT NOT NULL)');
  const first = registerFamily(db, { ...task, materials: [] }, null);
  const second = registerFamily(db, { ...task, materials: [], source: 'second', id: 'changed' }, null);
  assert.equal(first.id, second.id);
  assert.notEqual(first.id, registerFamily(db, { ...task, materials: [], id: 'different', prompt: 'Sort the papers.' }, null).id);
});

function externalTask(id:string,raw:Buffer) {
  const text=JSON.stringify({bytes:raw.length,sha256:createHash('sha256').update(raw).digest('hex')});
  return {...task,id,materials:[{name:id+'.txt',text}]};
}

if(isMainThread)test('T31 large text aliases preserve old identities and never merge conflicting frozen families',()=>{
  using db=new DatabaseSync(':memory:');
  db.exec('CREATE TABLE batch_alias(alias TEXT PRIMARY KEY, family TEXT NOT NULL)');
  const lf=Buffer.from('z'.repeat(65_536)+'\n'), crlf=Buffer.from('z'.repeat(65_536)+'\r\n');
  const a=externalTask('one',lf), b=externalTask('two',crlf);
  const previous=registerFamily(db,a,'old');
  assert.deepEqual(registerFamily(db,a,'old',lf),previous);
  assert.equal(registerFamily(db,b,'mirror',crlf).id,previous.id);
  const bom=Buffer.concat([Buffer.from('\ufeff'),lf]);
  assert.notEqual(registerFamily(db,externalTask('bom',bom),null,bom).id,previous.id);
  assert.throws(()=>registerFamily(db,b,'mirror',lf),/Unbound family material/);
  using legacy=new DatabaseSync(':memory:');
  legacy.exec('CREATE TABLE batch_alias(alias TEXT PRIMARY KEY, family TEXT NOT NULL)');
  registerFamily(legacy,a,'old');
  const other=registerFamily(legacy,b,'mirror');
  assert.notEqual(other.id,previous.id);
  registerFamily(legacy,a,'old',lf);
  assert.throws(()=>registerFamily(legacy,b,'mirror',crlf),/Conflicting family links/);
  assert.deepEqual(registerFamily(legacy,b,'mirror'),other);
});

if(isMainThread)test('T31 binary descriptors receive only the existing source and byte aliases',()=>{
  using db=new DatabaseSync(':memory:');
  db.exec('CREATE TABLE batch_alias(alias TEXT PRIMARY KEY, family TEXT NOT NULL)');
  for(const byte of [0xff,0x00]){
    const raw=Buffer.alloc(65_537,byte);
    const {id}=registerFamily(db,externalTask('binary'+byte,raw),null,raw);
    assert.equal(db.prepare('SELECT count(*) n FROM batch_alias WHERE family=?').get(id)?.n,2);
  }
});
