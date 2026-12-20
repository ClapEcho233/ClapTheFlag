import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, readFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { runNote, type Ready } from '../src/offline/run.js';
import { answer, lastTool, tool } from '../src/offline/fixtures.js';
import { Controls, liveDispatcher } from '../src/batch/index.js';
import { Ledger } from '../src/runtime/ledger.js';
import { digest } from '../src/runtime/policy.js';

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-lifecycle-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'evaluation.sqlite');
}

for (const mode of ['resume', 'modified', 'revoked', 'cancelled', 'initial'] as const) {
  test('P2 T06 T14 T32 live pause before authorized continuation / ' + mode, async t => {
    const filename = fixture(t);
    const operator = Symbol(), approver = Symbol();
    const epochs: number[] = [], workspaces: string[] = [], branches: string[] = [];
    let controls!: Controls;
    let attempts = 0;
    let checks = 0;
    async function issue({ calls }: Ready, operation: 'pause'|'resume'|'cancel') {
      const target = calls.binding.job;
      const version = calls.book.state(target).plan.identity;
      const command = { id: operation, target, version, operation, parameter: '', maxMicros: 0 };
      if (operation !== 'cancel') controls.approve(approver, {
        id: 'approval-' + operation, requester: 'runner', commandId: operation, target,
        version, operation, parameterHash: digest(''), maxMicros: 0, expires: Date.now() + 60000,
      });
      const result = await controls.execute(operator, command);
      assert.equal(result.decision, operation === 'cancel' ? 'done' : 'requested');
      assert.equal((await controls.execute(operator, command)).replayed, true);
      checks++;
    }
    const report = await runNote(filename, 'accepted', {
      config: { maxRounds: 2 },
      onReady: async ready => {
        const targets = [ready.calls.binding.job];
        controls = new Controls(filename, {
          actors: new Map([
            [operator, { id: 'runner', role: 'operator', targets }],
            [approver, { id: 'admin', role: 'approver', targets }],
          ]),
          dispatcher: liveDispatcher(ready),
        });
        if (mode === 'initial') await issue(ready, 'pause');
      },
      onBind: ({ calls, workspace }) => {
        epochs.push(calls.binding.epoch);
        workspaces.push(workspace.generation);
        branches.push(calls.binding.branch);
      },
      onBoundary: ready => {
        if (ready.calls.binding.epoch === 1) return issue(ready, 'pause');
      },
      onPaused: async ready => {
        assert.equal(ready.calls.book.state(ready.calls.binding.job).phase, 'paused');
        assert.ok(ready.calls.signal.aborted);
        if (mode === 'modified') chmodSync(join(ready.workspace.root, '0'), 0o600);
        if (mode === 'revoked') ready.calls.book.revoke(ready.calls.binding.job, 'main');
        await issue(ready, mode === 'cancelled' ? 'cancel' : 'resume');
      },
      supplier: ({ context }) => {
        if (!attempts++) return tool('ask_memory', { query: '确认' });
        assert.ok(lastTool(context).includes('slices'));
        return tool('ctf_submit', { candidate: 'B 室' });
      },
    });
    controls.close();
    assert.ok(!report.blind && report.execution !== 'unknown');
    const completed = mode === 'resume' || mode === 'initial';
    assert.equal(checks, 2);
    assert.equal(report.outcome, completed ? 'solved' : mode === 'modified'
      ? 'safety_stop' : mode === 'revoked' ? 'permission_error' : 'cancelled');
    assert.equal(report.cleanup, 'released');
    assert.deepEqual(epochs, completed ? [1, 2] : [1]);
    assert.equal(new Set(workspaces).size, 1);
    assert.equal(new Set(branches).size, 1);
    assert.equal(report.execution.cleanRooms, 0);
    assert.equal(report.execution.rounds, completed ? 2 : 1);
    const db = new Ledger(filename, Date.now, true);
    try {
      const records = db.attempts(report.jobId!);
      assert.equal(new Set(records.map(r => r.until)).size, 1);
      assert.equal(records.length, attempts);
      assert.equal(db.effects(report.jobId!).filter(e => e.kind === 'ask_memory').length, 1);
      const events = db.events(report.jobId!).map(e => e.name);
      assert.ok(events.indexOf('pausing') < events.indexOf('paused'));
      assert.equal(events.includes('resume'), completed);
      assert.equal(events.includes('reverify'), mode === 'modified');
    } finally { db.close(); }
  });
}

for (const mode of ['safe', 'no-capacity', 'revoked', 'tampered'] as const) {
  test('T22 T34 Pi forced isolation discards only the affected context / ' + mode, async t => {
    const filename = fixture(t);
    const contexts: string[] = [];
    const report = await runNote(filename, 'accepted', {
      config: { cleanRoomRetries: mode === 'no-capacity' ? 0 : 1, completionReview: true },
      onBoundary: ({ calls, memory, trialId, workspace }) => {
        if (calls.binding.epoch !== 1) return;
        if (mode === 'revoked') calls.book.revoke(calls.binding.job, 'main');
        if (mode === 'tampered') chmodSync(join(workspace.root, '0'), 0o600);
        const trace = memory.capture('unsafe-record', { name: 'synthetic', version: 'private',
          versions: ['private'], args: {}, result: 'discard-this-record', exit: 'success', durationMs: 1 });
        memory.store.taintTrace(trialId, trace.traceId, 'synthetic');
        assert.ok(memory.isolated());
      },
      supplier({ context, request }) {
        assert.equal(request.purpose, 'main');
        contexts.push(JSON.stringify(context.messages));
        if (contexts.length === 1) return tool('ask_memory', { query: 'old-branch' });
        if (contexts.length === 2) return tool('ctf_submit', { candidate: 'B 室' });
        return answer('stop');
      },
    });
    assert.ok(!report.blind && report.execution !== 'unknown');
    assert.equal(report.outcome, mode === 'safe' ? 'solved' : 'safety_stop');
    assert.equal(report.execution.cleanRooms, +(mode === 'safe'));
    assert.equal(report.usage.requests, mode === 'safe' ? 2 : 1);
    assert.equal(report.usage.completionReviews, 0);
    assert.doesNotMatch(contexts[1] ?? '', /old-branch|discard-this-record/);
    assert.equal(report.cleanup, 'released');
    const db = new Ledger(filename, Date.now, true);
    try {
      const event = db.events(report.jobId!).find(e => e.name === 'clean_room');
      assert.equal(!!event, mode === 'safe');
      if (event) assert.equal((event.details as { origin: string }).origin, 'forced');
    } finally { db.close(); }
  });
}

for (const at of ['preparing', 'allocated', 'copying', 'held', 'replaced'] as const) {
  test('P2 T06 T14 interrupted preparation grants cleanup only / ' + at, async t => {
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const { meetingJudge } = await import('../src/offline/judge.js');
    const file = fixture(t);
    const judge = meetingJudge();
    const child = spawnSync(process.execPath, [fileURLToPath(new URL('./pi-crash.js', import.meta.url)),
      file, JSON.stringify(judge.identity), at === 'replaced' ? 'allocated' : at],
      { encoding: 'utf8', timeout: 12000 });
    assert.ifError(child.error);
    assert.equal(child.signal, 'SIGKILL', child.stderr);
    const { trialId, epoch, job } = JSON.parse(child.stdout);
    assert.equal(epoch, 0);
    const recovery = { trialId, epoch, commandId: 'cleanup-after-preparation' };
    const before = new Ledger(file, Date.now, true);
    const root = before.resources(job)[0]?.handle;
    before.close();
    if (at === 'replaced') {
      mkdirSync(root!, { mode: 0o700 });
      writeFileSync(join(root!, 'foreign'), 'unrelated');
    }
    if (at === 'copying') {
      assert.deepEqual(readdirSync(root!), ['generation']);
      writeFileSync(join(root!, '0'), 'incomplete');
    }
    const options = { recovery, mockJudge: judge, config: { maxRounds: 2 }, supplier: () => assert.fail() };
    await assert.rejects(runNote(file, 'accepted', { ...options, mockJudge: meetingJudge() }));
    const report = await runNote(file, 'accepted', options);
    assert.ok(!report.blind);
    assert.equal(report.outcome, 'interrupted');
    assert.equal(report.execution, 'unknown');
    assert.equal(report.usage.requests, 0);
    const trace=join(dirname(file),trialId+'.trace.jsonl');
    if (at==='preparing') assert.equal(existsSync(trace),false);
    else {
      const events=readFileSync(trace,'utf8').trimEnd().split('\n').map(s=>JSON.parse(s));
      assert.equal(events.at(-1).outcome,'interrupted');
      assert.equal(events.filter(e=>e.type==='request').length,0);
    }
    assert.equal(report.cleanup, at === 'replaced' ? 'outstanding' : 'released');
    assert.ok(report.quality !== 'unknown');
    assert.equal(report.quality.outstandingResources, +(at === 'replaced'));
    if (root) assert.equal(existsSync(root), at === 'replaced');
    if (at === 'replaced') assert.deepEqual(readdirSync(root!), ['foreign']);
    const after = new Ledger(file, Date.now, true);
    try {
      assert.equal(after.events(job).filter(e => e.name === 'preparation_takeover').length, 1);
      assert.equal(after.attempts(job).length, 0);
    } finally { after.close(); }
    await assert.rejects(runNote(file, 'accepted', options));
  });
}

for (const at of ['unbound', 'ready', 'reserved', 'received', 'tools', 'drift'] as const) {
  test('P2 T06 T14 T19 T39 recover after a real Pi controller crash / ' + at, async t => {
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const { meetingJudge } = await import('../src/offline/judge.js');
    const { note } = await import('../src/offline/fixtures.js');
    const file = fixture(t);
    const judge = meetingJudge();
    const child = spawnSync(process.execPath, [fileURLToPath(new URL('./pi-crash.js', import.meta.url)),
      file, JSON.stringify(judge.identity), at === 'drift' ? 'tools' : at],
      { encoding: 'utf8', timeout: 12000 });
    assert.ifError(child.error);
    assert.equal(child.signal, 'SIGKILL', child.stderr);
    const { trialId, epoch, job } = JSON.parse(child.stdout);
    const recovery = { trialId, epoch, commandId: 'recover-once' };
    const settings = { recovery, mockJudge: judge, config: { maxRounds: 2 } };
    const before = new Ledger(file, Date.now, true);
    const first = before.attempts(job)[0];
    const original = before.state(job);
    before.close();
    if (at === 'drift') {
      await assert.rejects(runNote(file, 'accepted', { ...settings, task: { ...note, materials: [] } }));
      await assert.rejects(runNote(file, 'accepted', { ...settings, task: { ...note, id: 'renamed' } }));
      await assert.rejects(runNote(file, 'accepted', { ...settings, mockJudge: meetingJudge() }));
      await assert.rejects(runNote(file, 'accepted', { ...settings, config: { maxRounds: 3 } }));
    }
    const calls: string[] = [];
    const report = await runNote(file, 'accepted', {
      ...settings,
      supplier: ({ context, request }) => {
        calls.push(request.id);
        if (at === 'tools' || at === 'drift') {
          assert.ok(context.messages.some(m=>m.role==='toolResult' && m.toolName==='ask_memory'));
        }
        return tool('ctf_submit', { candidate: 'B 室' });
      },
    });
    assert.ok(!report.blind && report.execution !== 'unknown');
    assert.equal(report.trialId, trialId);
    assert.equal(report.outcome, at === 'received' ? 'interrupted' : 'solved');
    assert.equal(report.execution.epoch, 2);
    assert.equal(report.execution.rounds, at === 'tools' || at === 'drift' ? 2 : 1);
    assert.equal(report.cleanup, 'released');
    assert.equal(report.jobId, job);
    assert.equal(calls.length, +(at !== 'received'));
    assert.equal(report.usage.pending, +(at === 'received'));
    const after = new Ledger(file, Date.now, true);
    try {
      assert.equal(after.state(job).active.branch, original.active.branch);
      assert.deepEqual(after.state(job).plan, original.plan);
      const entries = after.attempts(job);
      assert.ok(entries.filter(e => e.delivery && e.submitted).every(e => e.archived));
      if (at === 'reserved') {
        assert.equal(entries[0]!.stage, 'released');
        assert.equal(entries[1]!.action, first!.action);
        assert.equal(entries[1]!.index, first!.index);
        assert.notEqual(entries[1]!.id, first!.id);
      }
      if (at === 'tools' || at === 'drift') {
        assert.equal(after.effects(job).filter(e => e.kind === 'ask_memory').length, 1);
        assert.ok(after.events(job).some(e => e.name === 'restored_tools'));
      }
      assert.ok(after.resources(job).every(r => r.state === 'released'));
      assert.equal(after.events(job).filter(e => e.name === 'takeover').length, 1);
    } finally { after.close(); }
    await assert.rejects(runNote(file, 'accepted', settings));
  });
}

for (const at of ['pausing', 'stopped', 'waiting', 'terminal', 'released'] as const) {
  test('P2 T08 T14 T18 T28 one decision across pause, finalization and cleanup crash / ' + at, async t => {
    const { spawnSync } = await import('node:child_process');
    const { fileURLToPath } = await import('node:url');
    const { meetingJudge } = await import('../src/offline/judge.js');
    const file = fixture(t);
    const judge = meetingJudge();
    const child = spawnSync(process.execPath, [fileURLToPath(new URL('./pi-crash.js', import.meta.url)),
      file, JSON.stringify(judge.identity), at], { encoding: 'utf8', timeout: 12000 });
    assert.ifError(child.error);
    assert.equal(child.signal, 'SIGKILL', child.stderr);
    const { trialId, epoch, job, submission } = JSON.parse(child.stdout);
    if (at === 'waiting') judge.acceptSubmission(submission, 'B 室');
    const path=join(dirname(file),trialId+'.trace.jsonl');
    const prefix=readFileSync(path,'utf8');
    appendFileSync(path,'{"partial":');
    const recovery = { trialId, epoch, commandId: 'recover' };
    let calls = 0;
    const settings = { recovery, mockJudge: judge, config: { maxRounds: 2 },
      supplier: () => { ++calls; return tool('ctf_submit', { candidate: 'B 室' }); } };
    const report = await runNote(file, 'accepted', settings);
    assert.ok(!report.blind && report.execution !== 'unknown');
    const raw=readFileSync(path,'utf8');
    assert.ok(raw.startsWith(prefix));
    const rows=raw.trimEnd().split('\n').map(line=>JSON.parse(line));
    assert.equal(rows.filter(e=>e.type==='request').length,1);
    assert.equal(rows.filter(e=>e.type==='resume').length,1);
    assert.equal(rows.at(-1).type,'end');
    assert.equal(calls, +(at === 'pausing'));
    assert.equal(report.execution.rounds, 1);
    assert.equal(report.usage.requests, 1);
    assert.equal(report.outcome, at === 'waiting' || at === 'pausing' ? 'solved' :
      at === 'stopped' ? 'unsolved' : 'cancelled');
    assert.notEqual(report.host, 'running');
    assert.equal(report.cleanup, 'released');
    const after = new Ledger(file, Date.now, true);
    try {
      assert.equal(after.resources(job).length, 1);
      assert.ok(after.resources(job).every(r => r.state === 'released'));
      assert.equal(after.attempts(job).filter(e => e.submitted).length, 1);
      assert.equal(after.events(job).filter(e => e.name === 'takeover').length, 1);
    } finally { after.close(); }
    await assert.rejects(runNote(file, 'accepted', settings));
  });
}

for (const [mode,stage] of [['solo','plain'],['solo','summary'],['team','summary'],['solo','tail']] as const)
test('P2 T42 recover committed Pi history without replay / '+mode+' '+stage, async t=>{
  const {spawnSync}=await import('node:child_process');
  const {fileURLToPath}=await import('node:url');
  const {meetingJudge}=await import('../src/offline/judge.js');
  const {recoveryScenario}=await import('./session-crash.js');
  const file=fixture(t);
  const judge=meetingJudge();
  const child=spawnSync(process.execPath,[fileURLToPath(new URL('./session-crash.js',import.meta.url)),file,
    JSON.stringify(judge.identity),mode,stage],{encoding:'utf8',timeout:15000});
  assert.ifError(child.error);
  assert.equal(child.signal,'SIGKILL',child.stderr);
  const trialId=child.stdout.trim();
  const seen:{purpose:string;wire:string}[]=[];
  const r=await runNote(file,'accepted',{...recoveryScenario(mode==='team',stage!=='plain'),mockJudge:judge,
    recovery:{trialId,epoch:1,commandId:'resume'},
    supplier:({context,request})=>{
      seen.push({purpose:request.purpose,wire:JSON.stringify(context.messages)});
      return tool('ctf_submit',{candidate:'B 室'});
    }});
  assert.equal(r.blind,false);
  assert.equal(r.cleanup,'released');
  assert.equal(r.outcome,'solved',r.reason);
  assert.deepEqual(seen.map(x=>x.purpose),['main']);
  const wire=seen[0]!.wire;
  if(stage==='plain') assert.ok(wire.includes('decision-1') && wire.includes('toolResult'));
  else {
    assert.ok(wire.includes('saved proof for solver') && !wire.includes('decision-1'));
    assert.ok(wire.includes('decision-2') && wire.includes('decision-3') && wire.includes('toolResult'));
    if(stage==='tail')assert.ok(wire.includes('decision-4'));
  }
  assert.ok(r.jobId);
  const book=new Ledger(file,Date.now,true);
  try {
    const rows=book.attempts(r.jobId);
    assert.equal(rows.filter(x=>x.purpose==='compression').length,+(stage!=='plain'));
    assert.equal(book.state(r.jobId).rounds,stage==='plain'?2:stage==='tail'?5:4);
    assert.ok(rows.every(row=>row.stage==='settled' && row.delivered));
  } finally {book.close();}
});

for(const defect of ['missing','tampered','expired','stale'])test('T42 solo recovery blocks unsafe continuations / '+defect,async t=>{
  const {DatabaseSync}=await import('node:sqlite');
  const {spawnSync}=await import('node:child_process');
  const {fileURLToPath}=await import('node:url');
  const {meetingJudge}=await import('../src/offline/judge.js');
  const {recoveryScenario}=await import('./session-crash.js');
  const file=fixture(t),judge=meetingJudge();
  const child=spawnSync(process.execPath,[fileURLToPath(new URL('./session-crash.js',import.meta.url)),file,
    JSON.stringify(judge.identity),'solo','summary'],{encoding:'utf8',timeout:15000});
  assert.ifError(child.error);
  assert.equal(child.signal,'SIGKILL',child.stderr);
  const trialId=child.stdout.trim();
  using db=new DatabaseSync(join(dirname(file),'evidence.sqlite'));
  const rows=db.prepare('SELECT checksum,body FROM ev_solver WHERE trial_id=?').all(trialId);
  assert.equal(rows.length,2);
  const current=rows.find(row=>String(row.body).includes('saved proof for solver'))!;
  assert.ok(current);
  if(defect==='missing')db.exec('DELETE FROM ev_solver');
  if(defect==='tampered')db.exec("UPDATE ev_solver SET body='{}'");
  if(defect==='expired')db.exec('UPDATE ev_solver SET expires=1');
  if(defect==='stale')db.prepare('DELETE FROM ev_solver WHERE checksum=?').run(String(current.checksum));
  let calls=0;
  const r=await runNote(file,'accepted',{...recoveryScenario(false,true),mockJudge:judge,
    recovery:{trialId,epoch:1,commandId:'resume'},
    supplier:()=>{calls++;return answer('unexpected');}});
  assert.equal(calls,0);
  assert.equal(r.blind,false);
  assert.equal(r.outcome,'interrupted');
  assert.equal(r.cleanup,'released');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM ev_solver').get()?.n,0);
});
