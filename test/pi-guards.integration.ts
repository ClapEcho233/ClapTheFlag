import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { signReceipt } from '../src/receipt.js';
import type { Submission } from '../src/judging.js';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { setImmediate as tick } from 'node:timers/promises';
import { fauxAssistantMessage } from '@earendil-works/pi-ai';
import { Evaluation } from '../src/evaluation.js';
import { answer, tool } from '../src/offline/fixtures.js';
import { meetingJudge } from '../src/offline/judge.js';
import { runNote } from '../src/offline/run.js';
import type { Invoice } from '../src/runtime/calls.js';
import { Ledger } from '../src/runtime/ledger.js';
import { digest } from '../src/runtime/policy.js';
import { usage } from './runtime-lab.js';

function database(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ctf-guards-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'trial.sqlite');
}

test('T26 a zero solving window is missing at startup, distinct from expiry after admission', async t => {
  for (const config of [{ maxDurationSec: 0 }, { totalSec: 0 }]) {
    const report = await runNote(database(t), 'accepted', { config });
    assert.ok(!report.blind);
    assert.deepEqual([report.outcome, report.valid, report.usage.requests], ['environment_error', false, 0]);
  }
  const expired = await runNote(database(t), 'solve-deadline');
  assert.ok(!expired.blind);
  assert.deepEqual([expired.reason, expired.valid, expired.usage.requests], ['solve_deadline', true, 1]);
});

for (const maxRounds of [1, 2]) {
  test('T24 T42 no compression fee for a decision beyond maxRounds=' + maxRounds, async t => {
    const payload = 'X'.repeat(12_000);
    const revision = 'v1', sources = [{ source: '合成资料', id: 'a', version: '1', text: payload }];
    const hash = digest([revision, sources]);
    for (const allowCompaction of [true, false]) {
      const purposes: string[] = [];
      const report = await runNote(database(t), 'no-candidate', {
        config: { maxRounds, allowCompaction, references: true, contextWindow: 14_500, maxOutputTokens: 1024 },
        references: { snapshot: { revision, sources, hash }, approvedHash: hash },
        supplier({ request, context }) {
          purposes.push(request.purpose);
          if (purposes.length === 1) return { ...tool('reference_lookup', { query: 'X' }), usage: usage(9) };
          return assert.fail('The only tool turn cannot be split');
        },
      });
      assert.ok(!report.blind && report.execution !== 'unknown');
      assert.deepEqual(purposes,['main']);
      assert.equal(report.reason, maxRounds===1?'round_limit':'window_exhausted');
      assert.equal(report.execution.rounds,1);
      assert.equal(report.usage.knownMicros,9);
    }
  });
}

for (const phase of ['permitted', 'immediate', 'inflight', 'conflict', 'retry', 'cancel', 'continue'] as const) {
  test('T07 T08 T24 T44 preserve the Pi stop cause and original charge / ' + phase, async t => {
    const file = database(t);
    const peer = new Ledger(file);
    const stop = new AbortController();
    const late = Promise.withResolvers<Invoice>();
    const sent: string[] = [];
    let transport: AbortSignal | undefined;
    try {
      const report = await runNote(file, 'no-candidate', {
        config: { maxRounds: 1 }, signal: AbortSignal.any([stop.signal, AbortSignal.timeout(10_000)]),
        retry: { max: 1, waitMs: phase === 'continue' ? 0 : 10_000, faults: ['busy'] },
        probe(event, request) {
          if (event === 'permitted' && phase === 'permitted') peer.revoke(request.job, 'main');
          if (event === 'settled' && request.index === 0) {
            if (phase === 'retry') peer.revoke(request.job, 'main');
            if (phase === 'cancel') stop.abort();
          }
        },
        supplier({ request, signal }) {
          sent.push(request.purpose);
          transport = signal;
          if (phase === 'immediate' || phase === 'inflight') peer.revoke(request.job, 'main');
          if (phase === 'conflict') {
            peer.settle(request.job, request.id, { input: 7 });
            peer.settle(request.job, request.id, { input: 8 });
          }
          if (phase === 'conflict' || phase === 'inflight') return late.promise;
          if (['retry', 'cancel', 'continue'].includes(phase) && !request.index) {
            return { reply: fauxAssistantMessage([], { stopReason: 'error' }), transient: 'busy', usage: usage(11) };
          }
          return { ...answer('done'), usage: usage(7) };
        },
      });
      assert.ok(!report.blind && report.execution !== 'unknown');
      const expected = phase === 'cancel' ? 'cancelled' : phase === 'continue' ? 'unsolved' :
        phase === 'conflict' ? 'metering_error' : 'permission_error';
      assert.equal(report.outcome, expected);
      assert.equal(report.execution.rounds, 1);
      assert.deepEqual(sent, phase === 'permitted' ? [] : phase === 'continue' ? ['main', 'main'] : ['main']);
      assert.equal(report.usage.requests, sent.length);
      assert.equal(report.cleanup, 'released');
      if (phase === 'inflight' || phase === 'conflict') {
        assert.equal(transport?.aborted, true);
        assert.equal(report.usage.pending, 1);
        late.resolve({ ...answer('discarded'), usage: usage(7) });
        await tick();
        const reader = new Evaluation(file, { readOnly: true });
        try {
          const final = reader.report(report.trialId);
          assert.ok(!final.blind);
          assert.deepEqual([final.outcome, final.usage.pending, final.usage.knownMicros], [expected, 0, 7]);
        } finally { reader.close(); }
      } else {
        assert.equal(report.usage.knownMicros, phase === 'permitted' ? 0 : phase === 'immediate' ? 7 :
          phase === 'continue' ? 18 : 11);
      }
      assert.equal(peer.attempts(report.jobId!).filter(r => r.delivered).length, +(phase === 'continue'));
    } finally { peer.close(); }
  });
}

test('T08 T18 pending receipts can arrive after the loop stops and before the cutoff',async t=>{
  for(const delay of [901_000,904_999,905_000]){
    const judge=meetingJudge();
    const start=1_000_000;
    let now=start,n=0;
    const report=await runNote(database(t),'no-candidate',{
      now:()=>now,config:{judgeWaitSec:5},
      mockJudge:{...judge,deliver:at=>at>=start+delay?judge.deliver(at):[]},
      supplier:()=>{now=start+899_000;return ++n===1?tool('ctf_submit',{candidate:'B 室'}):answer('done');},
    });
    assert.ok(!report.blind);
    assert.equal(report.outcome,delay<905_000?'solved':'judge_error');
    assert.equal(n,2);
  }
});

test('T29 an independent judge rechecks a conflict once without another submission',async t=>{
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const identity={...meetingJudge().identity,publicKey:publicKey.export({format:'pem',type:'spki'}).toString()};
  let submitted:Submission|undefined, delivered=false, reviews=0, sends=0;
  const signed=(kind:'decision'|'review',verdict:'accepted'|'rejected',issuedAt:number)=>signReceipt({
    kind,verdict,issuedAt,id:randomUUID(),digest:submitted!.digest,trialId:submitted!.trialId,
    judgeId:identity.id,version:identity.version,simulated:true,
  },privateKey);
  const judge={identity,acceptSubmission(s:Submission){assert.equal(submitted,undefined);submitted=s;},
    deliver(at:number){
      if(!submitted || delivered)return [];
      delivered=true;
      return [signed('decision','rejected',at),signed('decision','accepted',at)];
    },
    review(trial:string,id:string,at:number){
      assert.equal(trial,submitted!.trialId);
      assert.equal(id,submitted!.id);
      reviews++;
      return signed('review','accepted',at);
    }};
  const report=await runNote(database(t),'no-candidate',{mockJudge:judge,config:{maxRounds:2,maxSubmissions:1},
    supplier:()=>++sends===1?tool('ctf_submit',{candidate:'B 室'}):answer('stop')});
  assert.ok(!report.blind);
  assert.deepEqual([report.outcome,sends,reviews,report.receipts.length,report.submissions.length],['solved',1,1,3,1]);
});

test('T08 T18 T26 T28 delayed independent decisions survive a failed second Pi request', async t => {
  for (const [mode, cause, outcome, receipts] of [
    ['accept', 'permission_error', 'solved', 1],
    ['reject', 'permission_error', 'permission_error', 1],
    ['timeout', 'permission_error', 'judge_error', 0],
    ['provider', 'provider_error', 'solved', 1],
    ['cancel', 'cancelled', 'cancelled', 0],
    ['waiting', 'solve_deadline', 'solved', 1],
    ['at-deadline', 'solve_deadline', 'judge_error', 0],
  ] as const) {
    const judge = meetingJudge();
    const stop = new AbortController();
    const sent: string[] = [];
    let now = 1_000_000, ended = false;
    let revoke!: () => void;
    const report = await runNote(database(t), 'no-candidate', {
      now: () => now, signal: stop.signal, config: { judgeWaitSec: 5, completionReview: true },
      mockJudge: { ...judge, deliver: at => ended && mode !== 'timeout' ? judge.deliver(at) : [] },
      onReady({ calls }) { revoke = () => calls.book.revoke(calls.binding.job, 'main'); },
      observe() { ended = true; },
      supplier({ request }) {
        sent.push(request.purpose);
        if (sent.length === 1) {
          now += 899_000;
          return { ...tool('ctf_submit', { candidate: mode === 'reject' ? 'A 室' : 'B 室' }), usage: usage(5) };
        }
        if (mode === 'provider') throw new Error('simulated supplier interruption');
        if (mode === 'cancel') stop.abort();
        else if (mode === 'waiting') now += 2_000;
        else if (mode === 'at-deadline') now += 6_000;
        else revoke();
        return { ...answer('discarded'), usage: usage(7) };
      },
    });
    assert.ok(!report.blind);
    assert.deepEqual([report.solvingStoppedBy, report.outcome, report.receipts.length], [cause, outcome, receipts], mode);
    assert.deepEqual(sent, ['main', 'main'], mode);
    assert.equal(report.submissions.length, 1);
    assert.equal(report.cleanup, 'released');
    if (mode === 'provider') assert.equal(report.usage.pending, 1);
  }
});
