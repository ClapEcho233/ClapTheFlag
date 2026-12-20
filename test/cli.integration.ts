import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { digest } from '../src/runtime/policy.js';

// The real CLI runs from an empty directory. It must not depend on a project
// database, a user profile, provider credentials or an existing terminal.
function commands(t: TestContext) {
  const cwd = mkdtempSync(join(tmpdir(), 'ctf-cli-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const run = (expected: number, ...args: string[]) => {
    const preview = args[0] === 'preview';
    const file = preview ? 'preview-cli' : 'offline/cli';
    const cli = fileURLToPath(new URL('../src/' + file + '.js', import.meta.url));
    const result = spawnSync(process.execPath, [cli, ...(preview ? args.slice(1) : args)], {
      cwd, encoding: 'utf8', timeout: 45_000, env: { HOME: cwd, TMPDIR: cwd, PATH: '/usr/bin:/bin' },
    });
    assert.ifError(result.error);
    assert.equal(result.status, expected, result.stderr);
    return result.stdout;
  };
  return { cwd, run, json: (...args: string[]) => JSON.parse(run(0, ...args)) };
}

test('T01 T03 T20 T21 CLI preflight, refusal and offline read-only reconstruction', t => {
  const { cwd, run, json } = commands(t);
  const config = JSON.stringify({ memoryAgent: false });
  const before = readdirSync(cwd);
  const plan = json('preview', config);
  assert.ok(plan.offline.installed && !plan.realRunAllowed);
  assert.equal(plan.offline.features.memoryAgent, false);
  assert.equal(plan.offline.features.intentView, true);
  assert.deepEqual(plan.experiments, { intentView: true, organize: false, semantic: false });
  assert.equal(json('pilot').requests, 0);
  for (const args of [['pilot', 'rehearse', '3'], ['pilot', 'live'], ['demo', 'inline', '{"questions":true}'],
    ['demo', 'accepted', '{"unknown":1}'], ['batch', 'live']]) {
    assert.equal(run(1, ...args), '');
  }
  assert.deepEqual(readdirSync(cwd), before);
  const { reports, database, evidence, traces } = json('demo', 'inline', config);
  assert.equal(traces.length,1);
  assert.equal(plan.localTrace.format,'ctf-jsonl/1');
  const rows=readFileSync(traces[0],'utf8').trimEnd().split('\n').map(s=>JSON.parse(s));
  assert.deepEqual(rows[0].policy,plan.localTrace);
  assert.equal(rows.at(-1).trialId,reports[0].trialId);
  assert.equal(rows.at(-1).type,'end');
  assert.equal(reports.length, 1);
  assert.equal(reports[0].execution.policyHash, plan.offline.policyHash);
  assert.equal(reports[0].execution.independentSubmission, true);
  assert.equal(reports[0].usage.memoryReviews, 0);
  assert.equal(reports[0].realPasses, 0);
  const hashes = () => [database, evidence].map(file => digest(readFileSync(file)));
  const committed = hashes();
  assert.deepEqual(json('report', database).reports, reports);
  const audit = json('evidence', evidence).evidence;
  assert.equal(audit.length, 1);
  assert.ok(audit[0].citations.some((c: { material?: { submitted?: object } }) => c.material?.submitted));
  assert.deepEqual(hashes(), committed);
});

test('T09 T27 T33 a CLI dashboard reads exactly one frozen plan and discloses no private content', t => {
  const { run, json } = commands(t);
  const { database, planId, report } = json('batch', 'shared');
  assert.equal(report.progress.finished, 8);
  const before = digest(readFileSync(database));
  assert.deepEqual(json('batch', 'report', database), [{ planId, report }]);
  const html = run(0, 'dashboard', database, planId);
  assert.equal(html, run(0, 'dashboard', database));
  assert.match(html, /default-src 'none'/);
  assert.match(html, /每版共享上限/);
  assert.match(html, /题族指纹/);
  assert.match(html, /完整重复 2 题/);
  assert.match(html, /新题首试配对 2 题/);
  assert.match(html, /辅助组 0 次/);
  assert.ok(html.includes(report.variants[0].trials[0].family.slice(0, 12)));
  assert.equal(html.match(/<details>/g)?.length, 2);
  assert.equal(html.match(/收尾记录 4 份/g)?.length, 2);
  assert.doesNotMatch(html, /<script|<iframe|https?:|B 室|note\.txt|signature|candidateDigest|publicKey|lastEvent/);
  assert.equal(digest(readFileSync(database)), before);
});
