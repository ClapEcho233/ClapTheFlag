import assert from 'node:assert/strict';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { inspectMode } from '../src/host.js';
import { lab, until } from './lab.js';

const mode = 'claptheflag@1';
const reviewConfig = { toolSetVersion: '1', continuation: { enabled: false } } as const;
const mainConfig = { continuation: { enabled: false } } as const;

test('T23 T17 independent review session isolation, zero tools, usage and cancellation', async t => {
  const f = await lab(t);
  await f.install();
  const status = await f.start(mode);
  assert.equal(status.activeMode.ref, mode);
  await inspectMode(f.root, f.bundle);

  // 1. Main session runs before review with synthetic marker and its normal plugin tool.
  f.model.answers.push({ tool: 'ctf_status' }, { text: 'Main run before review completed.' });
  const mainBeforeRun = await f.submit('synthetic-main-marker\nCheck status before review.', 'Main solver');
  const mainSessionId = mainBeforeRun.sessionId;
  const mainBefore = await f.finish(mainBeforeRun.runId);
  const mainBeforeRows = f.model.requests.slice(0);
  assert.equal(mainBefore.run.status, 'completed', JSON.stringify(mainBefore.run.error));
  assert.equal(mainBefore.timeline.completionWarning, undefined);
  assert.equal(mainBeforeRows.length, 2);
  assert.deepEqual(mainBeforeRows.map(row => row.tools), [['ctf_status'], ['ctf_status']]);
  assert.ok(mainBeforeRows.every(row => row.sawMarker));
  assert.ok(mainBeforeRows.every(row => !row.review));
  assert.ok(mainBeforeRows.every(row => row.state === 'answered' && row.usage !== undefined));
  assert.partialDeepStrictEqual(mainBefore.run.tools, [{
    call: { toolName: 'ctf_status' },
    result: { effect: 'none', outcome: { status: 'success', content: [{ type: 'text', text: JSON.stringify({ offline: true, settled: 0 }) }] } },
  }]);
  const mainUsageBefore = await f.send({ type: 'session.usage', sessionId: mainSessionId });
  assert.equal(mainUsageBefore.sessionId, mainSessionId);
  assert.equal(mainUsageBefore.total.requests, 2);
  assert.equal(mainUsageBefore.total.unknownUsageRequests, 0);
  assert.equal(mainUsageBefore.total.inputTokens, 40);
  assert.equal(mainUsageBefore.total.outputTokens, 20);

  const [workspace] = await f.send({ type: 'workspace.query' });
  assert.ok(workspace, 'Expected active workspace');
  const workspaceId = workspace.id;

  // 2. Independent review session on the same Host via Path B (toolSetVersion = "1").
  const { sessionId: reviewSessionId } = await f.send({
    type: 'session.create', workspaceId, title: 'Memory review',
  });
  assert.notEqual(reviewSessionId, mainSessionId);
  const reviewStart = f.model.requests.length;
  f.model.answers.push({ text: JSON.stringify({ status: 'inferred', supported: false }) });
  const reviewRun = await f.send({
    type: 'run.submit',
    input: {
      workspaceId,
      sessionId: reviewSessionId,
      content: [{ type: 'text', text: 'Verify only the authorized synthetic snapshot: note line 1 mentions proposed Room A.' }],
      nonInteractive: true,
      config: reviewConfig,
    },
  });
  const reviewDone = await f.finish(reviewRun.runId);
  const reviewRows = f.model.requests.slice(reviewStart);
  assert.equal(reviewDone.run.status, 'completed', JSON.stringify(reviewDone.run.error));
  assert.equal(reviewDone.timeline.completionWarning, undefined);
  assert.equal(reviewDone.run.tools?.length ?? 0, 0);
  assert.equal(reviewRows.length, 1);
  assert.deepEqual(reviewRows[0]?.tools, []);
  assert.equal(reviewRows[0]?.sawMarker, false);
  assert.equal(reviewRows[0]?.review, false);
  assert.equal(reviewRows[0]?.state, 'answered');
  assert.deepEqual(reviewRows[0]?.usage, { input_tokens: 20, output_tokens: 10 });

  // 3. Separate session.usage accounting for review vs main session.
  const reviewUsage = await f.send({ type: 'session.usage', sessionId: reviewSessionId });
  const mainUsageMid = await f.send({ type: 'session.usage', sessionId: mainSessionId });
  assert.equal(reviewUsage.sessionId, reviewSessionId);
  assert.equal(reviewUsage.total.requests, 1);
  assert.equal(reviewUsage.total.unknownUsageRequests, 0);
  assert.equal(reviewUsage.total.inputTokens, 20);
  assert.equal(reviewUsage.total.outputTokens, 10);
  assert.equal(reviewUsage.subagent.requests, 0);
  assert.deepEqual(mainUsageMid.total, mainUsageBefore.total);

  // 4. Cancel an in-flight review session request; unknown usage must not be counted as zero.
  const { sessionId: cancelledReviewSessionId } = await f.send({
    type: 'session.create', workspaceId, title: 'Cancelled memory review',
  });
  assert.notEqual(cancelledReviewSessionId, mainSessionId);
  assert.notEqual(cancelledReviewSessionId, reviewSessionId);
  const cancelStart = f.model.requests.length;
  f.model.answers.push('hold');
  const cancelRun = await f.send({
    type: 'run.submit',
    input: {
      workspaceId,
      sessionId: cancelledReviewSessionId,
      content: [{ type: 'text', text: 'Verify authorized synthetic snapshot before cancellation.' }],
      nonInteractive: true,
      config: reviewConfig,
    },
  });
  const pendingRow = await until(() => f.model.requests[cancelStart], row => row?.state === 'pending');
  assert.ok(pendingRow);
  assert.deepEqual(pendingRow.tools, []);
  assert.equal(pendingRow.sawMarker, false);
  assert.equal(pendingRow.review, false);
  await f.send({ type: 'run.cancel', runId: cancelRun.runId, reason: 'Offline review cancellation check' });
  const cancelDone = await f.finish(cancelRun.runId);
  assert.equal(cancelDone.run.status, 'cancelled');
  const closedRow = await until(() => f.model.requests[cancelStart], row => row?.state === 'closed');
  assert.ok(closedRow);
  const cancelRows = f.model.requests.slice(cancelStart);
  assert.equal(cancelRows.length, 1);
  assert.equal(closedRow.usage, undefined);
  const cancelUsage = await f.send({ type: 'session.usage', sessionId: cancelledReviewSessionId });
  assert.equal(cancelUsage.sessionId, cancelledReviewSessionId);
  assert.equal(cancelUsage.total.requests, 1);
  assert.equal(cancelUsage.total.unknownUsageRequests, 1);
  assert.equal(cancelUsage.total.inputTokens, 0);
  assert.equal(cancelUsage.total.outputTokens, 0);
  assert.equal(cancelUsage.subagent.requests, 0);

  // 5. Main session continues normally after review sessions with its original tool set and context.
  const mainAfterStart = f.model.requests.length;
  f.model.answers.push({ tool: 'ctf_status' }, { text: 'Main run after review completed.' });
  const mainAfterRun = await f.send({
    type: 'run.submit',
    input: {
      workspaceId,
      sessionId: mainSessionId,
      content: [{ type: 'text', text: 'Check status again after review.' }],
      nonInteractive: true,
      config: mainConfig,
    },
  });
  const mainAfter = await f.finish(mainAfterRun.runId);
  const mainAfterRows = f.model.requests.slice(mainAfterStart);
  assert.equal(mainAfter.run.status, 'completed', JSON.stringify(mainAfter.run.error));
  assert.equal(mainAfter.timeline.completionWarning, undefined);
  assert.equal(mainAfterRows.length, 2);
  assert.deepEqual(mainAfterRows.map(row => row.tools), [['ctf_status'], ['ctf_status']]);
  assert.ok(mainAfterRows.every(row => row.sawMarker));
  assert.ok(mainAfterRows.every(row => !row.review));
  assert.ok(mainAfterRows.every(row => row.state === 'answered' && row.usage !== undefined));
  assert.partialDeepStrictEqual(mainAfter.run.tools, [{
    call: { toolName: 'ctf_status' },
    result: { effect: 'none', outcome: { status: 'success', content: [{ type: 'text', text: JSON.stringify({ offline: true, settled: 0 }) }] } },
  }]);

  const mainUsageAfter = await f.send({ type: 'session.usage', sessionId: mainSessionId });
  const reviewUsageAfter = await f.send({ type: 'session.usage', sessionId: reviewSessionId });
  assert.equal(mainUsageAfter.total.requests, 4);
  assert.equal(mainUsageAfter.total.unknownUsageRequests, 0);
  assert.equal(mainUsageAfter.total.inputTokens, 80);
  assert.equal(mainUsageAfter.total.outputTokens, 40);
  assert.deepEqual(reviewUsageAfter.total, reviewUsage.total);
  assert.equal(f.model.answers.length, 0);

  t.diagnostic(JSON.stringify({
    path: 'B (session.create + run.submit config.toolSetVersion="1")',
    totalRequests: f.model.requests.length,
    mainBefore: {
      status: mainBefore.run.status,
      requests: mainBeforeRows.length,
      tools: mainBeforeRows.map(r => r.tools),
      sawMarker: mainBeforeRows.map(r => r.sawMarker),
      review: mainBeforeRows.map(r => r.review),
      usage: mainUsageBefore.total,
    },
    review: {
      status: reviewDone.run.status,
      completionWarning: reviewDone.timeline.completionWarning ?? null,
      requests: reviewRows.length,
      tools: reviewRows.map(r => r.tools),
      sawMarker: reviewRows.map(r => r.sawMarker),
      review: reviewRows.map(r => r.review),
      usage: reviewUsage.total,
    },
    cancelledReview: {
      status: cancelDone.run.status,
      requests: cancelRows.length,
      tools: cancelRows.map(r => r.tools),
      sawMarker: cancelRows.map(r => r.sawMarker),
      review: cancelRows.map(r => r.review),
      requestState: closedRow.state,
      providerUsage: closedRow.usage ?? null,
      usage: cancelUsage.total,
    },
    mainAfter: {
      status: mainAfter.run.status,
      requests: mainAfterRows.length,
      tools: mainAfterRows.map(r => r.tools),
      sawMarker: mainAfterRows.map(r => r.sawMarker),
      review: mainAfterRows.map(r => r.review),
      usage: mainUsageAfter.total,
    },
  }));
});

test('T23 T13 review session refuses ungranted main plugin tool calls', async t => {
  const f = await lab(t);
  await f.install();
  await f.start(mode);
  const [existing] = await f.send({ type: 'workspace.query' });
  const workspaceId = existing?.id ??
    (await f.send({ type: 'workspace.create', rootUri: pathToFileURL(f.root).href })).workspaceId;
  const { sessionId: reviewSessionId } = await f.send({
    type: 'session.create', workspaceId, title: 'Tool refusal review',
  });
  f.model.answers.push({ tool: 'ctf_status' }, { text: 'Cannot call tools in review session.' });
  const reviewRun = await f.send({
    type: 'run.submit',
    input: {
      workspaceId,
      sessionId: reviewSessionId,
      content: [{ type: 'text', text: 'Attempt calling a main-session tool inside a review session.' }],
      nonInteractive: true,
      config: reviewConfig,
    },
  });
  const reviewDone = await f.finish(reviewRun.runId);
  const usage = await f.send({ type: 'session.usage', sessionId: reviewSessionId });
  assert.equal(reviewDone.run.status, 'completed', JSON.stringify(reviewDone.run.error));
  assert.equal(reviewDone.timeline.completionWarning, undefined);
  assert.equal(f.model.requests.length, 2);
  assert.deepEqual(f.model.requests.map(r => r.tools), [[], []]);
  assert.ok(f.model.requests.every(r => !r.sawMarker && !r.review));
  assert.equal(reviewDone.run.tools?.length, 1);
  assert.equal(reviewDone.run.tools?.[0]?.call.toolName, 'ctf_status');
  assert.equal(reviewDone.run.tools?.[0]?.result?.outcome.status, 'error');
  assert.equal(reviewDone.run.tools?.[0]?.result?.outcome.error?.code, 'TOOL_UNAVAILABLE');
  assert.equal(reviewDone.run.tools?.[0]?.result?.effect, 'none');
  assert.equal(usage.total.requests, 2);
  assert.equal(usage.total.unknownUsageRequests, 0);
  assert.equal(usage.subagent.requests, 0);
  assert.equal(f.model.answers.length, 0);
  t.diagnostic(JSON.stringify({
    status: reviewDone.run.status,
    requests: f.model.requests.length,
    tools: f.model.requests.map(r => r.tools),
    attempted: reviewDone.run.tools?.map(tool => ({
      name: tool.call.toolName,
      effect: tool.result?.effect,
      status: tool.result?.outcome.status,
      error: tool.result?.outcome.error?.code,
    })),
    usage: usage.total,
  }));
});
