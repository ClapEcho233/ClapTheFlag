import type { SaturnPluginRegistrarV1, SettledToolExecution } from '@saturn-universe/plugin-sdk';

type RunId = SettledToolExecution['runId'];
type Position = SettledToolExecution['position'];
export type RecordPage = {
  records: readonly SettledToolExecution[];
  // Cursor for the next Host page; absent on the last page.
  nextAfter?: Position;
  // Position of the last settled record in the contiguous in-scope prefix, for incremental reads.
  last?: Position;
  // Present when an unsettled in-scope record stopped the contiguous prefix on this page.
  hasUnsettled?: true;
};

export async function withRecords<T>(
  api: Pick<SaturnPluginRegistrarV1, 'queryToolExecutions'>,
  scope: {
    runId: SettledToolExecution['runId'];
    agentSessionId: SettledToolExecution['agentSessionId'];
    signal: AbortSignal;
    allowedTools: readonly string[];
  },
  callback: (
    read: (runId: RunId) => Promise<readonly SettledToolExecution[]>,
    page: (runId: RunId, options?: { after?: Position; limit?: number }) => Promise<RecordPage>,
  ) => Promise<T>,
): Promise<T> {
  const { runId, agentSessionId } = scope;
  if (!runId?.trim() || !agentSessionId?.trim()) throw new Error('Invalid record scope');
  const allowed = new Set(scope.allowedTools);
  const lifetime = new AbortController();
  const signal = AbortSignal.any([scope.signal, lifetime.signal]);
  signal.throwIfAborted();
  if (!api.queryToolExecutions) throw new Error('Host queryToolExecutions unavailable');

  async function page(requested: RunId, options: { after?: Position; limit?: number } = {}): Promise<RecordPage> {
    signal.throwIfAborted();
    if (requested !== runId) throw new Error('Cross-run query denied');
    if (!api.queryToolExecutions) throw new Error('Host queryToolExecutions unavailable');
    const { after, limit } = options;
    if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 1 || limit > 50)) throw new Error('Invalid page limit');
    // Stop waiting even if the Host never settles the pending page.
    const revoked = Promise.withResolvers<never>();
    const abort = () => revoked.reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
    try {
      const result = await Promise.race([
        api.queryToolExecutions({
          runId, agentSessionId, ...(after === undefined ? {} : { after }), ...(limit === undefined ? {} : { limit }),
        }),
        revoked.promise,
      ]);
      signal.throwIfAborted();
      let last: Position | undefined;
      let hasUnsettled = false;
      for (const record of result.records) {
        if (record.runId !== runId || record.agentSessionId !== agentSessionId) continue;
        if (record.status !== 'settled') {
          hasUnsettled = true;
          break;
        }
        if (record.position !== undefined) last = record.position;
      }
      return {
        records: result.records.filter(record =>
          record.runId === runId && record.agentSessionId === agentSessionId &&
          record.status === 'settled' && allowed.has(record.toolName)),
        ...(result.nextAfter === undefined ? {} : { nextAfter: result.nextAfter }),
        ...(last === undefined ? {} : { last }),
        ...(hasUnsettled ? { hasUnsettled: true as const } : {}),
      };
    } finally {
      signal.removeEventListener('abort', abort);
    }
  }

  // First page only; kept for the status tool and existing callers.
  const read = async (requested: RunId) => (await page(requested)).records;

  try {
    const result = await callback(read, page);
    signal.throwIfAborted();
    return result;
  } finally {
    lifetime.abort(new Error('Record callback ended'));
  }
}
