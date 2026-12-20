import { DatabaseSync } from 'node:sqlite';
import { traceKey, type Reader } from '../evidence/ledger.js';
import { EvidenceStore } from '../evidence/store.js';
import { AUDITOR,evidencePath } from './run.js';
import { Evaluation } from '../evaluation.js';
import { OFFLINE_MODEL } from '../runtime/calls.js';
import { inspectMetadata } from '../evidence/inspection.js';

export function inspectOfflineTrial(database:string,id:string) {
  const store=new Evaluation(database,{readOnly:true});
  try {
    const report=store.report(id);
    if(report.blind || report.model!==OFFLINE_MODEL)throw new Error('Inspection unavailable');
    return inspectMetadata(evidencePath(database),report);
  } finally {store.close();}
}

const tally = (values: readonly string[]) =>
  Object.fromEntries([...new Set(values)].sort().map(v => [v, values.filter(x => x === v).length]));

// Read-only review of a demo evidence ledger. Raw SQL only discovers trials and the demo's audit
// grant; every entry, quote and brief is read through the store's own permission gate.
export function inspectEvidence(filename: string, options: { now?: () => number } = {}) {
  const db = new DatabaseSync(filename, { readOnly: true });
  let rows: Record<string, unknown>[];
  try {
    rows = db.prepare(`SELECT t.id AS trial, (SELECT g.id FROM ev_grants g WHERE g.trial_id=t.id AND g.reader_id=?
      AND g.audit=1 AND g.revoked_at IS NULL ORDER BY g.rowid DESC LIMIT 1) AS grant_id FROM ev_trials t ORDER BY t.rowid`)
      .all(AUDITOR);
  } finally {
    db.close();
  }
  const store = new EvidenceStore(filename, { readOnly: true, ...(options.now ? { now: options.now } : {}) });
  try {
    return rows.map(row => {
      const trialId = String(row.trial);
      if (row.grant_id === null) return { trialId, access: 'audit_grant_missing' as const };
      const auditor: Reader = { trialId, id: AUDITOR, grantId: String(row.grant_id) };
      try {
        const entries = store.entries(auditor, 'audit');
        const { events, reviews } = store.audit(auditor);
        const brief = store.render(auditor, 'audit');
        const withdrawn = new Map<string, number>();
        const purged = new Map<string, number>();
        for (const e of events) {
          if (e.name === 'trace_withdrawn' && typeof e.details.traceId === 'string') {
            withdrawn.set(e.details.traceId, e.at);
          } else if (e.name === 'retention_purged' && Array.isArray(e.details.traces)) {
            for (const key of e.details.traces) {
              if (typeof key === 'string' && !purged.has(key)) purged.set(key, e.at);
            }
          } else if (e.name === 'trace_scrubbed' && e.details.reason === 'retention_expired' &&
              typeof e.details.traceId === 'string' && Array.isArray(e.details.versions)) {
            for (const v of e.details.versions) {
              if (Number.isSafeInteger(v)) {
                const key = traceKey(e.details.traceId, Number(v));
                if (!purged.has(key)) purged.set(key, e.at);
              }
            }
          }
        }
        return {
          trialId, access: 'audit' as const, ledgerRev: brief.ledgerRev,
          traces: events.filter(e => e.name === 'trace_recorded').length,
          inline: events.filter(e => e.name === 'inline_recorded').length,
          outstandingRetention: store.outstandingRetention(trialId),
          entries: tally(entries.map(e => e.status)),
          kinds: tally(entries.map(e => `${e.status}:${e.kind}`)),
          citations: entries.flatMap(e => e.citations.map(c => {
            const trace = store.source(auditor, 'audit', c.traceId, c.version);
            if (!trace) throw new Error('Source no longer authorized');
            const reason = trace?.risk.withdrawn ?? null;
            const retainUntil = trace?.retainUntil ?? null;
            const located = reason === null ? store.locate(auditor, 'audit', c) : null;
            const expired = reason === null && retainUntil !== null && located !== null && !located.ok && located.reason === 'review_restricted';
            return {
              entryId: e.id, rev: e.rev, status: e.status, ...c,
              source: trace.source,
              ...(trace.material && { material: {
                name: trace.material.name, version: trace.material.version,
                ...(trace.material.inline && { submitted: {
                  start: trace.material.inline.start, end: trace.material.inline.end,
                  fingerprint: trace.material.inline.fingerprint,
                } }),
              } }),
              ...(reason !== null || expired ? { quote: '' } : {}),
              check: located ? (located.ok ? 'ok' : located.reason) : 'review_restricted',
              ...(reason !== null ? { withdrawn: { reason, at: withdrawn.get(c.traceId) ?? null } } : {}),
              ...(expired ? { expired: { retainUntil, purgedAt: purged.get(traceKey(c.traceId, c.version)) ?? null } } : {}),
            };
          })),
          reviews: reviews.map(r => ({ id: r.id, entryId: r.entryId, rev: r.rev, state: r.state, reason: r.reason,
            verdict: r.outcome?.verdict ?? null, applied: r.outcome?.applied ?? false, simulated: r.outcome?.simulated ?? null })),
          briefs: {
            generated: events.filter(e => e.name === 'brief_generated').length,
            submitted: events.filter(e => e.name === 'brief_submitted').length,
            visible: events.filter(e => e.name === 'brief_visible').length,
            deleted: events.filter(e => e.name === 'brief_deleted').length,
          },
          rebuiltBrief: { purpose: brief.purpose, tokens: brief.tokens, omitted: brief.omitted, text: brief.text },
        };
      } catch {
        return { trialId, access: 'denied' as const };
      }
    });
  } finally {
    store.close();
  }
}
