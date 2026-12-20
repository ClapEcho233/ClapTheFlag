import type { Entry } from './ledger.js';
import type { TraceCitation } from './traces.js';

export type ReviewTrigger = 'assess' | 'conflict';
export type ReviewState = 'pending' | 'reviewing' | 'reviewed' | 'timed_out' | 'skipped' | 'failed';
export type Verdict = 'supported' | 'unsupported' | 'contradicted';
export type ReviewRequest = {
  id: string; trialId: string; entryId: string; rev: number; trigger: ReviewTrigger; scope: string;
  evidence: string[]; requester: string; reviewer: string; state: ReviewState; reason: string | null;
  conflicts?: { id: string; rev: number }[];
  createdAt: number; deadline: number; updatedAt: number;
  outcome: {
    verdict: Verdict; applied: boolean; simulated: boolean; rev: number | null; ignored: string | null;
  } | null;
};
// Everything the reviewer may see. No store handle, workspace, quota, judging data or candidate text.
export type ReviewPackage = {
  requestId: string; trigger: ReviewTrigger;
  target: {
    entryId: string; rev: number; kind: string; topic: string; assertion: string; conditions: Entry['conditions'];
  };
  evidence: {
    citation: TraceCitation; tool?: string; exit?: string; material?: { name: string; version: string };
    slice: string; before: string; after: string;
    truncated: boolean; hostRedacted: boolean;
  }[];
  conflicts: { entryId: string; rev: number; status: string; assertion: string; citations: TraceCitation[] }[];
};
