import type { Timing } from '../deadlines.js';
import type { BuildRevision, Identity } from '../identity.js';
import type { Resolved } from '../preview.js';
import type { Amount, Purpose, Tariff } from '../runtime/policy.js';
import type { PublicTask } from '../material.js';
import type { Scope } from '../runtime/ledger.js';

export type Qualification = 'fresh' | 'regression' | 'unknown';
export type Settings = Record<string, string | number | boolean | null>;
export type Variant = {
  version: string; settings: Settings;
  contract?: {
    identity: Identity; model: string; commit: string; revision?:BuildRevision; settingsHash: string; config: Resolved;
    modelLimits: { contextWindow: number; maxOutputTokens: number };
    tools: string[]; timing: Timing; purposes: Purpose[]; retry: 'disabled';
    workspaceNetwork: false; backend: 'seatbelt' | 'bubblewrap' | 'unsupported';
    price: Tariff; retentionAfterJudgeMs: number; useUntil: null;
    automaticContinuation: false; outputCache: false;
    questionVersions: string[]; reference: string | null;
    judge: { id: string; version: string };
  };
};
export type BatchPlan = {
  tasks: readonly { task: PublicTask; family: string | null }[];
  variants: readonly Variant[];
  variable: string;
  repeats?: number;
  maxMicros?: number;
  sharedMicros?: number;
  freshOnly?: boolean;
  blind?: boolean;
};
export type BatchTrial = Variant & {
  planId: string;
  trialId: string;
  evalRunId: string;
  taskId: string;
  source: string;
  original: string;
  fingerprint: string;
  versions: string[];
  conditions: string;
  ordinal: number;
  repetitions: number;
  initialUpper?: Amount;
  maxMicros: number;
  sharedMicros: number | null;
  family: NonNullable<Scope['family']>;
  qualification: Qualification;
  blind: boolean;
};
