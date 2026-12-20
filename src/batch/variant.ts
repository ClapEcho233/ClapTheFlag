import { buildIdentity } from '../identity.js';
import { capacities, dataScope, features, price, retentionAfterJudgeMs } from '../offline/contract.js';
import { jobCostMicros, parseOptions, requestsFor, resolveOptions, toolsFor } from '../preview.js';
import { questionVersion } from '../runtime/auxiliary.js';
import { OFFLINE_MODEL } from '../runtime/calls.js';
import type { Scope } from '../runtime/ledger.js';
import { digest, purposes, roleFor } from '../runtime/policy.js';
import type { BatchTrial, Settings, Variant } from './types.js';

type Permissions = {
  questions?: readonly { operator: string; action: string; question: string }[];
  reference?: string;
};

const backend = process.platform === 'darwin' ? 'seatbelt' : process.platform === 'linux' ? 'bubblewrap' : 'unsupported';

// Only the explicitly selected offline note adapter has this contract. Other
// sources keep their own settings and never acquire a grant through preview.
export async function freezeOfflineVariant(version: string, settings: Settings, permissions: Permissions = {}): Promise<Variant> {
  const normalized = Object.fromEntries(Object.entries(parseOptions(settings)).sort(([a], [b]) => a.localeCompare(b)));
  const config = resolveOptions(normalized);
  if (config.conflicts.length) throw new Error('Conflicting offline configuration');
  const reference = permissions.reference ?? null;
  const questionVersions = (permissions.questions ?? []).map(q => questionVersion(q.operator, q.action, q.question));
  if ((!config.questions && questionVersions.length) || config.references !== (reference !== null) ||
    (reference !== null && !/^[a-f0-9]{64}$/.test(reference))) throw new Error('Unmatched permissions');
  const tools = toolsFor(config);
  const {identity,revision} = await buildIdentity(tools);
  const allowed = requestsFor(config);
  return {
    version, settings: normalized, contract: {
      identity, model: OFFLINE_MODEL, tools, commit:revision.commit, revision, settingsHash: digest(config), config,
      modelLimits: capacities,
      timing: {
        maxDurationSec: config.maxDurationSec, judgeWaitSec: config.judgeWaitSec,
        ...(config.totalSec === undefined ? {} : { totalSec: config.totalSec })
      },
      purposes: purposes.filter(p => allowed[p] && (p !== 'question' || questionVersions.length > 0)),
      retry: 'disabled', workspaceNetwork: false, backend,
      price, retentionAfterJudgeMs, useUntil: null, automaticContinuation: false, outputCache: false,
      questionVersions, reference, judge: { id: 'mock-notes', version: '1' },
    }
  };
}

export function validateOfflineScope(trial: BatchTrial, scope: Scope) {
  const c = trial.contract;
  if (!c) return;
  const { config } = c;
  const versions = c.reference === null ? trial.versions : [...trial.versions, c.reference];
  if (digest(scope.features ?? null) !== digest(features(config)) ||
    digest(c.modelLimits) !== digest(capacities) || c.retentionAfterJudgeMs !== retentionAfterJudgeMs ||
    scope.trial !== trial.trialId || scope.taskHash !== trial.original ||
    scope.batch !== trial.evalRunId || scope.global !== trial.planId ||
    scope.family?.id !== trial.family.id || scope.family.plan !== trial.planId ||
    scope.family.freshOnly !== trial.family.freshOnly || scope.identity !== digest([c.identity, config]) ||
    digest(scope.price ?? null) !== digest(c.price) || scope.retry || scope.recipient !== c.model ||
    digest(scope.grants.map(g => g.purpose)) !== digest(c.purposes) ||
    scope.grants.some(g => g.recipient !== c.model || g.role !== roleFor[g.purpose] ||
      g.expires !== scope.solveAt || digest(g.categories) !== digest(dataScope(g.purpose, config.references)) ||
      g.revision !== digest([trial.trialId, g.purpose, g.versions, config, scope.solveAt]) ||
      digest(g.versions) !== digest(g.purpose === 'question' ? c.questionVersions : versions))) {
    throw new Error('Frozen authorization drift');
  }
  const { limits } = scope;
  if (limits.job.micros !== jobCostMicros(config, trial.maxMicros) ||
    limits.job.tokens !== config.maxTokens || limits.maxRounds !== config.maxRounds ||
    (limits.batch.micros ?? null) !== trial.sharedMicros || limits.batch.tokens !== undefined ||
    Object.keys(limits.global).length || limits.cleanRoomRetries !== config.cleanRoomRetries ||
    limits.contextWindow !== Math.min(config.contextWindow ?? Infinity, c.modelLimits.contextWindow) ||
    limits.maxOutputTokens !== Math.min(config.maxOutputTokens ?? Infinity, c.modelLimits.maxOutputTokens)) {
    throw new Error('Frozen resource drift');
  }
}
