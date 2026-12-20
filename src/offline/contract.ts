import type { Resolved } from '../preview.js';
import { model } from '../runtime/calls.js';
import { categories, type Purpose } from '../runtime/policy.js';

// Only the in-process notes fixture uses these prices and this audit window.
// They are not authorizations or defaults for any external provider.
export const price = Object.freeze({ unit: 1, input: 1, output: 1, cacheRead: 1, cacheWrite: 1 });
export const retentionAfterJudgeMs = 3_600_000;
export const capacities = Object.freeze({ contextWindow: model.contextWindow, maxOutputTokens: model.maxTokens });
export function effectiveLimits(config: Resolved) {
  return {
    contextWindow: Math.min(config.contextWindow ?? Infinity, capacities.contextWindow),
    maxOutputTokens: Math.min(config.maxOutputTokens ?? Infinity, capacities.maxOutputTokens),
  };
}

export function dataScope(purpose: Purpose, references: boolean) {
  if (purpose === 'question') return ['prompt', 'metadata'] as const;
  return categories.filter(c => c !== 'reference' || references);
}

export const features = (config: Resolved) => ({
  memoryAgent: config.memoryAgent, intentView: config.intentView, organize: config.organize, semantic: config.semantic,
  allowCompaction: config.allowCompaction, completionReview: config.completionReview, questions: config.questions,
  references: config.references, commander: config.commander,
});
