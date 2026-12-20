import { normalizeContext, toToolDeclaration, type SystemMessage, type UserMessage } from '@earendil-works/pi-ai';
import type { PublicTask } from '../material.js';
import type { Resolved } from '../preview.js';
import { inputSize } from './calls.js';
import { firstTurnParts, type Part } from './policy.js';
import { buildTools } from './tools.js';

export function initialMaterials(allowed: readonly Part[]) {
  return allowed.map(p => ({ field: p.field, text: p.text, version: p.versions![0]! }));
}

export function initialMessages(materials: ReturnType<typeof initialMaterials>): [SystemMessage, UserMessage] {
  return [
    { role: 'system', timestamp: 0, content: '仅使用获准材料。区分观察和推论，候选由独立判题器确认。' },
    { role: 'user', timestamp: 0, content: JSON.stringify(materials) },
  ];
}

// A new offline job has no brief yet. Pi declares each executable tool on
// the system message. Measure that exact transcript without running the loop.
export function initialStatus(limit?:number) {
  return limit===undefined?undefined:JSON.stringify({submissions:{limit,remaining:limit,pending:0}});
}

export function initialInputSize(config: Resolved, task: PublicTask, status=initialStatus(config.maxSubmissions)) {
  const [system, user] = initialMessages(initialMaterials(firstTurnParts(task)));
  const toolsAdded = buildTools(config, async () => { throw new Error('Preview only'); }).map(toToolDeclaration);
  const messages=[{ ...system, toolsAdded }, user];
  if(status) messages.push({role:'user',timestamp:0,content:status});
  return inputSize(normalizeContext({messages}));
}
