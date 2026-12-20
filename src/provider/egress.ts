import { readPlainObject, readText } from '../material.js';
import { allPurposes, integer, type Category, type Purpose } from '../runtime/policy.js';

// An optional restriction can only narrow a model-specific solve grant.
// Attachment selectors name the actual bytes, not a path supplied by a tool.
export type Egress = {
  mode:'task'|'prompt-only'|'local-only';
  attachments?:readonly string[];
  recipient?:string;
  expires?:number;
  minIntervalMs?:number;
  deny?:readonly Purpose[];
};

export function restrictions(value:Egress):Egress {
  const keys=['attachments','recipient','expires','minIntervalMs','deny'].filter(k=>Object.hasOwn(value,k));
  const fields=readPlainObject(value,['mode',...keys]);
  if (!['task','prompt-only','local-only'].includes(value.mode) ||
      fields.has('attachments') && (!Array.isArray(value.attachments) ||
        value.attachments.some(a=>typeof a!=='string'||!/^[a-f0-9]{64}$/.test(a))) ||
      fields.has('deny') && (!Array.isArray(value.deny) || value.deny.some(p=>!allPurposes.includes(p))))
    throw new Error('Invalid egress limit');
  return Object.freeze({mode:value.mode,
    ...(fields.has('recipient') && {recipient:readText(value.recipient)}),
    ...(fields.has('minIntervalMs') && {minIntervalMs:integer(value.minIntervalMs,1)}),
    ...(fields.has('expires') && {expires:integer(value.expires,1)}),
    ...(value.attachments && {attachments:Object.freeze([...new Set(value.attachments)].sort())}),
    ...(value.deny && {deny:Object.freeze([...new Set(value.deny)].sort())})});
}

export function egressOption(args:string[]) {
  const index=args.findIndex(s=>s.startsWith('--egress='));
  if (index<0) return;
  return restrictions(JSON.parse(args.splice(index,1)[0]!.slice('--egress='.length)));
}

export function grantFor(recipient:string,limits?:Egress,hash?:string|null) {
  if (limits?.mode==='local-only' || limits?.deny?.includes('main') ||
      limits?.recipient!==undefined && recipient!==limits.recipient ||
      limits?.expires!==undefined && Date.now()>=limits.expires)
    throw new Error('Provider egress unavailable');
  const promptOnly=limits?.mode==='prompt-only';
  const attachment=!promptOnly && (!limits?.attachments ||
    (hash===undefined ? limits.attachments.length>0 : !!hash && limits.attachments.includes(hash)));
  const categories:Category[]=promptOnly?['prompt','metadata']:['prompt','attachment','history','output','brief','metadata'];
  return {promptOnly,attachment,categories:categories.filter(c=>c!=='attachment'||attachment)};
}
