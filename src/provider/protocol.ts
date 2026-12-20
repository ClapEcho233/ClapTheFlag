import type { Observation } from './adapter.js';
import { allPurposes } from '../runtime/policy.js';

const faults=['rate_limited','token_rejected','access_denied','quota','upstream','response_limit',
  'provider_error','usage_conflict','protocol','incomplete','network','aborted','usage_missing','model_mismatch'] as const;
export type Fault=typeof faults[number];

// A successful HTTP handshake can be followed by a failed model response.
// Never propagate provider messages, arbitrary codes, request IDs or tool arguments.
const sources=['response.failed','error','sse_error','embedded'] as const;
const reasons=['server_error','upstream_error','internal_error','overloaded_error','model_overloaded',
  'upstream_timeout','timeout','stream_error','stream_incomplete','rate_limit_exceeded','rate_limit_error',
  'insufficient_quota','invalid_request_error','invalid_api_key','permission_denied','context_length_exceeded',
  'invalid_tool_call','invalid_function_parameters','content_filter','content_policy_violation','safety_violation',
  'model_not_found','model_capacity_exceeded','unknown'] as const;
export type StreamError={
  source:typeof sources[number];reason:typeof reasons[number];event:number;partialTool:boolean;doneCalls:number;
  usage:'confirmed'|'missing'|'conflict';
};
export function streamReason(value:unknown):StreamError['reason'] {
  if(!value || typeof value!=='object')return 'unknown';
  const {code,type,message}=value as {code?:unknown;type?:unknown;message?:unknown};
  const known=reasons.find(x=>x===code);
  if(known)return known;
  if(typeof message==='string' && /^selected model is at capacity\b/i.test(message))return 'model_capacity_exceeded';
  return reasons.find(x=>x===type)??'unknown';
}
function checkedStreamError(raw:StreamError|undefined,events:number|undefined):StreamError|undefined {
  if(!raw || !events)return;
  const {source,reason,event,partialTool,doneCalls,usage}=raw;
  if(!sources.includes(source) || !reasons.includes(reason) || !Number.isSafeInteger(event) || event<1 ||
    event>events || typeof partialTool!=='boolean' || !Number.isSafeInteger(doneCalls) || doneCalls<0 ||
    doneCalls>=event || !['confirmed','missing','conflict'].includes(usage))return;
  return {source,reason,event,partialTool,doneCalls,usage};
}

// Interpret the standard delay in seconds or IMF-fixdate without logging
// arbitrary header text. The result is an observation, never retry authority.
export function retryAfterSeconds(header:string|null,now=Date.now()) {
  if(!header)return;
  if(/^\d+$/.test(header)){
    const seconds=Number(header);
    return Number.isSafeInteger(seconds)?seconds:undefined;
  }
  const at=Date.parse(header);
  if(!Number.isFinite(at) || new Date(at).toUTCString()!==header)return;
  return Math.max(0,Math.ceil((at-now)/1000));
}

// A transport fault and the reason the whole trial stopped are different
// facts. A stored event may predate the current classification rules.
export function firstResponseFault(details:unknown) {
  const rows=(details as {observations?:Observation[]}|undefined)?.observations;
  if(!Array.isArray(rows))return;
  const row=rows.find(r=>r?.fault);
  if(!row?.fault || !faults.includes(row.fault) || !row.purpose || !allPurposes.includes(row.purpose))return;
  const {purpose,fault,status,sseEvents,responseBytes}=row;
  if(status!==undefined && (!Number.isSafeInteger(status) || status<100 || status>599))return;
  if([sseEvents,responseBytes].some(n=>n!==undefined && (!Number.isSafeInteger(n) || n<0)))return;
  const streamError=checkedStreamError(row.streamError,sseEvents);
  const {retryAfterSec}=row;
  return {purpose,fault,status,sseEvents,responseBytes,...(streamError && {streamError}),
    ...(retryAfterSec!==undefined && Number.isSafeInteger(retryAfterSec) && retryAfterSec>=0 && {retryAfterSec})};
}

// All values in the audit record are local enums, booleans or counts. Never
// copy provider strings (including unknown tool names), fragments or errors.
export const protocolStages = Object.freeze({
  http_status:'http', content_type:'http', body_decode:'http',
  invalid_utf8:'sse', invalid_json:'sse', duplicate_sentinel:'sse', after_sentinel:'sse', event_decode:'sse',
  event_shape:'envelope', event_type:'envelope', response_id:'envelope', after_terminal:'envelope',
  chat_choices:'chat', chat_choice_index:'chat', chat_after_finish:'chat', chat_early_usage:'chat',
  chat_tool_list:'chat', chat_tool_index:'chat', chat_tool_start:'chat', chat_tool_delta:'chat',
  chat_tool_count:'chat', chat_tool_identity:'chat', chat_empty_arguments:'chat',
  done_index:'responses', duplicate_done:'responses', terminal_shape:'responses',
  output_item:'responses', missing_done:'responses', missing_identity:'responses', duplicate_id:'responses',
  item_status:'responses', done_identity:'responses', done_arguments:'responses', arguments_json:'responses',
  done_count:'responses', pi_identity:'pi', pi_arguments:'pi', pi_count:'pi', pi_stop:'pi',
  pi_decode:'pi', pi_arguments_error:'pi',
  tool_count:'delivery', tool_not_declared:'delivery', protected_value:'delivery',
  submission_shape:'delivery', submission_format:'delivery',
  review_text:'review', review_json:'review', review_shape:'review',
  memory_json:'memory', memory_shape:'memory',
} as const);
export type ProtocolCode = keyof typeof protocolStages;
export type ProtocolIssue = {
  code:ProtocolCode; stage:(typeof protocolStages)[ProtocolCode]; event?:number; outputIndex?:number;
  terminalEvent?:number; terminalCalls?:number; doneCalls:number; piCalls:number;
  piStop:'stop'|'toolUse'|'length'|'error'|'aborted'|'other';
  usage:'confirmed'|'missing'|'conflict';
  // An unverified terminal item can explain a protocol failure. It is not
  // a tool delivery, a clean-room request or a submission.
  terminalSubmission?:boolean; terminalRoom?:boolean;
};

// Keep the same structural fields in every operator-facing projection.
export function receptionSummary(o: Observation) {
  const { purpose, status, elapsedMs, fault, tools, reviewTrigger, briefBytes, responseBytes, frame, solverStatus,
    protocol, complete, responseModelMatches, sseEvents, limit } = o;
  return { purpose, status, elapsedMs, fault, tools, reviewTrigger, briefBytes, responseBytes, frame, solverStatus,
    protocol, complete, responseModelMatches, sseEvents, limit,
    ...(o.streamError && {streamError:checkedStreamError(o.streamError,sseEvents)}) };
}
