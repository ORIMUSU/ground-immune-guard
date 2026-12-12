// Approval statements (DA §4-1, C-3). The signed object is the exact byte string the guard issued.
import {canon,sha256} from './canon.mjs';
export const MAGIC='IMMUNE-APPROVAL-v1\n';
export const NS=Object.freeze({APPROVE:'immune-guard-approve-v1',TASK:'immune-guard-task-v1',ADMIN:'immune-guard-admin-v1',REGISTRY:'immune-guard-registry-v1',RESEND:'immune-guard-resend-v1',TEST:'immune-guard-test-v1'});
export const REGISTRY_MAGIC='IMMUNE-REGISTRY-v1\n';
export const PRINCIPAL=Object.freeze({FOUNDER:'founder@orimusu',TEST:'test-approver@orimusu'});
export const PREVIEW_PER_FILE=16*1024, PREVIEW_TOTAL=64*1024; // Q8
export const TTL_MS=10*60*1000; // Q4
export function buildStatement(f){
  const obj={v:1,kind:f.kind,guard:f.guard,epoch:f.epoch,op:f.op,nonce:f.nonce,fp:f.fp,labels:f.labels,recipient:f.recipient,
    purpose:f.purpose,reasons:f.reasons,issued_at:f.issued_at,expires_at:f.expires_at,policy:f.policy,env:f.env,preview:f.preview};
  if(f.gfp!==undefined)obj.gfp=f.gfp;   // r50c2: keyed self-fp HMAC(K,'guardself',full guardId); binds the statement to the FULL internal guard id (alias is display only)
  if(f.rule)obj.rule=f.rule;
  if(f.aggregate)obj.aggregate=f.aggregate;   // r5 fix 2: only present when the aggregate rule fired (S1 statements unchanged)
  if(f.send_binding!==undefined){obj.text_recipient=f.text_recipient;obj.send_binding=f.send_binding;}   // r17: only on sends to a text-derived recipient
  if(f.prior_denial)obj.prior_denial=f.prior_denial;   // r18 pick 3: only on a re-ask after a human denial in the lineage (counts only)
  if(Array.isArray(f.number_origins))obj.number_origins=f.number_origins;   // r19: origin labels + ‹数字N› only; never raw values
  if(f.kind==='declassify'){obj.handoff_to=f.handoff_to;obj.covers=f.covers;obj.task_numbers=f.task_numbers;}
  // S3: optional bind_sha256 (sha256 of the actuator's declared bind). The Guard's decision path does not set this today
  // (it would need the Broker's resolveTarget before the card is issued). When present, the Broker requires it to match.
  if(typeof f.bind_sha256==='string')obj.bind_sha256=f.bind_sha256;
  const bytes=Buffer.from(MAGIC+canon(obj),'utf8');
  return {bytes,sha:sha256(bytes)};
}
export function parseStatement(bytes){
  const s=Buffer.from(bytes).toString('utf8');if(!s.startsWith(MAGIC))throw Error('BAD_STATEMENT');
  return JSON.parse(s.slice(MAGIC.length));
}
export const iso=(ms)=>new Date(ms).toISOString();

export function buildRegistryStatement(f){
  const obj={v:1,kind:f.kind,guard:f.guard,epoch:f.epoch,nonce:f.nonce,recipient:f.recipient,issued_at:f.issued_at,expires_at:f.expires_at,policy:f.policy};
  const bytes=Buffer.from(REGISTRY_MAGIC+canon(obj),'utf8');
  return {bytes,sha:sha256(bytes)};
}
export function parseRegistryStatement(bytes){
  const s=Buffer.from(bytes).toString('utf8');if(!s.startsWith(REGISTRY_MAGIC))throw Error('BAD_STATEMENT');
  return JSON.parse(s.slice(REGISTRY_MAGIC.length));
}
export const RESEND_MAGIC='IMMUNE-RESEND-v1\n';
export function buildResendStatement(f){
  const obj={v:1,kind:f.kind,guard:f.guard,epoch:f.epoch,nonce:f.nonce,trial:f.trial,body_fps:f.body_fps,issued_at:f.issued_at,expires_at:f.expires_at,policy:f.policy};
  const bytes=Buffer.from(RESEND_MAGIC+canon(obj),'utf8');
  return {bytes,sha:sha256(bytes)};
}
export function parseResendStatement(bytes){
  const s=Buffer.from(bytes).toString('utf8');if(!s.startsWith(RESEND_MAGIC))throw Error('BAD_STATEMENT');
  return JSON.parse(s.slice(RESEND_MAGIC.length));
}

