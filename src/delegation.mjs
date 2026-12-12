// common actuator: delegation v1. One record says who (delegator) let which agent do which operation kind (op_kind) on
// which target, under which conditions, until when, and whether a signed card is still needed (approval). The same record
// means the same thing for every operation kind (pass line 5). Pure: no I/O, no clock of its own (now is passed in).
//
// Decision order owned by the common layer:
//   1 missing -> DENIED DELEGATION_MISSING; malformed -> DENIED DELEGATION_MALFORMED
//   2 agent / op_kind differ -> DENIED DELEGATION_AGENT_MISMATCH / DELEGATION_OP_MISMATCH
//   3 now >= expires_at -> DENIED DELEGATION_EXPIRED (valid only while now < expires_at)
//   4 (registry) no actuator -> DENIED ACTUATOR_NOT_REGISTERED
//   5 (actuator) resolveTarget fails -> UNRESOLVED TARGET_UNRESOLVED
//   6 resolved target not covered -> DENIED DELEGATION_TARGET_OUT_OF_SCOPE
//   7 a condition fails -> DENIED DELEGATION_CONDITION_VIOLATED; cannot be evaluated -> DENIED DELEGATION_CONDITION_UNEVALUABLE
//   8 the existing guard decision, then the card (approval:'card' -> UNRESOLVED CARD_PENDING until signed)
// checkDelegation = steps 1-3, checkTarget = steps 6-7 (checkTargetScope = step 6 alone). Steps 4, 5 and 8 live in the Broker / guard.
import {canon,sha256} from './canon.mjs';
import {OP_KINDS} from './actuator-types.mjs';

const KEYS=['v','delegator','agent','op_kind','target','conditions','expires_at','approval'];
const ID_RE=/^[A-Za-z0-9._:@+-]{1,128}$/;
const KIND_RE=/^[a-z][a-z0-9_.-]{0,31}$/;
const FACT_RE=/^[a-z][a-z0-9_]{0,39}$/;
const CMPS=new Set(['eq','ne','le','ge','prefix','in']);
const ISO_RE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;   // an explicit offset is required
const prim=(x)=>typeof x==='string'?x.length<=256:typeof x==='number'&&Number.isFinite(x);
const deny=(reason)=>({ok:false,verdict:'DENIED',reason});

/** Structural check. Returns null when well-formed, else a short code (never echoes values). */
export function malformed(d){
  if(!d||typeof d!=='object'||Array.isArray(d))return 'NOT_OBJECT';
  const ks=Object.keys(d);if(ks.length!==KEYS.length||!KEYS.every((k)=>ks.includes(k)))return 'KEYS';
  if(d.v!==1)return 'VERSION';
  if(typeof d.delegator!=='string'||!ID_RE.test(d.delegator))return 'DELEGATOR';
  if(typeof d.agent!=='string'||!ID_RE.test(d.agent))return 'AGENT';
  if(!OP_KINDS.includes(d.op_kind))return 'OP_KIND';
  const t=d.target;
  if(!t||typeof t!=='object'||Array.isArray(t)||typeof t.kind!=='string'||!KIND_RE.test(t.kind))return 'TARGET';
  const tk=Object.keys(t).filter((k)=>k!=='kind');
  if(tk.length!==1||!['id','id_pattern'].includes(tk[0])||typeof t[tk[0]]!=='string'||!t[tk[0]]||t[tk[0]].length>256)return 'TARGET';
  if(!Array.isArray(d.conditions)||d.conditions.length>16)return 'CONDITIONS';
  for(const c of d.conditions){
    if(!c||typeof c!=='object'||Array.isArray(c))return 'CONDITION';
    const ck=Object.keys(c);if(ck.length!==3||!['fact','cmp','value'].every((k)=>ck.includes(k)))return 'CONDITION';
    if(typeof c.fact!=='string'||!FACT_RE.test(c.fact)||!CMPS.has(c.cmp))return 'CONDITION';
    if(c.cmp==='in'?!(Array.isArray(c.value)&&c.value.length>=1&&c.value.length<=64&&c.value.every(prim)):!prim(c.value))return 'CONDITION';
  }
  if(typeof d.expires_at!=='string'||!ISO_RE.test(d.expires_at)||Number.isNaN(Date.parse(d.expires_at)))return 'EXPIRES_AT';
  if(d.approval!=='card'&&d.approval!=='pre')return 'APPROVAL';
  return null;
}
/** sha256 of the canonical JSON (the id a request names; the record itself is looked up by the Broker, never taken from the caller). */
export const delegationSha=(d)=>sha256(canon(d));

/** Steps 1-3. ctx = {agent, op_kind, now (ms)}. */
export function checkDelegation(d,ctx){
  if(d===null||d===undefined)return deny('DELEGATION_MISSING');
  if(malformed(d))return deny('DELEGATION_MALFORMED');
  if(!ctx||typeof ctx.agent!=='string'||d.agent!==ctx.agent)return deny('DELEGATION_AGENT_MISMATCH');
  if(d.op_kind!==ctx.op_kind)return deny('DELEGATION_OP_MISMATCH');
  if(!Number.isFinite(ctx.now)||!(ctx.now<Date.parse(d.expires_at)))return deny('DELEGATION_EXPIRED');   // == expires_at is expired
  return {ok:true};
}
const globRe=(p)=>new RegExp('^'+p.split('*').map((s)=>s.replace(/[.+?^${}()|[\]\\]/g,'\\$&')).join('.*')+'$');
/** Step 6 only: is {target_kind, target_id} inside the delegation's target? Used by checkTarget, and by the Broker BEFORE
 *  resolveTarget with the target an actuator declares from its args alone (meta.target_from), so an out-of-scope request is refused
 *  before any network or credential use. */
export function checkTargetScope(d,t0){
  const t=d&&d.target;
  if(!t||!t0||t0.target_kind!==t.kind||typeof t0.target_id!=='string')return deny('DELEGATION_TARGET_OUT_OF_SCOPE');
  if(t.id!==undefined?t0.target_id!==t.id:!globRe(t.id_pattern).test(t0.target_id))return deny('DELEGATION_TARGET_OUT_OF_SCOPE');
  return {ok:true};
}
/** Steps 6-7 against a resolved plan {target_kind, target_id, facts}. */
export function checkTarget(d,plan){
  const sc=checkTargetScope(d,plan);if(!sc.ok)return sc;
  const facts=plan.facts&&typeof plan.facts==='object'?plan.facts:{};
  for(const c of d.conditions){
    const r=evalCondition(c,facts);
    if(r===null)return deny('DELEGATION_CONDITION_UNEVALUABLE');
    if(r===false)return deny('DELEGATION_CONDITION_VIOLATED');
  }
  return {ok:true};
}
/** true / false / null (= cannot be evaluated: unknown fact or a type that does not fit the comparison). */
export function evalCondition(c,facts){
  if(!Object.prototype.hasOwnProperty.call(facts,c.fact))return null;
  const f=facts[c.fact];if(!prim(f))return null;
  switch(c.cmp){
    case 'eq':case 'ne':if(typeof f!==typeof c.value)return null;return c.cmp==='eq'?f===c.value:f!==c.value;
    case 'le':case 'ge':if(typeof f!=='number'||typeof c.value!=='number')return null;return c.cmp==='le'?f<=c.value:f>=c.value;
    case 'prefix':if(typeof f!=='string'||typeof c.value!=='string')return null;return f.startsWith(c.value);
    case 'in':if(!c.value.every((v)=>typeof v===typeof f))return null;return c.value.includes(f);
    default:return null;
  }
}
