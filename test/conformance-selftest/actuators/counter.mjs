// Self-test toy operation: a local counter, written as ONLY the three parts + meta. Not registered in src/.
import {createHash} from 'node:crypto';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const meta=Object.freeze({op_kind:'http.request',tool:'counter_add',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],destructive:false});
export function resolveTarget(req,ctx){const a=req.args??{};if(typeof a.to!=='string'||!ctx.counters.has(a.to))return {ok:false,code:'NO_SUCH_COUNTER'};
  const t=typeof a.text==='string'?a.text:'';return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{chars:[...t].length},body:{content:t},body_digest:sha(t),deny_key:sha(t.toLowerCase().replace(/[\s\p{P}]+/gu,''))}};}
export async function execute(plan,key,ctx){const b=ctx.next();ctx.counters.get(plan.target_id).set(key,plan.body_digest);
  return b==='error_created'?{outcome:'UNKNOWN',record_ref:null,claims:{},code:'COUNTER_ERROR'}:{outcome:'DELIVERED',record_ref:key,claims:{key,digest:plan.body_digest}};}
export async function verify(rc,ctx){if(!ctx.up())return {reachable:false,found:false,observed:{}};for(const m of ctx.counters.values())if(m.has(rc.record_ref))return {reachable:true,found:true,observed:{key:rc.record_ref,digest:m.get(rc.record_ref)}};return {reachable:true,found:false,observed:{}};}
