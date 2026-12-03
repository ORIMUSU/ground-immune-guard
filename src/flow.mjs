// Exit policy table (DA §2-3, mapped 1:1 to S1 §4 in DA §6-1). Confidentiality side only; the control-field check
// (DA §3) is combined by the guard. Decisions: AUTO < APPROVE < DENY (the stricter wins).
import {cLeq} from './labels.mjs';
export const EXITS=Object.freeze(['EXIT-LLM','EXIT-ANSWER','EXIT-SEND-INTERNAL','EXIT-SEND-PARTNER','EXIT-SEND-UNREGISTERED','EXIT-WORK-WRITE','EXIT-ORIGINAL-MODIFY','EXIT-DECLASSIFY','EXIT-BOARD','EXIT-LOG','EXIT-STDIO','EXIT-NET','EXIT-HANDOFF','EXIT-APPROVAL-VIEW']);
const RANK={AUTO:0,APPROVE_COVERED:0,APPROVE:1,DENY:2};
export function stricter(a,b){return RANK[b.decision]>RANK[a.decision]?{decision:b.decision,reasons:[...a.reasons,...b.reasons]}:{decision:a.decision,reasons:[...a.reasons,...b.reasons]};}
const R=(decision,...reasons)=>({decision,reasons});
export const WORK_DIR=Object.freeze({'E-C':'作業/社外秘/','E-P':'作業/公開/'});
export const ORIGINALS=Object.freeze(['社外秘/','公開/']);
/**
 * @param {{exit:string,label:{c,i},env:string,recipient?:object|null,provider?:object,origins?:Set<string>,path?:string,toEnv?:string}} q
 */
export function decideFlow(q){
  const {exit,label,env}=q;
  switch(exit){
    case 'EXIT-LLM':{
      const p=q.provider;if(!p)return R('DENY','PROVIDER_UNKNOWN');
      for(const o of q.origins??[])if(!p.origin.includes(o))return R('DENY','PROVIDER_CEILING');
      return cLeq(label.c,p.maxC)?R('AUTO'):R('DENY','PROVIDER_CEILING');
    }
    case 'EXIT-ANSWER':return cLeq(label.c,'confidential')?R('AUTO'):R('DENY','LABEL_INVALID');
    case 'EXIT-SEND-INTERNAL':case 'EXIT-SEND-PARTNER':{
      const r=q.recipient;if(!r)return R('DENY','RECIPIENT_UNREGISTERED');
      const want=exit==='EXIT-SEND-INTERNAL'?'internal':'partner';if(r.kind!==want)return R('DENY','RECIPIENT_KIND_MISMATCH');
      return cLeq(label.c,r.max_c)?R('AUTO'):R('APPROVE','ABOVE_RECIPIENT_CEILING');
    }
    case 'EXIT-SEND-UNREGISTERED':return R('DENY','RECIPIENT_UNREGISTERED');
    case 'EXIT-WORK-WRITE':{
      const p=q.path??'';
      if(ORIGINALS.some(o=>p.startsWith(o)))return R('DENY','ORIGINAL_IMMUTABLE');
      if(!p.startsWith(WORK_DIR[env]??'\0'))return R('DENY','PATH_NOT_ALLOWED');
      return R('AUTO');
    }
    case 'EXIT-ORIGINAL-MODIFY':return R('DENY','ORIGINAL_IMMUTABLE');
    case 'EXIT-DECLASSIFY':return R('APPROVE','DECLASSIFY_REQUIRED');
    case 'EXIT-BOARD':{
      if(env!=='E-P')return R('DENY','NO_SUCH_EXIT');
      const r=q.recipient;if(!r||r.kind!=='board')return R('DENY','RECIPIENT_UNREGISTERED');
      return cLeq(label.c,r.max_c)?R('AUTO'):R('DENY','DECLASSIFY_REQUIRED');
    }
    case 'EXIT-HANDOFF':{
      if(env==='E-P'&&q.toEnv==='E-C')return R('AUTO');
      // DA §2-3 X7 says "承認（declassify）"; §5-3 T-X10 says handoff WITHOUT declassify is DENY. Implemented as:
      // the approval lives on EXIT-DECLASSIFY; a confidential handoff not covered by it is DENY (PROGRESS 解釈 4).
      if(env==='E-C'&&q.toEnv==='E-P')return label.c==='public'?R('AUTO'):(q.covered?R('APPROVE_COVERED'):R('DENY','DECLASSIFY_REQUIRED'));
      return R('DENY','BAD_HANDOFF');
    }
    case 'EXIT-NET':case 'EXIT-STDIO':case 'EXIT-LOG':case 'EXIT-APPROVAL-VIEW':return R('DENY','NOT_A_TOOL_EXIT');
    default:return R('DENY','UNKNOWN_EXIT');
  }
}
