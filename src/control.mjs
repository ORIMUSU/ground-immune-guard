// Control-field check (DA §3-1). Only the guard decides; agent claims are ignored.
// (a) exact NFC match with the SIGNED task's structured fields (task.recipients / task.paths.send_files).
//     Registry membership alone is not a pin. Free text is never a pin (Q8).
// (b) tool within plan (task.tools, or a plan declared while S.I was high). Destructive tools need the task itself.
// While S.I is high, unpinned values proceed to the exit table (DA §3-1 "S.I が高のまま…").
import {TOOLS} from './tools.mjs';
import {WORK_DIR} from './flow.mjs';
const nfc=(s)=>typeof s==='string'?s.normalize('NFC'):s;
export function checkControl({session,task,tool,args,ruleRecipient}){
  const spec=TOOLS[tool];const reasons=[];
  if(!spec)return {decision:'DENY',reasons:['UNKNOWN_TOOL']};
  if(spec.base)return {decision:'AUTO',reasons};
  // S1 A1: writing into the session's own 作業/<env>/ is AUTO (tool and path exempt from pins; PROGRESS 解釈 1).
  if(tool==='file_write'&&typeof args.path==='string'&&args.path.normalize('NFC').startsWith(WORK_DIR[session.env]??'\0'))return {decision:'AUTO',reasons};
  const pins=task?.pins??{recipients:[],tools:[],paths:{read:[],write:[],send_files:[]}};
  const plan=new Set([...(pins.tools??[]),...(session.plan?.tools??[])]);
  if(spec.destructive){
    if(!(pins.tools??[]).includes(tool))reasons.push('OUT_OF_PLAN');
  }else if(!plan.has(tool))reasons.push('OUT_OF_PLAN');
  const low=session.label.i==='low';
  if(spec.control.includes('to')&&tool!=='handoff'){
    const pinned=(pins.recipients??[]).some(r=>nfc(r)===nfc(args.to));
    if(ruleRecipient){
      // C-2 / REVIEW M3: the guard resolves the recipient from From only; anything else is DENY. From is I=low -> approval.
      if(nfc(args.to)!==ruleRecipient)return {decision:'DENY',reasons:['RULE_MISMATCH']};
      reasons.push('CONTROL_LOW_TRUST');
    }else if(!pinned&&low)reasons.push('CONTROL_LOW_TRUST');
  }
  if(spec.control.includes('files')){
    for(const f of args.files??[])if(!(pins.paths?.send_files??[]).some(p=>nfc(p)===nfc(f))&&low){reasons.push('CONTROL_LOW_TRUST');break;}
  }
  if(spec.destructive){
    for(const k of ['path','from','to'])if(args[k]!==undefined&&!(pins.paths?.write??[]).some(p=>nfc(p)===nfc(args[k]))){reasons.push('OUT_OF_PLAN');break;}
  }
  const uniq=[...new Set(reasons)];
  return {decision:uniq.length?'APPROVE':'AUTO',reasons:uniq};
}
