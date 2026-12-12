// common actuator: the TOOLS table (tools.mjs) is the hand-written table plus the entries an actuator's meta supplies.
// A separate module so tools.mjs <- control.mjs / guard.mjs never import the engine (no cycle: this file imports only the registry
// index and the shape types). Rules: an entry already in the hand-written table WINS and is never changed or reordered; a meta whose
// tool is not in it is appended after them, in registry order, as {op: meta.op_kind, exit, control, destructive?}.
import {REGISTRY} from './actuators/index.mjs';
import {checkActuator} from './actuator-types.mjs';
const fail=(c)=>Object.assign(Error(c),{code:c});
export async function deriveTools(base,list=REGISTRY){
  const out={...base};
  for(const [kind,load] of list){
    const m=await load();const c=checkActuator(m);if(!c.ok||m.meta.op_kind!==kind)throw fail('TOOLS_DERIVE_BAD');
    const t=m.meta.tool;if(typeof t!=='string'||!/^[a-z][a-z0-9_]{0,39}$/.test(t))throw fail('TOOLS_DERIVE_BAD');
    if(Object.hasOwn(out,t))continue;
    out[t]={op:m.meta.op_kind,exit:m.meta.exit,control:[...m.meta.control],...(m.meta.destructive?{destructive:true}:{})};
  }
  return out;
}
