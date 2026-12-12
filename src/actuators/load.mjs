// common actuator: loads the registry (src/actuators/index.mjs) and checks every module's shape. Common layer.
import {REGISTRY,AXES,TARGET_NS} from './index.mjs';
import {checkActuator,OP_KINDS} from '../actuator-types.mjs';
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
/** @returns {Promise<Map<string,object>>} op_kind -> actuator module (meta + resolveTarget / execute / verify) */
export async function loadActuators(list=REGISTRY){
  const out=new Map();
  for(const [kind,load] of list){
    if(!OP_KINDS.includes(kind)||out.has(kind))throw fail('ACTUATOR_REGISTRY_BAD');
    const m=await load();const c=checkActuator(m);if(!c.ok)throw fail(c.code);
    if(m.meta.op_kind!==kind)throw fail('ACTUATOR_REGISTRY_BAD');
    // the production registry: every kind must declare exactly the registry table's target namespace and decision axes (the engine
    // takes both from meta). Another list (a conformance self-test registry) is not held to the table.
    if(list===REGISTRY&&Object.hasOwn(TARGET_NS,kind)){const ns=m.meta.target_ns;
      if(!Array.isArray(ns)||ns.length!==TARGET_NS[kind].length||ns.some((p,i)=>p!==TARGET_NS[kind][i]))throw fail('ACTUATOR_META_BAD');}
    // a kind that is not in the table yet must still declare a non-empty namespace and both axes on its meta
    if(list===REGISTRY&&!(Object.hasOwn(AXES,kind)&&Object.hasOwn(TARGET_NS,kind))&&(!Array.isArray(m.meta.target_ns)||!m.meta.target_ns.length||
      !m.meta.target_ns.every((p)=>typeof p==='string'&&/^[a-z][a-z0-9-]{0,31}:$/.test(p))||typeof m.meta.reversible!=='boolean'||typeof m.meta.widens_authority!=='boolean'))throw fail('ACTUATOR_META_BAD');
    if(list===REGISTRY&&Object.hasOwn(AXES,kind)&&(m.meta.reversible!==AXES[kind].reversible||m.meta.widens_authority!==AXES[kind].widens_authority))throw fail('ACTUATOR_META_BAD');
    out.set(kind,m);
  }
  return out;
}
