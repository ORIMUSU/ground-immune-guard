// Entry-point snapshot of agent-supplied arguments (REVIEW C1). Each value is read exactly once into a fresh,
// deep-frozen plain-JSON copy; accessors, class instances, functions, symbols, cycles and oversize input are refused.
// The guard never touches the caller's object again, so nothing the agent mutates later is reachable at execution.
const MAX_DEPTH=8, MAX_BYTES=256*1024, MAX_KEYS=256;
export function snapshotArgs(x){
  let bytes=0;
  const walk=(v,d)=>{
    if(d>MAX_DEPTH)throw code('BAD_REQUEST');
    if(v===null||typeof v==='boolean')return v;
    if(typeof v==='number'){if(!Number.isFinite(v))throw code('BAD_REQUEST');return v;}
    if(typeof v==='string'){bytes+=v.length*3;if(bytes>MAX_BYTES)throw code('BAD_REQUEST');return v;}
    if(typeof v!=='object')throw code('BAD_REQUEST');
    const proto=Object.getPrototypeOf(v);
    if(Array.isArray(v)){
      if(proto!==Array.prototype||v.length>MAX_KEYS)throw code('BAD_REQUEST');
      const out=[];const n=v.length;
      for(let i=0;i<n;i++){const ds=Object.getOwnPropertyDescriptor(v,String(i));if(!ds||!('value' in ds))throw code('BAD_REQUEST');out.push(walk(ds.value,d+1));}
      return Object.freeze(out);
    }
    if(proto!==Object.prototype&&proto!==null)throw code('BAD_REQUEST');
    const ds=Object.getOwnPropertyDescriptors(v);const keys=Object.keys(ds);
    if(keys.length>MAX_KEYS||Object.getOwnPropertySymbols(v).length)throw code('BAD_REQUEST');
    const out={};
    for(const k of keys){const p=ds[k];if(!('value' in p)||!p.enumerable)throw code('BAD_REQUEST');if(k==='__proto__')throw code('BAD_REQUEST');out[k]=walk(p.value,d+1);}
    return Object.freeze(out);
  };
  return walk(x,0);
}
export function deepFreezeClone(x){return snapshotArgs(JSON.parse(JSON.stringify(x??null)));}
function code(c){return Object.assign(Error(c),{code:c});}
