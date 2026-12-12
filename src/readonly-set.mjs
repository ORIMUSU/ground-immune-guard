// a read-only view of a Set. An exported `new Set([...])` can be changed by anything that imports it (add / delete / clear),
// which would change what the Guard treats as an external tool or a valid role. Callers only ever ask `.has`; this exposes that
// (plus size and iteration) and nothing that writes.
export function readonlySet(items){
  const s=new Set(items);
  return Object.freeze({has:(x)=>s.has(x),get size(){return s.size;},[Symbol.iterator]:()=>s[Symbol.iterator](),forEach:(f,t)=>s.forEach((v)=>f.call(t,v,v,undefined))});
}
