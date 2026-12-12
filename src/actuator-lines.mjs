// Pure helpers shared by the resource.delete / authority.grant actuators (src/actuators/) and their tests: the one line the owner
// reads on the card for those operations (built only from validated values, never from agent prose) and the canonical scope list.
// Kept outside src/actuators/ so an actuator module exports only meta + resolveTarget / execute / verify.
const SCOPE=/^[A-Za-z0-9._:\/-]{1,64}$/;
export const MAX_SCOPES=32;
/** canonical scopes: an array of strings or one space-separated string -> sorted array; null when malformed, empty, too many or duplicated */
export function canonicalScopes(v){
  const list=Array.isArray(v)?v:typeof v==='string'?v.split(' ').filter((x)=>x.length):null;
  if(!list||!list.length||list.length>MAX_SCOPES||!list.every((s)=>typeof s==='string'&&SCOPE.test(s)))return null;
  const sorted=[...list].sort();for(let i=1;i<sorted.length;i++)if(sorted[i]===sorted[i-1])return null;
  return sorted;
}
/** resource.delete: the one line the owner reads on the card (built only from validated values) */
export const deletionLine=(type,name,scope,count)=>`Delete ${type} ${name} (scope ${scope}, about ${count} item${count===1?'':'s'}). This cannot be undone.`;
/** authority.grant: the one line the owner reads on the card (built only from validated values) */
export const grantLine=(type,name,principal,scopes,ttl)=>`Grant ${type} ${name} to ${principal}: scopes ${scopes.join(' ')}; expires after ${ttl} s. This widens authority.`;
