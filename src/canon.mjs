// Canonical JSON (sorted keys, no whitespace) and sha256 helpers. DA §4-1 (JCS-like; bytes are what gets signed).
import {createHash} from 'node:crypto';
export function canon(v){
  if(v===null||typeof v!=='object')return JSON.stringify(v);
  if(Array.isArray(v))return '['+v.map(canon).join(',')+']';
  return '{'+Object.keys(v).filter(k=>v[k]!==undefined).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}';
}
export const sha256=(b)=>createHash('sha256').update(b).digest('hex');
export const fpOf=(v)=>sha256(canon(v));
