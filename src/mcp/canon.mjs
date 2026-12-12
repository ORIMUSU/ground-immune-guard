// IMMUNE Guard MCP shell: canonical JSON + sha256.
// Same output as the Guard's src/canon.mjs (sorted keys by default JS sort, no whitespace, undefined members dropped) for the
// values the shell feeds it (null-prototype or plain objects, arrays, strings, booleans, null, finite numbers). Kept as a local copy
// so the shell imports only node: and relative paths inside mcp-shell/. Difference (fail-closed): non-finite numbers, bigint,
// functions, symbols and undefined at the top level THROW (CANON_BAD) instead of producing "null"/undefined.
import {createHash} from 'node:crypto';
const fail=()=>Object.assign(new Error('CANON_BAD'),{code:'CANON_BAD'});
export function canon(v){
  if(v===null)return 'null';
  const t=typeof v;
  if(t==='string'||t==='boolean')return JSON.stringify(v);
  if(t==='number'){if(!Number.isFinite(v))throw fail();return JSON.stringify(v);}
  if(t!=='object')throw fail();
  if(Array.isArray(v))return '['+v.map(canon).join(',')+']';
  return '{'+Object.keys(v).filter((k)=>v[k]!==undefined).sort().map((k)=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}';
}
export const sha256=(b)=>createHash('sha256').update(b).digest('hex');
export const fpOf=(v)=>sha256(canon(v));
export const HEX64=/^[0-9a-f]{64}$/;
