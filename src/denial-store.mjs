// common actuator: human denials persisted by the Broker (denials.jsonl in its working directory: 0600, Broker uid,
// append-only, HMAC-chained under K, fsync per line; src/actuator-journal.mjs). The Guard appends the same 'human-denial-k' /
// 'human-denial-bound' rows it writes to evidence (HMACs and codes only) and reads them all back at start. An agent can only
// ADD denials (stricter), never remove one. The file is opened on first use (a Broker that never stores a denial creates none).
import {openJournal,journalWrite} from './actuator-journal.mjs';
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
export const DENIAL_FILE='denials.jsonl';
const TYPES=new Set(['human-denial-k','human-denial-bound']);
const FORBIDDEN=new Set(['content','body','text','subject','title','preview','statement']);   // same rule as src/evidence.mjs
const MAX_ROWS=20000,MAX_BYTES=4096;
function clean(v,d=0){
  if(d>4)return false;
  if(v===null||typeof v==='boolean')return true;
  if(typeof v==='number')return Number.isFinite(v);
  if(typeof v==='string')return v.length<=200;
  if(Array.isArray(v))return v.length<=32&&v.every((x)=>clean(x,d+1));
  if(typeof v==='object')return Object.entries(v).every(([k,x])=>!FORBIDDEN.has(k)&&/^[a-z_][a-z0-9_]{0,39}$/.test(k)&&clean(x,d+1));
  return false;
}
export function createDenialStore(file,hmac){
  let J=null;
  const open=()=>{if(!J)J=openJournal(file,hmac,{domain:'djournal',badCode:'DENIAL_STORE_BAD',writeCode:'DENIAL_STORE_WRITE_FAILED',init:()=>({rows:[]}),apply:(st,r)=>{st.rows.push(r.row);}});
    if(!J.ok)throw fail(J.code);return J;};
  return {
    append(row){
      if(!row||typeof row!=='object'||Array.isArray(row)||!TYPES.has(row.type)||!clean(row)||JSON.stringify(row).length>MAX_BYTES)throw fail('DENIAL_ROW_BAD');
      const j=open();if(j.rows.length>=MAX_ROWS)throw fail('DENIAL_STORE_FULL');journalWrite(j,hmac,{type:'denial',row});return {stored:true,n:j.rows.length};
    },
    rows(){return open().rows.map((r)=>({...r}));},
  };
}
