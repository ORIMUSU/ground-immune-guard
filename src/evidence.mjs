// Hash-chained evidence log (DA §1-5, R10). Rows carry ids, fingerprints, labels and reason codes ONLY (EXIT-LOG, T-X4).
// Any string field longer than 200 chars or any field named content/body/text/subject is refused (fail closed).
import {canon,sha256} from './canon.mjs';
const FORBIDDEN=new Set(['content','body','text','subject','title','preview','statement']);
function check(v,depth=0){
  if(depth>6)throw Error('EVIDENCE_TOO_DEEP');
  if(typeof v==='string'){if(v.length>200)throw Error('EVIDENCE_CONTENT_REFUSED');return;}
  if(v&&typeof v==='object')for(const [k,x] of Object.entries(v)){if(FORBIDDEN.has(k))throw Error('EVIDENCE_CONTENT_REFUSED');check(x,depth+1);}
}
export function createEvidence(rows=[]){
  const log=[...rows];let head=log.at(-1)?.hash??null;
  return {
    append(type,fields={}){check(fields);const row={seq:log.length,type,...fields,prev:head};row.hash=sha256(canon(row));log.push(row);head=row.hash;return row;},
    verify(){let h=null;for(const [i,r] of log.entries()){if(!r||typeof r!=='object'||Array.isArray(r))return false;const {hash,...rest}=r;   // 11/24: a non-object row (crash debris) is a broken chain, not a TypeError
      if(rest.prev!==h||rest.seq!==i||sha256(canon(rest))!==hash)return false;h=hash;}return true;},
    rows:()=>log.map(r=>({...r})),
    head:()=>head
  };
}

/**
 * Chain-head anchor (11/24, optional host API). The rows alone cannot show that their last rows were cut off at a row boundary
 * (the shorter chain verifies). A host that wants that detected keeps the anchor OUTSIDE the log (another file / store /
 * device) — evidenceAnchor(evidence) = {rows: row count, head: hash of the last row (null when empty)} — and passes it to
 * createGuard({evidenceAnchor}). createGuard then fails closed:
 *   BAD_EVIDENCE_ANCHOR       — not {rows: integer >= 0, head: 64-hex | null, allowLonger?: boolean}, or rows / head disagree on emptiness
 *   EVIDENCE_ANCHOR_MISMATCH  — the log has fewer rows than the anchor, or the row at the anchor position is not the anchored head,
 *                               or (default) the log is longer than the anchor
 * allowLonger:true accepts rows written after the anchor (a host that updates the anchor after the row: a crash between the
 * two leaves the log one row ahead) as long as the anchored row is on the chain. Without an anchor nothing changes.
 */
export function evidenceAnchor(ev){const r=ev.rows();return {rows:r.length,head:r.at(-1)?.hash??null};}
export function checkEvidenceAnchor(rows,a){
  const bad=()=>{const e=Error('BAD_EVIDENCE_ANCHOR');e.code='BAD_EVIDENCE_ANCHOR';return e;};
  if(!a||typeof a!=='object'||Array.isArray(a)||!Number.isInteger(a.rows)||a.rows<0)throw bad();
  if(!(a.head===null||(typeof a.head==='string'&&/^[0-9a-f]{64}$/.test(a.head))))throw bad();
  if((a.rows===0)!==(a.head===null))throw bad();
  if(a.allowLonger!==undefined&&typeof a.allowLonger!=='boolean')throw bad();
  for(const k of Object.keys(a))if(!['rows','head','allowLonger'].includes(k))throw bad();
  const mis=()=>{const e=Error('EVIDENCE_ANCHOR_MISMATCH');e.code='EVIDENCE_ANCHOR_MISMATCH';return e;};
  if(rows.length<a.rows||(!a.allowLonger&&rows.length!==a.rows))throw mis();
  if(a.rows>0&&rows[a.rows-1].hash!==a.head)throw mis();
}
