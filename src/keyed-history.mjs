// r20 (ATLAS 11/27 03:40 item 2): keyed lineage number tokens. A token is written to evidence as HMACs only; a restarted guard
// rebuilds a stand-in that is exact for the split / across-request checks (splitHit / pieces in provenance.mjs) for a given set
// of secret values. Pure functions; h(u) is the caller's keyed hash of a digit string u (HMAC(K, domain, lineage|u)).
export const OUT_TOK_MAX=32;
/** keyed record of token t: whole, every proper prefix and suffix (by length), every inner substring of >= 3 digits (as a sorted set) */
export function encodeToken(t,h){const L=t.length;if(L>OUT_TOK_MAX)return {w:h(t),long:true};
  const p=[],s=[],c=new Set();for(let k=1;k<L;k++){p.push(h(t.slice(0,k)));s.push(h(t.slice(L-k)));}
  for(let k=3;k<L;k++)for(let i=0;i+k<=L;i++)c.add(h(t.slice(i,i+k)));
  return {w:h(t),p,s,c:[...c].sort()};}
/** candidate table for secret values S (and their reverses): every substring, hashed once */
export function candidates(S,h){const ss=[...new Set([...S].flatMap(v=>[v,[...v].reverse().join('')]))];const map=new Map(),hs=new Map();
  for(const v of ss)for(let i=0;i<v.length;i++)for(let j=i+1;j<=v.length;j++){const u=v.slice(i,j);if(hs.has(u))continue;const x=h(u);hs.set(u,x);map.set(x,u);}
  return {ss,map,hs};}
/** stand-in for keyed token k, exact for splitHit(H,s) and pieces(H,s) for every s in M.ss:
 *  t a substring of some s -> t; else A + '#' + (every s held) + '#' + B, A = longest prefix of t that is a suffix of some s,
 *  B = longest suffix of t that is a prefix of some s. '#' is not a digit: no match crosses it, and the stand-in is never a piece. */
export function standIn(k,M){const u=M.map.get(k.w);if(u!==undefined)return u;
  let A='',B='';
  for(let i=k.p.length;i>=1;i--){const v=M.map.get(k.p[i-1]);if(v!==undefined&&v.length===i&&M.ss.some(x=>x.endsWith(v))){A=v;break;}}
  for(let i=k.s.length;i>=1;i--){const v=M.map.get(k.s[i-1]);if(v!==undefined&&v.length===i&&M.ss.some(x=>x.startsWith(v))){B=v;break;}}
  const cs=new Set(k.c);const C=M.ss.filter(x=>x.length>=3&&cs.has(M.hs.get(x)));
  return A+'#'+C.join('#')+'#'+B;}
