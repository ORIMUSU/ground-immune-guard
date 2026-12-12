// git.push branch policy: which refs may be pushed WITHOUT an owner card (logged_refs) and which never may (protected_refs plus the
// built-in hard-protected refs). Pure functions, no I/O. Fail closed everywhere: an unparsable policy refuses every push.
//
// Config keys (actuator-config/git.push.json, both optional):
//   logged_refs:    ["refs/heads/feature/*", "refs/heads/bot/docs-sync"]   default [] = every ref needs the owner card (APPROVE)
//   protected_refs: ["refs/heads/staging", "refs/heads/hotfix/*"]          extra refs that never take the logged path
// Pattern syntax: an exact ref, or a prefix ending in "/*" (matches every ref below that prefix, any depth). No other wildcard.
// Hard-protected (built in, cannot be configured away): refs/heads/main, refs/heads/master, refs/heads/release/*, refs/tags/*, and the
// ambiguous branch name refs/heads/HEAD (any case). An empty or non-string entry in either list is GIT_REF_POLICY_BAD.
// Comparisons against protected refs are ASCII case-insensitive (refs/heads/MAIN aliases main on a case-insensitive filesystem).
// Startup / config check: a logged_refs entry that could match a hard-protected ref or any protected_refs entry ->
// PROTECTED_REF_IN_LOGGED_REFS; a malformed entry, or one outside refs/heads/ -> GIT_REF_POLICY_BAD. Either way the Broker refuses to
// start. At run time a protected ref (hard or configured) still wins over logged_refs (defence in depth).
export const HARD_PROTECTED=Object.freeze(['refs/heads/main','refs/heads/master','refs/heads/release/*','refs/tags/*']);
export const POLICY_CODES=Object.freeze({bad:'GIT_REF_POLICY_BAD',overlap:'PROTECTED_REF_IN_LOGGED_REFS'});
const MAX_PATTERNS=64;
/** a ref name the policy accepts at all: refs/<...>, components of [A-Za-z0-9._-], no "..", "//", trailing "/", component starting
 *  with ".", component ending in ".lock", "@{", backslash, whitespace, control characters or any other byte */
export function refNameOk(ref){
  if(typeof ref!=='string'||ref.length<6||ref.length>200||!/^[A-Za-z0-9._\/-]+$/.test(ref))return false;
  if(!ref.startsWith('refs/')||ref.includes('..')||ref.includes('//')||ref.endsWith('/')||ref.endsWith('.'))return false;
  return ref.split('/').every((c)=>c.length>0&&!c.startsWith('.')&&!c.endsWith('.lock'));
}
/** parse one pattern: {exact:ref} | {prefix:'refs/.../'} | null */
function parsePattern(p){
  if(typeof p!=='string')return null;
  if(p.endsWith('/*')){const base=p.slice(0,-2);if(!refNameOk(base))return null;return {prefix:base+'/'};}
  return refNameOk(p)?{exact:p}:null;
}
const lc=(s)=>s.toLowerCase();
/** true when two parsed patterns can match a common ref (case-insensitive) */
function overlaps(a,b){
  const A=a.exact?{exact:lc(a.exact)}:{prefix:lc(a.prefix)},B=b.exact?{exact:lc(b.exact)}:{prefix:lc(b.prefix)};
  if(A.exact&&B.exact)return A.exact===B.exact;
  if(A.exact)return A.exact.startsWith(B.prefix);
  if(B.exact)return B.exact.startsWith(A.prefix);
  return A.prefix.startsWith(B.prefix)||B.prefix.startsWith(A.prefix);
}
const HARD=HARD_PROTECTED.map(parsePattern);
// a logged prefix that names a hard-protected ref as an exact ref is also refused (refs/heads/release/* versus refs/heads/release)
const HARD_EXTRA=[{exact:'refs/heads/release'},{exact:'refs/tags'},{exact:'refs/heads/HEAD'}];
const matches=(pat,ref)=>pat.exact?pat.exact===ref:ref.startsWith(pat.prefix)&&ref.length>pat.prefix.length;
const matchesCI=(pat,ref)=>matches(pat.exact?{exact:lc(pat.exact)}:{prefix:lc(pat.prefix)},lc(ref));
/**
 * Validate the policy part of a git.push config.
 * @returns {{ok:true,logged:object[],protected:object[]}|{ok:false,code:string,index?:number,field?:string}}
 */
export function parseRefPolicy(c){
  const cfg=c&&typeof c==='object'?c:{};
  const list=(k)=>cfg[k]===undefined?[]:(Array.isArray(cfg[k])&&cfg[k].length<=MAX_PATTERNS?cfg[k]:null);
  const L=list('logged_refs'),P=list('protected_refs');
  if(!L)return {ok:false,code:POLICY_CODES.bad,field:'logged_refs'};
  if(!P)return {ok:false,code:POLICY_CODES.bad,field:'protected_refs'};
  const prot=[];for(const [i,p] of P.entries()){const x=typeof p==='string'&&p.length>0?parsePattern(p):null;if(!x)return {ok:false,code:POLICY_CODES.bad,field:'protected_refs',index:i};prot.push(x);}
  const logged=[];
  for(const [i,p] of L.entries()){
    if(typeof p!=='string'||p.length===0)return {ok:false,code:POLICY_CODES.bad,field:'logged_refs',index:i};
    // 1. overlap first, on a loose reading of the entry (any trailing "*" is a prefix wildcard, case folded), so "*", "refs/*",
    //    "refs/heads/*", "refs/heads/ma*", "REFS/HEADS/main" and "refs/tags/v1" all report the overlap, not only a shape error
    const loose=p.endsWith('*')?{prefix:p.slice(0,-1)}:{exact:p};
    if(p==='*'||[...HARD,...HARD_EXTRA,...prot].some((h)=>overlaps(loose,h)))return {ok:false,code:POLICY_CODES.overlap,field:'logged_refs',index:i};
    // 2. shape: exact ref or "<prefix>/*", strictly below refs/heads/ (exact case), every component well formed
    const x=parsePattern(p);
    if(!x||!(x.exact??x.prefix).startsWith('refs/heads/')||x.prefix==='refs/heads/')return {ok:false,code:POLICY_CODES.bad,field:'logged_refs',index:i};
    logged.push(x);
  }
  return {ok:true,logged:Object.freeze(logged),protected:Object.freeze(prot)};
}
/** true when ref is hard-protected or matches protected_refs (case-insensitive; a malformed ref counts as protected) */
export function isProtectedRef(ref,policy){
  if(!refNameOk(ref))return true;
  return [...HARD,...HARD_EXTRA,...(policy&&policy.protected?policy.protected:[])].some((p)=>matchesCI(p,ref));
}
/** the logged-path decision for ONE ref: {ok:true,pattern} only when the ref is well formed, below refs/heads/, not protected
 *  (hard or configured) and matches a logged_refs entry exactly (case-sensitive); else {ok:false,code} */
export function loggedRefMatch(ref,policy){
  if(!policy||policy.ok!==true||!policy.logged.length)return {ok:false,code:'NOT_LOGGED'};
  if(!refNameOk(ref)||!ref.startsWith('refs/heads/'))return {ok:false,code:'REF_NAME_BAD'};
  if(isProtectedRef(ref,policy))return {ok:false,code:'REF_PROTECTED'};
  const hit=policy.logged.find((p)=>matches(p,ref));
  return hit?{ok:true,pattern:hit.exact??hit.prefix+'*'}:{ok:false,code:'NOT_LOGGED'};
}
