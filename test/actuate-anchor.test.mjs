// the actuator journal's TAIL ANCHOR and the WRITE-AHEAD consume line, at the common layer (src/actuate.mjs +
// src/actuator-journal.mjs) with a toy in-memory counterparty. No Broker, no network, throwaway in-memory key.
//  - lines cut from the END of the journal (1..all) -> ACTUATOR_JOURNAL_TRUNCATED at open; nothing runs
//  - cut + the counterparty rolled back + the already-used statement again -> refused, 0 executes
//  - anchor missing (journal non-empty) / bad mac / wrong mode / symlink / ahead of the journal / behind by 2 / another journal of the
//    same length -> refused; one line behind (the crash window) is accepted and re-anchored; bootstrap only with no lines
//  - write-ahead: inside resolveTarget the consume line and the anchor are already on disk; a crash there keeps the statement used
//  - two concurrent requests with one statement: one runs
//  - actuate_prepare rate limit (PREPARE_RATE_LIMITED before resolveTarget; bad config refused)
//  - mutants (anchor check removed, write-ahead swapped, bootstrap widened, truncation check removed, anchor not rewritten) caught
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,chmodSync,readFileSync,writeFileSync,existsSync,cpSync,symlinkSync,unlinkSync,copyFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {delegationSha} from '../src/delegation.mjs';
import {buildStatement} from '../src/approval.mjs';
import {ROOT} from './rig.mjs';
import {mutantRow,mutantReport,assertMutants,errMsg} from './helpers/mutant-tally.mjs';
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'aa-'));test.after(()=>rmSync(base,{recursive:true,force:true}));
const sha=(s)=>createHash('sha256').update(s).digest('hex');
const JF='actuator-journal.jsonl',AF='actuator-journal.jsonl.anchor';
const UIDA=1000;
const EXP=new Date(Date.now()+3600000).toISOString();
const D=(o={})=>({v:1,delegator:'owner:s',agent:'agent:a1',op_kind:'http.request',target:{kind:'counter',id_pattern:'counter:*'},conditions:[],expires_at:EXP,approval:'pre',...o});
const verifier=async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha(bytes)}`;
function proofFor(text='hello',to='counter:c1'){
  const now=Date.now();
  const st=buildStatement({kind:'approve',guard:'g',epoch:1,op:'x',nonce:randomBytes(16).toString('hex'),fp:'f',labels:{c:'public',i:'high'},
    recipient:{id:to},purpose:{text:'p'},reasons:[],issued_at:new Date(now-1000).toISOString(),expires_at:new Date(now+300000).toISOString(),policy:'p',env:'E-C',preview:{files:[],text}}).bytes.toString('utf8');
  return {statement:st,sig:`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha(Buffer.from(st))}`};
}
/** toy counterparty: records by key; rollback() forgets them (like moving a remote ref back) */
function toy(){const records=new Map();const c={execs:0,resolves:0,onResolve:null};
  const m={meta:{op_kind:'http.request',tool:'toy_http_request',target_kind:'counter',exit:'EXIT-SEND-PARTNER',control:['to'],target_from:{arg:'to',prefix:'',content_arg:'text'},resolve_network:true},   // modelled on git.push https
    resolveTarget(req){c.resolves++;if(c.onResolve)c.onResolve(req);const a=req.args??{};if(typeof a.to!=='string'||!a.to.startsWith('counter:'))return {ok:false,code:'NO_SUCH_COUNTER'};
      const t=typeof a.text==='string'?a.text:'';return {ok:true,plan:{target_kind:'counter',target_id:a.to,facts:{chars:t.length},body:{content:t},body_digest:sha(t)}};},
    async execute(plan,k){c.execs++;records.set(k,plan.body_digest);return {outcome:'DELIVERED',record_ref:k,claims:{key:k,digest:plan.body_digest}};},
    async verify(rc){const d=records.get(rc.record_ref);return d?{reachable:true,found:true,observed:{key:rc.record_ref,digest:d}}:{reachable:true,found:false,observed:{}};}};
  return {m,c,records,rollback:()=>records.clear()};}
const engineUrl=(root)=>pathToFileURL(join(root,'src/actuate.mjs')).href;
/** one engine "life" over dir; key shared across lives; killed=true makes every MAC throw (the process is gone: nothing more is written) */
async function lifeOf(root,dir,key,A,{dels=[D()],prepareRate}={}){
  const {createActuatorEngine}=await import(engineUrl(root));
  const st={killed:false};const hmac=(raw,d)=>{if(st.killed)throw Error('KILLED');return createHmac('sha256',key).update(d+'\0'+raw).digest('hex');};
  const store=new Map(dels.map((d)=>[delegationSha(d),d]));
  const e=createActuatorEngine({actuators:new Map([['http.request',A.m]]),ctxFor:()=>({}),journalFile:join(dir,JF),hmac,delegations:{get:(s)=>store.get(s)??null},
    agents:new Map([['agent:a1',new Set([UIDA])]]),approvalMode:'test',verifier,execTimeoutMs:2000,selfUid:4242,...(prepareRate!==undefined?{prepareRate}:{})});
  const ask=(o={})=>e.request({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D()),args:{to:'counter:c1',text:o.text??'hello'},proof:o.proof??proofFor(o.text??'hello'),...(o.rid?{request_id:o.rid}:{})},{uid:UIDA});
  const prep=(o={})=>e.prepare({request_id:randomBytes(16).toString('hex'),agent:'agent:a1',op_kind:'http.request',delegation_sha:delegationSha(D()),args:{to:o.to??'counter:c1',text:'p'}},{uid:UIDA});
  return {e,st,hmac,ask,prep};
}
const newDir=()=>{const d=mkdtempSync(join(base,'j-'));chmodSync(d,0o700);return d;};
const lines=(dir)=>existsSync(join(dir,JF))?readFileSync(join(dir,JF),'utf8').split('\n').filter(Boolean):[];
const keep=(dir,n)=>{const l=lines(dir);writeFileSync(join(dir,JF),l.slice(0,n).map((x)=>x+'\n').join(''),{mode:0o600});};
const anchorOf=(dir)=>JSON.parse(readFileSync(join(dir,AF),'utf8'));

/** the property list; returns deviations (empty = all held) */
async function properties(root){
  const dev=[];const key=randomBytes(32);
  // ---- bootstrap: a fresh dir is the first-ever state; the seq-0 anchor exists before any request ----
  {const dir=newDir();const A=toy();const L=await lifeOf(root,dir,key,A);
   if(!L.e.ok())dev.push('bootstrap: fresh dir refused '+L.e.code());
   if(!existsSync(join(dir,AF))||anchorOf(dir).seq!==0)dev.push('bootstrap: no seq-0 anchor written at open');
   const d2=newDir();writeFileSync(join(d2,JF),'',{mode:0o600});const L2=await lifeOf(root,d2,key,toy());if(!L2.e.ok())dev.push('bootstrap: empty journal + no anchor refused '+L2.e.code());}
  // ---- a journal with history: deliveries, then cut 1..all lines from the end -> TRUNCATED, nothing runs ----
  const dir=newDir();const A=toy();const L=await lifeOf(root,dir,key,A);
  const P=proofFor('used once');const r1=await L.ask({proof:P,text:'used once'});
  if(r1.outcome!=='DELIVERED')dev.push('setup: first request '+JSON.stringify([r1.verdict,r1.outcome,r1.reason]));
  await L.ask({text:'second'});
  const n=lines(dir).length;const a=anchorOf(dir);
  if(a.seq!==n)dev.push(`anchor seq ${a.seq} != journal lines ${n} after the requests`);
  if(!(a.attempts===2&&a.proofs===2))dev.push('anchor stats '+JSON.stringify([a.attempts,a.proofs]));
  const full=readFileSync(join(dir,JF));const fullA=readFileSync(join(dir,AF));
  const restore=()=>{writeFileSync(join(dir,JF),full,{mode:0o600});writeFileSync(join(dir,AF),fullA,{mode:0o600});chmodSync(join(dir,JF),0o600);chmodSync(join(dir,AF),0o600);};
  for(let k=1;k<=n;k++){restore();keep(dir,n-k);const B=toy();const M=await lifeOf(root,dir,key,B);
    if(M.e.ok()||M.e.code()!=='ACTUATOR_JOURNAL_TRUNCATED')dev.push(`cut ${k}: open ${M.e.ok()} ${M.e.code()}`);
    const r=await M.ask({proof:P,text:'used once'});if(r.verdict!=='DENIED'||B.c.execs!==0||B.c.resolves!==0)dev.push(`cut ${k}: request ${r.verdict}/${r.reason} execs ${B.c.execs} resolves ${B.c.resolves}`);}
  // ---- cut + the counterparty rolled back + the used statement again (the replay property) ----
  {restore();const lAll=lines(dir);const i=lAll.findIndex((l)=>JSON.parse(l).type==='consume');   // cut everything from the first attempt on
   keep(dir,i);A.rollback();const B=toy();const M=await lifeOf(root,dir,key,B);const r=await M.ask({proof:P,text:'used once'});
   if(r.verdict!=='DENIED'||r.outcome!=='NOT_EXECUTED'||B.c.execs!==0||B.c.resolves!==0)dev.push(`cut+rollback+reuse: ${r.verdict}/${r.outcome}/${r.reason} execs ${B.c.execs} resolves ${B.c.resolves}`);}
  // ---- the anchor itself ----
  const openCode=async()=>{const M=await lifeOf(root,dir,key,toy());return M.e.ok()?'OK':M.e.code();};
  const want=async(name,code)=>{const c=await openCode();if(c!==code)dev.push(`${name}: ${c} (want ${code})`);};
  restore();await want('intact',"OK");
  restore();unlinkSync(join(dir,AF));await want('anchor missing, journal non-empty','ACTUATOR_JOURNAL_ANCHOR_MISSING');
  restore();{const o=anchorOf(dir);o.mac=(o.mac[0]==='0'?'1':'0')+o.mac.slice(1);writeFileSync(join(dir,AF),JSON.stringify(o)+'\n',{mode:0o600});}await want('anchor bad mac','ACTUATOR_JOURNAL_ANCHOR_BAD');
  restore();{const o=anchorOf(dir);o.seq+=1;writeFileSync(join(dir,AF),JSON.stringify(o)+'\n',{mode:0o600});}await want('anchor seq edited (mac not redone)','ACTUATOR_JOURNAL_ANCHOR_BAD');
  restore();chmodSync(join(dir,AF),0o644);await want('anchor mode 0644','ACTUATOR_JOURNAL_ANCHOR_BAD');
  restore();{const t=join(base,'anchor-elsewhere-'+randomBytes(4).toString('hex'));copyFileSync(join(dir,AF),t);chmodSync(t,0o600);unlinkSync(join(dir,AF));symlinkSync(t,join(dir,AF));}await want('anchor symlink','ACTUATOR_JOURNAL_ANCHOR_BAD');
  try{unlinkSync(join(dir,AF));}catch{}
  // anchor ahead of the journal: an older journal copy with the newer anchor
  restore();keep(dir,n-2);await want('anchor ahead of the journal','ACTUATOR_JOURNAL_TRUNCATED');
  // another journal under the same K with the same length (a different history) -> DIVERGED
  {const d2=newDir();const L2=await lifeOf(root,d2,key,toy());await L2.ask({text:'other a'});await L2.ask({text:'other b'});
   const other=readFileSync(join(d2,JF));if(lines(d2).length!==n)dev.push('setup: other journal length '+lines(d2).length);
   restore();writeFileSync(join(dir,JF),other,{mode:0o600});await want('same length, other history','ACTUATOR_JOURNAL_DIVERGED');}
  // anchor behind: an anchor from 2 lines earlier -> BEHIND; 1 line earlier (the crash window) -> accepted and re-anchored
  {const d3=newDir();const L3=await lifeOf(root,d3,key,toy());await L3.ask({text:'b1'});const a1=readFileSync(join(d3,AF));const n1=lines(d3).length;
   await L3.ask({text:'b2'});const jl=readFileSync(join(d3,JF)).toString().split('\n').filter(Boolean);const fullJ=jl.map((x)=>x+'\n').join('');
   writeFileSync(join(d3,AF),a1,{mode:0o600});writeFileSync(join(d3,JF),jl.slice(0,n1+2).map((x)=>x+'\n').join(''),{mode:0o600});
   {const M=await lifeOf(root,d3,key,toy());if(M.e.ok()||M.e.code()!=='ACTUATOR_JOURNAL_ANCHOR_BEHIND')dev.push('anchor 2 behind: '+(M.e.ok()?'OK':M.e.code()));}
   writeFileSync(join(d3,AF),a1,{mode:0o600});writeFileSync(join(d3,JF),jl.slice(0,n1+1).map((x)=>x+'\n').join(''),{mode:0o600});
   {const M=await lifeOf(root,d3,key,toy());if(!M.e.ok())dev.push('anchor 1 behind (crash window): '+M.e.code());else if(anchorOf(d3).seq!==n1+1)dev.push('anchor 1 behind: not re-anchored');}
   void fullJ;}
  // ---- write-ahead: when resolveTarget runs, the consume line and its anchor are durable; a crash there keeps the statement used ----
  {const d4=newDir();const B=toy();const M=await lifeOf(root,d4,key,B);const Q=proofFor('crash');let seen=null;
   B.c.onResolve=(req)=>{const l=lines(d4).map((x)=>JSON.parse(x));const c=l.find((x)=>x.type==='consume'&&x.request_id===req.request_id);
     let an=null;try{an=anchorOf(d4);}catch{}seen={consume:!!c,anchored:!!(c&&an&&an.seq>=c.seq&&an.seq===l.length&&an.last_mac===l[l.length-1].mac)};
     M.st.killed=true;throw Error('CRASH');};   // the process dies at its first credential / network step
   await M.ask({proof:Q,text:'crash'});
   if(!seen||!seen.consume)dev.push('write-ahead: no consume line on disk when resolveTarget ran');else if(!seen.anchored)dev.push('write-ahead: anchor not covering the consume line when resolveTarget ran');
   const C=toy();const N=await lifeOf(root,d4,key,C);if(!N.e.ok())dev.push('after crash: open '+N.e.code());
   const r=await N.ask({proof:Q,text:'crash'});if(r.reason!=='IFC_PROOF_REUSED'||C.c.execs!==0||C.c.resolves!==0)dev.push(`after crash: reuse ${r.verdict}/${r.reason} execs ${C.c.execs} resolves ${C.c.resolves}`);}
  // ---- a request with another body is refused from the args alone, BEFORE the consume point: the owner's statement stays usable ----
  {const d7=newDir();const B=toy();const M=await lifeOf(root,d7,key,B);const Q=proofFor('right body');
   const w=await M.ask({proof:Q,text:'wrong body'});const resW=B.c.resolves;const ok=await M.ask({proof:Q,text:'right body'});
   // a delivered request resolves twice (check + TOCTOU re-resolve); the property is 0 resolves for the wrong body
   if(w.reason!=='IFC_PROOF_MISMATCH'||resW!==0||ok.outcome!=='DELIVERED')dev.push(`other body: ${w.reason} (resolves ${resW}); then ${ok.verdict}/${ok.outcome}/${ok.reason}`);
   if(lines(d7).map((x)=>JSON.parse(x)).filter((x)=>x.type==='consume').length!==1)dev.push('other body: consume lines != 1');}
  // ---- two concurrent requests, one statement: one runs ----
  {const d5=newDir();const B=toy();const M=await lifeOf(root,d5,key,B);const Q=proofFor('race');
   const rs=await Promise.all([M.ask({proof:Q,text:'race'}),M.ask({proof:Q,text:'race'})]);
   const ok=rs.filter((x)=>x.outcome==='DELIVERED').length,re=rs.filter((x)=>x.reason==='IFC_PROOF_REUSED').length;
   if(ok!==1||re!==1||B.c.execs!==1)dev.push('concurrent same statement: '+JSON.stringify(rs.map((x)=>[x.verdict,x.reason]))+' execs '+B.c.execs);}
  // ---- actuate_prepare rate limit ----
  {const d6=newDir();const B=toy();const M=await lifeOf(root,d6,key,B,{prepareRate:{window_ms:60000,max:2}});
   const a=[];for(let i=0;i<3;i++)a.push((await M.prep()).reason);const res0=B.c.resolves;const other=(await M.prep({to:'counter:c2'})).reason;
   if(JSON.stringify(a)!==JSON.stringify(['PREPARED','PREPARED','PREPARE_RATE_LIMITED']))dev.push('prepare rate: '+JSON.stringify(a));
   if(res0!==2)dev.push('prepare rate: resolveTarget ran '+res0+' times (want 2)');if(other!=='PREPARED')dev.push('prepare rate: other target '+other);
   for(const bad of [{max:0,window_ms:60000},{max:2},{max:2,window_ms:10},{max:2,window_ms:60000,extra:1},'x'])
     {const M2=await lifeOf(root,newDir(),key,toy(),{prepareRate:bad});if(M2.e.ok()||M2.e.code()!=='PREPARE_RATE_BAD')dev.push('prepare rate bad config accepted: '+JSON.stringify(bad));}
   const {PREPARE_RATE_DEFAULT}=await import(engineUrl(root));if(PREPARE_RATE_DEFAULT.max!==10||PREPARE_RATE_DEFAULT.window_ms!==60000)dev.push('prepare rate default '+JSON.stringify(PREPARE_RATE_DEFAULT));
   const M3=await lifeOf(root,newDir(),key,B);const d=[];for(let i=0;i<11;i++)d.push((await M3.prep()).reason);if(d.slice(0,10).some((x)=>x!=='PREPARED')||d[10]!=='PREPARE_RATE_LIMITED')dev.push('prepare rate default behaviour '+JSON.stringify(d));}
  return dev;
}
test('tail anchor + write-ahead consume: truncation (1..all lines), truncation + rollback + reuse, anchor missing / bad / ahead / behind, crash, race, prepare rate',async()=>{
  const dev=await properties(ROOT);assert.deepEqual(dev,[],JSON.stringify(dev,null,1));
});
// ---------- mutants ----------
function mutantTree(file,from,to){const m=mkdtempSync(join(base,'mut-'));cpSync(join(ROOT,'src'),join(m,'src'),{recursive:true});
  const f=join(m,file);const s=readFileSync(f,'utf8');assert.ok(s.includes(from),'mutant anchor present: '+file+': '+from.slice(0,70));writeFileSync(f,s.split(from).join(to));return m;}
const MUTANTS=[
  ['anchor check removed (open)','src/actuator-journal.mjs',"    if(!ac.ok)return bad(ac.code);\n",''],
  ['seq / last-mac comparison removed','src/actuator-journal.mjs',"  if(n<anchor.seq)return {ok:false,code:codes.truncated};\n  if((anchor.seq===0?ZERO:macs[anchor.seq-1])!==anchor.last_mac)return {ok:false,code:codes.diverged};\n",''],
  ['bootstrap widened (no anchor accepted with lines)','src/actuator-journal.mjs',"return n===0?{ok:true,bootstrap:true}:{ok:false,code:codes.missing};","return {ok:true,bootstrap:true};"],
  ['anchor not rewritten per line','src/actuator-journal.mjs',"  if(st.spec.anchor){try{writeAnchor(st,hmac);}catch{st.ok=false;st.code=st.spec.writeCode;throw fail(st.code);}}\n",''],
  ['write-ahead swapped (statement consumed only at begin, after resolveTarget)','src/actuate.mjs',"      const c=consume();if(c)return c;}\n",'}\n'],
  ['prepare rate limit off','src/actuate.mjs',"     if(w.length>=prepareRate.max){","     if(false){"],
];
test('selfcheck: every anchor / write-ahead / bootstrap / rate mutant is caught',async()=>{
  // a property run that throws is 'errored' (never 'caught'); errored must be 0
  const res=[];for(const [name,file,from,to] of MUTANTS){const m=mutantTree(file,from,to);let dev=null,error=null;try{dev=await properties(m);}catch(e){error='properties threw: '+errMsg(e);}
    res.push(mutantRow(name,dev,error,2));}
  if(process.env.S43_EVIDENCE_DIR&&process.env.S43_EVIDENCE_DIR.startsWith('/')){mkdirSync(process.env.S43_EVIDENCE_DIR,{recursive:true});writeFileSync(join(process.env.S43_EVIDENCE_DIR,'mutants-anchor-engine.json'),JSON.stringify(mutantReport(res),null,1)+'\n');}
  assertMutants(res);
});
