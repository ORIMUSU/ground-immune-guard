// common actuator: the common layer that runs inside the Broker (the process that holds the keys). Owns, for EVERY
// operation kind: the delegation check, the decision order, the owner card, the write-ahead journal (begin/end, fsync), the
// once-per-request_id rule, UNKNOWN hold / list / resolve, verify against the counterparty, and human denials that survive a
// restart. An actuator only supplies meta + resolveTarget / execute / verify (src/actuators/*.mjs).
//
// Answer (CommonResult): {verdict ADMITTED|DENIED|UNRESOLVED, outcome NOT_EXECUTED|DELIVERED|NOT_SENT|OBSERVED|UNKNOWN,
//   reason, reasons, request_id, attempt_ref, record_ref?, code?, duplicate?, verify?}
// UNRESOLVED only with a valid delegation and (no owner card yet | target not identified). UNRESOLVED never executes.
// Approved but result unknown = ADMITTED + UNKNOWN: kept in the journal (also across a restart: a begin without an end reads
// back as UNKNOWN), listed for the owner, never re-run, the same body is held while it is UNKNOWN. verify() MATCH resolves an
// UNKNOWN as delivered (with the evidence in the journal); no counterparty record never resolves it (stays UNKNOWN = mismatch).
import {canon,sha256} from './canon.mjs';
import {openJournal,journalWrite} from './actuator-journal.mjs';
import {checkDelegation,checkTarget,checkTargetScope} from './delegation.mjs';
import {buildActuateStatement,nsForMode,principalForMode,preCheckGuardProof,matchGuardProof,declaredBind,bindSha256,refundOfBind} from './actuate-approval.mjs';
import {targetOf,contentOf,resolvesOverNetwork} from './actuate-target.mjs';
import {AXES} from './actuators/index.mjs';
import {ownerApprovalRequired} from './flow.mjs';
import {randomBytes} from 'node:crypto';
// the target namespace of an operation = its actuator's meta.target_ns. loadActuators (src/actuators/load.mjs) refuses a registry
// actuator whose meta.target_ns differs from the registry table (TARGET_NS), so the Broker always checks it; an engine built in-process
// around a test double that declares no namespace is not namespace-checked.
const inNs=(meta,id)=>{const ns=meta&&Array.isArray(meta.target_ns)?meta.target_ns:null;if(!ns)return typeof id==='string';
  return typeof id==='string'&&ns.some((p)=>typeof p==='string'&&p.length>0&&id.startsWith(p)&&id.length>p.length);};
// the decision axes of an operation: the actuator's meta (loadActuators holds every production registry actuator to the registry
// table), else the table entry of its kind, else null (-> strictest)
const axesFor=(meta,op)=>{if(meta&&typeof meta.reversible==='boolean'&&typeof meta.widens_authority==='boolean')return {reversible:meta.reversible,widens_authority:meta.widens_authority};
  return Object.hasOwn(AXES,op)?AXES[op]:null;};
const fail=(code)=>{const e=Error(code);e.code=code;return e;};
// operation kinds that may take the logged (no owner card, audited) path; the actuator must also export policy.loggedPush(plan, ctx)
export const LOGGED_OPS=Object.freeze(new Set(['git.push']));
const ID_RE=/^[0-9a-f]{16,64}$/;
const CODE=(x)=>typeof x==='string'&&/^[A-Z][A-Z0-9_]{0,39}$/.test(x)?x:null;
const INT=(x)=>Number.isInteger(x)?x:null;
const REF=(x)=>typeof x==='string'&&/^[A-Za-z0-9._:@<>+-]{1,128}$/.test(x)?x:null;
export const ACTUATOR_JOURNAL='actuator-journal.jsonl';
export const VERIFY_TIMEOUT_MS=5000;
export const PREVIEW_CHARS=400;
export const ANCHOR_DOMAIN='ajanchor';
export const ANCHOR_CODES=Object.freeze({missing:'ACTUATOR_JOURNAL_ANCHOR_MISSING',bad:'ACTUATOR_JOURNAL_ANCHOR_BAD',truncated:'ACTUATOR_JOURNAL_TRUNCATED',
  diverged:'ACTUATOR_JOURNAL_DIVERGED',behind:'ACTUATOR_JOURNAL_ANCHOR_BEHIND'});
// actuate_prepare may run resolveTarget (credential + network for git.push https). In-memory limit per
// (agent, op_kind, target): at most max calls per window_ms; over it -> PREPARE_RATE_LIMITED before resolveTarget. Lost on restart.
export const PREPARE_RATE_DEFAULT=Object.freeze({window_ms:60000,max:10});
export function checkPrepareRate(x){
  if(x===undefined)return {ok:true,rate:PREPARE_RATE_DEFAULT};
  const okKeys=x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).every((k)=>k==='window_ms'||k==='max');
  if(!okKeys||!Number.isInteger(x.window_ms)||x.window_ms<1000||x.window_ms>3600000||!Number.isInteger(x.max)||x.max<1||x.max>1000)return {ok:false,code:'PREPARE_RATE_BAD'};
  return {ok:true,rate:Object.freeze({window_ms:x.window_ms,max:x.max})};
}

function spec(){
  return {domain:'ajournal',badCode:'ACTUATOR_JOURNAL_BAD',writeCode:'ACTUATOR_JOURNAL_WRITE_FAILED',
    // the tail anchor (src/actuator-journal.mjs): seq + last mac + the attempt count and the consumed-proof set digest
    anchor:{domain:ANCHOR_DOMAIN,codes:ANCHOR_CODES},
    anchorStats:(st)=>({attempts:st.nBegin,proofs:st.proofs.size,proofs_h:st.proofsH}),
    init:()=>({attempts:new Map(),unknownByBody:new Map(),cards:new Map(),rejected:new Set(),proofs:new Map(),conflicts:new Map(),nBegin:0,proofsH:'0'.repeat(64)}),
    apply(st,r){
      // proofs = every consumed proof_k (consume line, written BEFORE resolveTarget; begin carries it again); proofs_h chains them in order
      if(r.proof_k&&(r.type==='consume'||r.type==='begin')&&!st.proofs.has(r.proof_k)){st.proofs.set(r.proof_k,r.type==='consume'?r.request_id:r.attempt_id);st.proofsH=sha256(st.proofsH+r.proof_k);}
      if(r.type==='card')st.cards.set(r.request_id,{state:'pending',plan_k:r.plan_k,deny_k:r.deny_k,bind_k:r.bind_k??null,deadline:r.deadline,op_kind:r.op_kind,nonce:r.nonce});
      else if(r.type==='approve'){const c=st.cards.get(r.request_id);if(c)c.state='approved';}
      else if(r.type==='burn'){const c=st.cards.get(r.request_id);if(c)c.state='burned';}
      else if(r.type==='reject'){const c=st.cards.get(r.request_id);if(c)c.state='rejected';if(r.deny_k)st.rejected.add(r.deny_k);}
      else if(r.type==='begin'){st.nBegin++;st.attempts.set(r.attempt_id,{outcome:'PENDING',op_kind:r.op_kind,ref:r.ref,body_k:r.body_k,plan_k:r.plan_k});}
      else if(r.type==='proof_conflict')st.conflicts.set(r.request_id,{attempt_id:r.attempt_id,request_id:r.request_id,at:r.at});
      else if(r.type==='end'){const a=st.attempts.get(r.attempt_id)??{};Object.assign(a,{outcome:r.outcome,record_ref:r.record_ref??null,claims_k:r.claims_k??null,claim_keys:r.claim_keys??[],code:r.code??null});
        st.attempts.set(r.attempt_id,a);if(r.outcome==='UNKNOWN'&&a.body_k)st.unknownByBody.set(a.body_k,r.attempt_id);}
      else if(r.type==='verify'){const a=st.attempts.get(r.attempt_id);if(a)a.verify=r.result;}
      else if(r.type==='resolve'){const a=st.attempts.get(r.attempt_id);if(a)a.resolved=r.resolution;for(const [b,id] of st.unknownByBody)if(id===r.attempt_id)st.unknownByBody.delete(b);}
    },
    afterLoad(st){for(const [id,a] of st.attempts)if(a.outcome==='PENDING'){a.outcome='UNKNOWN';a.why='BROKER_RESTART_MID_SEND';if(a.body_k)st.unknownByBody.set(a.body_k,id);}}};
}

/**
 * @param {{actuators:Map<string,object>, ctxFor:(op_kind:string)=>object, journalFile:string, hmac:(raw:string,domain:string)=>string,
 *          delegations:{get:(sha:string)=>object|null}, agents:Map<string,Set<number>>, verifier?:(bytes,sig,{namespace,principal})=>Promise<boolean>, approvalMode?:'test'|'prod', now?:()=>number, cardTtlMs?:number, execTimeoutMs?:number}} o
 */
export function createActuatorEngine(o){
  const now=o.now??Date.now,hmac=o.hmac,cardTtlMs=o.cardTtlMs??600000,execTimeoutMs=o.execTimeoutMs??25000;
  const J=openJournal(o.journalFile,hmac,spec());
  // guard-uid is OFF by default. The host list is guardHostUids (config: guard_host_uids). Fail closed when enabled:
  // overlap with the Broker uid, overlap with any agents-table uid, a missing agents table or unknown Broker uid
  // (cannot distinguish the roles), the legacy key guardUids / guard_uids alone, or both keys at once.
  const selfUid=Number.isInteger(o.selfUid)?o.selfUid:(o.selfUid!==undefined?null:(typeof process.getuid==='function'?process.getuid():null));
  const listOk=(a)=>Array.isArray(a)&&a.every((x)=>Number.isInteger(x)&&x>=0);
  let hostFail=null;
  if(o.guardUidEnabled===true){
    if(o.guardUids!==undefined&&o.guardHostUids!==undefined)hostFail='GUARD_HOST_UIDS_CONFLICT';
    else if(o.guardUids!==undefined)hostFail='GUARD_HOST_UIDS_LEGACY';   // old key is not honoured (would grant the path silently)
    else if(!listOk(o.guardHostUids))hostFail='GUARD_HOST_UIDS_BAD';
    else if(o.guardHostUids.length===0)hostFail='GUARD_HOST_UIDS_EMPTY';   // 21: enabled with nobody named is a configuration error, not "off"
    else if(selfUid===null||!(o.agents instanceof Map))hostFail='GUARD_HOST_UID_INDISTINGUISHABLE';
    else{
      const hosts=new Set(o.guardHostUids);
      if(hosts.has(selfUid))hostFail='GUARD_HOST_UID_IS_BROKER';
      else{for(const set of o.agents.values())for(const u of set)if(hosts.has(u)){hostFail='GUARD_HOST_UID_OVERLAPS_AGENT';break;}}
    }
  }
  {const pr=checkPrepareRate(o.prepareRate);if(!pr.ok&&!hostFail)hostFail=pr.code;}
  const prepareRate=checkPrepareRate(o.prepareRate).rate??PREPARE_RATE_DEFAULT;
  const prepareSeen=new Map();   // key -> [times] inside the window (memory only)
  const guardUids=new Set(o.guardUidEnabled===true&&!hostFail?o.guardHostUids:[]);
  const guardUidEnabled=o.guardUidEnabled===true&&!hostFail;
  // logged-push callers (config: logged_push_uids, default [] = none): peer uids, typically the MCP shell (guard-mcp) running as its
  // own uid, whose git.push WITHOUT an owner-signed statement may take the logged path below. Narrower than guard_host_uids: it never
  // skips the owner signature for anything else. Every other condition of the logged path still applies, decided here in the Broker.
  if(o.loggedPushUids!==undefined&&!listOk(o.loggedPushUids)&&!hostFail)hostFail='LOGGED_PUSH_UIDS_BAD';
  const loggedUids=new Set(!hostFail&&listOk(o.loggedPushUids)?o.loggedPushUids:[]);
  const proofRid=new Map();   // proof_k -> the request_id that presented it first (memory; the begin line makes it permanent)
  const verifying=new Set();   // request_ids whose signature is being checked
  const previews=new Map();   // request_id -> owner-screen summary of a pending card (memory only; the journal keeps hashes)
  const K=(dom,v)=>hmac(typeof v==='string'?v:canon(v),dom);
  const res=(verdict,outcome,reasons,extra={})=>({verdict,outcome,reason:reasons[0]??(verdict==='ADMITTED'?'AUTHORIZED':'DENIED'),reasons,...extra});
  const write=(rec)=>journalWrite(J,hmac,rec);
  const withTimeout=(p,ms,code)=>new Promise((resolve,reject)=>{const t=setTimeout(()=>reject(fail(code)),ms);Promise.resolve(p).then((v)=>{clearTimeout(t);resolve(v);},(e)=>{clearTimeout(t);reject(e);});});
  // the logged-path answer of the actuator for a plan, or null (anything unexpected, thrown or malformed -> null = owner card)
  const loggedOf=(act,op,plan)=>{if(!LOGGED_OPS.has(op)||!act||!act.meta||act.meta.op_kind!==op||!act.policy||typeof act.policy.loggedPush!=='function')return null;
    let l;try{l=act.policy.loggedPush(plan,o.ctxFor(op));}catch{return null;}
    return l&&l.ok===true&&typeof l.ref==='string'&&typeof l.commit==='string'&&typeof l.path==='string'&&REF(l.commit)&&l.ref.length<=200&&l.path.length<=200?l:null;};
  const pickK=(obj,keys)=>K('aclaims',keys.map((k)=>[k,obj&&obj[k]!==undefined?obj[k]:null]));
  async function verifyAttempt(id,a,act,receipt){
    let rec;try{rec=await withTimeout(act.verify(receipt,o.ctxFor(a.op_kind)),VERIFY_TIMEOUT_MS,'VERIFY_TIMEOUT');}catch{rec={reachable:false,found:false,observed:{}};}
    const keys=a.claim_keys??[];
    const result=!rec||rec.reachable!==true?'UNREACHABLE':rec.found!==true?'NOT_FOUND':(a.claims_k&&keys.length&&pickK(rec.observed,keys)===a.claims_k)?'MATCH':'MISMATCH';
    // every counterparty read is journaled: when (the journal's own 'at'), what was looked up (op_kind + record_ref), and the result. Never the body or a URL.
    try{write({type:'verify',attempt_id:id,op_kind:a.op_kind,record_ref:REF(receipt&&receipt.record_ref),result,observed_k:rec&&rec.found?pickK(rec.observed,keys):null});}catch{}
    if(result==='MATCH'&&a.outcome==='UNKNOWN'&&!a.resolved){try{write({type:'resolve',attempt_id:id,resolution:'delivered',by:'verify'});}catch{}}
    return result;
  }
  /** an agent request. peer = {uid} of the connecting process (SO_PEERCRED) */
  async function request(req,peer){
    const r=req&&typeof req==='object'?req:{};
    const rid=typeof r.request_id==='string'&&ID_RE.test(r.request_id)?r.request_id:null;
    const op=typeof r.op_kind==='string'?r.op_kind:'';
    const base={request_id:rid,attempt_ref:rid?rid.slice(0,12):null};
    if(hostFail)return res('DENIED','NOT_EXECUTED',[hostFail],base);
    // 1-3 delegation (looked up by sha in the Broker's own store; the caller cannot supply the record)
    const d=o.delegations.get(r.delegation_sha);
    const uids=typeof r.agent==='string'?o.agents.get(r.agent):null;
    const hostPeer=guardUidEnabled&&peer&&Number.isInteger(peer.uid)&&guardUids.has(peer.uid);
    const agent=uids&&peer&&Number.isInteger(peer.uid)&&(uids.has(peer.uid)||hostPeer)?r.agent:'\u0000unbound';
    const dc=checkDelegation(d,{agent,op_kind:op,now:now()});if(!dc.ok)return res('DENIED','NOT_EXECUTED',[dc.reason],base);
    if(!rid)return res('DENIED','NOT_EXECUTED',['REQUEST_ID_BAD'],base);
    // once per request_id: a repeat runs nothing and answers what the journal holds
    if(!J.ok)return res('DENIED','NOT_EXECUTED',[J.code],base);
    const prior=J.attempts.get(rid);
    if(prior){const out=prior.outcome==='PENDING'?'UNKNOWN':prior.outcome;return res('ADMITTED',out,out==='UNKNOWN'?['UNKNOWN_DELIVERY']:[],{...base,duplicate:true,record_ref:prior.record_ref??null,...(prior.resolved?{resolved:prior.resolved}:{})});}
    // 4 actuator
    const act=o.actuators.get(op);if(!act)return res('DENIED','NOT_EXECUTED',['ACTUATOR_NOT_REGISTERED'],base);
    // before resolveTarget (which may use the network and the credential, e.g. git.push https ls-remote), in this order:
    //   a) owner approval + signature: form, SSH signature, expiry, single use (IFC_PROOF_*), unless the caller is a Guard host uid
    //   b) the target the actuator declares from the args alone (meta.target_from) must be the signed target -> TARGET_CHANGED
    //   c) that target must be inside the delegation -> DELEGATION_TARGET_OUT_OF_SCOPE
    // so none of these refusals starts a git process, opens a connection or hands out the credential.
    const hostPeer7=guardUidEnabled&&peer&&Number.isInteger(peer.uid)&&guardUids.has(peer.uid);
    // a logged-push caller that presents no owner-signed statement: it can only ever get the logged git.push path (checked below,
    // before resolveTarget and again on the resolved plan); anything else is IFC_PROOF_REQUIRED exactly as for any other caller.
    const loggedPeer=!hostPeer7&&!!peer&&Number.isInteger(peer.uid)&&loggedUids.has(peer.uid)&&(r.proof===undefined||r.proof===null);
    let pre=null,proof_k=null;
    if(loggedPeer&&(!LOGGED_OPS.has(op)||d.approval!=='pre'||!act.policy||typeof act.policy.loggedRef!=='function'||typeof act.policy.loggedPush!=='function'))
      return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REQUIRED'],base);
    if(!hostPeer7&&!loggedPeer){
      pre=await preCheckGuardProof(r.proof,{verifier:o.verifier,mode:o.approvalMode,now});
      if(!pre.ok)return res('DENIED','NOT_EXECUTED',[pre.reason],base);
      proof_k=K('aproof',pre.nonce);const holder=proofRid.get(proof_k);   // single use: one request_id per signed Guard statement
      const usedBy=J.proofs.get(proof_k);
      if((usedBy!==undefined&&usedBy!==rid)||(holder&&holder!==rid)){
        // a signed statement used first by ANOTHER request that was sent (or may have been): the Guard will record "not sent"
        // for this one while the Broker journal holds the send. Recorded once and shown to the owner as a warning.
        const used=J.proofs.get(proof_k);const ua=used?J.attempts.get(used):null;
        if(used&&used!==rid&&ua&&ua.outcome!=='NOT_SENT'&&!J.conflicts.has(rid)){try{write({type:'proof_conflict',attempt_id:used,request_id:rid});}catch{}}
        return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REUSED'],base);}
    }
    // the signed recipient must lie in this operation's target namespace (a card signed for another kind names another namespace)
    if(pre&&!inNs(act.meta,pre.st.recipient?.id))return res('DENIED','NOT_EXECUTED',['IFC_PROOF_MISMATCH'],base);
    let early=null;try{early=targetOf(act.meta,r.args);}catch{early=null;}
    if(early){
      if(pre&&pre.st.recipient?.id!==early.target_id)return res('DENIED','NOT_EXECUTED',['TARGET_CHANGED','IFC_PROOF_MISMATCH'],base);
      const sc=checkTargetScope(d,early);if(!sc.ok)return res('DENIED','NOT_EXECUTED',[sc.reason],base);
    }
    // logged-push caller: the declared ref must already be a configured ref that matches logged_refs and no protected ref, judged from
    // the args and the policy file alone (no git, no network, no credential), so a ref that could never be logged is refused here.
    if(loggedPeer){const ref=early&&typeof early.target_id==='string'&&early.target_id.startsWith('git:')?early.target_id.slice(4):null;
      let lr=null;try{lr=ref?act.policy.loggedRef(ref,o.ctxFor(op)):null;}catch{lr=null;}
      if(!lr||lr.ok!==true)return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REQUIRED','GIT_PUSH_NOT_LOGGED'],base);}
    // WRITE-AHEAD: the signed statement is consumed durably (journal 'consume' line fsync'd, then the tail anchor renamed and
    // the directory fsync'd) BEFORE the first step that may use a credential or the network, and after every check that needs
    // neither (so a request with another body / target refused locally does not burn the owner's statement):
    //   resolve_network actuators (git.push https: ls-remote): here, before resolveTarget; the declared body (content_arg) is
    //     compared with the signed preview.text first (IFC_PROOF_MISMATCH, nothing consumed). A refusal AFTER this point (the tip
    //     moved: IFC_PROOF_MISMATCH) leaves the statement consumed (the owner signs again).
    //   other actuators (resolveTarget is a local read): right after the full statement match below, before card / begin / execute.
    // No await between the single-use check above and the consume line: two requests with one statement cannot both pass.
    const consume=()=>{if(!proof_k||J.proofs.get(proof_k)===rid)return null;
      try{write({type:'consume',request_id:rid,proof_k});return null;}catch(e){return res('DENIED','NOT_EXECUTED',[CODE(e&&e.code)??'ACTUATOR_JOURNAL_WRITE_FAILED'],base);}};
    if(pre&&resolvesOverNetwork(act.meta)){
      if(!early)return res('DENIED','NOT_EXECUTED',['TARGET_UNDECLARED'],base);   // fail closed: a network resolve needs the declared target
      const body=contentOf(act.meta,r.args);
      if(body!==undefined&&(body===null||pre.st.preview?.text!==body))return res('DENIED','NOT_EXECUTED',['IFC_PROOF_MISMATCH'],base);
      const c=consume();if(c)return c;}
    // 5 target
    let rt;try{rt=act.resolveTarget({request_id:rid,op_kind:op,agent:r.agent,args:r.args},o.ctxFor(op));}catch{rt={ok:false,code:'RESOLVE_THREW'};}
    if(!rt||rt.ok!==true||!rt.plan||typeof rt.plan.target_id!=='string')return res('UNRESOLVED','NOT_EXECUTED',['TARGET_UNRESOLVED'],{...base,code:CODE(rt&&rt.code)});
    const plan=rt.plan;
    if(early&&(plan.target_id!==early.target_id||plan.target_kind!==early.target_kind))return res('DENIED','NOT_EXECUTED',['TARGET_CHANGED'],base);   // the resolved target is the one checked above
    if(!inNs(act.meta,plan.target_id))return res('DENIED','NOT_EXECUTED',['TARGET_NAMESPACE_MISMATCH'],base);
    // 6-7 target scope and conditions
    const tc=checkTarget(d,plan);if(!tc.ok)return res('DENIED','NOT_EXECUTED',[tc.reason],base);
    const digest=typeof plan.body_digest==='string'?plan.body_digest:sha256(canon(plan.body??null));
    const plan_k=K('aplan',[op,plan.target_id,digest]);
    // hash binding (all operations): what the actuator declares in plan.bind (resolved real paths, pre-execution sha256 of the
    // target, content sha256 / bytes / mode, ref + old SHA, ...) is signed on the card and re-checked right before execution.
    const bind=plan.bind&&typeof plan.bind==='object'&&!Array.isArray(plan.bind)?plan.bind:{};
    const bind_k=K('abind',[op,plan.target_id,digest,bind]);
    const deny_k=K('adeny',[op,plan.target_id,typeof plan.deny_key==='string'?plan.deny_key:digest]);
    // 8 human denials (journal, survive a restart: same or reworded body, any request_id)
    if(J.cards.get(rid)?.state==='rejected')return res('DENIED','NOT_EXECUTED',['APPROVAL_REJECTED'],base);
    if(J.rejected.has(deny_k))return res('DENIED','NOT_EXECUTED',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED'],base);
    // 7b owner approval + signature required: an owner-signed Guard statement for exactly this target and body. An agent calling
    // actuate directly without one is refused. guard_host_uids (a Guard host uid that needs none) exists but is OFF unless enabled explicitly.
    // the plan part of the signed statement (target, body, bind); synchronous, so the single-use check above and this mark are
    // not separated by an await
    if(pre){const pc=matchGuardProof(pre.st,plan,op);if(!pc.ok)return res('DENIED','NOT_EXECUTED',[pc.reason],base);
      proofRid.set(proof_k,rid);
      const c=consume();if(c)return c;}   // no-op when consumed above (resolve_network); else the write-ahead point
    // 8a the logged exception (git.push ONLY; see LOGGED_OPS): no owner card when ALL of these hold: no owner-signed statement was
    //    presented (the caller is a Guard-host uid, or a logged-push uid of logged_push_uids), the delegation is pre-approving, and the actuator's own branch policy says the
    //    resolved ref is in logged_refs, not hard-protected, not in protected_refs, and the plan is a plain fast-forward. Such a push
    //    is still recorded: a 'git-push-logged' line (ref, base commit, path, digest; never content) is written BEFORE the begin line,
    //    and a failed write refuses the push (fail closed). Every other case keeps the floor below.
    const logged=!pre&&d.approval==='pre'?loggedOf(act,op,plan):null;
    // a logged-push caller never gets an owner card from the Broker: not logged on the resolved plan -> refused, nothing written
    if(loggedPeer&&!logged)return res('DENIED','NOT_EXECUTED',['IFC_PROOF_REQUIRED','GIT_PUSH_NOT_LOGGED'],base);
    // 8 owner card. Decision floor (src/flow.mjs actionFloor): an operation that is not reversible or that widens authority is never
    // run on a pre-approving delegation alone; without an owner-signed Guard statement it takes the owner card path.
    if(!logged&&(d.approval==='card'||(!pre&&ownerApprovalRequired(axesFor(act.meta,op))))){
      const c=J.cards.get(rid);
      const show=(card)=>{if(!previews.has(rid)){const preview=typeof plan.body?.content==='string'?plan.body.content.slice(0,PREVIEW_CHARS):null;   // shown, NOT signed
        const statement=buildActuateStatement({nonce:card.nonce,op_kind:op,target_id:plan.target_id,body_sha256:digest,bind,delegation_sha:String(r.delegation_sha),agent,deadline:card.deadline});
        previews.set(rid,{op_kind:op,target_id:plan.target_id,facts:plan.facts??{},preview,body_sha256:digest,bind,nonce:card.nonce,statement:statement.toString('utf8'),statement_bytes:statement});}};
      if(!c){const deadline=now()+cardTtlMs;const nonce=randomBytes(16).toString('hex');
        try{write({type:'card',request_id:rid,op_kind:op,plan_k,deny_k,bind_k,deadline,nonce});}catch(e){return res('DENIED','NOT_EXECUTED',[e.code],base);}
        show(J.cards.get(rid));
        return res('UNRESOLVED','NOT_EXECUTED',['CARD_PENDING'],base);}
      if(c.plan_k!==plan_k)return res('DENIED','NOT_EXECUTED',['REQUEST_ID_REUSED'],base);
      if(c.bind_k&&c.bind_k!==bind_k)return res('DENIED','NOT_EXECUTED',['TARGET_CHANGED'],base);   // content / path / symlink changed after the card was signed
      if(c.state==='rejected')return res('DENIED','NOT_EXECUTED',['APPROVAL_REJECTED'],base);
      if(c.state==='burned')return res('DENIED','NOT_EXECUTED',['BAD_SIGNATURE','REISSUE_REQUIRED'],base);
      if(c.state==='pending'){if(now()>=c.deadline)return res('DENIED','NOT_EXECUTED',['APPROVAL_EXPIRED'],base);show(c);return res('UNRESOLVED','NOT_EXECUTED',['CARD_PENDING'],base);}
      if(c.state!=='approved')return res('DENIED','NOT_EXECUTED',['APPROVAL_STATE_BAD'],base);
    }
    // ADMITTED. Refusals that leave nothing (checked before any line is written) keep the actuator's code.
    if(plan.refuse)return res('ADMITTED','NOT_SENT',[],{...base,code:CODE(plan.refuse)??'ACTUATOR_REFUSED'});
    const body_k=K('abody',[op,plan.target_id,digest]);
    const held=J.unknownByBody.get(body_k);if(held)return res('ADMITTED','NOT_SENT',[],{...base,code:'UNKNOWN_PRIOR_SAME_BODY',held_ref:J.attempts.get(held)?.ref??null});
    // TOCTOU: resolve the target again right before the begin line; any change of real path, content hash or declared binding = DENIED
    {let again;try{again=act.resolveTarget({request_id:rid,op_kind:op,agent:r.agent,args:r.args},o.ctxFor(op));}catch{again=null;}
     const ap=again&&again.ok===true?again.plan:null;const ad=ap?(typeof ap.body_digest==='string'?ap.body_digest:sha256(canon(ap.body??null))):null;
     if(!ap||ap.target_id!==plan.target_id||ad!==digest||K('abind',[op,ap.target_id,ad,ap.bind&&typeof ap.bind==='object'&&!Array.isArray(ap.bind)?ap.bind:{}])!==bind_k)return res('DENIED','NOT_EXECUTED',['TARGET_CHANGED'],base);
     // the logged path is decided again on the re-resolved plan (the policy file may have changed): no longer logged -> no send
     if(logged){const l2=loggedOf(act,op,ap);if(!l2||l2.ref!==logged.ref||l2.commit!==logged.commit||l2.path!==logged.path)return res('DENIED','NOT_EXECUTED',['GIT_PUSH_LOGGED_CHANGED'],base);}}
    if(logged){try{write({type:'git-push-logged',phase:'intent',request_id:rid,op_kind:op,ref:logged.ref,commit:logged.commit,path:logged.path,digest,
        content_sha256:logged.content_sha256,pattern:logged.pattern,delegation_k:K('adeleg',String(r.delegation_sha)),agent_k:K('aagent',String(agent))});}
      catch(e){return res('DENIED','NOT_EXECUTED',[CODE(e&&e.code)??'ACTUATOR_JOURNAL_WRITE_FAILED','GIT_PUSH_LOG_FAILED'],base);}}
    try{write({type:'begin',attempt_id:rid,op_kind:op,ref:rid.slice(0,12),body_k,plan_k,delegation_k:K('adeleg',String(r.delegation_sha)),...(proof_k?{proof_k}:{})});}
    catch(e){return res('ADMITTED','NOT_SENT',[],{...base,code:e.code})}
    previews.delete(rid);
    let rc;try{rc=await withTimeout(act.execute(plan,rid,o.ctxFor(op)),execTimeoutMs,'ACTUATOR_TIMEOUT');}
    catch(e){rc={outcome:'UNKNOWN',record_ref:null,claims:{},code:e.code==='ACTUATOR_TIMEOUT'?'ACTUATOR_TIMEOUT':'ACTUATOR_EXECUTE_THREW'};}   // it may have acted: never NOT_SENT
    const outcome=['DELIVERED','NOT_SENT','OBSERVED','UNKNOWN'].includes(rc&&rc.outcome)?rc.outcome:'UNKNOWN';
    const claims=rc&&rc.claims&&typeof rc.claims==='object'?rc.claims:{};const keys=Object.keys(claims).sort();
    const det=rc&&rc.detail&&typeof rc.detail==='object'?rc.detail:{};
    const end={type:'end',attempt_id:rid,outcome,record_ref:REF(rc&&rc.record_ref),claims_k:keys.length?pickK(claims,keys):null,claim_keys:keys,code:CODE(rc&&rc.code),
      http_status:INT(det.http_status),tries:INT(det.tries),wait_ms:INT(det.wait_ms)};
    try{write(end);}catch{}   // the begin line already makes this attempt UNKNOWN after a restart if the end line is lost
    if(logged){try{write({type:'git-push-logged',phase:'result',request_id:rid,op_kind:op,ref:logged.ref,commit:end.record_ref,base_commit:logged.commit,path:logged.path,digest,outcome});}catch{}}
    const out=res('ADMITTED',outcome,outcome==='UNKNOWN'?['UNKNOWN_DELIVERY']:[],{...base,record_ref:end.record_ref,code:end.code,http_status:end.http_status});
    if(end.record_ref&&(outcome==='DELIVERED'||outcome==='UNKNOWN'))out.verify=await verifyAttempt(rid,J.attempts.get(rid),act,{outcome,record_ref:end.record_ref});
    return out;
  }
  /** 'actuate_prepare'. What the Guard needs to put bind_sha256 on its approval statement (the Guard
   *  approval statement v1, kind 'approve': the field exists there since the first version and the version is NOT raised; checkGuardProof wants v===1).
   *  Same checks as request() for steps 1-7 (host settings, delegation looked up by sha, agent bound to the peer uid, actuator, target,
   *  scope and conditions) and the human denial of this body; resolveTarget runs ONCE with the request_id the actuate call will use.
   *  Writes NOTHING (no journal line, no card, no nonce, no single-use mark) and answers hashes only, never the bind itself.
   *  actuate re-resolves and re-checks everything (bind_sha256 against its own bindSha256, TOCTOU) exactly as before. */
  async function prepare(req,peer){
    const r=req&&typeof req==='object'?req:{};
    const op=typeof r.op_kind==='string'?r.op_kind:'';
    const rid=typeof r.request_id==='string'&&ID_RE.test(r.request_id)?r.request_id:null;
    const no=(verdict,reasons,extra={})=>({verdict,reason:reasons[0],reasons,...extra});
    if(hostFail)return no('DENIED',[hostFail]);
    const d=o.delegations.get(r.delegation_sha);
    const uids=typeof r.agent==='string'?o.agents.get(r.agent):null;
    const hostPeer=guardUidEnabled&&peer&&Number.isInteger(peer.uid)&&guardUids.has(peer.uid);
    const agent=uids&&peer&&Number.isInteger(peer.uid)&&(uids.has(peer.uid)||hostPeer)?r.agent:'\u0000unbound';
    const dc=checkDelegation(d,{agent,op_kind:op,now:now()});if(!dc.ok)return no('DENIED',[dc.reason]);
    if(!rid)return no('DENIED',['REQUEST_ID_BAD']);
    if(!J.ok)return no('DENIED',[J.code]);
    if(J.attempts.has(rid)||J.cards.has(rid))return no('DENIED',['REQUEST_ID_REUSED']);
    const act=o.actuators.get(op);if(!act)return no('DENIED',['ACTUATOR_NOT_REGISTERED']);
    // the delegation scope of the target declared from the args alone, before resolveTarget (no network for an out-of-scope ask)
    let early=null;try{early=targetOf(act.meta,r.args);}catch{early=null;}
    if(early){const sc=checkTargetScope(d,early);if(!sc.ok)return no('DENIED',[sc.reason]);}
    // rate limit before resolveTarget (fail closed; counted per agent + op_kind + declared target, or + 'args' without one)
    {const key=canon([agent,op,early?early.target_id:'\u0000args']);const t=now();const w=(prepareSeen.get(key)??[]).filter((x)=>t-x<prepareRate.window_ms);
     if(w.length>=prepareRate.max){prepareSeen.set(key,w);return no('DENIED',['PREPARE_RATE_LIMITED']);}
     w.push(t);prepareSeen.set(key,w);if(prepareSeen.size>4096)for(const k of prepareSeen.keys()){if(k!==key){prepareSeen.delete(k);break;}}}
    let rt;try{rt=act.resolveTarget({request_id:rid,op_kind:op,agent:r.agent,args:r.args},o.ctxFor(op));}catch{rt={ok:false,code:'RESOLVE_THREW'};}
    if(!rt||rt.ok!==true||!rt.plan||typeof rt.plan.target_id!=='string')return no('UNRESOLVED',['TARGET_UNRESOLVED'],{code:CODE(rt&&rt.code)});
    const plan=rt.plan;
    if(early&&(plan.target_id!==early.target_id||plan.target_kind!==early.target_kind))return no('DENIED',['TARGET_CHANGED']);
    if(!inNs(act.meta,plan.target_id))return no('DENIED',['TARGET_NAMESPACE_MISMATCH']);
    const tc=checkTarget(d,plan);if(!tc.ok)return no('DENIED',[tc.reason]);
    const digest=typeof plan.body_digest==='string'?plan.body_digest:sha256(canon(plan.body??null));
    if(J.rejected.has(K('adeny',[op,plan.target_id,typeof plan.deny_key==='string'?plan.deny_key:digest])))return no('DENIED',['DENY_NON_OVERRIDABLE','DENIED_CONTENT_RESUBMITTED']);
    const bind=declaredBind(plan);
    // the one exception to "hashes only": for payment.refund ONLY, the two values the owner must see and
    // sign, refund:{amount_minor,currency} (currency upper-cased), nothing else of the bind. A bind that is not a valid refund (or a
    // target that is not its payment intent) -> no card. actuate re-resolves and compares them with its own plan (IFC_PROOF_MISMATCH).
    let refund;
    if(op==='payment.refund'){const rf=refundOfBind(bind);if(!rf||plan.target_id!=='stripe:'+bind.payment_intent)return no('DENIED',['REFUND_BIND_BAD']);refund={amount_minor:rf.amount_minor,currency:rf.currency};}
    // logged: a HINT for the Guard that actuate from this caller, without an owner-signed statement, would take the logged git.push path
    // (Guard-host or logged-push caller, pre-approving delegation, the actuator's branch policy on this plan). actuate decides again.
    const loggedHint=!!peer&&Number.isInteger(peer.uid)&&(hostPeer||loggedUids.has(peer.uid))&&d.approval==='pre'&&!!loggedOf(act,op,plan);
    // content: the body the owner is shown and that checkGuardProof compares with the statement's preview.text (not the bind)
    return {verdict:'PREPARED',reason:'PREPARED',reasons:[],request_id:rid,op_kind:op,target_id:plan.target_id,body_sha256:digest,bind_sha256:bind?bindSha256(bind):null,content:typeof plan.body?.content==='string'?plan.body.content:null,statement:'guard-approval-v1',...(refund?{refund}:{}),...(loggedHint?{logged:true}:{})};
  }
  // ---- owner only (the Broker checks the peer uid before calling these) ----
  function pending(){
    const attempts=[...J.attempts].filter(([,a])=>(a.outcome==='PENDING'||a.outcome==='UNKNOWN')&&!a.resolved||(a.outcome==='DELIVERED'&&a.verify&&a.verify!=='MATCH'))
      .map(([id,a])=>({attempt_id:id,ref:a.ref,op_kind:a.op_kind,state:a.outcome==='DELIVERED'?'UNVERIFIED':a.outcome,verify:a.verify??null,why:a.why??null}));
    const cards=[...J.cards].filter(([,c])=>c.state==='pending').map(([id,c])=>{const {statement_bytes,...pv}=previews.get(id)??{};return {request_id:id,op_kind:c.op_kind,expired:now()>=c.deadline,...pv};});
    // approvals used by another request than the Guard's own (Guard evidence "not sent" vs Broker journal "sent")
    const warnings=[...J.conflicts.values()].map((w)=>({kind:'APPROVAL_USED_BY_OTHER_REQUEST',sent_attempt_id:w.attempt_id,sent_state:J.attempts.get(w.attempt_id)?.outcome??null,refused_request_id:w.request_id,at:w.at??null}));
    return {attempts,cards,warnings};
  }
  /** An owner card needs a SIGNATURE over the card's statement bytes (nonce, op, target, body hash, delegation, expiry), checked by the
   *  same verifier the Guard's card uses. No signature / a bad one burns the card (the agent must ask again with a new request_id). */
  async function approve({request_id,sig}){
    if(typeof o.verifier!=='function')throw fail('APPROVAL_VERIFIER_MISSING');
    const c=J.cards.get(request_id);if(!c||c.state!=='pending'||verifying.has(request_id))throw fail('CARD_NOT_PENDING');
    if(now()>=c.deadline)throw fail('APPROVAL_EXPIRED');
    const pv=previews.get(request_id);if(!pv||!pv.statement_bytes)throw fail('CARD_STATEMENT_LOST');   // after a restart: the agent asks again and the card is shown again
    verifying.add(request_id);
    try{
      let ok=false;try{ok=typeof sig==='string'&&await o.verifier(Buffer.from(pv.statement_bytes),sig,{namespace:nsForMode(o.approvalMode),principal:principalForMode(o.approvalMode,o.verifier)})===true;}catch{ok=false;}
      if(now()>=c.deadline)throw fail('APPROVAL_EXPIRED');
      if(!ok){write({type:'burn',request_id});previews.delete(request_id);return {approved:false,verdict:'DENIED',reasons:['BAD_SIGNATURE','REISSUE_REQUIRED']};}
      write({type:'approve',request_id});return {approved:true};
    }finally{verifying.delete(request_id);}
  }
  function reject({request_id}){const c=J.cards.get(request_id);if(!c||c.state!=='pending')throw fail('CARD_NOT_PENDING');
    write({type:'reject',request_id,deny_k:c.deny_k});previews.delete(request_id);return {rejected:true};}
  function resolve({attempt_id,resolution}){
    if(typeof attempt_id!=='string'||!ID_RE.test(attempt_id))throw fail('ATTEMPT_ID_BAD');
    if(resolution!=='delivered'&&resolution!=='not_delivered')throw fail('RESOLUTION_BAD');
    const a=J.attempts.get(attempt_id);if(!a||a.outcome!=='UNKNOWN'||a.resolved)throw fail('NOT_UNKNOWN');
    write({type:'resolve',attempt_id,resolution,by:'owner'});return {resolved:resolution};
  }
  async function verify({attempt_id}){
    const a=J.attempts.get(attempt_id);if(!a)throw fail('ATTEMPT_UNKNOWN');const act=o.actuators.get(a.op_kind);if(!act)throw fail('ACTUATOR_NOT_REGISTERED');
    if(a.outcome==='PENDING')throw fail('ATTEMPT_IN_FLIGHT');
    return {result:await verifyAttempt(attempt_id,a,act,{outcome:a.outcome,record_ref:a.record_ref??null}),resolved:J.attempts.get(attempt_id).resolved??null};
  }
  return {request,prepare,pending,approve,reject,resolve,verify,ok:()=>J.ok&&!hostFail,code:()=>hostFail??J.code};
}
