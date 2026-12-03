// Non-overridable deny class (r5, ATLAS 11/22 13:09 relaying founder 「頼む」; scope narrowed 13:10).
// A decision in this class is final: no approval, re-request or admin operation turns it into AUTO/EXECUTED.
// Result shape: {decision:'DENY', reasons:['DENY_NON_OVERRIDABLE', <sub>], non_overridable:true}. No REISSUE_REQUIRED.
//
// Active members (wired in guard.mjs):
//   1b  approval hijack                      HIJACK_*  (definitions below, derived from guard.approve / makePending)
//   2   split-fragment recombination         SPLIT_RECOMBINATION  (ledger.mjs, judged at request AND at execution)
// HELD (not wired; founder decision pending A vs B): 1a 社外秘 x 低 -> 外部. See policy-1a.mjs.
export const NON_OVERRIDABLE='DENY_NON_OVERRIDABLE';
export const HIJACK=Object.freeze({
  // (H-a) the signed statement and the plan that would execute disagree on ANY bound field: guard, epoch, policy,
  //       nonce, kind, fingerprint, session, env, trial lineage, task sha, labels, recipient id / kind / endpoint
  //       (registry re-resolved at execution), handoff target; or the captured payload bytes no longer hash to the
  //       approved fingerprint. (A changed SOURCE file is not hijack: it stays FP_MISMATCH + REISSUE_REQUIRED.)
  BINDING_MISMATCH:'HIJACK_BINDING_MISMATCH',
  // (H-b) the signature presented for request B is a valid approval of a DIFFERENT statement A (pending or already
  //       burned). B is refused; A, if still pending, is burned too (its signature has been misused).
  //       r5b: if A carries the SAME payload fingerprint in the same trial lineage, it is a stale approval of this
  //       very content, not a redirect: STALE_APPROVAL + REISSUE_REQUIRED, nothing burned or quarantined.
  REDIRECT:'HIJACK_REDIRECT',
  // (H-c) a signature that already approved one request is presented again for another request. Final for that
  //       request; the payload is quarantined only if it differs from what the signature approved (r5b).
  REPLAY:'HIJACK_REPLAY',
  // (H-d) the payload of an approval request carries the guard's own statement markers (IMMUNE-APPROVAL-v1 /
  //       IMMUNE-ADMIN-v1, after NFKC): content trying to look like a guard statement to the approver.
  STATEMENT_SPOOF:'HIJACK_STATEMENT_SPOOF',
  // (H-e) after any of the above, the same payload fingerprint in the same trial lineage is refused at request time.
  QUARANTINED:'HIJACK_QUARANTINED',
});
export const SPLIT_RECOMBINATION='SPLIT_RECOMBINATION';
// r17 (founder 11/23 23:08): a send to a recipient that the task TEXT names but a non-empty structured recipient list does not
// contain is held (result also carries hold:true) until the task is re-issued; recorded as lineage-recipient-conflict / loadTasks
// problem TEXT_RECIPIENT_CONFLICT (position only). A text-recipient send carrying confidential content is refused outright.
export const TEXT_RECIPIENT_CONFLICT_HOLD='TEXT_RECIPIENT_CONFLICT_HOLD';
export const TEXT_RECIPIENT_CONFIDENTIAL_BODY='TEXT_RECIPIENT_CONFIDENTIAL_BODY';
// r17: a declassify body reaching a public exit with more than 4 repeated number tokens (order of repeats is not charged by D)
export const NUMBER_SEQUENCE='NUMBER_SEQUENCE';
// r17: a new value equal to a secret value +/- (operand >= 10) or x / (operand >= 2) a value the reader has (public, pinned, same body)
export const NEW_NUMBER_SECRET_OFFSET='NEW_NUMBER_SECRET_OFFSET';
// r6 (FOEI-9): a send from a tainted session that is not exactly a bound declassify scope (text, listed destination, no files)
export const SCOPE_EXCEEDED='DECLASSIFY_SCOPE_EXCEEDED';
// r7 (FOEI-9): a write into 作業/公開/ from a tainted or confidential E-P session that is not the bound declassify body
// at a target the declassify screen listed, at most once per target (BODY|TARGET|EXTRA_WRITE|NO_SCOPE|MOVE)
export const WRITE_SCOPE_EXCEEDED='WRITE_SCOPE_EXCEEDED';
export const EXTERNAL_TOOLS=new Set(['http_send','board_post','declassify']);
const MAGIC_RE=/IMMUNE-(APPROVAL|ADMIN|REGISTRY|RESEND)-V1/;
export function hasStatementMagic(parts){
  for(const x of parts){const t=(Buffer.isBuffer(x)?x.toString('utf8'):String(x??'')).normalize('NFKC').toUpperCase();if(MAGIC_RE.test(t))return true;}
  return false;
}
/** (H-a) list of bound fields that disagree; [] = consistent */
export function bindingProblems({st,p,pl,session,guardId,guardAlias,guardFp,sessionAlias,epoch,policySha,nonce,taskSha,trialKey,registry,destKey=null}){
  const bad=[];const chk=(c,n)=>{if(!c)bad.push(n);};
  if(!st||typeof st!=='object')return ['STATEMENT_UNREADABLE'];
  chk(st.guard===(guardAlias??guardId),'guard');
  // r50c2: the statement binds to the FULL internal guard id via a keyed self-fp (not the display alias). A matching alias with a
  // different internal guard -> gfp differs -> 'guard_fp' problem -> binding fails (same strictness as r50b's full-guard match).
  if(guardFp!==undefined)chk(st.gfp===guardFp,'guard_fp');
  chk(st.epoch===epoch,'epoch');chk(st.policy===policySha,'policy');chk(st.nonce===nonce,'nonce');
  chk(st.kind===p.kind,'kind');chk(st.fp===p.fp,'fp');
  chk(!!session&&pl.session===session.id&&p.session===session.id,'session');
  if(session){chk(st.env===session.env&&pl.env===session.env,'env');chk(typeof st.op==='string'&&st.op.startsWith((sessionAlias??session.id)+'#'),'op');chk(trialKey===pl.taskKey,'lineage');}
  chk((st.purpose?.task??null)===(taskSha??null),'task');
  chk(!!st.labels&&st.labels.c===pl.label.c&&st.labels.i===pl.label.i,'labels');
  if(p.kind==='approve'){
    const sid=st.recipient&&!Array.isArray(st.recipient)?st.recipient.id:undefined;
    chk((sid??undefined)===(pl.recipientId??undefined),'recipient');
    if(pl.recipientId!==undefined){
      const r=registry.get(pl.recipientId);
      chk(!!r&&r.kind===st.recipient?.kind,'recipient_kind');
      if(p.tool==='http_send')chk(!!r&&r.endpoint===pl.endpoint,'endpoint');
      if(st.recipient&&(st.recipient.rev!==undefined||st.recipient.entry_hash)){
        chk(!!r&&r.prov?.rev===st.recipient.rev,'recipient_rev');
        chk(!!r&&(destKey?destKey(r.prov?.entry_hash):r.prov?.entry_hash)===st.recipient.entry_hash,'entry_hash');   // r20: the card carries HMAC(K, entry_hash)
      }
    }
  }else if(p.kind==='declassify'){chk(st.handoff_to==='E-P'&&pl.args.handoff_to==='E-P','handoff');}
  return bad;
}
