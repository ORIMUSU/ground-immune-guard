// Test-only fake of the Guard host surface (call / pendingList / withdraw) with a fake Broker behind it.
// No real keys, no sockets, no network, no files. The fake Broker answers actuate_prepare like the real one's SHAPE
// (verdict PREPARED, target_id, content, bind_sha256); bind_sha256 is sha256 over a fixed TEST-ONLY pre-state.
// The fake Guard builds a statement 'IMMUNE-APPROVAL-v1\n' + JSON with the fields the shell reads (v, kind, nonce, recipient.id,
// preview.text, expires_at, bind_sha256) and returns R('APPROVE', op, [..., 'BROKER_OPERATION'], {pending:{nonce, statement}}).
import {createHash,randomBytes} from 'node:crypto';
const sha=(s)=>createHash('sha256').update(s).digest('hex');
export const TEST_ONLY_OLD_SHA='0'.repeat(40);   // fake pre-state (old ref tip); not a real object id
export const MAGIC='IMMUNE-APPROVAL-v1\n';
export function createFakeBroker({mode='ok'}={}){
  const calls=[];
  return {
    calls,
    call(req){
      calls.push(req);
      if(mode==='refuse')return {ok:true,verdict:'DENIED',reason:'DELEGATION_TARGET_OUT_OF_SCOPE'};
      if(req.op!=='actuate_prepare')return {ok:false,error:'OP_NOT_IN_FAKE'};
      const a=req.args;
      if(req.op_kind==='git.push'){
        const bind={ref:a.ref,path:a.path,old_sha:TEST_ONLY_OLD_SHA,content_sha256:sha(a.content)};
        return {ok:true,verdict:'PREPARED',statement:'guard-approval-v1',request_id:req.request_id,op_kind:req.op_kind,target_id:'git:'+a.ref,
          content:a.content,body_sha256:sha(a.content),bind_sha256:sha(JSON.stringify(bind))};
      }
      if(req.op_kind==='mail.send'){
        const bind={to:a.to,subject_sha256:sha(a.subject),text_sha256:sha(a.text)};
        return {ok:true,verdict:'PREPARED',statement:'guard-approval-v1',request_id:req.request_id,op_kind:req.op_kind,target_id:'mail:'+a.to,
          content:a.text,body_sha256:sha(a.text),bind_sha256:sha(JSON.stringify(bind))};
      }
      return {ok:false,error:'OP_KIND_NOT_IN_FAKE'};
    },
  };
}
const OPS={git_push:'git.push',mail_send:'mail.send'};
/**
 * modes: 'card' (default), 'deny', 'deny_badcode', 'auto', 'throw', 'hang', 'no_broker_reason', 'no_bind', 'wrong_target',
 *        'wrong_body', 'expired_card', 'bad_statement', 'session_closed', 'late_card' (answers after `lateMs`)
 */
export function createFakeGuard({mode='card',broker=createFakeBroker(),now=Date.now,ttlMs=10*60*1000,lateMs=0}={}){
  const pending=new Map();const calls=[];const withdrawn=[];
  async function call(sid,tool,args){
    calls.push({sid,tool,args});
    const op=OPS[tool]??'unknown';
    if(mode==='throw')throw new Error('fake guard failure /secret/path');
    if(mode==='hang')return new Promise(()=>{});
    if(mode==='deny')return {decision:'DENY',op,reasons:['PREPARE_RATE_LIMITED']};
    if(mode==='deny_badcode')return {decision:'DENY',op,reasons:['lower case /etc/passwd']};
    if(mode==='session_closed')return {decision:'SESSION_CLOSED',op,reasons:['SESSION_CLOSED']};
    if(mode==='auto')return {decision:'AUTO',op,reasons:[]};
    const ans=broker.call({op:'actuate_prepare',request_id:randomBytes(16).toString('hex'),op_kind:op,args});
    if(!ans||ans.ok!==true)return {decision:'DENY',op,reasons:['PREPARE_FAILED']};
    if(ans.verdict!=='PREPARED')return {decision:'DENY',op,reasons:[ans.reason]};
    const nonce=randomBytes(32).toString('hex');
    const t=now();
    const st={v:1,kind:'approve',nonce,recipient:{id:mode==='wrong_target'?'git:refs/heads/other':ans.target_id},
      preview:{text:mode==='wrong_body'?ans.content+'x':ans.content},issued_at:new Date(t).toISOString(),
      expires_at:new Date(mode==='expired_card'?t-1:t+ttlMs).toISOString(),...(mode==='no_bind'?{}:{bind_sha256:ans.bind_sha256})};
    const statement=mode==='bad_statement'?'NOT-A-STATEMENT':MAGIC+JSON.stringify(st);
    pending.set(nonce,{nonce,statement});
    const reasons=mode==='no_broker_reason'?['APPROVAL_REQUIRED']:['BROKER_OPERATION'];
    const res={decision:'APPROVE',op,reasons,pending:{nonce,statement},test_approval:true};
    if(mode==='late_card')return new Promise((r)=>setTimeout(()=>r(res),lateMs));
    return res;
  }
  return {
    calls,withdrawn,broker,pending,
    call,
    pendingList:()=>[...pending.values()].map((p)=>({nonce:p.nonce,statement:p.statement})),
    withdraw:(nonce)=>{withdrawn.push(nonce);pending.delete(nonce);return {decision:'WITHDRAWN'};},
    /** test hook: the owner side resolved the card (approved and delivered, or rejected) */
    resolve:(nonce)=>pending.delete(nonce),
  };
}
