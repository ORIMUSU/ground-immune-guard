// Conformance fixture for discord.post (test side only). The conformance suite (test/conformance/) finds it by op_kind and
// needs nothing else from the operation: a counterparty to talk to, valid request args, and how to count what the counterparty holds.
// Counterparty = the loopback Discord mock (tools/discord-mock-receiver.mjs). Behaviour tokens the suite uses:
//   'ok' | 'error_created' (the record is made, the answer is an error: result unknown) | 'error_not_created'
//   | 'hang_created' (the record is made, no answer ever: the Broker is SIGKILLed mid-send)
// tamper(record_ref): change what the counterparty holds for that record (verify must then say MISMATCH).
import {mkdtempSync,writeFileSync,chmodSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {startMock,brokerDir} from '../rig.mjs';
import {parseWebhookConfig,createWebhookService} from '../../src/webhook-broker.mjs';
const SCRIPT={ok:'ok',error_created:{status:500,created:true},error_not_created:{status:500,created:false},hang_created:{hang:true,created:true}};
export const fact={name:'chars',limit:500};
export const DEST='discord:trial';
export const target={kind:'discord_dest',id:DEST};
export const args=(text)=>({dest_id:DEST,content:text});
export const argsOtherTarget=(text)=>({dest_id:'discord:other',content:text});
/** in-process counterparty + ctx for the actuator (the Broker builds the same webhook service from its config) */
export async function counterparty(base,behaviours=['ok']){
  const m=await startMock(base,behaviours.map((b)=>SCRIPT[b]));
  const d=mkdtempSync(join(base,'fx-'));chmodSync(d,0o700);const canary=`canary-${randomBytes(12).toString('hex')}`;
  writeFileSync(join(d,'webhook-url'),`http://127.0.0.1:${m.port}/api/webhooks/1234567890123456789/${canary}\n`,{mode:0o600});
  const cfg=parseWebhookConfig({dest_id:DEST,url_path:join(d,'webhook-url'),mode:'enforce',trial_expires_at:new Date(Date.now()+86400000).toISOString(),test_loopback_only:true,max_tries:1,request_timeout_ms:2000});
  const ctxFor=(hmac,dir)=>({webhook:createWebhookService(cfg,{hmac,journalFile:join(dir,'webhook-journal.jsonl')})});
  const tamper=async(ref)=>{const r=await fetch(`http://127.0.0.1:${m.port}/api/webhooks/1234567890123456789/${canary}/messages/${ref}`,{method:'PATCH',headers:{'content-type':'application/json'},body:JSON.stringify({content:'tampered at the counterparty'})});return r.status===200;};
  return {ctxFor,records:()=>m.lines().filter((x)=>x.created).length,canary,stop:m.stop,tamper};
}
/** a Broker state dir for this operation (guard-broker.json without the actuator keys; the suite adds them) */
export async function brokerCounterparty(base,behaviours=['ok']){
  const m=await startMock(base,behaviours.map((b)=>SCRIPT[b]));const d=brokerDir(base,{port:m.port});
  const canary=readFileSync(join(d,'webhook-url'),'utf8').trim().split('/').pop();
  return {dir:d,records:()=>m.lines().filter((x)=>x.created).length,canary,stop:m.stop};
}
