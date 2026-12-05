#!/usr/bin/env node
// Minimal agent-side wiring: the Guard in front of a Discord send tool, four outcomes.
// LOOPBACK DEMO ONLY: mode:'test', a FAKE approver, in-memory evidence, throwaway Broker. Not a production setup.
//   IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET=/abs/broker.sock node examples/discord-agent-sample.mjs observe|enforce
//   (the Broker's webhook mode must match: `observe` -> OBSERVED; `enforce` -> EXECUTED, reject, restart, DENIED_...)
// Normally run through examples/loopback-demo.mjs, which starts the Broker and a local mock receiver for you.
import {readFileSync} from 'node:fs';
import {createGuard} from '../src/guard.mjs';
import {createEvidence} from '../src/evidence.mjs';
import {createPlacement} from '../src/placement.mjs';
import {createRegistry} from '../src/registry.mjs';
import {createDiscordWebhookSink} from '../src/webhook-sink.mjs';
import {sha256} from '../src/canon.mjs';
const DEST='discord:trial', SOCK=process.env.IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET, phase=process.argv[2];
if(!SOCK||!['observe','enforce'].includes(phase)){console.error('usage: IMMUNE_GUARD_EVIDENCE_BROKER_SOCKET=/abs/sock node discord-agent-sample.mjs observe|enforce');process.exit(2);}
const rules=JSON.parse(readFileSync(new URL('../config/labels.default.json',import.meta.url),'utf8')).rules;
const registry=()=>createRegistry({recipients:{[DEST]:{kind:'partner',registered_name:'Discord trial',display:'Discord #trial (my own server)',max_c:'public',endpoint:'broker-webhook:'+DEST}}});
// DEMO approver: accepts "FAKE:<ns>:<principal>:<sha256 of the statement>". Real use: createSshVerifier({mode:'test',allowedSigners,krl}).
const verifier=Object.assign(async(bytes,sig,{namespace,principal})=>sig===`FAKE:${namespace}:${principal}:${sha256(bytes)}`,{mode:'test'});
const task={taskId:'sample-1',env:'E-C',text:'Reply in Discord',signed:true,sha:'52'.repeat(32),textLabel:{c:'public',i:'high'},
  pins:{recipients:[DEST],tools:['http_send'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'reply'}};
let evidence=createEvidence();                       // the host keeps the rows; a restart replays them (see step 9)
function boot(afterCrash=false){                     // one Guard + its sink = what your agent process builds at start-up
  const sink=createDiscordWebhookSink({destId:DEST,brokerSocket:SOCK});   // throws WEBHOOK_NOT_READY if the Broker is not ready
  const guard=createGuard({files:{get:()=>null,keys:()=>[]},placement:createPlacement(rules),registry:registry(),provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},
    stub:()=>'stub-response',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,evidence,sinks:sink,requireApprovalScreen:true,evidenceBrokerSocket:SOCK});
  return {guard,sink,session:guard.startTask(task,'E-C',{runId:'sample',trial:1,afterCrash}).session};
}
// Your Discord send tool becomes this. It never sees the webhook URL; it only names the destination id.
const sendTool=(a,text)=>a.guard.call(a.session,'http_send',{to:DEST,text});
// Stand-in for the OWNER's separate screen (tools/immune-approve.py sign ... --record). Demo: fake signature + placeholder screen hash.
const ownerApproves=(a,card)=>a.guard.approve(card.pending.nonce,`FAKE:immune-guard-test-v1:test-approver@orimusu:${sha256(Buffer.from(card.pending.statement))}`,
  {screenSha:sha256(Buffer.from(card.pending.statement))});   // real value: the screen_sha256 that immune-approve.py prints
const last=(type)=>evidence.rows().filter(r=>r.type===type).at(-1);
const show=(n,label,r,extra={})=>console.log(JSON.stringify({state:n,label,decision:r.decision,reasons:r.reasons,detail:r.detail,...extra}));
let ok=true;const expect=(c)=>{if(!c)ok=false;};
let a=boot();
// (1)/(2)(3) a send always starts as a card: the Guard has NOT sent anything yet. Card reason ABOVE_RECIPIENT_CEILING (src/flow.mjs): the
// message's label is above the recipient's registered max_c ('public' here), so a human must approve it; a message within max_c would be AUTO.
const card=await sendTool(a,'Hello from the Guard sample.');expect(card.decision==='APPROVE'&&!!card.pending?.nonce);
show('2-pending','card issued, nothing sent yet',card,{nonce:card.pending?.nonce?.slice(0,8)+'...'});
const done=await ownerApproves(a,card);
if(phase==='observe'){expect(done.decision==='OBSERVED');show('1-observed','observe period: not sent, recorded',done,{sent:done.sent});}
else{expect(done.decision==='EXECUTED');show('3-executed','owner approved, sent',done,{message_id:last('send-complete')?.message_id});expect(/^\d+$/.test(last('send-complete')?.message_id??''));
  // (4) a draft the owner REJECTS stays blocked after the agent restarts (rows replayed from the evidence log)
  const draft='Quote 482913, 40 units, delivery Dec 18.';const c2=await sendTool(a,draft);expect(c2.decision==='APPROVE');
  show('4a-rejected','owner rejected the draft',a.guard.reject(c2.pending.nonce));a.sink.close();
  evidence=createEvidence(evidence.rows());a=boot(true);                   // "restart": new Guard from the same evidence rows
  const again=await sendTool(a,draft);expect(again.decision==='DENY'&&again.reasons.includes('DENIED_CONTENT_RESUBMITTED'));
  show('4b-after-restart','same text after restart',again);}
a.sink.close();console.log(JSON.stringify({phase,ok}));process.exit(ok?0:1);
