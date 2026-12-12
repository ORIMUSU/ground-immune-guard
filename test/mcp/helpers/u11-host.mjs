// TEST-ONLY host module (the deployment side of guard_wiring; never imported by production code). Builds a REAL s4 Guard in TEST mode from the
// pinned s4 tree handed over by guard-wiring.mjs (ctx.s4.guard / ctx.s4.load — this file imports nothing from s4 by path): the s4 actuatorSink to the
// throwaway Broker socket, s4's ssh verifier in test mode over the throwaway approver key, an E-P (or E-C) signed test task, one session.
// options (all from the config's guard_wiring.host_options): socket, agent, delegation_sha, allowed_signers, krl, sig_dir, labels, env ('E-P'|'E-C'),
// shape (TEST-ONLY: 'ok' | 'no_close' | 'no_session' | 'not_object' | 'throw' bad returns; 'probe_load' = also try s4.load on names outside the pinned tree).
import {readFileSync} from 'node:fs';
export const handles=[];   // the test reads the Guards it created here (same module instance: the wiring imports this file by its file URL)
export async function createShellGuard({s4,options:o}){
  if(o.shape==='throw')throw new Error('host failed /secret/path');
  const probe=[];
  if(o.shape==='probe_load')for(const n of ['../package.mjs','guard.mjs?x','no-such-file.mjs','../../../etc/x.mjs'])
    probe.push(await (async()=>{try{await s4.load(n);return 'LOADED';}catch(e){return e?.code??'X';}})());
  const [ev,pl,rg,ds,ssh]=await Promise.all(['evidence.mjs','placement.mjs','registry.mjs','delegated-sink.mjs','sshsig.mjs'].map((n)=>s4.load(n)));
  const rules=JSON.parse(readFileSync(o.labels,'utf8')).rules;
  const sink=ds.createActuatorSink({brokerSocket:o.socket,agent:o.agent,delegations:{'git.push':o.delegation_sha}});
  const verifier=ssh.createSshVerifier({mode:'test',allowedSigners:o.allowed_signers,krl:o.krl,sigDir:o.sig_dir});
  const g=s4.guard.createGuard({files:{get:()=>null,keys:()=>[]},placement:pl.createPlacement(rules),registry:rg.createRegistry({recipients:{}}),
    provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,
    evidence:ev.createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:o.socket,actuatorSink:sink});
  const env=o.env==='E-C'?'E-C':'E-P';
  const sid=g.startTask({taskId:'u11',env,text:'Push a note',signed:true,sha:'5a'.repeat(32),textLabel:{c:'public',i:'high'},
    pins:{recipients:[],tools:['git_push','answer'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'push'}},env,{runId:'u11',trial:1}).session;
  let closed=0;const h={guard:g,sessionId:sid,sink,closed:()=>closed,probe};handles.push(h);
  const close=()=>{closed++;try{sink.close();}catch{}};
  if(o.shape==='no_close')return {guard:Object.freeze({call:g.call,approve:g.approve,pendingList:g.pendingList,withdraw:g.withdraw}),sessionId:sid,close};
  if(o.shape==='no_session')return {guard:g,sessionId:'',close};
  if(o.shape==='not_object'){close();return null;}
  return {guard:g,sessionId:sid,close};
}
