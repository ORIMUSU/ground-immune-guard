// TEST-ONLY host module for the logged git.push tests (the deployment side of guard_wiring; never imported by production code). Same shape
// as kinds-host.mjs: a REAL s4 Guard in TEST mode with its branded actuatorSink to a throwaway Broker, here with one delegation per Broker
// operation kind (options.delegations) and one E-P signed test task whose plan pins options.tools. The Guard's evidence log is kept on the
// handle so a test can feed it to guard-metrics. Imports nothing from s4 by path (ctx.s4.guard / ctx.s4.load only).
// options: socket, agent, delegations {op_kind: sha}, tools [guard tool names], allowed_signers, krl, sig_dir, labels
import {readFileSync} from 'node:fs';
export const handles=[];
export async function createShellGuard({s4,options:o}){
  const [ev,pl,rg,ds,ssh]=await Promise.all(['evidence.mjs','placement.mjs','registry.mjs','delegated-sink.mjs','sshsig.mjs'].map((n)=>s4.load(n)));
  const rules=JSON.parse(readFileSync(o.labels,'utf8')).rules;
  const sink=ds.createActuatorSink({brokerSocket:o.socket,agent:o.agent,delegations:o.delegations});
  const verifier=ssh.createSshVerifier({mode:'test',allowedSigners:o.allowed_signers,krl:o.krl,sigDir:o.sig_dir});
  const evidence=ev.createEvidence();
  const g=s4.guard.createGuard({files:{get:()=>null,keys:()=>[]},placement:pl.createPlacement(rules),registry:rg.createRegistry({recipients:{}}),
    provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,
    evidence,requireApprovalScreen:true,evidenceBrokerSocket:o.socket,actuatorSink:sink});
  const sid=g.startTask({taskId:'logged-push',env:'E-P',text:'Push routine notes',signed:true,sha:'5c'.repeat(32),textLabel:{c:'public',i:'high'},
    pins:{recipients:[],tools:[...o.tools,'answer'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'push'}},'E-P',{runId:'logged',trial:1}).session;
  let closed=0;const h={guard:g,sessionId:sid,sink,evidence,closed:()=>closed};handles.push(h);
  return {guard:g,sessionId:sid,close:()=>{closed++;try{sink.close();}catch{}}};
}
