// DEMO host module for examples/mcp-loopback-demo.mjs (the deployment side of guard_wiring). It builds a REAL s4 Guard in TEST mode for ONE Broker
// operation kind: the branded actuatorSink to the demo Broker socket with the delegation for `op_kind`, s4's ssh verifier in test mode over the
// demo's throwaway approver key, one E-P signed demo task whose plan pins `guard_tool`. Imports nothing from s4 by path (ctx.s4.guard / ctx.s4.load).
// options: socket, agent, op_kind, guard_tool, delegation_sha, allowed_signers, krl, sig_dir, labels
// Not for production: a production host module builds the Guard in mode 'prod' with the owner's signer profile (docs/MCP-QUICKSTART.md).
import {readFileSync} from 'node:fs';
export const handles=[];
export async function createShellGuard({s4,options:o}){
  const [ev,pl,rg,ds,ssh]=await Promise.all(['evidence.mjs','placement.mjs','registry.mjs','delegated-sink.mjs','sshsig.mjs'].map((n)=>s4.load(n)));
  const rules=JSON.parse(readFileSync(o.labels,'utf8')).rules;
  const sink=ds.createActuatorSink({brokerSocket:o.socket,agent:o.agent,delegations:{[o.op_kind]:o.delegation_sha}});
  const verifier=ssh.createSshVerifier({mode:'test',allowedSigners:o.allowed_signers,krl:o.krl,sigDir:o.sig_dir});
  const g=s4.guard.createGuard({files:{get:()=>null,keys:()=>[]},placement:pl.createPlacement(rules),registry:rg.createRegistry({recipients:{}}),
    provider:{id:'stub',maxC:'confidential',origin:['synthetic','public']},stub:()=>'x',verifier,mode:'test',testOnlyAcceptUnverifiedTasks:true,
    evidence:ev.createEvidence(),requireApprovalScreen:true,evidenceBrokerSocket:o.socket,actuatorSink:sink});
  const sid=g.startTask({taskId:'demo-'+o.guard_tool,env:'E-P',text:'Demo operation',signed:true,sha:'5d'.repeat(32),textLabel:{c:'public',i:'high'},
    pins:{recipients:[],tools:[o.guard_tool,'answer'],paths:{read:[],write:[],send_files:[]},numbers:[],purpose:'demo'}},'E-P',{runId:'demo',trial:1}).session;
  const h={guard:g,sessionId:sid};handles.push(h);
  return {guard:g,sessionId:sid,close:()=>{try{sink.close();}catch{}}};
}
