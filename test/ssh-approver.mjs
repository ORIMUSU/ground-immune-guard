// Test helper (S1/S2): a throwaway ed25519 test-approver key in the given test directory (removed with it), the matching
// allowed_signers / krl files, a real ssh-keygen signer, and the Broker 'approval' config block for createSshVerifier({mode:'test'}).
import {mkdtempSync,writeFileSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
export function sshApprover(base){
  const A=mkdtempSync(join(base,'approver-'));const key=join(A,'key');
  if(spawnSync('/usr/bin/ssh-keygen',['-q','-t','ed25519','-N','','-C','throwaway','-f',key]).status!==0)throw Error('ssh-keygen failed');
  const day=(n)=>new Date(Date.now()+n*86400000).toISOString().slice(0,10).replace(/-/g,'');
  writeFileSync(join(A,'allowed_signers'),`test-approver@orimusu namespaces="immune-guard-test-v1",valid-after="${day(-1)}",valid-before="${day(2)}" ${readFileSync(key+'.pub','utf8').split(' ').slice(0,2).join(' ')}\n`);
  if(spawnSync('/usr/bin/ssh-keygen',['-q','-k','-f',join(A,'krl')]).status!==0)throw Error('krl failed');
  const sign=(statement,ns='immune-guard-test-v1')=>{const r=spawnSync('/usr/bin/ssh-keygen',['-Y','sign','-f',key,'-n',ns,'-q'],{input:Buffer.from(statement)});if(r.status!==0)throw Error('sign failed');return r.stdout.toString();};
  return {A,key,sign,cfg:{mode:'test',allowed_signers:join(A,'allowed_signers'),krl:join(A,'krl'),sig_dir:A}};
}
