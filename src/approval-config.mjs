// the ONE place that turns an `approval` configuration object into the prod/test approval verifier. The Broker (tools/guard-broker.mjs, config.approval)
// and the receiving-side record check (tools/verify-actuate-record.mjs, stdin approval) both call it, so they read the same keys with the same checks and
// can never disagree on which principal an approval must come from.
//   without approval.deployment_profile : exactly the createSshVerifier call both tools made before (FOUNDER in prod)
//   with    approval.deployment_profile : ONE absolute path to the signer profile file (the same file mcp-shell's owner_clear.profile points to); the
//                                         verifier's principal is the profile's owner principal. founder_pin must NOT be set with it.
// Every refusal throws {code}; the callers turn it into rc 2. There is no fallback: a profile that is set but unusable never yields a FOUNDER verifier.
import {isAbsolute,normalize} from 'node:path';
import {createSshVerifier} from './sshsig.mjs';
const err=(code)=>Object.assign(new Error(code),{code});
/** absolute, normalised (no '..', no '.', no '//', no trailing '/'), no NUL, not absurdly long: the Broker's own path rule */
export function profilePathOk(p){
  return typeof p==='string'&&p!==''&&p.length<=4096&&!p.includes('\0')&&isAbsolute(p)&&normalize(p)===p&&!p.endsWith('/')&&!p.split('/').includes('..');
}
/** a: the approval object ({mode,allowed_signers,krl,test_signers?,founder_pin?,deployment_profile?,sig_dir?}); sigDir: the scratch dir (or undefined) */
export function buildApprovalVerifier(a,sigDir){
  if(!('deployment_profile' in a))
    return createSshVerifier({mode:a.mode,allowedSigners:a.allowed_signers,krl:a.krl,testSigners:a.test_signers,founderPin:a.founder_pin,sigDir});
  if('founder_pin' in a)throw err('PROFILE_AMBIGUOUS');
  if(!profilePathOk(a.deployment_profile))throw err('PROFILE_PATH_BAD');
  // no founderPin key at all (createSshVerifier refuses the key's presence); the file, its parent, symlink / root-owner / g-o-writable, shape and
  // key checks are createSshVerifier's own (src/sshsig.mjs createProfileVerifier); any failure throws
  return createSshVerifier({mode:a.mode,allowedSigners:a.allowed_signers,krl:a.krl,testSigners:a.test_signers,deploymentProfile:a.deployment_profile,sigDir});
}
