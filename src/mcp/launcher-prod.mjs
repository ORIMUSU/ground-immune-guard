// IMMUNE Guard MCP shell: / launcher PRODUCTION entry: NO options (a second argument is ignored). Real uid, rootUid 0, real clock, real /proc,
// real file calls, the production config loader and guard_host_uids check. There is no in-process Guard factory (createGuard: null). The real Guard is
// reached ONLY through the config's guard_wiring: root-owned s4 checkout pinned by s4_src_sha256, root-owned host module,
// production Guard only (mode 'prod', ownership not mocked). A config without guard_wiring still refuses with HOST_WIRING_NOT_IMPLEMENTED (rc 2, stdout
// empty) BEFORE the lock or a store is touched; a bad wiring refuses with its WIRING_* code at the same point.
// Tests reach the core (launcher-core.mjs) with their own env.
import {runShellProcess} from './launcher-core.mjs';
import {loadConfigForStartup} from './config.mjs';
import {hostUidsStartup} from './host-uids.mjs';
import {loadGuardWiring} from './guard-wiring.mjs';
export function productionLauncherEnv(){
  return Object.freeze({loadConfig:loadConfigForStartup,hostUids:hostUidsStartup,ownerUid:process.getuid(),now:Date.now,rootUid:0,createGuard:null,
    wireGuard:(w)=>loadGuardWiring(w,{rootUid:0,requireProdGuard:true}),
    warn:(line)=>process.stderr.write(line)});
}
export function runShell(argv){
  return runShellProcess(argv,productionLauncherEnv(),{input:process.stdin,output:process.stdout,signals:process,
    stderr:(line)=>process.stderr.write(line),
    exit:(rc)=>{process.exitCode=rc;try{process.stdin.destroy();}catch{}}});
}
