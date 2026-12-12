// test-only self-check probe for canary-exits. Reproduces the Broker's EXACT launch: it re-execs
// itself in place with process.execve and LD_PRELOAD=<libset-nondumpable.so> (the same call
// tools/guard-broker.mjs makes), so the process becomes non-dumpable just like the real Broker.
// Only AFTER it is non-dumpable does it read the throwaway canary from a file (so the secret never
// sits in a still-dumpable process's argv/env), then it spawns a child with node:child_process (the
// product's spawn path) carrying the canary in the child's argv AND in its env. This proves the
// ptrace tracer observes a non-dumpable Broker's child argv/env at the exec boundary.
// Generic: the child is /bin/echo; the canary is a throwaway read from argv[3]'s path.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
const so=process.argv[2], canaryPath=process.argv[3];
const GUARD='IMMUNE_GUARD_PROBE_NODUMP_REEXEC';
if(process.env[GUARD]!=='1'){
  if(typeof process.execve!=='function'){process.stderr.write('PROBE_NO_EXECVE\n');process.exit(3);}
  process.execve(process.execPath,[process.execPath,process.argv[1],so,canaryPath],
    {...process.env,LD_PRELOAD:so,[GUARD]:'1'});
}
// non-dumpable now, exactly like the re-exec'd Broker: read the secret and put it in a child's argv+env
const canary=readFileSync(canaryPath,'utf8').trim();
spawnSync('/bin/echo',['child-argv',canary],{env:{...process.env,CHILD_ENV_CANARY:canary},stdio:'ignore'});
