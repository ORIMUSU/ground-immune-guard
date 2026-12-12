// TEST-ONLY runner: bin/mcp-shell-admin's dispatch with the seam env (rootUid = the test uid stands in for root; the real ssh-keygen; real clock, real /proc).
// argv = the admin command line. Never imported by production code.
import {runAdmin} from '../../../src/mcp/admin.mjs';
import {runOwnerClear,readInputFile} from '../../../src/mcp/admin-clear.mjs';
import {releaseStaleLockCore} from '../../../src/mcp/lock-admin.mjs';
import {clearCore} from '../../../src/mcp/owner-clear.mjs';
import {seamEnv} from './u9-fx.mjs';
const {env}=seamEnv();const u=process.getuid();
const mono=()=>Number(process.hrtime.bigint()/1000000n);
const argv=process.argv.slice(2);
const r=argv[0]==='owner-clear'
  ?await runOwnerClear(argv,{load:env.loadConfig,readInput:readInputFile,clear:(c,i)=>clearCore(c,i,{ownerUid:u,now:Date.now,mono,rootUid:u,sigDir:c.nonce_store.dir})})
  :runAdmin(argv,{load:env.loadConfig,release:(c)=>releaseStaleLockCore(c,{ownerUid:u,now:Date.now}),usage:()=>({ok:false,rc:2,stderr:'ADMIN_INTERNAL\n'})});
if(r.stdout)process.stdout.write(r.stdout);if(r.stderr)process.stderr.write(r.stderr);
process.exitCode=r.rc;
