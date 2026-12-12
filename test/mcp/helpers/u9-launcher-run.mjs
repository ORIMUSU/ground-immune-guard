// TEST-ONLY runner: the launcher core over the REAL process stdio, with the seam env (rootUid = the test uid) and a fake Guard factory.
// argv[2] = config path. env MCP_U9_GUARD = 'none' (no factory: the production state) | 'card' (fake Guard). Never imported by production code.
import {runShellProcess} from '../../../src/mcp/launcher-core.mjs';
import {seamEnv,fakeGuardFactory} from './u9-fx.mjs';
const mode=process.env.MCP_U9_GUARD??'none';
const fg=mode==='none'?null:fakeGuardFactory({mode});
const {env}=seamEnv({createGuard:fg?fg.factory:null,warn:(l)=>process.stderr.write(l)});
await runShellProcess(process.argv.slice(2),env,{input:process.stdin,output:process.stdout,signals:process,stderr:(l)=>process.stderr.write(l),
  exit:(rc)=>{process.exitCode=rc;try{process.stdin.destroy();}catch{}}});
