// the Broker refuses to start on a guard-broker.json key it does not know (fail closed), and on a Broker-level
// key placed inside actuators[kind] (where it used to be ignored). Only the key NAME is reported, never a value.
// NOT RUN when written (no test runs were allowed at the time); the first run is a later, separate step.
// Linux + cc. Nothing leaves this machine; no network; each case is a short-lived Broker process that must exit 2 before it binds.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,existsSync,rmSync,chmodSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
const ROOT=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const BROKER=join(ROOT,'tools/guard-broker.mjs');
const base=mkdtempSync(join(process.env.TMPDIR||tmpdir(),'bck-'));
test.after(()=>rmSync(base,{recursive:true,force:true}));
/** a minimal Broker directory (0700, 0600 config, 32-byte throwaway key, the two helpers); extra keys are merged into the config */
function kit(extra,{actuators}={}){
  const d=mkdtempSync(join(base,'k-'));chmodSync(d,0o700);
  writeFileSync(join(d,'evidence-hmac.key'),Buffer.alloc(32,7),{mode:0o600});
  const cfg={evidence_key_path:join(d,'evidence-hmac.key'),allowed_uids:[process.getuid()],...(actuators!==undefined?{actuators}:{}),...extra};
  writeFileSync(join(d,'guard-broker.json'),JSON.stringify(cfg),{mode:0o600});chmodSync(join(d,'guard-broker.json'),0o600);
  const so=join(d,'libset-nondumpable.so');assert.equal(spawnSync('cc',['-shared','-fPIC','-o',so,join(ROOT,'src/set-nondumpable.c')]).status,0,'cc so');
  const pc=join(d,'broker-peercred');assert.equal(spawnSync('cc',['-O2','-o',pc,join(ROOT,'src/broker-peercred.c')]).status,0,'cc pc');
  return {d,so,pc,sock:join(d,'b.sock'),ready:join(d,'b.ready')};
}
const start=(k)=>spawnSync(process.execPath,[BROKER,'--socket',k.sock,'--preload',k.so,'--peercred-helper',k.pc,'--ready-file',k.ready],{cwd:k.d,encoding:'utf8',timeout:20000});
const refused=(r,k,re)=>{assert.equal(r.status,2,r.stdout+r.stderr);assert.match(r.stderr,re);assert.ok(!existsSync(k.sock)&&!existsSync(k.ready),'refused before binding the socket / writing the ready file');};

test('Broker: a misspelt top-level key is refused at start (BROKER_CONFIG_UNKNOWN_KEY), naming only the key',()=>{
  const k=kit({evidence_key_pth:'/never/used'});const r=start(k);
  refused(r,k,/BROKER_CONFIG_UNKNOWN_KEY: evidence_key_pth \(not a guard-broker\.json key\)/);assert.ok(!/never\/used/.test(r.stderr),'the value is not echoed');
});
test('Broker: an unknown key whose name is not a plain identifier is reported as "?" (no echo of odd names)',()=>{
  const secretish='a b "c" SECRETISH-VALUE';const k=kit({[secretish]:1});const r=start(k);
  refused(r,k,/BROKER_CONFIG_UNKNOWN_KEY: \? /);assert.ok(!/SECRETISH/.test(r.stderr));
});
test('Broker: prepare_rate inside actuators[kind] is refused (BROKER_CONFIG_MISPLACED_KEY), it had no effect there',()=>{
  const k=kit({},{actuators:{'git.push':{prepare_rate:{window_ms:60000,max:10}}}});const r=start(k);
  refused(r,k,/BROKER_CONFIG_MISPLACED_KEY: prepare_rate is a Broker-level key; it has no effect inside actuators\[git\.push\]/);
});
test('Broker: guard_host_uids inside actuators[kind] is refused too (BROKER_CONFIG_MISPLACED_KEY)',()=>{
  const k=kit({},{actuators:{'discord.post':{guard_host_uids:[1]}}});refused(start(k),k,/BROKER_CONFIG_MISPLACED_KEY: guard_host_uids/);
  // no positive control here: a valid config starts a long-lived Broker. Valid configs (every known key) are exercised by the Broker suites.
});
