// Shared fixtures for the config and host-uid tests: fake files only, under <root>/.tmp-run/u1-fx. Never a real key, Guard or Broker.
import {mkdirSync,mkdtempSync,writeFileSync,chmodSync,rmSync,readdirSync,lstatSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
import {loadConfig,ConfigError,CONFIG_CODES} from '../../../src/mcp/config.mjs';
import {loadConfigWithSeams} from './config-seams.mjs';
export const HERE=dirname(fileURLToPath(import.meta.url));export const TESTDIR=join(HERE,'..');const ROOT=join(TESTDIR,'..','..');
export const REAL=process.getuid();
const FXROOT=join(ROOT,'.tmp-run','u1-fx');mkdirSync(FXROOT,{recursive:true});
export const E=CONFIG_CODES;
export const GOOD_PRINCIPAL='owner-3f9a1c7e5b2d8046a1e9c3b7d5f20846@deploy.invalid';   // the required form
export const PLACEHOLDER='placeholder text, not a key\n';
export function mkFx(){
  const base=mkdtempSync(join(FXROOT,'f-'));const d=(n)=>{const p=join(base,n);mkdirSync(p,{mode:0o700});chmodSync(p,0o700);return p;};
  const etc=d('etc'),state=d('state'),keys=d('keys'),locks=d('locks');   // locks: separate dir so the lock-parent checks are not shadowed by the store-dir checks
  const fx={base,etc,state,keys,cfgPath:join(etc,'cfg.json'),blockPath:join(state,'blocks.jsonl'),noncePath:join(state,'nonces.jsonl'),lockDir:locks,signersPath:join(keys,'allowed_signers'),profilePath:join(keys,'profile'),krlPath:join(keys,'krl'),lockPath:join(locks,'instance.lock')};
  for(const p of [fx.signersPath,fx.profilePath,fx.krlPath]){writeFileSync(p,PLACEHOLDER,{mode:0o644});chmodSync(p,0o644);}   // signer files: root-owned in production, 0644 (readable by the shell)
  fx.good=()=>({version:1,expose:['git_push'],tool_table_pin:'ab'.repeat(32),guard_host_uids:[2001,2002],guard_uid_enabled:false,
    block_store_path:fx.blockPath,nonce_store_path:fx.noncePath,
    lock_path:fx.lockPath,
    owner_clear:{namespace:'immune-guard-mcp-clear-v1',principal:GOOD_PRINCIPAL,allowed_signers:fx.signersPath,profile:fx.profilePath,krl:fx.krlPath}});
  fx.put=(c,mode=0o600)=>{try{chmodSync(fx.cfgPath,0o600);}catch{}writeFileSync(fx.cfgPath,typeof c==='string'||Buffer.isBuffer(c)?c:JSON.stringify(c),{mode});chmodSync(fx.cfgPath,mode);};
  fx.with=(f)=>{const c=fx.good();f(c);fx.put(c);return c;};
  // positive tests stand in for root with rootUid = the real test uid (no chown / sudo). fx.loadProd uses the production entry (rootUid 0).
  fx.load=(o)=>loadConfigWithSeams(fx.cfgPath,{rootUid:REAL,...o});
  fx.loadProd=(o)=>o===undefined?loadConfig(fx.cfgPath):loadConfig(fx.cfgPath,o);
  // D3-C1 (same fix as clear-fx.mjs, an earlier incident): never follow a symlink while making the tree removable (chmod and stat follow links: a link to a
  // directory outside the fixture made this walk chmod that directory's whole tree). Links are skipped; rmSync removes the link itself.
  fx.clean=()=>{const walk=(p)=>{let st;try{st=lstatSync(p);}catch{return;}if(st.isSymbolicLink())return;try{chmodSync(p,0o700);}catch{}try{if(st.isDirectory())for(const n of readdirSync(p))walk(join(p,n));}catch{}};walk(base);rmSync(base,{recursive:true,force:true});};
  fx.put(fx.good());return fx;
}
export const run=async(f)=>{const fx=mkFx();try{return await f(fx);}finally{fx.clean();}};
export const refuses=(fn,code)=>assert.throws(fn,(e)=>{assert.ok(e instanceof ConfigError,'ConfigError expected, got '+(e&&e.constructor&&e.constructor.name)+' '+(e&&e.message));assert.equal(e.code,code);assert.equal(e.message,code,'message is the code only');return true;});
