// IMMUNE Guard MCP shell: owner-clear admin PRODUCTION entry: NO options (a second argument is ignored). Real uid, rootUid 0 (the signer files must be
// root-owned), the real ssh-keygen, real clock and monotonic clock, real /proc. The signature scratch directory is the nonce store's directory (owner-owned
// 0700, checked by the config loader); the verifier makes and removes one private sub-directory there per verify. Tests reach clearCore with their own env.
import {clearCore} from './owner-clear.mjs';
import {CLEAR_CODES} from './clear-statement.mjs';
const mono=()=>Number(process.hrtime.bigint()/1000000n);
export async function ownerClear(config,input){
  try{return await clearCore(config,input,{ownerUid:process.getuid(),now:Date.now,mono,rootUid:0,sigDir:config.nonce_store.dir});}
  catch{return {ok:false,rc:2,code:CLEAR_CODES.INTERNAL,stderr:CLEAR_CODES.INTERNAL+'\n'};}
}
