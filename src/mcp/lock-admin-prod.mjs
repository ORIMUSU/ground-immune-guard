// IMMUNE Guard MCP shell: admin PRODUCTION entry: no options (a second argument is ignored). Real uid, real clock, real /proc, real file calls.
// Tests reach the core (lock-admin.mjs) with their own env.
import {releaseStaleLockCore,ADMIN_CODES} from './lock-admin.mjs';
export function releaseStaleLock(config){
  try{return releaseStaleLockCore(config,{ownerUid:process.getuid(),now:Date.now});}
  catch{return {ok:false,rc:2,code:ADMIN_CODES.INTERNAL,stderr:ADMIN_CODES.INTERNAL+'\n'};}
}
