// IMMUNE Guard MCP shell: production entry: takes the single-instance lock, then opens the block store. NO options: the owner uid is
// process.getuid(), the clock is Date.now, the file calls are the real ones. Tests reach the cores (instance-lock.mjs, block-store-core.mjs) with their own env.
// Never throws: {ok:true,store} | {ok:false,rc:2,code,stderr:'<CODE>\n'}; the launcher prints that one line to stderr, nothing to stdout, and exits 2.
// store.close() closes the file and removes OUR lock file (only if it is still the file we created).
// Start-up warning: when the events left for normal events (usable - events, usable = cap - reserve) fall BELOW 20 % of usable, ONE warning line goes to stderr at
// start-up: 'STARTUP_STORE_EVENTS_LOW events=<n> usable=<u> remaining=<r>\n'. Counts only: no body text, no paths. Exactly 20 % is not below, so no line.
import {acquireInstanceLock} from './instance-lock.mjs';
import {openBlockStoreCore} from './block-store-core.mjs';
/** the warning line, or null when there is nothing to warn about */
export function startupUsageWarning(usage){
  const remaining=usage.usable-usage.events;
  if(!(remaining*5<usage.usable))return null;
  return 'STARTUP_STORE_EVENTS_LOW events='+usage.events+' usable='+usage.usable+' remaining='+remaining+'\n';
}
export function openBlockStore(config){
  try{
    const env={ownerUid:process.getuid(),now:Date.now};
    const lock=acquireInstanceLock(config.lock_path,env);
    if(!lock.ok)return {ok:false,rc:2,code:lock.code,stderr:lock.code+'\n'};
    const r=openBlockStoreCore(config.block_store,{...env,lock});
    if(!r.ok){lock.release();return r;}
    const line=startupUsageWarning(r.store.usage());
    if(line!==null)process.stderr.write(line);
    return r;
  }catch{return {ok:false,rc:2,code:'STARTUP_STORE_INTERNAL',stderr:'STARTUP_STORE_INTERNAL\n'};}
}
