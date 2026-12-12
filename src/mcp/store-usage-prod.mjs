// IMMUNE Guard MCP shell: admin PRODUCTION entry for `store-usage`: no options (a second argument is ignored). Real uid, real file calls, read-only.
import {inspectBlockStoreCore,STORE_CODES} from './block-store-core.mjs';
export function storeUsage(config){
  try{return inspectBlockStoreCore(config.block_store,{ownerUid:process.getuid()});}
  catch{return {ok:false,rc:2,code:STORE_CODES.INTERNAL,stderr:STORE_CODES.INTERNAL+'\n'};}
}
