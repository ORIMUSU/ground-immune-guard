// TEST-ONLY seams for the config loader. No production file imports this module. They reach config-core.mjs directly and override
// the env (ownerUid, fileOwnerUid, ancestorUids, afterLstat, rootUid); the production entry points (config.mjs) cannot be given any of them.
import {loadConfigCore,startupCore,productionEnv} from '../../../src/mcp/config-core.mjs';
export const loadConfigWithSeams=(path,seams)=>loadConfigCore(path,{...productionEnv(),...seams});
export const startupWithSeams=(path,envLike)=>startupCore(path,envLike);   // envLike may be any object (e.g. one whose getter throws)
