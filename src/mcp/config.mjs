// IMMUNE Guard MCP shell: launcher config: PRODUCTION entry points. They take NO options (a second argument is ignored),
// so nothing a caller passes can change the owner uid, the trusted-ancestor list or the checks. The checks live in config-core.mjs.
import {loadConfigCore,startupCore,productionEnv,ConfigError,CONFIG_CODES,CONFIG_MAX_BYTES} from './config-core.mjs';
export {ConfigError,CONFIG_CODES,CONFIG_MAX_BYTES};
/** Load and fully check the config. Throws ConfigError. */
export function loadConfig(configPath){return loadConfigCore(configPath,productionEnv());}
/** For the launcher: never throws. Failure -> {ok:false, rc:2, code, stderr:'<CODE>\n'}; nothing is ever written to stdout. */
export function loadConfigForStartup(configPath){return startupCore(configPath);}
