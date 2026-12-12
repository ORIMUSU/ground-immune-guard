// the ONLY place the environment of a git child is made, for BOTH modes (file and https).
// An allowlist, built from constants: nothing is copied from process.env (no GIT_*, SSH_*, GIT_CONFIG_*, proxy, SSL_*, XDG_*, LD_* ...
// of the Broker). The Guard decides every value. HOME and XDG_CONFIG_HOME point at a path that does not exist, and
// GIT_CONFIG_GLOBAL=/dev/null + GIT_CONFIG_NOSYSTEM=1, so no user / system config is read. A per-call `extra` may only carry the
// keys in EXTRA_OK (the protocol of that call and the per-attempt index file / commit dates); any other key is a programming error.
const BASE=Object.freeze({PATH:'/usr/bin:/bin',HOME:'/nonexistent',XDG_CONFIG_HOME:'/nonexistent',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',
  GIT_TERMINAL_PROMPT:'0',GIT_ALLOW_PROTOCOL:'file',LC_ALL:'C',
  GIT_AUTHOR_NAME:'Broker',GIT_AUTHOR_EMAIL:'broker@orimusu.invalid',GIT_COMMITTER_NAME:'Broker',GIT_COMMITTER_EMAIL:'broker@orimusu.invalid'});
export const EXTRA_OK=Object.freeze(['GIT_ALLOW_PROTOCOL','GIT_INDEX_FILE','GIT_AUTHOR_DATE','GIT_COMMITTER_DATE']);
export const ALLOWED_KEYS=Object.freeze([...new Set([...Object.keys(BASE),...EXTRA_OK])].sort());
export function gitEnv(extra){const e={...BASE};
  for(const [k,v] of Object.entries(extra??{})){if(!EXTRA_OK.includes(k)||typeof v!=='string'||v.includes('\0'))throw Error('GIT_ENV_KEY_NOT_ALLOWED');e[k]=v;}
  return e;}
