// IMMUNE Guard MCP shell: admin command dispatch: `mcp-shell-admin release-stale-lock <config-path>`. Trusted side; NOT an MCP tool, no stdio protocol.
// runAdmin never throws and never reads env/options from the caller beyond the injected deps (the bin passes the real ones). Success: one line on stdout, rc 0.
// Failure: one code line on stderr, nothing on stdout, rc 2. Unknown or missing arguments are refused (ADMIN_USAGE).
// deps: {load(configPath) -> {ok:true,config}|{ok:false,rc,stderr}, release(config) -> releaseStaleLockCore result, usage(config) -> inspectBlockStoreCore result}.
// `mcp-shell-admin store-usage <config-path>` only prints the current event count and the cap: 'STORE_USAGE events=<n> cap=<c>'. It writes nothing.
export function runAdmin(argv,deps){
  const fail=(code)=>({rc:2,stdout:'',stderr:code+'\n'});
  try{
    if(!Array.isArray(argv)||argv.length!==2||(argv[0]!=='release-stale-lock'&&argv[0]!=='store-usage')||typeof argv[1]!=='string'||argv[1].length===0)return fail('ADMIN_USAGE');
    const c=deps.load(argv[1]);
    if(!c||c.ok!==true)return {rc:2,stdout:'',stderr:typeof c?.stderr==='string'&&/^[A-Z0-9_]+\n$/.test(c.stderr)?c.stderr:'ADMIN_INTERNAL\n'};
    if(argv[0]==='store-usage'){
      const u=deps.usage(c.config);
      if(!u||u.ok!==true)return {rc:2,stdout:'',stderr:typeof u?.stderr==='string'&&/^[A-Z0-9_]+\n$/.test(u.stderr)?u.stderr:'ADMIN_INTERNAL\n'};
      if(!Number.isInteger(u.usage?.events)||!Number.isInteger(u.usage?.cap))return fail('ADMIN_INTERNAL');
      return {rc:0,stdout:'STORE_USAGE events='+u.usage.events+' cap='+u.usage.cap+'\n',stderr:''};
    }
    const r=deps.release(c.config);
    if(!r||r.ok!==true)return {rc:2,stdout:'',stderr:typeof r?.stderr==='string'&&/^[A-Z0-9_]+\n$/.test(r.stderr)?r.stderr:'ADMIN_INTERNAL\n'};
    return {rc:0,stdout:'LOCK_RELEASED '+r.reason+'\n',stderr:''};
  }catch{return fail('ADMIN_INTERNAL');}
}
