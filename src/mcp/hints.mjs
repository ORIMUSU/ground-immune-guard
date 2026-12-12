// IMMUNE Guard MCP shell — human hints for refusal codes: cause + next step. Codes only in, fixed text out (no path, key or value is ever echoed).
// The launcher's machine contract is unchanged (ONE code line on stderr, rc 2); bin/guard-mcp.mjs adds the hint lines only when stderr is a
// terminal or IMMUNE_MCP_HINTS=1, and `guard-mcp --explain <CODE>` prints the hint for any code.
const H=[
  [/^LAUNCH_USAGE$/,'the launcher takes exactly one argument: the absolute path of the config file.','guard-mcp /etc/immune-guard/guard-mcp.json'],
  [/^STARTUP_CONFIG_(NOT_OWNER|WRITABLE_BY_OTHERS|BAD_MODE|ANCESTOR_NOT_TRUSTED|SYMLINK)$/,'the config, a signer file or one of their parent directories is not root-owned and private (production trusts only root-owned files).','as root: chown root:root <file> && chmod 0600 <config> (0644 for signer files) and make every parent directory root-owned and not group/other-writable; for a local try-out use node examples/mcp-loopback-demo.mjs'],
  [/^STARTUP_CONFIG_(UNREADABLE|PATH_BAD|PATH_NOT_ABSOLUTE)$/,'a path in the config (or the config itself) is missing, unreadable or not absolute.','check every path in the config is absolute and exists (docs/MCP-QUICKSTART.md, section 6 "Config file"); the code names the kind of problem, never the path'],
  [/^STARTUP_CONFIG_(JSON|TOO_LARGE|UNKNOWN_KEY|MISSING_FIELD|BAD_TYPE|WRONG_TYPE|BAD_VALUE|STORE_COLLISION|CHANGED)$/,'the config file is not valid for this version (bad JSON, an unknown or missing key, a bad value, or two stores on one path).','compare it with section 6 "Config file" of docs/MCP-QUICKSTART.md and examples/guard-mcp.config.json.example (the code names the kind of problem, never the key or value); expose must list tools of the fixed table only'],
  [/^STARTUP_HOST_UIDS_|^STARTUP_SHELL_UID_IS_GUARD_HOST$|^STARTUP_UID_UNKNOWN$/,'guard_host_uids is wrong: the shell must not run as the uid that hosts the Guard / approver.','set guard_host_uids to the uid(s) of the owner/approver side and start the shell as the agent user'],
  [/^STARTUP_LOCK_HELD$/,'another MCP shell with this config is already running.','stop the other one; if it crashed, run mcp-shell-admin release-stale-lock <config>'],
  [/^STARTUP_LOCK_/,'the single-instance lock could not be created or read.','check lock_path is in an existing private directory of the shell user'],
  [/^HOST_WIRING_NOT_IMPLEMENTED$/,'the config has no guard_wiring, so there is no Guard to talk to.','add guard_wiring (s4_dir, s4_src_sha256, host_module) as in docs/MCP-QUICKSTART.md'],
  [/^WIRING_S4_PIN_MISMATCH$/,'the s4 source tree does not match guard_wiring.s4_src_sha256 (changed, or the pin is from another version).','recompute the pin (docs/MCP-QUICKSTART.md, "Pin the s4 tree") after checking the tree is the release you expect'],
  [/^WIRING_PATH_(UNTRUSTED|SYMLINK)$/,'the s4 checkout or the host module is not root-owned / is group-writable / has a symlink on its path.','as root: chown -R root:root <s4_dir> <host_module> && chmod -R go-w <s4_dir>; no symlinks on the path'],
  [/^WIRING_/,'guard_wiring is malformed, or the s4 checkout / host module could not be loaded.','check guard_wiring against docs/MCP-QUICKSTART.md; the host module must export createShellGuard'],
  [/^TOOL_TABLE_PIN_MISMATCH$|^TOOL_TABLE_PIN_REQUIRED$/,'tool_table_pin does not match the tool list for this expose set (or is missing).','run node tools/mcp-pin.mjs tool-list <your expose names, in the same order> from the checkout you run (docs/MCP-QUICKSTART.md, section 4) and put the printed value in tool_table_pin'],
  [/^STARTUP_(UNKNOWN_TOOL|DUPLICATE_TOOL|EXPOSE_BAD|NOT_EXTERNAL_SEND)$/,'expose names a tool that is not in the fixed table, twice, or one whose Guard tool is not a Broker-routed send.','use only git_push, mail_send, discord_post, http_request, file_delete, github_release, payment_refund, slack_post, resource_delete, authority_grant, each once (reads are not MCP tools)'],
  [/^STARTUP_GUARD_FAILED$/,'the host module did not return a usable Guard (or the Broker socket was not reachable).','check the Broker is running and its socket path in host_options; production needs a mode prod Guard'],
  [/^STARTUP_NODE_TOO_OLD$/,'this Node.js is older than 22.15 (the MCP shell and the Broker need process.execve).','install Node.js 22.15 or newer and point the MCP client\'s "command" at it'],
  [/^STARTUP_LAUNCH_INTERNAL$/,'the launcher hit an unexpected internal error before serving.','run it again from a terminal (IMMUNE_MCP_HINTS=1) and report the code with your Node version'],
  [/^ARGS_(UNKNOWN_FIELD|MISSING_FIELD|TYPE|NOT_OBJECT|NOT_PLAIN|FORBIDDEN_KEY|HIDDEN_KEYS|ACCESSOR|INVALID)$/,'the agent\'s tool arguments do not match the tool\'s input schema (an unknown, missing or wrongly typed field).','the agent must resend the call with exactly the fields listed by tools/list'],
  [/^ARGS_(TOO_BIG|TOO_SMALL|TOO_LARGE|TOO_LONG|TOO_SHORT|PATTERN|NUL|NOT_NFC|BAD_UNICODE)$/,'a tool argument is out of range, too long, or has characters or a format the schema does not allow.','the agent must resend the call with a value inside the limits shown by tools/list'],
  [/^READ_AUDIT_FAILED$/,'a read was allowed by policy but its evidence row could not be written, so it was denied.','check that the evidence store is writable and not full, then retry the read'],
  [/^ADMIN_USAGE$/,'mcp-shell-admin got no command, an unknown command or the wrong number of arguments.','run mcp-shell-admin --help (release-stale-lock <config>, store-usage <config>, owner-clear <config> <statement-file> <signature-file>; absolute paths)'],
  // M8_RECEIVER_* must come before the generic M8_ entry: they are approval-receiver codes, not block / nonce store codes
  [/^M8_RECEIVER_/,'the approval receiver refused to start (socket directory, socket path or journal) or refused an owner request (bad request, unknown, used or expired card, replayed signature, binding mismatch, journal not writable).','see docs/MCP-QUICKSTART.md, section 11 "Approval receiver for production": the socket directory must be yours, mode 0700, with no symlink on its path, and the journal path writable; a refused card cannot be approved again, the agent asks again'],
  [/^M8_|^STORE_FULL$|^REREQUEST_BLOCKED$/,'the durable block / nonce store refused (blocked re-request, full, or integrity problem).','see docs/MCP-QUICKSTART.md, section 8 "Errors and fixes": check mcp-shell-admin store-usage; the owner clears a block with mcp-shell-admin owner-clear'],
];
/** true when the code has its own entry (not the generic fallback). */
export function isKnownCode(code){return typeof code==='string'&&/^[A-Z][A-Z0-9_]{0,63}$/.test(code)&&H.some(([re])=>re.test(code));}
/** the known codes / code families, for display ("STARTUP_LOCK_*" for a prefix rule). */
export function knownCodeList(){
  const top=(src)=>{const out=[];let d=0,cur='';for(const c of src){if(c==='(')d++;if(c===')')d--;if(c==='|'&&d===0){out.push(cur);cur='';}else cur+=c;}out.push(cur);return out;};
  return H.flatMap(([re])=>top(re.source).map((x)=>x.replace(/^\^/,'').replace(/\$$/,'')).flatMap((x)=>{const m=/^(.*?)\((.*)\)$/.exec(x);return m?m[2].split('|').map((y)=>m[1]+y):[x];}).map((x)=>/_$/.test(x)?x+'*':x));}
export function hintFor(code){
  if(typeof code!=='string'||!/^[A-Z][A-Z0-9_]{0,63}$/.test(code))return null;
  for(const [re,cause,next] of H)if(re.test(code))return {cause,next};
  return {cause:'refused with '+code+'.',next:'look the code up in docs/MCP-QUICKSTART.md, section 8 "Errors and fixes"'};
}
