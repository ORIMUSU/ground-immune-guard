#!/usr/bin/env node
// Compute the two pins a guard-mcp config needs, with a readable error instead of a stack trace.
//   node tools/mcp-pin.mjs tool-list <tool> [<tool> ...]          -> tool_table_pin for exactly this expose list (same order)
//   node tools/mcp-pin.mjs s4-tree <abs dir> [--owner-uid <uid>]   -> guard_wiring.s4_src_sha256 for the src/ tree under <abs dir>
// s4-tree checks ownership like the launcher does: by default every file must be owned by root (uid 0) and no directory on the way may be
// writable by group or others. To preview the value for your own checkout without root, pass --owner-uid with your uid; the production
// launcher will only accept the pin computed against the root-owned install.
import {computeListSha256,KNOWN_GATED_TOOLS} from '../src/mcp/tool-table.mjs';
import {s4SrcPin} from '../src/mcp/guard-wiring.mjs';
const [cmd,...rest]=process.argv.slice(2);
const die=(code,cause,next)=>{process.stderr.write(`${code}\ncause: ${cause}\nnext step: ${next}\n`);process.exit(2);};
const USAGE='usage: node tools/mcp-pin.mjs tool-list <tool> [<tool> ...]\n       node tools/mcp-pin.mjs s4-tree <abs dir> [--owner-uid <uid>]\n';
if(cmd==='tool-list'){
  if(!rest.length)die('PIN_USAGE','no tool names given.',`pass the same names, in the same order, as the config's "expose" list (gated tools: ${KNOWN_GATED_TOOLS.join(', ')})`);
  let pin;try{pin=computeListSha256(rest);}catch(e){die(String(e?.code||e?.message||'PIN_FAILED').slice(0,64),'the expose list is not valid (unknown or duplicated tool name).',`use only these names, each once: ${KNOWN_GATED_TOOLS.join(', ')}`);}
  process.stdout.write(pin+'\n');process.exit(0);
}
if(cmd==='s4-tree'){
  const dir=rest[0];let uid=0;const i=rest.indexOf('--owner-uid');
  if(i>=0){uid=Number(rest[i+1]);if(!Number.isInteger(uid)||uid<0)die('PIN_USAGE','--owner-uid needs a numeric uid.','for example: --owner-uid "$(id -u)"');}
  if(!dir||!dir.startsWith('/')||(rest.length!==1&&rest.length!==3))die('PIN_USAGE','s4-tree needs one absolute directory (the checkout that contains src/).','node tools/mcp-pin.mjs s4-tree /opt/immune-guard');
  try{process.stdout.write(s4SrcPin(dir,{rootUid:uid})+'\n');process.exit(0);}
  catch(e){const code=/^[A-Z][A-Z0-9_]{0,63}$/.test(String(e?.code))?e.code:'PIN_FAILED';
    if(code==='WIRING_PATH_UNTRUSTED'||code==='WIRING_PATH_SYMLINK')die(code,`a file under ${dir}/src, or a directory on the way to it, is not owned by uid ${uid}, is a symlink, or is writable by group/others.`,uid===0?'for production, install the tree root-owned (not group/other writable) and run this against it; to preview the value for your own checkout, add --owner-uid "$(id -u)"':'check ownership and modes (chmod go-w) of the tree and its parent directories');
    die(code,`the tree under ${dir} could not be pinned.`,'check that the directory exists, contains src/, and is readable; see docs/MCP-QUICKSTART.md, section 5');}
}
process.stderr.write(USAGE);process.exit(cmd==='--help'||cmd==='-h'?0:2);
