// U3b test fixtures: a fake /proc (stat text with field 22, boot_id). Fake data only; no real process is inspected or touched.
export const BOOT='11111111-2222-3333-4444-555555555555',BOOT2='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
/** a /proc/<pid>/stat text: field 22 (start time) is `start`; the comm field (2) is arbitrary text */
export const statText=(pid,start,comm='mcp-shell')=>pid+' ('+comm+') S 1 '+Array.from({length:17},()=>'0').join(' ')+' '+start+' 12345 678 18446744073709551615 1 1 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0';
export const enoent=()=>Object.assign(new Error('ENOENT'),{code:'ENOENT'});
/** `alive` = {pid: startTimeString}; the calling process's own pid is always alive (an admin that takes its own lock needs it) unless ownErr */
export const fakeProc=({alive={},boot=BOOT,statErr=null,bootErr=false,ownErr=false,garbageFor=null}={})=>({
  readStat:(pid)=>{if(statErr)throw statErr;if(pid===process.pid){if(ownErr)throw new Error('own');return statText(pid,'999999');}if(pid===garbageFor)return 'garbage';if(!(pid in alive))throw enoent();return statText(pid,alive[pid]);},
  readBootId:()=>{if(bootErr)throw new Error('x');return boot;}});
