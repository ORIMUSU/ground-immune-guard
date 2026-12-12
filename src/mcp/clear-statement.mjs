// IMMUNE Guard MCP shell: owner clear statement. Trusted side; never reachable from an MCP tool.
// The statement is a FIXED 7-line ASCII text (not JSON), LF only, one LF after the last line, at most 512 bytes:
//   IMMUNE-CLEAR-v1
//   type=clear-rerequest-block
//   principal=<the verifier's principal>
//   target=<key 64 hex>:<block_sha256 64 hex>
//   issued_at=<YYYY-MM-DDTHH:MM:SSZ>
//   expires_at=<YYYY-MM-DDTHH:MM:SSZ>
//   nonce=<64 hex>
// It is signed in the namespace NS_CLEAR = immune-guard-mcp-clear-v1 (the same value as the Guard's NS.CLEAR; mcp-shell does not import the Guard body).
// Parsing is exact: no trim, no case folding, no Unicode normalisation; the fields are re-built with the SAME builder and must equal the input bytes.
export const NS_CLEAR='immune-guard-mcp-clear-v1';
export const CLEAR_MAGIC='IMMUNE-CLEAR-v1';
export const CLEAR_TYPE='clear-rerequest-block';
export const CLEAR_FIELDS=Object.freeze(['type','principal','target','issued_at','expires_at','nonce']);
export const MAX_STATEMENT_BYTES=512;
export const FUTURE_SKEW_MS=60*1000;          // 01:14: issued_at may be at most 60 s in the future (decided)
export const MAX_TTL_MS=600*1000;             // 10 minutes
export const ROLLBACK_MS=60*1000;             // now < high-water - 60 s, or an in-process wall/mono drift over 60 s
export const CLEAR_CODES=Object.freeze({LATCHED:'CLEAR_LATCHED',BAD:'CLEAR_STATEMENT_BAD',TYPE:'CLEAR_TYPE_MISMATCH',PRINCIPAL:'CLEAR_PRINCIPAL_MISMATCH',
  NO_SUCH_BLOCK:'CLEAR_NO_SUCH_BLOCK',TARGET:'CLEAR_TARGET_MISMATCH',TIME_FORMAT:'CLEAR_TIME_FORMAT',FUTURE:'CLEAR_ISSUED_IN_FUTURE',EXPIRED:'CLEAR_EXPIRED',
  TOO_LONG:'CLEAR_TOO_LONG',ROLLBACK:'CLEAR_CLOCK_ROLLBACK',NONCE_REUSED:'CLEAR_NONCE_REUSED',NONCE_FULL:'CLEAR_NONCE_STORE_FULL',VERIFY:'CLEAR_VERIFY_FAILED',
  NONCE_FSYNC:'CLEAR_NONCE_FSYNC_FAILED',STORE_WRITE:'CLEAR_STORE_WRITE_FAILED',WITHOUT_NONCE:'STARTUP_CLEAR_WITHOUT_NONCE',INTERNAL:'CLEAR_INTERNAL'});
const HEX64=/^[0-9a-f]{64}$/,TARGET_RE=/^[0-9a-f]{64}:[0-9a-f]{64}$/;
const TIME_RE=/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
/** the ONE builder: fields {type,principal,target,issued_at,expires_at,nonce} (strings) -> Buffer */
export function buildClearStatement(f){
  return Buffer.from([CLEAR_MAGIC,...CLEAR_FIELDS.map((k)=>k+'='+f[k])].join('\n')+'\n','latin1');
}
/** exact parse: {ok:true,fields} | {ok:false} (the caller answers CLEAR_STATEMENT_BAD) */
export function parseClearStatement(bytes){
  if(!Buffer.isBuffer(bytes))return {ok:false};                                                          // ST_BUFFER
  if(bytes.length<1||bytes.length>MAX_STATEMENT_BYTES)return {ok:false};                                 // ST_LENGTH
  for(const c of bytes)if(c!==0x0a&&(c<0x20||c>0x7e))return {ok:false};                                 // ST_ASCII (printable ASCII and LF only: no CR, no TAB, no NUL, no 8-bit)
  if(bytes[bytes.length-1]!==0x0a)return {ok:false};                                                     // ST_FINAL_LF
  const lines=bytes.toString('latin1').split('\n');lines.pop();
  if(lines.length!==1+CLEAR_FIELDS.length)return {ok:false};                                             // ST_LINES (exactly 7)
  if(lines[0]!==CLEAR_MAGIC)return {ok:false};                                                           // ST_MAGIC
  const f={};
  for(let i=0;i<CLEAR_FIELDS.length;i++){const k=CLEAR_FIELDS[i],l=lines[i+1];
    if(!l.startsWith(k+'='))return {ok:false};                                                           // ST_FIELD_NAME (fixed name, fixed order: unknown / duplicate / reordered / missing fail here)
    f[k]=l.slice(k.length+1);
    if(f[k].length===0)return {ok:false};                                                                // ST_FIELD_EMPTY
  }
  if(!TARGET_RE.test(f.target))return {ok:false};                                                        // ST_TARGET_SHAPE
  if(!HEX64.test(f.nonce))return {ok:false};                                                             // ST_NONCE_SHAPE
  if(!buildClearStatement(f).equals(bytes))return {ok:false};                                            // ST_REBUILD (the same builder must give the same bytes)
  return {ok:true,fields:Object.freeze(f)};
}
/** RFC3339 UTC to the second with Z only; the value must survive Date.UTC and back. ms or null. */
export function parseClearTime(s){
  if(typeof s!=='string'||!TIME_RE.test(s))return null;                                                  // TIME_RE
  const n=s.match(/^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)Z$/).slice(1).map(Number);
  const t=Date.UTC(n[0],n[1]-1,n[2],n[3],n[4],n[5]);
  if(!Number.isFinite(t)||new Date(t).toISOString().replace('.000Z','Z')!==s)return null;               // TIME_ROUNDTRIP (Feb 30, :60, hour 24, year < 100 fail)
  return t;
}
/** Rules (no clock rollback here; the clearer checks that first): null when acceptable, else a CLEAR code */
export function checkClearTimes(f,now){
  const issued=parseClearTime(f.issued_at),expires=parseClearTime(f.expires_at);
  if(issued===null||expires===null)return CLEAR_CODES.TIME_FORMAT;                                       // T_FORMAT
  if(issued>now+FUTURE_SKEW_MS)return CLEAR_CODES.FUTURE;                                                // T_FUTURE (now + 60 s is allowed, now + 61 s is not)
  if(expires<=issued)return CLEAR_CODES.EXPIRED;                                                         // T_ORDER
  if(expires-issued>MAX_TTL_MS)return CLEAR_CODES.TOO_LONG;                                              // T_TTL
  if(now>=expires)return CLEAR_CODES.EXPIRED;                                                            // T_EXPIRED (exactly at expires_at is refused)
  return null;
}
