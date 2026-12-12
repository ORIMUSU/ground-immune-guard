// THE one decision "is this tool an external send to a partner?". Before, the literal 'http_send' was written into
// guard.mjs / nonoverridable.mjs / policy-1a.mjs (sets and comparisons); a new external-send tool name missing from one of them would
// have made that check silently false (fail-open). Now: a tool is an external send iff it is in TOOLS (hand-written table + actuator
// meta, src/tools.mjs) with exit EXIT-SEND-PARTNER. An unknown name is NOT an external send here, and the Guard refuses unknown tools
// before any of these checks (UNKNOWN_TOOL). With today's TOOLS this is exactly {http_send} (test/external-send.test.mjs).
import {TOOLS} from './tools.mjs';
export const isExternalSend=(tool)=>typeof tool==='string'&&Object.hasOwn(TOOLS,tool)&&TOOLS[tool].exit==='EXIT-SEND-PARTNER';
/** the external-send tool names, in TOOLS order (for the sets that list them next to other tools) */
export const EXTERNAL_SEND_TOOLS=Object.freeze(Object.keys(TOOLS).filter(isExternalSend));
