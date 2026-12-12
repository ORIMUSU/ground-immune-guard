// Test helper: the launcher's config + guard_host_uids steps in order. argv[2] = config path. Only the code line goes to stderr.
// The config step goes through the TEST-ONLY seam (rootUid = the real test uid stands in for root).
import {startupWithSeams} from './config-seams.mjs';
import {hostUidsStartup} from '../../../src/mcp/host-uids.mjs';
const u=process.getuid();
const c=startupWithSeams(process.argv[2],{ownerUid:u,fileOwnerUid:u,ancestorUids:[u,0],afterLstat:null,rootUid:u});
if(!c.ok){process.stderr.write(c.stderr);process.exitCode=c.rc;}
else{const h=hostUidsStartup(c.config);if(!h.ok){process.stderr.write(h.stderr);process.exitCode=h.rc;}}
