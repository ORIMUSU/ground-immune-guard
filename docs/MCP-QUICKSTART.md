# MCP quickstart: Guard-gated tools for MCP clients (Linux, release candidate)

`bin/guard-mcp.mjs` is a stdio MCP server (JSON-RPC 2.0, MCP protocol `2025-11-25`) that offers an AI agent a **fixed, pinned table of tools**. Every tool that acts on the outside world goes through the Guard in `src/` and the Broker in `tools/guard-broker.mjs`: the agent gets a card back, and nothing happens until the owner approves and signs that exact card; a gated tool is never decided `AUTO` in the MCP shell, except an opt-in `git_push` to a logged branch that the Broker runs and journals without a card (section 9). Guard-side reads (`read_file`, `read_web`, `read_mail`, `read_task`) are not MCP tools: they are decided automatically on the host side and each one is written to the tamper-evident evidence chain (section 2).

Needs: Linux, **Node.js 22.15 or newer** (the Broker needs `process.execve`), `git`, a C compiler (`cc`) and `/usr/bin/ssh-keygen`. No dependencies, no build step, no network.

## 1. One-command demo (no sudo, no account, no network)

```bash
node examples/mcp-loopback-demo.mjs        # or: npm run demo:mcp
```

What it does, in well under 10 seconds: builds throwaway keys and a local Broker, starts the MCP shell, and plays an MCP client:

1. `initialize`, then `tools/list` (and checks the list against the pinned SHA-256),
2. calls `file_delete` on a demo file and gets back a **pending** card (one-line summary printed),
3. signs that card as the owner, so the Broker moves the file to `.trash/` once (`executed`),
4. `guard_status` confirms `executed`,
5. sends a card with a tampered statement and shows that it is refused and the second file is untouched,
6. shuts everything down. It leaves no files and no processes behind and prints `PASS`.

The demo works in `<repo>/.tmp-run/mcp-demo-XXXX`. If that path is too long for a Unix socket, it falls back to `$XDG_RUNTIME_DIR` (never a shared temp directory) or `~/.cache`. It removes its working directory at the end, and also `.tmp-run/` when the demo created it and it is empty.

**Demo-only parts.** The demo uses `examples/mcp-demo-shell.mjs`, which runs the same launcher code as `bin/guard-mcp.mjs` but (a) accepts files owned by your own user instead of root and (b) takes the owner's approval over a private pipe from the demo script. It refuses to start unless `IMMUNE_MCP_DEMO=1`. Do not use it for real work.

## 2. Tool table

**MCP tools.** `tools/list` can offer only these: the ten gated tools (`KNOWN_GATED_TOOLS` in `src/mcp/tool-table.mjs`) plus the read-only `guard_status`. `expose` in the config (section 6) picks from them.

| Tool | What the agent asks for | Path | Bound in the signed card |
|---|---|---|---|
| `git_push` | push a ref | owner card, then Broker (opt-in exception: a logged branch may run without a card, section 9) | ref, content hash |
| `mail_send` | send one email | owner card, then Broker | the target and content the Broker reports for the card |
| `discord_post` | post one message to a configured Discord destination | owner card, then Broker `discord.post` (never a generic HTTP send) | destination, message preview hash |
| `http_request` | one HTTP request to a named endpoint | owner card, then Broker | endpoint, request body hash |
| `file_delete` | delete one file | owner card, then Broker moves it to `.trash/` | path |
| `github_release` | publish a release | owner card, then Broker | repo, tag, notes hash |
| `payment_refund` | refund a payment | owner card, then Broker | payment id, **amount and currency** |
| `slack_post` | post one message to a configured Slack channel | owner card, then Broker `slack.post` | channel, message hash |
| `resource_delete` | delete one configured database, bucket or branch (`db:` / `bucket:` / `branch:`) | owner card, then Broker `resource.delete` | resource, **scope and count estimate** |
| `authority_grant` | issue an API key or add IAM / OAuth scopes (`apikey:` / `oauth:` / `iam:`) for one principal | owner card, then Broker `authority.grant` | target, principal, **sorted scopes and TTL** |
| `guard_status` | ask what happened to a pending card | read-only | (no card) |

That is ten gated tools plus `guard_status`. Expose only the ones you need (`expose` in the config, section 6); each one also needs its Broker side configured (`examples/actuator-config/` has allowlist examples for the three newest, and a `git.push` example with the branch policy of section 9).

**Guard-side reads (not MCP tools).** `read_file`, `read_web`, `read_mail` and `read_task` are read operations of the Guard on the host side (Broker side), not entries of the MCP tool table: they never appear in `tools/list`, cannot be named in `expose` (`STARTUP_UNKNOWN_TOOL`) and need no card. Each one is decided automatically and writes one `read-audit` evidence row (target, labels, result); a read whose row cannot be written is denied (`READ_AUDIT_FAILED`).

| Guard-side read | What it reads | Path | Recorded |
|---|---|---|---|
| `read_file` | a local file | automatic decision | one `read-audit` evidence row |
| `read_web` | a web page | automatic decision | one `read-audit` evidence row |
| `read_mail` | a received mail | automatic decision | one `read-audit` evidence row |
| `read_task` | a signed task text | automatic decision | one `read-audit` evidence row |

**Why every gated tool needs a card.** Each Broker operation declares two properties: `reversible` (can the owner fully undo it before anyone else sees or uses it?) and `widens_authority` (does it give someone more access?). An operation that is not reversible, or that widens authority, is never decided below "owner approval", whatever the recipient's ceiling or a delegation says; a refusal still wins over an approval. Only `file.move` and `file.delete` (which moves the file to `.trash/`) are reversible; `authority.grant` is the one that widens authority. Even a reversible operation comes back as a card: the Broker target is judged as an outside partner with the lowest ceiling, so a ceiling can only add a reason such as `ABOVE_RECIPIENT_CEILING` to a card that is required anyway, or refuse. `AUTO` is limited to the Guard-side reads and to the opt-in `logged_refs` path of section 9.

**A card is for one operation only.** The signed card names the operation kind (`op_kind`), a target in that operation's namespace (`discord:`, `http:`, `slack:`, `db:` ...) and, where the operation has one, the hash of its bound values. The Broker refuses a card signed for one operation when it is presented for another, including when two destinations share a name.

**Secrets.** Webhook URLs, API tokens and any key that `authority_grant` produces stay in the Broker: they are never part of an MCP answer, a card or the Broker journal. `authority_grant` returns the grant id only; deliver an issued key to its user out of band.

**`count_estimate` is a signed estimate, not a limit.** `resource_delete` shows the owner the agent's `count_estimate` next to the scope, and both are part of what the owner signs; the Broker refuses an estimate above the resource's configured `max_count`. The deletion endpoint receives the estimate but does not have to enforce it: how many items actually go is decided by the backend and the `scope`. Review the scope, not only the number.

Arguments are checked strictly against each tool's JSON schema (unknown fields, wrong types, out-of-range integers are refused with an `ARGS_*` code). A card whose signed statement differs in any bound field from what the agent asked for is refused.

## 3. Connect an MCP client

The server speaks MCP over stdio. Every client needs the same three things: the Node binary (22.15 or newer), `bin/guard-mcp.mjs`, and the absolute path of your config file (section 6). Replace `/opt/immune-guard` and `/etc/immune-guard/guard-mcp.json` with your own paths; both must be absolute.

**Claude Desktop** (`claude_desktop_config.json`; on Linux usually `~/.config/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "immune-guard": {
      "command": "/usr/bin/node",
      "args": ["/opt/immune-guard/bin/guard-mcp.mjs", "/etc/immune-guard/guard-mcp.json"]
    }
  }
}
```

**Cursor** (`.cursor/mcp.json` in a project, or `~/.cursor/mcp.json` for all projects):

```json
{
  "mcpServers": {
    "immune-guard": {
      "type": "stdio",
      "command": "/usr/bin/node",
      "args": ["/opt/immune-guard/bin/guard-mcp.mjs", "/etc/immune-guard/guard-mcp.json"]
    }
  }
}
```

**Any other stdio MCP client**: configure this as the server command line:

```text
/usr/bin/node /opt/immune-guard/bin/guard-mcp.mjs /etc/immune-guard/guard-mcp.json
```

Before you point a client at it, check the command by hand: `node /opt/immune-guard/bin/guard-mcp.mjs --version` prints the version, and a refusal prints one code line (use `--explain <CODE>`, section 8).

## 4. Pin the tool list

The config carries `tool_table_pin`, the SHA-256 of the exact tool list the shell will offer (names and input schemas, canonical JSON). If the shell's table does not match, it refuses to start (`TOOL_TABLE_PIN_MISMATCH`). Compute it from the same checkout you will run, with the same names in the same order as the config's `expose` list:

```bash
node tools/mcp-pin.mjs tool-list git_push file_delete
```

## 5. Pin the s4 tree

`guard_wiring.s4_src_sha256` pins every file under the Guard's `src/` tree. In production that tree must be owned by root and not writable by group or others (and so must every directory above it); the shell checks this at start (`WIRING_S4_PIN_MISMATCH`, `WIRING_PATH_UNTRUSTED`). Compute the pin against the installed, root-owned copy:

```bash
node tools/mcp-pin.mjs s4-tree /opt/immune-guard
```

Without root (for example in your own clone) the same command stops with `WIRING_PATH_UNTRUSTED` and tells you why. To preview the value for a tree you own, pass your uid; the production launcher accepts only the pin of the root-owned install:

```bash
node tools/mcp-pin.mjs s4-tree "$PWD" --owner-uid "$(id -u)"
```

## 6. Config file

A complete example is in [`examples/guard-mcp.config.json.example`](../examples/guard-mcp.config.json.example); copy it to the path your MCP client passes (above: `/etc/immune-guard/guard-mcp.json`) and replace every placeholder:

```json
{
  "version": 1,
  "expose": ["git_push", "file_delete"],
  "tool_table_pin": "<output of: node tools/mcp-pin.mjs tool-list git_push file_delete>",
  "guard_host_uids": [],
  "guard_uid_enabled": false,
  "block_store_path": "/var/lib/immune-guard-mcp/block-store.jsonl",
  "nonce_store_path": "/var/lib/immune-guard-mcp/nonce-store.jsonl",
  "owner_clear": {
    "namespace": "immune-guard-mcp-clear-v1",
    "principal": "owner-<32 lowercase hex>@deploy.invalid",
    "allowed_signers": "/etc/immune-guard/allowed_signers",
    "profile": "/etc/immune-guard/signer-profile.json",
    "krl": "/etc/immune-guard/revoked.krl"
  },
  "lock_path": "/run/immune-guard-mcp/shell.lock",
  "guard_wiring": {
    "s4_dir": "/opt/immune-guard",
    "s4_src_sha256": "<output of: node tools/mcp-pin.mjs s4-tree /opt/immune-guard>",
    "host_module": "/opt/immune-guard-host/guard-host.mjs",
    "host_options": {}
  }
}
```

Unknown keys are refused; `version` must be `1`.

| Key | Meaning |
|---|---|
| `version` | `1` |
| `expose` | tool names to offer, from the table in section 2 (no duplicates) |
| `tool_table_pin` | section 4 |
| `guard_host_uids` | uids allowed to own the Guard host process (may be empty) |
| `guard_uid_enabled` | optional boolean; `true` needs a non-empty `guard_host_uids` |
| `block_store_path`, `nonce_store_path` | durable stores; their parent directory must exist with mode `0700` |
| `owner_clear` | `namespace` (exactly `immune-guard-mcp-clear-v1`), `principal` (`owner-<32 hex>@deploy.invalid`, the owner identity in your SSH signer profile), and absolute paths of the root-owned `allowed_signers`, `profile` and `krl` files (the same SSH signer files the Broker uses; see [DISCORD-QUICKSTART.md](DISCORD-QUICKSTART.md)) |
| `lock_path` | single-instance lock; its parent directory must exist |
| `approval_receiver` | optional: `socket_path` (required inside it) and `journal_path` (optional); section 11 |
| `guard_wiring` | `s4_dir` (the root-owned install), `s4_src_sha256` (section 5), `host_module` (an ES module you provide that exports `createShellGuard(ctx)`; [`examples/mcp-demo-host.mjs`](../examples/mcp-demo-host.mjs) shows the shape in test mode only), optional `host_options` (plain JSON, at most 16 KiB) |

`bin/mcp-shell-admin.mjs` has the manual admin commands: `release-stale-lock <config>`, `store-usage <config>`, and `owner-clear <config> <statement> <signature>` (the owner's signature is required).

## 7. From the demo to a two-user setup

What is in this release candidate, and what you still provide:

1. **Broker user.** Create a separate OS user for the Broker and follow [DISCORD-QUICKSTART.md](DISCORD-QUICKSTART.md) for the one-time setup (Broker config, SSH signer files, `allowed_signers` / profile / KRL). The same Broker serves the tools in section 2.
2. **Install root-owned.** Copy the repository to `/opt/immune-guard` owned by root and not writable by group/others (`chmod -R go-w`). Put the config and the signer files under `/etc/immune-guard`, root-owned.
3. **Pins.** Compute `tool_table_pin` (section 4) and `s4_src_sha256` (section 5) against the installed copy and write them into the config.
4. **Host module.** Provide `host_module` (exports `createShellGuard(ctx)`) that builds the production Guard for your Broker socket. This release candidate does not ship a production host module.
5. **Agent user.** Run the MCP client (and so `guard-mcp`) as a different user without sudo, then check `guard-mcp --version` and a first start by hand.

Boundaries, honestly: **the MCP shell is not a security boundary**; it is a convenience layer for the agent. The boundary is the Broker's separate OS user plus the owner's signature. Owner approvals in production arrive through the approval receiver and the `guard-approve-mcp` owner tool (section 11); the demo's approval pipe is only for the demo, and `owner-clear` covers the clearing path only. The receiver has been tested end to end on one machine with a loopback counterparty, not yet in a production deployment. The steps above have not been run end to end on a production machine; the demo and the test suites run on one Linux machine. Not yet run against real external services.

## 8. Errors and fixes

`guard-mcp` writes exactly one code line to stderr and exits with `2` when it refuses to start (with no argument, or an unknown option, one explanation line follows the code). `guard-mcp --help` lists the options and `guard-mcp --version` prints the version. To see the cause and the next step for any code (upper or lower case; an unknown code exits `2` and lists the known codes, and `--explain` with no code prints the usage and the known codes):

```bash
node bin/guard-mcp.mjs --explain WIRING_S4_PIN_MISMATCH
```

When stderr is a terminal, or with `IMMUNE_MCP_HINTS=1`, the same hint lines follow the code line. Hints never contain keys, tokens or file contents.

| Code (pattern) | Cause | Next step |
|---|---|---|
| `LAUNCH_USAGE` | no config path given | run `guard-mcp /abs/path/to/config.json` |
| `STARTUP_NODE_TOO_OLD` | Node older than 22.15 | install Node 22.15+ (or 24 / 26) |
| `STARTUP_CONFIG_*` | config missing, unreadable, or invalid; the code names the kind of problem (`_UNREADABLE`, `_UNKNOWN_KEY`, `_MISSING_FIELD`, ...), never the key, path or value | compare the config with section 6 "Config file" and `examples/guard-mcp.config.json.example`; check every path exists and is absolute |
| `STARTUP_*OWNER*`, `*_MODE`, `*_SYMLINK` | a file is not owned/protected as required | make config, signer files and the s4 tree root-owned, not group/world writable |
| `TOOL_TABLE_PIN_MISMATCH` | `tool_table_pin` does not match `expose` | recompute with `node tools/mcp-pin.mjs tool-list <expose names, in order>` (section 4) |
| `WIRING_S4_PIN_MISMATCH` | the s4 tree changed or the pin is from another version | recompute (section 5) after checking the tree |
| `HOST_WIRING_NOT_IMPLEMENTED` | no `guard_wiring` | add it (section 6) |
| `ARGS_*` | the agent's arguments do not fit the schema | the agent must resend valid arguments |
| `M8_RECEIVER_*` | the approval receiver refused to start or refused a request | section 11: check the socket directory (`0700`, yours) and the journal path; a refused request cannot be retried, the agent asks again |
| `M8_*`, `STORE_FULL`, `REREQUEST_BLOCKED` | the block / nonce store refused | check `store-usage`; a blocked re-request needs `owner-clear` |
| `READ_AUDIT_FAILED` | a read could not be written to evidence, so it was denied | check the evidence store is writable and not full |
| `ADMIN_USAGE` | `mcp-shell-admin` got no command, an unknown one or the wrong arguments | run `mcp-shell-admin --help` (or `node bin/mcp-shell-admin.mjs --help`) |

Broker-side codes such as `PROTECTED_REF_IN_LOGGED_REFS` and `GIT_REF_POLICY_BAD` (section 9) come from the Broker, not from `guard-mcp`, so `--explain` does not list them.

## 9. Branch-scoped `git.push` (fewer cards for routine branches)

By default every `git.push` needs the owner's card, exactly as in section 2. To cut approval fatigue on routine branches you can opt in, per Broker, to a **logged** path for named branches. It lives in the Broker's `git.push` config (`actuators["git.push"]` in `guard-broker.json`, or `actuator-config/git.push.json`):

```json
{
  "bare": "/srv/guard-broker/remote.git",
  "work": "/srv/guard-broker/push-work.git",
  "refs": ["refs/heads/main", "refs/heads/feature/docs-sync", "refs/heads/feature/changelog"],
  "logged_refs": ["refs/heads/feature/*"],
  "protected_refs": ["refs/heads/staging"]
}
```

`PROTECTED_REF_IN_LOGGED_REFS` and `GIT_REF_POLICY_BAD` below are **Broker-side** codes: the Broker prints them at start-up (`BROKER_ACTUATORS: git.push <CODE>`) and does not start. They are not `guard-mcp` codes, so `guard-mcp --explain` does not know them; this section is their reference.

Rules (all fail closed):

- `logged_refs` defaults to `[]`: every ref keeps the owner card. Entries are an exact ref or a prefix ending in `/*`, strictly below `refs/heads/`. No other wildcard.
- **Hard-protected, always:** `refs/heads/main`, `refs/heads/master`, `refs/heads/release/*` and `refs/tags/*`. A `logged_refs` entry that could match one of them (`refs/heads/*`, `refs/*`, `*`, `refs/heads/ma*`, `refs/heads/MAIN`, `refs/tags/v1`, ...) or any `protected_refs` entry stops the Broker at start-up with `BROKER_ACTUATORS: git.push PROTECTED_REF_IN_LOGGED_REFS`. A malformed entry (`..`, `//`, a trailing `/`, `.lock`, `@{`, a backslash, whitespace, control characters, anything outside `refs/heads/`) stops it with `GIT_REF_POLICY_BAD`. Protected refs are compared without regard to ASCII case.
- An empty entry (`""`) in `logged_refs` or `protected_refs` is `GIT_REF_POLICY_BAD`, and `refs/heads/HEAD` (any case) can never be logged.
- You cannot carve part of a `logged_refs` wildcard out with `protected_refs`: `logged_refs: ["refs/heads/feature/*"]` with `protected_refs: ["refs/heads/feature/x"]` is an overlap and is refused at start-up (`PROTECTED_REF_IN_LOGGED_REFS`, fail closed); list the logged branches more narrowly instead.
- `logged_refs` never adds refs: a ref must also be listed in `refs`.
- Force is never possible: the agent names a ref, not a refspec (`+...` or a `force` flag is `GIT_FORCE_REFUSED`), the Broker commits on top of the approved old tip and pushes without force, and a moved tip is `TARGET_CHANGED` (nothing pushed).
- The logged path is taken only when **all** of these hold: (1) no owner-signed statement is presented and the caller is either a Guard-host uid (`guard_uid_enabled`) or a **logged-push caller**, that is, a peer uid listed in the Broker's top-level `logged_push_uids`; (2) the delegation for `git.push` is valid and pre-approving (`"approval": "pre"`); (3) the ref matches `logged_refs` and no protected ref; and (4) the push is a plain fast-forward. In addition the `git-push-logged` journal line must be written first (below).
- **Through the MCP shell.** For `git_push` from `guard-mcp`, the logged-push caller is the shell's own uid. `logged_push_uids` defaults to `[]` (fail closed): with `logged_refs` alone, every MCP `git_push` keeps the owner card. Use the two-user setup of section 7: run the Broker as its own OS user and `guard-mcp` as a different user without sudo, and put only that user's uid in `logged_push_uids` (`"logged_push_uids": [<uid of the guard-mcp user>]`). The shell's uid must not be a Guard-host uid (`STARTUP_SHELL_UID_IS_GUARD_HOST`), so `guard_host_uids` does not apply to it. `logged_push_uids` is narrower than a Guard-host uid: it lets the listed uid skip the card only for this logged `git.push`, never for any other operation. It is a Broker-only key in `guard-broker.json`, which the MCP client cannot read or change; no MCP tool or argument can add a uid, approve a card or widen `logged_refs`. A malformed list (not an array of at most 64 non-negative integers) stops the Broker at start-up with `BROKER_ACTUATORS: LOGGED_PUSH_UIDS_BAD`.
- **Trust boundary of `logged_push_uids`, plainly.** A uid listed in `logged_push_uids` can also call the Broker directly for a `logged_refs` push, without going through the Guard's content information-flow check. This is off by default (`"logged_push_uids": []`). A direct call does not loosen the Broker's own checks: the Broker always enforces the hard-protected refs (`refs/heads/main`, `refs/heads/master`, `refs/heads/release/*`, `refs/tags/*`, `refs/heads/HEAD`) and `protected_refs`, fast-forward only, no force and no `+` refspec, the pinned push destination, a valid prior `pre` delegation, and refusal if the HMAC-chained `git-push-logged` journal line cannot be written (nothing is pushed). If you want a strict separation between the MCP client and `guard-mcp`, run them as different OS users, so that only the uid of `guard-mcp` is in `logged_push_uids`, not the uid of the MCP client.
- When a push does not meet the logged conditions, what happens depends on the path:
  - **Through the MCP shell (`guard-mcp`):** a `git_push` to a protected ref, or to a ref outside `logged_refs`, fails safe to the normal owner card: the agent gets `pending_approval`, `guard_status` shows the card as pending, and nothing is pushed until the owner approves and signs that card. A push that is not allowed at all (force, a `+` refspec, a non-fast-forward, a missing or invalid `pre` delegation, or a failed `git-push-logged` journal write) is refused, and nothing is pushed.
  - **A direct call to the Broker:** a `git.push` from a uid in `logged_push_uids` that does not meet the logged-push conditions is refused by the Broker itself, without a card (`IFC_PROOF_REQUIRED` with `GIT_PUSH_NOT_LOGGED`), and nothing is pushed.
- A logged push that ran is answered as `AUTO` with `reasons: ["GIT_PUSH_LOGGED"]`; the MCP shell returns `status: executed` with a `record_ref`, and `guard_status` shows it as `executed`. If the outcome cannot be confirmed, the answer is `status: unknown`; do not retry it.
- Before the push, the Broker appends a `git-push-logged` line to its HMAC-chained actuator journal (ref, base commit, path, body digest; never the content or a token). If that line cannot be written, the push is refused. After the push a second `git-push-logged` line records the new commit and the outcome. Removing or editing either line breaks the journal chain, and the Broker then refuses to start.

## 10. Approval-fatigue metrics (`guard-metrics`)

`tools/guard-metrics.mjs` (also `guard-metrics` as a package bin) reads the Broker's `actuator-journal.jsonl` and Guard evidence files, **read-only**, and reports how much the owner is being asked and how they answer:

```bash
node tools/guard-metrics.mjs /srv/guard-broker                  # summary table (the Broker workdir holds actuator-journal.jsonl)
node tools/guard-metrics.mjs --json /srv/guard-broker evidence/  # machine-readable JSON; files and directories can be mixed
node tools/guard-metrics.mjs --help
```

Example output:

```text
guard-metrics 0.2.0-rc1: 15 rows (11 actuator journal, 4 Guard evidence)

Owner cards
  total                                4
  per day (mean)                       2
    2026-12-10                         2  (git.push 1, mail.send 1)
    2026-12-11                         2  (git.push 1, slack.post 1)
  by operation kind
    git.push                           2
    mail.send                          1
    slack.post                         1

Decisions
  AUTO                                 6  54.5%
    read-audit                         3  50.0% of AUTO
    git-push-logged                    2  33.3% of AUTO
    other                              1  16.7% of AUTO
  APPROVE                              4  36.4%
  DENY                                 1  9.1%

Owner response time (card shown -> approved)
  approvals timed                      3
  median                               5.00 s
  p95                                  30.0 s
  under 2 s (rubber-stamp)             1  33.3%

Card outcomes
  approved / rejected / bad signature  3 / 1 / 0
  expired / still pending              0 / 0
  deny rate                            25.0%
  expiry rate                          0.0%
```

- **Owner cards** per day and per operation kind (the Broker's `card` lines).
- **Decisions**: AUTO / APPROVE / DENY shares. AUTO is split into `read-audit` (automatic reads), `git-push-logged` (section 9) and other pre-approved runs. APPROVE counts owner cards and runs on an owner-signed statement.
- **Owner response time** from card to approval: median, p95, and the share approved in under 2 seconds (a high share suggests rubber-stamping).
- **Deny rate** (rejected cards) and **expiry rate** (cards left pending past their deadline; `--now <ISO time>` sets the reference time).

It prints only counts, rates, dates and operation kinds: never a message body, preview, token, target, path or request id. A malformed or unreadable input exits `2` with the file, line and next step (never the line's content).

## 11. Approval receiver for production (`guard-approve-mcp`)

In the demo the owner's approval arrives over a private pipe. For a real deployment the shell can open a small **approval receiver**: a Unix socket, separate from MCP, where the owner (never the agent) submits an approval for one pending card. Turn it on with one more config key:

```json
"approval_receiver": {
  "socket_path": "/run/immune-guard-mcp/approve.sock",
  "journal_path": "/var/lib/immune-guard-mcp/approval-journal.jsonl"
}
```

- `socket_path` (absolute, at most 107 bytes): its directory must exist, belong to the shell's user and be mode `0700`; the socket is created `0600`. A stale socket of the same user is replaced; anything else at that path stops the start (`M8_RECEIVER_SOCKET_UNSAFE`). A listen failure is `M8_RECEIVER_LISTEN_FAILED`.
- `journal_path` (optional, absolute, parent directory owned by the shell's user): an append-only, hash-chained JSON Lines file (`0600`) with one line per card shown, approved, denied or refused: type, time, operation kind, a hash of the pending id. It never holds a statement, target, message body, nonce or signature. `guard-metrics` reads it for the owner's response times. Before an approved operation runs, the receiver writes an `approve_intent` line; if that line cannot be written (read-only file, missing or unwritable path), the approval is refused with `M8_RECEIVER_JOURNAL_FAILED` and nothing runs (the card stays pending, so the owner can approve again once the journal is fixed). `guard-metrics` counts `approve_intent` as neither a card nor an outcome, so an approval is counted once.
- A card on which the receiver saw a mismatch, a tampered or reused signature, or an expired statement is burned in the receiver's own state at once, so it can never be approved afterwards even if withdrawing it from the Guard failed. The socket directory and every directory above it must be real directories (no symlink anywhere on the path).

**The owner's tool** is `tools/guard-approve-mcp.mjs` (`guard-approve-mcp`):

```bash
node tools/guard-approve-mcp.mjs list    --socket /run/immune-guard-mcp/approve.sock
node tools/guard-approve-mcp.mjs show    --socket S --pending-id p_... [--out statement.txt]
node tools/guard-approve-mcp.mjs approve --socket S --pending-id p_... --key ~/.ssh/owner_ed25519 --confirm <target>
node tools/guard-approve-mcp.mjs approve --socket S --pending-id p_... --statement statement.txt --sig-file statement.sig
node tools/guard-approve-mcp.mjs deny    --socket S --pending-id p_...
node tools/guard-approve-mcp.mjs list    --socket S --json         # {"cards":[{pending_id, op_kind, target, expires_at, statement_sha256, summary}]}
node tools/guard-approve-mcp.mjs approve --socket S --pending-id p_... --key ~/.ssh/owner_ed25519 --confirm <target> --ns immune-guard-approve-v1
```

`list` shows the pending id, operation, target, expiry and one-line summary of every waiting card. `show` prints the exact statement the owner signs (or writes it to a new `0600` file); the statement contains the card's nonce, which is what makes a signature single-use (knowing it does not let anyone approve without the owner's key). `approve --key` signs that statement with your SSH key and submits it; `--confirm` must repeat the card's target, so an approval is never a blind keystroke. With `--statement` and `--sig-file` the signature comes from elsewhere, for example `tools/immune-approve.py sign` on your own machine; the CLI refuses a statement file that is not the card's exact statement. `deny` withdraws the card. `list --json` prints the same rows as one JSON object for scripts (no statement, only its SHA-256). `--ns` is the SSH signature namespace used by `approve --key`; it defaults to `immune-guard-approve-v1` and must match the namespace your Guard verifies, so leave it out unless you changed that. If the socket cannot be reached, every command answers the same way: `the receiver did not answer (RECEIVER_UNREACHABLE)` with the next step "check that guard-mcp is running with approval_receiver and that --socket is its socket_path" (exit `1`). Exit `0` = done (`approve`: executed), `1` = refused or not executed, `2` = bad arguments; `--help` and `--version` exit `0`.

What the receiver refuses (each one runs nothing at the Broker, and a mismatch also withdraws the card so it can never be approved later):

| Attempt | Code |
|---|---|
| a request with an unknown field, a bad pending id, or a signature that is not an SSH signature block | `M8_RECEIVER_BAD_REQUEST` |
| a pending id that is unknown, expired or already used | `M8_RECEIVER_NO_PENDING` / `M8_RECEIVER_REPLAY` |
| a signature used before, for this or any other card | `M8_RECEIVER_REPLAY` |
| a different operation kind, target or statement than the card's | `M8_RECEIVER_BINDING_MISMATCH` |
| a card past its signed expiry | `M8_RECEIVER_EXPIRED` |
| a signature from a key that is not the owner's, or over changed bytes | refused by the Guard (`refused`) |

**Trust boundary, plainly.** The MCP client cannot approve: there is no approval tool or method, and `guard_status` only reads. But the receiver socket belongs to the same OS user as `guard-mcp`, and that is usually the agent's user, so a process of that user can connect to it. That does not matter for the owner's key, which is the only authority: the receiver passes a signature to the Guard, which verifies it against the owner's `allowed_signers`, the exact statement, the card's nonce and its expiry, and the Broker runs the operation at most once. Without the owner's private key nothing can be approved. So: keep the owner's private key off the agent's user and machine, run `show` / `approve` where the key lives (reaching the socket, for example over an SSH-forwarded socket), and do not use `--key` with a key the agent can read.
