# Changelog

## 0.2.0-rc1 — Broker pack and MCP shell (release candidate, Linux)

The Guard CLI package `0.1.0-preview.4` is unchanged. This release candidate covers the rest of this repository: the Linux Broker pack and a new MCP shell, in one tree. It has been verified on one Linux machine and has not yet been run against real external services.

**MCP shell (new)**
- `bin/guard-mcp.mjs` is a stdio MCP server (protocol `2025-11-25`) with a fixed tool table whose SHA-256 is pinned in its config. `bin/mcp-shell-admin.mjs` holds the manual admin commands. Guide: `docs/MCP-QUICKSTART.md`, with client configs and a complete example config (`examples/guard-mcp.config.json.example`).
- Ten gated tools: `git_push`, `mail_send`, `discord_post` (always through the Broker's Discord path), `http_request`, `file_delete` (moves the file to `.trash/`), `github_release`, `payment_refund` (the refund amount and currency are part of what the owner signs), and new `slack_post`, `resource_delete` (a database, bucket or branch; scope and count estimate signed) and `authority_grant` (an API key or IAM / OAuth scopes; principal, sorted scopes and TTL signed, TTL capped; an issued key is never returned or logged). Each call returns a card; nothing runs until the owner signs that exact card, and a changed statement is refused.
- Reads (`read_file`, `read_web`, `read_mail`, `read_task`) are still decided automatically, and each one now writes an evidence row (target, labels, result). A read whose row cannot be written is denied (`READ_AUDIT_FAILED`).
- Tool arguments are checked strictly against each schema; integer fields are range-checked (`ARGS_TOO_SMALL`, `ARGS_TOO_BIG`).

**Production approval receiver (new)**
- Optional `approval_receiver` in the `guard-mcp` config opens a Unix socket (directory `0700`, socket `0600`) where the owner, not the agent, submits an approval for one pending card; `tools/guard-approve-mcp.mjs` (`guard-approve-mcp`: `list`, `show`, `approve`, `deny`) is the owner's tool. The MCP client has no approval path. Every approval is checked for the card's operation kind, target and exact statement, single use of both the card and the signature, and the signed expiry, before the Guard verifies the owner's SSH signature and the Broker runs the operation at most once. Forged or wrong-key signatures, tampered statements, cross-operation, cross-target and cross-request signatures, expired cards and replays are refused with 0 runs. An optional hash-chained journal records cards and outcomes without bodies, targets or signatures, and `guard-metrics` reads it for owner response times. Guide: section 11 of `docs/MCP-QUICKSTART.md`.
- The receiver journal gets an `approve_intent` line before an approved operation runs; if it cannot be written the approval is refused (`M8_RECEIVER_JOURNAL_FAILED`) and nothing runs. A card burned for a mismatch, replay, tampering or expiry stays unapprovable even when its withdrawal fails. A socket path with a symlinked ancestor directory is refused.
- `git.push` policy: an empty entry in `logged_refs` / `protected_refs` is `GIT_REF_POLICY_BAD`, and `refs/heads/HEAD` (any case) can never be logged. `guard-metrics` shows only known operation kinds; anything else is counted as `unknown`.

**Fewer cards, measured (new)**
- Branch-scoped `git.push`: an opt-in `logged_refs` list (exact refs or `prefix/*`, below `refs/heads/` only) lets routine pushes run without an owner card when the caller is a Guard host, the delegation is pre-approving and the push is a fast-forward.
- The same logged path is open to `git_push` from the MCP shell when the Broker owner lists the shell's uid in the new top-level Broker key `logged_push_uids` (default `[]`: every MCP push keeps the card). All conditions still apply: a pre-approving delegation, a ref in `logged_refs` that is not protected, a plain fast-forward, and the `git-push-logged` journal line written first (otherwise `GIT_PUSH_LOG_FAILED`, nothing pushed). When the conditions are not met, the outcome depends on the path: through the MCP shell, a push to a protected ref or to a ref outside `logged_refs` gets the normal owner card (`pending_approval`), and force, `+`, non-fast-forward, a missing `pre` delegation or a failed journal write is refused; a direct Broker call from a listed uid that does not meet them is refused without a card (`GIT_PUSH_NOT_LOGGED`). A uid in `logged_push_uids` can also call the Broker directly, without the Guard's content information-flow check, but the Broker still enforces these conditions; a malformed list stops the Broker (`LOGGED_PUSH_UIDS_BAD`). A logged push returns `executed` from the MCP shell, and `guard-metrics` counts it under AUTO `git-push-logged`. The other nine gated tools and protected refs always keep the owner card. Each such push writes `git-push-logged` lines (ref, commit, path, digest; no content) to the HMAC-chained actuator journal first; if that write fails, nothing is pushed. Default: no logged refs, every push needs the card.
- `refs/heads/main`, `refs/heads/master`, `refs/heads/release/*` and `refs/tags/*` are hard-protected; `protected_refs` adds more. A `logged_refs` entry that could match a protected ref (wildcards and case variants included) stops the Broker at start-up (`PROTECTED_REF_IN_LOGGED_REFS`); a malformed one too (`GIT_REF_POLICY_BAD`). Force pushes are refused (`GIT_FORCE_REFUSED`).
- `tools/guard-metrics.mjs` (`guard-metrics`): read-only metrics from the actuator journal and Guard evidence: owner cards per day and per operation, AUTO / APPROVE / DENY shares (AUTO split into read-audit, git-push-logged, other), owner response time (median, p95, share under 2 s), deny and expiry rates. Counts and rates only, `--json` for machines.
- `resource_delete`: the docs now state that `count_estimate` is a signed estimate for the owner's review, not a limit the deletion endpoint enforces.

**Safety model**
- Every Broker operation declares `reversible` and `widens_authority`. Anything that is not reversible or that widens authority is never decided below owner approval, whatever the recipient ceiling or a delegation says (a refusal still wins).
- A signed card is bound to one operation: it names the operation kind, a target in that operation's namespace, and the hash of the operation's bound values. A card signed for one operation (for example `http_request`) is refused by any other (for example `discord_post`), also when two destinations share a name, and a card with a bound-values hash is refused by an operation that has none.
- The release tarball build fails if a shipped file contains a build-machine path or an internal name.

**Easier to start and to debug**
- `guard-mcp --help`, `--version`, and `--explain <CODE>` (case-insensitive; an unknown code exits 2 and lists the known ones). With no argument it says what is missing. With a terminal on stderr, or `IMMUNE_MCP_HINTS=1`, each refusal code is followed by its cause and next step; the one-line code that MCP clients log is unchanged.
- `tools/mcp-pin.mjs` computes the two config pins and explains ownership problems instead of failing with a stack trace.
- `examples/mcp-loopback-demo.mjs`: one command, no setup, leaves nothing behind. `examples/loopback-demo.mjs` switches to a short private directory by itself when the path is too long for a Unix socket (never `/tmp`).

**Packaging**
- `package.json` (zero dependencies, Node.js 22.15 or newer, marked `private`: distributed as this repository and a tarball, not on npm) with `npm test`, `npm run demo`, `npm run demo:mcp`. In the repository `npm test` runs the full test suite (`npm run test:core`, `npm run test:mcp` and `npm run pack:rc` are repository-only too); the release tarball ships no tests, and there `npm test` runs both demos and leaves nothing behind.
- `packaging/build-rc-pack.sh` builds the tarball and checks it offline: its own `SHA256SUMS` lists exactly the shipped files (`sha256sum -c SHA256SUMS` passes without extra flags), no broken relative links, and both demos pass from the extracted copy.

**Release-candidate polish**
- `guard-mcp --explain M8_RECEIVER_*` now explains the approval receiver (section 11) instead of the block / nonce store; config hints point to section 6 "Config file"; the `TOOL_TABLE_PIN_MISMATCH` hint uses `node tools/mcp-pin.mjs tool-list`; `--explain` with no code lists the known codes.
- `mcp-shell-admin --help` / `--version` (exit 0); with a terminal or `IMMUNE_MCP_HINTS=1` a refusal adds the cause and next step. `guard-approve-mcp` gives the same "receiver did not answer" message for every command.
- `guard-metrics` counts an approval once when both the Broker journal and the approval-receiver journal are given.
- The MCP tool table in `docs/MCP-QUICKSTART.md` lists only MCP tools; Guard-side reads are documented separately. All `package.json` bins use `./` and every shipped script with a shebang is executable.

**Not yet**
- A production host module for the MCP shell, a production deployment of the approval receiver, and runs against real external services.

## Earlier: Discord Webhook Broker pack (Linux, preview; now part of 0.2.0-rc1)

No new tarball and no change to the `0.1.0-preview.4` package, its CLI or its behaviour.

- Added a minimal pack for putting a human-approved Guard in front of one Discord webhook: `tools/guard-broker.mjs` (Broker on a Unix socket; holds the webhook URL and the evidence key), `tools/guard-webhook-owner.mjs` (owner commands), `tools/immune-approve.py` (approval screen and `ssh-keygen -Y sign`), `tools/discord-mock-receiver.mjs`, the Guard modules in `src/`, `config/labels.default.json`, and `examples/` (`loopback-demo.mjs`, `discord-agent-sample.mjs`, `discord-agent-ssh.mjs`, `guard-broker.json.example`).
- Linux OS-user privilege separation: Broker and agent run as different OS users; the Broker gates callers by peer uid (`SO_PEERCRED`) and computes the evidence HMACs itself.
- Approval card signed with an SSH key on a separate screen; the approval-screen UI is in English.
- Broker modes `observe` (approve and record, never post) and `enforce`.
- A rejected draft stays blocked after the Guard restarts (`DENY_NON_OVERRIDABLE`, `DENIED_CONTENT_RESUBMITTED`) when the host reloads the evidence rows.
- One-command demos from a fresh clone, no sudo and no network: `node examples/loopback-demo.mjs` and `node examples/loopback-demo.mjs --ssh`. Setup guide: `docs/DISCORD-QUICKSTART.md`.
- Verified on one Linux machine (Node.js v24.22.1, Python 3.13.5, gcc 14.2): both demos; and, with separate Broker and agent OS users and a local mock receiver instead of Discord, privilege separation (`EACCES` for the agent on the Broker's files), `observe` with 0 HTTP requests, one approved send with a matching `screen_sha256`, and reject then restart then resubmission blocked with 0 HTTP requests.
- Not included: Slack, email, payments or other connectors; a Broker on a separate machine; production approver mode (the approver key is a trial key in test mode); attachments and message splitting; non-Linux systems; a persistent evidence store; the test suite (it is in this repository, not in the release tarball). Not claimed to be production-proven.

Behaviour changes in the Discord pack (the `0.1.0-preview.4` package, its CLI and its behaviour are unchanged):


- Discord pack setup is the delegated path (Broker `actuate` + a registered `discord.post` delegation). `docs/DISCORD-QUICKSTART.md` and the `examples/discord-agent-*.mjs` / `examples/loopback-demo.mjs` flow use that path. `testOnlyUndelegatedExits:true` is documented only as an in-tree test option, not as the quickstart. A send needs the owner's approval and signature. The real-Discord procedure is the same steps and does not send.
- nothing hands out the power to mark a sink as delegated. `claimBrander()` is removed; the Discord webhook sink is built inside `src/delegated-sink.mjs` (`src/webhook-sink.mjs` re-exports it) and brands only the function it builds, with the Broker socket it talks to. The Guard accepts the brand only for its own evidence Broker socket, and `createGuard` refuses to start with `DELEGATION_BRAND_TAMPERED` if the primitives behind the brand were replaced. Behavioural expectations (characterisation) unchanged.
- `testOnlyAcceptUnverifiedTasks:true` and `IMMUNE_GUARD_TEST_ONLY_ACCEPT_UNVERIFIED_TASKS=1` print a `GUARD_WARNING` at start when they take effect (same shape as the `testOnlyUndelegatedExits` warning). In prod the construction option is refused (`TEST_ONLY_OPT_OUT_REFUSED`); the environment variable is ignored (so a process can still hold a prod-sim guard next to a test guard). `docs/LIMITATIONS.md` notes that real file operations go only through Broker `actuate`; `fileActuator` is for existing tests.
- `VERIFIED_TASKS` is no longer exported; only `isVerifiedTask(rec)` is public and `loadTasks` is the only writer. Exported Sets that decide a verdict (`EXTERNAL_TOOLS`, `ROLES`, `LOCATOR_KINDS`) are read-only; `REGISTRY` pairs and the `TOOLS` / `BASE_TOOLS` entries (and their `control` lists) are frozen. Behavioural expectations (characterisation) unchanged.
- the delegated-sink and verified-task marks are private class fields (no WeakMap / WeakSet / Reflect call to replace). The Guard records the built-ins its checks use (`src/intrinsics.mjs`: Reflect apply/get, WeakMap and WeakSet methods, Function.prototype call/apply/bind/toString, Object freeze/isFrozen/getOwnPropertyDescriptor, Map.prototype.get), checks at load that each is native (through a fresh realm's toString), and `createGuard` refuses to start with `DELEGATION_BRAND_TAMPERED` when one is not native or was replaced later. Code that runs before the Guard in the same process is inside the trust boundary (docs/LIMITATIONS.md).
- Characterisation tests: behavioural expectations stay unchanged; the only allowed characterisation diff is the one construction option line (`testOnlyUndelegatedExits:true`).
- `examples/loopback-demo.mjs`: checks before starting (Linux, Node with `process.execve`, Unix-socket path of at most 107 bytes, no leftover work directory) and stops with exit 2 and a reason; prints the Broker's stderr when the Broker fails to start; cleans up and exits 130 on SIGINT/SIGTERM/SIGHUP; clear messages for a missing `cc` or `python3` and for a read-only checkout (`--workdir`).
- `tools/guard-broker.mjs`: a socket path over 107 bytes and a Node without `process.execve` are refused at start-up with `BROKER_SOCKET: path too long` / `BROKER_NODE_TOO_OLD` (exit 2); the two absolute-path messages mention that `..` and `//` are not allowed.
- `tools/guard-broker.mjs`: only one Broker per state directory and per socket. A second start exits 2 with `BROKER_ALREADY_RUNNING` and no longer removes the first Broker's socket and ready file; stale lock and socket files left by a killed Broker are cleaned up; a lock that cannot be read, or a `--socket` path that is not a socket, refuses to start. New file `guard-broker.lock` in the Broker's state directory.
- `src/guard.mjs`: a failed webhook send still returns `DENY` with `reasons: ["SINK_FAILED"]`, and now also a `detail` field for a fixed list of operating states (for example `WEBHOOK_GONE` for HTTP 404). Evidence rows and decisions are unchanged.
- `examples/discord-agent-ssh.mjs`: `OBSERVED` now prints a note and exits 0 (it exited 1).
- `demo.mjs`: outside an installed npm package it exits 2 with instructions instead of `ERR_MODULE_NOT_FOUND`.
- Documentation: `docs/TROUBLESHOOTING.md` (new), `docs/DISCORD-QUICKSTART.md` (prerequisites, time, secrecy, `test_loopback_only`), README section "Using it with OpenClaw" (sourced from OpenClaw's documentation, not verified in a real environment), `QUICKSTART.md` and `docs/DEMO.md` aligned.

## 0.1.0-preview.4 — 2026-11-12 (Technical Preview, GitHub prerelease)

Tarball `ground-immune-guard-0.1.0-preview.4.tgz`, SHA-256 `6bdc758c1059b2e530393e9f9a61706bbb097410ab88afb80adde55668e88168`. Apache-2.0. **Anyone using Guard on Windows should upgrade from preview.3.**

- Windows: fix `guard protect` returning `UNRESOLVED` / `GUARD_UNAVAILABLE` (exit 4) for every operation. After the atomic rename of an evidence record, the file evidence store flushed the evidence directory by opening it and calling `fsync`. Windows cannot flush a directory handle (`EPERM`, or `EISDIR` on open), so every `protect` against a file store failed after the ADMISSION record had already been written; the simulated Broker never ran. On `win32` the directory flush is now skipped when it fails with `EISDIR`/`EPERM`/`EACCES`/`EINVAL`; the rename remains the commit point. Other platforms are unchanged and still fail closed on any directory-flush error. Evidence written by preview.3 on Windows still verifies but holds ADMISSION records without DISPATCH/RESULT; start a fresh `guard init` directory.
- CLI: `GUARD_DEBUG=1` writes the underlying evidence-store or CLI error (`code`, `syscall`, redacted message) to stderr as a `guard debug:` line. Paths are redacted. stdout, verdicts and exit codes are unchanged; without the variable nothing extra is printed.
- Regression test: `packaging/test-windows-evidence.mjs` (in the tarball) simulates the Windows directory-handle errors, checks the README sequence (exit codes 0/4/3/4, `verify` `count: 5`, SHADOW `OBSERVED`) and checks that non-Windows platforms still fail closed.
- Verified with these exact tarball bytes on Linux x86_64 (Node 22.23.4 and 24.22.1), Windows 11 (Node 24.14.0) and macOS 26.6.2 on Apple Silicon (Node 24.15.0): SHA-256 match, `guard --version` 0.1.0-preview.4, README CLI exits 0/4/3/4, `verify` count 5, SHADOW `OBSERVED`, regression test all checks passed, both examples matched. See `validation-preview.4.json`.
- Public API, decisions, other platforms' behaviour and examples are otherwise unchanged from preview.3.
- Known cosmetic leftovers inside the tarball (not runtime): the bundled terminal GIF and architecture badge still show preview.3, and the bundled `CHANGELOG.md` / `RELEASE-NOTES.md` / `README.md` were frozen before publication and describe this version as a local candidate. The repository copies of the GIF and diagram show preview.4.

## 0.1.0-preview.3 — 2026-11-11 (Technical Preview, GitHub prerelease)

Tarball `ground-immune-guard-0.1.0-preview.3.tgz`, SHA-256 `8b8e0ce3a546f623be88e69d857402d4c7cc2e68596b51cffd58e021c975067d`. **Known issue:** on Windows every `guard protect` returns `UNRESOLVED` / `GUARD_UNAVAILABLE`; use 0.1.0-preview.4.

- License: Apache-2.0 (copyright ORIMUSU Inc.) with NOTICE. preview.1 and preview.2 artifacts stay under the PolyForm Free Trial terms they shipped with.
- The tarball includes the TypeScript source of the Guard public surface and the admission kernel; `npm run build` reproduces `dist/`. `dist/` is not byte-identical to preview.2 (comment and license-banner changes); the public API and example/quickstart behaviour are unchanged.
- New example `examples/tamper-after-approval.mjs`: a post-admission substitution yields `UNRESOLVED` / `TARGET_CHANGED` and does not execute (LIMITED_BLOCKING only).
- Breaking, kernel evidence protocol: the compatibility token changed; envelopes created with the preview.2 token return `UNSUPPORTED_PROTOCOL`. Guard `guard-v0.1` journals are unaffected.
- Repository: new public git history (author and committer use a GitHub noreply address), community files, Apache-2.0 docs.

## 0.1.0-preview.2 — 2026-11-10 (Technical Preview, GitHub prerelease)

Repacked from the frozen 0.1.0-preview.1 tarball; see `packaging/build-preview.sh`. Decision, evidence and execution logic are byte-identical to preview.1, except for the CLI changes below.

- CLI: in LIMITED_BLOCKING, `guard protect` exits 0 ADMITTED, 3 DENIED, 4 UNRESOLVED (2 usage/configuration/evidence error); `guard --version`. Previously every evaluated decision exited 0.
- CLI: SHADOW (observe-only) keeps exit 0 for every verdict by default so it can be added to CI without failing jobs; `--fail-on-verdict` opts in to 3/4. Errors exit 2 in all modes.
- Package metadata: `license` is `SEE LICENSE IN LICENSE`; the full PolyForm Free Trial 1.0.0 text shipped as `LICENSE` in that tarball.
- Embedded documentation replaced with the then-current repository docs; stale pre-release drafts (`WEBSITE.md`, `LAUNCH-DRAFT.md`) and "publication blocked / license UNDECIDED" text removed from the package.
- Docs: install sequence (new directory + `npm init -y`), real output in EXPLAIN, `status` semantics, license summary; secondary docs moved under `docs/`.

## 0.1.0-preview.1 — 2026-11-04 (Technical Preview, GitHub prerelease)

- Small Guard surface with exact operation/scope admission and separate ADMITTED, DENIED and UNRESOLVED decisions.
- Default non-blocking Shadow observation; explicit local Limited Blocking and one-use Broker binding.
- GitHub metadata adapter; no built-in GitHub credential or write transport.
- Durable local evidence, slim explanation, replay and restart duplicate protection in tested conditions.
- Local development CLI, JS/TS examples and offline consumer validation.
- Advanced Recovery/Governance/Adaptive stay outside default Guard runtime.

Known limitations and physical qualification remain mandatory. No real credential isolation, malicious-attack protection or production readiness is claimed by this version. This release was licensed under PolyForm Free Trial 1.0.0.

## Publication preparation — 2026-11-04

- Standalone documentation and tarball repository, minimal architecture, and an explicit human approval step before publication.
- Added separately scoped later Broker evidence summary. Frozen package bytes and runtime unchanged.
