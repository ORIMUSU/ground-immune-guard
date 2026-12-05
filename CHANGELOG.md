# Changelog

## Unreleased: Discord Webhook Broker pack (Linux, preview; separate from the Guard package)

No new tarball and no change to the `0.1.0-preview.4` package, its CLI or its behaviour.

- Added a minimal pack for putting a human-approved Guard in front of one Discord webhook: `tools/guard-broker.mjs` (Broker on a Unix socket; holds the webhook URL and the evidence key), `tools/guard-webhook-owner.mjs` (owner commands), `tools/immune-approve.py` (approval screen and `ssh-keygen -Y sign`), `tools/discord-mock-receiver.mjs`, the Guard modules in `src/`, `config/labels.default.json`, and `examples/` (`loopback-demo.mjs`, `discord-agent-sample.mjs`, `discord-agent-ssh.mjs`, `guard-broker.json.example`).
- Linux OS-user privilege separation: Broker and agent run as different OS users; the Broker gates callers by peer uid (`SO_PEERCRED`) and computes the evidence HMACs itself.
- Approval card signed with an SSH key on a separate screen; the approval-screen UI is in English.
- Broker modes `observe` (approve and record, never post) and `enforce`.
- A rejected draft stays blocked after the Guard restarts (`DENY_NON_OVERRIDABLE`, `DENIED_CONTENT_RESUBMITTED`) when the host reloads the evidence rows.
- One-command demos from a fresh clone, no sudo and no network: `node examples/loopback-demo.mjs` and `node examples/loopback-demo.mjs --ssh`. Setup guide: `docs/DISCORD-QUICKSTART.md`.
- Verified on one Linux machine (Node.js v24.22.1, Python 3.13.5, gcc 14.2): both demos; and, with separate Broker and agent OS users and a local mock receiver instead of Discord, privilege separation (`EACCES` for the agent on the Broker's files), `observe` with 0 HTTP requests, one approved send with a matching `screen_sha256`, and reject then restart then resubmission blocked with 0 HTTP requests.
- Not included: Slack, email, payments or other connectors; a Broker on a separate machine; production approver mode (the approver key is a trial key in test mode); attachments and message splitting; non-Linux systems; a persistent evidence store; the internal test suite. Not claimed to be production-proven.

Behaviour changes in the Discord pack (the `0.1.0-preview.4` package, its CLI and its behaviour are unchanged):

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
