# GROUND IMMUNE Guard — Technical Preview

**Agent operations get a verdict, never a silent allow.**

> **New (Linux preview):** a Discord Webhook Broker pack with OS-user privilege separation and SSH-signed approval. Jump to [Discord Webhook Broker pack](#new-discord-webhook-broker-pack-linux-preview); try it with `node examples/loopback-demo.mjs`.

> **Where to start?** On macOS/Windows, or to just see the three verdicts: [Try it: Guard CLI](#try-it-guard-cli-no-account-no-credential-no-network-after-download). On Linux, to see the Discord Broker and approval flow: the 1-command loopback demo below. On Linux, to give an MCP client (Claude Desktop, Cursor, any stdio client) Guard-gated tools: `node examples/mcp-loopback-demo.mjs`, then [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md). Stuck? [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) lists each first-run error with its fix.

![Terminal: ADMITTED executes once; the replay, DENIED and UNRESOLVED never execute](docs/assets/guard-limited.gif)

Coding agents and automations increasingly push commits, edit files and call APIs with *your* token. If the agent holds the credential, a bug, a bad plan or a prompt injection can use it too.

Guard checks an agent's proposed operation against an explicit scope and required evidence, and returns a verdict:

| Decision | Meaning | Executes? |
|---|---|---|
| ADMITTED | Inside the configured scope, required evidence present | Yes, once, via the Broker (in explicitly enabled Limited Blocking) |
| DENIED | Outside the configured scope/policy | No |
| UNRESOLVED | Evidence missing, stale or inconsistent — never guessed as "allow" | No |

**Default is SHADOW:** Guard only records what it *would* decide; it never blocks and never calls the Guard Broker.

In explicitly enabled Limited Blocking, only an **ADMITTED** operation is handed to a separate **Broker**. The agent must not own the write credential or configure its own authority. The Guard CLI package (`0.1.0-preview.4`) ships a *simulated* Broker and does not demonstrate physical credential isolation; the separate Linux Discord pack (below) uses a real Broker process and a real Discord webhook transport.

![Agent sends an operation intent to Guard; ADMITTED operations go to the Broker (simulated in this preview)](docs/assets/architecture.png)

```text
AI Agent / Automation → operation intent → Guard
                                          ├─ DENIED → STOP
                                          ├─ UNRESOLVED → STOP
                                          └─ ADMITTED → Broker → Protected System
                                                       credential holder
```

The diagram shows explicitly enabled enforcement. In the default **SHADOW** mode Guard observes the customer's existing operation, does not block it and never calls the Guard Broker. DENIED (outside the configured authority) and UNRESOLVED (the basis for a safe decision is missing) never execute through the enforcement path.

## What this is

- A **Technical Preview** of a local scope check for AI-agent operations.
- A three-valued verdict: **ADMITTED**, **DENIED**, or **UNRESOLVED**. If evidence is missing, the answer is UNRESOLVED, never a silent allow.
- **SHADOW** by default (observe only). **LIMITED_BLOCKING** is an explicit opt-in that uses a local simulated Broker.
- In LIMITED_BLOCKING, if the operation changes after admission, **preview Broker binding** stops it (`TARGET_CHANGED`; the trusted Broker function is not run). That is a property of this preview's Broker bind, not a claim about unpublished systems.
- Licensed under the **Apache License 2.0**.

## What this is not

- Not a production-qualified security product, and not a demonstration of real-world hostile performance.
- For the `0.1.0-preview.4` Guard package: not a dedicated Broker host, not a credential-provisioning service, and not a real GitHub write executor; no real credentials are used. (The separate Discord pack has a real Broker process and a real Discord webhook transport; see its section.)
- Not a claim of physical or OS-level credential isolation. In-process binding is not process or OS isolation.
- **Full IMMUNE is not in this repository.** Recovery, Governance and Adaptive layers of the broader unpublished system are not included, not activated by this preview, and not implied by installing the package.
- This repository is documentation, examples, packaging scripts and release records, plus the separate Discord pack and MCP shell (`src/`, `bin/`, `tools/`, `config/`, `examples/discord-*`, `examples/loopback-demo.mjs`, `examples/mcp-*`; see above). The installable package (release tarball) ships a readable ESM build in `dist/` together with the TypeScript sources of the Guard surface and admission kernel used to build it; those TypeScript sources are not in this git repository. The Discord pack's `src/` and `tools/` are plain `.mjs` and are in this repository.

> **Technical Preview — read before use.** For local evaluation only; not production-qualified. The Guard CLI package (`0.1.0-preview.4`) ships a *simulated* Broker: no Broker host, no real credentials, no real GitHub write executor. This repository also ships a separate Linux Discord Webhook Broker pack with a real Broker process and a real Discord webhook transport for **one channel on one Linux machine**; that pack is also a preview, not a general production-proven deployment. See [Limitations](docs/LIMITATIONS.md).

**Who it's for:** teams letting AI agents or bots write to GitHub or internal systems who want an authorization boundary they control, and who want to evaluate this preview and give feedback.

## New: MCP shell for AI agents (Linux, release candidate)

`bin/guard-mcp.mjs` is a stdio MCP server that gives an agent a fixed, pinned tool table. Guard-side reads (`read_file`, `read_web`, `read_mail`, `read_task`; host-side operations, not MCP tools) are decided automatically (`AUTO`), and each read is written to the tamper-evident evidence chain as a `read-audit` row. Every tool that acts outside (`git_push`, `mail_send`, `discord_post`, `http_request`, `file_delete`, `github_release`, `payment_refund`, `slack_post`, `resource_delete`, `authority_grant`) returns a card first and runs through the Broker only after the owner approves and signs that exact card (the one exception is an opt-in, journaled `git_push` to a logged branch, see below); a refund's amount and currency, a deletion's scope and a grant's scopes and lifetime are part of what is signed. Each operation declares whether it is `reversible` and whether it `widens_authority`; anything irreversible or authority-widening always needs the owner's signature, and a card signed for one operation is refused by every other.

```bash
node examples/mcp-loopback-demo.mjs     # 1 command, no sudo, no account, no network; leaves nothing behind
```

Client configs (Claude Desktop, Cursor, any stdio client), pinning, the config reference, the two-user setup and an errors table are in [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md). `node bin/guard-mcp.mjs --explain <CODE>` prints the cause and next step for any refusal code. **Fewer cards, measured.** Routine branches can skip the owner card (the one `AUTO` path for a Broker operation) through an explicit `logged_refs` list in the Broker's `git.push` config (for example `refs/heads/feature/*`). A `git_push` through the MCP shell can take this path too, but only if the Broker owner also lists the shell's own uid in the Broker's top-level `logged_push_uids` (default `[]`: no MCP push is ever logged). Either way such a push needs a caller that may skip the card for it (a Guard-host uid, or a uid in `logged_push_uids`), a pre-approving delegation and a fast-forward, and it is always written to the tamper-evident actuator journal as `git-push-logged`. A uid in `logged_push_uids` can also call the Broker directly for such a push, without the Guard's content information-flow check, but the Broker still enforces protected refs, fast-forward only, no force, the pinned destination, a `pre` delegation and the journal write; for a strict separation, run the MCP client and `guard-mcp` as different users (section 9 of the MCP guide). `refs/heads/main`, `master`, `release/*` and `refs/tags/*` are hard-protected and can never be logged; a config that tries stops the Broker at start-up (`PROTECTED_REF_IN_LOGGED_REFS`). `node tools/guard-metrics.mjs <broker-dir>` reads the journal and evidence read-only and reports cards per day and per operation, AUTO / APPROVE / DENY shares, owner response times (median, p95, share under 2 s) and deny / expiry rates, never a body or a secret. Both are described in [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md) (sections 9 and 10). For production, owner approvals arrive through a separate approval receiver socket and the `guard-approve-mcp` owner tool, so the MCP client never holds approval authority (section 11 of that guide).

`package.json` is marked `private` on purpose: this pack is distributed as this repository and a release tarball, not on the npm registry (`npm pack` and running from a clone or an extracted tarball both work). This part is a release candidate verified on one Linux machine. The production approval receiver (`guard-approve-mcp`, section 11 of [docs/MCP-QUICKSTART.md](docs/MCP-QUICKSTART.md)) is implemented and tested end to end on that machine; a production deployment of it has not been run yet.

**Node.js versions.** The Guard CLI tarball needs Node.js 22 or newer. The Broker pack and the MCP shell need **Node.js 22.15 or newer**. The Guard CLI tarball is attached to GitHub Releases and is **not stored in this repository**; this repository holds the Broker pack, the MCP shell, docs, examples and packaging scripts.

## New: Discord Webhook Broker pack (Linux, preview)

A second, separate part of this repository (**not** part of the `0.1.0-preview.4` tarball; that package and its CLI are unchanged): a minimal pack that puts a human-approved Guard in front of **one Discord webhook**. Plain ESM (`.mjs`), no dependencies, no build step.

- **Discord Webhook Broker** (`tools/guard-broker.mjs`): a separate process on a Unix socket. It holds the webhook URL and the evidence key; the agent holds neither.
- **Linux OS-user privilege separation**: the Broker runs as one OS user, the agent as a different, sudo-less one; the Broker checks the connecting peer's uid (`SO_PEERCRED`). One-time sudo setup is in [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md).
- **SSH-signed approval with an English approval screen**: every Broker-routed send is first a card (`decision: APPROVE`); the Guard never decides it as `AUTO`. `tools/immune-approve.py` shows the exact statement on a separate screen and signs it with `ssh-keygen -Y sign`; the Guard verifies the signature, and the owner can later check the saved screen record against the evidence (`verify-screen`).
- **`observe` / `enforce`**: in `observe` a card is approved and recorded but nothing is posted; in `enforce` an approved card is posted once.
- **A rejection survives a restart**: a rejected draft stays blocked after the agent restarts (`DENY_NON_OVERRIDABLE` / `DENIED_CONTENT_RESUBMITTED`), provided the host persists and reloads the evidence rows (the examples keep them in memory only).

### Try it: 1-command loopback demo (no sudo, no Discord account, no network)

Needs Linux, `git`, **Node.js 22.15 or newer**, Python 3, a C compiler (`cc`) and `/usr/bin/ssh-keygen`. Verified with Python 3.13.5 and gcc 14.2 on Debian. The Broker needs `process.execve` (Node v22.15 / v23.11 and later): the demo passed on Node 22.15.0, 22.23.5, 24.22.1, 24.23.0 and 26.14.0, and the Broker cannot start on Node 20.20.2 and 22.14.0 (the demo says so). Not supported: macOS and Windows for this pack (Linux-only); the Guard CLI below does run there.

```sh
git clone https://github.com/ORIMUSU/ground-immune-guard.git && cd ground-immune-guard
node examples/loopback-demo.mjs          # observe phase (0 posts), then enforce phase (1 post); fake approver
node examples/loopback-demo.mjs --ssh    # same, with a real ssh-keygen signature made by tools/immune-approve.py
```

The demo starts a throwaway Broker and a mock receiver on `127.0.0.1` with a dummy webhook URL, runs everything as **one** OS user, and removes its working directory (`./.guard-demo`). When the current directory is so deep that the Broker's Unix socket path (`<DIR>/run/broker.sock`) would exceed 107 bytes, the demo switches by itself to a short private directory (`$XDG_RUNTIME_DIR/igd-XXXX`, or `$HOME/.cache/igd-XXXX`; never `/tmp`) and removes it at the end. Use `--workdir DIR` (a path that does not exist yet) only for a read-only checkout or to choose the directory yourself, e.g. `node examples/loopback-demo.mjs --workdir "$HOME/gd"`. If a run is interrupted, delete the leftover `./.guard-demo` before retrying. It shows the Guard/Broker flow, **not** the OS-user separation. Expected last lines: `observe phase PASS; enforce phase PASS` and `ssh enforce phase PASS`. The plain demo uses a fake approver so it can run unattended; the `--ssh` run uses a real signature and prints the English approval screen (exactly as recorded by `tools/immune-approve.py`) to standard output, like this (excerpt; signature omitted):

```text
Statement sha256: cf04fb6f9d4a36abc5448ba81f7f6bf5eb91b56a8772e901933795374fc244f6
Kind: approve   Environment: E-C
Recipient: discord:trial   kind: partner   display name: Discord #trial (my own server)   scripts: ASCII
Labels: {"c": "confidential", "i": "high"}
Purpose: reply
Reasons: ABOVE_RECIPIENT_CEILING
Expires: 2026-12-05T05:24:40.281Z
Body: (body: 32 chars / 1 lines / sha256 90f3664ed30896b6)
Hello from the Guard ssh sample.
Type every recipient ID exactly, in full (space-separated if more than one):
```

`reasons: ["ABOVE_RECIPIENT_CEILING"]` on the demo card is the policy reason shown there: the Broker target is judged as an outside partner with the lowest (`public`) ceiling, and a confidential body is above it. A Broker-routed send is a card in any case (never `AUTO`), so Guard pauses for explicit human approval rather than sending automatically; `AUTO` is for the Guard-side reads and for the explicit `logged_refs` path of `git.push` (see the MCP guide, section 9).

Next: set up the real two-OS-user arrangement and a real Discord webhook with [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md). That needs `sudo` (to create the second OS user), a Discord server where you can manage webhooks, and changes to your own agent's send tool; its duration has not been measured for a first-time user.

#### Using it with OpenClaw

> **Not verified in a real environment.** Nobody has run OpenClaw together with this Guard. This repository contains **no OpenClaw adapter**. What follows only restates what OpenClaw's own documentation says (read on 2026-12-05; docs change, so re-check the linked pages) and says plainly where the documentation I read does not answer the question.

**What the OpenClaw docs say (each point with its source):**

- OpenClaw's Discord channel connects as a **bot with a bot token** (`channels.discord.token`, or `DISCORD_BOT_TOKEN`), not through a webhook. [Discord channel](https://docs.openclaw.ai/channels/discord). This Guard pack protects a Discord **webhook URL** held by the Broker. A bot token held by the OpenClaw Gateway is a different credential, and this Guard does not hold, hide or gate it.
- OpenClaw has a built-in `message` tool (tool group `group:messaging`), and agents with message-tool access can send across conversations and channel providers by default. [Tool policy](https://docs.openclaw.ai/gateway/config-tools/tool-policy), [Gateway security](https://docs.openclaw.ai/gateway/security). If that tool stays enabled, the agent can send without Guard.
- The global tool policy has `tools.allow` and `tools.deny`; **deny wins**, names are case-insensitive and `*` wildcards work. [Tool policy](https://docs.openclaw.ai/gateway/config-tools/tool-policy).
- Two documented ways to add your own tool: a **plugin** that calls `api.registerTool({name, description, parameters, execute})` and lists the tool in `openclaw.plugin.json` under `contracts.tools` (the plugin APIs are described as experimental) [Building plugins](https://docs.openclaw.ai/plugins/building-plugins); or a **stdio MCP server** defined under `mcp.servers` (`command` / `args`), whose tools are exposed under the `bundle-mcp` plugin id [Configuration: MCP, skills, plugins](https://docs.openclaw.ai/gateway/config-extensions). In sandboxed sessions `tools.sandbox.tools` is an additional allow gate; it must include `bundle-mcp` or `group:plugins` for MCP tools [Tool policy](https://docs.openclaw.ai/gateway/config-tools/tool-policy).
- OpenClaw's security guidance says that for mixed-trust use you should split trust boundaries, "ideally separate OS users or hosts". [Gateway security](https://docs.openclaw.ai/gateway/security).

**The arrangement these facts point to (an inference, not a tested recipe):**

1. Run the Broker as its own OS user, exactly as in the Discord quickstart. The webhook URL and the HMAC key never go into OpenClaw's config, environment or workspace.
2. Add one custom tool (a plugin tool or a stdio MCP server) that calls `guard.call(session, 'http_send', {to, text})` and returns the decision, as `examples/discord-agent-ssh.mjs` does. You write this tool; it is not shipped here.
3. Put `message` (or `group:messaging`) in `tools.deny` so the built-in sender cannot be used instead.
4. The Gateway and everything it spawns (including a stdio MCP server) must run as an OS user that cannot read the Broker's files.

**Not answered by the documentation I read (treat as unknown):**

- Whether OpenClaw's automatic channel replies (the agent's normal answer in the Discord channel, as opposed to a tool call) can be routed through an external gate. If they cannot, Guard cannot stop them.
- Whether denying `message` is enough to close every other send path (for example the host `exec` tool, other plugins or channel plugins, or webhooks configured in OpenClaw). Check `openclaw policy` and `openclaw security audit` ([security index](https://docs.openclaw.ai/gateway/security)) against your own configuration.
- How the Gateway process's OS user is arranged in your install (the docs I read do not give a Guard-specific recipe).
- Behaviour on OpenClaw versions other than the docs' current ones.

Running OpenClaw for real needs things this repository does not need: a Node release that OpenClaw supports (the docs list Node 26 recommended, or 24.22.1+ / 26.12.1+), an API key for a model provider, a Discord application and bot token for the Discord channel, a Gateway process, and many npm dependencies. [Overview](https://docs.openclaw.ai/). Try your tool against the loopback mock receiver first.


### What is verified, and what is not

- **Run and checked:** the two demo commands above from a clean checkout of this repository; and, on one Linux machine with separate OS users (Broker uid and agent uid) and a local mock receiver in place of Discord: the agent user gets `EACCES` on the Broker's config, webhook URL, HMAC key, journal and logs; `observe` sends 0 HTTP requests; an approved send (real `ssh-keygen -Y sign`, `screen_sha256` matched) posts exactly 1 message; a rejected draft is still `DENY` after a Guard restart with 0 HTTP requests.
- **Scope:** Linux, one machine, separate OS users, Discord Webhook, one channel. The approver key is a trial key in test mode (`createSshVerifier({mode:'test'})`, namespace `immune-guard-test-v1`).
- **Not included / not supported:** Slack, email, payments or any other connector; a Broker on a separate machine; production approver mode; attachments and message splitting (messages over 2000 characters are refused); non-Linux systems; a persistent evidence store (rows are in memory unless your host saves them). The internal test suite is not published here.
- **Not claimed:** general production readiness. This is a technical preview verified in a narrow setting. The approval-screen record shows what the owner's tool printed; it does not prove what a person looked at. See "Known limits" in [docs/DISCORD-QUICKSTART.md](docs/DISCORD-QUICKSTART.md).
- Comments inside the pack's source files still contain some internal development notes and non-English text; they do not affect behaviour.

## Try it: Guard CLI (no account, no credential, no network after download)

Requires Node.js 22 or later and npm. Verified on Linux (Node 22.23.4 / npm 10.9.9 and Node 24.22.1 / npm 11.21.1), Windows 11 (Node 24.14.0) and macOS (Apple Silicon, macOS 26.6.2, Node 24.15.0 / npm 11.12.1). Run it in a **new, empty directory**.

The current package is **0.1.0-preview.4** (GitHub prerelease `v0.1.0-preview.4`). If you are on Windows and installed preview.3, upgrade: preview.3 returns `UNRESOLVED` / `GUARD_UNAVAILABLE` for every `guard protect` there (see [Changelog](CHANGELOG.md)).

```sh
mkdir guard-try && cd guard-try
npm init -y >/dev/null    # makes this directory the npm project root (see note below)
curl -LO https://github.com/ORIMUSU/ground-immune-guard/releases/download/v0.1.0-preview.4/ground-immune-guard-0.1.0-preview.4.tgz
echo "6bdc758c1059b2e530393e9f9a61706bbb097410ab88afb80adde55668e88168  ground-immune-guard-0.1.0-preview.4.tgz" | sha256sum -c -
# macOS: same line with "shasum -a 256 -c -" instead of "sha256sum -c -"
# Windows PowerShell: (Get-FileHash -Algorithm SHA256 .\ground-immune-guard-0.1.0-preview.4.tgz).Hash
npm install --offline --ignore-scripts ./ground-immune-guard-0.1.0-preview.4.tgz

./node_modules/.bin/guard --version                      # 0.1.0-preview.4
./node_modules/.bin/guard init ./blocking --limited      # local simulated Broker, no credential
./node_modules/.bin/guard protect ./blocking allowed     # ADMITTED  -> executes once           (exit 0)
./node_modules/.bin/guard protect ./blocking allowed     # replay    -> UNRESOLVED / DECISION_REUSED (exit 4)
./node_modules/.bin/guard protect ./blocking denied      # DENIED    -> OUT_OF_SCOPE, not executed  (exit 3)
./node_modules/.bin/guard protect ./blocking unresolved  # UNRESOLVED -> EVIDENCE_MISSING, not executed (exit 4)
./node_modules/.bin/guard verify ./blocking
```

On Windows, use `.\node_modules\.bin\guard.cmd` instead of `./node_modules/.bin/guard`. If a command fails unexpectedly, run it again with the environment variable `GUARD_DEBUG=1`: the underlying error (`code`, `syscall`, redacted message) is written to stderr; stdout, verdicts and exit codes do not change.

`guard init` needs a directory that does not exist yet: running it a second time on the same directory fails with `UNRESOLVED: local configuration or evidence unavailable` (exit 2; the real cause, `EEXIST`, shows with `GUARD_DEBUG=1`) — use a new directory. `guard --help` prints usage and exits 2, and `guard status` / `doctor` report the most recent decision, so they show `UNRESOLVED` after the `unresolved` example; both are expected. `sha256sum -c SHA256SUMS` inside the git clone also lists the release tarballs, which are not in the clone: use `sha256sum -c --ignore-missing SHA256SUMS`.

Then try the default observe-only mode: `./node_modules/.bin/guard init ./shadow` and the same `protect` calls against `./shadow` — the decisions are reported with `outcome: OBSERVED`, nothing executes, and every verdict exits 0 (add `--fail-on-verdict` to get 3/4 in SHADOW, e.g. for a CI check). Output formats, `status` and exit codes are explained in [docs/EXPLAIN.md](docs/EXPLAIN.md).

To see post-admission substitution stopped by preview Broker binding, run `node node_modules/@ground/immune-guard/examples/tamper-after-approval.mjs` in the same project (LIMITED_BLOCKING only; default SHADOW does not exercise this path).

> **Why `npm init -y`?** Without a `package.json` in the current directory, npm installs into the nearest parent directory that has a `package.json` or `node_modules`. `./node_modules/.bin/guard` is then missing (exit 127). To add Guard to an existing project instead, run the `npm install` line from that project's root.

These commands use local, non-production authority and a simulated Broker; no credential or network transport is created. Follow [Quickstart](QUICKSTART.md) for JavaScript/TypeScript, and [GitHub](docs/GITHUB.md) for metadata mapping and the separate deployment qualification required before enforcement.

## Preview boundaries

- **Included:** intent evaluation, scope binding, local evidence, a local CLI, GitHub metadata mapping, and preview Broker binding that rejects a changed operation after admission (LIMITED_BLOCKING).
- **Not included (Guard package):** a dedicated Broker host, credential provisioning, a real GitHub write transport, and the Recovery, Governance and Adaptive layers of Full IMMUNE.
- **No isolation claim:** the package does not establish physical credential isolation, and in-process binding is not process or OS isolation. A trusted host must own policy, providers, evidence and execution. Separate, later non-production cross-UID evidence ([Verification](docs/VERIFICATION.md)) does not qualify the package for production enforcement.

Read [Security Model](docs/SECURITY-MODEL.md), [Threat Model](docs/THREAT-MODEL.md), [Limitations](docs/LIMITATIONS.md) and [Data Handling](docs/PRIVACY.md). [API](docs/API.md) is a preview surface, not a promise of permanent compatibility.

## Where this is going

Guard is the published entry point. Full IMMUNE, a broader unpublished system, is not in this repository. That system contains separate Recovery, Governance and Adaptive mechanisms. They address authority lifecycle, incident and requirement evidence, independent verification, delegated promotion and recovery controls, and each needs its own trust roots, policies, evidence contracts and validation. See [Beyond the default Guard](docs/ADVANCED.md). Nothing in this preview activates those layers.

In the intended enforcement deployment, a separately deployed Broker on a dedicated credential-holding host is the only component that holds the write credential; it receives only ADMITTED operations, and decisions and results are kept as local hash-chained evidence. The Guard CLI package still ships only a simulated in-process Broker. The Discord pack adds a real out-of-process Broker on Linux (one machine, one Discord channel, OS-user separation); physical qualification of a dedicated-host deployment, and general production readiness, are not yet verified.

A historical local baseline ran 430 Full IMMUNE tests ([Metrics](docs/METRICS.md)); that is evidence of regression coverage, not of real hostile-production performance. None of it has been demonstrated in production.

## Contact

Security reports: **security@orimusu.com**; see [reporting policy](SECURITY.md). Do not file sensitive vulnerability details in public issues.

Questions, feedback and Shadow Pilot requests: open a [GitHub Discussion](https://github.com/ORIMUSU/ground-immune-guard/discussions), or email **immune@orimusu.com**. Start a pilot with one narrowly scoped operation and measure setup friction, decisions and latency before considering enforcement.

## Contributing

Please read [CONTRIBUTING](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) before opening an issue or pull request. A short [roadmap](ROADMAP.md) states direction without promising dates or features.

## License

This Technical Preview is licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE). This summary is for convenience and is not legal advice.

- You may use, modify, and redistribute the Work under the terms of Apache-2.0, including for commercial purposes.
- A patent license is included, subject to the patent-retaliation clause in the License.
- There is no evaluation-period limit and no "not open source" restriction in this license.
- This git repository does not include the TypeScript sources of the installable package; the release tarball contains them alongside the readable ESM build in `dist/`. Third-party components remain under their own terms; see `THIRD-PARTY-NOTICES.txt`.

The approved preview distribution route is a public GitHub repository plus a GitHub Release containing the frozen tarball. npm registry publication is not part of this preview. Integrity is published through `SHA256SUMS` and `sbom.json`; the preview is **not cryptographically signed or attested**.

## What this repository contains

This repository contains reviewed documentation, examples, packaging scripts and community files. Installable tarballs are attached to [GitHub Releases](https://github.com/ORIMUSU/ground-immune-guard/releases) and their SHA-256 digests are listed in `SHA256SUMS`. Apart from the Discord pack and the MCP shell, it contains no source from the private development repository; it contains no private history, no private host evidence and no deployment credentials.

See [Verification](docs/VERIFICATION.md), [Architecture](docs/ARCHITECTURE.md), [Changelog](CHANGELOG.md), `release-manifest.json`, `SHA256SUMS` and `sbom.json`.

[Advanced capabilities](docs/ADVANCED.md) are separate from the default Guard preview and are not in this repository.

Developed by **Shunsaku Yasutake** at ORIMUSU Inc.
