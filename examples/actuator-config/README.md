# Broker actuator configs (examples)

Each file is an allowlist the Broker owner writes as `<Broker state dir>/actuator-config/<op_kind>.json` (mode 0600, owned by the Broker user). The agent can only name ids listed here; URLs and token files stay inside the Broker.

- `slack.post.json.example`: channel ids the agent may post to (`slack_post`, target `slack:<id>`).
- `resource.delete.json.example`: resources that may be deleted (`db:`, `bucket:`, `branch:`) and the largest count estimate accepted for each (`resource_delete`).
- `git.push.json.example`: the refs the agent may push (`git_push`, target `git:<ref>`), with the optional branch policy: `logged_refs` (pushes that skip the owner card but are always written to the journal; default none; for `git_push` through the MCP shell the Broker's top-level `logged_push_uids` must also list the shell's uid) and `protected_refs`. `refs/heads/main`, `master`, `release/*` and `refs/tags/*` can never be logged; see `docs/MCP-QUICKSTART.md` section 9.
- `authority.grant.json.example`: grant targets (`apikey:`, `oauth:`, `iam:`), the principals and scopes allowed for each, and the TTL cap (never above 30 days) (`authority_grant`).

In this release candidate these three operations talk to a loopback (`127.0.0.1`) API only, like the other HTTP-based operations.
