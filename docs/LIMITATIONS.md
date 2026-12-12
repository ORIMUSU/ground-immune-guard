# Known limitations

- Technical Preview; not production-certified, formally verified or a comprehensive security product.
- No dedicated Broker host, remote credential setup, real GitHub executor or hosted Admission service is bundled.
- Physical credential isolation and real GitHub App credential-gated enforcement are NOT YET VERIFIED for this preview. Existing controlled Git push evidence used a bypassable wrapper.
- Credential separation depends on trusted deployment. The same user/process controlling Agent and Broker can defeat the boundary. Root-level Broker host or remote administrator compromise is outside the claim.
- GitHub App write permissions apply at repository granularity; remote branch rules and additional branch exposure require review.
- Caller identity must be authenticated independently. Policy and evidence cannot be accepted solely because the Agent asserts them. Scope admission does not analyze full source semantics or all prompt injections.
- Process-local permits cannot be sent across a network as a production authorization protocol.
- Local evidence is not externally notarized. Trusted-storage rollback or deletion is not fully prevented. Keep durable state and reconcile unknown outcomes; fail-closed behavior can reduce availability.
- Hostile real-world attack validation is limited. Controlled small samples do not establish general false-positive rates or attack detection coverage.
- Adaptive, Recovery and Governance belong to Full IMMUNE. They are not in this repository and are not loaded by the default Guard package. Advanced formats remain separate, with separate compatibility and deployment review.
- Start in Shadow. Enforcement requires explicit configuration, qualified infrastructure and human approval. No automatic promotion, scope expansion or credential provisioning is supplied.
- Distribution is GitHub-only (public repository plus GitHub prerelease tarball); there is no npm registry package. Integrity is SHA-256 plus SBOM only; the preview is not cryptographically signed or attested.
- Licensed under the Apache License 2.0; see [LICENSE](../LICENSE) and [NOTICE](../NOTICE). Physical and real-credential qualification remains required before any enforcement use.
- The installable package ships a readable ESM build in `dist/`. The original TypeScript sources used to produce that build are not in this repository.
- The in-process "delegated" and "verified task" marks can be broken by code that runs before the Guard in the same process: the host itself, `--import`, or `NODE_OPTIONS`. Treat such code as inside the trust boundary. Only the Broker holds the keys and executes; what is protected is the Broker's keys and the Broker's delegation check in `actuate`. The Guard's checks of the built-ins it relies on (native at load, not replaced later; otherwise `DELEGATION_BRAND_TAMPERED`) are a cheap hardening, not a boundary.
- Real file operations go only through the Broker's `actuate` path (`file.write` / `file.move` / `file.delete`). `createGuard({fileActuator})` is for existing tests.

Later, separate dummy-credential cross-UID evidence is bounded in [VERIFICATION.md](VERIFICATION.md). It does not change the bundled package or satisfy real-credential/deployment qualification.

The separate Discord Webhook pack (see the [README](../README.md#new-discord-webhook-broker-pack-linux-preview)) has its own scope and limits in [DISCORD-QUICKSTART.md](DISCORD-QUICKSTART.md#known-limits-short-honest); the statements above describe the Guard package.
