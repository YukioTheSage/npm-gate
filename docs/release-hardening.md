# Release Hardening

Before publishing npm-gate, verify that runtime dependencies have an exact published dependency tree:

```sh
pnpm run release:verify-deps
```

The release check requires `npm-shrinkwrap.json` when runtime dependencies exist. npm publishes shrinkwrap files with packages and uses them to define the install tree for consumers.

Refresh `npm-shrinkwrap.json` only in a reviewed release workflow with lifecycle scripts disabled. Do not use dependency refreshes as part of unrelated feature work, and review any shrinkwrap diff as release-critical supply-chain metadata.

The pack smoke runs the same verification before `pnpm pack`, so release artifacts fail early if the exact dependency strategy is missing.

For production beta readiness, run the full release gate from the built CLI:

```sh
pnpm release:beta:verify
```

That script runs `pnpm typecheck`, `pnpm lint`, `pnpm test`, `pnpm build`, `pnpm smoke:pack`, and then `node dist/index.js ci --release-audit --json`. The final report is written to a temporary `npm-gate-beta-release-*` directory and should not be committed.

If the built release gate produces only reviewed package artifact blockers, create `.npm-gate/release-baseline.json` with `npm-gate baseline create --from-report <report> --reason <ticket-or-review>`. The committed baseline is exact and temporary: default expiry is 30 days, and any package version, tarball hash, finding ID, or matched-signal change blocks again. Do not baseline timeout, intelligence, integrity, uninspectable artifact, lockfile, workflow, environment, project-source, or source-verification findings.
