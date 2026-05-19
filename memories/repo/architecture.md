### npm-gate repository shape

- Purpose: defensive npm supply-chain security CLI that gates install, scan, CI, emergency, and reporting workflows.
- Entry point: `src/cli/index.ts` registers command modules and maps errors to exit codes.
- Core orchestration: `src/core/engine.ts` loads config, discovers/evaluates candidates, runs analyzers, applies allowlists/exceptions, and creates reports.
- Policy: `src/policy/policy-engine.ts` turns `RiskSignal` objects into findings; package allowlists never authorize lifecycle execution; script allowlists require exact hashes.
- Analyzers: `src/analyzers/*` cover lifecycle scripts, manifest diffs, tarball contents, local/remote sources, lockfiles, workflows, provenance, signatures, source verification, credentials, frontend runtime, advisories, and emergency denylist.
- IO boundaries: `src/registry/*` fetches metadata/tarballs with cache and safe tar handling; `src/utils/exec.ts` runs child commands without shell expansion and redacts secrets.
- Docs added: `docs/code-reference.md`, `docs/feature-reference.md`, and `docs/testing-reference.md` are now the durable source, feature, and test coverage maps.

### Verification preference

- For real release-gate behavior, live dependency/artifact scans, or beta verification that exercises registry/cache/environment effects, prefer running the built CLI inside Docker. Keep ordinary unit and mocked integration tests local unless the behavior under test depends on the real external environment.
