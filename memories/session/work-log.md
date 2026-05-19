### 2026-05-18 Documentation coverage pass

- Files touched: `README.md`, `docs/architecture.md`, `docs/code-reference.md`, `docs/feature-reference.md`, `docs/testing-reference.md`, `memories/error-patterns.md`, `memories/repo/architecture.md`, `memories/session/work-log.md`.
- Key decisions: added separate exhaustive references instead of overloading README; linked them from README and architecture.
- Current state: docs cover source file/function responsibilities, feature-to-implementation mapping, and unit/integration test coverage.
- Verification: `pnpm exec prettier --check README.md docs\architecture.md docs\code-reference.md docs\feature-reference.md docs\testing-reference.md`, `pnpm typecheck`, and `pnpm lint` passed.
- Pending: `pnpm test`, `pnpm build`, and `pnpm smoke:pack` were not run because this was documentation-only.

### 2026-05-18 Unit coverage assessment

- Files touched: `memories/error-patterns.md`, `memories/session/work-log.md`.
- Key decisions: current `pnpm test:coverage` passed at 80.76% lines/statements; 85% needs 272 more covered lines.
- Current state: small low-coverage targets (`scan.ts`, `policy.ts`, `allow.ts`, `doctor.ts`, sandbox helpers, `osv-client.ts`, `npm-runner.ts`, `severity.ts`, `errors.ts`) have 286 missing lines combined, enough to reach roughly 85.22% if fully covered.
- Pending: no test files changed yet; implementation would add focused unit tests using existing Commander/mock patterns.

### 2026-05-18 Quick-win unit coverage implementation

- Files touched: `tests/unit/cli-index.test.ts`, `tests/unit/npm-runner.test.ts`, `tests/unit/osv-client.test.ts`, `tests/unit/quick-win-commands.test.ts`, `tests/unit/quick-win-helpers.test.ts`, `memories/session/work-log.md`.
- Key decisions: covered CLI registration/action paths and small helpers with mocked boundaries; no production code or dependencies changed.
- Current state: `pnpm test:coverage` now passes with 156 tests and 85.21% lines/statements, 91.52% functions, 77.26% branches.
- Verification: `pnpm test:coverage`, `pnpm typecheck`, `pnpm lint`, and `pnpm exec prettier --check tests/unit/cli-index.test.ts tests/unit/npm-runner.test.ts tests/unit/osv-client.test.ts tests/unit/quick-win-commands.test.ts tests/unit/quick-win-helpers.test.ts` passed.
- Pending: 90% line coverage still requires deeper tests around `engine.ts`, source/local analyzers, registry client, and script allowlist.

### 2026-05-18 Unit coverage to 90%

- Files touched: `tests/unit/source-verification-analyzer.test.ts`, `tests/unit/local-source-analyzer.test.ts`, `tests/unit/registry-client.test.ts`, `tests/unit/script-allowlist.test.ts`, `tests/unit/behavior-rules.test.ts`, `tests/unit/engine-scenarios.test.ts`.
- Key decisions: added tests only, with mocked GitHub/registry boundaries and local inert tarball fixtures; no production behavior or dependencies changed.
- Current state: `pnpm test:coverage` passes with 190 tests and 90.42% lines/statements, 95.93% functions, 79.21% branches.
- Verification: focused Vitest command, `pnpm test:coverage`, `pnpm typecheck`, `pnpm lint`, and the planned Prettier check passed after formatting.
- Pending: no required follow-up for the 90% line/statements target; branch coverage remains below 90 by design.

### 2026-05-19 Merge all branches into main

- Files touched: git history on `main`; restored pre-existing dirty worktree changes afterward; updated `memories/error-patterns.md` and `memories/session/work-log.md`.
- Key decisions: stashed dirty work before switching branches; used an `ours` merge to record `codex/production-readiness` and `codex/fix-dependabot-reports` because their patch IDs were already present on `main`; merged `origin/dependabot/npm_and_yarn/typescript-6.0.3` normally.
- Current state: `main` is ahead of `origin/main` by merge commits and reports no local or remote refs unmerged; the pre-existing uncommitted work is restored on `main`.
- Verification: `git branch --no-merged main`, `git branch -r --no-merged main`, `git ls-files -u`, `pnpm typecheck`, `pnpm lint`, `pnpm test`, `pnpm build`, and `pnpm smoke:pack` passed.
- Pending: local `node_modules` still has TypeScript 5.9.3, so the TypeScript 6.0.3 dependency bump was not verified against an installed TS 6 tree.
