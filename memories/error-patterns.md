### [CLI] Markdown docs need Prettier wrapping after large manual edits

- Trigger: `pnpm exec prettier --check README.md docs\architecture.md docs\code-reference.md docs\feature-reference.md docs\testing-reference.md`
- Error: Prettier warned on `docs/feature-reference.md` and `docs/testing-reference.md`.
- Root cause: large Markdown tables and prose were added before formatter normalization.
- Fix: ran `pnpm exec prettier --write README.md docs\architecture.md docs\code-reference.md docs\feature-reference.md docs\testing-reference.md`, then reran the check.
- Rule: after adding large Markdown docs, run Prettier write before the final check.

### [SYNTAX] PowerShell foreach output must be collected before piping

- Trigger: `foreach (...) { ... } | Format-Table`
- Error: `An empty pipe element is not allowed.`
- Root cause: PowerShell statement output cannot be piped directly unless wrapped/assigned.
- Fix: assign `foreach` output to a variable, then pipe the variable.
- Rule: use `$rows = foreach (...) { ... }; $rows | Format-Table` for table projections.

### [GIT] Quote stash refs in PowerShell

- Trigger: `git stash apply stash@{0}`
- Error: `error: unknown switch 'e'`
- Root cause: PowerShell parses the braces in an unquoted stash ref before Git receives it.
- Fix: quote the ref, for example `git stash apply "stash@{0}"`.
- Rule: always quote Git refs that contain `{}` in PowerShell.

### [BUILD] Docker Corepack pnpm shim missing in nested scripts

- Trigger: `docker run ... node:22-bookworm corepack pnpm smoke:pack`
- Error: `pnpm pack ... failed with code ENOENT`
- Root cause: `corepack pnpm <script>` can run the top-level script, but nested Node scripts that spawn `pnpm` need a `pnpm` shim on `PATH`.
- Fix: run container commands through `bash -lc "corepack enable && pnpm <script>"` when the script internally spawns `pnpm`.
- Rule: for Docker verification of pnpm scripts that call pnpm recursively, enable Corepack in the container before invoking `pnpm`.
