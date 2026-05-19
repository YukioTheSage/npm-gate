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
