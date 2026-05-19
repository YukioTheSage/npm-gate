# Code Reference

This document is the source-level map for npm-gate. It covers the TypeScript source, runtime helper scripts, exported contracts, private helper functions, and the feature responsibility of each file. Generated artifacts, coverage output, dependency caches, `node_modules`, and inert test fixtures are intentionally excluded.

Use this with [feature-reference.md](feature-reference.md) for user-visible behavior and [testing-reference.md](testing-reference.md) for validation coverage.

## CLI Entry Points

### `src/cli/index.ts`

Creates the root `commander` program, sets name, version, and description, registers every command module, enables `exitOverride`, and maps thrown errors to exit codes.

- `program`: root `Command` instance for the `npm-gate` binary.
- Registered command groups: `install`, `add`, `ci`, `scan`, `report`, `policy`, `config`, `allow`, `audit`, `doctor`, `explain`, and `emergency`.
- Error behavior: help and version exits become `0`; `ZodError` exits become `3`; other command errors use their `exitCode` field or fall back to `2`.

### `src/cli/ci-bypass-guard.ts`

Guards against disabling enforcement in CI or release contexts.

- `truthy`: accepted truth values for environment flags: `1`, `true`, and `yes`.
- `isTruthy(value)`: normalizes a string environment value into a boolean.
- `isCiOrReleaseEnv(env)`: returns true for `CI`, `GITHUB_ACTIONS`, `NPM_GATE_RELEASE`, `RELEASE`, or `CI_RELEASE`.
- `assertModeOffAllowed(env)`: throws when `NPM_GATE_MODE=off` is used in CI or release environments.

## CLI Commands

### `src/cli/commands/install.ts`

Implements the install-like command wrapper for `npm-gate install` and `npm-gate add`.

- `InstallOptions`: parsed CLI flags for dry run, JSON output, strict behavior, no-execute mode, sandbox modes, production profile, package-manager override, and policy-mode override.
- `candidatesFromCommand(command, packages)`: classifies npm-style positional arguments into `PackageCandidate` records.
- `withIgnoreScripts(args)`: appends `--ignore-scripts` unless the caller already supplied it.
- `registerInstallLike(program, command, description)`: wires a single install-like command, evaluates candidates or scans the project, prints the report, exits early for failures or dry-run modes, delegates with sandbox environment when requested, and otherwise delegates to npm or pnpm.
- `registerInstallCommands(program)`: registers both `install` and `add`.

### `src/cli/commands/scan.ts`

Registers project scans and report generation.

- `registerScanCommand(program)`: adds `scan` and `report`.
- `scan`: scans manifests, lockfiles, optional tarballs, optional deep transitive tarballs, production profile, strict mode, and explicit policy modes.
- `report`: scans the project and formats output as console, JSON, or SARIF.

### `src/cli/commands/ci.ts`

Registers the production CI gate.

- `registerCiCommand(program)`: adds `ci`, forces `NPM_GATE_MODE=ci`, strict policy mode, production profile, direct tarball inspection, and baseline lockfile comparison options.
- `--release-audit`: enables deep transitive tarball inspection in addition to normal production checks.
- `--sarif`: prints SARIF instead of console or JSON.

### `src/cli/commands/policy.ts`

Registers policy and config subcommands.

- `registerPolicyCommand(program)`: creates the `policy` command group.
- `policy init`: writes `npm-gate.config.json` using `defaultConfigJson`; refuses to overwrite an existing file.
- `policy explain <package>`: evaluates a registry package reference and prints the resulting report.
- `registerConfigCommand(program)`: creates the `config` command group.
- `config show`: prints resolved config, source, path, runtime mode, and policy mode.

### `src/cli/commands/allow.ts`

Registers package allowlist creation.

- `registerAllowCommand(program)`: parses a registry package reference, requires `--reason`, optionally stores `--expires-at`, records the current OS username and timestamp, and appends the entry through `writeAllowlistEntry`.

### `src/cli/commands/audit.ts`

Combines local `npm audit` output with npm-gate scanning.

- `registerAuditCommand(program)`: runs `npm audit --json`, parses advisory records when stdout is available, warns on audit command failures without JSON, then runs `scanProject` with injected advisories.

### `src/cli/commands/doctor.ts`

Prints local diagnostic metadata.

- `registerDoctorCommand(program)`: loads config and prints Node version, runtime mode, config source, config path, and the redaction status.

### `src/cli/commands/explain.ts`

Provides response guidance for finding IDs.

- `Explanation`: static title, meaning, and remediation contract.
- `explanations`: curated finding explanations for tarball inspection, integrity mismatch, workflow risks, lockfile risks, and unavailable intelligence.
- `explainFindingId(findingId)`: extracts the signal ID before `:`, looks up curated guidance, and falls back to generic block response guidance.
- `registerExplainCommand(program)`: registers `explain <finding-id>` and prints the explanation.

### `src/cli/commands/emergency.ts`

Runs incident-response scans.

- `renderChecklist()`: renders credential-rotation and CI-cleanup tasks from `createEmergencyChecklist`.
- `registerEmergencyCommand(program)`: runs `scanProject` with strict emergency policy and production profile, prints JSON or console output, and fails on non-allow findings.

## Core Orchestration

### `src/core/types.ts`

Defines the shared data contracts used across the CLI, analyzers, policy, reporting, registry, and tests.

- Runtime and policy unions: `RuntimeMode`, `DecisionKind`, `Severity`, `PolicyProfile`, `PolicyMode`, `IntelligenceSource`, `RiskCategory`, and `ProvenanceStatus`.
- Evidence and risk types: `Evidence`, `RiskSignal`, `AdvisoryInput`, `PackageCandidate`, `PackageManifest`, `PackageMetadata`, and `TarballEntry`.
- External interfaces: `RegistryClient`, `IntelligenceClient`, `SourceVerifier`, and `SignatureVerifier` references.
- Policy and config contracts: `PolicyConfig`, `LoadedConfig`, `EmergencyDenylistEntry`, `ExpectedProvenanceRule`, `TrustedPublishingRule`, `SignedIncidentFeedConfig`, `SourceVerificationConfig`, and `SourceVerificationRule`.
- Report contracts: `PackageFinding`, `ScanReportInput`, `ScanReport`, and `ScanProjectOptions`.

### `src/core/engine.ts`

This is the scan orchestrator. It loads configuration, resolves candidates, invokes analyzers, applies allowlists and exceptions, evaluates policy, and returns a JSON-compatible report.

- `EvaluationContext`: per-scan shared state for loaded config, intelligence clients, tarball cache, intelligence failures, signed feed memoization, transitive dedupe, script allowlist, source verifier, and signature verifier.
- `EvaluatedPackage`: candidate plus raw risk signals and optional integrity/hash evidence before policy decisions.
- `readLocalAdvisories(cwd)`: loads `npm-gate-advisories.json` when present.
- `configuredSignedIncidentFeeds(options, loaded)`: selects signed feed config from explicit options or resolved policy.
- `loadConfiguredSignedIncidentAdvisories(options, context)`: loads verified signed feeds and records fail-closed intelligence signals when `signed-feed` is required.
- `signedIncidentAdvisories(options, context)`: memoizes signed incident advisories for the scan.
- `combinedAdvisories(options, context)`: merges local feed, signed feeds, and explicitly injected advisory records.
- `configProfile(options)`: maps production scans to the `production` profile.
- `mapWithConcurrency(values, concurrency, mapper)`: bounded async mapper for package evaluation.
- `projectCandidates(cwd)`: reads `package.json` dependencies and lockfile candidates, dedupes by name and version/spec, and avoids lockfile-only transitives when direct manifest dependencies are known.
- `nameConfusionSignal(candidate, protectedNames)`: converts typosquat/name-confusion findings into risk signals.
- `gitDependencySignal(candidate)`: flags direct Git dependency specs without cloning them.
- `configuredSourceVerificationSignals(manifest, context)`: runs source verification rules matching the package.
- `signatureVerificationEnabled(loaded)`: checks whether signature verification is configured or required.
- `configuredSignatureVerificationSignals(packageName, version, options, context)`: runs the configured signature verifier and converts results to policy signals.
- `evaluateCandidate(candidate, registry, options, context)`: evaluates one direct candidate across local-source handling, Git policy, registry metadata, lifecycle scripts, manifest behavior, dependency deltas, release age, name confusion, advisories, intelligence, provenance, source verification, signatures, tarball inspection, artifact diffing, low version history, and optional transitive closure.
- `evidenceValueWithDependencyPath(value, dependencyPath)`: augments evidence values with dependency-path context.
- `withDependencyPath(signals, dependencyPath)`: attaches a dependency path to signals and their evidence.
- `withCandidateDependencyPath(candidate, signals)`: applies dependency paths from lockfile candidates.
- `dependencyClosureUninspectable(candidate, error)`: creates a fail-closed signal when transitive dependency traversal fails.
- `evaluateTransitiveDependencies(rootManifest, registry, options, context)`: resolves direct and optional dependencies breadth-first, dedupes visited packages, enforces `maxDependencyClosurePackages`, evaluates each transitive package, and preserves dependency paths.
- `requiredIntelligenceUnavailable(source, error)`: emits a non-overridable high-severity signal for required source outages.
- `intelligenceSignals(context, requiredSources, name, version)`: queries optional OSV intelligence and fails closed only when OSV is required.
- `registryTarballUninspectable(message, value)`: emits a non-overridable tarball inspection failure.
- `inspectedPackageSize(inspection)`: sums inspected tarball entry sizes.
- `registryTarballInspection(input)`: fetches, caches, inspects, and validates a registry package tarball, including manifest behavior checks from the tarball manifest.
- `previousRegistryTarballInspection(input)`: attempts previous-version tarball inspection for artifact diff evidence.
- `approvedRegistryHosts(policyHosts, env)`: combines policy-approved registry hosts with the active npm registry host.
- `projectPolicySignals(options, loaded)`: adds project-level lockfile, runtime-source, GitHub workflow, and credential-exposure findings.
- `evaluatePackages(options)`: top-level package evaluation API for explicit candidates; loads config, registry, allowlists, exceptions, analyzers, verifiers, project-level signals, and returns `createJsonReport`.
- `scanProject(options)`: discovers candidates from the current project and delegates to `evaluatePackages`.
- `readProjectPackageJson(cwd)`: reads the project manifest if present.

### `src/core/decision.ts`

Maps decisions to command exit semantics.

- `shouldFail(decision, strict)`: fails blocks always; fails warnings and manual review only under strict exit semantics.
- `effectiveDecision(finding)`: treats suppressed findings as `allow`.
- `exitCodeForFindings(findings, strict)`: returns `1` when any unsuppressed finding should fail.
- `strictExitForReport(report, strict)`: enables strict exit behavior for explicit strict, strict policy mode, and emergency policy mode.

### `src/core/risk-score.ts`

Aggregates weighted risk signals.

- `severityRank`: ordering used for maximum severity calculations.
- `severityFromScore(score)`: maps aggregate numeric score to severity.
- `maxSeverity(severities)`: returns the highest severity in a list.
- `scoreSignals(signals)`: sums non-negative signal scores, caps at `100`, and combines score-derived severity with signal severities.

## Configuration

### `src/config/default-policy.ts`

- `defaultPolicy`: baseline balanced policy. It blocks lifecycle scripts, Git dependencies, suspicious name confusion, known malicious advisories, CI new package names, credential harvesting, and install downloaders while leaving provenance, trusted publishing, signatures, tarball inspection, transitive inspection, workflow SHA pinning, and release-cache blocking opt-in unless production profile is selected.

### `src/config/schema.ts`

Validates JSON config with `zod`.

- `runtimeModeSchema`: `off`, `warn`, `block`, or `ci`.
- `policyProfileSchema`: `default`, `production`, or `audit-only`.
- `policyModeSchema`: `balanced`, `strict`, or `emergency`.
- `intelligenceSourceSchema`: `npm-audit`, `osv`, `local`, or `signed-feed`.
- `policySchema`: strict config object with defaults for every `PolicyConfig` field, including signed feeds, trusted publishing, source verification, emergency denylists, and workflow flags.
- `PolicyConfigInput`: raw input type accepted by `policySchema`.

### `src/config/config-loader.ts`

Finds, validates, and merges configuration.

- `LoadConfigOptions`: cwd, environment, optional forced profile, and optional forced policy mode.
- `CONFIG_FILE`: `npm-gate.config.json`.
- `readJson(path)`: parses a JSON file.
- `findConfig(start)`: walks upward from cwd until config is found or filesystem root is reached.
- `resolveMode(env)`: parses `NPM_GATE_MODE`, defaulting to `warn`.
- `resolvePolicyMode(options, profile, configuredPolicyMode, runtimeMode)`: applies explicit policy mode, environment override, CI/production strict defaults, or configured mode.
- `profileDefaults(profile)`: overlays production or audit-only hardening defaults.
- `loadConfig(options)`: returns `LoadedConfig` with merged defaults, file config, profile defaults, runtime mode, policy mode, and source metadata.
- `defaultConfigJson()`: serializes `defaultPolicy` for `policy init`.

## Analyzers

### `src/analyzers/advisory-analyzer.ts`

Loads and normalizes local, signed, OSV, and npm-audit advisory records.

- `AdvisoryRecord`: alias for `AdvisoryInput`.
- `AdvisoryFeed`: parsed `{ packages: [...] }` feed shape.
- `loadLocalAdvisoryFeed(path)`: reads and validates a local advisory JSON file.
- `versionMatches(version, pattern)`: checks exact versions or semver ranges.
- `matchLocalAdvisories(feed, name, version)`: selects advisory records matching package name and optional version.
- `advisorySignals(records)`: converts malicious records to non-overridable block signals and vulnerabilities to reviewable risk.
- `parseNpmAuditJson(raw)`: converts `npm audit --json` vulnerability output into advisory records.

### `src/analyzers/manifest-analyzer.ts`

Reads and diffs package manifests.

- `dependencySections`: manifest dependency sections inspected by the tool.
- `DependencyRef`: normalized dependency reference with section, name, and spec.
- `ManifestDiff`: lifecycle, dependency, Git switch, and watched-field changes between versions.
- `readPackageManifest(path)`: reads a JSON package manifest.
- `dependenciesInSection(manifest, section)`: normalizes object and array dependency sections.
- `collectManifestDependencies(manifest)`: flattens all supported dependency sections.
- `diffManifests(previousManifest, currentManifest)`: detects newly added dependencies, Git dependency switches, new lifecycle scripts, and watched metadata changes.

### `src/analyzers/lifecycle-script-analyzer.ts`

Detects install-time and packaging lifecycle execution risk from manifest scripts.

- `lifecycleScriptNames`: canonical lifecycle hooks inspected directly.
- `lifecycleVariantPattern`: suspicious `pre*` and `post*` lifecycle variants.
- `lifecycleRiskPatterns`: high-risk command patterns for pipes, downloaders, PowerShell, global installs, chmod execution, package-manager recursion, Bun bootstrap, native binaries, Windows native loaders, obfuscation, and shell interpreters.
- `detectLifecycleScripts(manifest)`: returns lifecycle scripts without executing them.
- `detectNewLifecycleScripts(previousManifest, currentManifest)`: returns lifecycle scripts present only in the current manifest.
- `lifecycleSignals(manifest, previous)`: emits lifecycle presence, new lifecycle, and high-risk command-pattern signals.

### `src/analyzers/behavior-rules.ts`

Applies general manifest behavior rules.

- `manifestBehaviorSignals(manifest)`: flags Git dependency specs and missing repository metadata.

### `src/analyzers/dependency-diff-analyzer.ts`

Turns manifest diffs into dependency and metadata risk signals.

- `dependencyDiffSignals(previous, current)`: reports new dependencies, patch/minor dependency additions requiring review, Git dependency switches, and watched metadata changes.

### `src/analyzers/artifact-diff-analyzer.ts`

Compares package metadata and tarball contents between versions.

- `ArtifactDiffInput`: current/previous manifests, tarball entries, sizes, source-tag evidence, and previous-tarball failure reason.
- `manifestIdentity(manifest)`: formats `name@version`.
- `repositoryValue(manifest)`: serializes repository metadata for comparison.
- `entryMap(entries)`: indexes tarball entries by path.
- `signal(...)`: shared artifact-diff signal builder.
- `artifactDiffSignals(input)`: flags repository changes, new binary or shell files, suspicious package size and file-count increases in patch/minor releases, tarball/source mismatch, and previous-tarball unavailability.

### `src/analyzers/tarball-static-analyzer.ts`

Performs static checks on tarball entry paths and bounded text samples.

- Pattern constants: hidden directories, binary extensions, script extensions, executable text extensions, credential-harvesting patterns, install downloader patterns, network exfiltration, child process use, process environment reads, obfuscation, and wallet hooks.
- `extension(path)`: returns a lower-cased file extension.
- `assertSafeTarPath(path)`: rejects absolute paths, drive paths, and traversal entries.
- `signal(...)`: builds entry metadata signals.
- `contentSignal(...)`: builds content-pattern signals with matched pattern evidence.
- `firstMatch(sample, patterns)`: returns the first matching pattern label.
- `isExecutableTextExtension(ext)`: checks whether invisible Unicode should be treated as source risk.
- `analyzeTarballEntries(entries)`: validates entry paths and flags hidden directories, binaries, scripts, large JS, invisible Unicode, credential harvesting, install downloaders, process-env/network exfiltration, child-process/network exfiltration, obfuscation, wallet hooks, and frontend runtime risks.

### `src/analyzers/local-source-analyzer.ts`

Inspects direct local and configured-registry tarball sources before npm delegation.

- `LocalSourceAnalysis`: candidate plus signals emitted for direct source analysis.
- `stripLocalPrefix(spec)`: removes `file:` and `link:`.
- `resolvedLocalPath(cwd, spec)`: resolves local paths relative to cwd.
- `normalizeTarPath(path)`: normalizes tar paths to forward slashes.
- `signal(...)`: shared direct-source signal builder.
- `localSourceUninspectable(candidate, error)`: emits fail-closed local-source inspection failure.
- `localSourceManifestMissing(candidate)`: emits missing local `package.json`.
- `localTarballManifestInvalid(candidate, error)`: emits invalid local tarball manifest.
- `unsupportedRemoteTarball(candidate)`: blocks remote tarballs outside the supported registry path.
- `remoteTarballUninspectable(candidate, error)`: emits remote tarball fetch or inspection failure.
- `remoteTarballManifestMissing(candidate)`: emits missing remote tarball manifest.
- `remoteTarballManifestInvalid(candidate, error)`: emits invalid remote tarball manifest.
- `readJsonManifest(path)`: reads a manifest with a 1 MiB size cap.
- `adoptManifestIdentity(candidate, manifest)`: replaces candidate name/version with manifest identity when available.
- `analyzeLocalDirectory(candidate, cwd)`: reads a local directory `package.json` and analyzes lifecycle and manifest behavior.
- `extractManifestFromTarball(path)`: safely extracts only `package/package.json` from a tarball.
- `analyzeLocalTarball(candidate, cwd)`: statically inspects a local tarball, extracts manifest, and analyzes lifecycle and behavior.
- `isDefaultSupportedRemoteTarballUrl(tarballUrl)`: allows default `https://registry.npmjs.org` tarballs.
- `analyzeRemoteTarball(candidate, registry)`: fetches supported registry tarballs, writes a temporary tarball, inspects it, extracts manifest, and cleans up.
- `analyzeLocalSourceCandidate(candidate, cwd, registry)`: dispatches local directory, local tarball, remote tarball, and unsupported remote tarball handling.

### `src/analyzers/lockfile-analyzer.ts`

Discovers packages from package-lock, npm-shrinkwrap, pnpm-lock, and Yarn v1 locks.

- `depCandidates(dependencies, source)`: converts dependency objects into candidates.
- `packageNameFromNodeModulesPath(path)`: extracts scoped and unscoped package names from `node_modules` paths.
- `packageSegmentsFromNodeModulesPath(path)`: returns every nested package segment in a package-lock path.
- `packageKeyFromSegments(segments)`: rebuilds a package-lock key from package segments.
- `packageLabel(name, version)`: formats dependency path labels.
- `rootDependencyPath(lock)`: returns the root project label when known.
- `dependencyPathForPackageKey(lock, key, entry)`: builds nested package-lock dependency paths.
- `dependencyPathForTopLevelDependency(lock, name, entry)`: builds top-level dependency paths.
- `parsePnpmPackageKey(key)`: parses pnpm package keys, including slash prefixes and peer suffixes.
- `scanPackageLock(cwd)`: reads `package-lock.json` and `npm-shrinkwrap.json`.
- `scanPnpmLock(cwd)`: reads `pnpm-lock.yaml`.
- `scanYarnLock(cwd)`: reads Yarn classic `yarn.lock`.
- `scanLockfiles(cwd)`: combines all lockfile scanners.

### `src/analyzers/lockfile-security-analyzer.ts`

Checks lockfile resolved hosts and integrity changes.

- `LockfileSecurityOptions`: approved hosts and optional baseline paths.
- `packageNameFromNodeModulesPath(path)`: extracts package names from lockfile paths.
- `readPackageLock(path)`: parses package-lock style JSON.
- `resolvedHost(resolved)`: extracts a URL hostname from a resolved tarball URL.
- `packageLockEntries(lock, file)`: normalizes package-lock and shrinkwrap entries.
- `parsePnpmPackageKey(key)`: parses pnpm lock package keys.
- `pnpmLockEntries(path)`: normalizes pnpm lock entries with tarball and integrity evidence.
- `yarnNamesFromHeader(header)`: extracts package names from Yarn classic multi-selector headers.
- `yarnLockEntries(path)`: normalizes Yarn classic entries.
- `currentLockEntries(cwd)`: reads current package-lock, shrinkwrap, pnpm, and Yarn locks.
- `integrityChangeSignals(currentEntries, previousEntries, file)`: flags same-version integrity changes.
- `signal(...)`: shared lockfile signal builder.
- `analyzeLockfileSecurity(cwd, options)`: emits unapproved host and baseline integrity-change signals.

### `src/analyzers/dependency-closure-analyzer.ts`

Resolves transitive dependencies through the registry client.

- `ResolvedDependency`: resolved package, metadata, manifest, and dependency path.
- `ResolveDependencyClosureInput`: root manifest, registry client, and maximum package count.
- `PendingDependency`: queue entry used during traversal.
- `manifestLabel(manifest)`: formats root path labels.
- `dependencyEntries(manifest)`: includes `dependencies` and `optionalDependencies`.
- `resolveDependencyClosure(input)`: breadth-first resolves dependencies, dedupes `name@version`, enforces the package cap, records dependency paths, and enqueues nested dependencies.

### `src/analyzers/release-age-analyzer.ts`

Implements minimum release age checks.

- `releaseAgeSignal(publishedAt, minimumReleaseAgeHours, now)`: returns a warning when a release is younger than policy allows.

### `src/analyzers/name-confusion-analyzer.ts`

Detects typosquat and namespace confusion against protected package names.

- `NameConfusionFinding`: protected target, confidence, explanation, and edit distance.
- `normalize(name)`: removes scope marker, path separators, punctuation, and case.
- `tokens(name)`: splits a package name into normalized tokens.
- `scopeAlias(name)`: maps `@scope/name` to `scope-name`.
- `levenshtein(a, b)`: calculates edit distance.
- `detectNameConfusion(packageName, protectedPackageNames)`: detects normalized equality, scope aliases, edit distance, token reordering, suffix additions, and prefix additions.

### `src/analyzers/provenance-analyzer.ts`

Evaluates npm provenance and trusted publishing evidence as publish-path signals.

- `getProvenanceStatus(manifest)`: returns `verified`, `present-unverified`, `unknown`, or related status from `dist.provenance`.
- `provenanceSignal(manifest, packageName, requiresProvenance)`: emits missing provenance for high-impact packages when required.
- `provenanceObject(manifest)`: extracts object-shaped provenance metadata.
- `expectedProvenanceSignals(manifest, rule)`: compares repository, workflow, ref, and commit subject against configured expectations.
- `trustedPublishingSignals(input)`: validates required or pinned trusted-publishing repository, workflow, and issuer evidence.

### `src/analyzers/signature-analyzer.ts`

Converts registry signature and verifier status into risk signals.

- `getSignatureStatus(manifest)`: detects present, missing, unavailable, or unknown registry signature metadata.
- `signatureSignal(manifest, warnWhenAvailable, requireSignature)`: emits missing signature risk when configured.
- `signatureVerificationSignals(input)`: emits required or optional cryptographic verification failures.

### `src/analyzers/source-verification-analyzer.ts`

Optionally verifies configured GitHub source tags, commits, and manifests.

- `SourceVerificationInput`: package, version, current manifest, configured rule, and verifier.
- `normalizeGitHubRepository(repository)`: accepts `owner/repo`, GitHub HTTPS URLs, and `.git` forms.
- `sourceSignal(...)`: shared source-verification signal builder.
- `tagFromTemplate(template, version)`: substitutes `{version}`.
- `manifestValue(manifest, field)`: serializes watched manifest fields.
- `sourceManifestSignals(input)`: fetches source `package.json`, validates JSON, and compares scripts, dependencies, entrypoints, exports, files, and repository metadata.
- `sourceVerificationSignals(input)`: validates repository, optional tag, optional commit, tag/commit match, and optional source manifest.
- `GitHubSourceVerifier.resolveTagCommit(repository, tag)`: resolves lightweight and annotated Git tags through GitHub API.
- `GitHubSourceVerifier.hasCommit(repository, commit)`: checks commit existence through GitHub API.
- `GitHubSourceVerifier.fetchFile(repository, ref, path)`: fetches repository content and decodes base64 files.
- `githubJson(path)`: low-level GitHub API request helper.

### `src/analyzers/frontend-runtime-analyzer.ts`

Scans tarball text samples for browser runtime risk.

- `patterns`: wallet access, clipboard mutation, transaction mutation, fetch/XHR/WebSocket interception, CDN `latest`, external scripts without SRI, and obfuscation.
- `analyzeFrontendRuntimeEntries(entries)`: emits manual-review frontend runtime signals for matching tarball text.

### `src/analyzers/project-source-analyzer.ts`

Scans local project source for CDN usage that bypasses package-manager gates.

- `sourcePatterns`: source file globs for HTML, JS, TS, frontend frameworks, and MDX.
- `ignoredPaths`: dependency, build, coverage, and cache directories excluded from source scanning.
- `scriptTagPattern`: external script tag matcher.
- `latestUrlPattern`: CDN `@latest` URL matcher.
- `projectRuntimeSignal(input)`: shared project-source signal builder.
- `hasIntegrity(scriptTag)`: checks for SRI.
- `analyzeProjectRuntimeSources(cwd)`: reports CDN latest URLs and external scripts without SRI.

### `src/analyzers/credential-exposure-analyzer.ts`

Reports credential-bearing environment and local path categories without values.

- `CredentialExposureInput`: cwd and environment.
- `envCategories`: npm token, GitHub token, and cloud credential environment groups.
- `signal(category, value)`: emits category-only credential exposure evidence.
- `analyzeCredentialExposure(input)`: checks environment variables, SSH agent, CI context, `.npmrc` auth tokens, and sensitive local directories.

### `src/analyzers/workflow-analyzer.ts`

Scans GitHub Actions workflows for release trust-boundary risks.

- `WorkflowAnalyzerOptions`: SHA pinning and release-cache policy flags.
- Pattern constants: full SHA refs, untrusted contexts, install/build commands, risky installs, publish commands, write permission values, and broad permission keys.
- `workflowSignal(...)`: shared non-overridable workflow risk signal builder.
- `asArray(value)`: normalizes singleton and array YAML values.
- `eventNames(onValue, raw)`: extracts workflow event names, including YAML edge cases.
- `isDangerousTrigger(events)`: detects `pull_request_target` and `workflow_run`.
- `hasUntrustedCheckout(steps)`: detects checkout of untrusted PR or workflow-run refs.
- `usesCache(steps)`: detects `actions/cache` and setup-node cache.
- `downloadsArtifact(steps)`: detects artifact downloads.
- `executesPackageManager(steps)`: detects package manager install, test, build, or run commands.
- `hasRiskyInstall(steps)`: detects installs without `--ignore-scripts`.
- `publishesPackage(steps)`: detects npm or pnpm publish.
- `hasIdTokenWrite(workflowPermissions, jobPermissions)`: detects OIDC token write permission.
- `isSelfHostedRunner(job)`: detects self-hosted runner labels.
- `unpinnedActions(steps)`: lists external actions not pinned to a full commit SHA.
- `broadPermissions(workflowPermissions, jobPermissions)`: lists broad write permissions.
- `analyzeWorkflowFile(cwd, file, options)`: parses one workflow and emits trigger, checkout, cache, artifact, OIDC, self-hosted runner, publish-after-risky-install, token permission, and unpinned-action signals.
- `analyzeGitHubWorkflows(cwd, options)`: scans `.github/workflows/*.{yml,yaml}`.

### `src/analyzers/emergency-analyzer.ts`

Implements local emergency denylist and response guidance.

- `EmergencyChecklist`: credential-rotation and CI-cleanup task lists.
- `versionMatches(version, ranges)`: exact and semver range matching for denylist entries.
- `emergencyDenylistSignals(candidate, denylist, dependencyPath)`: emits critical non-overridable signals for matching known-bad versions and carries dependency paths.
- `createEmergencyChecklist()`: returns reusable incident response tasks.

### `src/analyzers/file-discovery.ts`

- `discoverDependencyFiles(cwd)`: finds dependency manifests and lockfiles with `fast-glob`.

### `src/analyzers/text-content-analyzer.ts`

Detects invisible source control characters.

- `InvisibleUnicodeMatch`: label and code point.
- `invisibleUnicodePatterns`: bidirectional controls, zero-width characters, and variation selectors.
- `firstInvisibleUnicodeMatch(text)`: returns the first invisible Unicode match with code point.

## Policy

### `src/policy/policy-engine.ts`

Turns risk signals into package findings.

- `DecidePackageInput`: candidate, policy, runtime mode, policy mode, signals, strict flag, and allowlist metadata.
- `categoryForSignal(signal)`: derives a `RiskCategory` from explicit metadata or signal ID patterns.
- `isStrictReleaseGate(policy, mode, policyMode)`: detects CI, production, strict, and emergency gates.
- `mustBlockSignal(signal, policy, mode, policyMode)`: encodes non-overridable and mode-specific hard block rules.
- `requiresManualReview(signal, policyMode)`: maps selected signals to manual review unless emergency mode blocks them.
- `remediation(signals)`: dedupes signal remediation and supplies defaults.
- `incidentResponseRemediation(decision)`: adds credential/log review guidance for block decisions.
- `isActionableSignal(signal)`: filters out info-only zero-score evidence.
- `decidePackage(input)`: scores signals, applies mode and policy thresholds, computes decision, enriches finding metadata, builds kill-chain text for blocks, sets allowlist state, and calculates override eligibility.

### `src/policy/allowlist.ts`

Package-name allowlist support. It does not authorize lifecycle scripts.

- `AllowlistEntry`: package, version or range, reason, author, timestamp, optional expiry, and optional ticket.
- `Allowlist.match(packageName, version, now)`: finds non-expired exact or semver-range package approvals.
- `allowlistPath(cwd)`: returns `.npm-gate/allowlist.json`.
- `loadAllowlist(cwd)`: reads `allowlist` or `entries`, otherwise returns an empty store.
- `writeAllowlistEntry(cwd, entry)`: creates `.npm-gate`, appends the entry, and writes JSON.

### `src/policy/script-allowlist.ts`

Narrow lifecycle script hash allowlisting.

- `ScriptAllowlistEntry`: exact package, version, script, command hash, justification, optional integrity, optional tarball hash, and optional expiry.
- `ScriptAllowlistRequest`, `ScriptAllowlistFailure`, `ScriptAllowlistResult`: authorization request and result shapes.
- `hashScriptCommand(command)`: SHA-256 hash of the exact script command.
- `scriptAllowlistPath(cwd)`: returns `.npm-gate/script-allowlist.json`.
- `reasonsForEntry(entry, request)`: explains exact-match failures for package, version, script, command hash, justification, expiry, integrity, and tarball hash.
- `ScriptAllowlist.authorize(request)`: returns the matching entry or near-miss failure reasons.
- `loadScriptAllowlist(cwd)`: reads `scripts`, `allowlist`, or `entries`.
- `scriptFromSignal(signal)`: extracts lifecycle script evidence from a risk signal.
- `applyScriptAllowlist(input)`: removes authorized lifecycle signals, adds info evidence for matches, and adds mismatch evidence when near-misses exist.

### `src/policy/exceptions.ts`

Finding-level suppression support.

- `ExceptionEntry`: finding ID, package, optional version, reason, optional expiry, and created timestamp.
- `ExceptionStore.match(finding, now)`: matches exact finding/package/version and skips expired entries.
- `loadExceptions(cwd)`: reads `.npm-gate/exceptions.json` or `.npm-gate-exceptions.json`.
- `applyExceptions(store, findings, now)`: adds `suppressed` metadata only for overrideable findings with matching exceptions.

### `src/policy/severity.ts`

- `severityOrder`: ranking for severity comparisons.
- `highestSeverity(values)`: returns the highest severity.

## Registry And Artifact IO

### `src/registry/client.ts`

Default npm registry client with metadata cache and guarded tarball fetch.

- `NpmRegistryClientOptions`: cwd, registry URL, offline mode, and timeout.
- `NpmRegistryClient.getPackageMetadata(name)`: memoizes in-flight metadata requests and uses cache fallback.
- `NpmRegistryClient.fetchPackageMetadata(name)`: fetches metadata, writes `.npm-gate/cache/metadata`, uses cached data on registry failure, and redacts fetch errors.
- `NpmRegistryClient.resolveVersion(name, range)`: resolves latest, exact, or semver range versions.
- `NpmRegistryClient.fetchTarball(tarballUrl)`: fetches only supported registry tarball URLs.
- `NpmRegistryClient.isSupportedTarballUrl(tarballUrl)`: permits configured registry URLs and `registry.npmjs.org`.
- `NpmRegistryClient.metadataCachePath(name)`: maps package name to encoded metadata cache path.
- `normalizedRegistryUrl(registryUrl)`: ensures trailing slash for prefix checks.
- `normalizedUrl(rawUrl)`: canonicalizes URLs.
- `responseToBuffer(response)`: converts fetch response forms to `Buffer`.

### `src/registry/metadata.ts`

- `getVersionManifest(metadata, version)`: returns version-specific manifest metadata.
- `nearestPreviousVersion(metadata, version)`: returns the closest older semver version.
- `getPublishTime(metadata, version)`: returns registry publish time when available.

### `src/registry/tarball.ts`

Fetches and statically inspects tarballs.

- `TarballInspection`, `TarballInspectionOptions`, `RegistryPackageTarballInspection`: inspection result contracts.
- `inspectTarballBuffer(buffer, options)`: writes a temporary tarball and delegates file inspection.
- `inspectTarballFile(path, knownHash, options)`: lists tar entries safely, collects bounded samples or full text, analyzes entries, and records SHA-256 evidence.
- `shouldSampleEntry(path, size)`: samples supported script/JSON text extensions with positive size.
- `extractTarballSafely(path, destination)`: extracts a tarball while rejecting unsafe paths.
- `extractManifestFromTarballFile(path)`: safely extracts only `package/package.json` with a 1 MiB cap.
- `registryTarballIntegrityMismatch(expectedIntegrity, actualAlgorithms)`: emits a non-overridable integrity signal.
- `verifySubresourceIntegrity(buffer, expectedIntegrity)`: verifies `sha256`, `sha384`, and `sha512` SRI entries.
- `inspectRegistryTarball(client, tarballUrl, expectedIntegrity, options)`: fetches and inspects a tarball, optionally verifying integrity.
- `inspectRegistryPackageTarball(client, tarballUrl, expectedIntegrity, options)`: fetches, inspects, verifies integrity, extracts package manifest, and cleans up.

## Intelligence And Verification

### `src/intelligence/osv-client.ts`

- `OsvQueryResult`: OSV response shape used by the adapter.
- `normalizeSeverity(value)`: maps OSV severity strings to npm-gate severities.
- `OsvIntelligenceClient.queryVulnerabilities(packages)`: POSTs npm package queries to OSV querybatch and maps results to advisory records.

### `src/intelligence/signed-feed.ts`

- `advisorySchema` and `signedFeedSchema`: validate signed incident feed shape.
- `loadSignedIncidentFeed(config, options)`: reads feed JSON, verifies Ed25519 signature over canonical `JSON.stringify(payload)`, optionally enforces required feed freshness, and returns trusted package records plus feed metadata.

### `src/verification/signature-verifier.ts`

Defines the signature verifier interface.

- `SignatureVerificationStatus`: `verified`, `missing`, `present-unverified`, `unavailable`, or `invalid`.
- `SignatureVerificationResult`: verifier status, optional booleans, and message.
- `SignatureVerificationRequest`: cwd, package name, and version.
- `SignatureVerifier.verify(request)`: interface implemented by concrete verifiers.

### `src/verification/npm-audit-signatures-verifier.ts`

Default verifier backed by `npm audit signatures --json`.

- `stringValues(value)`: flattens strings from nested JSON.
- `interpretAuditSignaturesJson(value)`: maps audit signatures output to verified, missing, present-unverified, or invalid.
- `commandUnavailable(stderr)`: recognizes missing npm/command resolution errors.
- `NpmAuditSignaturesVerifier.verify(request)`: memoizes results by cwd.
- `NpmAuditSignaturesVerifier.run(cwd)`: runs npm audit signatures, handles non-zero exits, blank output, JSON parse errors, and unavailable command cases.

## Reporting

### `src/reporting/json-reporter.ts`

- `createJsonReport(input)`: adds allow, warn, block, and suppressed summary counts.
- `stringifyJsonReport(input)`: serializes the report with trailing newline.

### `src/reporting/console-reporter.ts`

- `label(finding)`: colorizes `SUPPRESSED`, `BLOCKED`, `REVIEW`, `WARN`, or `ALLOW`.
- `renderConsoleReport(report)`: prints mode, policy mode, summary, finding labels, scores, categories, dependency paths, matched signals, evidence summary, kill chain, allowlist state, suppression, reasons, and recommended actions.

### `src/reporting/sarif-reporter.ts`

- `locationForFinding(finding)`: maps file evidence to SARIF physical locations.
- `createSarifReport(report)`: emits SARIF 2.1.0 with rules, non-allow results, levels, messages, locations, and enriched finding properties including tarball SHA-256 and signed-feed freshness when present.

## Sandbox

### `src/sandbox/sandbox-plan.ts`

- `SandboxPlan`: static-only sandbox plan contract.
- `createSandboxPlan(packageName, version)`: lists static inspection targets and records that package code will not execute.

### `src/sandbox/sandbox-environment.ts`

- `secretEnvPatterns`: npm auth, Git auth helper, CI job token, cloud/session credential, and SSH agent environment names removed before sandbox delegation.
- `SandboxEnvironment`: scrubbed env, temporary home path, and limitations.
- `createSandboxEnvironment(input)`: copies safe environment values, creates a temp home, sets `HOME` and `USERPROFILE`, and reports the network-allowlisting limitation.

### `src/sandbox/sandbox-runner.ts`

- `renderSandboxPlan(plan)`: JSON-formats a plan.
- `runSandboxPlan(plan)`: currently returns the static plan without execution.

## Wrappers

### `src/wrappers/command-classifier.ts`

- `ClassifiedCommand`: command, install-like flag, parsed package references, and npm args.
- `installLikeCommands`: `install`, `i`, `add`, and `ci`.
- `optionsWithValues`: npm options whose following argument should not be treated as a package reference.
- `classifyNpmCommand(command, args)`: extracts positional package references before `--` and parses them.

### `src/wrappers/package-manager-runner.ts`

- `PackageManager`: `npm` or `pnpm`.
- `ResolvePackageManagerInput`, `RunPackageManagerOptions`: resolution and delegation options.
- `parsePackageManager(value)`: validates requested package manager names.
- `resolvePackageManager(input)`: uses explicit override, `NPM_GATE_PACKAGE_MANAGER`, `pnpm-lock.yaml`, then npm.
- `runPackageManager(packageManager, args, cwd, options)`: resolves a safe executable, spawns without shell, inherits stdio, redacts spawn errors, and returns process exit code.
- `runDefaultPackageManager(args, cwd, env, requested)`: resolves and runs the default package manager.

### `src/wrappers/npm-runner.ts`

- `runNpm(args, cwd)`: compatibility helper for running npm through `runPackageManager`.

## Utilities

### `src/utils/package-ref.ts`

Classifies user-supplied package references.

- `ParsedPackageRef`: union for registry, local tarball, local directory, remote tarball, unsupported remote tarball, and Git specs.
- `gitPrefixes` and `localPrefixes`: recognized spec prefixes.
- `stripLocalPrefix(spec)`: removes `file:` and `link:`.
- `looksLikeLocalPath(spec)`: detects relative, absolute, Windows absolute, and local-prefixed paths.
- `looksLikeTarballPath(spec)`: detects `.tgz` and `.tar.gz`.
- `localNameFromSpec(spec)`: returns a display name for local sources.
- `gitNameFromSpec(spec)`: derives owner/repo or repo name from Git-like specs.
- `parsePackageRef(raw)`: classifies remote tarballs, unsupported remote URLs, Git/GitHub specs, local paths, scoped registry packages, versioned registry packages, and bare registry names.
- `isGitSpec(spec)`: returns true when parsing classifies a spec as Git.

### `src/utils/exec.ts`

Runs child commands without shell expansion and redacts secrets.

- `CommandResult`, `ResolvedCommandForSpawn`, `ResolveCommandForSpawnOptions`, `RunCommandOptions`: child process contracts.
- `secretPatterns`: URL credentials, npm auth tokens, bearer tokens, and token query parameters.
- `redactSecrets(value)`: applies all secret redaction patterns.
- `defaultPathExists(path)`: checks command path existence.
- `pathEntries(env, platform)`: splits `PATH` or `Path` using platform separator.
- `nodeBackedPackageManagerCli(command, root)`: maps npm and pnpm to their JS CLI entrypoints.
- `resolveNodeBackedPackageManagerCli(command, options)`: finds npm/pnpm CLI scripts without invoking shell shims on Windows.
- `resolveCommandForSpawn(command, args, options)`: returns a safe spawn command; on Windows, npm and pnpm run through `node`.
- `runCommand(command, args, cwd, options)`: captures stdout/stderr, redacts output, and returns exit code.

### `src/utils/fs.ts`

- `pathExists(path)`: checks filesystem existence.
- `ensureDir(path)`: creates a directory recursively.
- `readJsonFile(path)`: parses JSON.
- `writeJsonFile(path, value)`: creates parent directory and writes formatted JSON.

### `src/utils/hashing.ts`

- `sha256Buffer(buffer)`: hashes a buffer.
- `sha256File(path)`: streams a file into SHA-256.

### `src/utils/time.ts`

- `nowIso(now)`: returns ISO timestamp.
- `hoursBetween(from, to)`: returns non-negative elapsed hours.
- `isExpired(expiresAt, now)`: checks expiry timestamps.

### `src/utils/errors.ts`

- `GateError`: error with explicit CLI exit code.
- `ConfigError`: config-specific `GateError` with exit code `3`.

### `src/utils/logger.ts`

- `logger`: pino logger with silent default level and token/password redaction paths.

## Type Declarations

### `src/types/npm-registry-fetch.d.ts`

Declares the local type surface used from `npm-registry-fetch`.

- `FetchOptions`: registry, timeout, retry, and headers.
- `RegistryFetch`: callable fetch plus `.json`.
- Default export: `registryFetch`.

## Runtime Scripts

### `scripts/verify-published-dependency-tree.mjs`

Release hardening script that ensures runtime dependencies have exact shrinkwrap entries.

- `readJson(path)`: parses JSON.
- `verifyPublishedDependencyTree(cwd)`: reads `package.json`, requires `npm-shrinkwrap.json` when runtime dependencies exist, and checks exact version plus integrity for every runtime dependency.

### `scripts/verify-published-dependency-tree.d.mts`

- `verifyPublishedDependencyTree(cwd?)`: declaration for tests and TypeScript consumers.

### `scripts/smoke-pack.mjs`

End-to-end pack smoke used before release.

- `run(command, args, options)`: runs a command with `execFile`; on Windows uses `shell: true` for smoke compatibility.
- `runGate(binPath, args, options)`: runs the packed npm-gate binary.
- `installPackedCli(packedCli, projectDir)`: unpacks the packed CLI into a temp project, links runtime dependencies, and writes POSIX and Windows bin shims.
- `linkRuntimeDependencies(packageDir, projectDir)`: symlinks runtime dependencies from the repo install into the temp project.
- `packFixture(rootDir, name, manifest, files)`: creates an inert package tarball fixture.
- `startTarballServer(tarballPath)`: serves a tarball from a temporary local HTTP server.
- `assertAllow(stdout, label)`: asserts a JSON report's first finding is `allow`.
- Top-level flow: verifies shrinkwrap, packs the CLI, installs the packed CLI into a temp project, scans a local tarball, scans a configured-registry remote tarball served locally, and prints success.
