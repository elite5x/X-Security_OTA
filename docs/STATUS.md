# Latest baseline diagnosis — 2026-12-06T07:17:51Z UTC

Scope remains frozen to candidate/feed tools. Client mirror integration and the
production signing/publication chain are NOT complete. No release or merge.

## Original failure: infrastructure dependency rate limiting

Mirror commit **3c2a78b83da2658c613a698eef30afd20bd7a424**, run
[47580790729](https://github.com/elite5x/X-Security_OTA/actions/runs/47580790729),
Android job **145864521907** remains **FAILURE**. Annotations alone only said
exit 1 and missing reports; they were NOT used to infer the cause.

The original log was retrieved from a clean GitHub runner by a temporary,
isolated `actions: read` diagnostic job. Evidence is preserved in the
[original-log annotation](https://github.com/elite5x/X-Security_OTA/actions/runs/47621884632/job/145995247383):

```text
FAILURE: Build failed with an exception.
* What went wrong:
> Could not resolve all artifacts for configuration ':classpath'.
  > Could not resolve org.jetbrains.kotlin:kotlin-gradle-plugin:1.9.24.
    > Could not GET '[URL omitted]' Received status code 429 from server: Too Many Requests
  > Could not resolve org.jetbrains.kotlin:kotlin-reflect:1.9.22.
    > Could not GET '[URL omitted]' Received status code 429 from server: Too Many Requests
BUILD FAILED in 1m 27s
```

This is build classpath dependency resolution during configuration, before the
requested unit/assemble tasks execute, not a demonstrated Kotlin source or test
assertion failure. Other dependency downloads received the same 429. The
repository host is intentionally not inferred from redacted URLs.

## Reproduction / retries, kept separate from original result

- Original combined command: `./gradlew --no-daemon :app:testStandardDebugUnitTest :app:assembleStandardDebug`.
- Original-run rerun API request was **403 Resource not accessible by integration**;
  it did NOT retry the original SHA. Permissions were not expanded to enable
  rerun or CVD/Forge evaluation.
- A fresh ubuntu-24.04 runner with Temurin JDK17 checked out the identical Client
  commit **16b3ee35a403dc9a1c9722c3d82178a7b36a218c**, with no source modifications.
  Diagnostic mirror commit **d43091f7785e7bb62445bcb1ec33000ceb4735aa**,
  [run 47621476194](https://github.com/elite5x/X-Security_OTA/actions/runs/47621476194),
  passed both commands separately:
  - `./gradlew --no-daemon --console=plain --stacktrace :app:testStandardDebugUnitTest`
  - `./gradlew --no-daemon --console=plain --stacktrace :app:assembleStandardDebug`
- Another diagnostic run **47621835992** at mirror SHA
  **532d9eaa292b7fcbe7f1acdcc745aac57074271f** failed both separate steps; no success
  is claimed for it. Its long tail annotations were truncated, so they are not
  treated as independent proof of a specific dependency failure.
- No Client code fix or dependency-version change is justified by this evidence.
  CI now retains full per-task stacktrace logs as artifacts and exposes a short
  FAILURE header annotation instead of losing the root error in stacktrace tails.
- Temporary original-log retrieval and its job-specific Actions read permission
  have been removed after preserving evidence. All remaining workflow jobs use
  the original contents:read permission; acquisition permissions are unchanged.

Final HEAD CI outcome after this diagnostic cleanup must be read from the PR
checks / final audit comment; earlier successful runs are not its substitute.

---

# Infrastructure v1 progress — 2026-12-05 UTC

Updated at 2026-12-05T13:37:49Z (actual sandbox UTC clock).
**Incomplete, not a deployed feed. No public release signed or published.**

## Current implementation (supersedes historical notes below)

PR #1 was reviewed and extended in place, not recreated.

- `tools/acquire.py` now runs FreshClam (not manual CVD download), disables
  scripted updates to retain signed CVD containers, verifies/unpacks main/daily
  using the existing helper, and records synchronization time, FreshClam/sigtool
  versions, CVD header, hashes/sizes and all excluded file types. Acquisition
  state lives under ignored `work/clam-state`, retained with GitHub cache restore
  and save even when qualification fails. Cache is best-effort/evictable, never
  authenticated publication state; every restored CVD is verified again.
- Downloads DATA from pinned Forge Full release `20261129`. Enforces ZIP member,
  expansion, symlink, path traversal, encryption, duplicate-name and size gates.
  Only a single explicit rules file is accepted; unexpected layout blocks it.
  No upstream script or rule executes. Full remains blocked pending reviewed
  rule-level licenses/provenance and semantic audit; never substitutes Core.
- `tools/ParserQualificationTest.kt` is copied into an ephemeral Client checkout
  pinned to **16b3ee35a403dc9a1c9722c3d82178a7b36a218c**. It invokes the actual
  Android NDB/HSB/YARA parsers and writes counters, failures and explicit
  `publicationAuthorized=false`. Rejects ignored NDB target/symbolic-offset
  semantics, zero-offset broadening, duplicates, partial parser loads and HSB
  limits. This is an external qualification test, NOT a Client integration change.
- Workflow has real opt-in acquire/qualify/build jobs and an endpoint probe job.
  Enable repository variable `OTA_ACQUISITION_ENABLED=true` to run acquisition
  outside PRs; configure `OTA_METADATA_PROBE_URL` to run real bounded 200→304
  probes. Disabled jobs produce an honest disabled-channel summary, not perpetual
  red cron or a healthy-feed claim. Failures after opt-in remain visible errors.
- `tools/plan.py` verifies binary detached RSA-SHA256 signatures before parsing
  previous metadata. Its pure planner returns no-change without version allocation
  for identical kind/hash/size/min-app, otherwise increments. Bootstrap version
  must be explicit. No last-good state writes or publication operations exist.
  This API is not yet wired into a release orchestrator; candidate versions are
  not being allocated by the scheduled acquisition job.
- `tools/probe_metadata.py` checks every redirect against an exact HTTPS host
  list and three-redirect/256 KiB budget. Query strings are not reported. It tests
  transport only; it does not claim content authentication. This does NOT change
  Android's allowlist. No real probe run has passed yet.

## Tests run for this revision

- `python3 -m unittest discover -s tests -v`: **18 PASS** locally.
  Includes real OpenSSL ephemeral TEST-key binary signature/tamper verification,
  no-op/monotonic version planning, synthetic ZIP safety/expansion tests, mocked
  sigtool verification-before-unpack and manifest size/URL contract tests.
- `python3 -m py_compile tools/*.py` and `git diff --check`: PASS.
- Java/SDK/FreshClam/sigtool remain unavailable locally. New public-runner jobs,
  Kotlin test compilation, actual CVD/Forge acquisition and Android build/unit
  tests have **not run/passed** for this revision. Previous PR check success
  applies to the earlier 11-test revision only.
- Public-runner contract tests also PASS: [run 47526154872](https://github.com/elite5x/X-Security_OTA/actions/runs/47526154872). Acquisition/endpoint jobs were SKIPPED, not passed; no real data or Android result is implied.
- No real candidate list exists yet. Intended outputs are `rules.yar`,
  `signatures.ndb`, `hashes.hsb`, then unsigned `definitions.json` for review.
  None is currently approved or signed; no `.sig` or versioned release exists.

## Client integration / separate session required

Client repo is accessible; HEAD verified at the pinned SHA above. This Arena
session may commit/push only its assigned **mirror** branch. It must not create
or switch to another branch, including in a second checkout. Therefore no Client
PR was fabricated and no Client integration is claimed. Continue in a separate
Arena session rooted at **elite5x/X-Security**, on its own assigned branch, and
open a separate Client PR linked to mirror PR #1 and Linear ALI-51.

That Client PR must implement the independent `XSEC_DEFINITIONS_MANIFEST_URL`,
URL+key-bound atomically stored signed ETag cache with revalidation and one
unconditional retry on invalid/missing 304 cache, worker/UI Official OTA status,
and channel coexistence regression tests. Keep APK OTA/community sources intact.
The current public key can technically verify both RSA signed manifests, but
sharing it increases compromise scope and permits cross-protocol signing. Do not
rotate silently; either explicitly approve shared-key scope with schema/channel
checks or design a separate definitions key and APK-shipped migration. Mirror
has no validated trusted production public key/key match yet, so no signing job
is enabled. Protected environment/key matching and first-release human approval
remain mandatory.

Remaining mirror gaps: rule-level license/semantic review, real CVD corruption
integration tests, endpoint validation, authenticated state orchestration,
atomic metadata promotion after immutable release completion, and deployment
recovery tests. Do not mark either PR complete until real integration gates pass.

---

# Historical initial audit (superseded where noted above)

# OTA qualification status — 2026-12-05

**NOT production-ready. No public release or signing performed.** Tracking: [ALI-51](https://linear.app/a23521745-hub/issue/ALI-51/x-security-dogrulanabilir-ota-mirror-ve-istemci-entegrasyonu).

## Implemented here

- Read-only preparation workflow at 09:00 / 18:00 UTC plus manual and PR triggers.
  This is NOT yet an upstream check. Scheduled/manual runs deliberately fail
  visibly until qualification is implemented, rather than report a healthy feed.
  GitHub schedules can be delayed or skipped; they are not exact-time guarantees.
- Offline unsigned candidate builder: manifest schema v1, three unique kinds,
  immutable versioned asset URLs, SHA-256 and exact byte size, positive Android
  Int versions, 24 MiB/file, 32 MiB total and stricter 8 MiB YARA parser cap.
  Content identity excludes download timestamps. **Identity calculation is not
  yet connected to last-published state; no-change suppression is not implemented.**
- Local CVD verification-before-unpack helper with inventory and hashes. `sigtool
  --info` must exit zero before `sigtool --unpack`; extraction failure leaves a
  REJECTED marker. CLD is explicitly blocked until separately qualified. Only
  `.ndb` / `.hsb` are labelled candidate types, not automatically compatible.
- Unit tests use synthetic files and mocked sigtool; they are not integration
  tests of an actual ClamAV container, Android parser or network endpoint.

## Inspected contracts

Android repo: https://github.com/elite5x/X-Security at `16b3ee3`.
Mirror: https://github.com/elite5x/X-Security_OTA (initial tree README/LICENSE).
Both accessible. Work remains on assigned mirror branch; no other branch modified.

- `DefinitionsManifest`: schemaVersion=1, defVersion>0,
  minAppVersionCode>=0; kinds YARA / CLAM_AV / CLAM_HASHES (each at most once).
  Each entry needs name, URL, lowercase 64-hex sha256, positive sizeBytes.
- Manifest raw bytes are verified BEFORE parsing using embedded SPKI key:
  RSA SHA256withRSA or Ed25519 according to key type. No reserialization before
  signature verification. Detached `.sig` is binary, not base64 text.
- Metadata ≤256 KiB; individual asset ≤24 MiB; aggregate ≤32 MiB.
  Files have exact length and SHA-256 verification, trial load, atomic install.
  A user's own definitions are not overwritten.
- HTTPS, no userinfo, port 443/default, exact host allowlist checked on every
  redirect, at most three redirects. Never expand to wildcard domains.
- Definitions currently derives its URL from APK OTA URL. Do NOT change APK
  update source just to route definitions to mirror: add separate definitions
  configuration in Android client instead.
- YARA has 8 MiB source limit. Regex/fullword/xor/base64 unsupported; conditions
  can be approximated as `any of them`. Counts of unsupported strings,
  unparsable rules, approximations, skipped and denied IDs must be surfaced.
  Even zero loss counters are NOT proof of equivalent YARA semantics: imports,
  private/global modifiers and some complex quantifiers can be ignored. Audit
  syntax/semantics independently before accepting a third-party package.
- NDB TargetType is counted but not enforced. Symbolic offsets are ignored;
  zero offset maps to unrestricted matching. Reject or explicitly curate these
  semantics; malformed/unsupported counters alone are insufficient.
- HSB supports MD5/SHA1/SHA256, deduplicates; hard cap 200,000 records.
- Existing Android tests cover definitions manifest/checker/usability/quality,
  NDB/HSB/YARA parsers, atomic sets, downloader/hash/URL/signature policies.
  Community ETag support exists but is NOT a signed definitions cache.

## Upstream evaluation (no rules redistributed)

**ClamAV**: prefer `cvdupdate` for a persistent mirror: official Cisco-Talos tool
supports no-change downloads and CDIFF retention. FreshClam is the alternative
for a client-local DB; do not mix state formats. Reviewed
https://github.com/Cisco-Talos/cvdupdate README. Preserve download state between
runs; do not clear it on every scheduled run or bypass server cooldowns.
No official DB has been downloaded here (no curl/wget of ClamAV databases).
`sigtool --info` verification confirmed in Cisco-Talos/clamav `sigtool/sigtool.c`
(`cl_cvdverify_ex`, failure exits nonzero); pin and test deployed ClamAV version.

For every acquisition record download time separately from processing time,
container version/header, tool version, signature result and SHA-256. The helper
records processing time and raw sigtool info; acquisition time must be supplied
by the future sync adapter. Inventory all other extensions, explicitly excluded.
CVD signatures do NOT authenticate extracted NDB/HSB for the Android client;
our own signed manifest must bind the exact extracted/curated asset bytes.

**YARA Forge**: evaluated metadata for release `20261129` via GitHub API:

| Package | ZIP bytes (not uncompressed size) | Selection |
|---|---:|---|
| core | 1,722,170 | not selected as fallback |
| extended | 3,570,128 | not selected |
| full | 3,904,063 | evaluation target, NOT approved |

Repository inspected at `c6f27c4c2f767758efc7f6dfa6eb1fac9bc0127a`.
Source: https://github.com/YARAHQ/yara-forge . Documentation describes Core as
production/low-FP tier and Full as research/threat hunting. Forge's own LICENSE
is GPLv3; this is NOT proof that every aggregated rule has that license. Need
per-rule upstream commit/license/attribution and required license texts. ZIP size
cannot establish the uncompressed 8 MiB cap. Release assets could not be fetched
through the sandbox CDN restriction. Full has NOT been parser-tested, licensed
for this redistribution or approved; no automatic Core fallback is permitted.
No upstream scripts/rules were executed. No package scope is approved yet.

## Network observations and limits

Observed live with GET/HEAD (2026-12-05):
`github.com/elite5x/X-Security/releases/latest/download/definitions.json`
→ 302 `github.com/elite5x/X-Security/releases/download/v25/definitions.json`
→ 302 `objects.githubusercontent.com/...`.
Last hop fails TLS under the sandbox's egress allowlist. This is NOT a successful
end-to-end test; mirror has no release assets yet. Raw README was readable with
the page-fetch tool but raw HTTP/ETag/304 tests are blocked. Do not conclude Raw
is reliable or unreliable based on these restrictions. Run public-runner probes
against actual mirror assets and raw metadata, validating each host/redirect.
Do not log signed query strings. No additional hosts have been approved.

If Raw conditional GET is unsuitable, evaluate conditional GitHub Contents API
metadata (`api.github.com` with anonymous rate budget), still requiring detached
signature verification of the retrieved manifest bytes. No endpoint selected
until actual 200→304 and invalid-cache fallback tests pass.

## Required before first publication

1. Add durable cvdupdate sync, signed-container integration tests and provenance
   acquisition metadata. Retain last good state on every error, including partial
   download, rate limit, verification, unpack and parser failures.
2. Pin Android checkout to full commit SHA; run its actual NDB/HSB/YARA parsers
   on every candidate and record loaded/malformed/unsupported/skipped counts,
   HSB duplicates/cap and YARA approximation/modifier/condition audits. Do not
   rewrite/drop rules silently or call any subset all ClamAV/YARA signatures.
3. Download/evaluate pinned Forge Full data only (no upstream code execution),
   enforce safe ZIP paths/expansion budgets, licenses and 8 MiB cap. Any incompatibility
   blocks publication and requires an explicit scope/engine decision.
4. In Android source add independent definitions manifest URL and signed ETag
   cache. Bind cache to URL and verification key; atomically store manifest bytes,
   binary signature and ETag only after signature success. Reverify on every
   reuse (including 304); invalid/missing cache retries unconditional once.
   Never use ETag as authenticity proof. Manifest/signature must match despite
   non-atomic remote metadata updates; mismatch must preserve last good package.
   Test 200, 304, missing/corrupt/key-changed cache, redirects, bounds, signature
   mismatch, transient errors and retry limits. No Android change exists yet.
5. Complete Android assemble/unit/parser tests with JDK/SDK. This sandbox has
   neither Java nor Android SDK nor ClamAV tools; those tests did not run.
6. Compare qualified content ID to last published authenticated state before
   allocating a monotonic defVersion. No-change means no release; timestamps
   alone must never trigger a new package. Serialize publication and reject stale
   candidates/rollback. Do not trust unverified cache/artifacts as publication state.
7. Separate read-only acquisition/test, protected signing and protected write
   jobs. Pin every Action to full SHA; do not execute downloaded rules/scripts.
   Verify signed final bytes in a separate job using trusted public key. Use
   exclusive version/tag creation, never `--clobber`. Upload complete immutable
   release before atomically promoting small signed channel metadata.
8. Configure a protected environment with required human reviewers **before**
   referencing it in a signing workflow (an auto-created environment is unprotected).
   Mirror currently has no environments. Secret-list API returns 403: secret
   presence is unknown. Configure signing secret through GitHub environment UI,
   e.g. `XSEC_OTA_SIGNING_KEY`; public key must match trusted Android key.
   Never send a private key in chat. No signing/write job exists here yet.
9. Present parser/license/size/provenance/signature/network test report and exact
   candidate files for human approval before first public release. Nothing has
   been signed or published by this work.

Local validation: `python3 -m unittest discover -s tests -v`.

## Review-gate continuation

- Added strict schema/asset validation for authenticated previous manifests.
- `tools/review.py` atomically creates non-clobbering **unsigned** review bundles.
  Missing assets, failed acquisition, stale parser hashes/commit or missing
  digest-bound license evidence block payload export. Review evidence is NOT a
  signing authorization. A blocked bundle contains reports only. No-change
  bundles contain neither payload nor unsigned manifest. All failure paths leave
  existing review directories and publication state untouched.
- Parser report now binds canonical files, exact sizes, SHA-256 and pinned Client
  commit. Acquisition reports inventory candidate bytes even on failure.
- Added `workflow_dispatch` input `evaluate=true` to request real unsigned
  evaluation without changing repository variables. Publication remains absent.
- Added a separate public-runner pinned Client baseline build/unit job; it is not
  an Android integration change or candidate qualification result.
- 25 local tests pass, including stale evidence, no-op output, rejection without
  payload export, strict previous manifest and non-clobbering review tests.
  Real public-runner outcomes for this revision must be recorded separately.

## Verified runner outcome — 2026-12-05T23:08:00Z UTC

Commit `40f70ee` passed public-runner [run 47580317876](https://github.com/elite5x/X-Security_OTA/actions/runs/47580317876):

- `contract-tests`: PASS (25 tests at that commit).
- `android-baseline`: PASS (4 minutes), running the actual pinned Client
  `:app:testStandardDebugUnitTest :app:assembleStandardDebug` tasks.
- JUnit artifact: `pinned-client-baseline-47580317876`, GitHub artifact ID
  `15958077164`. Individual test count is not claimed: log retrieval redirects
  to a host blocked by this sandbox. The runner's job success is confirmed.
- `acquire-and-qualify`, `endpoint-probe`: SKIPPED, not passed.
- Attempt to dispatch unsigned real evaluation with `evaluate=true` returned
  **HTTP 403 Resource not accessible by integration**. This is a workflow-dispatch
  permission blocker, not an upstream compatibility result. No repository
  variable, secret, environment, branch or release was changed to bypass it.

The pinned Client baseline does NOT compile/run our injected external parser
qualification class; that still requires the acquisition job. It also does NOT
implement the independent Client URL/ETag/UI integration.

Latest local test suite is **27 PASS** after adding acquisition hash binding and
injected disk-failure cleanup tests. Review bundles now bind both acquisition and
parser evidence to candidate hashes. This revision's runner result must not be
inferred from the earlier 25-test runner result.

### Explicit remaining blockers for a usable feed

1. Run unsigned acquisition/qualification with workflow dispatch permission and
   inspect real CVD/Forge/parser/license reports; record exact candidate list.
2. Complete Client integration in a separate assigned Client session/PR.
3. Establish reviewed rule-level redistribution licenses and semantic equivalence;
   no Full or ClamAV subset is currently approved for distribution.
4. Select/test actual metadata and release endpoints with real signature/cache
   behavior, including failed promotion/recovery. No stable channel is live.
5. Validate production public key match and protected signing environment; only
   after human first-release approval implement/enable signing and publication.

No public release was signed/published. No background claim of overnight coding
is made; GitHub jobs are observable independently and this status records only
completed work/results.
