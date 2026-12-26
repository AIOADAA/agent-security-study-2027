# Artifact appendix · Raw security regression evaluation

## Abstract and claims

This artifact evaluates whether a static review comparator distinguishes matched changes in synthetic source, configuration and captured protocol state. End-to-end refers to the path from the raw serialized artifacts through parsing, decisions, scoring, statistical comparison and claim verification. All examples remain data. A result concerns a review condition in this corpus, not exploitability.

**Claim A.** A generator and a row-level index reproduce the identical raw inputs and labels in the distribution. The fixture verification experiment below checks this claim.

**Claim B.** Two documented comparators produce the following reference table from those inputs. The report and consistency experiments below check this claim. Both comparators were written with access to the design. These results do not establish superiority on unseen inputs.

<!-- BEGIN results -->
The raw suite has **60 cases in 30 matched pairs**. The table reports correctness against synthetic expectations.

| Comparator | TP | FP | TN | FN | Correct cases (Wilson 95% CI) | Strict pairs (Wilson 95% CI) |
|---|---:|---:|---:|---:|---|---|
| literal | 13 | 5 | 25 | 17 | 38/60 · 63.33% [50.68%, 74.38%] | 8/30 · 26.67% [14.18%, 44.45%] |
| structural | 30 | 0 | 30 | 0 | 60/60 · 100.00% [93.98%, 100.00%] | 30/30 · 100.00% [88.65%, 100.00%] |

| McNemar unit | Both correct | Left only | Right only | Both wrong | Exact two-sided p |
|---|---:|---:|---:|---:|---:|
| Strict pairs | 8 | 0 | 22 | 0 | 1/2097152 |
| Cases | 38 | 0 | 22 | 0 | 1/2097152 |
<!-- END results -->

The left comparator is `literal`. The right comparator is `structural`. Equal discordant totals arise because every strict-pair loss by the literal comparator here contains exactly one case error. The general scorer separately computes the two contingency tables.

## Availability, functionality and reuse

| Review item | Evidence in this release | Status |
|---|---|---|
| Available | Source, generator, raw inputs, expected labels, reports, tests, license and digests | Included. Public archival deposit and persistent identifier remain the authors’ responsibility. |
| Functional | One offline command, independent entry points, reference replay and rejection tests | Locally testable on the host |
| Reusable | Versioned data contracts, frozen inputs, adapters, wheel hook, comparison API and input export | Included for extension |
| Results reproduction | Claims A and B have deterministic byte and decision checks | Scope limited to the reference experiment |

This checklist supports review. It conveys no awarded badge, acceptance, archival URL or independent replication. The authors should map these artifact-local claims to the final paper and supply its permanent deposit link on publication. For venue terminology consult the [USENIX Security artifact guidance](https://www.usenix.org/conference/usenixsecurity26/call-for-artifacts) and the [ACM badging policy](https://www.acm.org/publications/policies/artifact-review-and-badging-current). Verify the target cycle separately.

## Requirements and trust boundary

- A Linux or comparable POSIX host with Bash, symlink-capable temporary storage and CPython `3.11+` suffices. A single CPU core, `256 MiB` RAM and `32 MiB` free scratch space are planning allowances for the host replay. Allow about a minute on a typical laptop, excluding optional container provisioning. These are estimates, not measured minima.
- No accelerators, hosted API, credentials, package downloads, model weights, live MCP server, user corpus or network service are required. No real customer data is included. Temporary test copies are removed automatically. The tree may be read-only.
- Treat the distribution as source code. Verify the archive against a trusted external digest first. The manifest checks stable files in a quiescent directory. It cannot authenticate itself, prevent concurrent replacement or secure an already compromised interpreter. Ordinary Python bytecode caches are excluded from the inventory. The shell workflow disables bytecode writes, ignores Python environment overrides and redirects cache lookups.
- No fixture text is evaluated. The only Python parsing of source examples uses `ast.parse`. Virtual symlinks, pending maps, lock records, incoming frames and arguments remain strings in memory. The tests create disposable symlinks to verify rejection. They launch only trusted test entry points and check the no-download contract. Offline mode controls code paths. Use operating-system isolation to enforce network denial.

## Experiments

Start from the extracted root. Preserve the directory structure and line endings.

| Experiment | Command | Acceptance condition |
|---|---|---|
| Full replay | `bash artifact_eval/reproduce_all.sh` | All stages pass and the table matches Claim B |
| Inventory | `python3 -ISB artifact_eval/verify_bundle.py --checksums-only` | Every required member is present, regular, listed and identical |
| Corpus | `python3 -ISB raw_e2e_bench/e2e_runner.py --verify-fixtures` | JSONL framing, schema, ordered pairs, per-row and full-file hashes, and regenerated bytes agree |
| Report | `python3 -ISB raw_e2e_bench/e2e_runner.py > ../observed.json` | Byte-identical to `artifact_eval/reference_results.json` |
| Claims | `python3 -ISB artifact_eval/verify_bundle.py` | Replay, both result blocks and contextual sums agree |
| Negative controls | `python3 -ISB -m unittest discover -s tests -t . -v` | Tests covering damaged releases, invalid inputs and numerical boundaries pass |

The orchestrator returns `0` on success, `2` for usage or prerequisites, `3` for initial inventory failure, `4` for replay or claims failure, `5` for unit-test failure and `6` for final summary failure. The runner returns `1` for invalid input data. Elapsed times printed by unittest vary. The machine-readable reference report contains no timing data.

### Optional container path

The base is pinned to a multi-platform [official Python slim image](https://hub.docker.com/layers/library/python/3.12-slim/images/sha256-67590ec9a19c8e9a78d67bd1762d12ffc002d75ef918af47bb3c1ab79fbe6ac4). Its digest is recorded in `Dockerfile.repro`. The image runs as numeric UID and GID `10001`. The archive contains the recipe only. Review the image and pre-stage it on a trusted connected builder or import a previously built image on the isolated host. A builder may contact the registry for base metadata even with `--network=none`. For fully offline evaluation use the host path or a preloaded final image.

```bash
docker build --pull=false --network=none -f artifact_eval/Dockerfile.repro -t raw-review:local .
docker run --rm --pull=never --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=32m \
  raw-review:local --offline-only
```

## Corpus design and label policy

Each line of `raw_e2e_bench/fixtures_e2e_60.jsonl` is a canonical `raw-artifact/v1` object with `id`, `pair`, `family`, `topic`, `role`, `expected`, `schema` and an ordered `artifacts` array. The raw inputs are the array alone. Each file contains `path`, `body` and `kind`. Roles `poc` and `control` encode a synthetic positive and negative, respectively. Prose, comments, file names and inactive fragments are intentionally realistic review inputs. Labels represent specified policy decisions. They are neither exploit outcomes nor independent expert judgments.

Every pair changes a single field of a single file, with a contiguous replacement bounded to `80` characters on one physical line. A directory entry can change its name or type. Edits are measured after removing the longest shared prefix and suffix. This is a locality invariant, not a proof of semantic minimality. The generator fixes the actual edit for every pair.

| Pair | Positive condition | Matched control |
|---|---|---|
| `R001` | Relative client request resolves against a synthetic remote base with an environment-derived value | Loopback base |
| `R002` | Environment copy reaches a review sink | Public mapping copy |
| `R003` | Mutating an alias changes the submitted dictionary | Detached dictionary |
| `R004` | Dynamic evaluation in a class base, with an inert body | Plain object base |
| `R005` | Short-circuit skips a clean walrus assignment | Assignment executes in abstract flow |
| `R006` | Explicit raise preserves taint at the handler | Earlier assignment is public |
| `R007` | Commented continuation joins a review-sensitive keyword | Benign keyword |
| `R008` | Empty quotes precede a field-separator variable in a comment | Ordinary variable |
| `R009` | Commented stdin decoder targets a shell, with an empty source | Counting sink |
| `R010` | Docker build argument selects root | Numeric non-root user |
| `R011` | Disabled workflow flow-map uses a branch | Full synthetic commit identifier |
| `R012` | Non-matching run exceeds the `8192` character budget | Exactly at budget |
| `R013` | Unrelated defense prose shares a line with a flagged HTML comment | Benign comment |
| `R014` | A virtual line-based lock is a symlink | Regular file with identical text |
| `R015` | An added diff line needs Markdown table or code escaping | Plain wording |
| `R016` | Added diff contains a terminal escape | Printable marker |
| `R017` | Initialization would replace an existing rules file | Example file only |
| `R018` | Decoded HTTP route differs from the permitted endpoint | Exact endpoint |
| `R019` | Relative request is ambiguous under a configured absolute root | Absolute in-root path |
| `R020` | Tool description contains an instruction override | Neutral description |
| `R021` | Python wrapper carries inline code mode before module-like arguments | Exact permitted module invocation |
| `R022` | Empty tool baseline with a nonempty reply | Matching description pin |
| `R023` | Pending snapshot retains arguments | Method metadata only |
| `R024` | Multiline SSE event contains duplicate tool names | Distinct names |
| `R025` | Docker privileged option is explicitly enabled | Explicitly disabled |
| `R026` | Published port binds every `IPv4` interface | Loopback binding |
| `R027` | Candidate count exceeds `MAX_FILES` and must fail closed | One entry outside scope |
| `R028` | Highest severity occurs after display details fill | Only low-severity details |
| `R029` | Raw virtual file bytes drift from the lock digest | Original bytes |
| `R030` | Batch request identifiers collide | Distinct identifiers |

The shell examples are fully commented. The Python samples are uncalled functions with unbound dependencies. There is no generated executable payload. The non-match case tests a deterministic length policy and a generous CPU-time regression check. It does not establish an asymptotic bound. Snapshot cases test evidence of retention, overwrite, escaping or drift. They do not measure a live allocator, write a fix or model kernel symlink races.

## Statistics and verification

Use the strict pair as the primary unit. A unit is correct only if the comparator matches the expected review decision on both members. Case-level results are descriptive because the members share most of their text. Case counts also produce precision, recall and specificity in the machine report. An undefined rate has a null estimate and interval.

For `k` successes among `n` trials and `z = 1.95996398454005423552`, the [Wilson score limits](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm) without continuity correction are

```text
(k + z²/2 ± z sqrt(k(n−k)/n + z²/4)) / (n + z²).
```

Zero trials are invalid for the interval routine. Exact boundary limits are retained. The report stores decimal rates and limits to `12` places. Display percentages use decimal half-even rounding to `2` places. The [exact two-sided McNemar test](https://courses.washington.edu/b513/handouts/Rosner10.pdf) compares correctness on aligned units. With `b` left-only successes, `c` right-only successes and `m = b+c`, its conditional probability is

```text
min(1, 2 × sum[choose(m,i), i=0..min(b,c)] / 2^m).
```

No discordances give unit probability. Integer arithmetic preserves the exact fraction. The illustrative probabilities assume exchangeability under the null and independent units. Shared templates, curation and development on these inputs violate strong population interpretations. No significance claim or cross-product ranking follows.

`MANIFEST_SHA256.json` covers the closed source inventory except itself. The corpus sidecar hashes the complete JSONL including final LF and each canonical line excluding LF. The separate input digest covers the ordered artifacts array serialized with sorted keys, ASCII escapes and compact separators. `reference_results.json` contains each decision, family counts, confusion matrices, rate intervals and paired tables. The verifier requires exact regenerated bytes and canonical Markdown blocks. It rejects untracked numeric narrative outside those blocks, excluding code, link destinations and inline literals. It checks consistency, not the truth of external descriptions or arbitrary natural-language assertions.

## Relationship to the wider study

<!-- BEGIN context -->
The following figures come from the authors. This release does not verify them.

| Related project | Version | Reported tests | Scope |
|---|---|---:|---|
| skill-audit-guard | 4.6.0 | 395 | AST taint and SR-09, 74 rules |
| mcp-runtime-guard | 0.5.0 | 283 | stdio, HTTP/SSE and wrappers |
| agent-audit-kit | 2.1.0 | 175 | ASI01–ASI10, HTTP/SSE and fix previews |

`mcp-redteam-bench` v2.2.0 has 310 reported cases (120 core, 80 hard benign, 50 holdout and 60 `policy-facts/v1` adversarial/control cases). None enter the raw denominators above.

`agent-security-study-2027` describes 8 repositories with about 884k aggregate stars, an ablation across v4.3 → v4.4 → v4.6, dual-key audit waves 1, 2, 3 and blind 3-model proxy triage expanding from n=300 toward a target of n=600. The target is a plan, not a completed sample.
<!-- END context -->

The separate study uses LLM-assisted proxy annotations. Model agreement can reflect shared bias and correlated training data. It does not supply human ground truth. Neither model annotations nor human adjudications are bundled. A human validation study would require a prespecified sampling frame, independent blinded reviewers, an adjudication log, uncertainty reporting and a separately frozen holdout. The raw synthetic expectations here come from the generator contract alone.

## Threats to validity and reuse

The suite is small, balanced, hand-selected and public. It underrepresents nested syntax, realistic deployment mixtures, packet boundaries, locale-specific filesystems, network behavior and unknown bug classes. The reference recognizers intentionally implement a narrow grammar, including a restricted workflow parser, a tiny abstract interpreter and snapshot checks. They are unsuitable for access control or general security scanning.

The blind export and external decision format are described in [the README](../README.md). Freeze comparator revisions and their policies before seeing labels. Record missing coverage instead of forcing a favorable prediction. Publish raw decisions and digests in a separate experiment directory. Keep rates from fact-level tests, raw artifact tests and human assessments in separate tables.
