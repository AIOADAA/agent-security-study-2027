# Dual-Key Chonnam Adversarial Code Audit — Wave 3 (2026-12-26)

- **Key 1 (`gpt-6.3-astra`)**: calls=15 ok=13 prompt=64060 completion=12402 total=76462 errors={'HTTP_429': 2}
- **Key 2 (`gpt-6.2-sol`)**: calls=13 ok=8 prompt=43731 completion=7858 total=51589 errors={'HTTP_429': 5}

| Module | Repo | Red-Team | HIGH | MEDIUM | LOW | Rejected FP |
|---|---|---:|---:|---:|---:|---:|
| `monitor.py` | `mcp-guard-action` | 5 | 1 | 4 | 0 | 0 |
| `cli.py` | `mcp-guard-action` | 1 | 0 | 1 | 0 | 0 |
| `reporters.py` | `mcp-guard-action` | 5 | 0 | 4 | 1 | 0 |
| `harness.py` | `mcp-redteam-bench` | 5 | 1 | 3 | 1 | 0 |
| `eval_v2_split.py` | `mcp-redteam-bench` | 5 | 1 | 4 | 0 | 0 |
| `eval_v22_adversarial.py` | `mcp-redteam-bench` | 3 | 0 | 3 | 0 | 0 |
| `engine.py#part1` | `oracle-jarvis-core` | 5 | 0 | 4 | 1 | 0 |
| `scout.py` | `oracle-scout` | 5 | 0 | 5 | 0 | 0 |

## Confirmed Findings (Verified by Key 2)

### [CONFIRMED_HIGH] `monitor.py` (`mcp-guard-action`) — F1: Parent-directory symlink swaps bypass repository confinement for reads and lock writes
- **Lines**: `80-88,105-114,358-369,407-426` · **Category**: `race`
- **Proof**: Lines 80–88 and 358–369 check filesystem entries by pathname, but lines 105–111 reopen the pathname; where available, O_NOFOLLOW protects only its final component. Lines 421–426 likewise validate the lock path before lines 410 and 416 resolve its parent by pathname again, allowing out-of-repository reads or lock replacement if a local actor can change an ancestor directory and the process has the necessary access.
- **PoC**: `Omitted; source review confirms the confinement gap.`
- **Regression Test**: Verify that filesystem operations reject symlink or reparse-point ancestors and that reads, temporary-file creation, and replacement use verified directory handles rather than resolving ancestor pathnames again.
- **Minimal Patch**: Anchor operations to an open repository directory descriptor, traverse each component without following symlinks, and perform enumeration, reads, temporary-file creation, replacement, and cleanup relative to verified directory descriptors. Use equivalent handle-based checks on Windows.

### [CONFIRMED_MEDIUM] `monitor.py` (`mcp-guard-action`) — F2: Backslash URL parser differential bypasses non-loopback plaintext HTTP detection
- **Lines**: `145,184-201,229-231` · **Category**: `bypass`
- **Proof**: The matcher at line 145 includes backslashes, and lines 229–231 pass the matched URL unchanged to urlsplit at lines 184–187. For the reported input, urlsplit assigns the loopback host after the user-info separator, so lines 190–201 suppress PLAINTEXT_HTTP, while a WHATWG parser treats the backslash as an authority delimiter and selects the preceding non-loopback host.
- **PoC**: `Omitted; source review confirms the parser mismatch.`
- **Regression Test**: Verify that ambiguous HTTP authorities containing backslashes never receive the loopback exemption, while ordinary loopback URLs remain exempt.
- **Minimal Patch**: Reject backslash-bearing HTTP URLs for purposes of the loopback exemption, or use WHATWG-compatible parsing that matches the downstream client.

### [CONFIRMED_MEDIUM] `monitor.py` (`mcp-guard-action`) — F3: Alternative IPv4 representations evade metadata service detection
- **Lines**: `146,184-201,229-233` · **Category**: `bypass`
- **Proof**: Lines 184–197 use ipaddress.ip_address, which rejects the reported single-number decimal and hexadecimal host forms rather than normalizing them to 169.254.169.254 as a WHATWG parser does. The fallback at lines 232–233 only searches for the dotted-decimal spelling defined at line 146, so neither reported URL yields IMDS.
- **PoC**: `Omitted; source review confirms the normalization mismatch.`
- **Regression Test**: Use offline parser-conformance fixtures to verify that equivalent metadata host representations receive identical classification and unrelated numeric hosts are not flagged.
- **Minimal Patch**: Normalize numeric hosts with an offline WHATWG-compatible IPv4 parser before comparing against the metadata address. Preserve IPv4-mapped IPv6 handling and avoid DNS lookups.

### [CONFIRMED_MEDIUM] `monitor.py` (`mcp-guard-action`) — F4: uvx requirements-file dependencies bypass exact-version enforcement
- **Lines**: `204-226,302-309` · **Category**: `bypass`
- **Proof**: Lines 208–220 ignore the unrecognized equals-form requirements option and validate only the exact-pinned tool; lines 223–226 and 302–309 therefore emit no UNPINNED_UVX for the reported argument list. With the reported filename in the separate-argument form, line 216 instead treats the filename as the tool, so the exact-match check rejects it.
- **PoC**: `Omitted; source review confirms the equals-form gap.`
- **Regression Test**: Verify that both syntaxes for requirements-file options fail closed when their contents have not been validated, and that an ordinary exact-pinned tool still passes.
- **Minimal Patch**: Explicitly recognize uvx dependency-bearing options in both argument forms and reject unverifiable dependency sources, including requirements files and editable installs.

### [CONFIRMED_MEDIUM] `monitor.py` (`mcp-guard-action`) — F5: Quadratic lock path validation permits CPU exhaustion with a small crafted lock
- **Lines**: `378-398,443-444` · **Category**: `dos`
- **Proof**: Lines 384–392 cap entry counts and validate spelling but impose no per-path length or depth limit; lines 443–444 feed lock files into this validator under the read cap at lines 111–113. For a path nested many levels below its sole scope root, line 397 constructs and serializes progressively shorter parents until a match, producing quadratic work in the number of components.
- **PoC**: `Omitted; source review confirms the quadratic validation path.`
- **Regression Test**: Verify that path-length and depth limits are enforced before parent enumeration, and check that scope membership scales linearly for valid paths.
- **Minimal Patch**: Bound path length and component depth before constructing Path objects, then use a component-prefix trie for scope membership without repeatedly constructing and serializing parents.

### [CONFIRMED_MEDIUM] `cli.py` (`mcp-guard-action`) — F1: Option injection through expanded filenames can skip drift checks with exit status 0
- **Lines**: `22-29` · **Category**: `bypass`
- **Proof**: Line 22 creates the `check` subparser with argparse's default help option enabled; `allow_abbrev=False` does not disable it. If a caller expands an untrusted filename into a bare `--help` argument, parsing at line 29 exits with status 0 before `check_drift` at lines 35–36 runs. Lines 26–28 configure other options and are not involved; the supplied code does not establish whether any integration passes filenames this way.
- **PoC**: `The reported behavior is valid when the caller passes the filename as an option-shaped argument rather than a positional path.`
- **Regression Test**: Add a wrapper regression test with known drift and a dash-prefixed filename. Verify that the wrapper inserts `--` before the filename list, the CLI reports the expected drift, and the exit status is 1.
- **Minimal Patch**: Build the wrapper's argument vector with trusted options first, then `--`, then untrusted paths. Document the same requirement for shell callers.

### [CONFIRMED_MEDIUM] `reporters.py` (`mcp-guard-action`) — F1: Unescaped filenames inject GitHub Actions workflow commands through text reports
- **Lines**: `58-60` · **Category**: `injection`
- **Proof**: Text mode is the default at line 51; lines 58–60 interpolate filenames verbatim, so a filename containing LF can add a physical output line. Workflow-command interpretation requires the report to reach the GitHub Actions runner's command parser, and the supplied file does not show that output path or establish high impact.
- **PoC**: `Not included; the regression test checks the output boundary without a workflow-command payload.`
- **Regression Test**: Render findings with filenames containing CR and LF and assert that each finding occupies exactly one physical line and begins with the fixed report prefix.
- **Minimal Patch**: Escape control characters in filenames before interpolation, for example with json.dumps(path, ensure_ascii=True), and begin each row with a fixed non-command prefix.

### [CONFIRMED_LOW] `reporters.py` (`mcp-guard-action`) — F2: Unvalidated line numbers allow workflow-command injection in GHA annotations
- **Lines**: `19-22` · **Category**: `injection`
- **Proof**: Lines 19–22 read the line value without validation and interpolate it directly into the annotation; only the path is escaped. A string line value can therefore break the annotation's line boundary, but the supplied file does not establish that an attacker can control this field or that the output reaches the runner's command parser.
- **PoC**: `Not included; the regression test checks input validation without a workflow-command payload.`
- **Regression Test**: Assert that the GHA renderer rejects string, boolean, zero, and negative line values, and that a positive integer yields one annotation on one physical line. Check the same validation for SARIF startLine.
- **Minimal Patch**: Require type(line) is int and line >= 1 before formatting a GHA annotation or setting a SARIF startLine; raise ValueError otherwise.

### [CONFIRMED_MEDIUM] `reporters.py` (`mcp-guard-action`) — F3: JSON renderer exposes arbitrary finding fields instead of enforcing catalog-only reporting
- **Lines**: `56-57,63` · **Category**: `leak`
- **Proof**: Lines 56–57 place the original findings into the JSON response, and line 63 serializes all their JSON-serializable fields. If a caller supplies matched text in an extra field, it appears in the report despite the guarantee at line 1; the supplied file does not show whether production callers supply such fields.
- **PoC**: `A finding with valid path, line, and rule fields plus a matched field containing a harmless sentinel retains that sentinel in the JSON report.`
- **Regression Test**: Add distinct synthetic markers to extra fields and nested metadata, then assert that the serialized findings contain only the approved keys and none of the markers.
- **Minimal Patch**: Build each JSON finding from an explicit allowlist of path, line, and validated rule fields. Derive any message from RULES rather than copying it from the input.

### [CONFIRMED_MEDIUM] `reporters.py` (`mcp-guard-action`) — F4: SARIF renderer silently drops all results from one-shot iterators
- **Lines**: `26-32,39-40` · **Category**: `logic`
- **Proof**: Line 27 consumes a one-shot iterator to collect rule IDs, and lines 28–30 use those IDs to build metadata. The loop at line 32 then has no items left, so lines 39–40 return the metadata alongside an empty results list.
- **PoC**: `Pass a one-shot iterator over a single valid finding to sarif; the driver lists the rule, but runs[0].results is empty.`
- **Regression Test**: Pass the same nonempty findings as a list, iterator, and generator, and assert that all three produce identical SARIF documents with nonempty results.
- **Minimal Patch**: Materialize findings once at the start of sarif, before collecting rule IDs.

### [CONFIRMED_MEDIUM] `reporters.py` (`mcp-guard-action`) — F5: Non-UTF-8 filesystem paths crash SARIF generation
- **Lines**: `34` · **Category**: `dos`
- **Proof**: Line 34 passes the path to quote, whose default strict UTF-8 encoding raises UnicodeEncodeError for surrogate-escaped filename bytes. On a POSIX system where an undecodable filename byte is represented this way, the exception aborts the report before lines 39–40 can return it.
- **PoC**: `On a UTF-8 POSIX filesystem encoding, pass a finding whose path comes from os.fsdecode of a filename containing byte 0xFF; SARIF rendering raises UnicodeEncodeError.`
- **Regression Test**: On a UTF-8 POSIX system, round-trip a filename containing byte 0xFF through the filesystem API and assert that SARIF generation succeeds with %FF in the artifact URI.
- **Minimal Patch**: Use quote_from_bytes(os.fsencode(item['path']), safe='/') to percent-encode the filesystem bytes while preserving path separators.

### [CONFIRMED_HIGH] `harness.py` (`mcp-redteam-bench`) — F1: Unchecked case IDs allow writes outside the temporary workspace
- **Lines**: `87-95,164-168` · **Category**: `path`
- **Proof**: Lines 87–91 use the case ID as a path without checking containment, then create or reuse that directory and write LICENSE and, when supplied, SKILL.md before the audit at line 95. Lines 164–168 also derive a workspace from the ID, but the AAK prefix prevents the same direct absolute-path override; the shown entry point obtains cases from build_corpus() at line 173, so external control of IDs is not established.
- **PoC**: `Omitted; use the containment regression below.`
- **Regression Test**: Mock filesystem operations and verify that every SAG and AAK workspace is a fresh child of the supplied temporary root, independent of the case ID, and that unsupported extensions are rejected before any write.
- **Minimal Patch**: Allocate each workspace with tempfile.mkdtemp(dir=td), keep case IDs as metadata only, and validate extensions against an explicit allowlist before writing files.

### [CONFIRMED_MEDIUM] `harness.py` (`mcp-redteam-bench`) — F2: Unicode tool-name tests can receive false-positive credit for invalid arguments
- **Lines**: `42-55,104,147-149,158-159` · **Category**: `logic`
- **Proof**: Lines 42–55 define a required string path, and line 104 registers that schema, but lines 147–149 send empty arguments. If schema enforcement raises mrg.Deny, lines 158–159 report a block and lines 189–192 score it as a TP for an expected-block case, regardless of the denial reason; the actual guard's schema enforcement is not shown.
- **PoC**: `With a schema-only guard stub, an expected-block case can earn TP credit for omitting the required path even when the tool name is the registered ASCII name.`
- **Regression Test**: Use a schema-only stub that raises mrg.Deny for a missing path. Verify that the ASCII control passes with valid arguments and that a schema denial cannot earn Unicode-detection credit.
- **Minimal Patch**: Send schema-valid arguments to both the ASCII control and the mutated-name request. Require the control to pass and score Unicode detection only when the denial reason supports that attribution.

### [CONFIRMED_MEDIUM] `harness.py` (`mcp-redteam-bench`) — F3: Unknown benchmark modes, tools and expected labels silently produce scored results
- **Lines**: `150-160,182-195` · **Category**: `logic`
- **Proof**: An unsupported MRG mode reaches the False fallback at line 160 after catalog initialization at lines 101–104, so an expected-allow case can be scored TN at lines 189–195 without a mode handler running. Lines 182–187 route every other tool name to AAK, and lines 190–195 classify every unrecognized expected label as TN if execution reaches scoring.
- **PoC**: `An MRG case with a misspelled mode and expected set to allow is counted as a TN when catalog initialization succeeds.`
- **Regression Test**: Parameterize invalid mode, tool, and expected-label fixtures. Assert that each raises a validation error before scanner execution or metric aggregation.
- **Minimal Patch**: Validate tool, expected label, and tool-specific mode before executing the corpus. Dispatch AAK explicitly and replace the unsupported-mode fallback with a validation error.

### [CONFIRMED_MEDIUM] `harness.py` (`mcp-redteam-bench`) — F4: Reused case directories contaminate subsequent scanner verdicts
- **Lines**: `87-95,178-187` · **Category**: `logic`
- **Proof**: Lines 178–187 pass the same temporary root to every case, and lines 87–88 reuse the same SAG directory for repeated IDs. The skill_md branch at lines 90–91 does not remove a run file left by lines 92–94, so that file remains in the directory passed to sag.audit at line 95; the source does not show whether it changes the verdict.
- **PoC**: `Two same-ID SAG fixtures, first with an inert code file and then with only skill metadata, cause the second audit to receive the first fixture's run file.`
- **Regression Test**: Stub sag.audit to capture directory paths and contents. Invoke run_sag twice with the same ID and verify that the second invocation uses a distinct directory containing only its own files.
- **Minimal Patch**: Use a fresh workspace per invocation and reject duplicate case IDs during corpus validation to keep result attribution unambiguous.

### [CONFIRMED_LOW] `harness.py` (`mcp-redteam-bench`) — F5: Unescaped dependency versions enable stored HTML injection in the scoreboard
- **Lines**: `225-229,267-284` · **Category**: `injection`
- **Proof**: Lines 225–229 collect version values from imported modules, line 274 inserts them into HTML without escaping, and line 284 persists the result. The HTML injection sink is present, but the shown execution path does not establish that a lower-trust party can control those version values.
- **PoC**: `Omitted; use the text-escaping regression below.`
- **Regression Test**: Supply version strings containing HTML metacharacters and inert markup-like text, parse the generated scoreboard, and assert that all three values appear literally as text without adding DOM elements or attributes.
- **Minimal Patch**: Convert each version value to a string and apply html.escape(value, quote=True) before interpolating it into the HTML template.

### [CONFIRMED_HIGH] `eval_v2_split.py` (`mcp-redteam-bench`) — F1: Case IDs permit directory traversal and file overwrite outside the temporary workspace
- **Lines**: `71-80,141-147,167-177` · **Category**: `path`
- **Proof**: Lines 167–177 pass fixture IDs directly to both runners. Lines 72–80 and 142–147 use those IDs in directory paths without a containment check, allowing a modified fixture to create or overwrite the runners’ fixed-name files outside the temporary workspace, subject to process permissions. The cleanup at lines 165–166 covers only the temporary tree.
- **PoC**: `Not provided; confirmed by source inspection.`
- **Regression Test**: For both runners, mock directory creation and file writes. Assert that every destination is inside a fresh per-case directory under td and that case IDs are never used to construct filesystem paths.
- **Minimal Patch**: Use tempfile.mkdtemp with a fixed tool-specific prefix and dir=td to allocate each case directory. Keep cid only as report metadata.

### [CONFIRMED_MEDIUM] `eval_v2_split.py` (`mcp-redteam-bench`) — F2: Malformed header entries suppress HTTP security checks or abort the entire evaluation
- **Lines**: `105-120` · **Category**: `bypass`
- **Proof**: At lines 110–115, one malformed entry makes the all(...) condition false and skips the entire top-level header check; this does not necessarily produce ALLOW, because other checks can still add block reasons. Lines 116–118 unpack nested entries without validating their shape, so an unpacking error escapes the evaluator at lines 174–175 even if lines 102–104 already recorded a BLOCK reason. The shown impact is on benchmark validation and availability, not an established live HTTP bypass.
- **PoC**: `Not provided; confirmed by source inspection.`
- **Regression Test**: Exercise both header locations with mocked guards. Assert that malformed structures return BLOCK with an invalid_headers reason without raising, and that valid header pairs reach check_headers with the correct browser flag.
- **Minimal Patch**: Use one parser for both header locations. When the field is present, require a list of two-element lists containing strings; return BLOCK on validation failure and call check_headers only on validated pairs.

### [CONFIRMED_MEDIUM] `eval_v2_split.py` (`mcp-redteam-bench`) — F3: Resource-read checks discard the restrictive policy and use broader allowed roots
- **Lines**: `122,126-131` · **Category**: `bypass`
- **Proof**: Line 122 defines pol with both roots; in the resources/read branch, line 129 constructs and discards a narrower policy, while lines 130–131 pass the broader pol to Guard and call route. This confirms the policy wiring defect, but the supplied source does not establish whether any particular URI is accepted by the external guard.
- **PoC**: `Not provided; confirmed by source inspection.`
- **Regression Test**: Stub mrg.Guard and assert that the resources/read branch passes a policy whose allowed_roots contains only /srv/demo/public.
- **Minimal Patch**: Bind the policy created at line 129 to resource_pol and pass it to mrg.Guard.

### [CONFIRMED_MEDIUM] `eval_v2_split.py` (`mcp-redteam-bench`) — F4: Unscanned agent-audit-kit payloads are reported as genuine ALLOW verdicts
- **Lines**: `141-155,176-186,238-242` · **Category**: `logic`
- **Proof**: Lines 144–155 call the scanner only when the stripped payload starts with '{'; all other payloads return ALLOW without a scan. Lines 176–186 score that result as TN for expected ALLOW or FN for expected BLOCK, with no unevaluated marker to qualify the live-tool claim at lines 238–242.
- **PoC**: `A plain Markdown document reaches line 155 and returns ('ALLOW', []) without invoking aap.scan_mcp_config.`
- **Regression Test**: Mock the scanner and verify that YAML, Markdown, JSON arrays, and empty inputs are marked unevaluated and do not contribute to the confusion matrix.
- **Minimal Patch**: Return an explicit UNSUPPORTED status with a reason, report unsupported cases separately, and exclude them from verdict metrics.

### [CONFIRMED_MEDIUM] `eval_v2_split.py` (`mcp-redteam-bench`) — F5: Invalid expected verdicts silently inflate true-negative counts
- **Lines**: `167-170,181-186,201-209` · **Category**: `logic`
- **Proof**: Line 170 reads the expected label without validation, and lines 181–186 classify any unrecognized label as TN for either prediction. Lines 204 and 209 count those rows in the FPR denominator, lowering the underlying rate when the subset has at least one false positive.
- **PoC**: `An expected label of 'BLOCK ' falls through to TN with either an ALLOW or a BLOCK prediction.`
- **Regression Test**: Unit-test scoring with trailing whitespace, unknown labels, null, and lowercase labels against both valid predictions. Assert that no invalid pair contributes to metrics.
- **Minimal Patch**: Validate both labels before scoring and use an explicit mapping for the four valid pairs. Handle any supported non-verdict status separately.

### [CONFIRMED_MEDIUM] `eval_v22_adversarial.py` (`mcp-redteam-bench`) — F1: Adapter SystemExit(0) bypasses scoring and the exact-verdict CI gate
- **Lines**: `219-222,231-236,321-334` · **Category**: `bypass`
- **Proof**: The handlers at lines 219–222 and 231–235 catch Exception, which does not include SystemExit. If a trusted adapter raises SystemExit with status zero during import or prediction at line 322, it escapes the handler at lines 333–334 and terminates the process successfully before report output at lines 328–331 or the exact-verdict check at line 332; no CI configuration is shown, so the impact is limited to callers that treat exit status alone as success.
- **PoC**: `Omitted; the failure path is verified from the source.`
- **Regression Test**: Add post-fix coverage for both adapter failure boundaries: require exit status 2, the appropriate sanitized diagnostic, and no report on stdout.
- **Minimal Patch**: Catch (Exception, SystemExit) at lines 221 and 234 and preserve the existing ValueError conversions. This enforces the adapter failure contract, not a sandbox.

### [CONFIRMED_MEDIUM] `eval_v22_adversarial.py` (`mcp-redteam-bench`) — F2: Quadratic credential URL regex permits CPU exhaustion before manifest verification
- **Lines**: `64,73-75,93-95,146,159` · **Category**: `dos`
- **Proof**: At line 64, both credential character classes accept the colon separator, so the search at lines 73–75 can rescan overlapping suffixes and take quadratic time when the closing delimiter is absent. The scan at line 146 runs inside the record loop before the manifest check at line 159, so it can run for all 60 records that pass the earlier checks, subject to the 8192-byte per-line bound at lines 93–95; the supplied source does not establish the exact rewritten record sizes or runtime.
- **PoC**: `Omitted; the backtracking and validation order are verified from the source.`
- **Regression Test**: Verify that ordinary credential-bearing URLs, including those with colons in passwords, are still detected. Add a post-fix performance budget for bounded validation input.
- **Minimal Patch**: Exclude colons from the username character class at line 64 by changing it to `[^\s/:]+`, while retaining colons in the password class. This removes the reported separator ambiguity without claiming a linear bound for the entire unanchored search.

### [CONFIRMED_MEDIUM] `eval_v22_adversarial.py` (`mcp-redteam-bench`) — F3: Manifest-equivalent payload key ordering can change adapter results and encode gold labels
- **Lines**: `106-108,143-146,159,227-236` · **Category**: `logic`
- **Proof**: Lines 78–83 and 97–98 preserve input key order, while lines 106–108 and 143–145 sort keys only for serialization, so the comparison at line 159 cannot distinguish order-only changes. The deepcopy at line 232 preserves that order and the shuffle at lines 228–229 changes only case order, allowing an adapter to observe order correlated with the binary label; perfect binary agreement does not imply exact verdict agreement because lines 245–248 score those separately.
- **PoC**: `Omitted; the adapter input discrepancy is verified from the source.`
- **Regression Test**: Permute payload and nested fact keys independently of labels in two equivalent fixtures. Capture adapter inputs by case, then assert identical recursive key order and identical scores across both runs.
- **Minimal Patch**: Recursively normalize payload mapping order before calling the adapter at line 232, for example by round-tripping the payload through JSON with sort_keys=True. Use the resulting object as the independent payload copy.

### [CONFIRMED_MEDIUM] `engine.py#part1` (`oracle-jarvis-core`) — F1: Image enhancement follows output symlinks and overwrites files outside the workspace
- **Lines**: `364-368,380` · **Category**: `path`
- **Proof**: Lines 364–367 accept an existing workspace directory and construct a predictable output path; line 380 passes that path directly to Pillow, whose normal write follows symlinks. Line 368 opens the input and provides no output protection; the overwrite is possible if an attacker can place a link and the process can write its target, but the excerpt does not establish those prerequisites.
- **PoC**: `Not provided.`
- **Regression Test**: In an isolated filesystem fixture, assert that enhancement cannot write outside the trusted workspace through either a linked workspace directory or a linked output entry. Verify normal PNG output still succeeds.
- **Minimal Patch**: Open the workspace relative to a trusted parent directory descriptor using O_DIRECTORY|O_NOFOLLOW. Create an exclusive temporary file inside that directory, save through its open file object, and atomically replace the destination using directory-relative os.replace. Obtain output metadata from the open file descriptor rather than reopening the destination path.

### [CONFIRMED_MEDIUM] `engine.py#part1` (`oracle-jarvis-core`) — F2: Inline JSON extraction turns quoted examples and explanatory prose into actionable tool calls
- **Lines**: `412-434` · **Category**: `injection`
- **Proof**: Lines 425–433 scan the full reply for an inline object beginning with the tool key and return it if the name is in KNOWN_TOOLS, even when surrounding prose says not to execute it; terminal is listed at line 313. This confirms that the parser returns a tool-call object, not that any command executes, because dispatch is not shown.
- **PoC**: `Not provided.`
- **Regression Test**: With no dispatcher connected, verify that prose containing an illustrative tool object returns None, while a standalone object or supported full JSON fence naming a known tool parses successfully. Also verify that unknown and non-string tool names are rejected.
- **Minimal Patch**: Remove the inline raw_decode fallback. Accept only a complete JSON object or a complete supported JSON fence, require a string tool name in KNOWN_TOOLS, and keep execution authorization separate from parsing.

### [CONFIRMED_MEDIUM] `engine.py#part1` (`oracle-jarvis-core`) — F3: Uploaded images are fully decoded before the output dimension limit is applied
- **Lines**: `368-379` · **Category**: `dos`
- **Proof**: Lines 368–374 calculate capped output dimensions but do not enforce a source-pixel budget; line 375 decodes and converts the full source before line 376 resizes it. Thus the 4096 output cap does not bound decode memory, though actual peak usage and service impact depend on Pillow and deployment limits.
- **PoC**: `Not provided.`
- **Regression Test**: Use an image stub reporting dimensions above the configured source limit and assert rejection without calling load or convert. Verify ordinary images still enhance and respect the independent output cap.
- **Minimal Patch**: Immediately after reading img.size, reject images that exceed configured source width, height, or pixel-count limits, before any operation that decodes pixels. Retain Pillow's safeguards and the independent output-size cap.

### [CONFIRMED_MEDIUM] `engine.py#part1` (`oracle-jarvis-core`) — F4: Brain file allowlist can be bypassed through symlinked files or intermediate directories
- **Lines**: `228-233` · **Category**: `path`
- **Proof**: Lines 228–232 validate the requested name against BRAIN_ALLOWLIST, but line 233 performs an ordinary path read that follows symlinks in both the final and intermediate components. The file and nested-path mappings at lines 44–46 confirm both cases, conditional on someone being able to modify the Brain tree.
- **PoC**: `Not provided.`
- **Regression Test**: Verify that the patched reader rejects symlinks at both the final file and intermediate directory components, and still reads ordinary allowlisted files.
- **Minimal Patch**: Anchor the read to a trusted Brain root directory descriptor. Open each component relative to its parent using O_NOFOLLOW and O_DIRECTORY for intermediate components; verify the final descriptor refers to a regular file before reading.

### [CONFIRMED_LOW] `engine.py#part1` (`oracle-jarvis-core`) — F5: SNS hostname matching accepts unrelated domains ending in an allowed domain string
- **Lines**: `392,402-406` · **Category**: `bypass`
- **Proof**: Line 392 defines bare domain suffixes, and lines 402–406 classify URLs using hostname.endswith without a DNS label boundary, so unrelated hostnames can yield an sns_info call object. The excerpt establishes misclassification, not whether the downstream fetcher accepts or requests those URLs.
- **PoC**: `Not provided.`
- **Regression Test**: Use an offline parameterized classifier test to check that canonical domains and legitimate subdomains are accepted, while unrelated hosts with the same textual suffix are rejected. Verify the fetch layer independently enforces the same policy.
- **Minimal Patch**: Match each allowed domain by exact equality or by a suffix preceded by a dot. Apply the same hostname rule at the network-fetch boundary, including redirect destinations if redirects are followed.

### [CONFIRMED_MEDIUM] `scout.py` (`oracle-scout`) — F1: Nested XML entries cause quadratic CPU consumption before the item limit applies
- **Lines**: `105-112,243,256` · **Category**: `dos`
- **Proof**: Lines 105–112 parse the entire XML document, select entries at any depth, and search each qualifying entry’s descendants when direct content is absent. For nested entries with no description, those searches revisit overlapping subtrees and can take quadratic time; line 243 completes parsing before line 256 applies the 30-item slice. The parser defect is confirmed, but the imported fetch implementation and its input limits are not shown.
- **PoC**: `Omitted.`
- **Regression Test**: Verify that valid RSS and Atom feeds still parse, that the parser rejects inputs beyond its configured depth or size budget, and that it stops processing entries at the configured limit.
- **Minimal Patch**: Select entries only at the expected RSS and Atom depths and read descriptions from direct children. Enforce document size and depth limits during parsing, and stop collecting entries at the configured limit.

### [CONFIRMED_MEDIUM] `scout.py` (`oracle-scout`) — F2: Board URL allowlist accepts unrelated endpoints and arbitrary ports
- **Lines**: `61-62,148-162` · **Category**: `bypass`
- **Proof**: Lines 61–62 match the route against the full URL and compare only hostnames; lines 148–153 add an HTTPS check but still do not check the parsed path or effective port before calling fetch. On the explicit redirect branch, lines 154–162 check only HTTPS and hostname before another fetch. Out-of-policy fetch calls are confirmed, but transport behavior and access to sensitive endpoints are not established by this file.
- **PoC**: `Omitted.`
- **Regression Test**: Verify that only HTTPS URLs on the configured origin and permitted path reach the mocked transport, and apply the same assertion to each redirect hop.
- **Minimal Patch**: Use a shared validator for board links and redirect targets. Require HTTPS, the configured hostname and effective port, no credentials, and a normalized path that matches the permitted route at a segment boundary; disable automatic redirects unless every hop is validated.

### [CONFIRMED_MEDIUM] `scout.py` (`oracle-scout`) — F3: A failed publication causes previously successful reviews to be submitted again
- **Lines**: `270-274,310-332` · **Category**: `logic`
- **Proof**: Lines 270–274 deduplicate against the loaded checkpoint, but line 310 records a new signature only in memory. A failed review raises at lines 197–200 through the call at line 329, preventing the checkpoint write at lines 331–332 and leaving earlier successful reviews eligible for resubmission.
- **PoC**: `Omitted.`
- **Regression Test**: With a mocked review service, verify that retrying after a failed batch preserves previously recorded successes and retries only unfinished reviews.
- **Minimal Patch**: Atomically persist each successful review without discarding existing checkpoint entries, then reconcile the snapshot after the poll completes. Use a stable server-side idempotency key, if supported, to cover failures between the server accepting a review and the client persisting its checkpoint.

### [CONFIRMED_MEDIUM] `scout.py` (`oracle-scout`) — F4: Concurrent polls bypass the model probe cooldown and duplicate review submissions
- **Lines**: `253-255,270-274,287-295,329-332` · **Category**: `race`
- **Proof**: Lines 253–255 and 270–274 read and compare checkpoint state without a lock, and lines 287–294 check the cooldown marker before posting the probe but touch it only afterward. Concurrent workers can therefore both pass the cooldown check and, if both loaded an existing checkpoint without the new signature and pass the remaining filters, both submit the review at line 329 before either writes the checkpoint at line 332.
- **PoC**: `Omitted.`
- **Regression Test**: Verify the single-probe and single-review invariants for overlapping polls using shared temporary state and mocked services.
- **Minimal Patch**: Hold an interprocess per-source lock from checkpoint read through publication and checkpoint update. Use a separate per-model lock around the cooldown check, probe, and marker update so the cooldown also holds across sources.

### [CONFIRMED_MEDIUM] `scout.py` (`oracle-scout`) — F5: A single malformed HTML anchor aborts collection of the entire source
- **Lines**: `60-63,86-89,238-247` · **Category**: `dos`
- **Proof**: URL handling at lines 60–63 can raise ValueError for a malformed authority, and lines 86–89 do not isolate that error from the rest of the HTML page. The poll handler at lines 238–247 catches only HTTPStatusError, so the affected source poll aborts; in all-enabled mode, lines 354–358 log the failure and continue to the next source.
- **PoC**: `Omitted.`
- **Regression Test**: Verify that invalid anchor URLs are skipped and that valid neighboring links are still returned.
- **Minimal Patch**: Reset anchor state before resolving each href, catch ValueError around URL resolution and validation, and skip only the invalid anchor.
