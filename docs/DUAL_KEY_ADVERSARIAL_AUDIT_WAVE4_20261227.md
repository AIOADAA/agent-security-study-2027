# Dual-Key Adversarial Code Audit — Wave 4 (2026-12-27)

- **Hunter:** `gpt-6.3-astra` · **Verifier:** `gpt-6.2-sol`
- **Files audited:** `13` (`13/13` HTTP 200)
- **Total tokens:** `57,356`
- **Confirmed defects:** **`28`** (`11` HIGH, `16` MEDIUM) · **Rejected:** `0`

## `live_adapters/_worker.py` (status=200, tok=2453)
- **[HIGH] L24 Python audit hook does not enforce offline isolation**
  - Evidence: The hook blocks selected Python audit events but permits native library calls. Code executed by bridges.resolve() or bridges.inspect() can use ctypes.CDLL(None).system(...) on POSIX to execute commands without triggering os.system or subprocess audit events. Native socket calls similarly bypass the network restriction.
  - Verifier: The audit hook denies selected Python events but does not enforce process or network isolation for native scanner code.
  - Fix: Enforce process execution and network restrictions at the OS level before loading scanner code, using an appropriate sandbox such as seccomp and network namespaces on Linux. Treat the Python audit hook only as defense in depth.
- **[HIGH] L14 Scanner code can forge worker protocol responses through the duplicated stdout descriptor**
  - Evidence: os.dup(1) creates a descriptor in the same process as scanner code. Redirecting descriptors 1 and 2 does not protect the duplicate. Malicious scanner code can discover it through /proc/self/fd or Python frame inspection, write a forged JSON response using os.write(), and terminate with os._exit(0) before the legitimate response is written.
  - Verifier: Redirecting stdout and stderr leaves the duplicated protocol descriptor open and writable in the same process as scanner code.
  - Fix: Keep the trusted protocol descriptor exclusively in a separate supervisor process. Run scanner code in a restricted child that does not inherit that descriptor, and validate child results before constructing the final response.
- **[MEDIUM] L25 Unbounded protocol input permits worker memory exhaustion**
  - Evidence: sys.stdin.buffer.read() consumes the entire input without a size limit before strict_json can validate it. A sender can exhaust worker memory with an oversized request, including malformed JSON. Processing also retains the decoded request and accumulated result rows simultaneously.
  - Verifier: The worker reads all of stdin into memory without a size limit before JSON validation begins.
  - Fix: Read at most a configured maximum request size plus one byte and reject oversized requests before parsing. Enforce limits on job counts, artifact counts, and aggregate artifact sizes, backed by an OS-level worker memory limit.

## `live_adapters/bridges.py` (status=200, tok=8641)
- **[HIGH] L98 Nested scan containers silently discard top-level findings**
  - Evidence: _sag_rows prioritizes a nested container over the document's own findings. A report such as {"findings":[{"rule_id":"SR-09","severity":"high"}],"results":[{"findings":[]}]} returns an empty list and produces a clean SCORED decision despite an explicit high-severity finding.
  - Verifier: When a nested container is present, `_sag_rows` ignores top-level findings, and the empty-result checks do not detect the omission unless separate summary fields flag it.
  - Fix: Reject reports containing both findings and a nested results container unless their consistency is explicitly verified, or aggregate both using a documented deduplication scheme.
- **[HIGH] L218 SSE replies are inspected before their corresponding requests**
  - Evidence: For a sent.json/reply.sse transcript, stream.feed and stream.finish run before guard.inspect_json(files["sent.json"]). Stateful request-response checks therefore evaluate the reply without the request's pending IDs or authorization context, unlike the JSON transcript branch. This can produce incorrect allow or block decisions.
  - Verifier: The SSE branch feeds and, when applicable, finishes the reply stream before inspecting `sent.json`, so reply checks cannot use state established by that request.
  - Fix: Inspect sent.json first when present, retain its decision, then create and feed the SSE stream using the same guard instance.
- **[HIGH] L241 Dotted module discovery executes parent packages before checking the trusted root**
  - Evidence: importlib.util.find_spec(name) imports the parent package for dotted module names. The parent spec is checked only for package status, not its origin. An attacker-controlled package earlier on the remaining sys.path can execute its __init__.py during discovery when the requested package is absent from the trusted root, even though the subsequent child-origin check rejects it.
  - Verifier: Resolving a dotted name with `util.find_spec` can execute a parent package from outside the trusted root before the child origin is checked.
  - Fix: Validate every parent package's origin and search locations against the trusted root before importing it. Resolve dotted components using PathFinder with explicitly restricted search paths, or perform discovery in an isolated interpreter with a controlled import path.
- **[MEDIUM] L124 Scanner output is buffered without a size limit**
  - Evidence: scan_sag redirects all scanner stdout into an unbounded StringIO and then parses the entire accumulated string. The 10,000-finding limit is enforced only after output generation, JSON parsing, and recursive flattening. An artifact that triggers large numbers of findings or large repeated excerpts can exhaust memory before the limit is reached.
  - Verifier: `scan_sag` buffers stdout without a size cap and parses and flattens the report before enforcing the 10,000-finding limit.
  - Fix: Replace StringIO with a size-limited text sink that raises on overflow, impose a cumulative finding limit during report traversal, and enforce scanner resource limits where practical.

## `live_adapters/core.py` (status=200, tok=5661)
- **[HIGH] L108 Symlink TOCTOU allows reads outside the validated filesystem tree**
  - Evidence: read_bytes() validates every component using regular_path() and then independently opens the pathname. An attacker with write access to a containing directory can replace the validated file or an ancestor with a symlink between validation and open, causing the process to read an arbitrary accessible file. Replacing the file with a FIFO can also block the reader indefinitely.
  - Verifier: The separate pathname open does not bind to the entries checked by lstat, so concurrent replacement can redirect the read or make the open block.
  - Fix: On POSIX, walk components using descriptor-relative opens with O_DIRECTORY and O_NOFOLLOW, then open the leaf with O_NOFOLLOW and O_NONBLOCK and verify its type using fstat() before reading. On Windows, use handle-based traversal that rejects reparse points. Do not reopen a validated pathname.
- **[MEDIUM] L124 Lexical tool-root separation can be bypassed through filesystem aliases**
  - Evidence: Path.is_relative_to() compares path components rather than filesystem identities. On Windows with short filenames enabled, a repository at C:\LongRepositoryName can also be accessed through C:\LONGRE~1. A tool root beneath the short-name alias passes both containment checks against the long-name repository path. Neither path needs to contain a symlink or reparse point. On POSIX, an absolute tool root also bypasses both checks when repo is relative.
  - Verifier: The lexical containment checks do not compare filesystem identities or normalize a relative repo path against the required absolute tool root.
  - Fix: Normalize both paths to absolute canonical existing paths before comparison. For robust alias detection, compare filesystem identities of each root against the other root's ancestor chain using samefile() or platform-specific handle identities, and fail closed on resolution errors.
- **[MEDIUM] L56 JSON decoding permits substantial memory amplification before structural limits are enforced**
  - Evidence: A corpus under MAX_TOTAL can contain a single JSON array of approximately 11 million empty arrays. json.loads() materializes all of them before parse_cases() checks the row type, and canonical() then serializes the entire structure again. This can consume hundreds of megabytes or more and exhaust a constrained worker. The case and artifact count limits do not protect this decoding step.
  - Verifier: strict_json fully decodes and reserializes each line before parse_cases checks its structure, so the byte limit does not bound decoded memory use to a comparable size.
  - Fix: Use a bounded streaming JSON parser that enforces nesting depth, token count, container sizes, and schema constraints during decoding. Reject oversized structures before materializing or canonicalizing them.
- **[MEDIUM] L166 Eager corpus splitting amplifies newline-only input into hundreds of megabytes**
  - Evidence: data.split(b"\n") constructs the complete list before iteration. A permitted 32 MiB input consisting entirely of newlines produces 33,554,433 list entries, requiring at least 256 MiB for pointers alone on a 64-bit interpreter. Blank lines are skipped, so MAX_CASES never limits this allocation.
  - Verifier: The eager split allocates roughly 256 MiB in list pointers alone for a 32 MiB newline-only corpus on a 64-bit interpreter before blank lines are skipped.
  - Fix: Iterate over lines incrementally using io.BytesIO(data) or an index-based newline scanner instead of constructing a list of every line. Consider bounding the total physical line count as well.

## `live_adapters/runner.py` (status=200, tok=3574)
- **[HIGH] L40 Unbounded worker stdout can exhaust broker memory**
  - Evidence: subprocess.run captures the entire worker stdout in memory before strict_json or row-count validation runs. A scanner producing excessive output in response to crafted artifacts can exhaust broker memory even within the timeout.
  - Verifier: subprocess.run buffers all worker stdout without a byte limit before JSON parsing or row-count validation, so excessive output can exhaust broker memory before the timeout.
  - Fix: Read worker stdout incrementally with an enforced byte limit. Terminate the worker and invalidate the batch immediately when the limit is exceeded.
- **[MEDIUM] L39 Worker timeout does not terminate descendant processes**
  - Evidence: subprocess.run(timeout=...) kills only the direct worker process. Scanner subprocesses spawned by the worker can survive a timeout, continue consuming resources, and retain inherited pipe handles. On Windows, retained handles can also prevent timeout cleanup from completing.
  - Verifier: The timeout kills only the direct worker, so any descendants can survive and inherited stdout handles can delay cleanup on Windows.
  - Fix: Launch workers in a dedicated POSIX process group or Windows Job Object and terminate the entire process tree on timeout or output-limit violations.
- **[MEDIUM] L61 Single-pass run iterators silently discard non-live benchmark results**
  - Evidence: The benchmark loop iterates over runs separately for each origin. If runs is a generator, the first comprehension exhausts it while selecting live runs, silently omitting all component, synthetic, and external runs and bypassing their duplicate checks.
  - Verifier: The live filter consumes a single-pass runs iterator, leaving later cohorts empty and bypassing their duplicate checks.
  - Fix: Materialize runs once with runs = tuple(runs) before iterating over origins, or partition all runs by origin in a single pass.
- **[MEDIUM] L77 Release report accepts an unverified corpus identity**
  - Evidence: release_report copies the caller-supplied corpus_sha256 directly into the release report without checking that it identifies run.cases. A measured run from one corpus can therefore be reported under another corpus's digest, defeating the stated corpus identity guarantee.
  - Verifier: release_report emits the caller-supplied corpus digest without verifying that it identifies the corpus used by the measured run.
  - Fix: Compute the digest from the canonical corpus manifest associated with the measured run, or verify the supplied digest against an immutable, previously validated corpus identity bound to the run.

## `live_adapters/scoring.py` (status=200, tok=3282)
- **[MEDIUM] L113 Synthetic scoring enforces corpus limits only after executing predictions**
  - Evidence: synthetic() iterates over cases, invokes predict(), and accumulates Decision objects before Run.__post_init__ validates the tuple type and MAX_CASES limit. An oversized tuple causes excessive computation and allocation before rejection, while an unbounded iterable can exhaust memory without ever reaching validation.
  - Verifier: synthetic() calls predict() and accumulates decisions before Run validates the corpus type and size, so oversized inputs incur uncapped work and an unbounded iterable can exhaust memory before validation.
  - Fix: Validate that cases is a tuple containing between 1 and MAX_CASES valid Case objects with unique IDs before invoking predict(). Share the validation logic with Run.__post_init__.

## `precommit_kit/cli.py` (status=200, tok=3704)
- **[MEDIUM] L77 Blocked tool results can pass the hook when findings are below the configured threshold**
  - Evidence: A SCORED result with blocked=True and nonempty hits does not set the report status to ERROR. exit_code() subsequently considers only finding severities, so a blocked result containing only medium findings returns 0 under the default high threshold. The tool's explicit block decision is discarded.
  - Verifier: The hook discards the blocked flag on SCORED results with findings, so a blocked result containing only medium findings can exit 0 under the default high threshold.
  - Fix: Preserve blocked decisions independently of finding severity and return a nonzero exit code for blocked results. Keep blocked results without findings classified as incomplete scans.

## `precommit_kit/index.py` (status=200, tok=3421)
- **[MEDIUM] L33 Unbounded Git output defeats staged diff resource limits**
  - Evidence: subprocess.run captures all stdout in memory before returning. snapshot() therefore buffers an arbitrarily large staged diff, and staged() subsequently splits the entire buffer into additional allocations before enforcing MAX_PATHS. An oversized index containing many entries or long paths can exhaust memory before rejection. The timeout does not bound memory consumption.
  - Verifier: Git stdout is buffered without a byte limit and split into records before MAX_PATHS is checked, so an oversized staged diff can exhaust memory before rejection.
  - Fix: Stream Git stdout with a hard byte limit and enforce the record count incrementally. Terminate and reap Git immediately when either limit is exceeded.
- **[HIGH] L27 Absolute executable path does not establish Git executable trust**
  - Evidence: shutil.which("git") searches the inherited executable search path. If PATH contains an absolute attacker-controlled repository directory before the legitimate Git installation, a repository-supplied executable named git (or git.exe on Windows) resolves to an absolute path and passes the check. subprocess.run then executes it with the hook user's privileges.
  - Verifier: shutil.which searches the inherited PATH, so an executable in an earlier absolute attacker-controlled directory passes the path check and runs with the hook user's privileges.
  - Fix: Resolve Git from an explicitly trusted installation path or a restricted search path containing only trusted directories, and reject executable locations writable by untrusted repository contributors.

## `release_diff/diff_releases.py` (status=200, tok=8024)
- **[HIGH] L56 Incomplete reports accepted when both omit the same corpus units**
  - Evidence: Validation rejects corpus_size only when it is smaller than len(rows). Two reports declaring corpus_size=1000 but containing the same single unit pass validation and comparison. The remaining 999 units, including any changed blocking decisions, are excluded from the review despite the requirement for complete reports.
  - Verifier: Validation accepts a declared corpus size larger than the row count, and comparison does not detect omissions shared by both reports.
  - Fix: Require corpus_size == len(rows) and verify the unit set against an authoritative corpus manifest when available.
- **[HIGH] L215 Temporary directory substitution permits arbitrary file overwrite**
  - Evidence: In an attacker-writable output parent, another process can rename the directory created by mkdtemp and replace its pathname with a symlink while render(result) runs. Subsequent write_bytes calls follow the substituted directory and any pre-positioned file symlinks, allowing files writable by the invoking process to be truncated or overwritten. The initial regular_path check does not protect subsequent pathname resolution.
  - Verifier: The parent check does not pin the temporary directory, so pathname-based writes can follow a substituted symlink where parent permissions allow replacement.
  - Fix: Require a trusted output parent or pin directory handles and create files relative to the verified temporary directory descriptor using O_CREAT | O_EXCL | O_NOFOLLOW. Use equivalent safe handle-based operations on Windows and protect publication and cleanup against directory substitution.
- **[MEDIUM] L216 POSIX rename can replace a concurrently created output directory**
  - Evidence: The target existence check and tmp.rename(target) are separate operations. On POSIX, if another process creates an empty target directory between them, rename silently replaces it. This violates the new-output-directory requirement and differs from Windows rename behavior.
  - Verifier: The existence check is separate from publication, and POSIX rename can replace an empty target directory created in between.
  - Fix: Publish using an atomic no-replace operation such as renameat2 with RENAME_NOREPLACE on Linux or an equivalent platform-specific primitive. Fail closed where exclusive publication cannot be guaranteed.
- **[MEDIUM] L109 Markdown identifiers can be interpreted as structural markup**
  - Evidence: _md leaves hyphens, periods and spaces unescaped. A valid unit identifier of '---' produces the Markdown line '- ---', which CommonMark interprets as a thematic break rather than a displayed identifier. Likewise, '1. example' can become a nested ordered list. A newly allowed unit can therefore be obscured or misrepresented in the Markdown review.
  - Verifier: The accepted identifier `---` is emitted as `- ---`, which CommonMark parses as a thematic break instead of a list item.
  - Fix: Entity-encode hyphens and periods as well as other Markdown punctuation, or use a context-aware Markdown renderer that preserves identifiers as literal text.

## `sgc_profiler/_paths.py` (status=200, tok=5321)
- **[MEDIUM] L201 Restoring mtime bypasses asset modification detection**
  - Evidence: _snapshot() compares only device, inode, size, and mtime. A file owner can overwrite an asset in place with equal-length content and restore its original mtime using os.utime(ns=...) before the final checks. Both snapshots then match despite the content changing during processing, allowing inconsistent reads or hash/inspection bypasses.
  - Verifier: On POSIX, an in-place same-length modification can evade both final checks because `_snapshot()` compares identity, size, and mtime but not change time or contents.
  - Fix: Include st_ctime_ns in POSIX snapshots and use native change-time information on Windows. For integrity-sensitive processing, capture a private immutable copy and perform all inspection, hashing, and consumption against that same copy.
- **[MEDIUM] L75 Windows short-name aliases bypass restricted directory names**
  - Evidence: literal() validates supplied path components without resolving their actual long names. On a Windows volume with 8.3 aliases enabled, a restricted directory such as EasyAntiCheat can be addressed through an alias such as EASYAN~1. The alias passes component(), and directory() checks attributes and identity without validating the corresponding long name. Ordinary directories with restricted names therefore remain accessible through their aliases.
  - Verifier: On Windows volumes with 8.3 aliases enabled, `literal()` checks only the supplied spelling, and `directory()` never checks the resolved long name against the restricted-name policy.
  - Fix: On Windows, obtain the actual long component name from each pinned handle and apply component() to it before accepting the directory or file. Alternatively, reject short-name aliases by verifying the supplied component against the actual directory entry.

## `sgc_profiler/_windows.py` (status=200, tok=2225)
- **[HIGH] L55 Attribute-only directory handles do not prevent rename or replacement**
  - Evidence: Directories are opened with FILE_READ_ATTRIBUTES (0x80) only. Windows share-access accounting does not enforce the requested sharing restrictions for an attribute-only open that requests no data, execute, or delete access. Consequently, FILE_SHARE_READ does not reliably pin the directory against deletion or renaming. An attacker with sufficient directory permissions can rename a validated ancestor and replace it with a junction before a subsequent pathname-based open.
  - Verifier: The directory branch requests only FILE_READ_ATTRIBUTES (0x80), so Windows share-access accounting does not enforce the omitted FILE_SHARE_DELETE and the retained handle does not prevent renaming before a later pathname-based open.
  - Fix: Request FILE_LIST_DIRECTORY (0x1) in addition to FILE_READ_ATTRIBUTES for directory handles so the open participates in share-access accounting. Retain all ancestor handles throughout the protected operation and fail closed if the stronger access cannot be obtained.

## `sgc_profiler/benchmark.py` (status=200, tok=5396)
- **[LOW] L99 Extension aggregation exceeds MAX_EXTENSIONS by one**
  - Evidence: If 256 distinct valid extensions are recorded before any '(other)' extension, the next distinct extension is remapped to '(other)', which is then inserted as a 257th key. This violates the configured extension cardinality bound.
  - Verifier: When 256 extension keys already exist and '(other)' is absent, record() remaps the next unseen extension to '(other)' and inserts it as the 257th key.
  - Fix: Reserve one slot for '(other)' by limiting distinct non-overflow extensions to MAX_EXTENSIONS - 1, or explicitly initialize and account for the overflow bucket.

## `sgc_profiler/estimator.py` (status=200, tok=4261)
- **[MEDIUM] L68 Crafted fat Mach-O header bypasses executable magic rejection**
  - Evidence: A big-endian fat Mach-O with 45 slices and first CPU type 0x01000107 starts with CAFEBABE 0000002D 01000107. The detector interprets this as Java major version 45, constant pool count 256, and constant pool tag 1. An attacker can place an unsupported CPU entry first and a supported executable architecture later. detect_magic returns java_class, so is_executable_magic returns false and _sample processes the native executable.
  - Verifier: The supplied fat Mach-O prefix passes both Java header checks, so is_executable_magic returns false and _sample proceeds without rejecting it.
  - Fix: Fail closed on ambiguous CAFEBABE headers. Either reject all such files or validate the Java class structure and exclude plausible fat Mach-O layouts before granting the Java exception. Charge any additional validation reads against the shared budget.

