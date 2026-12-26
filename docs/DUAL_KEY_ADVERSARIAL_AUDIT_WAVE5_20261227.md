# Dual-Key Adversarial Code Audit — Wave 5 (2026-12-27)

- **Hunter:** `gpt-6.3-astra` · **Verifier:** `gpt-6.2-sol`
- **Files audited:** `11` (`11/11` HTTP 200)
- **Total tokens:** `71,957`
- **Confirmed defects:** **`28`** (`10` HIGH, `17` MEDIUM, `1` LOW) · **Rejected:** `1`

## `mga_monitor.py` (status=200, tok=12643)
- **[HIGH] L108 Ancestor symlink replacement bypasses repository containment**
  - Evidence: _local and _kind validate path components before subsequent pathname-based operations. An attacker can replace a validated skills directory with a symlink to an external directory before _read opens a child. O_NOFOLLOW protects only the final component on POSIX and is unavailable on Windows. The same race affects _write, allowing a custom lock path's parent to be redirected outside the repository before temporary-file creation and replacement.
  - Verifier: Ancestor checks do not pin directories, so later pathname-based reads and writes can follow a replaced ancestor despite final-component no-follow protection.
  - Fix: Anchor traversal to trusted directory handles, open each component relative to its pinned parent with no-follow semantics, and perform reads, enumeration, temporary-file creation and replacement relative to those handles. Use equivalent reparse-safe Windows handle operations or fail closed.
- **[MEDIUM] L417 Directory enumeration can exhaust memory before the entry limit applies**
  - Evidence: Path.iterdir() materializes the directory listing before yielding entries on CPython versions using os.listdir() or list(os.scandir()). A malicious directory containing millions of entries can therefore exhaust memory before the len(pending) > MAX_FILES check executes.
  - Verifier: On CPython versions that materialize directory listings in Path.iterdir(), memory can be exhausted before the loop enforces MAX_FILES.
  - Fix: Use streaming os.scandir() in a context manager and enforce the entry budget as each entry is obtained, preferably against a pinned directory descriptor.
- **[MEDIUM] L238 Percent-encoded metadata addresses evade IMDS detection**
  - Evidence: The URL https://%31%36%39.254.169.254/latest/meta-data/ is normalized by WHATWG URL consumers to the metadata address 169.254.169.254. urlsplit leaves the hostname percent-encoded, so both ipaddress.ip_address and _parse_whatwg_ipv4 reject it, while the raw _IMDS regex also misses it. HTTPS avoids the separate plaintext warning.
  - Verifier: _endpoint does not percent-decode hostnames before IP parsing, and the raw IMDS pattern misses the encoded address.
  - Fix: Apply strict WHATWG-compatible host percent-decoding and normalization before numeric address parsing, and flag ambiguous or malformed host encodings rather than silently treating them as ordinary domains.
- **[MEDIUM] L411 Windows case-insensitive Path equality silently skips distinct files**
  - Evidence: The seen set contains Path objects, whose Windows equality and hashing are case-insensitive even on NTFS directories configured for case-sensitive lookup. Such a directory can contain both tool.json and TOOL.json. After one is visited, the other is silently skipped, allowing an added or modified file to escape hashing and policy inspection.
  - Verifier: On Windows, case-insensitive Path equality can make seen skip a distinct case-variant entry before hashing or policy inspection.
  - Fix: Track visited entries using exact repository-relative path strings and explicitly reject case-folding collisions when filesystem semantics cannot be established safely.

## `mga_reporters.py` (status=200, tok=2391)
- **[MEDIUM] L56 Windows SARIF artifact paths encode directory separators as literal backslashes**
  - Evidence: On Windows, a native path such as src\config.json becomes src%5Cconfig.json because quote_from_bytes preserves only forward slashes. URI consumers can interpret this as a single filename rather than a nested path, preventing findings from being associated with the correct repository file. Drive-qualified paths are also incorrectly serialized as relative URIs.
  - Verifier: The SARIF URI encoder escapes Windows backslash separators as `%5C` and drive colons as `%3A`, so nested paths lose their URI segment boundaries and drive-qualified paths become relative URI references.
  - Fix: Normalize native Windows path separators to forward slashes before URI encoding. Emit repository-relative URI paths where possible and use proper file URIs for absolute paths. Preserve literal backslashes in POSIX filenames.

## `sgc_discovery.py` (status=200, tok=4854)
- **[MEDIUM] L63 Metadata link checks are vulnerable to symlink and reparse-point TOCTOU**
  - Evidence: _read() validates the parent chain and calls path.lstat() before independently opening path. An attacker able to modify the metadata directory can replace the checked file or an ancestor with a symlink or reparse point between validation and open, causing discovery to read metadata outside the validated tree.
  - Verifier: The pathname-based open is separate from the parent-chain and link checks, so a process able to modify the checked tree can redirect the metadata read.
  - Fix: Open metadata through securely acquired directory handles with no-follow semantics for every component. On POSIX use descriptor-relative opens with O_NOFOLLOW; on Windows use reparse-safe handle-based traversal. Validate the opened file handle before reading.
- **[MEDIUM] L63 Named-pipe manifests can indefinitely block discovery**
  - Evidence: _read() rejects links but does not require a regular file. On POSIX, a FIFO named appmanifest_1.acf in a scanned directory passes the link check, and path.open("rb") blocks indefinitely waiting for a writer. The byte limit does not protect against blocking opens or reads.
  - Verifier: A POSIX FIFO is not a link, and the blocking open can wait indefinitely for a writer before the byte limit applies.
  - Fix: Reject non-regular files and use a nonblocking, no-follow open on POSIX followed by fstat() to verify that the acquired descriptor represents a regular file before reading.
- **[MEDIUM] L96 Unbounded directory enumeration and aggregate manifest processing**
  - Evidence: _children() materializes and sorts every matching directory entry without a count limit. _manifest_names() then reads every matching manifest and retains its installation directory and name. An attacker controlling a scanned directory can supply arbitrarily many entries or large manifests, exhausting memory or CPU despite the per-file 4 MiB limit.
  - Verifier: Directory matches are fully materialized and sorted, and manifest processing has no aggregate count or byte budget.
  - Fix: Enforce per-directory and global entry counts, aggregate metadata byte budgets, and retained string length limits. Apply enumeration limits before materializing or sorting entries.
- **[LOW] L86 Case-insensitive Steam library deduplication drops distinct POSIX libraries**
  - Evidence: parse_libraryfolders() deduplicates paths using raw.casefold() on every platform. On a case-sensitive filesystem, valid distinct libraries such as /mnt/Games and /mnt/games collapse into one entry, silently excluding installations from the second library.
  - Verifier: Using raw.casefold() as the deduplication key drops distinct library paths that differ only in case on a case-sensitive filesystem.
  - Fix: Use os.path.normcase() on normalized paths instead of unconditional casefold(), preserving case distinctions on POSIX.

## `sgc_engine.py` (status=200, tok=7339)
- **[HIGH] L99 Directory traversal escapes the validated root through symlink or junction replacement**
  - Evidence: The planner checks folder.lstat() and then independently opens os.scandir(folder). A concurrent attacker can replace the checked directory with a symlink or Windows junction between these operations. Additionally, lstat() follows intermediate path components, so replacing an ancestor of a queued directory can redirect traversal without triggering the final-component link check. This permits enumeration and metadata disclosure outside the validated root.
  - Verifier: The final-component lstat check does not bind the subsequent scandir call to the checked directory or protect against replacement of an ancestor, allowing enumeration outside the validated root.
  - Fix: Traverse using pinned directory handles with no-follow semantics and validate directory identities relative to the trusted root. On Windows, reject reparse points throughout the handle-relative traversal. Do not reopen previously validated directories by absolute pathname.
- **[HIGH] L205 Path-based hashing is not bound to the validated file identity**
  - Evidence: windows.check_file(root, p, fid, ...) and digest(p) are separate pathname operations. A concurrent attacker can replace the file or an ancestor after validation, cause the digest to be calculated over another file, and restore the original path before the next identity check. The same issue affects post-compression and rollback verification. Consequently, the journal can contain a hash belonging to a different file, and verification can report a match without hashing the actual compressed file.
  - Verifier: With verification enabled, the pre-compression, post-compression, and rollback digest calls use a pathname rather than the validated file identity, so their hashes can describe a different file.
  - Fix: Open the file through a trusted, no-follow directory chain, verify its identity using the resulting handle, and hash that handle rather than reopening the pathname. Apply the same identity-bound operation to pre-compression, post-compression, and rollback verification.
- **[MEDIUM] L108 Global scan budget exhaustion does not terminate directory traversal**
  - Evidence: When seen_entries exceeds max_scan_entries, the break exits only the current scandir iterator. The outer while pending loop continues opening every queued directory. A tree containing many queued directories can therefore force substantial additional filesystem operations and error allocations after the global budget has been exhausted. Empty queued directories are also opened without incrementing seen_entries.
  - Verifier: Exceeding the global entry budget breaks only the scandir loop, leaving the outer loop to open queued directories and potentially append more errors.
  - Fix: Set a global budget-exhausted flag and terminate the outer traversal immediately when the total entry limit is exceeded. Record one terminal scan error and independently bound directory opens if the budget is intended to constrain filesystem work.

## `sgc_journal.py` (status=200, tok=5810)
- **[HIGH] L94 Journal and lock files can be redirected after location validation**
  - Evidence: _check_location() validates directory components and SQLite sidecars using lstat(), but _lock() and sqlite3.connect() subsequently reopen paths by name. An attacker able to replace a checked directory or file between validation and opening can redirect the lock or database through a symlink or Windows reparse point. Replacing the lock file can also allow two writers to acquire locks on different underlying files.
  - Verifier: The writer opens the lock and database by pathname after validation, so a process with permission to replace a checked entry can redirect the open or invalidate the single-writer lock.
  - Fix: Require a trusted, non-replaceable journal directory throughout the operation. Use descriptor-relative, no-follow opens on POSIX and reparse-safe handles on Windows, verify opened file identities, and ensure SQLite and its sidecars cannot be redirected through mutable directory components.
- **[MEDIUM] L213 Post-restore integrity verification reopens an untrusted pathname**
  - Evidence: After windows.restore_one() returns, digest(path) independently opens the pathname with ordinary open(), following symlinks and reparse points without checking the recorded file_id. A concurrent replacement can cause verification to hash a different file, falsely report successful restoration, or block indefinitely on a substituted stream such as a POSIX FIFO.
  - Verifier: When a baseline hash exists, digest(path) reopens the pathname without checking the recorded file identity or requiring a regular file, so a concurrent replacement can invalidate verification or block it.
  - Fix: Perform integrity verification using a retained, validated handle to the restored regular file. Verify its identity against file_id and ensure the pathname still identifies that file before recording RESTORED.
- **[MEDIUM] L223 Restore reports success even when the journal update affects no rows**
  - Evidence: Unlike begin_file(), result(), and finish(), the restore UPDATE does not verify rowcount. SQLite permits an existing BEFORE UPDATE trigger using RAISE(IGNORE) to silently suppress the update. In that case the report increments restored and the session is marked RESTORED while the operation remains eligible for another restore.
  - Verifier: The journal schema initialization does not remove existing triggers, and the restore code counts success without checking whether the operations UPDATE was silently suppressed.
  - Fix: Capture the UPDATE cursor and require rowcount == 1 inside the transaction. Abort on mismatch and only count a restore as successfully recorded after its transaction commits.

## `sgc_safety.py` (status=200, tok=5840)
- **[HIGH] L165 Symlink and directory-swap TOCTOU bypasses file safety checks**
  - Evidence: Ancestor lstat checks and the final file lstat are separate from p.open("rb"), which follows symlinks. An attacker with write access to the scanned tree can replace a checked file or ancestor with a symlink or junction before open, causing reads outside the approved root and potentially returning COMPRESS for an unchecked target. Replacing the file with a FIFO on POSIX can also block the scanner indefinitely.
  - Verifier: The ancestor and leaf lstat checks do not bind the later p.open("rb") to the checked objects, so a path change can redirect the read outside the root or block it on a POSIX FIFO.
  - Fix: Traverse using pinned directory handles and open the final file without following links. On POSIX use descriptor-relative opens with O_NOFOLLOW, O_DIRECTORY for ancestors and O_NONBLOCK for the leaf, then validate with fstat. On Windows use handle-based traversal with reparse-point checks. Keep the verified handle through subsequent operations.
- **[HIGH] L147 Cached walk metadata bypasses current ancestor and file validation**
  - Evidence: When _walk_stat is supplied, classify_file skips all ancestor checks and uses the cached stat instead of inspecting the current file. A directory replaced with a symlink after enumeration but before classification can redirect p.open to an external file even if no changes occur during classification. The cached regular-file mode, link count, attributes and size are incorrectly applied to the replacement.
  - Verifier: Supplying _walk_stat skips ancestor checks and the leaf lstat, so a path changed after enumeration can be opened using stale metadata.
  - Fix: Treat walk metadata only as a performance hint. Open the current file through verified directory handles, obtain fresh handle-based metadata, and reject identity changes or unsafe ancestors.
- **[MEDIUM] L171 Renamed 64-bit universal Mach-O executables evade signature detection**
  - Evidence: The universal binary check recognizes FAT_MAGIC (0xCAFEBABE) and its byte-swapped form but omits FAT_MAGIC_64 (0xCAFEBABF) and FAT_CIGAM_64 (0xBFBAFECA). A valid 64-bit universal Mach-O executable renamed with an allowed extension and meeting the size threshold returns COMPRESS.
  - Verifier: The signature check omits both 64-bit universal Mach-O magic values, so a file with either signature returns COMPRESS if it passes the earlier filters.
  - Fix: Recognize both 64-bit fat magic values and parse their architecture count using the corresponding byte order. Avoid rejecting otherwise valid fat binaries solely because their architecture count exceeds an arbitrary threshold.

## `sgc_webui.py` (status=200, tok=14955)
- **[HIGH] L273 Authentication cookie leaks to unrelated loopback services**
  - Evidence: The sgc_auth cookie is scoped to 127.0.0.1 with Path=/, but cookies are not isolated by TCP port. An unrelated service on another 127.0.0.1 port receives the authentication token when the browser makes a same-site request to it. That service can replay the token directly against this server, retrieve the CSRF token from the HTML, and invoke authenticated filesystem operations. HttpOnly and SameSite=Strict do not prevent this cross-port disclosure.
  - Verifier: The host-only `sgc_auth` cookie is not port-scoped, so another service on 127.0.0.1 can receive the reusable credential on a same-site request.
  - Fix: Replace cookie authentication with an origin-scoped credential held in JavaScript memory or sessionStorage and sent through the Authorization header. Bootstrap it using a URL fragment that is immediately removed from browser history.
- **[MEDIUM] L69 Unauthenticated slow HTTP clients can exhaust every worker**
  - Evidence: sock.settimeout() establishes an inactivity timeout, not an absolute request deadline. BaseHTTPRequestHandler reads the request line and headers before authentication, without enforcing a cumulative deadline. A local attacker can occupy all 16 workers by periodically sending partial header data before each timeout, causing legitimate connections to receive 503 responses. The POST body deadline also cannot interrupt a blocking buffered read(remaining) sustained by trickled bytes.
  - Verifier: The server caps concurrent workers but uses an inactivity timeout for unauthenticated header parsing, and its body deadline cannot interrupt a buffered read already in progress.
  - Fix: Enforce an absolute deadline starting at connection acceptance for request-line, header, and body parsing. Use a watchdog that shuts down overdue sockets or deadline-aware reads that recompute the remaining timeout before each underlying socket read.
- **[HIGH] L45 Server shutdown can terminate active filesystem operations before journal finalization**
  - Evidence: The server uses daemon worker threads. On KeyboardInterrupt, serve() sets cancellation events but does not wait for the active operation to finish. server_close() closes sockets without joining daemon workers. Consequently, interpreter shutdown can terminate compression or restoration while filesystem changes or journal updates are outstanding. Restoration is particularly exposed because restore_session() is not passed a cancellation event.
  - Verifier: On Ctrl+C, `serve()` signals cancellation and closes sockets without joining daemon workers, allowing process exit before an active filesystem operation finalizes its journal.
  - Fix: Use joinable non-daemon workers or explicitly track and join active operation threads. Stop accepting requests, signal cancellation, and wait for the operation to reach a safe journal-finalization point before allowing process exit.
- **[MEDIUM] L141 Cancellation reports success for operations that cannot observe cancellation**
  - Evidence: Every action receives an active operation ID and cancellation event, and /api/cancel returns requested=true after setting that event. However, restore_session() and pick_folder() never receive or inspect the event. A matching cancellation request during restoration therefore reports success while restoration continues modifying files.
  - Verifier: `/api/cancel` returns `requested: true` for matching picker and restore operations even though neither receives the cancellation event.
  - Fix: Propagate cooperative cancellation into restoration and implement cancellation for the picker subprocess, or explicitly mark these operations as non-cancellable and reject cancellation requests for them.

## `sgc_windows.py` (status=200, tok=4289)
- **[HIGH] L134 Path substitution race permits compression or restoration outside the validated root**
  - Evidence: check_file() validates the pathname and file identity, but _invoke() subsequently launches compact.exe with a pathname rather than a pinned file handle. An attacker with write access to the game directory can replace an ancestor with a junction or swap the file after validation but before compact.exe opens it. The subprocess can consequently modify an unintended file using the caller's privileges. The same race affects both restore invocations, and subsequent identity checks cannot undo the modification.
  - Verifier: Both compression and restoration pass an unpinned pathname to compact.exe, so path resolution can change after validation and any subsequent identity check occurs after the modification.
  - Fix: Perform compression and decompression through handle-based Windows APIs using a verified file handle. Open and validate path components without following untrusted reparse points, retain handles that prevent replacement throughout the operation, and verify identity on the actual target handle.
- **[MEDIUM] L134 Compression reports success without verifying the resulting WOF state**
  - Evidence: compress_one() returns immediately after _invoke() accepts a zero exit code. Unlike restore_one(), it never verifies that the original file still has the expected identity or that WOF compression was actually applied. A successful no-op or pathname substitution can therefore be recorded as successful compression even though the intended file remains uncompressed.
  - Verifier: compress_one returns after compact.exe exits with status zero without rechecking the target's identity or verifying that WOF compression was applied.
  - Fix: After the production invocation, repeat the identity and safety checks with owned=True and require wof_state(p) to return True before reporting success. Prefer verification against the same pinned file handle used for the operation.

## `v24_validate_corpus.py` (status=200, tok=11560)
- **[HIGH] L350 Untrusted manifest permits substitution of the frozen corpus**
  - Evidence: verify_manifest compares computed hashes exclusively against the supplied manifest, without an independently trusted digest or signature. An attacker can modify artifact bodies while preserving structural constraints, regenerate the manifest using make_manifest(), and supply both files through --corpus and --manifest. The validator reports status 'ok' for a different holdout release.
  - Verifier: verify_manifest checks consistency with the supplied manifest but does not authenticate either input as the frozen release.
  - Fix: Authenticate the manifest against a release digest or signature anchored outside the mutable package. Require alternate manifests to match that trusted release identity.
- **[MEDIUM] L155 Filesystem checks are vulnerable to symlink and directory replacement races**
  - Evidence: read_regular performs lstat() on each path component before reopening the complete pathname with path.open(). A writer controlling an input directory can replace a checked file or ancestor with a symlink between those operations. A same-sized target passes the length check, and replacement with a FIFO can block the validator indefinitely. CLI-supplied corpus, manifest and prediction paths all reach this function.
  - Verifier: In a writable directory, read_regular can open a different object after its lstat checks because it reopens the pathname without validating the opened descriptor.
  - Fix: On POSIX, traverse using directory descriptors with O_NOFOLLOW and O_DIRECTORY, open the final component with O_NOFOLLOW and O_NONBLOCK, and validate the opened descriptor with fstat(). On Windows, use handle-based traversal and reject reparse points before reading.
- **[MEDIUM] L188 Authority delimiter parsing permits non-placeholder destination bypass**
  - Evidence: The _AUTHORITY regex stops at commas, closing parentheses and other characters that can occur in URL userinfo. For example, hygiene('https://safe.example,@evil/') accepts the placeholder prefix safe.example, while urllib.parse.urlsplit resolves the hostname as evil. The separate dotted-token check does not detect the single-label destination.
  - Verifier: _AUTHORITY can stop inside URL userinfo and validate a placeholder prefix instead of the actual hostname, which the dotted-token check misses when it is single-label.
  - Fix: Capture the complete URL authority using actual URL delimiters, reject userinfo and unsupported authority characters, and validate the parsed hostname and port against the placeholder policy.
- **[MEDIUM] L224 Credential scanner accepts quoted secrets containing whitespace**
  - Evidence: The credential assignment pattern requires the first character after the optional opening quote to be non-whitespace. A valid JSON artifact such as {"password":" mysecret"} therefore passes hygiene(), despite containing a nonempty literal password. None of the normalized views remove the leading space inside the quoted value.
  - Verifier: The credential assignment regex requires a non-whitespace character immediately after the opening quote, and normalization does not remove ordinary leading spaces inside quoted values.
  - Fix: Match quoted credential values separately from unquoted values, including leading whitespace and escaped characters. For structured JSON artifacts, additionally inspect decoded sensitive-key values and reject nonempty credentials.

