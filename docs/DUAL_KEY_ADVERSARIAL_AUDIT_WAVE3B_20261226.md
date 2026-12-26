# Dual-Key Chonnam Adversarial Code Audit — Wave 3 (2026-12-26)

- **Key 1 (`gpt-6.3-astra`)**: calls=7 ok=7 prompt=38622 completion=7319 total=45941 errors={}
- **Key 2 (`gpt-6.2-sol`)**: calls=7 ok=7 prompt=46263 completion=8303 total=54566 errors={}

| Module | Repo | Red-Team | HIGH | MEDIUM | LOW | Rejected FP |
|---|---|---:|---:|---:|---:|---:|
| `engine.py#part2` | `oracle-jarvis-core` | 5 | 1 | 4 | 0 | 0 |
| `llm_router.py` | `oracle-jarvis-core` | 5 | 2 | 3 | 0 | 0 |
| `email_radar.py` | `oracle-jarvis-core` | 5 | 1 | 4 | 0 | 0 |
| `conversation.py` | `oracle-discord-bot` | 5 | 0 | 5 | 0 | 0 |
| `smart_llm.py` | `oracle-discord-bot` | 5 | 2 | 3 | 0 | 0 |
| `jarvis_bridge.py` | `oracle-discord-bot` | 5 | 1 | 4 | 0 | 0 |
| `opportunity_scorer.py` | `oracle-scout` | 5 | 1 | 4 | 0 | 0 |

## Confirmed Findings (Verified by Key 2)

### [CONFIRMED_MEDIUM] `engine.py#part2` (`oracle-jarvis-core`) — F1: Failed tool executions are recorded as verified and satisfy the skill-distillation gate
- **Lines**: `553-565,901-924` · **Category**: `bypass`
- **Proof**: Lines 901–915 convert caught exceptions into result strings, and lines 919–924 submit those strings to the checkpoint writer with the same `verified_execution` trust and `/8 · ` marker used for successful results. Lines 553–564 check only those two attributes before invoking `distill`, so a stored failure record can pass the gate; the excerpt does not establish that `distill` would accept or publish the resulting draft.
- **PoC**: `Not provided.`
- **Regression Test**: Assert that failed tool outcomes cannot produce a verified checkpoint or authorize distillation. Include a successful outcome as a positive control.
- **Minimal Patch**: Track tool success separately from display text. Write `verified_execution` only for explicit successes, and replace or invalidate the active verification record on failure so stale success cannot authorize distillation.

### [CONFIRMED_HIGH] `engine.py#part2` (`oracle-jarvis-core`) — F2: Unredacted tool output is persisted and reinjected into subsequent model requests
- **Lines**: `650-673,915-931` · **Category**: `leak`
- **Proof**: Lines 919–924 pass the post-isolation result to `session_checkpoint` before the explicit `SECRET` filter at line 931, so any sensitive text that survives isolation reaches the checkpoint writer. Lines 650 and 660–673 insert restored checkpoint values into model-bound history without filtering them, before compaction and the model call at lines 700–701; actual on-disk retention and provider delivery depend on helpers not shown here.
- **PoC**: `Not provided.`
- **Regression Test**: Use synthetic sensitive values to assert that checkpoint writes and final model-bound history contain no unredacted matches, including when loading older checkpoints.
- **Minimal Patch**: Redact the full tool result before isolation, truncation, or checkpointing, and use only the sanitized result downstream. Redact restored checkpoint values before slicing or serialization, and scrub existing persisted records.

### [CONFIRMED_MEDIUM] `engine.py#part2` (`oracle-jarvis-core`) — F3: Multipart messages allow remote PC commands to execute despite contradictory instructions in later text blocks
- **Lines**: `513-521,540-542,548-572` · **Category**: `bypass`
- **Proof**: Lines 513–521 classify only the first text block for multipart input, and lines 540–542 independently select only that block inside `run_task`. Lines 566–572 can dispatch `pc_action` from that fragment without checking later blocks, provided the local handler at lines 543–547 has not already returned; this establishes an instruction-parsing flaw, not a bypass of worker authentication.
- **PoC**: `Not provided.`
- **Regression Test**: With `pc_action` replaced by a no-network mock, assert that remote dispatch requires an unambiguous standalone instruction. Include ambiguous multipart input and a valid standalone command as controls.
- **Minimal Patch**: Normalize user text consistently for classification and dispatch. Require a single unambiguous command for remote side effects, and reject additional nonempty text blocks rather than authorizing from the first block alone.

### [CONFIRMED_MEDIUM] `engine.py#part2` (`oracle-jarvis-core`) — F4: Archive symlink validation occurs after resolution and permits reads of unintended archive files
- **Lines**: `867-880` · **Category**: `path`
- **Proof**: Lines 867–870 validate the supplied name and then resolve it; the symlink check at line 872 therefore inspects the resolved target rather than the original path. Lines 873–880 require only a regular file beneath the resolved archive root, not that the target itself match the archive naming rule, so the read boundary fails if an untrusted party can place links in the archive tree.
- **PoC**: `Not provided.`
- **Regression Test**: Assert that archive reads reject symlinks at both the final component and intermediate directory components, while accepting a regular archive file.
- **Minimal Patch**: Traverse from a trusted directory descriptor and open each path component without following symlinks. Verify the opened file is regular, then read from that same descriptor rather than reopening a previously checked pathname.

### [CONFIRMED_MEDIUM] `engine.py#part2` (`oracle-jarvis-core`) — F5: Turn token limit is bypassed by unconditional final model calls
- **Lines**: `691-701,935-958` · **Category**: `logic`
- **Proof**: Lines 691–701 check tracked usage only before each loop model call, and exhaustion breaks out of the loop without returning. That break reaches the unconditional model call at line 958, and the repeated-error branch at lines 935–947 likewise calls the model without rechecking the budget.
- **PoC**: `Not provided.`
- **Regression Test**: Use a counted model stub and synthetic usage totals to assert that no new model call starts once the budget is exhausted, covering both finalization branches.
- **Minimal Patch**: Use one budget guard for every model call covered by the turn limit, including both finalizers. When exhausted, return a deterministic local response; if the limit must also prevent a single call from overshooting, enforce the remaining budget at request time.

### [CONFIRMED_HIGH] `llm_router.py` (`oracle-jarvis-core`) — F1: Request-specific HTTP 400 errors disable providers globally for 15 minutes
- **Lines**: `8, 244-247, 266-268` · **Category**: `dos`
- **Proof**: Line 8 defines a process-wide cooldown map, and lines 244–247 consult it by endpoint, model, and credential index. Lines 266–268 treat HTTP 400 as a 900-second cooldown and continue to the next credential or route; if all eligible entries are cooled down, a later request skips them and raises RuntimeError at line 314.
- **PoC**: `Not provided.`
- **Regression Test**: Verify that request-validation failures leave shared route health unchanged, do not rotate backup credentials, and do not prevent the next valid request from using an otherwise healthy route.
- **Minimal Patch**: Remove HTTP 400 from the circuit-breaker status set. Handle request-specific validation failures without changing shared route health or retrying the same invalid request with backup credentials.

### [CONFIRMED_HIGH] `llm_router.py` (`oracle-jarvis-core`) — F2: Unbounded response buffering permits memory exhaustion and indefinitely stalled requests
- **Lines**: `222-225, 257, 278-279` · **Category**: `dos`
- **Proof**: The non-streaming HTTPX POST at line 257 buffers the response body before returning, and lines 278–279 parse it without a size check. Lines 222–225 configure a 180-second read inactivity timeout, not an overall deadline, so a continuously active response can keep the request open and grow the buffer without a router-imposed limit.
- **PoC**: `Not provided.`
- **Regression Test**: Verify that the response reader enforces the configured decoded-byte limit, closes the stream on rejection, and honors an absolute deadline independently of read activity.
- **Minimal Patch**: Stream responses, cap cumulative decoded bytes before JSON parsing, and place the complete upstream operation under an absolute deadline. Ensure the stream closes on limit violations and cancellation.

### [CONFIRMED_MEDIUM] `llm_router.py` (`oracle-jarvis-core`) — F3: Empty filtered pool restores excluded premium routes, including in dual-model races
- **Lines**: `216-221, 323-333` · **Category**: `bypass`
- **Proof**: Lines 216–220 exclude tier4_opus routes for non-premium requests, but line 221 restores the unfiltered provider list when no eligible routes remain. Lines 323–333 select race candidates without checking tier eligibility and pass each as a singleton provider list, so a selected premium route reaches the same empty-pool fallback.
- **PoC**: `Not provided.`
- **Regression Test**: Verify that sequential routing and race selection schedule only eligible routes, and that an insufficient eligible pool fails before any outbound request is made.
- **Minimal Patch**: Sort only the filtered pool and fail explicitly if it is empty. Apply the same eligibility rule before selecting race candidates.

### [CONFIRMED_MEDIUM] `llm_router.py` (`oracle-jarvis-core`) — F4: Post-submission connection failures trigger duplicate potentially billable requests
- **Lines**: `256-265` · **Category**: `logic`
- **Proof**: Lines 256–265 stop on ReadTimeout but continue on other TransportError subclasses, including RemoteProtocolError. Because such an error does not establish whether the upstream processed the POST, the credential and route loops at lines 244 and 226 can resubmit the same request after it has already been processed.
- **PoC**: `Not provided.`
- **Regression Test**: Verify that the retry policy distinguishes known pre-submission failures from unknown submission outcomes and makes no additional upstream call for the latter.
- **Minimal Patch**: Automatically retry only failures known to occur before submission. Surface ambiguous outcomes unless a provider-supported idempotency guarantee covers the retry; do not assume it extends across providers.

### [CONFIRMED_MEDIUM] `llm_router.py` (`oracle-jarvis-core`) — F5: Malformed successful provider responses abort fallback and cancel healthy race candidates
- **Lines**: `284-310, 336-347` · **Category**: `dos`
- **Proof**: Lines 301–303 check that the first choice is a dictionary but do not validate its message field, so line 310 can raise AttributeError on a truthy non-dictionary message and abort sequential fallback. The race handler at lines 336–342 does not catch AttributeError, and the finally block at lines 344–347 cancels remaining jobs.
- **PoC**: `Not provided.`
- **Regression Test**: Verify that schema-invalid provider results are classified as candidate failures and that both sequential routing and racing can still return a healthy candidate.
- **Minimal Patch**: Validate response containers, message fields, and usage counters before indexing, calling .get(), converting values, or recording usage. Treat schema violations as controlled candidate failures without catching unrelated programming errors.

### [CONFIRMED_HIGH] `email_radar.py` (`oracle-jarvis-core`) — F1: Incomplete sensitive-email blocklist allows authentication codes and billing receipts into AI triage
- **Lines**: `24-30,127-138,176-194,325-336` · **Category**: `bypass`
- **Proof**: The English authentication and billing phrases identified in the finding are absent from the hard blocklist at lines 24–30; the associated vendor names match lines 40–42, so the classifier can return candidate_signal at lines 127–138. Line 336 then invokes AI triage, which applies the imported SECRET regex at lines 178–180 before constructing and submitting the prompt at lines 193, 204–217, and 228–239; this file does not establish whether that regex redacts the specific code.
- **PoC**: `Not provided.`
- **Regression Test**: Use synthetic authentication and billing fixtures to assert blocked_sensitive and verify that AI triage, Discord posting, and Wiki ingestion are not called.
- **Minimal Patch**: Normalize text before classification and expand authentication, account-recovery, and billing detection. Independently redact codes and recovery URLs before constructing AI requests.

### [CONFIRMED_MEDIUM] `email_radar.py` (`oracle-jarvis-core`) — F2: Blocked sensitive email subjects are persisted verbatim in SQLite
- **Lines**: `268-275,325-333,343-349,360-366` · **Category**: `leak`
- **Proof**: The verification-code pattern at line 27 causes rejection at lines 129–131, but the rejection branch stores subject[:200] without redaction and commits it at lines 327–334. This is the decoded, whitespace-normalized subject from lines 83–92 and 319, not necessarily the raw header; lines 343–349 and 360–366 likewise store subject text, and this file implements no retention cleanup.
- **PoC**: `Not provided.`
- **Regression Test**: In a temporary database, verify that rejected synthetic sensitive mail is deduplicated without persisting subject text, and that migration removes existing subject values.
- **Minimal Patch**: Remove subject storage from all three INSERT paths. Migrate existing databases to retain only fingerprints and timestamps, and address residual subject data in database journals and backups.

### [CONFIRMED_MEDIUM] `email_radar.py` (`oracle-jarvis-core`) — F3: Malformed MIME charset aborts processing of every subsequent message in the account
- **Lines**: `83-92,95-117,303-325,377-378` · **Category**: `dos`
- **Proof**: The decode calls at lines 89, 106, and 113 can raise LookupError for an unknown charset despite errors='replace'; the calls at lines 319–320 and 325 run inside the account-level try, so lines 377–378 handle the exception only after the rest of that account's batch has been abandoned. With read-only selection and BODY.PEEK[] at lines 308 and 315, the failed message can remain unread and cause another failure if it is selected again.
- **PoC**: `Not provided.`
- **Regression Test**: Unit-test fallback decoding for unsupported charset labels, then verify with a mocked parser that an isolated parse failure does not stop the account from processing subsequent messages.
- **Minimal Patch**: Fall back to UTF-8 with replacement on unknown charset labels. Catch parsing failures inside the per-message loop, record a stable quarantine identifier, and log without including message content.

### [CONFIRMED_MEDIUM] `email_radar.py` (`oracle-jarvis-core`) — F4: Newest-only unread selection permanently starves older unprocessed mail
- **Lines**: `308-324,327-334,360-366` · **Category**: `dos`
- **Proof**: Line 312 slices the unread search results before the deduplication check at lines 321–324, so previously seen messages can occupy every slot. Read-only selection and BODY.PEEK[] at lines 308 and 315 do not clear unread flags, and the state writes at lines 327–332 and 360–366 do not alter the search results; older mail remains excluded while that result window is unchanged.
- **PoC**: `Not provided.`
- **Regression Test**: Verify that a bounded poll can reach an unprocessed item even when the initial unread page contains only deduplicated items, without relying on changes to mailbox flags.
- **Minimal Patch**: Page through unread identifiers, skipping known entries before counting them toward the processing budget. Bound total scan work and persist a continuation cursor keyed by account, mailbox, and UIDVALIDITY.

### [CONFIRMED_MEDIUM] `email_radar.py` (`oracle-jarvis-core`) — F5: Untrusted email sender can inject Discord mentions into automatically forwarded cards
- **Lines**: `278-288,335-342,351-359` · **Category**: `injection`
- **Proof**: The subject pattern at lines 77–81 can select VIP status at lines 129–133, and lines 335–342 then force importance regardless of the returned AI verdict. Lines 351–359 interpolate the sender after SECRET substitution but without mention escaping, and lines 278–288 omit allowed_mentions; notification behavior depends on the resulting text and Discord permissions.
- **PoC**: `Not provided.`
- **Regression Test**: Capture the outbound request with a mocked HTTP client and assert that every Discord card sends allowed_mentions with an empty parse list and no explicit user or role allowlist.
- **Minimal Patch**: Send allowed_mentions with an empty parse list in every Discord POST. Escape untrusted Markdown fields separately to prevent formatting manipulation.

### [CONFIRMED_MEDIUM] `conversation.py` (`oracle-discord-bot`) — F1: Compaction can resurrect private conversation history after a context reset
- **Lines**: `179-187,269-276` · **Category**: `race`
- **Proof**: Lines 182–187 delete the channel summary and commit the reset marker, but the compactor's marker read at lines 271–272 is not in the same transaction as its UPSERT at lines 274–276, so a reset can commit between them and a stale summary can be written afterward. Lines 126–127 and 208–212 then expose that summary in the same channel's prompt without checking the reset marker; cross-channel disclosure is not shown.
- **PoC**: `Not provided; see the defensive regression test.`
- **Regression Test**: Verify that after reset_context() returns, no compaction started before that reset can repopulate summary() or prompt() with pre-reset content. Also verify that an older compaction cannot replace a newer summary.
- **Minimal Patch**: Capture a per-channel reset generation and summary revision with the compaction input. After the model call, use BEGIN IMMEDIATE to recheck both and commit the UPSERT only if they still match. Have reset_context() acquire the write transaction before reading MAX(id), increment the generation, and clear the summary in the same transaction.

### [CONFIRMED_MEDIUM] `conversation.py` (`oracle-discord-bot`) — F2: Lesson redaction misses JSON credentials and Discord webhook URLs, exposing them in every channel's prompt
- **Lines**: `142-159,207,217-218,242-243` · **Category**: `leak`
- **Proof**: At lines 143–145, neither regex matches a bare Discord webhook URL, and the key-value regex does not allow a closing quote between a JSON key and its separator; line 150 only truncates the category. Lines 155–159 fetch recent lessons globally, and lines 207, 217–218, and 242–243 insert them into prompts regardless of channel; the file does not show that those prompts are directly visible to Discord users.
- **PoC**: `Not provided; see the defensive regression test.`
- **Regression Test**: With synthetic credential fixtures, assert that the original values are absent from stored lesson fields, recent_lessons(), and prompts for unrelated channels. Cover JSON fields, authorization headers, webhook URLs, and categories.
- **Minimal Patch**: Scrub both lesson fields before persistence using structured JSON handling and targeted authorization and webhook URL rules. Migrate existing rows and apply the scrubber again before prompt inclusion.

### [CONFIRMED_MEDIUM] `conversation.py` (`oracle-discord-bot`) — F3: Unbounded global profile defeats prompt size limits and amplifies every subsequent request
- **Lines**: `94-103,116-119,204-206,215-216,242-243` · **Category**: `dos`
- **Proof**: Lines 94–103 cap individual keys and values but not entry count, and line 119 reads every explicit profile entry. Lines 204–206, 215–216, and 242–243 include the entire global profile in each channel's reference message, independently of max_messages; unbounded prompt growth is confirmed, but user access to the save command and service-wide denial of service are not established by this file.
- **PoC**: `Not provided; see the defensive regression test.`
- **Regression Test**: With an oversized synthetic profile fixture, verify that prompt construction fetches at most the configured row limit and that the profile section stays within its aggregate size budget as the fixture grows.
- **Minimal Patch**: Enforce an entry quota transactionally while still allowing updates to existing keys. Use a bounded, deterministically ordered query for prompt construction and enforce an aggregate budget that includes formatting overhead.

### [CONFIRMED_MEDIUM] `conversation.py` (`oracle-discord-bot`) — F4: Rolling compaction permanently skips older unsummarized messages when the backlog exceeds max_messages
- **Lines**: `191-197,247-258,274-275` · **Category**: `logic`
- **Proof**: Lines 191–197 select only the newest max_messages rows before lines 247–258 filter by watermark and retain the newest six unsummarized rows. In a fresh database with 20 messages and max_messages=12, lines 274–275 advance the watermark to 14 after sending only IDs 9–14 to the summarizer, so line 255 excludes IDs 1–8 from future compactions.
- **PoC**: `In a fresh unit-test database, add 20 numbered messages with max_messages=12 and run one compaction with a recording summarizer. It receives messages 9–14, and the saved watermark is 14.`
- **Regression Test**: With a backlog larger than max_messages, record the inputs across successful compactions. Assert that every eligible channel message covered by an advanced watermark was submitted in order and that the newest six messages are retained.
- **Minimal Patch**: Separate the compaction query from the display query. Select bounded batches of the oldest eligible rows above both the reset marker and the summary watermark, excluding the newest six, and advance the watermark only through the last row in a successfully summarized batch.

### [CONFIRMED_MEDIUM] `conversation.py` (`oracle-discord-bot`) — F5: Failed summary generation advances the watermark and silently discards unsummarized history
- **Lines**: `268-279,282-303` · **Category**: `logic`
- **Proof**: For a JSON null summary, lines 291–297 return the previous summary or a placeholder rather than a failure signal; lines 268–279 then commit that text and advance the watermark to the last row in the batch. Line 293 also coerces truthy non-string values to text, so some invalid types bypass the fallback entirely.
- **PoC**: `In a fresh unit-test database, add 11 messages and have the mock summarizer return {"summary_text":null}. Compaction returns true and saves watermark 5 even though it generated no summary for those five messages.`
- **Regression Test**: Stub empty output, a missing or null summary, and non-string summaries. If neither provider returns a valid summary, assert that compaction returns false, leaves the summary and watermark unchanged, and sends the same pending batch on the next successful attempt.
- **Minimal Patch**: Require a JSON object with a nonempty string summary_text that passes validation, and return an explicit failure result otherwise. Try the fallback provider on invalid primary output, and write neither the summary nor the watermark if validation still fails.

### [CONFIRMED_HIGH] `smart_llm.py` (`oracle-discord-bot`) — F1: Malformed image payloads exhaust the shared daily quota without making paid API calls
- **Lines**: `66-70,110-123,187,200,215-219,231-232` · **Category**: `dos`
- **Proof**: On the enabled Anthropic route, line 187 calls `_reserve`, which increments and commits the shared KST day/tier counter at lines 113 and 119–123 before `_anthropic` is called at line 200. Content conversion at lines 231–232 can raise `binascii.Error` (a `ValueError`) at line 69 before the HTTP POST at line 239; lines 215–219 then invoke the free fallback without restoring quota. The flaw is confirmed in this adapter; the supplied file does not establish whether untrusted Discord inputs reach it unchanged.
- **PoC**: `Omitted: a quota-exhaustion reproduction would provide denial-of-service instructions.`
- **Regression Test**: Use a stubbed Anthropic content validator that raises a validation error. Assert that the reservation and paid transport mocks are never called, then verify that a valid request still takes the paid route.
- **Minimal Patch**: Prepare and validate the Anthropic request before reserving quota. If reservation must precede preparation, release it atomically using its original day and tier, and only when no paid request was dispatched.

### [CONFIRMED_HIGH] `smart_llm.py` (`oracle-discord-bot`) — F2: Synchronous SQLite lock waits block the entire asynchronous bot event loop
- **Lines**: `110-127,161-174,187,246,283-287` · **Category**: `dos`
- **Proof**: The async method calls `_reserve` synchronously at line 187; that method configures a five-second SQLite timeout at line 114 and acquires a write transaction at line 119, so lock waits block the event-loop thread even though SQLite errors are caught at lines 126–127. The provider coroutines also call `_record_usage` synchronously at lines 246 and 283–287, and its connection and writes at lines 166–172 can block the same thread.
- **PoC**: `Omitted: an event-loop denial-of-service reproduction is not needed to verify the synchronous call sites.`
- **Regression Test**: Replace both database helpers with instrumented stubs and assert that the complete helper calls run off the event-loop thread. Use a bounded worker stub to verify that an independent coroutine continues to make progress while accounting is pending.
- **Minimal Patch**: Run each complete reservation and metering operation in a worker thread or async SQLite worker. Keep each transaction on its own connection, and bound database lock waits and worker concurrency.

### [CONFIRMED_MEDIUM] `smart_llm.py` (`oracle-discord-bot`) — F3: Post-response metering failures discard successful completions or trigger duplicate inference
- **Lines**: `161-174,196-197,215-219,245-247,281-291` · **Category**: `logic`
- **Proof**: OpenAI usage is mapped at lines 281–287 and converted to integers at line 165 before completion text is extracted at lines 288–291; a `ValueError` reaches the primary OpenAI catch at lines 196–197 and triggers another inference via lines 217–219. Anthropic likewise meters before returning at lines 245–247, and a `sqlite3.OperationalError` from lines 166–172 escapes because the routing handlers at lines 196, 206, 213, and 215 do not catch it.
- **PoC**: `In a mocked provider test, simulate a successful completion followed by an accounting conversion error or an accounting database error. The current primary OpenAI route falls back on the conversion error and propagates the database error.`
- **Regression Test**: Return a valid mocked completion with malformed usage metadata, then repeat with `_record_usage` stubbed to raise `sqlite3.OperationalError`. Assert that both cases return the original answer, neither calls fallback, and each accounting failure is observable.
- **Minimal Patch**: Extract and validate the completion before metering. Handle usage conversion and SQLite failures at the accounting boundary, log or queue them, and return the successful completion without rerouting inference.

### [CONFIRMED_MEDIUM] `smart_llm.py` (`oracle-discord-bot`) — F4: Nested OpenAI timeout bypasses the explicit no-retry safeguard
- **Lines**: `193-195,203-214,217-219,268-271` · **Category**: `logic`
- **Proof**: With Anthropic selected, the qualifying HTTP status and body check at lines 206–208 dispatches OpenAI at line 210, with the POST awaited at lines 268–271. A nested `httpx.ReadTimeout` is caught as `httpx.HTTPError` at lines 213–214 and falls through to the free gateway at lines 217–219, unlike the explicit no-retry returns at lines 193–195 and 203–205.
- **PoC**: `A mocked Anthropic status response that selects the OpenAI route, followed by a mocked OpenAI `ReadTimeout`, causes the free fallback to be called. This confirms a second submission after an uncertain OpenAI outcome, not a second paid charge.`
- **Regression Test**: Simulate a qualifying Anthropic status error and a nested OpenAI read timeout. Assert that the timeout result and usage tag are returned and the free fallback is not called.
- **Minimal Patch**: Catch `httpx.ReadTimeout` before the broad nested handler at line 213 and return the same no-retry result as the primary OpenAI route. Share the timeout handling to keep both routes consistent.

### [CONFIRMED_MEDIUM] `smart_llm.py` (`oracle-discord-bot`) — F5: OpenAI routing silently overrides caller-specified completion token budgets
- **Lines**: `176-177,190,210,260-265` · **Category**: `logic`
- **Proof**: The caller's `max_tokens` parameter at lines 176–177 is passed to `_openai_fallback` on both OpenAI routes at lines 190 and 210. The request body at lines 260–265 floors it at 1,024, so a request for 16 produces a wire-level ceiling of 1,024, not a guarantee that the provider will generate that many tokens.
- **PoC**: `A mock transport captures `max_completion_tokens` as 1024 when the caller passes `max_tokens=16`.`
- **Regression Test**: Capture OpenAI request bodies for budgets of 1, 16, 512, 1024, and 9000. Assert that positive budgets are never increased and that the 9000-token request is capped at 8192.
- **Minimal Patch**: Clamp the token budget to the 1–8192 range without increasing positive caller budgets. If a provider requires a higher minimum, reject incompatible requests explicitly rather than silently widening the budget.

### [CONFIRMED_HIGH] `jarvis_bridge.py` (`oracle-discord-bot`) — F1: Unbounded artifact downloads can exhaust bot memory
- **Lines**: `108-115` · **Category**: `dos`
- **Proof**: At line 110, the non-streaming HTTPX GET buffers the decoded response body before the status check at line 111 or the Discord send at lines 112–115. The 256 MiB check at lines 51–59 applies to Discord attachments forwarded to Jarvis, not to artifacts downloaded from Jarvis.
- **PoC**: `Not provided.`
- **Regression Test**: Unit-test the bounded reader with small in-memory chunks and a tiny byte budget. Verify that it accepts exactly the budget, rejects the next byte before buffering it, closes the stream, and skips the Discord send.
- **Minimal Patch**: Use client.stream(), check the response status before reading the body, and enforce a cumulative decoded-byte budget while iterating aiter_bytes(). Close the response and skip the upload if the budget is exceeded.

### [CONFIRMED_MEDIUM] `jarvis_bridge.py` (`oracle-discord-bot`) — F2: Unvalidated alert IDs allow authenticated POST path traversal
- **Lines**: `158-164` · **Category**: `path`
- **Proof**: Lines 158–164 use the backend-supplied ID without validation and concatenate it into the POST URL, so HTTPX can interpret it as URL structure rather than as one path segment. Line 153 attaches the Jarvis token to the request; the code confirms an authenticated request can reach an unintended path, but does not establish that any particular destination exists or accepts the token.
- **PoC**: `Not provided.`
- **Regression Test**: Unit-test the ID validator against the backend's identifier contract. For a valid ID, verify that the request builder produces exactly the expected acknowledgement path.
- **Minimal Patch**: Require a string matching the backend's exact identifier format before sending or acknowledging an alert. Reject invalid IDs and construct the acknowledgement URL only from validated values.

### [CONFIRMED_MEDIUM] `jarvis_bridge.py` (`oracle-discord-bot`) — F3: HTTPX protocol exceptions can expose the Jarvis token in logs
- **Lines**: `29-30,43,136-137` · **Category**: `leak`
- **Proof**: Lines 29–30 check only that the token is nonempty, and line 43 passes it directly as a header value. If HTTPX's HTTP/1.1 transport raises a protocol error containing that value, lines 136–137 catch the error and log its full message.
- **PoC**: `Not provided.`
- **Regression Test**: Unit-test the logging handler with a synthetic exception whose message contains a dummy secret. Verify that the logs retain the exception class but omit the message and dummy secret.
- **Minimal Patch**: Validate token formatting before constructing the client. Log the exception class and allowlisted metadata such as a numeric HTTP status, not the raw exception message.

### [CONFIRMED_MEDIUM] `jarvis_bridge.py` (`oracle-discord-bot`) — F4: Polling timeout excludes network and processing time
- **Lines**: `70-88,123-134` · **Category**: `dos`
- **Proof**: Lines 70–88 and 123–131 count only scheduled sleeps; the history request at line 74, response processing at lines 89–90, and Discord update at line 125 do not count toward the limit. The 3,600-second sleep budget at line 72 permits 1,240 successful running-state polls, so the reported duration of over 18 hours is consistent with the stated request latency, despite the 10-minute notice at lines 132–134.
- **PoC**: `Not provided.`
- **Regression Test**: Unit-test deadline enforcement with a controllable clock. Verify that time spent in requests, retry delays, and progress updates counts toward the same deadline, and that polling stops when it expires.
- **Minimal Patch**: Set one monotonic polling deadline and enforce it across requests, retries, and progress updates with asyncio.timeout_at() or an equivalent mechanism. Derive the timeout notice from the same configured duration.

### [CONFIRMED_MEDIUM] `jarvis_bridge.py` (`oracle-discord-bot`) — F5: One malformed alert aborts delivery of all subsequent alerts
- **Lines**: `158-166` · **Category**: `logic`
- **Proof**: Line 160 accesses text before sending, while line 163 accesses the ID after sending; a missing field raises KeyError, which lines 165–166 do not catch. Missing text therefore blocks later records in the batch, while a missing ID leaves a sent alert unacknowledged and eligible for repeat delivery if the backend returns it again.
- **PoC**: `Not provided.`
- **Regression Test**: Unit-test record validation for required fields and types, and verify that batch handling still processes a valid record after a rejected one.
- **Minimal Patch**: Validate the response collection and each record's ID and text before sending. Skip malformed records without logging their contents, and isolate delivery and acknowledgement failures per record so later valid alerts can proceed.

### [CONFIRMED_HIGH] `opportunity_scorer.py` (`oracle-scout`) — F1: Quadratic prize regex processing allows CPU exhaustion from a single listing
- **Lines**: `287-295,399-401` · **Category**: `dos`
- **Proof**: Lines 287–289 normalize the original body without a length cap, and lines 400–401 call `_prize_amount` when the competition pattern matches, regardless of the scoring slice at line 323. The unanchored patterns at lines 291 and 294 can each rescan overlapping numeric suffixes when the required currency unit is absent, yielding quadratic work in a single call.
- **PoC**: `Omitted; confirmed by static review.`
- **Regression Test**: Verify that the prize parser processes no more than the configured input budget and that its numeric scan scales linearly within that budget.
- **Minimal Patch**: Cap each raw prize source before normalization and use a single-pass numeric tokenizer. Reject overlong tokens in full rather than parsing a suffix or a token truncated at the input boundary.

### [CONFIRMED_MEDIUM] `opportunity_scorer.py` (`oracle-scout`) — F2: Unbounded monetary values raise uncaught numeric conversion exceptions
- **Lines**: `291-295,400-401` · **Category**: `dos`
- **Proof**: At lines 291–293 an unbounded magnitude can become infinity, causing `int()` to raise `OverflowError`; line 295 can also raise `ValueError` on runtimes with an active integer-string digit limit. Neither the parser nor its caller at lines 400–401 catches these exceptions, so the call can fail rather than return a boolean; the supplied file does not establish a broader outage.
- **PoC**: `Omitted; confirmed by static review.`
- **Regression Test**: Check both currency formats at the supported numeric limits and verify that out-of-range amounts are ignored without raising or qualifying for escalation.
- **Minimal Patch**: Validate whole-token digit counts and monetary ranges before conversion. Use bounded integer or fixed-point arithmetic, and skip invalid matches without aborting the listing.

### [CONFIRMED_MEDIUM] `opportunity_scorer.py` (`oracle-scout`) — F3: A supplied summary hides body-only hard-drop terms while escalation still consumes the body
- **Lines**: `322-328,387-405` · **Category**: `bypass`
- **Proof**: Lines 322–328 omit the body from hard-drop screening whenever the summary key exists, even if its value is empty; line 339 uses the same text for schedule assessment. Lines 387–405 read the body for escalation but do not rerun the closure filter at lines 299–301, so the supplied listing can take the competition branch despite its body-only closure notice.
- **PoC**: `The supplied closure case follows from the code; visa and full-time exclusions are conditional under lines 103–117.`
- **Regression Test**: Verify that body-only closure notices prevent escalation with absent, empty, and nonempty summaries. Separately verify applicable job exclusions and mandatory weekday offline cautions.
- **Minimal Patch**: Build shared screening text from independently bounded title, summary, body, content, and benefit fields. Use it consistently for hard-drop checks, schedule assessment, and escalation while preserving the existing job-context conditions.

### [CONFIRMED_MEDIUM] `opportunity_scorer.py` (`oracle-scout`) — F4: Invalid period end date suppresses a valid expired structured deadline
- **Lines**: `224-246,309-315` · **Category**: `bypass`
- **Proof**: Line 229 returns the full period-end parse directly even when `_date_from_match` returns `None` at lines 261–264, and lines 237–240 likewise return `None` for an invalid abbreviated end. Both paths skip structured deadline parsing at lines 242–246, leaving the past-date check at lines 309–310 without a date.
- **PoC**: `The supplied example returns `drop: false`: neither the invalid period end nor the skipped structured deadline supplies a date to the past-deadline check.`
- **Regression Test**: Verify that invalid full and abbreviated period ends fall back to a valid expired `deadline` or `expire_at` and produce `past_deadline`.
- **Minimal Patch**: Return a period end only when it parses successfully. If an explicit end is malformed, try the structured deadline fields and do not silently substitute the period start.

### [CONFIRMED_MEDIUM] `opportunity_scorer.py` (`oracle-scout`) — F5: Future application deadline labels are incorrectly classified as closed notices
- **Lines**: `11-12,159-162,216-223,299-301` · **Category**: `fp`
- **Proof**: Lines 159–162 and 216–223 recognize and parse the future deadline, but line 12 lets the `신청` and `모집` alternatives match the start of a deadline label without the suffix guard used for `접수`. Lines 299–301 then return `closed_or_unrelated` regardless of the parsed date.
- **PoC**: `Both supplied label forms, `신청 마감일` and `모집 마감일`, match the unguarded closure alternatives.`
- **Regression Test**: Verify that future `신청 마감일`, `모집 마감일`, and `접수 마감일` labels remain eligible, standalone closure notices are excluded, and expired dates still produce `past_deadline`.
- **Minimal Patch**: Apply the deadline-suffix guard consistently to all three closure alternatives, or classify explicit closure notices separately from deadline labels. Keep the independent past-deadline check.
