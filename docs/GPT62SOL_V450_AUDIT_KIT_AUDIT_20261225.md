Ranked by impact. Reproducers are inert strings or local test fixtures; none require launching an MCP server, running a shell command, or making a network request. The `agent_audit_pro.py` excerpt ends mid-function, so its findings are limited to the visible code.

## HIGH

1. **MCP config scan aborts on a malformed URL** — `analyzers/mcp_scanner.py::insecure_transport_url`, called by `has_insecure_transport` → `inspect_config`.  
   **Repro:** `list(inspect_config('{"mcpServers":{"demo":{"url":"http://["}}}'))` raises `ValueError` instead of returning findings. Later servers are not checked.  
   **Minimal patch:** Catch `ValueError` around URL parsing and hostname extraction. Emit `mcp-config-review` for the invalid field and continue checking the remaining fields and servers.

2. **Workspace scan reads outside the workspace through file symlinks** — `agent_audit_pro.py::iter_workspace_files` → `scan_workspace`.  
   **Repro:** In a temporary fixture, create `outside.txt` beside `workspace/`, write `.env` into it, and make `workspace/link.txt` a symlink to it. `scan_workspace(workspace)` reports `link.txt:1` from the outside file. `os.walk` not following directory symlinks does not protect these file reads.  
   **Minimal patch:** Reject symlinks and non-regular files. Enforce that policy at open time with a root-confined, no-follow open where supported; read at most `MAX_FILE_BYTES + 1` bytes from the validated handle.

3. **MCP finding evidence retains secret argument values** — `agent_audit_pro.py::scan_mcp_config`, unpinned npm finding, and `redact_text`.  
   **Repro:** Scan `{"mcpServers":{"demo":{"command":"npx","args":["-y","demo","--password","audit-canary"]}}}`. The returned supply-chain finding contains `evidence="npx -y demo --password audit-canary"`. Redaction recognizes some `key=value` forms, not a flag followed by a separate value.  
   **Minimal patch:** Do not include raw argv in this finding. Report only the validated package spec and the auto-install flag. Omit raw command text from wrapper findings as well.

4. **An unrelated argument is accepted as proof of a policy proxy** — `agent_audit_pro.py::scan_mcp_config`, `is_wrapped`.  
   **Repro:** Scan `{"mcpServers":{"demo":{"command":"echo","args":["mcp_runtime_guard"]}}}`. The missing-wrapper finding is suppressed even though the configured executable is `echo`.  
   **Minimal patch:** Recognize only documented wrapper invocation forms: check the executable and, for interpreter launches, the exact module or script position. Treat unverified forms as unwrapped.

## MEDIUM

5. **A malformed `tools` field prevents valid servers from being checked** — `analyzers/mcp_scanner.py::inspect_config`, early return after `root.get("tools", [])`.  
   **Repro:** `list(inspect_config('{"mcpServers":{"demo":{"url":"http://example.invalid"}},"tools":{}}'))` yields only `mcp-config-review`; it omits `mcp-remote-transport`.  
   **Minimal patch:** Warn and replace malformed `tools` with `[]`, then continue validating `servers`. Return early only if neither section has entries left to inspect.

6. **JavaScript proximity is reported as confirmed data flow** — `analyzers/shell_and_js.py::inspect_js_ts`, six-line egress window.  
   **Repro:**
   ```js
   fetch("/health");
   const token = process.env.API_TOKEN;
   ```
   Emits `("js-secret-egress", 1, "BLOCK")`; the call has already ended before the secret read.  
   **Minimal patch:** Restrict `BLOCK` to references inside the parsed call arguments that resolve to a tracked source. Keep `WARN` for file-level co-occurrence.

7. **Mutable Docker tags and implicit tags on registries with ports are missed** — `analyzers/shell_and_js.py::inspect_container_and_ci`, Docker branch.  
   **Repro:** With filename `Dockerfile`, both `FROM alpine:3.20` and `FROM registry.example:5000/team/base` produce no warning. The first is a mutable tag; the second has no image tag, but the registry port satisfies the colon check.  
   **Minimal patch:** After excluding `scratch` and prior build stages, warn on external image references without a valid digest. Treat unresolved build-argument references as unknown rather than verified.

8. **GitHub Actions pinning check misses quoted values and mutable version tags** — `analyzers/shell_and_js.py::GH_USES_RE` and `inspect_container_and_ci`, workflow branch.  
   **Repro:** With filename `ci.yml` and path `.github/workflows/ci.yml`, neither `- uses: "actions/checkout@main"` nor `- uses: actions/checkout@v4` warns. The quoted scalar fails the regex; `v4` is outside the four-name denylist.  
   **Minimal patch:** Parse YAML `uses` scalars in steps and reusable-workflow jobs. For remote GitHub refs, require a full commit SHA for an immutable pin instead of enumerating mutable ref names.

9. **Agent audit misses explicitly tagged or ranged npm packages** — `agent_audit_pro.py::scan_mcp_config`, `UNPINNED_NPX_RE` and `PINNED_PKG_RE`.  
   **Repro:** Scan `{"mcpServers":{"demo":{"command":"npx","args":["-y","demo@latest"]}}}`. There is no unpinned-package finding because the package-name regex rejects the spec before the pin check runs.  
   **Minimal patch:** Parse the package name and version separately, including scoped names and `--package` options. Require a full exact version; report tags, ranges, and absent versions as unpinned.

10. **Quoted shell text is reported as an executed persistence command** — `analyzers/shell_and_js.py::inspect_shell`, raw-line search with `PERSISTENCE_CRON_RE`.  
    **Repro:** `list(inspect_shell("printf '%s\\n' 'systemctl enable demo'"))` yields `("persistence-cron-service", 1, "BLOCK")`. The command only prints text.  
    **Minimal patch:** Match persistence commands against parsed command names and arguments, not text inside data arguments.

11. **JavaScript string contents are mistaken for MCP metadata** — `analyzers/mcp_scanner.py::inspect_source`, `DESCRIPTION.finditer(code_no_comments)`.  
    **Repro:** `list(inspect_source("""const note = 'description: "<IMPORTANT>"';"""))` yields `("mcp-tool-poisoning", 1, "BLOCK")`. There is no `description` property.  
    **Minimal patch:** Locate description properties and positional arguments as code tokens, then extract their literal values. Do not search for metadata syntax inside string tokens.

## LOW

12. **A valid `baseUrl` still triggers a missing-launch warning** — `analyzers/mcp_scanner.py::inspect_config`, command-or-URL presence check.  
    **Repro:** `list(inspect_config('{"mcpServers":{"demo":{"baseUrl":"https://example.invalid"}}}'))` yields `("mcp-config-review", 1, "WARN")`, even though `has_insecure_transport` recognizes `baseUrl` as a URL field.  
    **Minimal patch:** Use one shared set of endpoint field names for both presence and transport checks.
