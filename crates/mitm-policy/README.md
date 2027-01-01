# mitm-policy

`mitm-policy` is the safe Rust adapter over the vendored `mitm_anixops`
distribution release `v1.4.9` source commit. The linked C core ABI reports
version `0.45.10`.

## What the crate provides

- RAII ownership for the opaque `mitm_anixops` engine.
- Config loading and rule diagnostics mapped to `control-domain` errors.
- MITM decision, URL rewrite, named header, bounded header-list application,
  body rewrite chain, script dispatch, JQ max-input guard, and aggregated
  rewrite plan helpers for contract tests.
- `MitmPluginService` with legacy deferred audit/diagnostics and rich
  `MitmPluginService::handle_http_mitm_event` planning: loaded plugin source is
  retained in `PluginInstance`, and `mitm_anixops` URL reject/redirect, header
  mutation, body mutation, and script dispatch results map to
  `control-domain` `HttpMitmOutcome` plans.
- `user_plugin_package`, which wraps plugin text the user brought. No plugin is
  built in ([docs/no-presets.md](../../docs/no-presets.md)).
- `ManagedSdwanMitmPolicyGate`, a pure fail-closed admission boundary for an
  opaque immutable verifier-produced Plan B client delivery envelope. It
  snapshots only the linked C core, validates the released V1 capability query,
  client/profile coherence, DNS suffix boundary, consent, certificate trust,
  QUIC, and pinned-TLS observations, and rechecks expiry against the
  caller-supplied trusted current service clock without activating a proxy, POP
  connection, CA operation, script, or host mutation.

This crate never mutates traffic on its own; it only produces plans. Consumers apply them:

- `engine-native` (`NativeHttpMitmPluginHook`) applies a `Reject` plan at the
  explicit SOCKS5 CONNECT layer as a SOCKS5 general failure before outbound
  selection.
- The native explicit HTTP proxy (`NativeExplicitHttpProxyRequest`) applies
  reject, redirect, and header/body rewrite to real `http://` HTTP/1.x traffic.
- `networkcore-linux start --enable-https-mitm` (since `v0.1.2-alpha.3`) applies
  the plan inside the controlled CONNECT TLS data plane when the operator supplies
  CA material and confirmation: authority/SNI-bound TLS termination, web-PKI
  upstream forwarding, up to four bounded HTTP/1.1 exchanges per session, and an
  explicitly mapped local Node runner (trusted local code, bounded body/timeout,
  fail-open, never downloads script URLs).

## Linux CLI surface

The Linux CLI loads this crate for `networkcore-linux mitm status`, `diagnostics`,
`certificate-plan`, `browser-plan`, `certificate apply/rollback`,
`http-rewrite plan/preview` (`http_rewrite` report), and
`browser-capture plan/launch-plan/session-plan/launch/apply/rollback/verify/traffic-proof`.
Browser capture covers dedicated-profile launch, target route verify,
`proof-log-token` traffic proof (`BrowserCaptureTrafficProofProbe`,
`proof_connect_authority`, `binding_mismatch`), `--proxy-scheme socks5`
(`proxy_scheme`) to reach the native SOCKS5 CONNECT hook, and
`apply --confirm --pac-file <path> [--policy-file <path>] [--profile-prefs-file <path>] --snapshot <path>`
through `BrowserCapturePacFileStore`. Command details are in
[apps/linux-cli/README.md](../../apps/linux-cli/README.md); the per-version
boundary index is `docs/alpha-release-feature-matrix.md`.

## Loon plugin import (P0, P1)

`loon_plugin::import_loon_plugin` imports a user-supplied Loon plugin and
grades every line as supported, partial, deferred, unsupported, or ignored.
The plugin as a whole is graded `full`, `partial`, or `unsupported`.

- `#!` metadata and `[Argument]` go to `LoonPluginMetadata`.
- `[MITM] hostname` (`%APPEND%`/`%INSERT%`, `-host`/`!host` exclusions) goes
  to `LoonMitmHostnames::apply`. Plugins only add hosts.
  `skip-server-cert-verify` is always refused.
- `[Rule]` lines that config-core reads (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD,
  DOMAIN-WILDCARD, IP-CIDR, IP-CIDR6, GEOIP, DST-PORT, AND/OR/NOT, ...) become
  routing rules. Surge options such as `pre-matching` are accepted and ignored.
  REJECT and DIRECT keep their meaning. `PROXY` or any other policy name
  resolves when the rules join the routing model: a user group with that name,
  else the FINAL node or group, else the first group.
  `routing_model_with_plugin_rules` and engine-embedded
  (`FlowInterceptor::plugin_rules`) put them before the user's rules.
- URL-REGEX REJECT rules (REJECT-DROP / REJECT-NO-DROP read as REJECT), reject
  variants, 301–308 redirects, and request/response header rewrites stay in
  the source that the `mitm_anixops` core evaluates.
- `[Redirect]` lines send matching TCP/UDP connections to another
  destination, in the engine's redirect syntax
  (`config_core::redirect`, the same as the user's `redirects`):
  `<matcher>,<host[:port] | :port>`, for example
  `IP-CIDR,203.0.113.10/32,{Server}:7000`. `{Name}` and `{{{Name}}}` use the
  declared argument default. The importer only lists them
  (`LoonPluginImport::redirects`, handler `Redirect`) and adds
  `PluginPermission::RedirectTraffic` to the package; they move traffic, so
  engine-embedded applies only the lines the user approved, passed back in
  the config's `plugin_redirects`. Lines the engine cannot apply are graded
  `redirect.matcher_unsupported`, `redirect.target_invalid`,
  `redirect.invalid` or `redirect.too_many` (over 256 in one plugin).
- Surge module arguments (`#!arguments=Name:default,...`) replace `{{{Name}}}`
  with the default value before grading; a `#` default turns the line into a
  comment.
- Script `argument=` and `enable=` (or `enabled=`) values are resolved
  against `#!arguments` and `[Argument]` defaults at import, wherever the
  `[Argument]` section sits, because the merged policy carries no
  `[Argument]` and the core reads `enable` as a plain boolean. `{Name}`,
  `{{{Name}}}` and the list form `[{A},{B}]` (`A=x&B=y`) use the declared
  default; braces that name no declared argument, such as JSON, stay as
  written. A resolved argument that still holds braces or starts with `[` is
  encoded so the core's own template pass leaves it alone, and decoded when
  the dispatch leaves the core. An `enable` that resolves to `false`, `0`,
  `no` or `off` comments the script out (`script.disabled`, ignored); one
  that names no declared argument keeps the script on and is graded partial
  (`script.enable_unresolved`). Attribute values are read exactly as the
  core reads them: the attributes split at commas outside quotes and
  brackets, and a quoted value loses its outer quotes only when it starts
  and ends with the same quote, so the Surge form
  `argument="{"lang":"{{{Lang}}}","debug":false}"` (inner quotes left
  unescaped) is read whole. An `argument=` whose written segment reaches the
  core's 4096-byte attribute buffer is graded partial
  (`script.argument_too_long`), since the core would cut it.
- A URL rewrite with the core's `200` action (a transparent rewrite the data
  plane does not perform) is graded unsupported and commented out, so it
  does not stop the core's URL rule lookup before a later reject or redirect
  for the same URL.
- `[Script]` `http-request` and `http-response` lines (P1) are planned by the
  `mitm_anixops` core and run on desktop in the in-process QuickJS runtime of
  `crates/script-runtime`. `binary-body-mode` is supported: the core reports
  it per dispatch and the runtime hands such scripts a `Uint8Array` body
  (`HttpMitmScriptDispatch::binary_body_mode`). `cron`, `generic`, and other
  event scripts are unsupported.
  The iOS JavaScriptCore runtime arrives in M4.
  Loon's conditional form
  `request if ${url} ~= /re/i then script("url") with tag=..., timeout=...`
  becomes the plain `http-request` line (`i` is written as `(?i)`). Quantumult
  X `script-echo-response` and `script-analyze-echo-response` become
  `http-request` scripts with `requires-body=true`; the runtime reads a
  request-phase `$done` that has a `status` but no `response` key as the
  response itself.
- Surge `[General] force-http-engine-hosts` joins the MITM hostnames (the core
  reads the key the same way); other `[General]` options are ignored.
- `[Map Local]` lines, and `[Rewrite]` `mock-response-body` lines, answer a
  matching request locally (`HttpMitmAction::Respond`) without contacting the
  origin. `data-type` may be `text`, `json`, `html`, `base64`, or `tiny-gif`;
  `status-code` and `header="Name:Value|..."` are honored. A remote `data` URL
  is never fetched by the importer: `LoonPluginImport::remote_resources` lists
  it (with every `script-path`), the host downloads it, and
  `import_loon_plugin_with_resources` inlines the bytes (at most 256 KiB) as
  base64 with the content type its `data-type` implies. Without the bytes the
  line is graded `map_local.remote_data_missing`. Quantumult X
  `<url> url echo-response <mime> echo-response <file url>` becomes the same
  kind of `[Map Local]` line. The URL pattern is matched by the
  `mitm_anixops` core (`loon_map_local`).
- `[Body Rewrite]` `http-request`/`http-response <url> <regex> <replacement>
  ...` lines are translated into the core's url-first
  `request-body-replace-regex`/`response-body-replace-regex` rules, one per
  pair, and every matching body rule applies in order. Url-first body rewrite
  lines in `[Rewrite]` are supported too. jq lines (`http-response-jq`,
  `response-body-jq`) are unsupported because the core is built without jq.

## Applying a plan to an HTTP event

`MitmPluginService::handle_http_mitm_event` builds the plan without passing
the body to the core, so a body the core cannot read never fails the plan:

- URL reject, redirect and header rules apply to every message. A
  `URL_REWRITE_200` rule (`<pattern> <url> 200`) is not a redirect; the
  message continues unchanged.
- `reject`, `reject-200` and `reject-<status>` answer with no body
  (`HttpMitmAction::Reject`). `reject-dict` and `reject-array` answer `200`
  with `application/json; charset=utf-8` `{}` / `[]`, `reject-img` (and
  `reject-tinygif`) with a 1x1 `image/gif`, and `reject-video` with an empty
  `video/mp4` body (`HttpMitmAction::Respond`), so an app reading the answer
  still parses it. `MitmPolicyRewriteResult::reject_body` names the variant.
- `header-replace-regex` rules are evaluated against every current value of
  their header, after the rules before them, and replace the header value by
  value (the header is deleted and added back, so it moves to the end). With
  several `Set-Cookie` headers only the matching one changes. A value whose
  rewrite exceeds the core's value capacity stays unchanged with a
  `mitm.policy.http_event.header_regex_skipped` warning.
- Body rules (regex, jq) run only on a text body: UTF-8 without NUL bytes.
  Any other body keeps it unchanged with a
  `mitm.policy.http_event.binary_body_rules_skipped` warning; script
  dispatch, including `binary-body-mode` scripts, is unaffected.
- The body chain runs on the whole body. When its output outgrows the
  buffer the chain is retried with a larger one, up to
  `MITM_POLICY_BODY_REWRITE_MAX_OUTPUT_BYTES` (4 MiB). A body that cannot be
  rewritten whole is left unchanged with a `body_rewrite_skipped` warning
  rather than dropping the message's other mutations; when more than 16 body
  rules match, every regex rule still applies and the warning
  `body_rewrite_records_capped` says jq steps past the core's record cap were
  not run.
- `needs_body` asks the data plane to hold the body back only for body rules
  and for scripts with `requires-body=true`; a script without it gets no
  body and cannot replace one (engine-native ignores a body such a script
  returns, with `engine.native.runtime.http_script_body_ignored`).
- A policy is compiled once per revision (its length and a hash of its
  text), not once per message or host: `evaluate_mitm_hostname` keeps one
  trusted engine per revision, `[Map Local]` and header-block rules keep
  their matchers, and jq rules their parsed list and each filter's compiled
  jaq program (compiled on the rule's first match). Planning leases engines
  from a pool. A revision has at most as many planning engines, leased or
  idle, as fit in 2 MiB of policy text (one at least, 4 at most); at most 4
  idle engines of all revisions are kept, holding at most 2 MiB together
  (one at least), and those of a replaced policy go first. Inside
  `plan_waiting_for_engines` (the embedded data plane plans scripted
  messages on its blocking pool there) planning waits for a leased engine
  to come back instead of loading the policy again, so a 3 MiB policy is
  loaded once however many requests a page makes at the same time.
  Elsewhere nothing waits: planning at the limit loads an engine for the one
  message, and `needs_body`, which runs on async threads, uses one shared
  engine per revision instead.
- Compiled forms live as long as their policy: the owner keeps a
  `CompiledPolicyRelease` beside the loaded policy (engine-embedded's
  `MitmEngine` does), and dropping it, or calling
  `release_compiled_policy(source)`, frees that revision's idle engines,
  hostname and `needs_body` engines, Map Local, header-block and jq rules.
  The caches hold at most 4 revisions, enough for the current policy, an
  old one kept by long-lived connections after a reload, a desktop local
  proxy and temporary probe proxies without evicting one another; the
  capacity only bounds what a caller that never releases keeps.
  `policy_loads_on_this_thread()`, `planning_engine_loads()`,
  `loon_jq::jq_compilations_on_this_thread()` and `idle_policy_engines()`
  are for tests (`tests/policy_cache_contracts.rs`,
  `tests/engine_pool_contracts.rs`).

The corpus in `tests/fixtures/loon-plugins` has an expected level for each
plugin, and `tests/loon_plugin_contracts.rs` prints the graded report for
each one.

A second, public corpus (M-A0) grades real Loon plugins, Surge modules and
Quantumult X snippets from public repositories. `tests/fixtures/public-corpus/manifest.tsv`
pins each one by repository, commit, path and SHA-256; the files themselves
are not committed. The `MITM plugin corpus` workflow downloads them
(`.github/scripts/fetch-mitm-corpus.sh`), runs `tests/public_corpus.rs` and
writes the coverage report (levels per dialect, the reasons ranked by how many
plugins they affect) to the job summary. The job fails only when the share of
plugins graded `full` drops below the manifest's `min-full-percent` gate, which
is raised as coverage improves. Add a plugin by appending a manifest line.

## Gates

```text
mitm-cli-command-gate-status=partial-active
```

| Gate | Current state | Remaining work | Boundary |
|---|---|---|---|
| `MITM_CLI_COMMAND_GATE` | partial-active | full operable command surface | — |
| `MITM_CERTIFICATE_LIFECYCLE_GATE` | artifact-lifecycle-active/profile-trust-artifact-active/trust-mutation-blocked; explicit Ubuntu-style trust-file apply/rollback | other CA install, trust detection, revocation, trust-store rollback | `docs/architecture/linux-mitm-certificate-lifecycle-source-contract.md` |
| `MITM_HTTP_TLS_DATA_PLANE_GATE` | `mitm http-rewrite` preview: plain-http-live-data-plane-active/tls-decryption-blocked (the separate `start --enable-https-mitm` path is live) | HTTP/2, HTTP/3/QUIC, streaming, broader capture | `docs/architecture/linux-mitm-http-rewrite-source-contract.md` |
| `MITM_BROWSER_CAPTURE_GATE` | pac-policy-profile-prefs-active/system-mutation-blocked; browser hijack deferred | explicit browser/system proxy configuration, system PAC or other capture strategy, live capture verification, rollback | `docs/architecture/linux-mitm-browser-capture-source-contract.md` |

P4 current stage source of truth: MITM work is part of P4 Client And Platform
Integration; P3 Runtime Capability Baseline is completed history. The remaining
P4 backlog buckets for this crate are the certificate lifecycle gate, the
HTTP/TLS data plane gate, and the browser capture user flow.

Verification is performed only by GitHub Actions, following the repository
CI/CD policy.
