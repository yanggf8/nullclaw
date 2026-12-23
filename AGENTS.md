# AGENTS.md — nullclaw Agent Engineering Protocol

This file defines the default working protocol for coding agents in this repository.
Scope: entire repository.

## 1) Project Snapshot (Read First)

nullclaw is a Zig-first autonomous AI assistant runtime optimized for:

- minimal binary size (target: < 1 MB ReleaseSmall)
- minimal memory footprint (target: < 5 MB peak RSS)
- zero dependencies beyond libc and optional SQLite
- full feature parity with ZeroClaw (Rust reference implementation)

Core architecture is **vtable-driven** and modular. All extension work is done by implementing
vtable structs and registering them in factory functions.

Key extension points:

- `src/providers/root.zig` (`Provider`) — AI model providers
- `src/channels/root.zig` (`Channel`) — messaging channels
- `src/tools/root.zig` (`Tool`) — tool execution surface
- `src/memory/root.zig` (`Memory`) — memory backends
- `src/observability.zig` (`Observer`) — observability hooks
- `src/runtime.zig` (`RuntimeAdapter`) — execution environments
- `src/peripherals.zig` (`Peripheral`) — hardware boards (Arduino, STM32, RPi)

Current scale: **245 source files, ~204K lines of code, 5,640+ tests**.

Build and test:

```bash
zig build                           # dev build
zig build -Doptimize=ReleaseSmall  # release build
zig build test --summary all        # run all tests
```

## 2) Deep Architecture Observations (Why This Protocol Exists)

These codebase realities should drive every design decision:

1. **Vtable + factory architecture is the stability backbone**
   - Extension points are explicit and swappable via `ptr: *anyopaque` + `vtable: *const VTable`.
   - Callers must OWN the implementing struct (local var or heap-alloc). Never return a vtable interface pointing to a temporary — the pointer will dangle.
   - Most features should be added via vtable implementation + factory registration, not cross-cutting rewrites.

2. **Binary size and memory are hard product constraints**
   - `zig build -Doptimize=ReleaseSmall` is the release target. Every dependency and abstraction has a size cost.
   - Avoid adding libc calls, runtime allocations, or large data tables without justification.
   - `MaxRSS` during `zig build test` must stay well under 50 MB.

3. **Security-critical surfaces are first-class**
   - `src/gateway.zig`, `src/security/`, `src/tools/`, `src/runtime.zig` carry high blast radius.
   - Defaults are secure-by-default (pairing, HTTPS-only, allowlists, AEAD encryption). Keep it that way.

4. **Zig 0.16.0 API is the baseline — no newer features**
   - HTTP client: `std.http.Client.fetch()` with `std.Io.Writer.Allocating` for response body capture.
   - Child processes: `std.process.Child.init(argv, allocator)`, `.Pipe` (capitalized).
   - stdout: `std.fs.File.stdout().writer(&buf)` → use `.interface` for `print`/`flush`.
   - `std.io.getStdOut()` does NOT exist in the current Zig stdlib — use `std.fs.File.stdout()`.
   - SQLite: linked via `/opt/homebrew/opt/sqlite/{lib,include}` on the compile step, not the module.
   - `ArrayListUnmanaged`: init with `.empty`, pass allocator to every method.

5. **All 5,640+ tests must pass at zero leaks**
   - The test suite uses `std.testing.allocator` (leak-detecting GPA). Every allocation must be freed.
   - `Config.load()` allocates — always wrap in `std.heap.ArenaAllocator` in tests and production.
   - `ChaCha20Poly1305.decrypt` can segfault on tag failure with heap-allocated output on macOS with older Zig toolchains — use a stack buffer then `allocator.dupe()`.

## 3) Engineering Principles (Normative)

These principles are mandatory. They are implementation constraints, not suggestions.

### 3.1 KISS

Required:
- Prefer straightforward control flow over meta-programming.
- Prefer explicit comptime branches and typed structs over hidden dynamic behavior.
- Keep error paths obvious and localized.

### 3.2 YAGNI

Required:
- Do not add config keys, vtable methods, or feature flags without a concrete caller.
- Do not introduce speculative abstractions.
- Keep unsupported paths explicit (`return error.NotSupported`) rather than silent no-ops.

### 3.3 DRY + Rule of Three

Required:
- Duplicate small local logic when it preserves clarity.
- Extract shared helpers only after repeated, stable patterns (rule-of-three).
- When extracting, preserve module boundaries and avoid hidden coupling.

### 3.4 Fail Fast + Explicit Errors

Required:
- Prefer explicit errors for unsupported or unsafe states.
- Never silently broaden permissions or capabilities.
- In tests: `builtin.is_test` guards are acceptable to skip side effects (e.g., spawning browsers), but the guard must be explicit and documented.

### 3.5 Secure by Default + Least Privilege

Required:
- Deny-by-default for access and exposure boundaries.
- Never log secrets, raw tokens, or sensitive payloads.
- All outbound URLs must be HTTPS. HTTP is rejected at the tool layer.
- Keep network/filesystem/shell scope as narrow as possible.

### 3.6 Determinism + No Flaky Tests

Required:
- Tests must not spawn real network connections, open browsers, or depend on system state.
- Use `builtin.is_test` to bypass side effects (spawning, opening URLs, real hardware I/O).
- Tests must be reproducible across macOS and Linux.

## 4) Repository Map (High-Level)

```
src/
  main.zig              CLI entrypoint and command routing
  root.zig              module exports (lib root)
  agent.zig             orchestration loop
  config.zig            schema + config loading/merging (~/.nullclaw/config.json)
  gateway.zig           webhook/HTTP gateway server
  onboard.zig           interactive setup wizard
  health.zig            component health registry
  runtime.zig           runtime adapters (native, docker, wasm, cloudflare)
  tunnel.zig            tunnel providers (cloudflared, ngrok, tailscale, custom)
  skillforge.zig        skill discovery and integration
  migration.zig         memory migration from other backends
  hardware.zig          hardware discovery and management
  peripherals.zig       hardware peripherals (Arduino, STM32/Nucleo, RPi)
  security/             policy, pairing, secrets, sandbox backends
  memory/               SQLite + markdown backends, embeddings, vector search
  providers/            50+ AI provider implementations (9 core + 41 compatible services)
  channels/             17 channel implementations
  tools/                30+ tool implementations
  agent/                agent loop, context, planner
```

## 5) Risk Tiers by Path (Review Depth Contract)

- **Low risk**: docs, comments, test additions, minor formatting
- **Medium risk**: most `src/**` behavior changes without boundary/security impact
- **High risk**: `src/security/**`, `src/gateway.zig`, `src/tools/**`, `src/runtime.zig`, config schema, vtable interfaces

When uncertain, classify as higher risk.

## 6) Agent Workflow (Required)

1. **Read before write** — inspect existing module, vtable wiring, and adjacent tests before editing.
2. **Define scope boundary** — one concern per change; avoid mixed feature+refactor+infra patches.
3. **Implement minimal patch** — apply KISS/YAGNI/DRY rule-of-three explicitly.
4. **Validate** — `zig build test --summary all` must show 0 failures and 0 leaks.
5. **Document impact** — update comments/docs for behavior changes, risk, and side effects.

### 6.1 Code Naming Contract (Required)

Apply these naming rules consistently:

- Functions and methods: `camelCase` (e.g., `parseCommand`, `buildSimpleRequestBody`, `healthCheck`). This follows standard Zig convention.
- Variables, fields, modules, files: `snake_case` (e.g., `workspace_dir`, `bot_user_id`, `config_parse.zig`).
- Types, structs, enums, unions: `PascalCase` (e.g., `AnthropicProvider`, `BrowserTool`, `CommandRiskLevel`).
- Value constants (numeric limits, URLs, timeouts): `SCREAMING_SNAKE_CASE` (e.g., `MAX_BODY_SIZE`, `DEFAULT_BASE_URL`, `KEY_LEN`).
- Comptime array/table constants: `snake_case` (e.g., `high_risk_commands`, `compat_providers`, `default_allowed_commands`).
- Vtable implementer naming: `<Name>Provider`, `<Name>Channel`, `<Name>Tool`, `<Name>Memory`, `<Name>Sandbox`.
- Vtable function-pointer fields: `camelCase` for new vtables (e.g., `chatWithSystem`, `supportsNativeTools`, `getName`). Note: some older vtable fields use `snake_case` (`supports_streaming`, `record_event`); prefer `camelCase` for new additions and consolidate over time.
- Factory registration keys: stable, lowercase, user-facing (e.g., `"openai"`, `"telegram"`, `"shell"`). Use hyphens for multi-word keys (e.g., `"together-ai"`, `"aws-bedrock"`).
- Tests: named with space-separated descriptive phrases as the test block string (e.g., `"command risk low for read commands"`, `"pushover execute missing message"`). Prefix with the subject or subsystem when helpful. Fixtures use neutral names.

### 6.2 Architecture Boundary Contract (Required)

- Extend capabilities by adding vtable implementations + factory wiring first.
- Keep dependency direction inward to contracts: concrete implementations depend on vtable/config/util, not on each other.
- Avoid cross-subsystem coupling (provider code importing channel internals, tool code mutating gateway policy).
- Keep module responsibilities single-purpose: orchestration in `agent/`, transport in `channels/`, model I/O in `providers/`, policy in `security/`, execution in `tools/`.

## 7) Change Playbooks

### 7.1 Adding a Provider

- Add `src/providers/<name>.zig` implementing `Provider.VTable` (`chatWithSystem`, `chat`, `supportsNativeTools`, `getName`, `deinit`).
- Register in `src/providers/root.zig` factory.
- `chatImpl` must extract system/user from `request.messages` (see existing providers for pattern).
- Add tests for vtable wiring, error paths, and config parsing.

### 7.2 Adding a Channel

- Add `src/channels/<name>.zig` implementing `Channel.VTable`.
- Keep `send`, `listen`, `name`, `isConfigured` semantics consistent with existing channels.
- Cover auth/config/health behavior with tests.

### 7.3 Adding a Tool

- Add `src/tools/<name>.zig` implementing `Tool.VTable` (`execute`, `name`, `description`, `parameters_json`).
- Validate and sanitize all inputs. Return `ToolResult`; never panic in the runtime path.
- Add `builtin.is_test` guard if the tool spawns processes or opens network connections.
- Register in `src/tools/root.zig`.

### 7.4 Adding a Peripheral

- Implement the `Peripheral` interface in `src/peripherals.zig`.
- Peripherals expose `read`/`write` methods that delegate to real hardware I/O.
- Use `probe-rs` CLI for STM32/Nucleo flash access; serial JSON protocol for Arduino.
- Non-Linux platforms must return `error.UnsupportedOperation` (not silent 0).

### 7.5 Security / Runtime / Gateway Changes

- Include threat/risk notes in the commit or PR.
- Add/update tests for failure modes and boundaries.
- Keep observability useful but non-sensitive (no secrets in logs or errors).

### 7.6 Cron Job Authoring and Skill Delivery

#### Job types

| `job_type` | Execution | Delivery |
|------------|-----------|----------|
| `shell`    | subprocess via `sh -c <command>` | script self-delivers via `--deliver-to`; set `delivery_mode: none` |
| `agent`    | inline agent loop | cron delivers stdout; set `delivery_mode: always` + `delivery_channel` + `delivery_to` |
| `skill`    | `resolveSkillExec` → `python3 <script> [args]` subprocess | script self-delivers; cron injects execution-context env vars |

#### Cron subprocess execution context

All cron-spawned subprocesses (`shell`, `skill`, and `agent` job types, across both the DB-direct and legacy gateway paths as well as manual `cron run-job`) receive a common set of execution-context environment variables via `cron_mod.buildCronChildEnv()` / `putCronSubprocessEnv()` in `src/cron.zig`:

- `NULLCLAW_EXECUTION_SOURCE` — one of `cron_scheduler_{agent,skill,shell}`, `cron_legacy_scheduler_{agent,skill,shell}`, or `cron_manual_{agent,skill}`. Identifies which code path spawned the subprocess.
- `NULLCLAW_EXECUTION_TRACE_ID` — `{job_id}:{queue_row_id}` (DB-direct) or `{job_id}:{timestamp}` (legacy). Absent for legacy shell jobs that have no trace context.
- `NULLCLAW_JOB_ID` — back-compat alias carrying the same value as `NULLCLAW_EXECUTION_TRACE_ID` so existing skill scripts continue to work unchanged.
- `NULLCLAW_SENSORIUM_STATE=session_only_not_attached` — marker that subprocess state must not persist beyond the run.

Retry children (`retry_once` repair policy) reuse the same env_map as their initial spawn.

Skill jobs receive a delivery budget so a helper's retry loop cannot starve the
skill's own timeout:

- **Manual** `cron run` — `buildManualSkillChildEnv()` sets `NULLCLAW_SKILL_TIMEOUT=<seconds>`, defaulting to `120` when `timeout_secs` is unset on the job.
- **Scheduled** — `putSkillBudgetEnv()` sets `NULLCLAW_SKILL_TIMEOUT` *and* `NULLCLAW_SKILL_STARTED` on both the initial spawn and the retry. Added 2026-07-28; before that the scheduled path set neither, so `delivery.py`'s elapsed-time branch had never executed in production and every scheduled delivery fell back to telegram's flat 30s cap. A job with no explicit timeout exports `0`, which `delivery.py`'s `if timeout <= 0` turns back into that same 30s default.

`NULLCLAW_SKILL_STARTED` is **CLOCK_MONOTONIC seconds**, matching Python's
`time.monotonic()` and Rust's `clock_gettime(CLOCK_MONOTONIC)`. A wall-clock
value would make consumers' `now - started` hugely negative; they clamp it to
zero, so the budget would look healthy while doing nothing. `cron.zig` has a
test pinning this. The retry takes a **fresh** monotonic start — it is a new run
with its own budget, not a continuation.

#### First-class `skill` job type

Set `job_type: "skill"`, `skill_name: "<name>"`, and optionally `skill_args: "<args>"`. The gateway calls `resolveSkillExec()` (or the testable `resolveSkillExecFrom()`) in `src/cron.zig` to read `## Script` from `~/.nullclaw/skills/<name>/SKILL.md`, expand `~/`, and build the command. The interpreter comes from the SKILL.md frontmatter `interpreter:` field (`none`/`native` means run the file directly); with no declaration it is inferred from the extension — `.py` gets `python3`, anything else is executed directly, so a native binary works with no nullclaw change. Note that resolution only builds a command string: it does **not** check that the path exists or is executable, so a missing artifact surfaces as `exec_error` at fire time. The subprocess receives the execution-context env vars described above — scripts can read `NULLCLAW_JOB_ID` to embed the trace ID in their output, and both scheduled and manual executions receive the delivery-budget vars described above.

Runtime skill resolution uses `~/.nullclaw/skills` as the only source of truth. On the current deployment, most entries under that directory are symlinks into the editable source mirror `~/a/claw-skills/<name>` (for example `~/.nullclaw/skills/news -> ~/a/claw-skills/news`). Edit and commit the mirror repository when changing skill scripts; keep `~/.claude/skills` only as an interactive/legacy copy unless explicitly syncing it.

Both execution paths (DB-direct via `DbCronBackend` and legacy via `CronScheduler`) support skill jobs. The `vtableAdd` in `src/cron/db.zig` heap-dupes all delivery fields (`channel`, `account_id`, `to`, `best_effort`) for ownership consistency.

#### `skill:` prefix (legacy)

The `skill:` prefix in `command` or `prompt` is resolved at execution time by `resolveSkillCommand()` / `resolveSkillPrompt()` in `src/cron.zig`. It is **not** the same as the CLI `/skill <name>` command (which spawns a background subagent and returns immediately — unusable in cron).

- **Shell job**: set `command = "skill:<name> <extra-args>"`. `resolveSkillCommand` reads `## Script` from `~/.nullclaw/skills/<name>/SKILL.md`, expands `~/`, builds `python3 <path> <extra-args>`.
- **Agent job**: set `prompt = "skill:<name>"`. `resolveSkillPrompt` reads `## Prompt` from `~/.nullclaw/skills/<name>/SKILL.md` and inlines the full prompt text. The agent runs it directly — no subagent spawn.

Never use `/skill <name>` or `-m /skill <name>` as a cron prompt. It spawns a subagent and the output is lost.

#### Delivery contract

- **Skill jobs** (`job_type: skill`) must accept `--deliver-to CHAT_ID` and call the Python telegram helper directly (`~/.nullclaw/skills/lib/telegram.py`). Scripts can read `NULLCLAW_JOB_ID` from the environment to append the job instance ID.
- **Shell skills** (legacy `skill:` prefix) follow the same contract as skill jobs.
- **Agent skills** set `delivery_mode: always`. The agent's stdout is captured and sent by the cron runner. No `--deliver-to` needed.
- The `## Script` section in `SKILL.md` must contain the script path as its first non-empty, non-backtick line, prefixed with `~/`.

#### Skill verification contract

- `--verify content_has_trace`: successful skill runs must emit the `NULLCLAW_JOB_ID` to stdout. The recommended helper is `trace_marker.emit_trace()`, called only after delivery succeeds.
- `--verify skill_contract`: successful skill runs must emit two scheduler-parsed markers to stdout:
  - `[skill-status:ok]`
  - `[trace:<job_id>]`
- Each marker must be emitted on its own line. A combined line such as `[skill-status:ok] [trace:<job_id>]` does not satisfy the parser.
- To report a semantic problem while still exiting `0`, emit `[skill-status:degraded]` or `[skill-status:failed]` and still emit the trace marker. The scheduler records these as `failure_class=contract_degraded` / `contract_failed` and applies the configured repair policy.
- Use non-zero exit codes for transport/execution failures (spawn error, timeout, uncaught exception). Use the skill-status markers for semantic “the script ran but the result is not good enough” outcomes.

#### systemd execution environment

Cron-fired skills inherit the daemon's full env (`buildCronChildEnv` copies `getEnvMap()` to the child), so anything missing from the daemon's env is missing from the skill. Two recurring failure modes:

1. **PATH gap** — systemd's default `PATH` is `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin`. It does NOT include `~/.local/bin` (persona-core) or `~/nullclaw/zig-out/bin` (nullclaw). Skills that `subprocess.run(["persona-core", ...])` will FileNotFoundError pre-skill-code, leaving no skill-side trace. Fix: export `PATH=...` in `~/.nullclaw/.env` (loaded via `EnvironmentFile=`). After editing, `systemctl --user restart nullclaw.service` — env changes do not propagate to running daemons.
2. **Auth tokens** — persona-core and similar tools need their long-lived API tokens in env (`TURSO_READ_TOKEN`, `TURSO_WRITE_TOKEN`, `TURSO_SECRETS_TOKEN`, `PERSONA_REGISTRY_DB_URL`, etc.). On-demand token minting paths that require interactive OAuth (e.g., `turso db tokens create`) will fail in cron context once any cached token expires.

To verify a skill's full cron-execution surface without burning real LLM calls / publishes: add a throwaway `cron add-skill` entry with `--dry-run` or `--check` args and an expression that never naturally fires (e.g., `"0 4 1 1 1"` = Jan 1 04:00 Monday), then `nullclaw cron run <id>` and inspect `cron show <id> --json` for `last_status: "ok"`, `last_stderr: null`, `runs[0].verified: 1`. Remove the throwaway entry after.

#### Cron entry vs skill argparse contract

The cron entry's `skill_args` and the skill's `run.py` argparse must agree. If `run.py` requires a subcommand (e.g. ainews requires `write`), every cron entry for that skill must pass it. An entry with `skill_args: None` will hit argparse's no-subcommand path, print help, exit 2, and emit `[skill-status:failed]` — the skill never runs its own code. `cron update` can change expression/tz/verify/repair but **not** `skill_args`; fixing a stale-arg entry requires remove + re-add. Mirror the same `skill_args` into `~/.nullclaw/cron-seed.json` so a restore can't reintroduce the broken entry. `cron explain <id>` shows the resolved command, useful for confirming the args actually reach the spawn.

#### Source of truth

`~/.nullclaw/cron.db` is the scheduler authority for a running claw. `~/.nullclaw/cron-seed.json` is a bootstrap/backup artifact, not an ongoing source of truth.

Routine job changes go through `nullclaw cron add|update|remove|pause|resume`, not seed reloads. `/cron/load-from-seed` is retained only for legacy recovery and is being phased out; prefer `nullclaw cron restore <file>` for recovery. Exception: correcting a corrupted `next_run_secs` after a manual trigger may require a direct `UPDATE` followed by a seed backup (`cp ~/.nullclaw/cron.db ~/.nullclaw/cron.db.bak.<timestamp>` then re-export with the Python dump script).

#### Manual job trigger

POST `/cron/run` with `{"id": "<job-id>"}` to trigger a job immediately. The DB-direct path uses `dbManualEnqueueJob` which atomically inserts into `cron_run_queue` **and** advances `next_run_secs` to the next scheduled occurrence in one `BEGIN IMMEDIATE` transaction. This prevents the scheduler tick from re-firing the job immediately after a manual run.

The queue row is written with `cron_run_queue.manual=1`; the run-queue worker carries it through dequeue (`DequeueResult.manual`) into `cron_runs.manual=1`, so an HTTP-triggered run is excluded from "scheduled only" aggregates and from the streak escalation — it neither fires it nor breaks the scheduled count. Its `source` stays `cron_scheduler_{agent,skill,shell}` (the code path that ran it); `manual` is the origin. Scheduler-queued rows keep the default `manual=0`.

Never call `dbEnqueueJob` for manual triggers — it is a raw queue insert that does not advance the schedule.

#### Scheduler tick merge invariant

`mergeSchedulerTickChangesAndSave` (in `src/daemon.zig`) performs a read-modify-write cycle on the on-disk cron state after every scheduler tick. It calls `upsertSchedulerRuntimeJob` to either append new jobs or update existing ones.

**Invariant**: for the existing-job path, **all** routing-critical fields must be propagated from the in-memory runtime job to the on-disk copy. These include:

- `session_target`
- `delivery.account_id` / `account_id_owned`
- `delivery.peer_kind`
- `delivery.peer_id` / `peer_id_owned`
- `delivery.thread_id` / `thread_id_owned`

If any of these are omitted, a concurrent on-disk write (e.g. `load-from-seed` or a gateway API call) can silently strip the routing config from the persisted job. The regression test `mergeSchedulerTickChangesAndSave preserves routing fields on existing job update` in `src/daemon.zig` covers this path.

#### Gateway diagnose

`nullclaw gateway diagnose` is a deep, read-only liveness probe written for the wedge class: process active, port bound, but HTTP unresponsive. `gateway status` cannot detect that state because it only reads the daemon state file, which the wedged process keeps stamping. `diagnose` makes the inconsistency loud.

Checks performed (in order):

1. Gateway PID present (`findGatewayPid`).
2. `/proc/<pid>/exe` does not have the ` (deleted)` suffix — catches running-against-stale-binary, the symptom that triggered the 2026-05-06 investigation.
3. Port consistency: the configured port is bound, and bound by the gateway PID (not a stranger).
4. HTTP `GET /health` with a 5s curl timeout — the canonical "is the HTTP loop wedged" check. A wedged gateway will accept the connection but never reply; curl returns exit 28.
5. HTTP `GET /ready` and a substring scan for `"healthy":false` — surfaces per-component breakage (scheduler, channels, dispatchers, telegram, etc.). JSON parsing is intentionally avoided to keep this path tiny.
6. `~/.nullclaw/cron.db` mtime — a stalled scheduler stops writing, so a multi-hour age is a tell.

Exit codes: `0` if all checks pass, `2` on any problem. Use `gateway diagnose` from monitoring scripts; the human-readable output also includes a `Hint:` line per problem.

Implementation: `gatewayDiagnose()` in `src/main.zig`. It uses `yc.http_util.curlGet` (subprocess curl, not `std.http.Client`) so the probe is independent of any compat-layer reader bug — the very class of bug it was written to catch. Adding `std.http.Client` here would re-couple the diagnostic to the failure mode it must observe from the outside.

#### Scheduler watchdog

`src/cron/ticker.zig` includes a self-watchdog that guards against the failure mode observed on 2026-05-06: the gateway HTTP path wedged on a short-read bug in `std.Io.net.Stream.Reader`, which also stalled the inline scheduler ticker for ~21 hours with no log output and no crash.

Behavior:

- Each tick, the ticker writes a monotonic timestamp via `std_compat.time.monotonicNanoTimestamp()` into a shared `SchedulerWatchdogState`.
- A separate watcher thread (spawned from `CronTicker.run()`) checks the timestamp every 60s.
- If schedulable jobs exist and no tick has advanced for 10 minutes, the watcher logs a warning (once, latched until the ticker recovers).
- At 15 minutes, the watcher calls `std.process.abort()` so systemd `Restart=always` recovers the process.

Constraints:

- Thresholds (`WATCHDOG_WARN_AFTER_NS = 10min`, `WATCHDOG_ABORT_AFTER_NS = 15min`) are fixed `const`s, not config — keeping the surface small was a deliberate KISS call.
- `jobs_exist` is sampled **once at ticker startup**. If the inventory changes at runtime (empty DB gains a job, or all jobs are deleted), the arming state does not refresh. Restart the daemon to re-arm. This is documented in-source; re-checking every 60s would add a recurring DB query for negligible benefit.
- The decision logic is extracted to a pure `schedulerWatchdogDecision()` function so tests can verify state transitions without invoking `abort()`.
- No `libsystemd` / `sd_notify` dependency — the binary-size budget (CLAUDE.md: <1 MB target) does not allow it.

#### Operator alert delivery

`Config.scheduler.alert_channel` / `alert_to` / `alert_account` configure a fallback delivery destination for skill job failures. Both execution paths honour it:

- **Legacy (`CronScheduler`)**: `alert_delivery` is set via `setAlertDelivery()` in `schedulerThread`.
- **DB-direct (`runQueueWorker`)**: `GatewayState.alert_delivery` is populated from config in `gateway.run()` and used in all four failure branches (resolution, exec, collect, wait) plus non-zero exit.

When a job has `delivery_mode != none`, its own delivery config is used for alerts. The `alert_delivery` fallback is only used when the job has no delivery config.

#### Run history

Every completed job execution is appended to the `cron_runs` table (created by `ensureCronRunsTable`, called inside `ensureCronTable`). The table schema:

```sql
CREATE TABLE IF NOT EXISTS cron_runs (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id         TEXT NOT NULL,
  started_at     INTEGER NOT NULL DEFAULT 0,
  finished_at    INTEGER NOT NULL DEFAULT 0,
  status         TEXT NOT NULL DEFAULT 'ok',
  output         TEXT,
  exit_code      INTEGER,
  failure_class  TEXT,
  repair_action  TEXT,
  verified       INTEGER NOT NULL DEFAULT 0,
  trace_id       TEXT,
  diagnostic     TEXT,
  manual         INTEGER NOT NULL DEFAULT 0,
  source         TEXT
);
```

`source` records the execution path that spawned the run — one of `cron_scheduler_{agent,skill,shell}`, `cron_legacy_scheduler_{agent,skill,shell}`, or `cron_manual_{agent,skill,shell}`. It mirrors the `NULLCLAW_EXECUTION_SOURCE` env var injected into the subprocess and is `NULL` for pre-migration rows (the `manual` column is used as a display fallback in that case).

`diagnostic` is a bounded, structured Telegram terminal summary for a failed skill run. Raw stderr and response bodies are not persisted there. It is `NULL` for old runs and failures without a matching safe summary.

`dbCompleteJob` INSERTs the row and immediately prunes rows older than 30 days for that job (inline `DELETE`; no separate vacuum job needed).

CLI access (all inspection commands open the DB read-only via `openCronDbReadOnlyAtPath`):
- `nullclaw cron runs <id> [--limit N] [--json]` — per-job history (last 50 by default); shows `src=` and `trace=` columns
- `nullclaw cron show <id> [--runs N]` — spec + recent runs; displays `(auto-paused)` suffix when the last run recorded `repair_action=paused_job`, plus `fc=`/`ra=` per run. On a failing run, also shows `Last stderr:` (tail of the child process's stderr, capped at ~1KB) — useful for catching pre-skill failures like `FileNotFoundError` (PATH gap), `EACCES`, missing Python modules, etc.
- `nullclaw cron job-status [--json]` — last known status per job, sorted by recency
- `nullclaw cron list [--limit N] [--json]` — all jobs as JSON array (stdout); supports `--skill`/`--channel`/`--account`/`--to`/`--status`/`--match` filters (ANDed)
- `nullclaw cron schedule [--hours N] [--all] [--today] [--json]` — upcoming fires as JSON array
- `nullclaw cron run <id>` — manual trigger; prints `[manual run] job='<id>' trace=<trace_id>` on startup for log correlation
- `nullclaw cron unpause <id>` — alias for `resume`, aligned with the `pause_on_fail` repair policy terminology

`--json` always writes to stdout (not stderr). Human-readable output continues to use `log.info` (stderr).

#### E2E verification

After a job runs, verify in `journalctl`:

```bash
journalctl --user -u nullclaw.service -n 50 --no-pager | grep "cron_queue\|cron_tick\|scheduler"
```

Expected log sequence for a healthy skill run:
1. `info(cron_tick): enqueued job '<id>' [<expr>] next_run=<ts>` — tick fired, next schedule set
2. `info(cron_queue): running queued job '<id>'` — worker picked it up
3. `info(cron_queue): [<id>] skill completed (ok): Delivered to Telegram chat <id>` — script ran and delivered

Scheduler liveness: `info(scheduler): alive, 0 jobs due (DbCronBackend)` appears every ~5 minutes when no jobs are due. Absence of this line for >10 minutes indicates the scheduler thread has stalled.

### 7.7 Updating the Required Zig Version

Whenever a documentation or code change indicates that the required Zig
toolchain version is changing (for example: `README.md`, `AGENTS.md`,
`CLAUDE.md`, `docs/**/installation.md`, `docs/**/development.md`,
`docs/**/termux.md`, `flake.nix`, `Dockerfile`, `.github/workflows/**`, or any
`zig version` / "Zig 0.16.0" string in the repo), the per-distro install
guides must be updated in the same change so they keep matching the pinned
version.

Required steps:

1. Identify the new pinned Zig version (e.g. `0.16.1`, `0.17.0`).
2. Visit `https://ziglang.org/download/` and locate the section for that exact
   version. Do not guess URLs — fetch them from the official download page so
   the filename, archive layout, and presence of the build are confirmed.
3. For every architecture referenced in the install guides (at minimum
   `x86_64-linux`, plus any others already documented), copy the canonical
   tarball URL and checksum from `ziglang.org/download/`.
4. Update every `docs/**/zig-installation.md` file (currently
   `docs/en/zig-installation.md` and `docs/zh/zig-installation.md`) so that
   every URL, checksum, filename, and extracted directory name reflects the new
   version. The version number must appear consistently in:
   - the linked download URL
   - the `wget` command
   - the checksum verification command
   - the `tar -xf` filename
   - the `export PATH="$PWD/zig-...:$PATH"` directory name
5. Keep all `docs/**/zig-installation.md` translations in sync — if the
   English version changes, the Chinese version (and any future translations)
   must be updated in the same commit.
6. Cross-check that the version pin matches everywhere else it appears
   (`AGENTS.md` §2.4, `CLAUDE.md` build commands, other `docs/**` pages,
   `flake.nix`, `Dockerfile`, CI workflows). Mismatches are a hard fail.

Do not bump the Zig version pin in one place without sweeping all of the
above. A partial bump leaves users following copy-paste instructions that
download a tarball that no longer matches the pinned toolchain.

## 8) Validation Matrix

Required before any code commit:

```bash
zig build test --summary all        # all tests must pass, 0 leaks
```

For release changes:

```bash
zig build -Doptimize=ReleaseSmall  # must compile clean
```

Before any version bump, release branch, or tag work: read `RELEASING.md` and follow it exactly. Do not tag feature branches.

Additional expectations by change type:

- **Docs/comments only**: no build required, but verify no broken code references.
- **Security/runtime/gateway/tools**: include at least one boundary/failure-mode test.
- **Provider additions**: test vtable wiring + graceful failure without credentials.

If full validation is impractical, document what was run and what was skipped.

### 8.1 Test Coverage Mandate

**Every code change must be accompanied by tests.** No exceptions.

- **Behavior changes**: add or update tests that directly exercise the changed code path.
- **Bug fixes**: add a regression test that reproduces the original failure *before* the fix and passes after.
- **Logging-only or pure error-propagation changes** (e.g., `catch |err|` + `log.err(...)`): unit testing may not be practical. In this case add a comment near the change explaining why formal test coverage is omitted. Example:
  ```zig
  // NOTE: No unit test for this log path — would require a mock session manager.
  // Covered by manual integration testing against a running NullClaw instance.
  ```
- **Error path resource cleanup**: when a function allocates resources before returning an error, always free them before the `return error.Foo`. Verify with `zig build test` that the test allocator reports 0 leaks.
- Tests that were added to cover a specific fix must have a comment citing the bug they guard against, e.g.:
  ```zig
  // Regression: GLM-5 returns content=null on context-limit; parseNativeResponse must not silently succeed.
  ```

### 8.2 Git Hooks

The repository ships with pre-configured hooks in `.githooks/`. Activate once per clone:

```bash
git config core.hooksPath .githooks
```

Hooks:

| Hook | What it does |
|------|-------------|
| `pre-commit` | Runs `zig fmt --check src/` — blocks commit if any file is not formatted |
| `pre-push` | Runs `zig build test --summary all`, then again with `-Dengines=base` (no SQLite) — blocks push if any test fails or leaks |

To bypass a hook in an emergency: `git commit --no-verify` / `git push --no-verify`.

## 9) Autonomy and Security Policy

### Autonomy levels

Autonomy is **global** — there is no per-agent override in the current config model (`src/config_types.zig` `AutonomyConfig`, `src/security/policy.zig`). The mode name is `full`, not `autonomous`.

| Level | Shell tools | Notes |
|-------|------------|-------|
| `supervised` | blocked unless in `allowed_commands` | default; safe for multi-user bots |
| `full` | unrestricted | use only for trusted single-user deployments |

### `allowed_commands`

In `supervised` mode, agents can only run shell commands whose executable basename appears in `autonomy.allowed_commands`. Example config (`~/.nullclaw/config.json`):

```json
"autonomy": {
  "level": "supervised",
  "workspace_only": true,
  "max_actions_per_hour": 20,
  "allowed_commands": ["python3"]
}
```

`python3` must be present for interactive skill invocations — agents answering stock/weather/news queries call skill scripts directly via the `bash` tool. Cron skill jobs run outside the agent loop and are not subject to this policy.

### Known limitation

There is no per-agent autonomy or per-channel allowlist. Both `nunu` and `ping` bots share the global `allowed_commands`. If you need tighter restrictions per bot, the correct long-term fix is either:
- add per-agent autonomy config in `AgentConfig` / `AutonomyConfig`
- or route skill execution through a first-class skill tool path that does not depend on generic shell access

## 10) Web Retrieval and MCP Servers

### Search provider chain

`http_request.search_provider` defaults to `"auto"`, which tries providers in this order:

1. SearXNG (if `searxng_base_url` is configured)
2. **Brave** (requires `BRAVE_API_KEY` env var)
3. Firecrawl, Tavily, Perplexity, Exa, Jina (each requires its own API key)
4. DuckDuckGo (no key required, rate-limited)

API keys are read from environment variables only — not from `config.json`. Set them in `~/.nullclaw/.env` (loaded by the systemd `EnvironmentFile`). Never store live keys in `config.json` or commit them.

### MCP servers

MCP servers are configured in `config.json` under `mcp_servers` as an object-of-objects (compatible with Claude Desktop / Cursor format). Supported transports: `stdio` (child process) and `http` (JSON-RPC over HTTP).

**Critical for systemd**: the service runs with a restricted `PATH` that does not include nvm or user-local bin directories. Always use **absolute paths** for both `command` and script arguments.

```json
"mcp_servers": {
  "playwright": {
    "command": "/home/yanggf/.nvm/versions/node/v24.3.0/bin/node",
    "args": ["/home/yanggf/.nvm/versions/node/v24.3.0/bin/playwright-mcp", "--headless"]
  }
}
```

MCP tools are registered at agent startup as `mcp_<server>_<tool>` (e.g., `mcp_playwright_browser_navigate`). If a server fails to connect, its tools are silently omitted and an `error(mcp)` log line is emitted — check `journalctl` if tools are missing.

### Playwright MCP

- Package: `@playwright/mcp` (globally installed at `~/.nvm/versions/node/v24.3.0/lib`)
- Browser: Chromium headless shell at `~/.cache/ms-playwright/chromium_headless_shell-1217/`
- 21 tools registered: navigate, snapshot, click, type, screenshot, network requests, etc.
- Use for deep retrieval when web search and HTTP fetch both fail (e.g., JS-rendered pages, paywalled previews)

## 11) Skill Execution Security

Skill jobs run scripts via `sh -c`. Two invariants are enforced in `resolveSkillExecFrom` (`src/cron.zig`):

**Skill name validation** (`validateSkillNameSafe`): rejects names containing `/`, `\`, `..`, null bytes, or control characters before constructing the SKILL.md path. Prevents path traversal out of `~/.nullclaw/skills/`.

**Skill args validation** (`validateSkillArgsSafe`): rejects `skill_args` containing shell metacharacters (`;`, `&&`, `$()`, backticks, `|`, `>`, etc.) before interpolating args into the `sh -c` string. Only alphanumerics, spaces, `-`, `_`, `.`, `/`, `@`, `+`, `=`, `:` are permitted.

Both validators return typed errors (`UnsafeSkillName`, `UnsafeSkillArgs`) that propagate as job resolution failures — the job is marked `error` and an operator alert is sent.

**When adding a new skill execution path**: always call both validators before constructing any path or shell string. The existing `validateSkillName` in `src/skills.zig` covers the skills install/list surface; `validateSkillNameSafe`/`validateSkillArgsSafe` in `src/cron.zig` cover the execution surface. Do not bypass either.

## 12) Privacy and Sensitive Data (Required)

- Never commit real API keys, tokens, credentials, personal data, or private URLs.
- Use neutral placeholders in tests: `"test-key"`, `"example.com"`, `"user_a"`.
- Test fixtures must be impersonal and system-focused.
- Review `git diff --cached` before push for accidental sensitive strings.

## 13) Anti-Patterns (Do Not)

- Do not add C dependencies or large Zig packages without strong justification (binary size impact).
- Do not return vtable interfaces pointing to temporaries — dangling pointer.
- Do not store caller-provided slices verbatim in a bus message that outlives the caller. `bus.InboundMessage`/`OutboundMessage` OWN every string field (including `channel`) — `makeInbound*`/`makeOutbound*` `allocator.dupe()` each one and `deinit` frees it. Producers on the cron/gateway path build messages from a short-lived per-job arena, so a borrowed slice would dangle once the arena is freed before the outbound dispatcher (separate thread) consumes it. Pass a durable allocator (e.g. `state.allocator`, not the per-job `arena`) to `deliverResult`.
- Do not use `std.io.getStdOut()` — it does not exist in Zig 0.16.
- Do not silently weaken security policy or access constraints.
- Do not add speculative config/feature flags "just in case".
- Do not skip `defer allocator.free(...)` — every allocation must be freed.
- Do not use `ArrayListUnmanaged.writer()` as `?*Io.Writer` — incompatible types.
- Do not modify unrelated modules "while here".
- Do not include personal identity or sensitive information in tests, examples, docs, or commits.
- Do not use `SQLITE_TRANSIENT` in auto-translated C code — use `SQLITE_STATIC` (null) instead.
- Do not use heap-allocated output buffers in `ChaCha20Poly1305.decrypt` — use stack buffer + `allocator.dupe()`.

## 14) Handoff Template (Agent → Agent / Maintainer)

When handing off work, include:

1. What changed
2. What did not change
3. Validation run and results (`zig build test --summary all`)
4. Remaining risks / unknowns
5. Next recommended action

## 15) Vibe Coding Guardrails

When working in fast iterative mode:

- Keep each iteration reversible (small commits, clear rollback).
- Validate assumptions with code search before implementing.
- Prefer deterministic behavior over clever shortcuts.
- Do not "ship and hope" on security-sensitive paths.
- If uncertain about Zig 0.16 API, check `src/` for existing usage patterns before guessing.
- If uncertain about architecture, read the vtable interface definition before implementing.

## Deployment (production on this box)

The gateway runs as the user systemd unit **`nullclaw.service`**
(`ExecStart=zig-out/bin/nullclaw gateway`, env from `~/.nullclaw/.env`, logs to
the user journal). To ship a change: `zig build -Doptimize=ReleaseSmall`
(that is the profile the running binary matches — Debug builds are ~200 MB and
ReleaseSafe doubles the deployed size, so do not move the service to either),
then `systemctl --user restart nullclaw`. Give it the ~2 minutes it takes to
report "Gateway listening on 127.0.0.1:3000" before probing `/health`.
