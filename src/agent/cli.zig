//! CLI entry point — single-message and interactive REPL modes.
//!
//! Extracted from agent/root.zig. Contains `run()` (the main entry point
//! for `nullclaw agent`) and the streaming stdout callback.

const std = @import("std");
const std_compat = @import("compat");
const builtin = @import("builtin");
const log = std.log.scoped(.agent);
const platform = @import("../platform.zig");
const Config = @import("../config.zig").Config;
const config_types = @import("../config_types.zig");
const agent_routing = @import("../agent_routing.zig");
const providers = @import("../providers/root.zig");
const Provider = providers.Provider;
const http_util = @import("../http_util.zig");
const tools_mod = @import("../tools/root.zig");
const Tool = tools_mod.Tool;
const memory_mod = @import("../memory/root.zig");
const Memory = memory_mod.Memory;
const bootstrap_mod = @import("../bootstrap/root.zig");
const observability = @import("../observability.zig");
const Observer = observability.Observer;
const ObserverEvent = observability.ObserverEvent;
const subagent_mod = @import("../subagent.zig");
const subagent_runner = @import("../subagent_runner.zig");
const bus_mod = @import("../bus.zig");
const cli_mod = @import("../channels/cli.zig");
const inbound_debounce = @import("../inbound_debounce.zig");
const security = @import("../security/policy.zig");
const codex_support = @import("../codex_support.zig");
const onboard = @import("../onboard.zig");
const streaming = @import("../streaming.zig");
const verbose = @import("../verbose.zig");
const redaction = @import("../redaction.zig");

const Agent = @import("root.zig").Agent;
const turn_persistence = @import("turn_persistence.zig");
const commands = @import("commands.zig");
const skill_state = @import("skill_state.zig");
const cost_mod = @import("../cost.zig");
const model_refs = @import("../model_refs.zig");

const CliStreamCtx = struct {
    sink: streaming.Sink,
    emitted_text: bool = false,
    filter: streaming.TagFilter = undefined,
    /// When true, the streaming callback drops live token chunks; the full
    /// reply is printed once at end-of-turn so it can pass through
    /// `redactor.unredact()` and the user sees originals instead of
    /// `[EMAIL_N]`/`[PHONE_N]`/etc. Provider streaming still happens under
    /// the hood (lower TTFB, request can still be cancelled), only the live
    /// terminal render is suppressed.
    suppress_live: bool = false,
    think_filter: streaming.ThinkPassthroughFilter = undefined,
    /// Set once the streaming stdout write has failed and been reported, so a
    /// persistent failure logs one line per turn instead of one per chunk.
    write_error_logged: bool = false,
};

const CliProviderContext = struct {
    holder: providers.ProviderHolder,
    owned_api_key: ?[]u8 = null,

    fn deinit(self: *CliProviderContext, allocator: std.mem.Allocator) void {
        self.holder.deinit();
        if (self.owned_api_key) |api_key| {
            allocator.free(api_key);
            self.owned_api_key = null;
        }
    }
};

const EXECUTION_SOURCE_ENV = "NULLCLAW_EXECUTION_SOURCE";
const EXECUTION_TRACE_ENV = "NULLCLAW_EXECUTION_TRACE_ID";
const SENSORIUM_STATE_ENV = "NULLCLAW_SENSORIUM_STATE";
const AGENT_TIMING_ENV = "NULLCLAW_AGENT_TIMING_TRACE";

const CliExecutionContext = struct {
    source: ?[]const u8 = null,
    trace_id: ?[]const u8 = null,
    sensorium_state: ?[]const u8 = null,

    fn deinit(self: *CliExecutionContext, allocator: std.mem.Allocator) void {
        if (self.source) |v| allocator.free(v);
        if (self.trace_id) |v| allocator.free(v);
        if (self.sensorium_state) |v| allocator.free(v);
        self.* = .{};
    }
};

/// Buffered writer `run` uses for the trailing newline and usage line on
/// stdout. It shares the fd with the live streaming callback (direct appending
/// writes), so it must be a streaming writer: a positional one would pwrite at
/// offset 0 and clobber the already-streamed reply on a pipe or file.
fn replyWriter(out: std_compat.fs.File, buf: []u8) std_compat.fs.File.Writer {
    return out.writerStreaming(buf);
}

fn shouldPrintTurnResponse(supports_streaming: bool, emitted_text: bool) bool {
    return !supports_streaming or !emitted_text;
}

// Our cron/subagent execution context support (NULLCLAW_EXECUTION_* env vars)
fn readCliExecutionContext(allocator: std.mem.Allocator) CliExecutionContext {
    return .{
        .source = platform.getEnvOrNull(allocator, EXECUTION_SOURCE_ENV),
        .trace_id = platform.getEnvOrNull(allocator, EXECUTION_TRACE_ENV),
        .sensorium_state = platform.getEnvOrNull(allocator, SENSORIUM_STATE_ENV),
    };
}

fn envValueIsTruthy(value: []const u8) bool {
    return value.len > 0 and
        !std.mem.eql(u8, value, "0") and
        !std.ascii.eqlIgnoreCase(value, "false") and
        !std.ascii.eqlIgnoreCase(value, "off") and
        !std.ascii.eqlIgnoreCase(value, "no");
}

fn readAgentTimingEnabled(allocator: std.mem.Allocator) bool {
    const value = platform.getEnvOrNull(allocator, AGENT_TIMING_ENV) orelse return false;
    defer allocator.free(value);
    return envValueIsTruthy(std.mem.trim(u8, value, " \t\r\n"));
}

fn logCliTiming(enabled: bool, start_ms: i64, stage: []const u8) void {
    if (!enabled) return;
    const elapsed_ms: u64 = @as(u64, @intCast(@max(0, std_compat.time.milliTimestamp() - start_ms)));
    log.info("timing cli stage={s} elapsed_ms={d}", .{ stage, elapsed_ms });
}

fn formatCliExecutionContextMessage(
    allocator: std.mem.Allocator,
    message: []const u8,
    exec_ctx: CliExecutionContext,
) ![]u8 {
    if (exec_ctx.source == null and exec_ctx.trace_id == null and exec_ctx.sensorium_state == null) {
        return allocator.dupe(u8, message);
    }

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var buf_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &buf);
    const w = &buf_writer.writer;
    try w.writeAll("[Execution context]\n");
    if (exec_ctx.source) |source| try w.print("- source: {s}\n", .{source});
    if (exec_ctx.trace_id) |trace_id| try w.print("- trace_id: {s}\n", .{trace_id});
    if (exec_ctx.sensorium_state) |sensorium_state| {
        if (std.mem.eql(u8, sensorium_state, "session_only_not_attached")) {
            try w.writeAll("- sensorium: session-only sensorium is not attached in this subprocess\n");
        } else {
            try w.print("- sensorium: {s}\n", .{sensorium_state});
        }
    }
    try w.writeAll("\n");
    try w.writeAll(message);
    buf = buf_writer.toArrayList();
    return try buf.toOwnedSlice(allocator);
}

fn shouldSuppressLiveForRedaction(redactor: ?*redaction.Redactor, content: []const u8) bool {
    const r = redactor orelse return false;
    return r.wouldRehydrate() or (r.config.record_originals and r.wouldRedact(content));
}

fn shouldPrintSeparateUsage(supports_streaming: bool, emitted_text: bool) bool {
    // Agent.turn already embeds usage in the returned final text. The CLI only
    // needs a separate usage line when streaming printed that final text live.
    return supports_streaming and emitted_text;
}

fn maybePrintUsage(w: anytype, agent: *const Agent) !void {
    if (agent.usage_mode == .off) return;
    const usage = agent.last_turn_usage;
    const cost = @import("../cost.zig").TokenUsage.fromProviders(agent.model_name, usage).cost();

    switch (agent.usage_mode) {
        .tokens => try w.print("Usage: {d} tokens\n", .{usage.total_tokens}),
        .cost => try w.print("Usage: ${d:.4}\n", .{cost}),
        .full => {
            const total_bytes = agent.last_system_prompt_bytes + agent.last_history_bytes;
            const sys = if (total_bytes > 0)
                @as(u32, @intCast((@as(u64, usage.prompt_tokens) * agent.last_system_prompt_bytes) / total_bytes))
            else
                0;
            const usr = usage.prompt_tokens - sys;
            try w.print("Usage: prompt={d} (rag=~{d} + query=~{d}) completion={d} total={d} (${d:.4}) | Session: ${d:.4}\n", .{
                usage.prompt_tokens,
                sys,
                usr,
                usage.completion_tokens,
                usage.total_tokens,
                cost,
                agent.total_cost_usd,
            });
        },
        .off => unreachable,
    }
}

fn cliUsageRecordCallback(ctx: *anyopaque, record: Agent.UsageRecord) void {
    const tracker: *cost_mod.CostTracker = @ptrCast(@alignCast(ctx));
    const usage = cost_mod.TokenUsage.fromProviders(record.model, record.usage);
    tracker.recordUsage(usage) catch |err| {
        log.err("Failed to record usage in CostTracker: {s}", .{@errorName(err)});
    };
}

fn persistCliTurn(agent: *const Agent, content: []const u8, response: []const u8) void {
    const store = agent.session_store orelse return;
    const session_key = agent.memory_session_id orelse return;

    const persisted_content = if (agent.redactor) |r|
        r.redact(agent.allocator, content) catch null
    else
        null;
    defer if (persisted_content) |text| agent.allocator.free(text);

    const persisted_response = if (agent.redactor) |r|
        r.redact(agent.allocator, response) catch null
    else
        null;
    defer if (persisted_response) |text| agent.allocator.free(text);

    turn_persistence.persistTurn(store, .{
        .history = agent.history.items,
        .total_tokens = agent.total_tokens,
    }, session_key, persisted_content orelse content, persisted_response orelse response);
}

fn printPendingSubagentNotices(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    manager: *subagent_mod.SubagentManager,
    session_key: ?[]const u8,
) !void {
    const notices = try manager.takeCompletionNoticesForSession(allocator, session_key);
    defer subagent_mod.SubagentManager.freeCompletionNotices(allocator, notices);
    for (notices) |notice| {
        try writer.print("\n{s}\n\n", .{notice.content});
    }
    if (notices.len > 0) {
        try writer.flush();
    }
}

fn cliStreamSinkCallback(ctx_ptr: *anyopaque, event: streaming.Event) void {
    if (event.stage != .chunk or event.text.len == 0) return;
    const stream_ctx: *CliStreamCtx = @ptrCast(@alignCast(ctx_ptr));

    // Redactor-aware: if live render is suppressed we also leave
    // `emitted_text` false so shouldPrintTurnResponse() still fires the final
    // print path, where the full reply is unredacted before display.
    if (stream_ctx.suppress_live) return;

    stream_ctx.emitted_text = true;

    // In tests, stdout is used by Zig's test runner protocol (`--listen`).
    if (builtin.is_test) return;

    // Append each streamed delta with a direct streaming (writev-based) write
    // instead of a fresh buffered File.writer per call. File.writer() ->
    // Writer.init is positional (pos=0); reconstructing it per chunk pwrote
    // every chunk at offset 0, clobbering prior chunks whenever stdout was a
    // regular file/pipe (only the last ~300 bytes survived a redirected or
    // captured run; invisible on a TTY, where the pwrite hit error.Unseekable
    // and fell back to append). writeAll -> writeStreamingAll is a plain
    // writev at the kernel's current offset with no pos, so chunks accumulate
    // correctly for both TTY and pipe/file and it flushes implicitly (no
    // buffer object).
    //
    // A failure here TRUNCATES the streamed reply: writeAll keeps whatever
    // prefix it already wrote, so the consumer silently receives a stream with
    // a hole in it and the run still reports success. That is exactly the
    // shape of a corruption seen on 2026-08-14, where a captured reply lost a
    // single byte mid-stream (a 3-byte CJK character surfaced downstream as
    // one U+FFFD) with everything after it intact. Whether this write was the
    // cause is unproven, but it must not fail silently while we find out.
    //
    // BrokenPipe stays quiet: it means the reader closed (`| head`, a
    // cancelled run), there is nobody left to tell, and nothing to salvage.
    // Every other error is reported ONCE per turn — this is a per-chunk hot
    // path, so a persistent failure must not produce one line per chunk.
    std_compat.fs.File.stdout().writeAll(event.text) catch |err| {
        if (err != error.BrokenPipe and !stream_ctx.write_error_logged) {
            stream_ctx.write_error_logged = true;
            log.err(
                "stdout write failed mid-stream ({s}); the streamed reply is TRUNCATED and any captured copy is incomplete",
                .{@errorName(err)},
            );
        }
    };
}

fn makeCliStreamSink(raw_sink: streaming.Sink, filter: *streaming.TagFilter) streaming.Sink {
    filter.* = streaming.TagFilter.init(raw_sink);
    return filter.sink();
}

/// Like makeCliStreamSink but passes <think> blocks through with a header/footer
/// instead of stripping them. Used when reasoning_mode == .stream.
fn makeCliStreamSinkPassthrough(raw_sink: streaming.Sink, filter: *streaming.ThinkPassthroughFilter) streaming.Sink {
    filter.* = streaming.ThinkPassthroughFilter.init(raw_sink);
    return filter.sink();
}

/// Streaming callback that forwards provider chunks into unified stream sink events.
fn cliStreamCallback(ctx_ptr: *anyopaque, chunk: providers.StreamChunk) void {
    const stream_ctx: *CliStreamCtx = @ptrCast(@alignCast(ctx_ptr));
    streaming.forwardProviderChunk(stream_ctx.sink, chunk);
}

fn hasOpenAiCodexCredential(allocator: std.mem.Allocator) bool {
    return codex_support.hasOpenAiCodexCredential(allocator);
}

fn shouldPrintOpenAiCodexHint(default_provider: []const u8, has_codex_credential: bool) bool {
    return has_codex_credential and !std.mem.eql(u8, default_provider, "openai-codex");
}

fn maybePrintAllProvidersFailedHint(
    allocator: std.mem.Allocator,
    w: *std.Io.Writer,
    default_provider: []const u8,
) !void {
    if (!shouldPrintOpenAiCodexHint(default_provider, hasOpenAiCodexCredential(allocator))) return;
    try w.print(
        "Hint: openai-codex is authenticated, but current provider is {s}. Set \"agents.defaults.model.primary\": \"openai-codex/{s}\" or run with --provider openai-codex --model {s}.\n",
        .{ default_provider, codex_support.DEFAULT_CODEX_MODEL, codex_support.DEFAULT_CODEX_MODEL },
    );
}

fn providerFailureLooksQuotaConstrained(detail: []const u8) bool {
    return providers.reliable.isRateLimited(detail) or
        std.ascii.indexOfIgnoreCase(detail, "quota") != null or
        std.ascii.indexOfIgnoreCase(detail, "credit") != null or
        std.ascii.indexOfIgnoreCase(detail, "billing") != null or
        std.ascii.indexOfIgnoreCase(detail, "out of credits") != null;
}

fn writeRateLimitHint(w: *std.Io.Writer, default_provider: []const u8) !void {
    try w.print(
        "Hint: {s} appears rate-limited or quota-constrained. Low-quota coding plans often reject tool-heavy agent loops even when plain chat still works.\n",
        .{default_provider},
    );
    try w.writeAll(
        "Hint: keep \"reliability.provider_retries\" low, raise \"reliability.provider_backoff_ms\", and add \"reliability.fallback_providers\" or \"reliability.api_keys\" if you have alternatives.\n",
    );
    try w.writeAll(
        "Hint: use `nullclaw agent --verbose` for foreground runs. In service mode, inspect `~/.nullclaw/logs/daemon.stdout.log` and `~/.nullclaw/logs/daemon.stderr.log`.\n",
    );
}

fn maybePrintRateLimitHint(
    allocator: std.mem.Allocator,
    w: *std.Io.Writer,
    default_provider: []const u8,
) !void {
    const detail = providers.snapshotLastApiErrorDetail(allocator) catch null;
    if (detail) |msg| {
        defer allocator.free(msg);
        if (!providerFailureLooksQuotaConstrained(msg)) return;
        try writeRateLimitHint(w, default_provider);
    }
}

fn maybePrintLastProviderApiError(
    allocator: std.mem.Allocator,
    w: *std.Io.Writer,
) !void {
    const detail = providers.snapshotLastApiErrorDetail(allocator) catch null;
    if (detail) |msg| {
        defer allocator.free(msg);
        try w.print("Last provider error: {s}\n", .{msg});
    }
}

const ParsedAgentArgs = struct {
    message_arg: ?[]const u8 = null,
    session_id: ?[]const u8 = null,
    provider_override: ?[]const u8 = null,
    model_override: ?[]const u8 = null,
    temperature_override: ?f64 = null,
    max_tokens: ?u32 = null,
    reasoning_effort: ?[]const u8 = null,
    agent_name: ?[]const u8 = null,
    workspace_override: ?[]const u8 = null,
    skill_name: ?[]const u8 = null,
    skill_state: bool = false,
    verbose: bool = false,
    isolated: bool = false,
    no_tools: bool = false,
    no_fallback: bool = false,
};

const AgentArgParseResult = union(enum) {
    ok: ParsedAgentArgs,
    missing_value: []const u8,
    invalid_temperature: []const u8,
    invalid_max_tokens: []const u8,
    invalid_reasoning_effort: []const u8,
};

const REASONING_EFFORT_VALUES = [_][]const u8{ "none", "minimal", "low", "medium", "high", "xhigh" };

/// `--reasoning-effort` value: one of the accepted levels (case-insensitive).
fn isValidReasoningEffort(value: []const u8) bool {
    for (REASONING_EFFORT_VALUES) |v| if (std.ascii.eqlIgnoreCase(value, v)) return true;
    return false;
}

/// `--max-tokens` value: a decimal u32 greater than zero, else null.
fn parseMaxTokens(value: []const u8) ?u32 {
    if (value.len == 0) return null;
    for (value) |c| if (!std.ascii.isDigit(c)) return null;
    const n = std.fmt.parseInt(u32, value, 10) catch return null;
    return if (n == 0) null else n;
}

fn parseAgentArgs(args: []const []const u8) AgentArgParseResult {
    var parsed = ParsedAgentArgs{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-m") or std.mem.eql(u8, arg, "--message")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            parsed.message_arg = args[i];
        } else if (std.mem.eql(u8, arg, "-s") or std.mem.eql(u8, arg, "--session")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            parsed.session_id = args[i];
        } else if (std.mem.eql(u8, arg, "--provider")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            parsed.provider_override = args[i];
        } else if (std.mem.eql(u8, arg, "--model")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            parsed.model_override = args[i];
        } else if (std.mem.eql(u8, arg, "--temperature")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            const temp = std.fmt.parseFloat(f64, args[i]) catch return .{ .invalid_temperature = args[i] };
            parsed.temperature_override = temp;
        } else if (std.mem.eql(u8, arg, "--max-tokens")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            parsed.max_tokens = parseMaxTokens(args[i]) orelse return .{ .invalid_max_tokens = args[i] };
        } else if (std.mem.eql(u8, arg, "--reasoning-effort")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            if (!isValidReasoningEffort(args[i])) return .{ .invalid_reasoning_effort = args[i] };
            parsed.reasoning_effort = args[i];
        } else if (std.mem.eql(u8, arg, "--agent")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            parsed.agent_name = args[i];
        } else if (std.mem.eql(u8, arg, "--workspace")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            parsed.workspace_override = args[i];
        } else if (std.mem.eql(u8, arg, "--skill")) {
            if (i + 1 >= args.len) return .{ .missing_value = arg };
            i += 1;
            parsed.skill_name = args[i];
        } else if (std.mem.eql(u8, arg, "--skill-state")) {
            parsed.skill_state = true;
        } else if (std.mem.eql(u8, arg, "--verbose") or std.mem.eql(u8, arg, "-v")) {
            parsed.verbose = true;
        } else if (std.mem.eql(u8, arg, "--isolated") or std.mem.eql(u8, arg, "--no-history")) {
            parsed.isolated = true;
        } else if (std.mem.eql(u8, arg, "--no-tools")) {
            parsed.no_tools = true;
        } else if (std.mem.eql(u8, arg, "--no-fallback")) {
            parsed.no_fallback = true;
        }
    }
    return .{ .ok = parsed };
}

fn agentArgConflict(parsed: ParsedAgentArgs) ?[]const u8 {
    if (parsed.isolated and parsed.session_id != null) {
        return "--isolated cannot be combined with --session";
    }
    if (parsed.skill_state and (parsed.skill_name == null or parsed.session_id == null or parsed.isolated)) {
        return "--skill-state requires --skill and --session, and cannot use --isolated";
    }
    return null;
}

fn noToolsArgConflict(parsed: ParsedAgentArgs) ?[]const u8 {
    if (!parsed.no_tools) return null;
    if (parsed.message_arg == null) return "--no-tools requires -m/--message";
    if (parsed.skill_name != null or parsed.skill_state) {
        return "--no-tools cannot be combined with --skill or --skill-state";
    }
    return null;
}

fn isAgenticCliProvider(name: []const u8) bool {
    return switch (providers.classifyProvider(name)) {
        .claude_cli_provider, .codex_cli_provider, .gemini_cli_provider, .grok_cli_provider, .muse_cli_provider => true,
        else => false,
    };
}

/// Returns the agentic CLI provider a provider-prefixed turn model ref
/// (`grok-cli/grok-3`) would route to, or null.
fn noToolsAgenticModelProvider(model_ref: ?[]const u8) ?[]const u8 {
    const ref = model_ref orelse return null;
    const split = model_refs.splitProviderModel(ref) orelse return null;
    const prov = split.provider orelse return null;
    return if (isAgenticCliProvider(prov)) prov else null;
}

const NoToolsChain = struct {
    fallback_providers: []const []const u8,
    model_routes: []const config_types.ModelRouteConfig,
    model_fallbacks: []const config_types.ModelFallbackEntry,
    dropped: []const []const u8,
};

/// Agentic CLI providers run their own tools outside nullclaw, so they must
/// never serve a --no-tools turn, as primary, fallback or route target.
fn filterNoToolsProviderChain(
    arena: std.mem.Allocator,
    primary: []const u8,
    fallback_providers: []const []const u8,
    model_routes: []const config_types.ModelRouteConfig,
    model_fallbacks: []const config_types.ModelFallbackEntry,
) error{ NoToolsAgenticProvider, OutOfMemory }!NoToolsChain {
    if (isAgenticCliProvider(primary)) return error.NoToolsAgenticProvider;

    var dropped: std.ArrayListUnmanaged([]const u8) = .empty;

    var kept_fallbacks: std.ArrayListUnmanaged([]const u8) = .empty;
    for (fallback_providers) |name| {
        if (isAgenticCliProvider(name)) {
            try dropped.append(arena, name);
        } else {
            try kept_fallbacks.append(arena, name);
        }
    }

    var kept_routes: std.ArrayListUnmanaged(config_types.ModelRouteConfig) = .empty;
    for (model_routes) |route| {
        if (isAgenticCliProvider(route.provider)) {
            try dropped.append(arena, route.provider);
        } else {
            try kept_routes.append(arena, route);
        }
    }

    const kept_entries = try arena.alloc(config_types.ModelFallbackEntry, model_fallbacks.len);
    for (model_fallbacks, 0..) |entry, i| {
        var kept_refs: std.ArrayListUnmanaged([]const u8) = .empty;
        for (entry.fallbacks) |ref| {
            const agentic = if (model_refs.splitProviderModel(ref)) |split|
                (if (split.provider) |prov| isAgenticCliProvider(prov) else false)
            else
                false;
            if (agentic) {
                try dropped.append(arena, ref);
            } else {
                try kept_refs.append(arena, ref);
            }
        }
        kept_entries[i] = .{ .model = entry.model, .fallbacks = try kept_refs.toOwnedSlice(arena) };
    }

    return .{
        .fallback_providers = try kept_fallbacks.toOwnedSlice(arena),
        .model_routes = try kept_routes.toOwnedSlice(arena),
        .model_fallbacks = kept_entries,
        .dropped = try dropped.toOwnedSlice(arena),
    };
}

const FallbackDisableReason = enum { explicit_model, no_fallback_flag };

/// A caller that names the provider or model on the command line gets that
/// model or an error, never a reliability fallback: it owns its own retries
/// and trusts which model answered. A named profile's own provider/model from
/// config is not a pin. `--no-fallback` disables them for any run.
/// (The daemon and channels build their providers elsewhere and keep their
/// fallbacks; this CLI path builds `--agent NAME` profiles without any.)
/// Clears `fallback_providers` and `model_fallbacks` only (not `api_keys`
/// rotation, retries or model routes); returns the reason only when the
/// config had a fallback to clear.
fn applyFallbackPolicy(parsed: ParsedAgentArgs, reliability: *config_types.ReliabilityConfig) ?FallbackDisableReason {
    const reason: FallbackDisableReason = if (parsed.no_fallback)
        .no_fallback_flag
    else if (parsed.provider_override != null or parsed.model_override != null)
        .explicit_model
    else
        return null;
    var had_fallback = reliability.fallback_providers.len > 0;
    for (reliability.model_fallbacks) |entry| {
        if (entry.fallbacks.len > 0) had_fallback = true;
    }
    reliability.fallback_providers = &.{};
    reliability.model_fallbacks = &.{};
    return if (had_fallback) reason else null;
}

/// The run stays on the model it starts with: no automatic model route
/// (vision, fast/deep hints) may switch it. `--provider`/`--model` name the
/// model; `--no-fallback` keeps the configured one.
fn cliPinsModel(parsed: ParsedAgentArgs) bool {
    return parsed.provider_override != null or parsed.model_override != null or parsed.no_fallback;
}

/// The stderr notice for a cleared chain. Silent for `--agent NAME`: a named
/// profile's provider is built without reliability fallbacks in this CLI
/// path, so nothing was actually disabled there.
fn fallbackNotice(reason: ?FallbackDisableReason, profile_selected: bool) ?FallbackDisableReason {
    if (profile_selected) return null;
    return reason;
}

const RunChainPolicy = struct {
    fallback_reason: ?FallbackDisableReason,
    dropped: []const []const u8,
};

fn applyRunChainPolicy(
    arena: std.mem.Allocator,
    parsed: ParsedAgentArgs,
    primary: []const u8,
    reliability: *config_types.ReliabilityConfig,
    model_routes: *[]const config_types.ModelRouteConfig,
) error{ NoToolsAgenticProvider, OutOfMemory }!RunChainPolicy {
    // Clear first, so --no-tools neither reports dropping a fallback that is
    // disabled anyway nor hides that the config had one.
    const fallback_reason = applyFallbackPolicy(parsed, reliability);
    var dropped: []const []const u8 = &.{};
    if (parsed.no_tools) {
        const chain = try filterNoToolsProviderChain(arena, primary, reliability.fallback_providers, model_routes.*, reliability.model_fallbacks);
        reliability.fallback_providers = chain.fallback_providers;
        reliability.model_fallbacks = chain.model_fallbacks;
        model_routes.* = chain.model_routes;
        dropped = chain.dropped;
    }
    return .{ .fallback_reason = fallback_reason, .dropped = dropped };
}

fn writeFallbacksDisabledLine(w: *std.Io.Writer, reason: FallbackDisableReason) !void {
    switch (reason) {
        .explicit_model => try w.writeAll("nullclaw: fallbacks disabled (explicit --provider/--model)\n"),
        .no_fallback_flag => try w.writeAll("nullclaw: fallbacks disabled (--no-fallback)\n"),
    }
}

pub const NO_TOOLS_ACK = "nullclaw: tools disabled";

fn writeNoToolsAck(w: *std.Io.Writer) !void {
    try w.writeAll(NO_TOOLS_ACK ++ "\n");
}

pub const TRUNCATED_LINE = "nullclaw: response truncated (stop_reason=max_tokens)";

fn writeTruncatedLine(w: *std.Io.Writer) !void {
    try w.writeAll(TRUNCATED_LINE ++ "\n");
}

fn writeProviderStreamError(w: *std.Io.Writer, detail: []const u8) !void {
    try w.print("nullclaw: provider stream error: {s}\n", .{detail});
}

/// One line naming a failed provider call with the provider's own message
/// (`<provider>: <message>`, already scrubbed and capped when recorded).
fn writeProviderFailureLine(w: *std.Io.Writer, err: anyerror, detail: []const u8) !void {
    if (err == error.RateLimited) {
        try w.print("nullclaw: provider rate limited: {s}\n", .{detail});
    } else {
        try w.print("nullclaw: provider error: {s}\n", .{detail});
    }
}

fn applyCliNoTools(agent: *Agent) void {
    agent.tools_disabled = true;
    agent.reflect_after_turn = false;
    agent.judge_after_turn = false;
}

fn applyCliIsolation(agent: *Agent) void {
    agent.mem = null;
    agent.mem_rt = null;
    agent.session_store = null;
    agent.response_cache = null;
    agent.memory_session_id = null;
    agent.auto_save = false;
}

fn findNamedAgentProfile(agents: []const config_types.NamedAgentConfig, requested_name: []const u8) ?config_types.NamedAgentConfig {
    for (agents) |agent_cfg| {
        if (std.mem.eql(u8, agent_cfg.name, requested_name)) return agent_cfg;

        var requested_buf: [64]u8 = undefined;
        var agent_buf: [64]u8 = undefined;
        const normalized_requested = agent_routing.normalizeId(&requested_buf, requested_name);
        const normalized_agent = agent_routing.normalizeId(&agent_buf, agent_cfg.name);
        if (std.mem.eql(u8, normalized_requested, normalized_agent)) return agent_cfg;
    }
    return null;
}

fn profileMemoryNamespace(allocator: std.mem.Allocator, profile_name: []const u8) ![]u8 {
    var normalized_buf: [64]u8 = undefined;
    const normalized_name = agent_routing.normalizeId(&normalized_buf, profile_name);
    return std.fmt.allocPrint(allocator, "agent:{s}", .{normalized_name});
}

fn resolveProfileProvider(
    allocator: std.mem.Allocator,
    cfg: *const Config,
    profile: config_types.NamedAgentConfig,
) !CliProviderContext {
    var owned_api_key: ?[]u8 = null;
    errdefer if (owned_api_key) |api_key| allocator.free(api_key);

    const provider_api_key = profile.api_key orelse blk: {
        owned_api_key = providers.resolveApiKeyFromConfig(
            allocator,
            profile.provider,
            cfg.providers,
        ) catch null;
        break :blk owned_api_key;
    };

    const holder = providers.holderFromConfig(
        allocator,
        cfg,
        profile.provider,
        provider_api_key,
    );
    return .{
        .holder = holder,
        .owned_api_key = owned_api_key,
    };
}

/// Resolve the provider only after any holder-backed override reaches stable storage.
fn activeCliProvider(
    provider_ctx: ?*CliProviderContext,
    runtime_provider: ?*providers.runtime_bundle.RuntimeProviderBundle,
) Provider {
    return if (provider_ctx) |ctx| ctx.holder.provider() else runtime_provider.?.provider();
}

/// The run failed on a usage or config error whose message is already on
/// stderr; `main` exits 1 without adding to it.
pub const AgentUsageError = error{AgentUsageError};

/// Log a usage/config error and return `error.AgentUsageError`. Tests drive
/// these paths, and the test runner fails any test that logs at error level,
/// so the message is only logged outside tests.
fn usageError(comptime fmt: []const u8, args: anytype) AgentUsageError {
    if (!builtin.is_test) log.err(fmt, args);
    return error.AgentUsageError;
}

/// Run the agent in single-message or interactive REPL mode.
/// This is the main entry point called by `nullclaw agent`.
pub fn run(allocator: std.mem.Allocator, args: []const [:0]const u8) !void {
    const cli_start_ms = std_compat.time.milliTimestamp();
    var cfg = Config.load(allocator) catch {
        return usageError("No config found. Run `nullclaw onboard` first.", .{});
    };
    defer cfg.deinit();
    return runWithConfig(allocator, &cfg, args, cli_start_ms);
}

fn writeVisionUnsupported(w: *std.Io.Writer) !void {
    try w.writeAll("Error: The current provider does not support image input. Switch to a vision-capable provider or remove [IMAGE:] attachments.\n");
}

fn runWithConfig(allocator: std.mem.Allocator, cfg: *Config, args: []const [:0]const u8, cli_start_ms: i64) !void {
    // Our cron/subagent timing support + upstream cost tracker (Rule 1 union)
    const timing_enabled = readAgentTimingEnabled(allocator);
    logCliTiming(timing_enabled, cli_start_ms, "config_loaded");

    var cost_tracker: ?cost_mod.CostTracker = if (cfg.cost.enabled)
        cost_mod.CostTracker.init(allocator, cfg.workspace_dir, cfg.cost.enabled, cfg.cost.daily_limit_usd, cfg.cost.monthly_limit_usd, cfg.cost.warn_at_percent)
    else
        null;
    defer if (cost_tracker) |*tracker| tracker.deinit();

    const parsed_args = switch (parseAgentArgs(args)) {
        .ok => |parsed| parsed,
        .missing_value => |opt| return usageError("Missing value for {s}", .{opt}),
        .invalid_temperature => |value| return usageError("Invalid --temperature value: {s}", .{value}),
        .invalid_max_tokens => |value| {
            log.err("Invalid --max-tokens value: {s} (expected a positive integer)", .{value});
            return error.InvalidAgentArgs;
        },
        .invalid_reasoning_effort => |value| {
            log.err("Invalid --reasoning-effort value: {s} (expected none|minimal|low|medium|high|xhigh)", .{value});
            return error.InvalidAgentArgs;
        },
    };
    if (agentArgConflict(parsed_args)) |message| return usageError("{s}", .{message});
    if (noToolsArgConflict(parsed_args)) |message| {
        log.err("{s}", .{message});
        return error.InvalidAgentArgs;
    }
    if (parsed_args.provider_override) |provider| {
        if (parsed_args.agent_name == null) {
            cfg.default_provider = provider;
        }
    }
    if (parsed_args.model_override) |model| {
        if (parsed_args.agent_name == null) {
            cfg.default_model = model;
        }
    }
    if (parsed_args.temperature_override) |temp| {
        if (parsed_args.agent_name == null) {
            cfg.default_temperature = temp;
            cfg.temperature = temp;
        }
    }
    // Output cap for this process's call only (named profiles carry no cap of
    // their own, so it applies with --agent too). Uses the explicit-override
    // path of resolveMaxTokens; nothing is written back to the config file.
    if (parsed_args.max_tokens) |n| cfg.max_tokens = n;
    // Thinking budget for this call only; never written back to the config.
    if (parsed_args.reasoning_effort) |e| cfg.reasoning_effort = e;
    if (parsed_args.verbose) {
        log.warn("Verbose flag detected, enabling verbose logging", .{});
        verbose.setVerbose(true);
    }

    var selected_profile_storage: ?config_types.NamedAgentConfig = null;
    if (parsed_args.agent_name) |agent_name| {
        const found_profile = findNamedAgentProfile(cfg.agents, agent_name) orelse
            return usageError("Unknown named agent profile: {s}", .{agent_name});
        var adjusted_profile = found_profile;
        if (parsed_args.provider_override) |provider| adjusted_profile.provider = provider;
        if (parsed_args.model_override) |model| adjusted_profile.model = model;
        if (parsed_args.temperature_override) |temp| adjusted_profile.temperature = temp;
        selected_profile_storage = adjusted_profile;
    }

    const run_primary = if (selected_profile_storage) |profile| profile.provider else cfg.default_provider;
    if (parsed_args.no_tools) {
        if (isAgenticCliProvider(run_primary)) {
            log.err("--no-tools refuses agentic CLI provider {s}", .{run_primary});
            return error.NoToolsAgenticProvider;
        }
        const turn_model: ?[]const u8 = if (selected_profile_storage) |profile| profile.model else cfg.default_model;
        if (noToolsAgenticModelProvider(turn_model)) |prov| {
            log.err("--no-tools refuses agentic CLI provider {s}", .{prov});
            return error.NoToolsAgenticProvider;
        }
    }
    const chain_policy = try applyRunChainPolicy(cfg.allocator, parsed_args, run_primary, &cfg.reliability, &cfg.model_routes);
    for (chain_policy.dropped) |name| log.warn("--no-tools: dropped agentic provider {s}", .{name});
    // Printed once the config validates, so a config error is not preceded by it.
    const fallback_notice = fallbackNotice(chain_policy.fallback_reason, selected_profile_storage != null);

    var selected_workspace_dir: ?[]const u8 = null;
    defer if (selected_workspace_dir) |workspace_dir| allocator.free(workspace_dir);
    if (selected_profile_storage) |profile| {
        if (profile.workspace_path) |workspace_path| {
            selected_workspace_dir = try cfg.resolveAgentWorkspacePath(allocator, workspace_path);
            cfg.workspace_dir = selected_workspace_dir.?;
        }
    }
    if (parsed_args.workspace_override) |workspace| {
        cfg.workspace_dir = workspace;
    }

    var agent_memory_session_id: ?[]u8 = null;
    defer if (agent_memory_session_id) |memory_session_id| allocator.free(memory_session_id);
    if (selected_profile_storage) |profile| {
        if (profile.workspace_path != null) {
            agent_memory_session_id = try profileMemoryNamespace(allocator, profile.name);
        }
    }

    cfg.validate() catch |err| {
        Config.printValidationError(err);
        return error.AgentUsageError;
    };
    logCliTiming(timing_enabled, cli_start_ms, "config_validated");

    http_util.setProxyOverride(cfg.http_request.proxy) catch |err|
        return usageError("Invalid http_request.proxy override: {s}", .{@errorName(err)});
    providers.setApiErrorLimitOverride(cfg.diagnostics.api_error_max_chars) catch |err|
        return usageError("Invalid diagnostics.api_error_max_chars override: {s}", .{@errorName(err)});
    if (fallback_notice) |reason| {
        var line_buf: [128]u8 = undefined;
        // Streaming (append) writer: a positional one would write at offset 0
        // of a redirected stderr file.
        var line_w = std_compat.fs.File.stderr().writerStreaming(&line_buf);
        writeFallbacksDisabledLine(&line_w.interface, reason) catch {};
        line_w.interface.flush() catch {};
    }

    var out_buf: [4096]u8 = undefined;
    // Streaming mode: this writer shares the stdout fd with the live streaming
    // callback (which appends via writev). A positional writer here (pos=0)
    // would pwrite its first bytes -- the post-stream trailing "\n" and the
    // usage line -- at offset 0, clobbering the head of the already-streamed
    // reply on a pipe/file. Streaming/append keeps both writers coherent on
    // the one kernel fd offset (and is what a TTY's Unseekable fallback
    // reached anyway).
    var bw = replyWriter(std_compat.fs.File.stdout(), &out_buf);
    const w = &bw.interface;

    const message_arg = parsed_args.message_arg;
    const session_id = parsed_args.session_id;

    const runtime_observer = try observability.RuntimeObserver.create(
        allocator,
        .{
            .workspace_dir = cfg.workspace_dir,
            .backend = cfg.diagnostics.backend,
            .otel_endpoint = cfg.diagnostics.otel_endpoint,
            .otel_service_name = cfg.diagnostics.otel_service_name,
        },
        cfg.diagnostics.otel_headers,
        &.{},
    );
    defer runtime_observer.destroy();
    const obs = runtime_observer.observer();
    logCliTiming(timing_enabled, cli_start_ms, "observer_ready");

    // Record agent start
    const start_event = ObserverEvent{ .agent_start = .{
        .provider = if (selected_profile_storage) |profile| profile.provider else cfg.default_provider,
        .model = if (selected_profile_storage) |profile| profile.model else (cfg.default_model orelse "(default)"),
        .channel = "cli",
    } };
    obs.recordEvent(&start_event);

    // Build security policy from config
    var tracker = security.RateTracker.init(allocator, cfg.autonomy.max_actions_per_hour);
    defer tracker.deinit();

    var policy = security.SecurityPolicy{
        .autonomy = cfg.autonomy.level,
        .workspace_dir = cfg.workspace_dir,
        .workspace_only = cfg.autonomy.workspace_only,
        .allowed_commands = security.resolveAllowedCommands(cfg.autonomy.level, cfg.autonomy.allowed_commands),
        .max_actions_per_hour = cfg.autonomy.max_actions_per_hour,
        .require_approval_for_medium_risk = cfg.autonomy.require_approval_for_medium_risk,
        .block_high_risk_commands = cfg.autonomy.block_high_risk_commands,
        .block_medium_risk_commands = cfg.autonomy.block_medium_risk_commands,
        .allow_raw_url_chars = cfg.autonomy.allow_raw_url_chars,
        .tracker = &tracker,
    };

    var runtime_provider: ?providers.runtime_bundle.RuntimeProviderBundle = null;
    defer if (runtime_provider) |*bundle| bundle.deinit();
    var provider_ctx: ?CliProviderContext = null;
    defer if (provider_ctx) |*ctx| ctx.deinit(allocator);

    if (selected_profile_storage) |profile| {
        provider_ctx = try resolveProfileProvider(allocator, cfg, profile);
    } else {
        runtime_provider = try providers.runtime_bundle.RuntimeProviderBundle.init(allocator, cfg);
    }
    logCliTiming(timing_enabled, cli_start_ms, "provider_ready");

    const resolved_api_key = if (provider_ctx) |ctx|
        (ctx.owned_api_key orelse selected_profile_storage.?.api_key)
    else
        runtime_provider.?.primaryApiKey();

    var subagent_manager = subagent_mod.SubagentManager.init(allocator, cfg, null, .{});
    subagent_manager.observer = runtime_observer.backendObserver();
    subagent_manager.task_runner = subagent_runner.runTaskWithTools;
    defer subagent_manager.deinit();

    // Optional memory backend.
    var mem_rt = memory_mod.initRuntime(allocator, &cfg.memory, cfg.workspace_dir);
    defer if (mem_rt) |*rt| rt.deinit();
    const mem_opt: ?Memory = if (mem_rt) |rt| rt.memory else null;
    const cli_mem_opt: ?Memory = if (parsed_args.isolated) null else mem_opt;
    logCliTiming(timing_enabled, cli_start_ms, "memory_ready");

    const bootstrap_provider: ?bootstrap_mod.BootstrapProvider = bootstrap_mod.createProvider(
        allocator,
        cfg.memory.backend,
        cli_mem_opt,
        cfg.workspace_dir,
    ) catch null;
    defer if (bootstrap_provider) |bp| bp.deinit();

    // Ensure lifecycle parity: seed workspace files on first agent run
    // so prompts always have the expected bootstrap context.
    try onboard.scaffoldWorkspace(
        allocator,
        cfg.workspace_dir,
        &onboard.ProjectContext{},
        bootstrap_provider,
    );
    logCliTiming(timing_enabled, cli_start_ms, "workspace_scaffolded");

    // Create tools (with agents config for delegate depth enforcement)
    const tools: []const tools_mod.Tool = if (parsed_args.no_tools) &.{} else try tools_mod.allTools(allocator, cfg.workspace_dir, .{
        .http_enabled = cfg.http_request.enabled,
        .http_allowed_domains = cfg.http_request.allowed_domains,
        .http_max_response_size = cfg.http_request.max_response_size,
        .http_timeout_secs = cfg.http_request.timeout_secs,
        .web_search_base_url = cfg.http_request.search_base_url,
        .web_search_provider = cfg.http_request.search_provider,
        .web_search_fallback_providers = cfg.http_request.search_fallback_providers,
        .browser_enabled = cfg.browser.enabled,
        .screenshot_enabled = true,
        .mcp_server_configs = cfg.mcp_servers,
        .agents = cfg.agents,
        .configured_providers = cfg.providers,
        .fallback_api_key = resolved_api_key,
        .tools_config = cfg.tools,
        .allowed_paths = cfg.autonomy.allowed_paths,
        .policy = &policy,
        .subagent_manager = &subagent_manager,
        .bootstrap_provider = bootstrap_provider,
        .backend_name = cfg.memory.backend,
        .sandbox_backend = cfg.security.sandbox.backend,
        .sandbox_enabled = cfg.sandboxEnabled(),
    });
    defer if (!parsed_args.no_tools) tools_mod.deinitTools(allocator, tools);
    logCliTiming(timing_enabled, cli_start_ms, "tools_ready");

    // Bind memory backend once for this tool set before creating agents.
    tools_mod.bindMemoryTools(tools, cli_mem_opt);

    // Bind MemoryRuntime to memory tools for hybrid search and vector sync.
    if (!parsed_args.isolated) {
        if (mem_rt) |*rt| {
            tools_mod.bindMemoryRuntime(tools, rt);
        }
    }

    const provider_i = activeCliProvider(
        if (provider_ctx) |*ctx| ctx else null,
        if (runtime_provider) |*bundle| bundle else null,
    );

    const supports_streaming = provider_i.supportsStreaming() and !parsed_args.skill_state;

    // Single message mode: nullclaw agent -m "hello"
    if (message_arg) |message| {
        // Keep subprocess runs quiet by default; cron and other callers
        // consume this mode programmatically and should only see the response.
        if (verbose.isVerbose()) {
            log.info("Sending to {s}...", .{if (selected_profile_storage) |profile| profile.provider else cfg.default_provider});
            if (session_id) |sid| {
                log.info("Session: {s}", .{sid});
            }
        }
        var exec_ctx = readCliExecutionContext(allocator);
        defer exec_ctx.deinit(allocator);
        const effective_message = try formatCliExecutionContextMessage(allocator, message, exec_ctx);
        defer allocator.free(effective_message);
        logCliTiming(timing_enabled, cli_start_ms, "message_ready");

        var agent = try Agent.fromConfigWithProfile(allocator, cfg, provider_i, tools, cli_mem_opt, obs, selected_profile_storage);
        agent.timing_trace = timing_enabled;
        agent.timing_trace_start_ms = cli_start_ms;
        agent.policy = &policy;
        if (parsed_args.isolated) {
            applyCliIsolation(&agent);
        } else {
            agent.session_store = if (mem_rt) |rt| rt.session_store else null;
            agent.response_cache = if (mem_rt) |*rt| rt.response_cache else null;
            agent.mem_rt = if (mem_rt) |*rt| rt else null;
        }
        if (parsed_args.no_tools) applyCliNoTools(&agent);
        if (cliPinsModel(parsed_args)) {
            agent.model_pinned_by_user = true;
        }
        if (!parsed_args.isolated) {
            if (session_id) |sid| {
                agent.memory_session_id = sid;
            } else if (agent_memory_session_id) |memory_session_id| {
                agent.memory_session_id = memory_session_id;
            }
        }
        if (parsed_args.skill_name) |sname| {
            _ = try commands.activateSkillByName(&agent, sname);
        }
        if (cost_tracker) |*c_tracker| {
            agent.usage_record_callback = cliUsageRecordCallback;
            agent.usage_record_ctx = @ptrCast(c_tracker);
        }
        defer agent.deinit();

        // Enable streaming if provider supports it.
        // When reasoning_mode == .stream, use ThinkPassthroughFilter so that
        // <think> content is printed live instead of being silently stripped.
        var stream_ctx = CliStreamCtx{
            .sink = undefined,
            .suppress_live = shouldSuppressLiveForRedaction(agent.redactor, message),
        };
        const raw_stream_sink = streaming.Sink{
            .callback = cliStreamSinkCallback,
            .ctx = @ptrCast(&stream_ctx),
        };
        if (agent.reasoning_mode == .stream) {
            stream_ctx.sink = makeCliStreamSinkPassthrough(raw_stream_sink, &stream_ctx.think_filter);
        } else {
            stream_ctx.sink = makeCliStreamSink(raw_stream_sink, &stream_ctx.filter);
        }
        if (supports_streaming) {
            agent.stream_callback = cliStreamCallback;
            agent.stream_ctx = @ptrCast(&stream_ctx);
        }

        stream_ctx.emitted_text = false;
        if (parsed_args.no_tools) {
            var ack_buf: [64]u8 = undefined;
            // Streaming (append) writer, like the truncation lines: a positional one
            // would write at offset 0 of a redirected stderr file.
            var ack_w = std_compat.fs.File.stderr().writerStreaming(&ack_buf);
            writeNoToolsAck(&ack_w.interface) catch {};
            ack_w.interface.flush() catch {};
        }
        logCliTiming(timing_enabled, cli_start_ms, "turn_start");
        const response = (if (parsed_args.skill_state and !commands.planTurnInput(effective_message).invoke_local_handler)
            skill_state.turn(&agent, session_id.?, effective_message)
        else
            agent.turn(effective_message)) catch |err| {
            if (err == error.ProviderDoesNotSupportVision) {
                // An error, so it goes to stderr and the run exits non-zero.
                var vision_buf: [256]u8 = undefined;
                var vision_w = std_compat.fs.File.stderr().writerStreaming(&vision_buf);
                writeVisionUnsupported(&vision_w.interface) catch {};
                vision_w.interface.flush() catch {};
                return err;
            }
            // The provider's own message on stderr, so a rate limit or a quota
            // cap is not reported as a bare error name. Stream errors have their
            // own line below.
            if (err != error.ProviderStreamError) {
                const detail = providers.snapshotLastApiErrorDetail(allocator) catch null;
                defer if (detail) |d| allocator.free(d);
                if (detail) |d| {
                    var fail_buf: [1024]u8 = undefined;
                    var fail_w = std_compat.fs.File.stderr().writerStreaming(&fail_buf);
                    writeProviderFailureLine(&fail_w.interface, err, d) catch {};
                    fail_w.interface.flush() catch {};
                }
            }
            if (err == error.RateLimited) {
                try w.print("Error: {}\n", .{err});
                try maybePrintLastProviderApiError(allocator, w);
                try writeRateLimitHint(w, cfg.default_provider);
                try w.flush();
            }
            if (err == error.AllProvidersFailed) {
                try maybePrintLastProviderApiError(allocator, w);
                try maybePrintRateLimitHint(allocator, w, cfg.default_provider);
                try maybePrintAllProvidersFailedHint(allocator, w, cfg.default_provider);
                try w.flush();
            }
            if (err == error.ProviderStreamError) {
                const detail = providers.snapshotLastApiErrorDetail(allocator) catch null;
                defer if (detail) |d| allocator.free(d);
                var err_buf: [1024]u8 = undefined;
                var err_w = std_compat.fs.File.stderr().writerStreaming(&err_buf);
                writeProviderStreamError(&err_w.interface, detail orelse "unknown") catch {};
                err_w.interface.flush() catch {};
            }
            return err;
        };
        defer allocator.free(response);
        logCliTiming(timing_enabled, cli_start_ms, "turn_done");

        // A reply cut at the output cap is not an answer: fail the call (the
        // streamed part may already be on stdout) and keep it out of the session.
        // Streaming (append) writer: a positional one would write at offset 0 of a
        // redirected stderr file and clobber earlier lines.
        if (agent.last_turn_truncated) {
            var trunc_buf: [128]u8 = undefined;
            var trunc_w = std_compat.fs.File.stderr().writerStreaming(&trunc_buf);
            writeTruncatedLine(&trunc_w.interface) catch {};
            trunc_w.interface.flush() catch {};
            return error.ResponseTruncated;
        }

        persistCliTurn(&agent, message, response);
        logCliTiming(timing_enabled, cli_start_ms, "turn_persisted");

        if (shouldPrintTurnResponse(supports_streaming, stream_ctx.emitted_text)) {
            // unredact() always returns a fresh allocation when the redactor
            // is on. Use an optional so cleanup logic doesn't depend on
            // pointer identity.
            const unredacted: ?[]u8 = if (agent.redactor) |r|
                (if (r.wouldRehydrate()) try r.unredact(allocator, response) else null)
            else
                null;
            defer if (unredacted) |s| allocator.free(s);
            const display: []const u8 = unredacted orelse response;
            try w.print("{s}\n", .{display});
        } else {
            try w.print("\n", .{});
        }
        if (shouldPrintSeparateUsage(supports_streaming, stream_ctx.emitted_text)) {
            try maybePrintUsage(w, &agent);
        }
        try w.flush();
        return;
    }

    // Interactive REPL mode
    cfg.printModelConfig();
    try w.print("nullclaw Agent -- Interactive Mode\n", .{});
    try w.print("Provider: {s} | Model: {s}\n", .{
        if (selected_profile_storage) |profile| profile.provider else cfg.default_provider,
        if (selected_profile_storage) |profile| profile.model else (cfg.default_model orelse "(default)"),
    });
    if (session_id) |sid| {
        try w.print("Session: {s}\n", .{sid});
    }
    if (supports_streaming) {
        try w.print("Streaming: enabled\n", .{});
    }
    try w.print("Type your message (Ctrl+D or 'exit' to quit):\n\n", .{});
    try w.flush();

    // Load command history
    const history_path = cli_mod.defaultHistoryPath(allocator) catch null;
    defer if (history_path) |hp| allocator.free(hp);

    var repl_history: std.ArrayListUnmanaged([]const u8) = .empty;
    defer {
        // Save history on exit
        if (history_path) |hp| {
            cli_mod.saveHistory(repl_history.items, hp) catch {};
        }
        for (repl_history.items) |entry| allocator.free(entry);
        repl_history.deinit(allocator);
    }

    // Seed history from file
    if (history_path) |hp| {
        const loaded = cli_mod.loadHistory(allocator, hp) catch null;
        if (loaded) |entries| {
            defer allocator.free(entries);
            for (entries) |entry| {
                repl_history.append(allocator, entry) catch {
                    allocator.free(entry);
                };
            }
        }
    }

    if (repl_history.items.len > 0) {
        try w.print("[History: {d} entries loaded]\n", .{repl_history.items.len});
        try w.flush();
    }

    var agent = try Agent.fromConfigWithProfile(allocator, cfg, provider_i, tools, cli_mem_opt, obs, selected_profile_storage);
    agent.policy = &policy;

    // Our --isolated support for cron subagent jobs (Rule 1) + upstream cost_tracker
    if (parsed_args.isolated) {
        applyCliIsolation(&agent);
    } else {
        agent.session_store = if (mem_rt) |rt| rt.session_store else null;
        agent.response_cache = if (mem_rt) |*rt| rt.response_cache else null;
        agent.mem_rt = if (mem_rt) |*rt| rt else null;

        if (cost_tracker) |*c_tracker| {
            agent.usage_record_callback = cliUsageRecordCallback;
            agent.usage_record_ctx = @ptrCast(c_tracker);
        }
    }

    if (cliPinsModel(parsed_args)) {
        agent.model_pinned_by_user = true;
    }
    if (!parsed_args.isolated) {
        if (session_id) |sid| {
            agent.memory_session_id = sid;
        } else if (agent_memory_session_id) |memory_session_id| {
            agent.memory_session_id = memory_session_id;
        }
    }
    if (parsed_args.skill_name) |sname| {
        _ = try commands.activateSkillByName(&agent, sname);
    }
    defer agent.deinit();

    // Enable streaming if provider supports it.
    // When reasoning_mode == .stream, use ThinkPassthroughFilter so that
    // <think> content is printed live instead of being silently stripped.
    var stream_ctx = CliStreamCtx{
        .sink = undefined,
        .suppress_live = false,
    };
    const raw_stream_sink = streaming.Sink{
        .callback = cliStreamSinkCallback,
        .ctx = @ptrCast(&stream_ctx),
    };
    if (agent.reasoning_mode == .stream) {
        stream_ctx.sink = makeCliStreamSinkPassthrough(raw_stream_sink, &stream_ctx.think_filter);
    } else {
        stream_ctx.sink = makeCliStreamSink(raw_stream_sink, &stream_ctx.filter);
    }
    if (supports_streaming) {
        agent.stream_callback = cliStreamCallback;
        agent.stream_ctx = @ptrCast(&stream_ctx);
    }

    const stdin = std_compat.fs.File.stdin();
    var line_buf: [4096]u8 = undefined;
    var pending_line: ?[]u8 = null;
    defer if (pending_line) |line| allocator.free(line);

    while (true) {
        printPendingSubagentNotices(allocator, w, &subagent_manager, agent.memory_session_id) catch {};

        var owned_line: ?[]u8 = null;
        defer if (owned_line) |line| allocator.free(line);

        const line = blk: {
            if (pending_line) |queued| {
                pending_line = null;
                owned_line = queued;
                break :blk queued;
            }

            try w.print("> ", .{});
            try w.flush();

            // Read a line from stdin byte-by-byte
            var pos: usize = 0;
            while (pos < line_buf.len) {
                const n = stdin.read(line_buf[pos .. pos + 1]) catch return;
                if (n == 0) return; // EOF (Ctrl+D)
                if (line_buf[pos] == '\n') break;
                pos += 1;
            }
            break :blk line_buf[0..pos];
        };

        if (line.len == 0) continue;
        if (cli_mod.CliChannel.isQuitCommand(line)) return;

        var debounced_input = try collectCliDebouncedInput(allocator, stdin, line, cfg.messages.inbound.debounce_ms);
        defer debounced_input.deinit(allocator);
        if (debounced_input.queued_next) |queued| {
            pending_line = queued;
            debounced_input.queued_next = null;
        }

        // Append the effective turn input after debounce coalescing.
        repl_history.append(allocator, allocator.dupe(u8, debounced_input.current) catch continue) catch {};

        // Re-evaluate sink in case reasoning_mode was changed by a previous slash command
        const repl_raw_sink = streaming.Sink{
            .callback = cliStreamSinkCallback,
            .ctx = @ptrCast(&stream_ctx),
        };
        if (agent.reasoning_mode == .stream) {
            stream_ctx.sink = makeCliStreamSinkPassthrough(repl_raw_sink, &stream_ctx.think_filter);
        } else {
            stream_ctx.sink = makeCliStreamSink(repl_raw_sink, &stream_ctx.filter);
        }

        stream_ctx.emitted_text = false;
        stream_ctx.suppress_live = shouldSuppressLiveForRedaction(agent.redactor, debounced_input.current);
        const response = (if (parsed_args.skill_state and !commands.planTurnInput(debounced_input.current).invoke_local_handler)
            skill_state.turn(&agent, session_id.?, debounced_input.current)
        else
            agent.turn(debounced_input.current)) catch |err| {
            if (err == error.ProviderDoesNotSupportVision) {
                try w.print("Error: The current provider does not support image input. Switch to a vision-capable provider or remove [IMAGE:] attachments.\n", .{});
            } else if (err == error.RateLimited) {
                try w.print("Error: {}\n", .{err});
                try maybePrintLastProviderApiError(allocator, w);
                try writeRateLimitHint(w, cfg.default_provider);
            } else if (err == error.AllProvidersFailed) {
                try w.print("Error: {}\n", .{err});
                try maybePrintLastProviderApiError(allocator, w);
                try maybePrintRateLimitHint(allocator, w, cfg.default_provider);
                try maybePrintAllProvidersFailedHint(allocator, w, cfg.default_provider);
            } else {
                try w.print("Error: {}\n", .{err});
            }
            try w.flush();
            continue;
        };
        defer allocator.free(response);

        persistCliTurn(&agent, debounced_input.current, response);

        if (shouldPrintTurnResponse(supports_streaming, stream_ctx.emitted_text)) {
            const unredacted: ?[]u8 = if (agent.redactor) |r|
                (if (r.wouldRehydrate()) try r.unredact(allocator, response) else null)
            else
                null;
            defer if (unredacted) |s| allocator.free(s);
            const display: []const u8 = unredacted orelse response;
            try w.print("\n{s}\n\n", .{display});
        } else {
            try w.print("\n\n", .{});
        }
        if (shouldPrintSeparateUsage(supports_streaming, stream_ctx.emitted_text)) {
            try maybePrintUsage(w, &agent);
        }
        try w.flush();
    }
}

fn collectCliDebouncedInput(
    allocator: std.mem.Allocator,
    stdin: std_compat.fs.File,
    first_line: []const u8,
    debounce_ms: u32,
) !CliDebouncedInput {
    if (debounce_ms == 0 or @import("builtin").os.tag == .windows) {
        return .{ .current = try allocator.dupe(u8, first_line) };
    }

    var debouncer = inbound_debounce.InboundDebouncer.init(allocator, debounce_ms);
    defer debouncer.deinit();

    var ready: std.ArrayListUnmanaged(bus_mod.InboundMessage) = .empty;
    defer {
        for (ready.items) |msg| msg.deinit(allocator);
        ready.deinit(allocator);
    }

    try debouncer.push(try bus_mod.makeInbound(allocator, "cli", "local-user", "cli", first_line, "cli:repl"), inbound_debounce.nowMs(), &ready);

    while (ready.items.len == 0) {
        const timeout_ms = debouncer.nextPollTimeoutMs(inbound_debounce.nowMs());
        if (timeout_ms == 0) {
            try debouncer.flushMatured(inbound_debounce.nowMs(), &ready);
            continue;
        }

        const poll_timeout: i32 = if (timeout_ms > std.math.maxInt(i32))
            std.math.maxInt(i32)
        else
            @intCast(timeout_ms);
        if (comptime builtin.os.tag == .windows) {
            if (poll_timeout > 0) {
                std_compat.thread.sleep(@as(u64, @intCast(poll_timeout)) * std.time.ns_per_ms);
            }
            try debouncer.flushMatured(inbound_debounce.nowMs(), &ready);
            continue;
        }
        var poll_fds = [_]std.posix.pollfd{
            .{ .fd = stdin.handle, .events = std.posix.POLL.IN, .revents = 0 },
        };
        const events = std.posix.poll(&poll_fds, poll_timeout) catch 0;
        if (events > 0 and (poll_fds[0].revents & std.posix.POLL.IN) != 0) {
            var extra_line_buf: [4096]u8 = undefined;
            const extra_line = readCliLine(stdin, &extra_line_buf) orelse break;
            if (extra_line.len > 0) {
                try debouncer.push(try bus_mod.makeInbound(allocator, "cli", "local-user", "cli", extra_line, "cli:repl"), inbound_debounce.nowMs(), &ready);
            }
        } else {
            try debouncer.flushMatured(inbound_debounce.nowMs(), &ready);
        }
    }

    if (ready.items.len == 0) {
        return .{ .current = try allocator.dupe(u8, first_line) };
    }
    return try buildCliDebouncedInput(allocator, ready.items);
}

fn readCliLine(stdin: std_compat.fs.File, buf: []u8) ?[]const u8 {
    var pos: usize = 0;
    while (pos < buf.len) {
        const n = stdin.read(buf[pos .. pos + 1]) catch return null;
        if (n == 0) return null;
        if (buf[pos] == '\n') break;
        pos += 1;
    }
    return buf[0..pos];
}

const CliDebouncedInput = struct {
    current: []u8,
    queued_next: ?[]u8 = null,

    fn deinit(self: *CliDebouncedInput, allocator: std.mem.Allocator) void {
        allocator.free(self.current);
        if (self.queued_next) |queued| allocator.free(queued);
    }
};

fn buildCliDebouncedInput(
    allocator: std.mem.Allocator,
    ready: []const bus_mod.InboundMessage,
) !CliDebouncedInput {
    std.debug.assert(ready.len > 0);

    var input = CliDebouncedInput{
        .current = try allocator.dupe(u8, ready[0].content),
    };
    errdefer input.deinit(allocator);

    if (ready.len > 1) {
        input.queued_next = try allocator.dupe(u8, ready[1].content);
    }
    return input;
}

// ═══════════════════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════════════════

fn noopSinkEvent(_: *anyopaque, _: streaming.Event) void {}

test "cliStreamCallback handles empty delta" {
    var sink_ctx: u8 = 0;
    var ctx = CliStreamCtx{
        .sink = .{
            .callback = noopSinkEvent,
            .ctx = @ptrCast(&sink_ctx),
        },
    };
    const chunk = providers.StreamChunk.finalChunk();
    cliStreamCallback(@ptrCast(&ctx), chunk);
    try std.testing.expect(!ctx.emitted_text);
}

test "buildCliDebouncedInput preserves queued bypass command" {
    const allocator = std.testing.allocator;
    var ready: std.ArrayListUnmanaged(bus_mod.InboundMessage) = .empty;
    defer {
        for (ready.items) |msg| msg.deinit(allocator);
        ready.deinit(allocator);
    }

    try ready.append(
        allocator,
        try bus_mod.makeInbound(allocator, "cli", "local-user", "cli", "hello", "cli:repl"),
    );
    try ready.append(
        allocator,
        try bus_mod.makeInbound(allocator, "cli", "local-user", "cli", "/quit", "cli:repl"),
    );

    var input = try buildCliDebouncedInput(allocator, ready.items);
    defer input.deinit(allocator);

    try std.testing.expectEqualStrings("hello", input.current);
    try std.testing.expect(input.queued_next != null);
    try std.testing.expectEqualStrings("/quit", input.queued_next.?);
}

test "cliStreamCallback text delta chunk" {
    var ctx = CliStreamCtx{
        .sink = undefined,
    };
    const raw_sink = streaming.Sink{
        .callback = cliStreamSinkCallback,
        .ctx = @ptrCast(&ctx),
    };
    ctx.sink = makeCliStreamSink(raw_sink, &ctx.filter);
    const chunk = providers.StreamChunk.textDelta("hello");
    cliStreamCallback(@ptrCast(&ctx), chunk);
    try std.testing.expectEqualStrings("hello", chunk.delta);
    try std.testing.expect(!chunk.is_final);
    try std.testing.expectEqual(@as(u32, 2), chunk.token_count);
    try std.testing.expect(ctx.emitted_text);
}

test "makeCliStreamSink strips streamed tool_call markup" {
    const Collector = struct {
        buf: [128]u8 = undefined,
        len: usize = 0,

        fn callback(ctx_ptr: *anyopaque, event: streaming.Event) void {
            if (event.stage != .chunk or event.text.len == 0) return;
            const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
            @memcpy(self.buf[self.len..][0..event.text.len], event.text);
            self.len += event.text.len;
        }
    };

    var collector = Collector{};
    var filter: streaming.TagFilter = undefined;
    const raw_sink = streaming.Sink{
        .callback = Collector.callback,
        .ctx = @ptrCast(&collector),
    };
    const filtered_sink = makeCliStreamSink(raw_sink, &filter);

    var ctx = CliStreamCtx{ .sink = filtered_sink };
    cliStreamCallback(@ptrCast(&ctx), providers.StreamChunk.textDelta(
        "Let me check the projects for you.<tool_call>{\"name\":\"mcp_vikunja_vikunja_list_projects\",\"arguments\":{}}</tool_call>",
    ));
    cliStreamCallback(@ptrCast(&ctx), providers.StreamChunk.finalChunk());

    try std.testing.expectEqualStrings("Let me check the projects for you.", collector.buf[0..collector.len]);
}

test "cliStreamCallback keeps emitted_text false for filtered tool_call-only chunk" {
    var ctx = CliStreamCtx{
        .sink = undefined,
    };
    const raw_sink = streaming.Sink{
        .callback = cliStreamSinkCallback,
        .ctx = @ptrCast(&ctx),
    };
    ctx.sink = makeCliStreamSink(raw_sink, &ctx.filter);

    // Regression: tool-only streamed control markup must not suppress the final fallback response.
    cliStreamCallback(@ptrCast(&ctx), providers.StreamChunk.textDelta(
        "<tool_call>{\"name\":\"mcp_vikunja_vikunja_list_projects\",\"arguments\":{}}</tool_call>",
    ));
    cliStreamCallback(@ptrCast(&ctx), providers.StreamChunk.finalChunk());

    try std.testing.expect(!ctx.emitted_text);
    try std.testing.expect(shouldPrintTurnResponse(true, ctx.emitted_text));
}

test "parseAgentArgs parses provider and model overrides" {
    const args = [_][]const u8{
        "-m",
        "hi",
        "--provider",
        "ollama",
        "--model",
        "llama3.2:latest",
        "--temperature",
        "0.25",
    };
    const parsed = switch (parseAgentArgs(&args)) {
        .ok => |value| value,
        else => unreachable,
    };
    try std.testing.expectEqualStrings("hi", parsed.message_arg.?);
    try std.testing.expectEqualStrings("ollama", parsed.provider_override.?);
    try std.testing.expectEqualStrings("llama3.2:latest", parsed.model_override.?);
    try std.testing.expectApproxEqAbs(@as(f64, 0.25), parsed.temperature_override.?, 0.000001);
}

test "parseAgentArgs parses isolated aliases" {
    const isolated_args = [_][]const u8{ "--isolated", "-m", "hi" };
    const isolated = switch (parseAgentArgs(&isolated_args)) {
        .ok => |value| value,
        else => unreachable,
    };
    try std.testing.expect(isolated.isolated);
    try std.testing.expectEqualStrings("hi", isolated.message_arg.?);

    const no_history_args = [_][]const u8{"--no-history"};
    const no_history = switch (parseAgentArgs(&no_history_args)) {
        .ok => |value| value,
        else => unreachable,
    };
    try std.testing.expect(no_history.isolated);
}

test "parseAgentArgs parses no-tools flag" {
    const args = [_][]const u8{ "-m", "hi", "--no-tools" };
    const parsed = parseAgentArgs(&args).ok;
    try std.testing.expect(parsed.no_tools);
    try std.testing.expectEqualStrings("hi", parsed.message_arg.?);
}

test "parseAgentArgs keeps --no-tools inside the message value" {
    const args = [_][]const u8{ "-m", "--no-tools" };
    const parsed = parseAgentArgs(&args).ok;
    try std.testing.expect(!parsed.no_tools);
    try std.testing.expectEqualStrings("--no-tools", parsed.message_arg.?);
}

test "noToolsArgConflict requires a message" {
    try std.testing.expectEqualStrings("--no-tools requires -m/--message", noToolsArgConflict(.{ .no_tools = true }).?);
}

test "noToolsArgConflict rejects skill flags" {
    const msg = "--no-tools cannot be combined with --skill or --skill-state";
    try std.testing.expectEqualStrings(msg, noToolsArgConflict(.{ .no_tools = true, .message_arg = "hi", .skill_name = "x" }).?);
    try std.testing.expectEqualStrings(msg, noToolsArgConflict(.{ .no_tools = true, .message_arg = "hi", .skill_state = true }).?);
}

test "noToolsArgConflict allows an isolated single message" {
    try std.testing.expect(noToolsArgConflict(.{ .no_tools = true, .message_arg = "hi", .isolated = true }) == null);
    try std.testing.expect(noToolsArgConflict(.{}) == null);
}

test "agentArgConflict rejects isolated session" {
    const args = [_][]const u8{ "--isolated", "--session", "daily-news" };
    const parsed = switch (parseAgentArgs(&args)) {
        .ok => |value| value,
        else => unreachable,
    };
    try std.testing.expectEqualStrings("--isolated cannot be combined with --session", agentArgConflict(parsed).?);
}

test "applyCliNoTools disables tools judge and reflection" {
    var agent: Agent = undefined;
    agent.reflect_after_turn = true;
    agent.judge_after_turn = true;
    agent.tools_disabled = false;

    applyCliNoTools(&agent);

    try std.testing.expect(agent.tools_disabled);
    try std.testing.expect(!agent.reflect_after_turn);
    try std.testing.expect(!agent.judge_after_turn);
}

test "writeNoToolsAck writes the fixed line" {
    var buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeNoToolsAck(&w);
    try std.testing.expectEqualStrings("nullclaw: tools disabled\n", w.buffered());
}

test "writeVisionUnsupported keeps the CLI message" {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeVisionUnsupported(&w);
    try std.testing.expectEqualStrings("Error: The current provider does not support image input. Switch to a vision-capable provider or remove [IMAGE:] attachments.\n", w.buffered());
}

test "parseAgentArgs parses --max-tokens" {
    const args = [_][]const u8{ "-m", "hi", "--max-tokens", "32000" };
    const parsed = parseAgentArgs(&args).ok;
    try std.testing.expectEqual(@as(?u32, 32000), parsed.max_tokens);
    try std.testing.expectEqualStrings("hi", parsed.message_arg.?);
}

test "parseAgentArgs rejects a bad --max-tokens" {
    const bad_values = [_][]const u8{ "0", "-1", "abc", "32000x", "4294967296" };
    for (bad_values) |value| {
        const args = [_][]const u8{ "--max-tokens", value };
        switch (parseAgentArgs(&args)) {
            .invalid_max_tokens => |got| try std.testing.expectEqualStrings(value, got),
            else => return error.TestUnexpectedResult,
        }
    }
    const missing = [_][]const u8{"--max-tokens"};
    switch (parseAgentArgs(&missing)) {
        .missing_value => |opt| try std.testing.expectEqualStrings("--max-tokens", opt),
        else => return error.TestUnexpectedResult,
    }
}

test "parseAgentArgs keeps --max-tokens inside the message value" {
    const args = [_][]const u8{ "-m", "--max-tokens" };
    const parsed = parseAgentArgs(&args).ok;
    try std.testing.expectEqualStrings("--max-tokens", parsed.message_arg.?);
    try std.testing.expect(parsed.max_tokens == null);
}

test "writeTruncatedLine writes the fixed line" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeTruncatedLine(&w);
    try std.testing.expectEqualStrings("nullclaw: response truncated (stop_reason=max_tokens)\n", w.buffered());
}

test "writeProviderFailureLine labels rate limits and other provider errors" {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeProviderFailureLine(&w, error.RateLimited, "anthropic: slow down");
    try writeProviderFailureLine(&w, error.ApiError, "anthropic: invalid api key");
    try writeProviderFailureLine(&w, error.AllProvidersFailed, "openrouter: no endpoints");
    try std.testing.expectEqualStrings(
        "nullclaw: provider rate limited: anthropic: slow down\n" ++
            "nullclaw: provider error: anthropic: invalid api key\n" ++
            "nullclaw: provider error: openrouter: no endpoints\n",
        w.buffered(),
    );
}

test "the bigmodel 429 body reaches the CLI as a rate-limited line with the provider message" {
    const allocator = std.testing.allocator;
    providers.clearLastApiErrorDetail();
    defer providers.clearLastApiErrorDetail();

    // What curl prints for bigmodel's HTTP 429 (2026-12-01, elided parts as recorded).
    const body =
        \\{"type":"error","error":{"type":"rate_limit_error","code":"1310","message":"[1310][您已达到每周/每月使用上限，您的限额将在 2026-12-01 21:27:34 重置。][...]"},"request_id":"..."}
    ;
    const Noop = struct {
        fn cb(_: *anyopaque, _: providers.StreamChunk) void {}
    };
    var dummy: u8 = 0;
    var stream = providers.sse.AnthropicStream{};
    defer stream.deinit(allocator);
    _ = try stream.feedBytes(allocator, body, Noop.cb, &dummy);
    try stream.feedEof(allocator, Noop.cb, &dummy);
    const err = if (stream.finish(allocator)) |_| return error.TestUnexpectedResult else |e| e;
    try std.testing.expectEqual(error.RateLimited, err);

    const detail = (try providers.snapshotLastApiErrorDetail(allocator)).?;
    defer allocator.free(detail);
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeProviderFailureLine(&w, err, detail);
    try std.testing.expectEqualStrings(
        "nullclaw: provider rate limited: anthropic: [1310][您已达到每周/每月使用上限，您的限额将在 2026-12-01 21:27:34 重置。][...]\n",
        w.buffered(),
    );
}

test "writeProviderStreamError writes the prefixed message" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeProviderStreamError(&w, "Overloaded");
    try std.testing.expectEqualStrings("nullclaw: provider stream error: Overloaded\n", w.buffered());
}

test "noToolsAgenticModelProvider flags provider-prefixed agentic refs" {
    try std.testing.expectEqualStrings("grok-cli", noToolsAgenticModelProvider("grok-cli/grok-3").?);
    try std.testing.expectEqualStrings("muse-cli", noToolsAgenticModelProvider("muse-cli/muse-ember-1.1").?);
    try std.testing.expectEqualStrings("claude-cli", noToolsAgenticModelProvider("claude-cli/sonnet").?);
    try std.testing.expect(noToolsAgenticModelProvider("openrouter/anthropic/claude-3") == null);
    try std.testing.expect(noToolsAgenticModelProvider("gpt-4o") == null);
    try std.testing.expect(noToolsAgenticModelProvider(null) == null);
}

test "applyCliIsolation disables CLI memory surfaces" {
    var agent: Agent = undefined;

    // Regression: batch subprocess turns must not read or write shared memory/history.
    applyCliIsolation(&agent);

    try std.testing.expect(!agent.auto_save);
    try std.testing.expect(agent.mem == null);
    try std.testing.expect(agent.mem_rt == null);
    try std.testing.expect(agent.session_store == null);
    try std.testing.expect(agent.response_cache == null);
    try std.testing.expect(agent.memory_session_id == null);
}

test "activeCliProvider uses returned holder storage for named agents" {
    var cfg = Config{
        .allocator = std.testing.allocator,
        .workspace_dir = "/tmp/nullclaw-cli-test",
        .config_path = "/tmp/nullclaw-cli-test/config.json",
        .providers = &.{
            .{
                .name = "custom:dmr",
                .base_url = "http://127.0.0.1:8080/v1",
            },
        },
    };
    const profile = config_types.NamedAgentConfig{
        .name = "sub",
        .provider = "custom:dmr",
        .model = "smollm2",
        .api_key = "placeholder",
    };

    // Regression: issue #811 requires the runtime Provider to be derived from
    // the returned holder storage, not from resolveProfileProvider's stack frame.
    var provider_ctx = try resolveProfileProvider(std.testing.allocator, &cfg, profile);
    defer provider_ctx.deinit(std.testing.allocator);

    const provider = activeCliProvider(&provider_ctx, null);
    const holder_provider = provider_ctx.holder.provider();
    try std.testing.expectEqual(@intFromPtr(holder_provider.ptr), @intFromPtr(provider.ptr));
    try std.testing.expectEqual(@intFromPtr(holder_provider.vtable), @intFromPtr(provider.vtable));
    switch (provider_ctx.holder) {
        .compatible => |*compatible_provider| {
            try std.testing.expectEqual(@intFromPtr(compatible_provider), @intFromPtr(provider.ptr));
        },
        else => unreachable,
    }
}

test "shouldPrintTurnResponse prints fallback when streaming emits no text" {
    try std.testing.expect(shouldPrintTurnResponse(true, false));
    try std.testing.expect(shouldPrintTurnResponse(false, false));
}

test "piped agent stdout appends the reply instead of overwriting offset zero" {
    // Regression: the streamed reply and the trailing newline reach stdout
    // through two writers -- cliStreamSinkCallback's direct File.writeAll and
    // run()'s buffered streaming writer. Both must append; a positional writer
    // pwrites at offset 0, which on macOS lands in the pipe and turned a
    // streamed "pong" into "\nong".
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    var fds: [2]std.posix.fd_t = undefined;
    switch (std.c.errno(std.c.pipe(&fds))) {
        .SUCCESS => {},
        else => return error.PipeFailed,
    }
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);
    const out = std_compat.fs.File{
        .handle = fds[1],
        .flags = .{ .nonblocking = false },
    };

    var out_buf: [64]u8 = undefined;
    var bw = replyWriter(out, &out_buf);
    try out.writeAll("pong");
    try bw.interface.writeAll("\n");
    try bw.interface.flush();

    var got: [8]u8 = undefined;
    const n = try std.posix.read(fds[0], &got);
    try std.testing.expectEqualStrings("pong\n", got[0..n]);
}

test "redirected agent stdout appends the reply instead of overwriting offset zero" {
    // Same two-writer sequence with stdout redirected to a regular file, where
    // Linux also honours a positional writer's offset 0: the trailing newline
    // must land after the streamed reply, not on top of its first byte.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const out = try std_compat.fs.Dir.wrap(tmp.dir).createFile("stdout.txt", .{ .read = true });
    defer out.close();

    var out_buf: [64]u8 = undefined;
    var bw = replyWriter(out, &out_buf);
    try out.writeAll("pong");
    try bw.interface.writeAll("\n");
    try bw.interface.flush();

    try out.seekTo(0);
    var got: [8]u8 = undefined;
    const n = try out.read(&got);
    try std.testing.expectEqualStrings("pong\n", got[0..n]);
}

test "shouldPrintTurnResponse suppresses duplicate output after streamed text" {
    try std.testing.expect(!shouldPrintTurnResponse(true, true));
}

test "persistCliTurn redacts PII before session persistence" {
    const allocator = std.testing.allocator;
    var mem = try memory_mod.SqliteMemory.init(allocator, ":memory:");
    defer mem.deinit();

    var redactor = redaction.Redactor.init(allocator, .{ .record_originals = true });
    defer redactor.deinit();

    var noop = observability.NoopObserver{};
    var agent = Agent{
        .allocator = allocator,
        .provider = undefined,
        .tools = &.{},
        .tool_specs = try allocator.alloc(providers.ToolSpec, 0),
        .mem = null,
        .session_store = mem.sessionStore(),
        .memory_session_id = "cli-redaction-session",
        .observer = noop.observer(),
        .model_name = "test-model",
        .temperature = 0.7,
        .workspace_dir = "/tmp",
        .max_tool_iterations = 2,
        .max_history_messages = 20,
        .auto_save = false,
        .history = .empty,
        .redactor = &redactor,
    };
    defer {
        agent.redactor = null;
        agent.deinit();
    }

    persistCliTurn(&agent, "contact alice@example.com", "sent to alice@example.com");

    const detailed = try mem.sessionStore().loadMessagesDetailed(allocator, "cli-redaction-session", 10, 0);
    defer memory_mod.freeDetailedMessages(allocator, detailed);
    try std.testing.expectEqual(@as(usize, 2), detailed.len);
    try std.testing.expect(std.mem.indexOf(u8, detailed[0].content, "alice@example.com") == null);
    try std.testing.expect(std.mem.indexOf(u8, detailed[1].content, "alice@example.com") == null);
    try std.testing.expect(std.mem.indexOf(u8, detailed[0].content, "[EMAIL_1]") != null);
    try std.testing.expect(std.mem.indexOf(u8, detailed[1].content, "[EMAIL_1]") != null);
}

test "parseAgentArgs keeps the last override value" {
    const args = [_][]const u8{
        "--provider",
        "openrouter",
        "--provider",
        "anthropic",
        "--model",
        "first",
        "--model",
        "second",
        "--temperature",
        "0.1",
        "--temperature",
        "0.7",
    };
    const parsed = switch (parseAgentArgs(&args)) {
        .ok => |value| value,
        else => unreachable,
    };
    try std.testing.expectEqualStrings("anthropic", parsed.provider_override.?);
    try std.testing.expectEqualStrings("second", parsed.model_override.?);
    try std.testing.expectApproxEqAbs(@as(f64, 0.7), parsed.temperature_override.?, 0.000001);
}

test "parseAgentArgs returns error for missing option value" {
    const args = [_][]const u8{"--provider"};
    switch (parseAgentArgs(&args)) {
        .missing_value => |opt| try std.testing.expectEqualStrings("--provider", opt),
        else => unreachable,
    }
}

test "parseAgentArgs returns error for invalid temperature value" {
    const args = [_][]const u8{
        "--temperature",
        "hot",
    };
    switch (parseAgentArgs(&args)) {
        .invalid_temperature => |value| try std.testing.expectEqualStrings("hot", value),
        else => unreachable,
    }
}

test "parseAgentArgs parses --agent" {
    const args = [_][]const u8{ "--agent", "researcher", "-m", "hello" };
    const parsed = switch (parseAgentArgs(&args)) {
        .ok => |value| value,
        else => unreachable,
    };
    try std.testing.expectEqualStrings("researcher", parsed.agent_name.?);
    try std.testing.expectEqualStrings("hello", parsed.message_arg.?);
}

test "parseAgentArgs returns missing value for --agent" {
    const args = [_][]const u8{"--agent"};
    switch (parseAgentArgs(&args)) {
        .missing_value => |value| try std.testing.expectEqualStrings("--agent", value),
        else => unreachable,
    }
}

test "parseAgentArgs parses --workspace" {
    const args = [_][]const u8{ "--workspace", "/custom/ws", "-m", "hi" };
    const parsed = switch (parseAgentArgs(&args)) {
        .ok => |value| value,
        else => unreachable,
    };
    try std.testing.expectEqualStrings("/custom/ws", parsed.workspace_override.?);
    try std.testing.expectEqualStrings("hi", parsed.message_arg.?);
}

test "parseAgentArgs returns missing value for --workspace" {
    const args = [_][]const u8{"--workspace"};
    switch (parseAgentArgs(&args)) {
        .missing_value => |value| try std.testing.expectEqualStrings("--workspace", value),
        else => unreachable,
    }
}

test "parseAgentArgs parses --skill" {
    const args = [_][]const u8{ "--skill", "news-digest", "-m", "go" };
    const parsed = switch (parseAgentArgs(&args)) {
        .ok => |value| value,
        else => unreachable,
    };
    try std.testing.expectEqualStrings("news-digest", parsed.skill_name.?);
    try std.testing.expectEqualStrings("go", parsed.message_arg.?);
}

test "parseAgentArgs requires skill and session for skill state" {
    const args = [_][]const u8{ "--skill", "inventory", "--skill-state", "--session", "job-42", "-m", "start" };
    const parsed = switch (parseAgentArgs(&args)) {
        .ok => |value| value,
        else => return error.UnexpectedParseResult,
    };
    try std.testing.expect(parsed.skill_state);
    try std.testing.expect(agentArgConflict(parsed) == null);
    try std.testing.expect(agentArgConflict(.{ .skill_state = true }) != null);
    try std.testing.expect(agentArgConflict(.{ .skill_state = true, .skill_name = "inventory", .session_id = "job-42", .isolated = true }) != null);
}

test "parseAgentArgs returns missing value for --skill" {
    const args = [_][]const u8{"--skill"};
    switch (parseAgentArgs(&args)) {
        .missing_value => |value| try std.testing.expectEqualStrings("--skill", value),
        else => unreachable,
    }
}

test "shouldPrintOpenAiCodexHint true when codex auth exists and provider differs" {
    try std.testing.expect(shouldPrintOpenAiCodexHint("openai", true));
}

test "shouldPrintOpenAiCodexHint false when provider is openai-codex" {
    try std.testing.expect(!shouldPrintOpenAiCodexHint("openai-codex", true));
}

test "shouldPrintOpenAiCodexHint false when codex auth is missing" {
    try std.testing.expect(!shouldPrintOpenAiCodexHint("openai", false));
}

test "providerFailureLooksQuotaConstrained detects rate and quota detail" {
    try std.testing.expect(providerFailureLooksQuotaConstrained("compatible: status=429 message=Rate limit exceeded"));
    try std.testing.expect(providerFailureLooksQuotaConstrained("groq: out of credits"));
    try std.testing.expect(providerFailureLooksQuotaConstrained("openai: billing hard limit reached"));
    try std.testing.expect(!providerFailureLooksQuotaConstrained("compatible: status=401 message=Unauthorized"));
}

test "shouldPrintSeparateUsage only for streaming text already emitted" {
    // Regression: non-streaming CLI responses already include composeFinalReply
    // usage details, so a second CLI usage line would duplicate the same turn.
    try std.testing.expect(!shouldPrintSeparateUsage(false, false));
    try std.testing.expect(!shouldPrintSeparateUsage(true, false));
    try std.testing.expect(shouldPrintSeparateUsage(true, true));
}

test "writeRateLimitHint mentions reliability knobs and logs" {
    var aw: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer aw.deinit();
    try writeRateLimitHint(&aw.writer, "kimi");
    const rendered = aw.written();
    try std.testing.expect(std.mem.indexOf(u8, rendered, "reliability.provider_backoff_ms") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "~/.nullclaw/logs/daemon.stdout.log") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "kimi appears rate-limited or quota-constrained") != null);
}

test "formatCliExecutionContextMessage prepends cron subprocess context" {
    var exec_ctx = CliExecutionContext{
        .source = try std.testing.allocator.dupe(u8, "cron_scheduler_agent"),
        .trace_id = try std.testing.allocator.dupe(u8, "job-123:7"),
        .sensorium_state = try std.testing.allocator.dupe(u8, "session_only_not_attached"),
    };
    defer exec_ctx.deinit(std.testing.allocator);
    const rendered = try formatCliExecutionContextMessage(std.testing.allocator, "analyze this", exec_ctx);
    defer std.testing.allocator.free(rendered);

    try std.testing.expect(std.mem.startsWith(u8, rendered, "[Execution context]\n"));
    try std.testing.expect(std.mem.indexOf(u8, rendered, "- source: cron_scheduler_agent\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "- trace_id: job-123:7\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "session-only sensorium is not attached in this subprocess") != null);
    try std.testing.expect(std.mem.endsWith(u8, rendered, "analyze this"));
}

test "formatCliExecutionContextMessage returns original message when no context is present" {
    const rendered = try formatCliExecutionContextMessage(std.testing.allocator, "hello", .{});
    defer std.testing.allocator.free(rendered);
    try std.testing.expectEqualStrings("hello", rendered);
}

test "envValueIsTruthy parses disabled values" {
    try std.testing.expect(envValueIsTruthy("1"));
    try std.testing.expect(envValueIsTruthy("true"));
    try std.testing.expect(!envValueIsTruthy(""));
    try std.testing.expect(!envValueIsTruthy("0"));
    try std.testing.expect(!envValueIsTruthy("false"));
    try std.testing.expect(!envValueIsTruthy("off"));
    try std.testing.expect(!envValueIsTruthy("no"));
}

test "isAgenticCliProvider matches the five cli providers" {
    try std.testing.expect(isAgenticCliProvider("claude-cli"));
    try std.testing.expect(isAgenticCliProvider("codex-cli"));
    try std.testing.expect(isAgenticCliProvider("gemini-cli"));
    try std.testing.expect(isAgenticCliProvider("grok-cli"));
    try std.testing.expect(isAgenticCliProvider("muse-cli"));
    try std.testing.expect(!isAgenticCliProvider("minimax"));
    try std.testing.expect(!isAgenticCliProvider("openrouter"));
    try std.testing.expect(!isAgenticCliProvider("anthropic-custom:https://example.com"));
    try std.testing.expect(!isAgenticCliProvider("custom:https://example.com"));
}

test "filterNoToolsProviderChain refuses an agentic primary" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.NoToolsAgenticProvider, filterNoToolsProviderChain(arena.allocator(), "codex-cli", &.{}, &.{}, &.{}));
}

test "filterNoToolsProviderChain drops agentic entries and keeps the rest" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const fbs = [_][]const u8{ "grok-cli", "openrouter" };
    const routes = [_]config_types.ModelRouteConfig{
        .{ .hint = "fast", .provider = "codex-cli", .model = "a" },
        .{ .hint = "x", .provider = "openrouter", .model = "b" },
    };
    const refs = [_][]const u8{ "gemini-cli/g", "openrouter/o" };
    const mfs = [_]config_types.ModelFallbackEntry{.{ .model = "m", .fallbacks = &refs }};
    const out = try filterNoToolsProviderChain(arena.allocator(), "openrouter", &fbs, &routes, &mfs);
    try std.testing.expectEqual(@as(usize, 1), out.fallback_providers.len);
    try std.testing.expectEqualStrings("openrouter", out.fallback_providers[0]);
    try std.testing.expectEqual(@as(usize, 1), out.model_routes.len);
    try std.testing.expectEqualStrings("x", out.model_routes[0].hint);
    try std.testing.expectEqual(@as(usize, 1), out.model_fallbacks.len);
    try std.testing.expectEqualStrings("m", out.model_fallbacks[0].model);
    try std.testing.expectEqual(@as(usize, 1), out.model_fallbacks[0].fallbacks.len);
    try std.testing.expectEqualStrings("openrouter/o", out.model_fallbacks[0].fallbacks[0]);
    try std.testing.expectEqual(@as(usize, 3), out.dropped.len);
    try std.testing.expectEqualStrings("grok-cli", out.dropped[0]);
    try std.testing.expectEqualStrings("codex-cli", out.dropped[1]);
    try std.testing.expectEqualStrings("gemini-cli/g", out.dropped[2]);
}

test "filterNoToolsProviderChain is a no-op without agentic entries" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const fbs = [_][]const u8{"openrouter"};
    const routes = [_]config_types.ModelRouteConfig{.{ .hint = "x", .provider = "openrouter", .model = "b" }};
    const refs = [_][]const u8{"openrouter/o"};
    const mfs = [_]config_types.ModelFallbackEntry{.{ .model = "m", .fallbacks = &refs }};
    const out = try filterNoToolsProviderChain(arena.allocator(), "minimax", &fbs, &routes, &mfs);
    try std.testing.expectEqual(@as(usize, 0), out.dropped.len);
    try std.testing.expectEqual(@as(usize, 1), out.fallback_providers.len);
    try std.testing.expectEqualStrings("openrouter", out.fallback_providers[0]);
    try std.testing.expectEqualStrings("x", out.model_routes[0].hint);
    try std.testing.expectEqualStrings("openrouter", out.model_routes[0].provider);
    try std.testing.expectEqualStrings("openrouter/o", out.model_fallbacks[0].fallbacks[0]);
}

fn testReliability() config_types.ReliabilityConfig {
    const S = struct {
        const fbs = [_][]const u8{"openrouter"};
        const keys = [_][]const u8{"rk_second"};
        const refs = [_][]const u8{"openrouter/nvidia/nemotron-3.5-super-vl:free"};
        const mfs = [_]config_types.ModelFallbackEntry{.{ .model = "MiniMax-M3", .fallbacks = &refs }};
    };
    return .{ .provider_retries = 3, .fallback_providers = &S.fbs, .api_keys = &S.keys, .model_fallbacks = &S.mfs };
}

fn expectFallbacksCleared(rel: config_types.ReliabilityConfig) !void {
    try std.testing.expectEqual(@as(usize, 0), rel.fallback_providers.len);
    try std.testing.expectEqual(@as(usize, 0), rel.model_fallbacks.len);
    // Same-provider retries and key rotation stay.
    try std.testing.expectEqual(@as(u32, 3), rel.provider_retries);
    try std.testing.expectEqual(@as(usize, 1), rel.api_keys.len);
    try std.testing.expectEqualStrings("rk_second", rel.api_keys[0]);
}

fn expectFallbacksKept(rel: config_types.ReliabilityConfig) !void {
    try std.testing.expectEqual(@as(usize, 1), rel.fallback_providers.len);
    try std.testing.expectEqualStrings("openrouter", rel.fallback_providers[0]);
    try std.testing.expectEqual(@as(usize, 1), rel.model_fallbacks.len);
    try std.testing.expectEqualStrings("MiniMax-M3", rel.model_fallbacks[0].model);
    try std.testing.expectEqual(@as(usize, 1), rel.model_fallbacks[0].fallbacks.len);
}

test "applyFallbackPolicy clears fallbacks for an explicit --model" {
    var rel = testReliability();
    try std.testing.expectEqual(FallbackDisableReason.explicit_model, applyFallbackPolicy(.{ .model_override = "MiniMax-M3" }, &rel).?);
    try expectFallbacksCleared(rel);
}

test "applyFallbackPolicy clears fallbacks for an explicit --provider" {
    var rel = testReliability();
    try std.testing.expectEqual(FallbackDisableReason.explicit_model, applyFallbackPolicy(.{ .provider_override = "anthropic-custom:https://api.minimax.io/anthropic" }, &rel).?);
    try expectFallbacksCleared(rel);
}

test "applyFallbackPolicy clears fallbacks for --provider with --model" {
    var rel = testReliability();
    try std.testing.expectEqual(FallbackDisableReason.explicit_model, applyFallbackPolicy(.{
        .provider_override = "anthropic-custom:https://api.minimax.io/anthropic",
        .model_override = "MiniMax-M3",
    }, &rel).?);
    try expectFallbacksCleared(rel);
}

test "applyFallbackPolicy clears fallbacks for --agent with an explicit --model" {
    var rel = testReliability();
    try std.testing.expectEqual(FallbackDisableReason.explicit_model, applyFallbackPolicy(.{ .agent_name = "writer", .model_override = "GLM-5.3" }, &rel).?);
    try expectFallbacksCleared(rel);
}

test "applyFallbackPolicy keeps fallbacks for a named profile's own model" {
    var rel = testReliability();
    try std.testing.expect(applyFallbackPolicy(.{ .agent_name = "telegram" }, &rel) == null);
    try expectFallbacksKept(rel);
}

test "applyFallbackPolicy keeps fallbacks without flags" {
    var rel = testReliability();
    try std.testing.expect(applyFallbackPolicy(.{ .message_arg = "hi" }, &rel) == null);
    try expectFallbacksKept(rel);
}

test "applyFallbackPolicy reports nothing when no fallback is configured" {
    var rel: config_types.ReliabilityConfig = .{};
    try std.testing.expect(applyFallbackPolicy(.{ .model_override = "MiniMax-M3" }, &rel) == null);
    // A model_fallbacks entry with no fallback refs is not a fallback either.
    const empty_entries = [_]config_types.ModelFallbackEntry{.{ .model = "MiniMax-M3", .fallbacks = &.{} }};
    rel.model_fallbacks = &empty_entries;
    try std.testing.expect(applyFallbackPolicy(.{ .model_override = "MiniMax-M3" }, &rel) == null);
}

test "no-tools chain filter then explicit --model clears what the filter kept" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rel = testReliability();
    const fbs = [_][]const u8{ "codex-cli", "openrouter" };
    rel.fallback_providers = &fbs;
    const chain = try filterNoToolsProviderChain(arena.allocator(), "anthropic-custom:https://api.minimax.io/anthropic", rel.fallback_providers, &.{}, rel.model_fallbacks);
    rel.fallback_providers = chain.fallback_providers;
    rel.model_fallbacks = chain.model_fallbacks;
    try std.testing.expectEqual(@as(usize, 1), rel.fallback_providers.len);
    const parsed: ParsedAgentArgs = .{ .message_arg = "hi", .no_tools = true, .model_override = "MiniMax-M3" };
    try std.testing.expectEqual(FallbackDisableReason.explicit_model, applyFallbackPolicy(parsed, &rel).?);
    try expectFallbacksCleared(rel);
}

test "parseAgentArgs parses --no-fallback" {
    const args = [_][]const u8{ "-m", "hi", "--no-fallback" };
    try std.testing.expect(parseAgentArgs(&args).ok.no_fallback);
    const plain = [_][]const u8{ "-m", "hi" };
    try std.testing.expect(!parseAgentArgs(&plain).ok.no_fallback);
}

test "applyFallbackPolicy clears fallbacks for --no-fallback alone" {
    var rel = testReliability();
    try std.testing.expectEqual(FallbackDisableReason.no_fallback_flag, applyFallbackPolicy(.{ .message_arg = "hi", .no_fallback = true }, &rel).?);
    try expectFallbacksCleared(rel);
}

test "applyFallbackPolicy clears a named profile's fallbacks for --no-fallback" {
    var rel = testReliability();
    try std.testing.expectEqual(FallbackDisableReason.no_fallback_flag, applyFallbackPolicy(.{ .agent_name = "telegram", .no_fallback = true }, &rel).?);
    try expectFallbacksCleared(rel);
}

test "applyFallbackPolicy names --no-fallback when an explicit --model is also given" {
    var rel = testReliability();
    try std.testing.expectEqual(FallbackDisableReason.no_fallback_flag, applyFallbackPolicy(.{ .model_override = "MiniMax-M3", .no_fallback = true }, &rel).?);
    try expectFallbacksCleared(rel);
}

test "applyFallbackPolicy reports nothing for --no-fallback without fallbacks" {
    var rel: config_types.ReliabilityConfig = .{};
    try std.testing.expect(applyFallbackPolicy(.{ .no_fallback = true }, &rel) == null);
}

test "no-tools chain filter then --no-fallback clears what the filter kept" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rel = testReliability();
    const chain = try filterNoToolsProviderChain(arena.allocator(), "minimax", rel.fallback_providers, &.{}, rel.model_fallbacks);
    rel.fallback_providers = chain.fallback_providers;
    rel.model_fallbacks = chain.model_fallbacks;
    try std.testing.expectEqual(@as(usize, 1), rel.fallback_providers.len);
    const parsed: ParsedAgentArgs = .{ .message_arg = "hi", .no_tools = true, .no_fallback = true };
    try std.testing.expectEqual(FallbackDisableReason.no_fallback_flag, applyFallbackPolicy(parsed, &rel).?);
    try expectFallbacksCleared(rel);
}

test "writeFallbacksDisabledLine names --no-fallback" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeFallbacksDisabledLine(&w, .no_fallback_flag);
    try std.testing.expectEqualStrings("nullclaw: fallbacks disabled (--no-fallback)\n", w.buffered());
}

test "applyFallbackPolicy counts a model_fallbacks entry alone as a fallback" {
    var rel = testReliability();
    rel.fallback_providers = &.{};
    try std.testing.expectEqual(FallbackDisableReason.explicit_model, applyFallbackPolicy(.{ .model_override = "MiniMax-M3" }, &rel).?);
    try std.testing.expectEqual(@as(usize, 0), rel.model_fallbacks.len);
}

test "parseAgentArgs takes --no-fallback after -m as the message" {
    const args = [_][]const u8{ "-m", "--no-fallback" };
    const parsed = parseAgentArgs(&args).ok;
    try std.testing.expectEqualStrings("--no-fallback", parsed.message_arg.?);
    try std.testing.expect(!parsed.no_fallback);
}

test "cliPinsModel pins for --provider, --model and --no-fallback only" {
    try std.testing.expect(cliPinsModel(.{ .provider_override = "minimax" }));
    try std.testing.expect(cliPinsModel(.{ .model_override = "MiniMax-M3" }));
    try std.testing.expect(cliPinsModel(.{ .no_fallback = true }));
    try std.testing.expect(!cliPinsModel(.{ .message_arg = "hi" }));
    try std.testing.expect(!cliPinsModel(.{ .agent_name = "telegram" }));
}

test "fallbackNotice is silent for a named profile, whose provider has no fallbacks" {
    try std.testing.expect(fallbackNotice(.no_fallback_flag, true) == null);
    try std.testing.expect(fallbackNotice(.explicit_model, true) == null);
    try std.testing.expectEqual(FallbackDisableReason.no_fallback_flag, fallbackNotice(.no_fallback_flag, false).?);
    try std.testing.expect(fallbackNotice(null, false) == null);
}

test "applyRunChainPolicy clears all-agentic fallbacks before --no-tools filters them" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const fbs = [_][]const u8{"codex-cli"};
    const refs = [_][]const u8{"grok-cli/grok-3"};
    const mfs = [_]config_types.ModelFallbackEntry{.{ .model = "MiniMax-M3", .fallbacks = &refs }};
    var rel: config_types.ReliabilityConfig = .{ .fallback_providers = &fbs, .model_fallbacks = &mfs };
    const routes = [_]config_types.ModelRouteConfig{.{ .hint = "fast", .provider = "codex-cli", .model = "a" }};
    var model_routes: []const config_types.ModelRouteConfig = &routes;
    const out = try applyRunChainPolicy(arena.allocator(), .{ .message_arg = "hi", .no_tools = true, .no_fallback = true }, "minimax", &rel, &model_routes);
    try std.testing.expectEqual(FallbackDisableReason.no_fallback_flag, out.fallback_reason.?);
    // Only the route is dropped by --no-tools; the cleared fallbacks are not reported.
    try std.testing.expectEqual(@as(usize, 1), out.dropped.len);
    try std.testing.expectEqualStrings("codex-cli", out.dropped[0]);
    try std.testing.expectEqual(@as(usize, 0), model_routes.len);
    try std.testing.expectEqual(@as(usize, 0), rel.fallback_providers.len);
    try std.testing.expectEqual(@as(usize, 0), rel.model_fallbacks.len);
}

test "applyRunChainPolicy keeps non-agentic fallbacks for --no-tools alone" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var rel = testReliability();
    var model_routes: []const config_types.ModelRouteConfig = &.{};
    const out = try applyRunChainPolicy(arena.allocator(), .{ .message_arg = "hi", .no_tools = true }, "minimax", &rel, &model_routes);
    try std.testing.expect(out.fallback_reason == null);
    try std.testing.expectEqual(@as(usize, 0), out.dropped.len);
    try expectFallbacksKept(rel);
}

test "a cleared config builds a provider with no fallback holders" {
    const providers_cfg = [_]config_types.ProviderEntry{
        .{ .name = "openrouter", .api_key = "primary-key" },
    };
    var cfg = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = std.testing.allocator,
        .default_provider = "openrouter",
        .default_model = "MiniMax-M3",
        .providers = &providers_cfg,
    };
    cfg.reliability = testReliability();
    cfg.reliability.api_keys = &.{ "primary-key", "key-b" };
    try std.testing.expectEqual(FallbackDisableReason.no_fallback_flag, applyFallbackPolicy(.{ .no_fallback = true }, &cfg.reliability).?);

    var bundle = try providers.runtime_bundle.RuntimeProviderBundle.init(std.testing.allocator, &cfg);
    defer bundle.deinit();
    try std.testing.expect(bundle.model_fallbacks == null);
    // Key rotation stays: the one extra entry is the second key, no fallback provider.
    try std.testing.expect(bundle.reliable_entries != null);
    try std.testing.expectEqual(@as(usize, 1), bundle.reliable_entries.?.len);
    try std.testing.expectEqualStrings("key-b", bundle.extra_keys.?[0].?);
    try std.testing.expectEqual(@as(usize, 1), bundle.extra_holders_initialized);
}

fn expectUsageError(cfg_in: Config, args: []const [:0]const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var cfg = cfg_in;
    cfg.allocator = arena.allocator();
    try std.testing.expectError(error.AgentUsageError, runWithConfig(std.testing.allocator, &cfg, args, 0));
}

fn usageTestConfig() Config {
    return .{
        .workspace_dir = "/tmp/nullclaw-usage-test",
        .config_path = "/tmp/nullclaw-usage-test/config.json",
        .allocator = std.testing.allocator,
        .default_provider = "openrouter",
        .default_model = "test-model",
    };
}

test "agent run: a missing flag value is a usage error" {
    try expectUsageError(usageTestConfig(), &.{ "-m", "hi", "--model" });
}

test "agent run: a bad --temperature is a usage error" {
    try expectUsageError(usageTestConfig(), &.{ "-m", "hi", "--temperature", "hot" });
}

test "agent run: --isolated with --session is a usage error" {
    try expectUsageError(usageTestConfig(), &.{ "-m", "hi", "--isolated", "-s", "s1" });
}

test "agent run: an unknown --agent profile is a usage error" {
    try expectUsageError(usageTestConfig(), &.{ "-m", "hi", "--agent", "nope" });
}

test "agent run: a config that fails validation is a usage error" {
    try expectUsageError(usageTestConfig(), &.{ "-m", "hi", "--provider", "custom:not-a-url", "--model", "x" });
}

test "writeFallbacksDisabledLine names the reason" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeFallbacksDisabledLine(&w, .explicit_model);
    try std.testing.expectEqualStrings("nullclaw: fallbacks disabled (explicit --provider/--model)\n", w.buffered());
}

test "parseAgentArgs parses --reasoning-effort case-insensitively" {
    const values = [_][]const u8{ "none", "minimal", "low", "medium", "high", "xhigh", "LOW", "XHigh" };
    for (values) |value| {
        const args = [_][]const u8{ "-m", "hi", "--reasoning-effort", value };
        const parsed = parseAgentArgs(&args).ok;
        try std.testing.expectEqualStrings(value, parsed.reasoning_effort.?);
    }
}

test "parseAgentArgs rejects a bad --reasoning-effort" {
    const bad_values = [_][]const u8{ "", "extreme", "lo", "low ", "1024" };
    for (bad_values) |value| {
        const args = [_][]const u8{ "--reasoning-effort", value };
        switch (parseAgentArgs(&args)) {
            .invalid_reasoning_effort => |got| try std.testing.expectEqualStrings(value, got),
            else => return error.TestUnexpectedResult,
        }
    }
    const missing = [_][]const u8{"--reasoning-effort"};
    switch (parseAgentArgs(&missing)) {
        .missing_value => |opt| try std.testing.expectEqualStrings("--reasoning-effort", opt),
        else => return error.TestUnexpectedResult,
    }
}

test "parseAgentArgs keeps --reasoning-effort inside the message value" {
    const args = [_][]const u8{ "-m", "--reasoning-effort" };
    const parsed = parseAgentArgs(&args).ok;
    try std.testing.expectEqualStrings("--reasoning-effort", parsed.message_arg.?);
    try std.testing.expect(parsed.reasoning_effort == null);
}
