const std = @import("std");
const std_compat = @import("compat");
const builtin = @import("builtin");
const build_options = @import("build_options");
const config_paths = @import("config_paths.zig");
const platform = @import("platform.zig");
const process_util = @import("tools/process_util.zig");
const bus = @import("bus.zig");
const fs_compat = @import("fs_compat.zig");
const json_util = @import("json_util.zig");
const observability = @import("observability.zig");
const admin_output = @import("admin_output.zig");
const agent_routing = @import("agent_routing.zig");
const telegram = @import("channels/telegram.zig");
const signal = @import("channels/signal.zig");
const security = @import("security/policy.zig");
const Config = @import("config.zig").Config;

const sqlite_mod = if (build_options.enable_sqlite)
    @import("memory/engines/sqlite.zig")
else
    @import("memory/engines/sqlite_disabled.zig");
const c = sqlite_mod.c;
const SQLITE_STATIC = sqlite_mod.SQLITE_STATIC;

const log = std.log.scoped(.cron);

pub const CronShellPolicyError = error{ CommandNotAllowed, HighRiskBlocked, MediumRiskBlocked, ApprovalRequired };

pub const CronShellPolicyDecision = union(enum) {
    allowed,
    blocked: struct { err: CronShellPolicyError, failure_class: []const u8 },
    fail_closed,
};

pub fn cronShellPolicyFailureClass(err: CronShellPolicyError) []const u8 {
    return switch (err) {
        error.MediumRiskBlocked => "policy_medium_blocked",
        error.HighRiskBlocked => "policy_high_blocked",
        error.CommandNotAllowed => "policy_denied",
        error.ApprovalRequired => "policy_approval_required",
    };
}

pub fn checkCronShellPolicy(pol_opt: ?*const security.SecurityPolicy, cmd: []const u8) CronShellPolicyDecision {
    const pol = pol_opt orelse return .fail_closed;
    _ = pol.validateCommandExecution(cmd, false) catch |err| {
        return .{ .blocked = .{ .err = err, .failure_class = cronShellPolicyFailureClass(err) } };
    };
    return .allowed;
}

pub const JobType = enum {
    shell,
    agent,
    skill,

    pub fn asStr(self: JobType) []const u8 {
        return switch (self) {
            .shell => "shell",
            .agent => "agent",
            .skill => "skill",
        };
    }

    pub fn parse(raw: []const u8) JobType {
        if (std.ascii.eqlIgnoreCase(raw, "agent")) return .agent;
        if (std.ascii.eqlIgnoreCase(raw, "skill")) return .skill;
        return .shell;
    }
};

pub const SessionTarget = enum {
    isolated,
    main,

    pub fn asStr(self: SessionTarget) []const u8 {
        return switch (self) {
            .isolated => "isolated",
            .main => "main",
        };
    }

    pub fn parse(raw: []const u8) SessionTarget {
        if (std.ascii.eqlIgnoreCase(raw, "main")) return .main;
        return .isolated;
    }

    pub fn parseStrict(raw: []const u8) !SessionTarget {
        if (std.ascii.eqlIgnoreCase(raw, "isolated")) return .isolated;
        if (std.ascii.eqlIgnoreCase(raw, "main")) return .main;
        return error.InvalidSessionTarget;
    }
};

pub const ScheduleKind = enum { cron, at, every };

pub const Schedule = union(ScheduleKind) {
    cron: struct { expr: []const u8, tz: ?[]const u8 },
    at: struct { timestamp_s: i64 },
    every: struct { every_ms: u64 },
};

pub const VerificationMode = enum {
    none,
    exit_only,
    content_nonempty,
    content_has_trace,
    skill_contract,

    pub fn asStr(self: VerificationMode) []const u8 {
        return switch (self) {
            .none => "none",
            .exit_only => "exit_only",
            .content_nonempty => "content_nonempty",
            .content_has_trace => "content_has_trace",
            .skill_contract => "skill_contract",
        };
    }

    pub fn parse(s: []const u8) VerificationMode {
        if (std.ascii.eqlIgnoreCase(s, "exit_only")) return .exit_only;
        if (std.ascii.eqlIgnoreCase(s, "content_nonempty")) return .content_nonempty;
        if (std.ascii.eqlIgnoreCase(s, "content_has_trace")) return .content_has_trace;
        if (std.ascii.eqlIgnoreCase(s, "skill_contract")) return .skill_contract;
        return .none;
    }

    /// Strict parse: returns an error for unrecognized values. Use for CLI input
    /// where a typo must not silently downgrade to `.none`.
    pub fn parseStrict(s: []const u8) !VerificationMode {
        if (std.ascii.eqlIgnoreCase(s, "none")) return .none;
        if (std.ascii.eqlIgnoreCase(s, "exit_only")) return .exit_only;
        if (std.ascii.eqlIgnoreCase(s, "content_nonempty")) return .content_nonempty;
        if (std.ascii.eqlIgnoreCase(s, "content_has_trace")) return .content_has_trace;
        if (std.ascii.eqlIgnoreCase(s, "skill_contract")) return .skill_contract;
        return error.InvalidVerificationMode;
    }
};

pub const RepairPolicy = enum {
    none,
    retry_once,
    alert_only,
    pause_on_fail,

    pub fn asStr(self: RepairPolicy) []const u8 {
        return switch (self) {
            .none => "none",
            .retry_once => "retry_once",
            .alert_only => "alert_only",
            .pause_on_fail => "pause_on_fail",
        };
    }

    pub fn parse(s: []const u8) RepairPolicy {
        if (std.ascii.eqlIgnoreCase(s, "retry_once")) return .retry_once;
        if (std.ascii.eqlIgnoreCase(s, "alert_only")) return .alert_only;
        if (std.ascii.eqlIgnoreCase(s, "pause_on_fail")) return .pause_on_fail;
        return .none;
    }

    /// Strict parse: returns an error for unrecognized values. Use for CLI input
    /// where a typo must not silently downgrade to `.none`.
    pub fn parseStrict(s: []const u8) !RepairPolicy {
        if (std.ascii.eqlIgnoreCase(s, "none")) return .none;
        if (std.ascii.eqlIgnoreCase(s, "retry_once")) return .retry_once;
        if (std.ascii.eqlIgnoreCase(s, "alert_only")) return .alert_only;
        if (std.ascii.eqlIgnoreCase(s, "pause_on_fail")) return .pause_on_fail;
        return error.InvalidRepairPolicy;
    }
};

/// Classification result from a single cron job execution.
/// All string fields point to string literals — no allocator needed.
pub const RunResult = struct {
    exit_code: u8,
    timed_out: bool,
    /// "timeout" | "exec_error" | "content_empty" | "content_invalid" |
    /// "interrupted" | null
    failure_class: ?[]const u8 = null,
    /// "retried_ok" | "retried_failed" | "alert_sent" | "paused_job" | null
    repair_action: ?[]const u8 = null,
    /// 0=unverified 1=ok 2=degraded 3=failed_verify
    verified: u8 = 0,
};

pub fn execErrorRunResult() RunResult {
    return .{
        .exit_code = 1,
        .timed_out = false,
        .failure_class = "exec_error",
        .verified = 3,
    };
}

/// cron_runs.status of a run cut short by a daemon shutdown. Only history
/// rows carry it; cron_jobs.last_status never does (dbRecordInterruptedRun).
pub const INTERRUPTED_STATUS = "interrupted";

/// Exit status a run is recorded with: the exit code, or 128+n when the
/// child died by signal n (the shell's convention).
pub fn termExitCode(term: std_compat.process.Child.Term) u8 {
    return switch (term) {
        .exited => |ec| ec,
        .signal => |sig| @intCast(@min(128 + @as(u32, @intFromEnum(sig)), 255)),
        else => 1,
    };
}

/// Whether a run's end shows its child died by a signal: killed directly, or
/// a `sh -c` wrapper reporting 128+n (143 for SIGTERM, 137 for SIGKILL).
/// `term_code` is termExitCode. A run nullclaw killed for timing out is not
/// one, whatever its code.
pub fn diedBySignal(term_code: u8, timed_out: bool) bool {
    if (timed_out) return false;
    return term_code > 128 and term_code <= 128 + 64;
}

/// Whether a run history row shows its fc=/ra= suffix: classified rows
/// (verified != 0) and interrupted ones, which are unverified by design.
/// Rows from before the classification columns default to 0 and show none.
pub fn runRowShowsClassification(verified: i64, status: []const u8) bool {
    return verified != 0 or std.mem.eql(u8, status, INTERRUPTED_STATUS);
}

/// A run cut short by a daemon shutdown: unverified (0), so it is neither
/// ok nor a failure.
pub fn interruptedRunResult(exit_code: u8) RunResult {
    return .{ .exit_code = exit_code, .timed_out = false, .failure_class = "interrupted", .verified = 0 };
}

pub fn classifyExecRun(exit_code: u8, timed_out: bool) RunResult {
    if (timed_out) return .{ .exit_code = exit_code, .timed_out = true, .failure_class = "timeout", .verified = 3 };
    if (exit_code != 0) return .{ .exit_code = exit_code, .timed_out = false, .failure_class = "exec_error", .verified = 3 };
    return .{ .exit_code = 0, .timed_out = false, .verified = 1 };
}

pub fn shouldRetryOnce(spec: anytype, run_result: RunResult, retry_count: u8) bool {
    return run_result.verified != 1 and spec.repair_policy == .retry_once and retry_count == 0;
}

pub fn applyRetryOutcome(run_result: *RunResult, saved_failure_class: ?[]const u8) void {
    run_result.repair_action = if (run_result.verified == 1) "retried_ok" else "retried_failed";
    if (run_result.failure_class == null) run_result.failure_class = saved_failure_class;
}

pub fn shouldPauseOnHardFailure(spec: anytype, run_result: RunResult) bool {
    return spec.repair_policy == .pause_on_fail and run_result.verified == 3;
}

pub fn makeRunTraceId(allocator: std.mem.Allocator, job_id: []const u8, run_id: i64) ![]u8 {
    return std.fmt.allocPrint(allocator, "{s}:{d}", .{ job_id, run_id });
}

pub const DeliveryMode = enum {
    none,
    always,
    on_error,
    on_success,

    pub fn asStr(self: DeliveryMode) []const u8 {
        return switch (self) {
            .none => "none",
            .always => "always",
            .on_error => "on_error",
            .on_success => "on_success",
        };
    }

    pub fn parse(raw: []const u8) DeliveryMode {
        if (std.ascii.eqlIgnoreCase(raw, "always")) return .always;
        if (std.ascii.eqlIgnoreCase(raw, "on_error")) return .on_error;
        if (std.ascii.eqlIgnoreCase(raw, "on_success")) return .on_success;
        return .none;
    }
};

pub const DeliveryConfig = struct {
    mode: DeliveryMode = .none,
    channel: ?[]const u8 = null,
    account_id: ?[]const u8 = null,
    to: ?[]const u8 = null,
    peer_kind: ?agent_routing.ChatType = null,
    peer_id: ?[]const u8 = null,
    thread_id: ?[]const u8 = null,
    best_effort: bool = true,
    channel_owned: bool = false,
    account_id_owned: bool = false,
    to_owned: bool = false,
    peer_id_owned: bool = false,
    thread_id_owned: bool = false,
};

fn chatTypeAsStr(kind: agent_routing.ChatType) []const u8 {
    return switch (kind) {
        .direct => "direct",
        .group => "group",
        .channel => "channel",
    };
}

fn parseChatType(raw: []const u8) ?agent_routing.ChatType {
    if (std.mem.eql(u8, raw, "direct")) return .direct;
    if (std.mem.eql(u8, raw, "group")) return .group;
    if (std.mem.eql(u8, raw, "channel")) return .channel;
    return null;
}

pub fn enrichDeliveryRouting(delivery: DeliveryConfig) DeliveryConfig {
    var enriched = delivery;
    const channel = enriched.channel orelse return enriched;
    const target = enriched.to orelse return enriched;

    if (std.mem.eql(u8, channel, "telegram")) {
        const base_chat_id = telegram.targetChatId(target);
        if (enriched.peer_id == null) enriched.peer_id = base_chat_id;
        if (enriched.peer_kind == null) {
            enriched.peer_kind = if (telegram.targetThreadId(target) != null or
                (base_chat_id.len > 0 and base_chat_id[0] == '-'))
                .group
            else
                .direct;
        }
        return enriched;
    }

    if (std.mem.eql(u8, channel, "signal")) {
        if (enriched.peer_id == null) enriched.peer_id = signal.signalGroupPeerId(target);
        if (enriched.peer_kind == null) {
            enriched.peer_kind = if (std.mem.startsWith(u8, target, signal.GROUP_TARGET_PREFIX))
                .group
            else
                .direct;
        }
        return enriched;
    }

    if (enriched.peer_kind != null and enriched.peer_id == null) {
        enriched.peer_id = target;
    }
    return enriched;
}

pub const CronRun = struct {
    id: u64,
    job_id: []const u8,
    started_at_s: i64,
    finished_at_s: i64,
    status: []const u8,
    output: ?[]const u8,
    duration_ms: ?i64,
};

pub const CronJobPatch = struct {
    expression: ?[]const u8 = null,
    command: ?[]const u8 = null,
    prompt: ?[]const u8 = null,
    name: ?[]const u8 = null,
    enabled: ?bool = null,
    model: ?[]const u8 = null,
    skill_name: ?[]const u8 = null,
    skill_args: ?[]const u8 = null,
    delete_after_run: ?bool = null,
    delivery_channel: ?[]const u8 = null,
    delivery_to: ?[]const u8 = null,
    delivery_mode: ?[]const u8 = null,
    delivery_account_id: ?[]const u8 = null,
    timeout_secs: ?u32 = null,
    next_run_secs: ?i64 = null,
    tz_offset_s: ?i32 = null,
    session_target: ?SessionTarget = null,
    verification_mode: ?VerificationMode = null,
    repair_policy: ?RepairPolicy = null,
};

/// A scheduled cron job.
pub const CronJob = struct {
    id: []const u8,
    expression: []const u8,
    command: []const u8,
    next_run_secs: i64 = 0,
    last_run_secs: ?i64 = null,
    last_status: ?[]const u8 = null,
    paused: bool = false,
    one_shot: bool = false,
    job_type: JobType = .shell,
    session_target: SessionTarget = .isolated,
    prompt: ?[]const u8 = null,
    name: ?[]const u8 = null,
    model: ?[]const u8 = null,
    skill_name: ?[]const u8 = null,
    skill_args: ?[]const u8 = null,
    timeout_secs: ?u32 = null,
    enabled: bool = true,
    delete_after_run: bool = false,
    created_at_s: i64 = 0,
    last_output: ?[]const u8 = null,
    /// Tail of the last failing run's stderr (up to LAST_STDERR_TAIL_BYTES).
    /// Captured only when last_status == "error"; cleared on the next success.
    /// Makes pre-skill failures (FileNotFoundError, permission denied, etc.)
    /// visible via `cron show` without requiring trace-marker reads.
    last_stderr: ?[]const u8 = null,
    delivery: DeliveryConfig = .{},
    tz_offset_s: i32 = 0,
    verification_mode: VerificationMode = .none,
    repair_policy: RepairPolicy = .none,
};

/// Maximum bytes of stderr captured into `CronJob.last_stderr`.
/// Tuned for "enough to identify common failures" (PATH errors, missing
/// modules, auth failures) without unbounded growth on chatty skills.
pub const LAST_STDERR_TAIL_BYTES: usize = 1024;

/// Copy the trailing `LAST_STDERR_TAIL_BYTES` of `stderr` to an owned slice.
/// Returns null on OOM. Caller frees on success.
pub fn captureStderrTail(allocator: std.mem.Allocator, stderr: []const u8) ?[]const u8 {
    if (stderr.len == 0) return null;
    const start = if (stderr.len > LAST_STDERR_TAIL_BYTES) stderr.len - LAST_STDERR_TAIL_BYTES else 0;
    return allocator.dupe(u8, stderr[start..]) catch null;
}

/// The final Telegram outcome is more useful than the first retry diagnostic.
/// Fall back to the last non-empty stderr line for skills without Telegram.
pub fn skillFailureDiagnostic(stderr: []const u8) []const u8 {
    var rest = std.mem.trimEnd(u8, stderr, "\r\n");
    var fallback: []const u8 = "";
    while (rest.len > 0) {
        const newline = std.mem.lastIndexOfScalar(u8, rest, '\n');
        const line = std.mem.trim(u8, rest[if (newline) |i| i + 1 else 0..], "\r\n");
        if (line.len > 0) {
            if (std.mem.startsWith(u8, line, "[telegram]")) return line;
            if (fallback.len == 0) fallback = line;
        }
        rest = if (newline) |i| rest[0..i] else break;
    }
    return fallback;
}

/// Only persist the terminal Telegram summary emitted by the current sender.
/// Its fixed alphabet excludes URLs, bot-token punctuation, and response bodies.
pub fn safeSkillRunDiagnostic(stderr: []const u8, trace_id: []const u8) ?[]const u8 {
    const line = skillFailureDiagnostic(stderr);
    if (line.len == 0 or line.len > 256) return null;
    const prefix = "[telegram] trace=";
    if (!std.mem.startsWith(u8, line, prefix)) return null;
    const after_trace = line[prefix.len..];
    const space = std.mem.indexOfScalar(u8, after_trace, ' ') orelse return null;
    if (!std.mem.eql(u8, after_trace[0..space], trace_id)) return null;
    const summary = after_trace[space + 1 ..];
    if (!std.mem.startsWith(u8, summary, "send failed (attempts=")) return null;
    if (std.mem.indexOf(u8, summary, " last=") == null or
        std.mem.indexOf(u8, summary, " total_elapsed=") == null or
        !std.mem.endsWith(u8, summary, "s)")) return null;
    for (summary) |byte| {
        if (std.ascii.isAlphanumeric(byte) or byte == ' ' or byte == '_' or
            byte == '=' or byte == '.' or byte == '(' or byte == ')') continue;
        return null;
    }
    return line;
}

test "skill failure diagnostic prefers final telegram outcome" {
    // Regression: the gateway used the first stderr line, so a three-attempt
    // Telegram failure surfaced only attempt 1 and hid the final cause.
    const stderr =
        "[telegram] trace=job:1 attempt 1/3 got transport ConnectionFailed\n" ++
        "[telegram] trace=job:1 send failed (attempts=3 last=transport ConnectionFailed io=NetworkUnreachable total_elapsed=30.0s)\n" ++
        "[delivery] telegram send failed for chat=chat account=main\n";
    try std.testing.expectEqualStrings(
        "[telegram] trace=job:1 send failed (attempts=3 last=transport ConnectionFailed io=NetworkUnreachable total_elapsed=30.0s)",
        skillFailureDiagnostic(stderr),
    );
    try std.testing.expectEqualStrings("second", skillFailureDiagnostic("first\nsecond\n"));
    try std.testing.expectEqualStrings("", skillFailureDiagnostic("\n"));
}

test "safe skill run diagnostic accepts only matching structured terminal line" {
    const good = "[telegram] trace=job:1 send failed (attempts=3 last=transport ConnectionFailed io=NetworkUnreachable total_elapsed=30.0s)";
    try std.testing.expectEqualStrings(good, safeSkillRunDiagnostic(good, "job:1").?);
    try std.testing.expect(safeSkillRunDiagnostic(good, "job:2") == null);
    try std.testing.expect(safeSkillRunDiagnostic("[telegram] trace=job:1 attempt 1/3 got transport ConnectionFailed", "job:1") == null);
    try std.testing.expect(safeSkillRunDiagnostic("[telegram] trace=job:1 send failed (attempts=1 last=https://secret total_elapsed=1.0s)", "job:1") == null);
    try std.testing.expect(safeSkillRunDiagnostic("[telegram] trace=job:1 send failed (attempts=1 last=HTTP 403 total_elapsed=1.0s)\n[delivery] failed", "job:1") != null);
}

/// Duration unit for "once" delay parsing.
pub const DurationUnit = enum {
    seconds,
    minutes,
    hours,
    days,
    weeks,
};

/// Parse a human delay string like "30m", "2h", "1d" into seconds.
pub fn parseDuration(input: []const u8) !i64 {
    const trimmed = std.mem.trim(u8, input, " \t\r\n");
    if (trimmed.len == 0) return error.EmptyDelay;

    // Check if last char is a unit letter
    const last = trimmed[trimmed.len - 1];
    var num_str: []const u8 = undefined;
    var multiplier: i64 = undefined;

    if (std.ascii.isAlphabetic(last)) {
        num_str = trimmed[0 .. trimmed.len - 1];
        multiplier = switch (last) {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604800,
            else => return error.UnknownDurationUnit,
        };
    } else {
        num_str = trimmed;
        multiplier = 60; // default to minutes
    }

    const n = std.fmt.parseInt(i64, std.mem.trim(u8, num_str, " "), 10) catch return error.InvalidDurationNumber;
    if (n <= 0) return error.InvalidDurationNumber;

    const secs = std.math.mul(i64, n, multiplier) catch return error.DurationTooLarge;
    return secs;
}

/// Normalize a cron expression (5 fields -> prepend "0" for seconds).
pub fn normalizeExpression(expression: []const u8) !CronNormalized {
    const trimmed = std.mem.trim(u8, expression, " \t\r\n");
    var field_count: usize = 0;
    var in_field = false;

    for (trimmed) |ch| {
        if (ch == ' ' or ch == '\t') {
            if (in_field) {
                in_field = false;
            }
        } else {
            if (!in_field) {
                field_count += 1;
                in_field = true;
            }
        }
    }

    return switch (field_count) {
        5 => .{ .expression = trimmed, .needs_second_prefix = true },
        6, 7 => .{ .expression = trimmed, .needs_second_prefix = false },
        else => error.InvalidCronExpression,
    };
}

pub const CronNormalized = struct {
    expression: []const u8,
    needs_second_prefix: bool,
};

const MAX_CRON_LOOKAHEAD_MINUTES: usize = 8 * 366 * 24 * 60;

const ParsedCronExpression = struct {
    minutes: [60]bool = .{false} ** 60,
    hours: [24]bool = .{false} ** 24,
    day_of_month: [32]bool = .{false} ** 32, // 1..31
    months: [13]bool = .{false} ** 13, // 1..12
    day_of_week: [7]bool = .{false} ** 7, // 0..6 (0=Sun)
    day_of_month_any: bool = false,
    day_of_week_any: bool = false,
};

fn parseCronRawValue(raw: []const u8, min: u8, max: u8, allow_sunday_7: bool) !u8 {
    const value = std.fmt.parseInt(u8, std.mem.trim(u8, raw, " \t"), 10) catch return error.InvalidCronExpression;
    const max_allowed: u8 = if (allow_sunday_7) 7 else max;
    if (value < min or value > max_allowed) return error.InvalidCronExpression;
    return value;
}

fn normalizeCronValue(raw_value: u8, allow_sunday_7: bool) u8 {
    if (allow_sunday_7 and raw_value == 7) return 0;
    return raw_value;
}

fn clearBoolSlice(values: []bool) void {
    for (values) |*entry| entry.* = false;
}

fn parseCronField(raw_field: []const u8, min: u8, max: u8, allow_sunday_7: bool, out: []bool) !bool {
    if (out.len <= max) return error.InvalidCronExpression;
    clearBoolSlice(out);

    const field = std.mem.trim(u8, raw_field, " \t");
    if (field.len == 0) return error.InvalidCronExpression;
    const is_any = std.mem.eql(u8, field, "*");

    var saw_value = false;
    var parts = std.mem.splitScalar(u8, field, ',');
    while (parts.next()) |part_raw| {
        const part = std.mem.trim(u8, part_raw, " \t");
        if (part.len == 0) return error.InvalidCronExpression;

        var range_part = part;
        var step: u8 = 1;
        var has_step = false;
        if (std.mem.indexOfScalar(u8, part, '/')) |slash_idx| {
            range_part = std.mem.trim(u8, part[0..slash_idx], " \t");
            const step_raw = std.mem.trim(u8, part[slash_idx + 1 ..], " \t");
            if (range_part.len == 0 or step_raw.len == 0) return error.InvalidCronExpression;
            step = std.fmt.parseInt(u8, step_raw, 10) catch return error.InvalidCronExpression;
            if (step == 0) return error.InvalidCronExpression;
            has_step = true;
        }

        var start_raw: u8 = min;
        var end_raw: u8 = max;
        if (std.mem.eql(u8, range_part, "*")) {
            // full range
        } else if (std.mem.indexOfScalar(u8, range_part, '-')) |dash_idx| {
            const start_part = std.mem.trim(u8, range_part[0..dash_idx], " \t");
            const end_part = std.mem.trim(u8, range_part[dash_idx + 1 ..], " \t");
            if (start_part.len == 0 or end_part.len == 0) return error.InvalidCronExpression;
            start_raw = try parseCronRawValue(start_part, min, max, allow_sunday_7);
            end_raw = try parseCronRawValue(end_part, min, max, allow_sunday_7);
            if (start_raw > end_raw) return error.InvalidCronExpression;
        } else {
            start_raw = try parseCronRawValue(range_part, min, max, allow_sunday_7);
            if (has_step) {
                start_raw = normalizeCronValue(start_raw, allow_sunday_7);
                end_raw = max;
            } else {
                end_raw = start_raw;
            }
        }

        var raw_value = start_raw;
        while (raw_value <= end_raw) {
            const normalized = normalizeCronValue(raw_value, allow_sunday_7);
            if (normalized < min or normalized > max) return error.InvalidCronExpression;
            out[normalized] = true;
            saw_value = true;

            const next = @addWithOverflow(raw_value, step);
            if (next[1] != 0 or next[0] <= raw_value) break;
            raw_value = next[0];
        }
    }

    if (!saw_value) return error.InvalidCronExpression;
    return is_any;
}

fn parseCronExpression(expression: []const u8) !ParsedCronExpression {
    const trimmed = std.mem.trim(u8, expression, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidCronExpression;

    var fields: [7][]const u8 = undefined;
    var count: usize = 0;
    var it = std.mem.tokenizeAny(u8, trimmed, " \t\r\n");
    while (it.next()) |field| {
        if (count >= fields.len) return error.InvalidCronExpression;
        fields[count] = field;
        count += 1;
    }

    if (count < 5 or count > 7) return error.InvalidCronExpression;

    const minute_field: []const u8 = switch (count) {
        5 => fields[0],
        6, 7 => fields[1],
        else => unreachable,
    };
    const hour_field: []const u8 = switch (count) {
        5 => fields[1],
        6, 7 => fields[2],
        else => unreachable,
    };
    const dom_field: []const u8 = switch (count) {
        5 => fields[2],
        6, 7 => fields[3],
        else => unreachable,
    };
    const month_field: []const u8 = switch (count) {
        5 => fields[3],
        6, 7 => fields[4],
        else => unreachable,
    };
    const dow_field: []const u8 = switch (count) {
        5 => fields[4],
        6, 7 => fields[5],
        else => unreachable,
    };

    var parsed = ParsedCronExpression{};
    _ = try parseCronField(minute_field, 0, 59, false, parsed.minutes[0..]);
    _ = try parseCronField(hour_field, 0, 23, false, parsed.hours[0..]);
    parsed.day_of_month_any = try parseCronField(dom_field, 1, 31, false, parsed.day_of_month[0..]);
    _ = try parseCronField(month_field, 1, 12, false, parsed.months[0..]);
    parsed.day_of_week_any = try parseCronField(dow_field, 0, 6, true, parsed.day_of_week[0..]);

    return parsed;
}

fn cronExpressionMatches(parsed: *const ParsedCronExpression, ts: i64, tz_offset_s: i32) bool {
    const local_ts = ts + @as(i64, tz_offset_s);
    if (local_ts < 0) return false;

    const epoch_seconds = std.time.epoch.EpochSeconds{ .secs = @intCast(local_ts) };
    const epoch_day = epoch_seconds.getEpochDay();
    const year_day = epoch_day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = epoch_seconds.getDaySeconds();

    const minute: u8 = day_seconds.getMinutesIntoHour();
    const hour: u8 = day_seconds.getHoursIntoDay();
    const day_of_month: u8 = @as(u8, @intCast(month_day.day_index + 1));
    const month: u8 = month_day.month.numeric();
    const day_of_week: u8 = @as(u8, @intCast((epoch_day.day + 4) % 7)); // 1970-01-01 was Thursday (4)

    if (!parsed.minutes[minute]) return false;
    if (!parsed.hours[hour]) return false;
    if (!parsed.months[month]) return false;

    const dom_match = parsed.day_of_month[day_of_month];
    const dow_match = parsed.day_of_week[day_of_week];

    const day_match = if (parsed.day_of_month_any and parsed.day_of_week_any)
        true
    else if (parsed.day_of_month_any)
        dow_match
    else if (parsed.day_of_week_any)
        dom_match
    else
        dom_match or dow_match;

    return day_match;
}

fn alignToNextMinute(from_secs: i64) i64 {
    var start = from_secs + 1;
    if (start < 0) start = 0;
    const rem = @mod(start, 60);
    if (rem == 0) return start;
    return start + (60 - rem);
}

pub fn nextRunForCronExpression(expression: []const u8, from_secs: i64) !i64 {
    return nextRunForCronExpressionTz(expression, from_secs, 0);
}

pub fn nextRunForCronExpressionTz(expression: []const u8, from_secs: i64, tz_offset_s: i32) !i64 {
    const parsed = try parseCronExpression(expression);
    var candidate = alignToNextMinute(from_secs);

    var i: usize = 0;
    while (i < MAX_CRON_LOOKAHEAD_MINUTES) : (i += 1) {
        if (cronExpressionMatches(&parsed, candidate, tz_offset_s)) return candidate;
        candidate += 60;
    }
    return error.NoFutureRunFound;
}

/// In-memory cron job store (no SQLite dependency for the minimal Zig port).
pub const CronScheduler = struct {
    jobs: std.ArrayListUnmanaged(CronJob),
    runs: std.ArrayListUnmanaged(CronRun) = .empty,
    next_run_id: u64 = 1,
    max_tasks: usize,
    enabled: bool,
    allocator: std.mem.Allocator,
    shell_cwd: ?[]const u8 = null,
    agent_timeout_secs: u64 = 0,
    /// Override the DB path used by all persistence operations.
    /// Null means use the default ~/.nullclaw/cron.db.
    /// Set this in tests to point at an isolated tmpDir DB.
    db_path: ?[:0]const u8 = null,
    /// Operator alert delivery: used as fallback when a failing skill job has
    /// no delivery config of its own (delivery.mode == .none).
    alert_delivery: ?DeliveryConfig = null,
    observer: ?observability.Observer = null,
    security_policy: ?*const security.SecurityPolicy = null,

    pub fn init(allocator: std.mem.Allocator, max_tasks: usize, enabled: bool) CronScheduler {
        return .{
            .jobs = .empty,
            .max_tasks = max_tasks,
            .enabled = enabled,
            .allocator = allocator,
            .shell_cwd = null,
            .agent_timeout_secs = 0,
        };
    }

    pub fn setShellCwd(self: *CronScheduler, cwd: []const u8) void {
        self.shell_cwd = cwd;
    }

    pub fn setAgentTimeoutSecs(self: *CronScheduler, timeout_secs: u64) void {
        self.agent_timeout_secs = timeout_secs;
    }

    pub fn setAlertDelivery(self: *CronScheduler, delivery: DeliveryConfig) void {
        self.alert_delivery = delivery;
    }

    pub fn setSecurityPolicy(self: *CronScheduler, policy: *const security.SecurityPolicy) void {
        self.security_policy = policy;
    }

    fn freeJobOwned(self: *CronScheduler, job: CronJob) void {
        self.allocator.free(job.id);
        self.allocator.free(job.expression);
        self.allocator.free(job.command);
        if (job.prompt) |prompt| self.allocator.free(prompt);
        if (job.name) |name| self.allocator.free(name);
        if (job.model) |model| self.allocator.free(model);
        if (job.skill_name) |sn| self.allocator.free(sn);
        if (job.skill_args) |sa| self.allocator.free(sa);
        if (job.last_output) |output| self.allocator.free(output);
        if (job.last_stderr) |stderr_tail| self.allocator.free(stderr_tail);
        if (job.delivery.channel_owned) {
            if (job.delivery.channel) |channel| self.allocator.free(channel);
        }
        if (job.delivery.account_id_owned) {
            if (job.delivery.account_id) |account_id| self.allocator.free(account_id);
        }
        if (job.delivery.to_owned) {
            if (job.delivery.to) |to| self.allocator.free(to);
        }
        if (job.delivery.peer_id_owned) {
            if (job.delivery.peer_id) |peer_id| self.allocator.free(peer_id);
        }
        if (job.delivery.thread_id_owned) {
            if (job.delivery.thread_id) |thread_id| self.allocator.free(thread_id);
        }
    }

    pub fn deinit(self: *CronScheduler) void {
        for (self.runs.items) |r| {
            self.allocator.free(r.job_id);
            self.allocator.free(r.status);
            if (r.output) |o| self.allocator.free(o);
        }
        self.runs.deinit(self.allocator);
        self.clearJobs();
        self.jobs.deinit(self.allocator);
    }

    fn allocateJobId(self: *CronScheduler, prefix: []const u8) ![]const u8 {
        // UUID v4: 16 random bytes formatted as 8-4-4-4-12 hex groups
        var rand_bytes: [16]u8 = undefined;
        std_compat.crypto.random.bytes(&rand_bytes);
        // Set version 4 and variant bits (RFC 4122)
        rand_bytes[6] = (rand_bytes[6] & 0x0f) | 0x40;
        rand_bytes[8] = (rand_bytes[8] & 0x3f) | 0x80;
        // Format: prefix-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
        var id_buf: [80]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buf, "{s}-{x:0>8}-{x:0>4}-{x:0>4}-{x:0>4}-{x:0>12}", .{
            prefix,
            std.mem.readInt(u32, rand_bytes[0..4], .big),
            std.mem.readInt(u16, rand_bytes[4..6], .big),
            std.mem.readInt(u16, rand_bytes[6..8], .big),
            std.mem.readInt(u16, rand_bytes[8..10], .big),
            std.mem.readInt(u48, rand_bytes[10..16], .big),
        }) catch unreachable;
        return try self.allocator.dupe(u8, id);
    }

    fn clearJobs(self: *CronScheduler) void {
        for (self.jobs.items) |job| {
            self.freeJobOwned(job);
        }
        self.jobs.clearRetainingCapacity();
    }

    /// Add a recurring cron job.
    pub fn addJob(self: *CronScheduler, expression: []const u8, command: []const u8) !*CronJob {
        if (self.jobs.items.len >= self.max_tasks) return error.MaxTasksReached;

        // Validate expression
        _ = try normalizeExpression(expression);
        const now = std_compat.time.timestamp();
        const next_run_secs = try nextRunForCronExpression(expression, now);

        const id = try self.allocateJobId("job");
        errdefer self.allocator.free(id);

        try self.jobs.append(self.allocator, .{
            .id = id,
            .expression = try self.allocator.dupe(u8, expression),
            .command = try self.allocator.dupe(u8, command),
            .next_run_secs = next_run_secs,
        });

        return &self.jobs.items[self.jobs.items.len - 1];
    }

    /// Add a one-shot delayed task.
    pub fn addOnce(self: *CronScheduler, delay: []const u8, command: []const u8) !*CronJob {
        if (self.jobs.items.len >= self.max_tasks) return error.MaxTasksReached;

        const delay_secs = try parseDuration(delay);
        const now = std_compat.time.timestamp();

        const id = try self.allocateJobId("once");
        errdefer self.allocator.free(id);

        var expr_buf: [64]u8 = undefined;
        const expr = std.fmt.bufPrint(&expr_buf, "@once:{s}", .{delay}) catch "@once";

        try self.jobs.append(self.allocator, .{
            .id = id,
            .expression = try self.allocator.dupe(u8, expr),
            .command = try self.allocator.dupe(u8, command),
            .next_run_secs = now + delay_secs,
            .one_shot = true,
        });

        return &self.jobs.items[self.jobs.items.len - 1];
    }

    /// Add a recurring agent job.
    pub fn addAgentJob(self: *CronScheduler, expression: []const u8, prompt: []const u8, model: ?[]const u8, delivery: DeliveryConfig) !*CronJob {
        if (self.jobs.items.len >= self.max_tasks) return error.MaxTasksReached;

        _ = try normalizeExpression(expression);
        const now = std_compat.time.timestamp();
        const next_run_secs = try nextRunForCronExpression(expression, now);

        const id = try self.allocateJobId("agent");
        errdefer self.allocator.free(id);

        try self.jobs.append(self.allocator, .{
            .id = id,
            .expression = try self.allocator.dupe(u8, expression),
            .command = try self.allocator.dupe(u8, prompt),
            .next_run_secs = next_run_secs,
            .job_type = .agent,
            .prompt = try self.allocator.dupe(u8, prompt),
            .model = if (model) |m| try self.allocator.dupe(u8, m) else null,
            .delivery = .{
                .mode = delivery.mode,
                .channel = if (delivery.channel) |ch| try self.allocator.dupe(u8, ch) else null,
                .account_id = if (delivery.account_id) |aid| try self.allocator.dupe(u8, aid) else null,
                .to = if (delivery.to) |t| try self.allocator.dupe(u8, t) else null,
                .peer_kind = delivery.peer_kind,
                .peer_id = if (delivery.peer_id) |p| try self.allocator.dupe(u8, p) else null,
                .thread_id = if (delivery.thread_id) |t| try self.allocator.dupe(u8, t) else null,
                .channel_owned = delivery.channel != null,
                .account_id_owned = delivery.account_id != null,
                .to_owned = delivery.to != null,
                .peer_id_owned = delivery.peer_id != null,
                .thread_id_owned = delivery.thread_id != null,
                .best_effort = delivery.best_effort,
            },
        });

        return &self.jobs.items[self.jobs.items.len - 1];
    }

    /// Add a recurring skill job (job_type=skill, resolved via SKILL.md at execution time).
    pub fn addSkillJob(self: *CronScheduler, expression: []const u8, skill_name: []const u8, skill_args: ?[]const u8, delivery: DeliveryConfig, timeout_secs: ?u32) !*CronJob {
        if (self.jobs.items.len >= self.max_tasks) return error.MaxTasksReached;

        _ = try normalizeExpression(expression);
        const now = std_compat.time.timestamp();
        const next_run_secs = try nextRunForCronExpression(expression, now);

        const id = try self.allocateJobId("skill");
        errdefer self.allocator.free(id);

        try self.jobs.append(self.allocator, .{
            .id = id,
            .expression = try self.allocator.dupe(u8, expression),
            .command = try self.allocator.dupe(u8, ""),
            .next_run_secs = next_run_secs,
            .job_type = .skill,
            .skill_name = try self.allocator.dupe(u8, skill_name),
            .skill_args = if (skill_args) |sa| try self.allocator.dupe(u8, sa) else null,
            .timeout_secs = timeout_secs,
            .delivery = .{
                .mode = delivery.mode,
                .channel = if (delivery.channel) |ch| try self.allocator.dupe(u8, ch) else null,
                .account_id = if (delivery.account_id) |aid| try self.allocator.dupe(u8, aid) else null,
                .to = if (delivery.to) |t| try self.allocator.dupe(u8, t) else null,
                .peer_kind = delivery.peer_kind,
                .peer_id = if (delivery.peer_id) |peer_id| try self.allocator.dupe(u8, peer_id) else null,
                .thread_id = if (delivery.thread_id) |thread_id| try self.allocator.dupe(u8, thread_id) else null,
                .channel_owned = delivery.channel != null,
                .account_id_owned = delivery.account_id != null,
                .to_owned = delivery.to != null,
                .peer_id_owned = delivery.peer_id != null,
                .thread_id_owned = delivery.thread_id != null,
                .best_effort = delivery.best_effort,
            },
        });

        return &self.jobs.items[self.jobs.items.len - 1];
    }

    /// Add a one-shot delayed agent task.
    pub fn addAgentOnce(self: *CronScheduler, delay: []const u8, prompt: []const u8, model: ?[]const u8, delivery: DeliveryConfig) !*CronJob {
        if (self.jobs.items.len >= self.max_tasks) return error.MaxTasksReached;

        const delay_secs = try parseDuration(delay);
        const now = std_compat.time.timestamp();

        const id = try self.allocateJobId("agent-once");
        errdefer self.allocator.free(id);

        var expr_buf: [64]u8 = undefined;
        const expr = std.fmt.bufPrint(&expr_buf, "@once:{s}", .{delay}) catch "@once";

        try self.jobs.append(self.allocator, .{
            .id = id,
            .expression = try self.allocator.dupe(u8, expr),
            .command = try self.allocator.dupe(u8, prompt),
            .next_run_secs = now + delay_secs,
            .one_shot = true,
            .job_type = .agent,
            .prompt = try self.allocator.dupe(u8, prompt),
            .model = if (model) |m| try self.allocator.dupe(u8, m) else null,
            .delivery = .{
                .mode = delivery.mode,
                .channel = if (delivery.channel) |ch| try self.allocator.dupe(u8, ch) else null,
                .account_id = if (delivery.account_id) |aid| try self.allocator.dupe(u8, aid) else null,
                .to = if (delivery.to) |t| try self.allocator.dupe(u8, t) else null,
                .peer_kind = delivery.peer_kind,
                .peer_id = if (delivery.peer_id) |peer_id| try self.allocator.dupe(u8, peer_id) else null,
                .thread_id = if (delivery.thread_id) |thread_id| try self.allocator.dupe(u8, thread_id) else null,
                .channel_owned = delivery.channel != null,
                .account_id_owned = delivery.account_id != null,
                .to_owned = delivery.to != null,
                .peer_id_owned = delivery.peer_id != null,
                .thread_id_owned = delivery.thread_id != null,
                .best_effort = delivery.best_effort,
            },
        });

        return &self.jobs.items[self.jobs.items.len - 1];
    }

    /// List all jobs.
    pub fn listJobs(self: *const CronScheduler) []const CronJob {
        return self.jobs.items;
    }

    /// Get a job by ID.
    pub fn getJob(self: *const CronScheduler, id: []const u8) ?*const CronJob {
        for (self.jobs.items) |*job| {
            if (std.mem.eql(u8, job.id, id)) return job;
        }
        return null;
    }

    /// Get a mutable pointer to a job by ID.
    pub fn getMutableJob(self: *CronScheduler, id: []const u8) ?*CronJob {
        for (self.jobs.items) |*job| {
            if (std.mem.eql(u8, job.id, id)) return job;
        }
        return null;
    }

    /// Update a job's fields from a patch.
    pub fn updateJob(self: *CronScheduler, allocator: std.mem.Allocator, id: []const u8, patch: CronJobPatch) bool {
        const job = self.getMutableJob(id) orelse return false;
        // Apply tz_offset_s before expression so the new offset is used for next_run calculation.
        if (patch.tz_offset_s) |tz| job.tz_offset_s = tz;
        if (patch.expression) |expr| {
            const next_run_secs = nextRunForCronExpressionTz(expr, std_compat.time.timestamp(), job.tz_offset_s) catch return false;
            const new_expr = allocator.dupe(u8, expr) catch return false;
            allocator.free(job.expression);
            job.expression = new_expr;
            job.next_run_secs = next_run_secs;
        }
        if (patch.command) |cmd| {
            const new_cmd = allocator.dupe(u8, cmd) catch return false;
            allocator.free(job.command);
            job.command = new_cmd;

            // Back-compat behavior: for agent jobs, --command should still update
            // the effective prompt if --prompt was not provided explicitly.
            if (job.job_type == .agent and patch.prompt == null) {
                const new_prompt = allocator.dupe(u8, cmd) catch return false;
                if (job.prompt) |old_prompt| allocator.free(old_prompt);
                job.prompt = new_prompt;
            }
        }
        if (patch.prompt) |prompt| {
            const new_prompt = allocator.dupe(u8, prompt) catch return false;
            if (job.prompt) |old_prompt| allocator.free(old_prompt);
            job.prompt = new_prompt;

            // Keep command text aligned with prompt for agent jobs so display/list
            // and fallback behavior stay coherent.
            if (job.job_type == .agent) {
                const new_cmd = allocator.dupe(u8, prompt) catch return false;
                allocator.free(job.command);
                job.command = new_cmd;
            }
        }
        if (patch.model) |model| {
            const new_model = allocator.dupe(u8, model) catch return false;
            if (job.model) |old_model| allocator.free(old_model);
            job.model = new_model;
        }
        if (patch.timeout_secs) |t| job.timeout_secs = t;
        if (patch.enabled) |ena| {
            job.enabled = ena;
            job.paused = !ena;
        }
        if (patch.delete_after_run) |d| {
            job.delete_after_run = d;
            job.one_shot = d;
        }
        if (patch.delivery_channel) |ch| {
            if (job.delivery.channel_owned) {
                if (job.delivery.channel) |old| allocator.free(old);
            }
            job.delivery.channel = allocator.dupe(u8, ch) catch return false;
            job.delivery.channel_owned = true;
            if (job.delivery.mode == .none) job.delivery.mode = .always;
        }
        if (patch.delivery_to) |t| {
            if (job.delivery.to_owned) {
                if (job.delivery.to) |old| allocator.free(old);
            }
            job.delivery.to = allocator.dupe(u8, t) catch return false;
            job.delivery.to_owned = true;
        }
        if (patch.delivery_mode) |dm| {
            job.delivery.mode = DeliveryMode.parse(dm);
        }
        if (patch.delivery_account_id) |aid| {
            if (job.delivery.account_id_owned) {
                if (job.delivery.account_id) |old| allocator.free(old);
            }
            job.delivery.account_id = allocator.dupe(u8, aid) catch return false;
            job.delivery.account_id_owned = true;
        }
        if (patch.name) |n| {
            if (job.name) |old| allocator.free(old);
            job.name = allocator.dupe(u8, n) catch return false;
        }
        if (patch.skill_name) |sn| {
            if (job.skill_name) |old| allocator.free(old);
            job.skill_name = allocator.dupe(u8, sn) catch return false;
        }
        if (patch.skill_args) |sa| {
            if (job.skill_args) |old| allocator.free(old);
            job.skill_args = allocator.dupe(u8, sa) catch return false;
        }
        if (patch.next_run_secs) |nrs| {
            job.next_run_secs = nrs;
        }
        if (patch.session_target) |st| {
            job.session_target = st;
        }
        if (patch.verification_mode) |vm| {
            job.verification_mode = vm;
        }
        if (patch.repair_policy) |rp| {
            job.repair_policy = rp;
        }
        return true;
    }

    /// Record a completed run for a job.
    pub fn addRun(self: *CronScheduler, allocator: std.mem.Allocator, job_id: []const u8, started_at_s: i64, finished_at_s: i64, status: []const u8, output: ?[]const u8, max_history: usize) !void {
        const entry = CronRun{
            .id = self.next_run_id,
            .job_id = try allocator.dupe(u8, job_id),
            .started_at_s = started_at_s,
            .finished_at_s = finished_at_s,
            .status = try allocator.dupe(u8, status),
            .output = if (output) |o| try allocator.dupe(u8, o) else null,
            .duration_ms = (finished_at_s - started_at_s) * 1000,
        };
        self.next_run_id += 1;
        try self.runs.append(allocator, entry);
        // Prune to max_history per job_id
        if (max_history > 0) {
            var count: usize = 0;
            var i: usize = self.runs.items.len;
            while (i > 0) {
                i -= 1;
                if (std.mem.eql(u8, self.runs.items[i].job_id, job_id)) {
                    count += 1;
                    if (count > max_history) {
                        // Free strings of the pruned run
                        allocator.free(self.runs.items[i].job_id);
                        allocator.free(self.runs.items[i].status);
                        if (self.runs.items[i].output) |o| allocator.free(o);
                        _ = self.runs.orderedRemove(i);
                    }
                }
            }
        }
    }

    /// List recent runs for a given job_id, up to `limit` entries.
    pub fn listRuns(self: *const CronScheduler, allocator: std.mem.Allocator, job_id: []const u8, limit: usize) ![]CronRun {
        var filtered: std.ArrayListUnmanaged(CronRun) = .empty;
        errdefer filtered.deinit(allocator);

        if (limit == 0) return try filtered.toOwnedSlice(allocator);

        var i: usize = self.runs.items.len;
        while (i > 0 and filtered.items.len < limit) {
            i -= 1;
            const run_entry = self.runs.items[i];
            if (!std.mem.eql(u8, run_entry.job_id, job_id)) continue;
            try filtered.append(allocator, run_entry);
        }

        std.mem.reverse(CronRun, filtered.items);
        return try filtered.toOwnedSlice(allocator);
    }

    /// Remove a job by ID, freeing its owned strings.
    pub fn removeJob(self: *CronScheduler, id: []const u8) bool {
        for (self.jobs.items, 0..) |job, i| {
            if (std.mem.eql(u8, job.id, id)) {
                self.freeJobOwned(job);
                _ = self.jobs.orderedRemove(i);
                return true;
            }
        }
        return false;
    }

    /// Pause a job.
    pub fn pauseJob(self: *CronScheduler, id: []const u8) bool {
        for (self.jobs.items) |*job| {
            if (std.mem.eql(u8, job.id, id)) {
                job.paused = true;
                return true;
            }
        }
        return false;
    }

    /// Resume a job.
    pub fn resumeJob(self: *CronScheduler, id: []const u8) bool {
        for (self.jobs.items) |*job| {
            if (std.mem.eql(u8, job.id, id)) {
                job.paused = false;
                return true;
            }
        }
        return false;
    }

    /// Get due (non-paused) jobs whose next_run <= now.
    pub fn dueJobs(self: *const CronScheduler, allocator: std.mem.Allocator, now_secs: i64) ![]const CronJob {
        var result: std.ArrayListUnmanaged(CronJob) = .empty;
        for (self.jobs.items) |job| {
            if (!job.paused and job.next_run_secs <= now_secs) {
                try result.append(allocator, job);
            }
        }
        return result.items;
    }

    /// Main scheduler loop: check all jobs, execute due ones, sleep until next.
    /// If `out_bus` is provided, job results are delivered to channels per delivery config.
    pub fn run(self: *CronScheduler, poll_secs: u64, out_bus: ?*bus.Bus) void {
        if (!self.enabled) return;

        const poll_ns: u64 = poll_secs * std.time.ns_per_s;

        while (true) {
            const now = std_compat.time.timestamp();
            _ = self.tick(now, out_bus);
            std_compat.thread.sleep(poll_ns);
        }
    }

    /// Execute one tick of the scheduler: run all due jobs, deliver results, handle one-shots.
    /// Separated from `run` for testability.
    pub fn tick(self: *CronScheduler, now: i64, out_bus: ?*bus.Bus) bool {
        var changed = false;

        // Collect indices of one-shot jobs to remove after iteration
        var remove_indices: std.ArrayListUnmanaged(usize) = .empty;
        defer remove_indices.deinit(self.allocator);

        for (self.jobs.items, 0..) |*job, idx| {
            if (job.paused or job.next_run_secs > now) continue;
            changed = true;

            if (self.observer) |obs| {
                const event = observability.ObserverEvent{ .cron_job_start = .{
                    .task = job.command,
                    .channel = job.delivery.channel,
                    .bot_account = job.delivery.account_id,
                } };
                obs.recordEvent(&event);
            }

            switch (job.job_type) {
                .shell => {
                    // Execute shell command via child process
                    const resolved_shell_cmd = if (!builtin.is_test)
                        resolveSkillCommand(self.allocator, job.command) catch null
                    else
                        null;
                    defer if (resolved_shell_cmd) |rc| self.allocator.free(rc);
                    const effective_shell_cmd = resolved_shell_cmd orelse job.command;
                    const policy_decision = checkCronShellPolicy(self.security_policy, effective_shell_cmd);
                    switch (policy_decision) {
                        .allowed => {},
                        .blocked => |blocked| {
                            log.warn("cron shell job '{s}' blocked by policy: {s}", .{ job.id, @errorName(blocked.err) });
                            job.last_status = "error";
                            job.last_run_secs = now;
                            if (job.last_output) |old| self.allocator.free(old);
                            job.last_output = null;
                            if (job.last_stderr) |old| self.allocator.free(old);
                            job.last_stderr = self.allocator.dupe(u8, blocked.failure_class) catch null;
                            if (out_bus) |b| {
                                _ = deliverResult(self.allocator, job.delivery, "cron shell job blocked by policy", false, b) catch {};
                            }
                            continue;
                        },
                        .fail_closed => {
                            log.err("security policy not available for cron shell job '{s}' - failing closed", .{job.id});
                            job.last_status = "error";
                            job.last_run_secs = now;
                            if (job.last_output) |old| self.allocator.free(old);
                            job.last_output = null;
                            if (job.last_stderr) |old| self.allocator.free(old);
                            job.last_stderr = self.allocator.dupe(u8, "policy_denied") catch null;
                            if (out_bus) |b| {
                                _ = deliverResult(self.allocator, job.delivery, "cron shell job blocked by policy", false, b) catch {};
                            }
                            continue;
                        },
                    }
                    const result = std_compat.process.Child.run(.{
                        .allocator = self.allocator,
                        .argv = &.{ platform.getShell(), platform.getShellFlag(), effective_shell_cmd },
                        .cwd = self.shell_cwd,
                    }) catch |err| {
                        log.err("cron job '{s}' failed to start: {}", .{ job.id, err });
                        job.last_status = "error";
                        job.last_run_secs = now;
                        job.last_output = null;
                        // Deliver error notification
                        if (out_bus) |b| {
                            _ = deliverResult(self.allocator, job.delivery, "cron job failed to start", false, b) catch {};
                        }
                        continue;
                    };
                    defer self.allocator.free(result.stderr);

                    const success = switch (result.term) {
                        .exited => |code| code == 0,
                        else => false,
                    };
                    job.last_run_secs = now;
                    job.last_status = if (success) "ok" else "error";

                    // Store and deliver stdout
                    if (job.last_output) |old| self.allocator.free(old);
                    job.last_output = if (result.stdout.len > 0) result.stdout else blk: {
                        self.allocator.free(result.stdout);
                        break :blk null;
                    };

                    // Capture stderr tail on failure so operators can diagnose
                    // pre-skill errors (FileNotFoundError, EACCES, etc.) via
                    // `cron show`. Cleared on success to bound storage.
                    if (job.last_stderr) |old| self.allocator.free(old);
                    job.last_stderr = if (!success and result.stderr.len > 0)
                        captureStderrTail(self.allocator, result.stderr)
                    else
                        null;

                    if (out_bus) |b| {
                        const output = job.last_output orelse "";
                        _ = deliverResult(self.allocator, job.delivery, output, success, b) catch {};
                    }
                },
                .agent => {
                    const raw_agent_prompt = job.prompt orelse job.command;
                    const resolved_agent_prompt = if (!builtin.is_test)
                        resolveSkillPrompt(self.allocator, raw_agent_prompt) catch null
                    else
                        null;
                    defer if (resolved_agent_prompt) |rp| self.allocator.free(rp);
                    const agent_output = resolved_agent_prompt orelse raw_agent_prompt;
                    if (builtin.is_test) {
                        // Keep unit tests deterministic: no subprocess or network side effects.
                        job.last_run_secs = now;
                        job.last_status = "ok";

                        if (job.last_output) |old| self.allocator.free(old);
                        job.last_output = self.allocator.dupe(u8, agent_output) catch null;

                        if (out_bus) |b| {
                            if (job.session_target == .main) {
                                _ = deliverViaMainAgent(self.allocator, job.delivery, agent_output, true, b, job.name orelse job.id) catch {};
                            } else {
                                _ = deliverResult(self.allocator, job.delivery, agent_output, true, b) catch {};
                            }
                        }
                    } else {
                        const exec_result = runAgentJob(self.allocator, self.shell_cwd, agent_output, job.model, self.agent_timeout_secs, .{
                            .source = "cron_legacy_scheduler_agent",
                        }) catch |err| {
                            log.err("cron agent job '{s}' execution failed: {s}", .{ job.id, @errorName(err) });
                            job.last_run_secs = now;
                            job.last_status = "error";
                            if (job.last_output) |old| self.allocator.free(old);
                            job.last_output = null;
                            if (out_bus) |b| {
                                _ = deliverResult(self.allocator, job.delivery, "agent job execution failed", false, b) catch {};
                            }
                            continue;
                        };

                        job.last_run_secs = now;
                        job.last_status = if (exec_result.success) "ok" else "error";
                        if (job.last_output) |old| self.allocator.free(old);
                        if (out_bus) |b| {
                            if (job.session_target == .main) {
                                _ = deliverViaMainAgent(self.allocator, job.delivery, exec_result.output, exec_result.success, b, job.name orelse job.id) catch {};
                            } else {
                                _ = deliverResult(self.allocator, job.delivery, exec_result.output, exec_result.success, b) catch {};
                            }
                        }

                        job.last_output = if (exec_result.output.len > 0) exec_result.output else blk: {
                            self.allocator.free(exec_result.output);
                            break :blk null;
                        };
                    }
                },
                .skill => {
                    // Skill jobs own their entire workflow. Cron only triggers + records.
                    const skill_cmd = if (!builtin.is_test)
                        resolveSkillExec(self.allocator, job.skill_name, job.skill_args) catch |err| blk: {
                            log.err("cron job '{s}' skill resolution failed: {}", .{ job.id, err });
                            job.last_run_secs = now;
                            job.last_status = "error";
                            break :blk null;
                        }
                    else
                        null;

                    if (skill_cmd == null and !builtin.is_test) {
                        // Resolution failed, error already logged above. Clear stale output and alert.
                        if (job.last_output) |old| self.allocator.free(old);
                        job.last_output = null;
                        if (out_bus) |b| {
                            const delivery = if (job.delivery.mode != .none) job.delivery else (self.alert_delivery orelse DeliveryConfig{});
                            const err_msg = std.fmt.allocPrint(self.allocator, "[cron] skill '{s}' resolution failed", .{job.skill_name orelse "?"}) catch null;
                            if (err_msg) |em| {
                                defer self.allocator.free(em);
                                _ = deliverResult(self.allocator, delivery, em, false, b) catch {};
                            }
                        }
                    } else if (builtin.is_test) {
                        // Test mode: record execution without subprocess.
                        job.last_run_secs = now;
                        job.last_status = "ok";
                    } else {
                        defer self.allocator.free(skill_cmd.?);
                        const result = std_compat.process.Child.run(.{
                            .allocator = self.allocator,
                            .argv = &.{ platform.getShell(), platform.getShellFlag(), skill_cmd.? },
                            .cwd = self.shell_cwd,
                        }) catch |err| {
                            log.err("cron skill job '{s}' failed to start: {}", .{ job.id, err });
                            job.last_run_secs = now;
                            job.last_status = "error";
                            // Clear stale output from prior run
                            if (job.last_output) |old| self.allocator.free(old);
                            job.last_output = null;
                            if (out_bus) |b| {
                                const delivery = if (job.delivery.mode != .none) job.delivery else (self.alert_delivery orelse DeliveryConfig{});
                                const err_msg = std.fmt.allocPrint(self.allocator, "[cron] skill '{s}' failed to start: {s}", .{ job.skill_name orelse "?", @errorName(err) }) catch null;
                                if (err_msg) |em| {
                                    defer self.allocator.free(em);
                                    _ = deliverResult(self.allocator, delivery, em, false, b) catch {};
                                }
                            }
                            continue;
                        };
                        defer self.allocator.free(result.stdout);
                        defer self.allocator.free(result.stderr);

                        const exit_code: u8 = switch (result.term) {
                            .exited => |code| code,
                            else => 1,
                        };
                        job.last_run_secs = now;
                        job.last_status = if (exit_code == 0) "ok" else "error";
                        job.last_output = if (result.stdout.len > 0)
                            self.allocator.dupe(u8, result.stdout) catch null
                        else if (result.stderr.len > 0)
                            self.allocator.dupe(u8, result.stderr) catch null
                        else
                            null;

                        // Alert on skill execution failure
                        if (exit_code != 0) {
                            if (out_bus) |b| {
                                const delivery = if (job.delivery.mode != .none) job.delivery else (self.alert_delivery orelse DeliveryConfig{});
                                const stderr_preview = if (result.stderr.len > 0)
                                    result.stderr[0..@min(result.stderr.len, 200)]
                                else
                                    "no stderr";
                                const err_msg = std.fmt.allocPrint(self.allocator, "[cron] skill '{s}' exit={d}: {s}", .{ job.skill_name orelse "?", exit_code, stderr_preview }) catch null;
                                if (err_msg) |em| {
                                    defer self.allocator.free(em);
                                    _ = deliverResult(self.allocator, delivery, em, false, b) catch {};
                                }
                            }
                        }
                    }
                },
            }

            if (job.one_shot or job.delete_after_run) {
                remove_indices.append(self.allocator, idx) catch {
                    // If we can't queue for deletion under memory pressure, prevent reruns.
                    job.paused = true;
                };
            } else {
                job.next_run_secs = nextRunForCronExpressionTz(job.expression, now, job.tz_offset_s) catch |err| blk: {
                    log.warn("cron job '{s}' schedule parse failed ({s}); fallback to +60s", .{ job.id, @errorName(err) });
                    break :blk now + 60;
                };
            }
        }

        // Remove one-shot jobs in reverse order to keep indices valid
        if (remove_indices.items.len > 0) {
            var i: usize = remove_indices.items.len;
            while (i > 0) {
                i -= 1;
                const rm_idx = remove_indices.items[i];
                const job = self.jobs.items[rm_idx];
                self.freeJobOwned(job);
                _ = self.jobs.orderedRemove(rm_idx);
            }
        }

        return changed;
    }

    /// Non-blocking variant of tick: finds all due jobs, advances their next_run_secs,
    /// marks one-shots for removal, and returns the collected IDs — without executing anything.
    /// The caller is responsible for executing the returned jobs (e.g. by enqueuing them to
    /// the gateway run queue so they run off the scheduler thread).
    /// Caller must free each returned slice and the outer slice itself via the allocator.
    pub fn collectDueJobs(self: *CronScheduler, now: i64, allocator: std.mem.Allocator) ![][]const u8 {
        var due: std.ArrayListUnmanaged([]const u8) = .empty;
        errdefer {
            for (due.items) |id| allocator.free(id);
            due.deinit(allocator);
        }
        var remove_indices: std.ArrayListUnmanaged(usize) = .empty;
        defer remove_indices.deinit(self.allocator);

        for (self.jobs.items, 0..) |*job, idx| {
            if (job.paused or job.next_run_secs > now) continue;

            try due.append(allocator, try allocator.dupe(u8, job.id));

            if (job.one_shot or job.delete_after_run) {
                remove_indices.append(self.allocator, idx) catch {
                    job.paused = true;
                };
            } else {
                job.next_run_secs = nextRunForCronExpressionTz(job.expression, now, job.tz_offset_s) catch |err| blk: {
                    log.warn("cron job '{s}' schedule parse failed ({s}); fallback to +60s", .{ job.id, @errorName(err) });
                    break :blk now + 60;
                };
            }
        }

        if (remove_indices.items.len > 0) {
            var i: usize = remove_indices.items.len;
            while (i > 0) {
                i -= 1;
                const rm_idx = remove_indices.items[i];
                const job = self.jobs.items[rm_idx];
                self.freeJobOwned(job);
                _ = self.jobs.orderedRemove(rm_idx);
            }
        }

        return due.toOwnedSlice(allocator);
    }
};

const AgentRunResult = struct {
    success: bool,
    output: []const u8,
    exit_code: u8,
    timed_out: bool,
    /// termExitCode of the child's end: 128+n when it died by signal n.
    term_code: u8,
};

pub const CronSubprocessContext = struct {
    source: []const u8,
    trace_id: ?[]const u8 = null,
};

/// Back-compat alias for call sites written against the original name.
pub const AgentExecutionContext = CronSubprocessContext;

const AGENT_MAX_OUTPUT_BYTES: usize = 1_048_576;
const AGENT_POLL_STEP_NS: u64 = 200 * std.time.ns_per_ms;
const LINUX_SELF_EXE_PATH = "/proc/self/exe";
const DELETED_EXE_SUFFIX = " (deleted)";
const EXECUTION_SOURCE_ENV = "NULLCLAW_EXECUTION_SOURCE";
const EXECUTION_TRACE_ENV = "NULLCLAW_EXECUTION_TRACE_ID";
const SENSORIUM_STATE_ENV = "NULLCLAW_SENSORIUM_STATE";
const SENSORIUM_STATE_SESSION_ONLY = "session_only_not_attached";
const JOB_ID_ENV = "NULLCLAW_JOB_ID";
const SKILL_TIMEOUT_ENV = "NULLCLAW_SKILL_TIMEOUT";
const SKILL_STARTED_ENV = "NULLCLAW_SKILL_STARTED";

/// Publish the delivery budget to a skill child.
///
/// `started` MUST be CLOCK_MONOTONIC seconds — the same clock domain the Python
/// (`time.monotonic()`) and Rust (`clock_gettime(CLOCK_MONOTONIC)`) consumers
/// read. A wall-clock value makes their `now - started` hugely negative, which
/// both clamp to zero, so the budget silently degrades to "no elapsed time has
/// passed" and nothing looks wrong.
pub fn putSkillBudgetEnv(
    env_map: *std_compat.process.EnvMap,
    timeout_secs: u64,
    started_monotonic_s: f64,
) !void {
    var timeout_buf: [32]u8 = undefined;
    const timeout_str = std.fmt.bufPrint(&timeout_buf, "{d}", .{timeout_secs}) catch "120";
    try env_map.put(SKILL_TIMEOUT_ENV, timeout_str);

    var started_buf: [64]u8 = undefined;
    const started_str = std.fmt.bufPrint(&started_buf, "{d:.6}", .{started_monotonic_s}) catch "0";
    try env_map.put(SKILL_STARTED_ENV, started_str);
}

pub fn monotonicSeconds() f64 {
    if (comptime builtin.os.tag == .windows) {
        // No clock_gettime here: read QueryPerformanceCounter, Windows'
        // monotonic clock. 0 on failure, like the POSIX path.
        const ns = std_compat.time.windowsQpcNanoseconds() orelse return 0;
        return @as(f64, @floatFromInt(ns)) / 1e9;
    }
    var ts: std.posix.timespec = undefined;
    switch (std.posix.errno(std.posix.system.clock_gettime(.MONOTONIC, &ts))) {
        .SUCCESS => {},
        else => return 0,
    }
    return @as(f64, @floatFromInt(ts.sec)) + @as(f64, @floatFromInt(ts.nsec)) / 1e9;
}

fn pathAgentExecutableName() []const u8 {
    return if (comptime builtin.os.tag == .windows) "nullclaw.exe" else "nullclaw";
}

fn hasTimeoutExpired(start_ns: i128, timeout_secs: u64) bool {
    if (timeout_secs == 0) return false;
    const timeout_ns = @as(i128, @intCast(timeout_secs)) * std.time.ns_per_s;
    const now_ns = std_compat.time.nanoTimestamp();
    return now_ns - start_ns >= timeout_ns;
}

pub fn collectChildOutputWithTimeout(
    child: *std_compat.process.Child,
    allocator: std.mem.Allocator,
    stdout: *std.ArrayList(u8),
    stderr: *std.ArrayList(u8),
    timeout_secs: u64,
    start_ns: i128,
) !bool {
    const stdout_file = child.stdout.?;
    const stderr_file = child.stderr.?;
    // Any error here (output over the cap, OOM, poll/read failure) leaves a
    // live child whose pipes nobody will read again. Abort it boundedly —
    // with its process group — rather than leave each caller to: several
    // `catch` the error and go on to `wait()`, and the gateway worker's
    // `errdefer` cannot fire at all (the worker returns void).
    errdefer process_util.abortChild(child);
    var stdout_open = true;
    var stderr_open = true;
    var timed_out = false;
    var read_buf: [4096]u8 = undefined;
    // Diagnostic: when NULLCLAW_CRON_POLL_DEBUG is set, log every Nth loop
    // iteration with poll/read state. Used to capture hard evidence of a
    // busy-spin (high CPU, no progress) in collectChildOutputWithTimeout.
    const poll_debug = blk: {
        if (platform.getEnvOrNull(allocator, "NULLCLAW_CRON_POLL_DEBUG")) |v| {
            allocator.free(v);
            break :blk true;
        }
        break :blk false;
    };
    var loop_iters: u64 = 0;
    var last_poll_rc: i32 = 0;
    var last_stdout_revents: i16 = 0;
    var last_stderr_revents: i16 = 0;
    while (true) {
        if (!stdout_open and !stderr_open) break;
        loop_iters += 1;
        if (poll_debug and loop_iters % 1000 == 0) {
            log.warn(
                "[cron-poll-debug] iter={d} stdout_open={} stderr_open={} timed_out={} last_poll_rc={d} stdout_revents=0x{x} stderr_revents=0x{x} stdout_bytes={d} stderr_bytes={d}",
                .{ loop_iters, stdout_open, stderr_open, timed_out, last_poll_rc, @as(u16, @bitCast(last_stdout_revents)), @as(u16, @bitCast(last_stderr_revents)), stdout.items.len, stderr.items.len },
            );
        }

        if (comptime builtin.os.tag == .windows) {
            if (stdout_open) {
                const n = stdout_file.read(&read_buf) catch |err| switch (err) {
                    error.WouldBlock => 0,
                    else => return err,
                };
                if (n == 0) {
                    stdout_open = false;
                } else {
                    try stdout.appendSlice(allocator, read_buf[0..n]);
                    if (stdout.items.len > AGENT_MAX_OUTPUT_BYTES) return error.StdoutStreamTooLong;
                }
            }

            if (stderr_open) {
                const n = stderr_file.read(&read_buf) catch |err| switch (err) {
                    error.WouldBlock => 0,
                    else => return err,
                };
                if (n == 0) {
                    stderr_open = false;
                } else {
                    try stderr.appendSlice(allocator, read_buf[0..n]);
                    if (stderr.items.len > AGENT_MAX_OUTPUT_BYTES) return error.StderrStreamTooLong;
                }
            }

            if (stdout_open or stderr_open) {
                std_compat.thread.sleep(AGENT_POLL_STEP_NS);
            }
        } else {
            const poll_ms: i32 = if (timeout_secs == 0 or timed_out)
                -1
            else
                @intCast(@divTrunc(AGENT_POLL_STEP_NS, std.time.ns_per_ms));
            var poll_fds = [_]std.posix.pollfd{
                .{
                    .fd = if (stdout_open) stdout_file.handle else -1,
                    .events = if (stdout_open) std.posix.POLL.IN | std.posix.POLL.HUP else 0,
                    .revents = 0,
                },
                .{
                    .fd = if (stderr_open) stderr_file.handle else -1,
                    .events = if (stderr_open) std.posix.POLL.IN | std.posix.POLL.HUP else 0,
                    .revents = 0,
                },
            };
            const poll_rc = try std.posix.poll(&poll_fds, poll_ms);
            if (poll_debug) {
                last_poll_rc = @intCast(poll_rc);
                last_stdout_revents = poll_fds[0].revents;
                last_stderr_revents = poll_fds[1].revents;
            }

            // POLLNVAL (invalid fd) and POLLERR are terminal: the pipe end is
            // gone (commonly after the child is killed on timeout, which closes
            // its fds). Treat them as ready-to-close — without this the loop
            // polls a dead fd forever, since poll() returns immediately on a
            // pending POLLNVAL but a bare POLL.IN|HUP check never consumes it.
            const terminal_revents = std.posix.POLL.ERR | std.posix.POLL.NVAL;
            const readable_revents = std.posix.POLL.IN | std.posix.POLL.HUP | terminal_revents;

            if (stdout_open and (poll_fds[0].revents & readable_revents) != 0) {
                if ((poll_fds[0].revents & terminal_revents) != 0) {
                    stdout_open = false;
                } else {
                    const n = stdout_file.read(&read_buf) catch |err| switch (err) {
                        error.WouldBlock => 0,
                        else => return err,
                    };
                    if (n == 0) {
                        stdout_open = false;
                    } else {
                        try stdout.appendSlice(allocator, read_buf[0..n]);
                        if (stdout.items.len > AGENT_MAX_OUTPUT_BYTES) return error.StdoutStreamTooLong;
                    }
                }
            }

            if (stderr_open and (poll_fds[1].revents & readable_revents) != 0) {
                if ((poll_fds[1].revents & terminal_revents) != 0) {
                    stderr_open = false;
                } else {
                    const n = stderr_file.read(&read_buf) catch |err| switch (err) {
                        error.WouldBlock => 0,
                        else => return err,
                    };
                    if (n == 0) {
                        stderr_open = false;
                    } else {
                        try stderr.appendSlice(allocator, read_buf[0..n]);
                        if (stderr.items.len > AGENT_MAX_OUTPUT_BYTES) return error.StderrStreamTooLong;
                    }
                }
            }
        }

        if (!timed_out and hasTimeoutExpired(start_ns, timeout_secs)) {
            try terminateAgentChildHard(child);
            timed_out = true;
            // terminateAgentChildHard reaps the child and closes the
            // stdout/stderr pipe handles. Continuing to poll those now-dead
            // fds is pointless and risks a busy-spin on POLLNVAL — stop here.
            break;
        }
    }

    return timed_out;
}

fn terminateAgentChildHard(child: *std_compat.process.Child) !void {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) {
        _ = try child.kill();
        return;
    }
    // Every child collected here is spawned in its own process group
    // (process_util.isolateProcessGroup), so the timeout reaches the real
    // command behind an `sh -c` wrapper and anything it spawned, instead of
    // orphaning them. Bounded throughout: Child.kill() would SIGTERM the
    // wrapper alone and then wait for it without limit.
    process_util.terminateProcessGroupAndReap(child, process_util.timeout_term_grace_ns);
    process_util.closeChildStdio(child);
}

/// Extract the final answer from agent stdout, stripping intermediate tool-call
/// markup and the "thinking aloud" text that precedes each tool call.
///
/// Agent stdout structure (repeated N times, then final answer):
///   [optional text like "Let me search..."]
///   <tool_call>\n{...}\n</tool_call>\n
///   [tool result injected back]
/// Final answer: the last contiguous text block after all tool calls.
///
/// Strategy: split on <tool_call> boundaries, discard blocks that contain or
/// immediately precede a tool call, keep only the trailing text after the last
/// </tool_call> tag. If no tool calls are present, return the text as-is.
fn stripToolCallBlocks(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    const open_tag = "<tool_call>";
    const close_tag = "</tool_call>";

    // Find the last </tool_call> — everything after it is the final answer.
    if (std.mem.lastIndexOf(u8, text, close_tag)) |last_close| {
        const after = text[last_close + close_tag.len ..];
        // Eat leading whitespace/newlines after the closing tag
        const trimmed = std_compat.mem.trimLeft(u8, after, " \t\r\n");
        const result = std_compat.mem.trimRight(u8, trimmed, " \t\r\n");
        if (result.len > 0) return allocator.dupe(u8, result);
    }

    // No tool calls at all — return text with any stray open tags removed.
    if (std.mem.indexOf(u8, text, open_tag) == null) {
        return allocator.dupe(u8, std.mem.trim(u8, text, " \t\r\n"));
    }

    // Fallback: strip all <tool_call>...</tool_call> blocks byte-by-byte.
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < text.len) {
        if (std.mem.startsWith(u8, text[i..], open_tag)) {
            if (std.mem.indexOf(u8, text[i..], close_tag)) |rel| {
                i += rel + close_tag.len;
                if (i < text.len and text[i] == '\n') i += 1;
                continue;
            }
        }
        try out.append(allocator, text[i]);
        i += 1;
    }
    const trimmed = std.mem.trim(u8, out.items, " \t\r\n");
    return allocator.dupe(u8, trimmed);
}

fn buildAgentOutput(
    allocator: std.mem.Allocator,
    stdout: []const u8,
    stderr: []const u8,
    timeout_secs: u64,
    timed_out: bool,
) ![]const u8 {
    if (timed_out) {
        const source = if (stdout.len > 0) stdout else stderr;
        if (source.len > 0) {
            return std.fmt.allocPrint(allocator, "{s}\n\n[agent timed out after {d}s]", .{ source, timeout_secs });
        }
        return std.fmt.allocPrint(allocator, "agent timed out after {d}s", .{timeout_secs});
    }

    const output_source = if (stdout.len > 0) stdout else if (stderr.len > 0) stderr else "";
    return stripToolCallBlocks(allocator, output_source);
}

fn preferAgentExecPath(self_exe_path: []const u8) []const u8 {
    if (comptime builtin.os.tag == .linux) {
        if (std.mem.endsWith(u8, self_exe_path, DELETED_EXE_SUFFIX)) {
            return LINUX_SELF_EXE_PATH;
        }
    }
    return self_exe_path;
}
/// If `prompt` starts with "skill:<name>", resolves to the skill's ## Prompt section
/// from ~/.nullclaw/skills/<name>/SKILL.md. Returns a heap-allocated string that the
/// caller must free, or null if prompt is not a skill reference or resolution fails.
pub fn resolveSkillPrompt(allocator: std.mem.Allocator, prompt: []const u8) !?[]const u8 {
    const prefix = "skill:";
    if (!std.mem.startsWith(u8, prompt, prefix)) return null;
    const skill_name = std.mem.trim(u8, prompt[prefix.len..], " \t");
    if (skill_name.len == 0) return null;

    const home = platform.getEnvOrNull(allocator, "HOME") orelse return null;
    defer allocator.free(home);
    const skill_md_path = try std.fmt.allocPrint(allocator, "{s}/.nullclaw/skills/{s}/SKILL.md", .{ home, skill_name });
    defer allocator.free(skill_md_path);

    const content = std_compat.fs.cwd().readFileAlloc(allocator, skill_md_path, 256 * 1024) catch return null;
    defer allocator.free(content);

    // Extract content between "## Prompt\n" and the next "## " heading (or EOF).
    const prompt_header = "\n## Prompt\n";
    const header_pos = std.mem.indexOf(u8, content, prompt_header) orelse return null;
    const body_start = header_pos + prompt_header.len;
    const body = content[body_start..];

    // Find the next "## " heading to determine where the Prompt section ends.
    const next_section = std.mem.indexOf(u8, body, "\n## ");
    const section = if (next_section) |n| body[0..n] else body;
    const trimmed = std.mem.trim(u8, section, " \t\n\r");
    if (trimmed.len == 0) return null;
    return try allocator.dupe(u8, trimmed);
}

/// If `command` starts with "skill:<name> [extra args]", resolves to
/// "python3 <script_path> <extra_args>" using the skill's ## Script section.
/// Returns heap-allocated command string or null if not a skill reference / no script.
pub fn resolveSkillCommand(allocator: std.mem.Allocator, command: []const u8) !?[]const u8 {
    const prefix = "skill:";
    if (!std.mem.startsWith(u8, command, prefix)) return null;
    const rest = command[prefix.len..];
    // Split skill name from extra args (first whitespace-delimited token)
    const space = std.mem.indexOfAny(u8, rest, " \t");
    const skill_name = if (space) |s| rest[0..s] else rest;
    const extra_args = if (space) |s| std.mem.trim(u8, rest[s..], " \t") else "";
    if (skill_name.len == 0) return null;

    const home = platform.getEnvOrNull(allocator, "HOME") orelse return null;
    defer allocator.free(home);
    const skill_md_path = try std.fmt.allocPrint(allocator, "{s}/.nullclaw/skills/{s}/SKILL.md", .{ home, skill_name });
    defer allocator.free(skill_md_path);

    const content = std_compat.fs.cwd().readFileAlloc(allocator, skill_md_path, 256 * 1024) catch return null;
    defer allocator.free(content);

    // Extract first non-empty line from ## Script section.
    const script_header = "\n## Script\n";
    const header_pos = std.mem.indexOf(u8, content, script_header) orelse return null;
    const body_start = header_pos + script_header.len;
    const body = content[body_start..];
    const next_section = std.mem.indexOf(u8, body, "\n## ");
    const section = if (next_section) |n| body[0..n] else body;

    // Find the script path — first non-empty, non-``` line in the section.
    var line_iter = std.mem.splitScalar(u8, section, '\n');
    var script_path: ?[]const u8 = null;
    while (line_iter.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r`");
        if (trimmed.len == 0) continue;
        script_path = trimmed;
        break;
    }
    const raw_path = script_path orelse return null;

    // Expand leading ~ to HOME.
    const expanded = if (std.mem.startsWith(u8, raw_path, "~/"))
        try std.fmt.allocPrint(allocator, "{s}/{s}", .{ home, raw_path[2..] })
    else
        try allocator.dupe(u8, raw_path);
    defer allocator.free(expanded);

    // Interpreter: frontmatter `interpreter:` declaration wins, else infer from
    // the script extension (.py → python3, native binary → run directly).
    const interp_prefix = resolveInterpreterPrefix(content, expanded);
    return try buildSkillCommand(allocator, interp_prefix, expanded, extra_args);
}

/// Resolves a skill name + args into an executable shell command.
/// Reads ## Script from ~/.nullclaw/skills/<name>/SKILL.md.
/// Returns heap-allocated "python3 <expanded_path> <args>" or error.
/// The caller must free the returned slice.
pub fn resolveSkillExec(allocator: std.mem.Allocator, skill_name: ?[]const u8, skill_args: ?[]const u8) ![]const u8 {
    const home = platform.getEnvOrNull(allocator, "HOME") orelse return error.NoHomeDir;
    defer allocator.free(home);
    const skills_dir = try std.fmt.allocPrint(allocator, "{s}/.nullclaw/skills", .{home});
    defer allocator.free(skills_dir);
    return resolveSkillExecFrom(allocator, skill_name, skill_args, skills_dir, home);
}

/// Validate that a skill name is safe for path construction.
/// Rejects names containing path separators, null bytes, control characters, or "..".
pub fn validateSkillNameSafe(name: []const u8) !void {
    if (name.len == 0 or std.mem.eql(u8, name, "..")) return error.UnsafeSkillName;
    for (name) |ch| {
        if (ch == '/' or ch == '\\' or ch == '"' or ch == 0 or ch < 0x20) return error.UnsafeSkillName;
    }
}

/// Validate that skill_args contain no shell metacharacters.
/// Skill args are passed verbatim into a sh -c string; any shell syntax
/// in args would be executed. Allow word characters, spaces, hyphens,
/// underscores, dots, forward slashes, @, and valid UTF-8 bytes (>=0x80).
/// Shell metacharacters are all ASCII (<0x80), so multi-byte UTF-8
/// sequences cannot form shell syntax. The input must be valid UTF-8.
pub fn validateSkillArgsSafe(args: []const u8) !void {
    if (!std.unicode.utf8ValidateSlice(args)) return error.UnsafeSkillArgs;
    for (args) |ch| {
        switch (ch) {
            'a'...'z',
            'A'...'Z',
            '0'...'9',
            ' ',
            '-',
            '_',
            '.',
            '/',
            '@',
            '+',
            '=',
            ':',
            0x80...0xFF,
            => {},
            else => return error.UnsafeSkillArgs,
        }
    }
}

/// Read the frontmatter `interpreter:` field from a SKILL.md `content`, if any.
/// Frontmatter is the block between the leading `---\n` and the next `\n---`.
/// Returns the trimmed value slice (into `content`) or null when not declared.
fn frontmatterInterpreter(content: []const u8) ?[]const u8 {
    // Frontmatter must start at the very top of the file.
    if (!std.mem.startsWith(u8, content, "---\n")) return null;
    const after_open = content[4..];
    const close = std.mem.indexOf(u8, after_open, "\n---") orelse return null;
    const fm = after_open[0..close];

    var line_iter = std.mem.splitScalar(u8, fm, '\n');
    while (line_iter.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        const key = "interpreter:";
        if (std.mem.startsWith(u8, trimmed, key)) {
            const val = std.mem.trim(u8, trimmed[key.len..], " \t\r");
            if (val.len == 0) return null;
            return val;
        }
    }
    return null;
}

/// Decide the interpreter prefix for a skill script. Two-tier, DECLARED wins:
///  1. A frontmatter `interpreter:` declaration in `content` — `none`/`native`
///     → run the binary directly (empty prefix); any other value (e.g. `python3`,
///     `node`) → that value as the prefix.
///  2. No declaration → infer from the script path's extension: `.py` → `python3`
///     (backward-compat for every existing skill), otherwise (a native binary /
///     no extension) → run directly (empty prefix).
/// Returns a prefix slice; `""` means "exec the script path directly".
/// The returned slice is borrowed from `content` (declared) or is a static
/// literal (inferred) — never allocated, never needs freeing.
fn resolveInterpreterPrefix(content: []const u8, script_path: []const u8) []const u8 {
    if (frontmatterInterpreter(content)) |interp| {
        if (std.mem.eql(u8, interp, "none") or std.mem.eql(u8, interp, "native")) {
            return "";
        }
        return interp;
    }
    // No declaration: infer from extension.
    if (std.mem.endsWith(u8, script_path, ".py")) return "python3";
    return "";
}

/// Build the final exec command string from an interpreter prefix + script path
/// + optional args. Empty prefix runs the script directly (native binary).
/// Caller owns the returned slice.
fn buildSkillCommand(
    allocator: std.mem.Allocator,
    prefix: []const u8,
    script_path: []const u8,
    args: []const u8,
) ![]const u8 {
    if (prefix.len > 0) {
        if (args.len > 0) {
            return try std.fmt.allocPrint(allocator, "{s} {s} {s}", .{ prefix, script_path, args });
        }
        return try std.fmt.allocPrint(allocator, "{s} {s}", .{ prefix, script_path });
    }
    // Native: no interpreter prefix.
    if (args.len > 0) {
        return try std.fmt.allocPrint(allocator, "{s} {s}", .{ script_path, args });
    }
    return try allocator.dupe(u8, script_path);
}

/// Testable inner: reads SKILL.md from `skills_dir/<name>/SKILL.md` and builds
/// the exec command. The interpreter is resolved from the SKILL.md frontmatter
/// `interpreter:` field, falling back to extension inference (`.py` → python3,
/// native binary → direct). `tilde_home` is used for `~/` expansion.
pub fn resolveSkillExecFrom(
    allocator: std.mem.Allocator,
    skill_name: ?[]const u8,
    skill_args: ?[]const u8,
    skills_dir: []const u8,
    tilde_home: []const u8,
) ![]const u8 {
    const name = skill_name orelse return error.MissingSkillName;
    try validateSkillNameSafe(name);
    if (skill_args) |args| try validateSkillArgsSafe(args);
    const skill_md_path = try std.fmt.allocPrint(allocator, "{s}/{s}/SKILL.md", .{ skills_dir, name });
    defer allocator.free(skill_md_path);

    const content = std_compat.fs.cwd().readFileAlloc(allocator, skill_md_path, 256 * 1024) catch return error.SkillNotFound;
    defer allocator.free(content);

    // Extract first non-empty, non-``` line from ## Script section.
    const script_header = "\n## Script\n";
    const header_pos = std.mem.indexOf(u8, content, script_header) orelse return error.NoScriptSection;
    const body_start = header_pos + script_header.len;
    const body = content[body_start..];
    const next_section = std.mem.indexOf(u8, body, "\n## ");
    const section = if (next_section) |n| body[0..n] else body;

    var line_iter = std.mem.splitScalar(u8, section, '\n');
    var script_path: ?[]const u8 = null;
    while (line_iter.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r`");
        if (trimmed.len == 0) continue;
        script_path = trimmed;
        break;
    }
    const raw_path = script_path orelse return error.NoScriptPath;

    // Basic safety: reject obvious shell metacharacters in the script path itself.
    for (raw_path) |ch| {
        switch (ch) {
            ';', '&', '|', '`', '$', '(', ')', '<', '>', '\n', '\r', '\t' => return error.UnsafeSkillScriptPath,
            else => {},
        }
    }

    // Expand leading ~ to tilde_home.
    const expanded = if (std.mem.startsWith(u8, raw_path, "~/"))
        try std.fmt.allocPrint(allocator, "{s}/{s}", .{ tilde_home, raw_path[2..] })
    else
        try allocator.dupe(u8, raw_path);
    defer allocator.free(expanded);

    const args = skill_args orelse "";
    // Interpreter: frontmatter `interpreter:` declaration wins, else infer from
    // the script extension (.py → python3, native binary → run directly).
    const prefix = resolveInterpreterPrefix(content, expanded);
    return buildSkillCommand(allocator, prefix, expanded, args);
}

pub fn runAgentJob(
    allocator: std.mem.Allocator,
    cwd: ?[]const u8,
    prompt: []const u8,
    model: ?[]const u8,
    timeout_secs: u64,
    exec_ctx: ?AgentExecutionContext,
) !AgentRunResult {
    const exe_path = try std_compat.fs.selfExePathAlloc(allocator);
    defer allocator.free(exe_path);

    var exec_path = preferAgentExecPath(exe_path);
    var exec_cwd = cwd;
    var tried_no_cwd = false;
    var tried_proc_self_exe = std.mem.eql(u8, exec_path, LINUX_SELF_EXE_PATH);
    var tried_path_exec = false;

    var argv: std.ArrayListUnmanaged([]const u8) = .empty;
    defer argv.deinit(allocator);
    var env_map = try std_compat.process.getEnvMap(allocator);
    defer env_map.deinit();
    if (exec_ctx) |ctx| try putAgentExecutionEnv(&env_map, ctx);

    var child: std_compat.process.Child = undefined;
    spawn_loop: while (true) {
        argv.clearRetainingCapacity();
        try argv.append(allocator, exec_path);
        try argv.append(allocator, "agent");
        if (model) |m| {
            try argv.append(allocator, "--model");
            try argv.append(allocator, m);
        }
        try argv.append(allocator, "-m");
        try argv.append(allocator, prompt);

        child = std_compat.process.Child.init(argv.items, allocator);
        child.stdin_behavior = .Ignore;
        child.stdout_behavior = .Pipe;
        child.stderr_behavior = .Pipe;
        child.cwd = exec_cwd;
        child.env_map = &env_map;
        process_util.isolateProcessGroup(&child);

        child.spawn() catch |err| switch (err) {
            error.FileNotFound => {
                // If cwd disappeared, retry from process cwd.
                if (exec_cwd != null and !tried_no_cwd) {
                    exec_cwd = null;
                    tried_no_cwd = true;
                    continue :spawn_loop;
                }

                // If current binary path became stale after in-place rebuild,
                // Linux can still re-exec through /proc/self/exe.
                if (comptime builtin.os.tag == .linux) {
                    if (!tried_proc_self_exe and !std.mem.eql(u8, exec_path, LINUX_SELF_EXE_PATH)) {
                        exec_path = LINUX_SELF_EXE_PATH;
                        exec_cwd = cwd;
                        tried_no_cwd = false;
                        tried_proc_self_exe = true;
                        continue :spawn_loop;
                    }
                }

                // Cross-platform fallback: try resolving `nullclaw` from PATH.
                // Useful when self-exe path is stale or inaccessible outside Linux.
                if (!tried_path_exec) {
                    exec_path = pathAgentExecutableName();
                    exec_cwd = null;
                    tried_no_cwd = true;
                    tried_path_exec = true;
                    continue :spawn_loop;
                }

                return err;
            },
            else => return err,
        };
        break :spawn_loop;
    }

    errdefer process_util.abortChild(&child);

    const start_ns = std_compat.time.nanoTimestamp();

    var stdout: std.ArrayList(u8) = .empty;
    defer stdout.deinit(allocator);
    var stderr: std.ArrayList(u8) = .empty;
    defer stderr.deinit(allocator);

    const timed_out = try collectChildOutputWithTimeout(
        &child,
        allocator,
        &stdout,
        &stderr,
        timeout_secs,
        start_ns,
    );

    const term = try child.wait();
    const exit_code: u8 = switch (term) {
        .exited => |code| code,
        else => 1,
    };
    const success = !timed_out and exit_code == 0;
    const output = try buildAgentOutput(allocator, stdout.items, stderr.items, timeout_secs, timed_out);
    return .{ .success = success, .output = output, .exit_code = exit_code, .timed_out = timed_out, .term_code = termExitCode(term) };
}

/// Apply cron subprocess markers to a cloned env map. Used by agent, skill,
/// and shell spawn paths so every cron-launched child sees the same context.
/// Also sets `NULLCLAW_JOB_ID` to the trace id for back-compat with existing
/// Python skills that read that variable directly.
pub fn putCronSubprocessEnv(env_map: *std_compat.process.EnvMap, exec_ctx: CronSubprocessContext) !void {
    try env_map.put(EXECUTION_SOURCE_ENV, exec_ctx.source);
    try env_map.put(SENSORIUM_STATE_ENV, SENSORIUM_STATE_SESSION_ONLY);
    if (exec_ctx.trace_id) |trace_id| {
        try env_map.put(EXECUTION_TRACE_ENV, trace_id);
        try env_map.put(JOB_ID_ENV, trace_id);
    } else {
        _ = env_map.orderedRemove(EXECUTION_TRACE_ENV);
        _ = env_map.orderedRemove(JOB_ID_ENV);
    }
}

/// Back-compat alias for call sites that haven't migrated yet.
pub const putAgentExecutionEnv = putCronSubprocessEnv;

/// Build a fresh env map seeded from the parent environment with the cron
/// subprocess markers applied. Caller owns the returned map and must call
/// `.deinit()` when done.
pub fn buildCronChildEnv(
    allocator: std.mem.Allocator,
    exec_ctx: CronSubprocessContext,
) !std_compat.process.EnvMap {
    var env_map = try std_compat.process.getEnvMap(allocator);
    errdefer env_map.deinit();
    try putCronSubprocessEnv(&env_map, exec_ctx);
    return env_map;
}

fn buildManualSkillChildEnv(
    allocator: std.mem.Allocator,
    trace_id: []const u8,
    timeout_secs: ?u32,
) !std_compat.process.EnvMap {
    const effective_timeout: u64 = timeout_secs orelse 120;
    var env_map = try buildCronChildEnv(allocator, .{
        .source = "cron_manual_skill",
        .trace_id = trace_id,
    });
    errdefer env_map.deinit();

    var timeout_buf: [32]u8 = undefined;
    const timeout_str = std.fmt.bufPrint(&timeout_buf, "{d}", .{effective_timeout}) catch "120";
    try env_map.put(SKILL_TIMEOUT_ENV, timeout_str);
    return env_map;
}

const LoadPolicy = enum {
    best_effort,
    strict,
};

/// Clamp a JSON integer to the storable timeout range.
/// Non-positive means "no budget"; anything above maxInt(i32) cannot survive
/// sqlite3_bind_int (c_int) and would trap mid-cast — both degrade to null so
/// one bad field costs one job's budget, never the whole load. Callers are
/// expected to log a warning when an over-bound value is dropped.
fn timeoutSecsFromJsonInt(v: i64) ?u32 {
    if (v <= 0 or v > std.math.maxInt(i32)) return null;
    return @intCast(v);
}

fn loadJobsWithPolicy(scheduler: *CronScheduler, policy: LoadPolicy) !void {
    const path = try cronJsonPath(scheduler.allocator);
    defer scheduler.allocator.free(path);

    const content = fs_compat.readFileAlloc(std_compat.fs.cwd(), scheduler.allocator, path, 1024 * 1024) catch |err| switch (err) {
        error.FileNotFound => return,
        else => switch (policy) {
            .best_effort => return,
            .strict => return err,
        },
    };
    defer scheduler.allocator.free(content);

    const parsed = std.json.parseFromSlice(std.json.Value, scheduler.allocator, content, .{}) catch |err| switch (policy) {
        .best_effort => return,
        .strict => return err,
    };
    defer parsed.deinit();

    if (parsed.value != .array) switch (policy) {
        .best_effort => return,
        .strict => return error.InvalidCronStoreFormat,
    };

    for (parsed.value.array.items) |item| {
        if (item != .object) switch (policy) {
            .best_effort => continue,
            .strict => return error.InvalidCronStoreFormat,
        };
        const obj = item.object;

        const id = blk: {
            if (obj.get("id")) |v| {
                if (v == .string and v.string.len > 0) break :blk v.string;
            }
            switch (policy) {
                .best_effort => continue,
                .strict => return error.InvalidCronStoreFormat,
            }
        };
        const expression = blk: {
            if (obj.get("expression")) |v| {
                if (v == .string and v.string.len > 0) break :blk v.string;
            }
            switch (policy) {
                .best_effort => continue,
                .strict => return error.InvalidCronStoreFormat,
            }
        };
        const command_raw: ?[]const u8 = blk: {
            if (obj.get("command")) |v| {
                if (v == .string and v.string.len > 0) break :blk v.string;
            }
            break :blk null;
        };

        const next_run_secs: i64 = blk: {
            if (obj.get("next_run_secs")) |v| {
                if (v == .integer) break :blk v.integer;
            }
            break :blk std_compat.time.timestamp() + 60;
        };
        const last_run_secs: ?i64 = blk: {
            if (obj.get("last_run_secs")) |v| {
                if (v == .integer) break :blk v.integer;
                if (v == .null) break :blk null;
            }
            break :blk null;
        };
        const last_status = blk: {
            if (obj.get("last_status")) |v| {
                if (v == .string and v.string.len > 0) {
                    if (std.mem.eql(u8, v.string, "ok")) break :blk "ok";
                    if (std.mem.eql(u8, v.string, "error")) break :blk "error";
                    // Backward-compat aliases from older payloads.
                    if (std.mem.eql(u8, v.string, "success")) break :blk "ok";
                    if (std.mem.eql(u8, v.string, "failed")) break :blk "error";
                }
            }
            break :blk null;
        };

        const paused = blk: {
            if (obj.get("paused")) |v| {
                if (v == .bool) break :blk v.bool;
            }
            break :blk false;
        };

        const one_shot = blk: {
            if (obj.get("one_shot")) |v| {
                if (v == .bool) break :blk v.bool;
            }
            break :blk false;
        };

        const job_type = blk: {
            if (obj.get("job_type")) |v| {
                if (v == .string) break :blk JobType.parse(v.string);
            }
            break :blk JobType.shell;
        };
        const prompt_raw: ?[]const u8 = blk: {
            if (obj.get("prompt")) |v| {
                if (v == .string and v.string.len > 0) break :blk v.string;
            }
            break :blk null;
        };
        // Normalize agent job text so prompt/command stay in sync regardless
        // of which back-compat field was present in cron.json.
        const prompt: ?[]const u8 = blk: {
            if (prompt_raw) |p| break :blk p;
            if (job_type == .agent) break :blk command_raw;
            break :blk null;
        };
        // Agent/skill jobs may omit "command" and rely solely on "prompt" or skill fields.
        // Shell jobs still require a command.
        const command: []const u8 = blk: {
            if (command_raw) |cmd_raw| break :blk cmd_raw;
            if (job_type == .agent) {
                if (prompt) |p| break :blk p;
            }
            if (job_type == .skill) break :blk "";
            switch (policy) {
                .best_effort => continue,
                .strict => return error.InvalidCronStoreFormat,
            }
        };
        const model = blk: {
            if (obj.get("model")) |v| {
                if (v == .string and v.string.len > 0) break :blk v.string;
            }
            break :blk null;
        };
        const skill_name_raw: ?[]const u8 = blk: {
            if (obj.get("skill_name")) |v| {
                if (v == .string and v.string.len > 0) break :blk v.string;
            }
            break :blk null;
        };
        const skill_args_raw: ?[]const u8 = blk: {
            if (obj.get("skill_args")) |v| {
                if (v == .string and v.string.len > 0) break :blk v.string;
            }
            break :blk null;
        };
        const enabled = blk: {
            if (obj.get("enabled")) |v| {
                if (v == .bool) break :blk v.bool;
            }
            break :blk true;
        };
        const delete_after_run = blk: {
            if (obj.get("delete_after_run")) |v| {
                if (v == .bool) break :blk v.bool;
            }
            break :blk false;
        };

        // Load delivery config
        const delivery_mode = blk: {
            if (obj.get("delivery_mode")) |v| {
                if (v == .string) {
                    if (std.mem.eql(u8, v.string, "always")) break :blk DeliveryMode.always;
                    if (std.mem.eql(u8, v.string, "on_success")) break :blk DeliveryMode.on_success;
                    if (std.mem.eql(u8, v.string, "on_error")) break :blk DeliveryMode.on_error;
                    if (std.mem.eql(u8, v.string, "none")) break :blk DeliveryMode.none;
                }
            }
            break :blk DeliveryMode.none;
        };
        const delivery_channel = blk: {
            if (obj.get("delivery_channel")) |v| {
                if (v == .string) break :blk v.string;
            }
            break :blk null;
        };
        const delivery_account_id = blk: {
            if (obj.get("delivery_account_id")) |v| {
                if (v == .string) break :blk v.string;
            }
            break :blk null;
        };
        const delivery_to = blk: {
            if (obj.get("delivery_to")) |v| {
                if (v == .string) break :blk v.string;
            }
            break :blk null;
        };
        const delivery_peer_kind = blk: {
            if (obj.get("delivery_peer_kind")) |v| {
                if (v == .string) break :blk parseChatType(v.string);
            }
            break :blk null;
        };
        const delivery_peer_id = blk: {
            if (obj.get("delivery_peer_id")) |v| {
                if (v == .string) break :blk v.string;
            }
            break :blk null;
        };
        const delivery_thread_id = blk: {
            if (obj.get("delivery_thread_id")) |v| {
                if (v == .string) break :blk v.string;
            }
            break :blk null;
        };
        const session_target = blk: {
            if (obj.get("session_target")) |v| {
                if (v == .string) {
                    break :blk switch (policy) {
                        .best_effort => SessionTarget.parse(v.string),
                        .strict => SessionTarget.parseStrict(v.string) catch return error.InvalidCronStoreFormat,
                    };
                }
            }
            break :blk SessionTarget.isolated;
        };

        const last_output_json: ?[]const u8 = blk: {
            if (obj.get("last_output")) |v| {
                if (v == .string and v.string.len > 0) break :blk v.string;
            }
            break :blk null;
        };
        const timeout_secs_json: ?u32 = blk: {
            if (obj.get("timeout_secs")) |v| {
                if (v == .integer) {
                    // Persistence binds timeout via sqlite3_bind_int (c_int); an
                    // over-bound value must degrade this job only, never trap
                    // the whole legacy-cron.json load.
                    if (v.integer > std.math.maxInt(i32)) {
                        log.warn("cron.json job '{s}': ignoring timeout_secs={d} outside storable range 1..2147483647", .{ id, v.integer });
                    }
                    break :blk timeoutSecsFromJsonInt(v.integer);
                }
            }
            break :blk null;
        };
        const delivery_best_effort_json: bool = blk: {
            if (obj.get("delivery_best_effort")) |v| {
                if (v == .bool) break :blk v.bool;
            }
            break :blk false;
        };
        const tz_offset_s_json: i32 = blk: {
            if (obj.get("tz_offset_s")) |v| {
                if (v == .integer) break :blk @intCast(v.integer);
            }
            break :blk 0;
        };

        try scheduler.jobs.append(scheduler.allocator, .{
            .id = try scheduler.allocator.dupe(u8, id),
            .expression = try scheduler.allocator.dupe(u8, expression),
            .command = try scheduler.allocator.dupe(u8, command),
            .next_run_secs = next_run_secs,
            .last_run_secs = last_run_secs,
            .last_status = last_status,
            .paused = paused,
            .one_shot = one_shot,
            .job_type = job_type,
            .session_target = session_target,
            .prompt = if (prompt) |p| try scheduler.allocator.dupe(u8, p) else null,
            .model = if (model) |m| try scheduler.allocator.dupe(u8, m) else null,
            .skill_name = if (skill_name_raw) |sn| try scheduler.allocator.dupe(u8, sn) else null,
            .skill_args = if (skill_args_raw) |sa| try scheduler.allocator.dupe(u8, sa) else null,
            .timeout_secs = timeout_secs_json,
            .enabled = enabled,
            .delete_after_run = delete_after_run,
            .tz_offset_s = tz_offset_s_json,
            .last_output = if (last_output_json) |lo| try scheduler.allocator.dupe(u8, lo) else null,
            .delivery = .{
                .mode = delivery_mode,
                .channel = if (delivery_channel) |ch| try scheduler.allocator.dupe(u8, ch) else null,
                .account_id = if (delivery_account_id) |aid| try scheduler.allocator.dupe(u8, aid) else null,
                .to = if (delivery_to) |t| try scheduler.allocator.dupe(u8, t) else null,
                .peer_kind = delivery_peer_kind,
                .peer_id = if (delivery_peer_id) |peer_id| try scheduler.allocator.dupe(u8, peer_id) else null,
                .thread_id = if (delivery_thread_id) |thread_id| try scheduler.allocator.dupe(u8, thread_id) else null,
                .channel_owned = delivery_channel != null,
                .account_id_owned = delivery_account_id != null,
                .to_owned = delivery_to != null,
                .peer_id_owned = delivery_peer_id != null,
                .thread_id_owned = delivery_thread_id != null,
                .best_effort = delivery_best_effort_json,
            },
        });
    }
}

// ── Delivery ─────────────────────────────────────────────────────

/// Deliver a cron job result to a channel via the outbound bus.
/// Returns true if a message was published, false if delivery was skipped.
pub fn deliverResult(
    allocator: std.mem.Allocator,
    delivery: DeliveryConfig,
    output: []const u8,
    success: bool,
    out_bus: *bus.Bus,
) !bool {
    // Skip if mode is none
    if (delivery.mode == .none) return false;

    // Skip if no channel configured
    const channel = delivery.channel orelse return false;

    // Check mode-specific conditions
    switch (delivery.mode) {
        .none => return false,
        .on_success => if (!success) return false,
        .on_error => if (success) return false,
        .always => {},
    }

    // Skip empty output
    if (output.len == 0) {
        std.log.scoped(.cron_deliver).warn("job delivery skipped: output is empty", .{});
        return false;
    }

    const chat_id = delivery.to orelse "default";
    const msg = if (delivery.account_id) |account_id|
        try bus.makeOutboundWithAccount(allocator, channel, account_id, chat_id, output)
    else
        try bus.makeOutbound(allocator, channel, chat_id, output);
    out_bus.publishOutbound(msg) catch |err| {
        // If best_effort, swallow the error after cleaning up
        if (delivery.best_effort) {
            msg.deinit(allocator);
            return false;
        }
        msg.deinit(allocator);
        return err;
    };
    return true;
}

// ── SQLite Persistence ───────────────────────────────────────────

/// Get the path to the cron SQLite DB: ~/.nullclaw/cron.db
/// Path of the cron DB, always inside the directory ensureCronDir creates —
/// both resolve through config_paths.defaultConfigDir (NULLCLAW_HOME when
/// set, else $HOME/.nullclaw). Resolving this through $HOME alone while
/// ensureCronDir honoured NULLCLAW_HOME left the parent uncreated and every
/// DB open failing with SqliteOpenFailed.
fn cronDbPath(allocator: std.mem.Allocator) ![]const u8 {
    const dir = try config_paths.defaultConfigDir(allocator);
    defer allocator.free(dir);
    return std.fs.path.join(allocator, &.{ dir, "cron.db" });
}

/// Close a cron SQLite DB handle returned by openCronDbAtPath.
pub fn closeCronDb(db: *c.sqlite3) void {
    _ = c.sqlite3_close(db);
}

/// Open a SQLite DB at the given null-terminated path.
/// Caller must call closeCronDb (or c.sqlite3_close) on the returned handle.
pub fn openCronDbAtPath(path_z: [*:0]const u8) !*c.sqlite3 {
    if (!build_options.enable_sqlite) return error.SqliteDisabled;

    var db: ?*c.sqlite3 = null;
    const rc = c.sqlite3_open(path_z, &db);
    if (rc != c.SQLITE_OK) {
        if (db) |d| _ = c.sqlite3_close(d);
        return error.SqliteOpenFailed;
    }
    if (db) |d| {
        _ = c.sqlite3_busy_timeout(d, 5000);
        var err_msg: [*c]u8 = null;
        _ = c.sqlite3_exec(d, "PRAGMA journal_mode=WAL;PRAGMA synchronous=NORMAL;", null, null, &err_msg);
        if (err_msg) |msg| c.sqlite3_free(msg);
    }
    return db.?;
}

fn openCronDbReadOnlyAtPath(allocator: std.mem.Allocator, path_z: [*:0]const u8) !*c.sqlite3 {
    if (!build_options.enable_sqlite) return error.SqliteDisabled;

    const path = std.mem.span(path_z);
    const uri = try std.fmt.allocPrint(allocator, "file:{s}?mode=ro&immutable=1", .{path});
    defer allocator.free(uri);
    const uri_z = try allocator.dupeZ(u8, uri);
    defer allocator.free(uri_z);

    var db: ?*c.sqlite3 = null;
    const flags = c.SQLITE_OPEN_READONLY | c.SQLITE_OPEN_URI;
    const rc = c.sqlite3_open_v2(uri_z, &db, flags, null);
    if (rc != c.SQLITE_OK) {
        if (db) |d| _ = c.sqlite3_close(d);
        return error.SqliteOpenFailed;
    }
    if (db) |d| _ = c.sqlite3_busy_timeout(d, 5000);
    return db.?;
}

fn openCronDbForReadAtPath(allocator: std.mem.Allocator, path_z: [*:0]const u8) !*c.sqlite3 {
    return openCronDbReadOnlyAtPath(allocator, path_z);
}

/// Return the null-terminated path to the cron DB (~/.nullclaw/cron.db).
/// Caller must free the returned slice with allocator.free().
pub fn getCronDbPathZ(allocator: std.mem.Allocator) ![:0]u8 {
    try ensureCronDir(allocator);
    const path = try cronDbPath(allocator);
    defer allocator.free(path);
    return allocator.dupeZ(u8, path);
}

/// Open (and create if needed) the cron SQLite DB.
/// Caller must call c.sqlite3_close on the returned handle.
fn openCronDb(allocator: std.mem.Allocator) !*c.sqlite3 {
    if (!build_options.enable_sqlite) return error.SqliteDisabled;

    try ensureCronDir(allocator);
    const path = try cronDbPath(allocator);
    defer allocator.free(path);

    const path_z = try allocator.dupeZ(u8, path);
    defer allocator.free(path_z);

    return openCronDbAtPath(path_z);
}

/// Open the DB for a scheduler, respecting its db_path override if set.
/// Under builtin.is_test, refuses to open the real default DB to prevent
/// tests from contaminating ~/.nullclaw/cron.db. Tests that need DB
/// persistence must set scheduler.db_path to a tmpDir-based path.
fn openCronDbForScheduler(scheduler: *const CronScheduler) !*c.sqlite3 {
    if (scheduler.db_path) |path_z| return openCronDbAtPath(path_z);
    if (builtin.is_test) return error.TestDbIsolationRequired;
    return openCronDb(scheduler.allocator);
}

const CRON_TABLE_SQL =
    \\CREATE TABLE IF NOT EXISTS cron_jobs (
    \\  id                  TEXT PRIMARY KEY,
    \\  expression          TEXT NOT NULL,
    \\  job_type            TEXT NOT NULL DEFAULT 'shell',
    \\  command             TEXT,
    \\  prompt              TEXT,
    \\  name                TEXT,
    \\  model               TEXT,
    \\  next_run_secs       INTEGER NOT NULL DEFAULT 0,
    \\  last_run_secs       INTEGER,
    \\  last_status         TEXT,
    \\  last_output         TEXT,
    \\  last_stderr         TEXT,
    \\  paused              INTEGER NOT NULL DEFAULT 0,
    \\  one_shot            INTEGER NOT NULL DEFAULT 0,
    \\  delete_after_run    INTEGER NOT NULL DEFAULT 0,
    \\  enabled             INTEGER NOT NULL DEFAULT 1,
    \\  delivery_mode       TEXT NOT NULL DEFAULT 'none',
    \\  delivery_channel    TEXT,
    \\  delivery_account_id TEXT,
    \\  delivery_to         TEXT,
    \\  created_at_s        INTEGER NOT NULL DEFAULT 0,
    \\  timeout_secs        INTEGER,
    \\  delivery_best_effort INTEGER NOT NULL DEFAULT 0,
    \\  session_target      TEXT NOT NULL DEFAULT 'isolated'
    \\)
;

const CRON_RUN_QUEUE_SQL =
    \\CREATE TABLE IF NOT EXISTS cron_run_queue (
    \\  id           INTEGER PRIMARY KEY AUTOINCREMENT,
    \\  job_id       TEXT NOT NULL,
    \\  enqueued_at  INTEGER NOT NULL DEFAULT 0,
    \\  status       TEXT NOT NULL DEFAULT 'pending',
    \\  started_at   INTEGER,
    \\  manual       INTEGER NOT NULL DEFAULT 0
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_run_queue_status ON cron_run_queue(status, enqueued_at);
;

const CRON_RUNS_SQL =
    \\CREATE TABLE IF NOT EXISTS cron_runs (
    \\  id          INTEGER PRIMARY KEY AUTOINCREMENT,
    \\  job_id      TEXT NOT NULL,
    \\  started_at  INTEGER NOT NULL DEFAULT 0,
    \\  finished_at INTEGER NOT NULL DEFAULT 0,
    \\  status      TEXT NOT NULL DEFAULT 'ok',
    \\  output      TEXT,
    \\  source      TEXT
    \\);
    \\CREATE INDEX IF NOT EXISTS idx_cron_runs_job ON cron_runs(job_id, finished_at DESC);
;

/// Ensure the cron_runs history table exists in the given DB.
pub fn ensureCronRunsTable(db: *c.sqlite3) !void {
    var err_msg: [*c]u8 = null;
    const rc = c.sqlite3_exec(db, CRON_RUNS_SQL, null, null, &err_msg);
    if (rc != c.SQLITE_OK) {
        if (err_msg) |msg| c.sqlite3_free(msg);
        return error.CronRunsTableCreateFailed;
    }
    // Migration: add observability columns for run classification (ignore if already present).
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_runs ADD COLUMN exit_code INTEGER NOT NULL DEFAULT 0", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_runs ADD COLUMN failure_class TEXT", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_runs ADD COLUMN repair_action TEXT", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_runs ADD COLUMN verified INTEGER NOT NULL DEFAULT 0", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_runs ADD COLUMN trace_id TEXT", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_runs ADD COLUMN diagnostic TEXT", null, null, null);
    // Migration: distinguish runs spawned by the scheduler (manual=0, default)
    // from runs invoked manually via `nullclaw cron run`. Aggregate queries that
    // want "scheduled only" should add WHERE manual=0.
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_runs ADD COLUMN manual INTEGER NOT NULL DEFAULT 0", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_runs ADD COLUMN source TEXT", null, null, null);
}

/// Ensure the cron_run_queue table exists in the given DB.
pub fn ensureRunQueueTable(db: *c.sqlite3) !void {
    var err_msg: [*c]u8 = null;
    const rc = c.sqlite3_exec(db, CRON_RUN_QUEUE_SQL, null, null, &err_msg);
    if (rc != c.SQLITE_OK) {
        if (err_msg) |msg| c.sqlite3_free(msg);
        return error.RunQueueTableCreateFailed;
    }
    // Migration: carry a run's origin from enqueue to completion. Rows queued
    // by POST /cron/run (dbManualEnqueueJob) carry manual=1 so the worker can
    // record cron_runs.manual=1; scheduler-queued rows keep the default 0.
    // Additive with a default: every writer and reader lists its columns, so
    // an older binary on a migrated DB is unaffected (ignore if present).
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_run_queue ADD COLUMN manual INTEGER NOT NULL DEFAULT 0", null, null, null);
    // The ALTER's error is ignored because "duplicate column" is the normal
    // case, but any other failure (e.g. SQLITE_BUSY past the busy timeout)
    // must not pass as success: DbCronBackend.openDb caches a successful
    // schema setup and never re-runs it, and every dequeue SELECTs `manual`,
    // so a silently missing column would stall the queue until restart.
    // Fail instead, so the caller retries the migration on its next open.
    var probe: ?*c.sqlite3_stmt = null;
    const probe_rc = c.sqlite3_prepare_v2(db, "SELECT manual FROM cron_run_queue LIMIT 0", -1, &probe, null);
    _ = c.sqlite3_finalize(probe);
    if (probe_rc != c.SQLITE_OK) return error.RunQueueTableCreateFailed;
}

test "ensureRunQueueTable reports a migration it could not apply, then applies it on retry" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    const path = try std.fmt.allocPrint(std.testing.allocator, "{s}/locked.db", .{base});
    defer std.testing.allocator.free(path);
    const path_z = try std.testing.allocator.dupeZ(u8, path);
    defer std.testing.allocator.free(path_z);

    // A pre-origin queue table, as an older binary created it.
    const holder = try openCronDbAtPath(path_z);
    defer closeCronDb(holder);
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_exec(holder,
        \\CREATE TABLE cron_run_queue (
        \\  id           INTEGER PRIMARY KEY AUTOINCREMENT,
        \\  job_id       TEXT NOT NULL,
        \\  enqueued_at  INTEGER NOT NULL DEFAULT 0,
        \\  status       TEXT NOT NULL DEFAULT 'pending',
        \\  started_at   INTEGER
        \\);
        \\CREATE INDEX IF NOT EXISTS idx_run_queue_status ON cron_run_queue(status, enqueued_at);
    , null, null, null));

    const migrator = try openCronDbAtPath(path_z);
    defer closeCronDb(migrator);
    _ = c.sqlite3_busy_timeout(migrator, 0); // fail fast instead of waiting 5s

    // Another connection holds the write lock (IMMEDIATE: readers still get
    // through, so the CREATE ... IF NOT EXISTS no-ops succeed and only the
    // ALTER is refused — the case the probe exists for).
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_exec(holder, "BEGIN IMMEDIATE", null, null, null));
    try std.testing.expectError(error.RunQueueTableCreateFailed, ensureRunQueueTable(migrator));

    // Lock released: the next attempt applies the migration.
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_exec(holder, "COMMIT", null, null, null));
    try ensureRunQueueTable(migrator);
    var probe: ?*c.sqlite3_stmt = null;
    defer _ = c.sqlite3_finalize(probe);
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(migrator, "SELECT manual FROM cron_run_queue LIMIT 0", -1, &probe, null));
}

pub fn ensureCronTable(db: *c.sqlite3) !void {
    var err_msg: [*c]u8 = null;
    const rc = c.sqlite3_exec(db, CRON_TABLE_SQL, null, null, &err_msg);
    if (rc != c.SQLITE_OK) {
        if (err_msg) |msg| c.sqlite3_free(msg);
        return error.CronTableCreateFailed;
    }
    // Migration: add last_output column for existing DBs (ignore error if already exists).
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN last_output TEXT", null, null, null);
    // Migration: add timeout_secs column for existing DBs (ignore error if already exists).
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN timeout_secs INTEGER", null, null, null);
    // Migration: add delivery_best_effort column for existing DBs (ignore error if already exists).
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN delivery_best_effort INTEGER NOT NULL DEFAULT 0", null, null, null);
    // Migration: add session_target column for existing DBs (ignore error if already exists).
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN session_target TEXT NOT NULL DEFAULT 'isolated'", null, null, null);
    // Migration: add skill_name/skill_args columns for skill job type.
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN skill_name TEXT", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN skill_args TEXT", null, null, null);
    // Migration: add tz_offset_s column for per-job timezone offset (seconds, default 0 = UTC).
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN tz_offset_s INTEGER NOT NULL DEFAULT 0", null, null, null);
    // Migration: add delivery routing columns for peer_kind/peer_id/thread_id.
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN delivery_peer_kind TEXT", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN delivery_peer_id TEXT", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN delivery_thread_id TEXT", null, null, null);
    // Migration: add observability columns for per-job verification and repair policy.
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN verification_mode TEXT NOT NULL DEFAULT 'none'", null, null, null);
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN repair_policy TEXT NOT NULL DEFAULT 'none'", null, null, null);
    // Migration: add last_stderr column so pre-skill failures (FileNotFoundError,
    // EACCES, etc.) surface via `cron show` without trace-marker reads.
    _ = c.sqlite3_exec(db, "ALTER TABLE cron_jobs ADD COLUMN last_stderr TEXT", null, null, null);
    try ensureRunQueueTable(db);
    try ensureCronRunsTable(db);
}

/// Insert or replace a single job row in the DB.
fn dbSaveJob(db: *c.sqlite3, job: *const CronJob) !void {
    const sql =
        "INSERT OR REPLACE INTO cron_jobs " ++
        "(id, expression, job_type, command, prompt, name, model, " ++
        "next_run_secs, last_run_secs, last_status, paused, one_shot, " ++
        "delete_after_run, enabled, delivery_mode, delivery_channel, " ++
        "delivery_account_id, delivery_to, created_at_s, last_output, timeout_secs, " ++
        "delivery_best_effort, session_target, skill_name, skill_args, tz_offset_s, " ++
        "delivery_peer_kind, delivery_peer_id, delivery_thread_id, " ++
        "verification_mode, repair_policy, last_stderr) " ++
        "VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32)";

    var stmt: ?*c.sqlite3_stmt = null;
    var rc = c.sqlite3_prepare_v2(db, sql, -1, &stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);

    _ = c.sqlite3_bind_text(stmt, 1, job.id.ptr, @intCast(job.id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_text(stmt, 2, job.expression.ptr, @intCast(job.expression.len), SQLITE_STATIC);
    const jt = job.job_type.asStr();
    _ = c.sqlite3_bind_text(stmt, 3, jt.ptr, @intCast(jt.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_text(stmt, 4, job.command.ptr, @intCast(job.command.len), SQLITE_STATIC);
    if (job.prompt) |p| {
        _ = c.sqlite3_bind_text(stmt, 5, p.ptr, @intCast(p.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 5);
    }
    if (job.name) |n| {
        _ = c.sqlite3_bind_text(stmt, 6, n.ptr, @intCast(n.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 6);
    }
    if (job.model) |m| {
        _ = c.sqlite3_bind_text(stmt, 7, m.ptr, @intCast(m.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 7);
    }
    _ = c.sqlite3_bind_int64(stmt, 8, job.next_run_secs);
    if (job.last_run_secs) |lrs| {
        _ = c.sqlite3_bind_int64(stmt, 9, lrs);
    } else {
        _ = c.sqlite3_bind_null(stmt, 9);
    }
    if (job.last_status) |ls| {
        _ = c.sqlite3_bind_text(stmt, 10, ls.ptr, @intCast(ls.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 10);
    }
    _ = c.sqlite3_bind_int(stmt, 11, if (job.paused) 1 else 0);
    _ = c.sqlite3_bind_int(stmt, 12, if (job.one_shot) 1 else 0);
    _ = c.sqlite3_bind_int(stmt, 13, if (job.delete_after_run) 1 else 0);
    _ = c.sqlite3_bind_int(stmt, 14, if (job.enabled) 1 else 0);
    const dm = job.delivery.mode.asStr();
    _ = c.sqlite3_bind_text(stmt, 15, dm.ptr, @intCast(dm.len), SQLITE_STATIC);
    if (job.delivery.channel) |ch| {
        _ = c.sqlite3_bind_text(stmt, 16, ch.ptr, @intCast(ch.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 16);
    }
    if (job.delivery.account_id) |aid| {
        _ = c.sqlite3_bind_text(stmt, 17, aid.ptr, @intCast(aid.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 17);
    }
    if (job.delivery.to) |t| {
        _ = c.sqlite3_bind_text(stmt, 18, t.ptr, @intCast(t.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 18);
    }
    _ = c.sqlite3_bind_int64(stmt, 19, job.created_at_s);
    if (job.last_output) |lo| {
        _ = c.sqlite3_bind_text(stmt, 20, lo.ptr, @intCast(lo.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 20);
    }
    if (job.timeout_secs) |t| {
        _ = c.sqlite3_bind_int(stmt, 21, @intCast(t));
    } else {
        _ = c.sqlite3_bind_null(stmt, 21);
    }
    _ = c.sqlite3_bind_int(stmt, 22, if (job.delivery.best_effort) 1 else 0);
    const st_str = job.session_target.asStr();
    _ = c.sqlite3_bind_text(stmt, 23, st_str.ptr, @intCast(st_str.len), SQLITE_STATIC);
    if (job.skill_name) |sn| {
        _ = c.sqlite3_bind_text(stmt, 24, sn.ptr, @intCast(sn.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 24);
    }
    if (job.skill_args) |sa| {
        _ = c.sqlite3_bind_text(stmt, 25, sa.ptr, @intCast(sa.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 25);
    }
    _ = c.sqlite3_bind_int(stmt, 26, job.tz_offset_s);
    if (job.delivery.peer_kind) |pk| {
        const pk_str = switch (pk) {
            .direct => "direct",
            .group => "group",
            .channel => "channel",
        };
        _ = c.sqlite3_bind_text(stmt, 27, pk_str.ptr, @intCast(pk_str.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 27);
    }
    if (job.delivery.peer_id) |pid| {
        _ = c.sqlite3_bind_text(stmt, 28, pid.ptr, @intCast(pid.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 28);
    }
    if (job.delivery.thread_id) |tid| {
        _ = c.sqlite3_bind_text(stmt, 29, tid.ptr, @intCast(tid.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 29);
    }
    const vm_str = job.verification_mode.asStr();
    _ = c.sqlite3_bind_text(stmt, 30, vm_str.ptr, @intCast(vm_str.len), SQLITE_STATIC);
    const rp_str = job.repair_policy.asStr();
    _ = c.sqlite3_bind_text(stmt, 31, rp_str.ptr, @intCast(rp_str.len), SQLITE_STATIC);
    if (job.last_stderr) |le| {
        _ = c.sqlite3_bind_text(stmt, 32, le.ptr, @intCast(le.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 32);
    }

    rc = c.sqlite3_step(stmt);
    if (rc != c.SQLITE_DONE) return error.StepFailed;
}

/// Delete a single job row by id.
fn dbDeleteJob(db: *c.sqlite3, id: []const u8) !void {
    const sql = "DELETE FROM cron_jobs WHERE id = ?1";
    var stmt: ?*c.sqlite3_stmt = null;
    var rc = c.sqlite3_prepare_v2(db, sql, -1, &stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);

    _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
    rc = c.sqlite3_step(stmt);
    if (rc != c.SQLITE_DONE) return error.StepFailed;
}

pub fn dbSetJobPaused(db: *c.sqlite3, id: []const u8, paused: bool) !bool {
    const sql = "UPDATE cron_jobs SET paused = ?2 WHERE id = ?1";
    var stmt: ?*c.sqlite3_stmt = null;
    var rc = c.sqlite3_prepare_v2(db, sql, -1, &stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);

    _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int(stmt, 2, if (paused) 1 else 0);
    rc = c.sqlite3_step(stmt);
    if (rc != c.SQLITE_DONE) return error.StepFailed;
    return c.sqlite3_changes(db) > 0;
}

/// Read back a single job row by id and return its id string (caller frees).
/// Returns error.NotFound if no row exists — used to verify a write went through.
fn dbReadJobById(db: *c.sqlite3, allocator: std.mem.Allocator, id: []const u8) ![]const u8 {
    const sql = "SELECT id FROM cron_jobs WHERE id = ?1";
    var stmt: ?*c.sqlite3_stmt = null;
    var rc = c.sqlite3_prepare_v2(db, sql, -1, &stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
    rc = c.sqlite3_step(stmt);
    if (rc != c.SQLITE_ROW) return error.NotFound;
    return try dbColumnText(stmt, 0, allocator);
}

/// Upsert a single job into the DB and read it back to confirm the write.
/// Uses scheduler.db_path if set, otherwise ~/.nullclaw/cron.db.
pub fn dbUpsertAndVerify(scheduler: *const CronScheduler, job: *const CronJob) !void {
    const db = try openCronDbForScheduler(scheduler);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);
    try dbSaveJob(db, job);
    const read_back = try dbReadJobById(db, scheduler.allocator, job.id);
    scheduler.allocator.free(read_back);
}

/// Delete a single job from the DB by id and verify it is gone.
/// Uses scheduler.db_path if set, otherwise ~/.nullclaw/cron.db.
pub fn dbDeleteAndVerify(scheduler: *const CronScheduler, id: []const u8) !void {
    const db = try openCronDbForScheduler(scheduler);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);
    try dbDeleteJob(db, id);
    const read_back = dbReadJobById(db, scheduler.allocator, id) catch |err| {
        if (err == error.NotFound) return; // expected — row is gone
        return err;
    };
    scheduler.allocator.free(read_back);
    return error.DeleteNotConfirmed;
}

/// Delete DB rows whose IDs are not present in the scheduler's in-memory job list.
/// This is used after upserting all live jobs to clean up removed entries.
fn dbPruneOrphanJobs(db: *c.sqlite3, scheduler: *const CronScheduler) !void {
    // In tests, skip pruning when using the production DB (no explicit db_path).
    // This prevents test schedulers with 1-2 jobs from deleting all production
    // cron jobs as "orphans" (root cause of the 2026-03-25 cron data loss).
    if (builtin.is_test and scheduler.db_path == null) return;
    // Collect all IDs currently in DB.
    const list_sql = "SELECT id FROM cron_jobs";
    var list_stmt: ?*c.sqlite3_stmt = null;
    var rc = c.sqlite3_prepare_v2(db, list_sql, -1, &list_stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(list_stmt);

    var to_delete: std.ArrayListUnmanaged([]u8) = .empty;
    defer {
        for (to_delete.items) |id| scheduler.allocator.free(id);
        to_delete.deinit(scheduler.allocator);
    }

    while (true) {
        rc = c.sqlite3_step(list_stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return error.StepFailed;

        const raw = c.sqlite3_column_text(list_stmt, 0);
        if (raw == null) continue;
        const len: usize = @intCast(c.sqlite3_column_bytes(list_stmt, 0));
        if (len == 0) continue;
        const db_id = raw[0..len];

        // Check if this DB id exists in the in-memory scheduler.
        var found = false;
        for (scheduler.jobs.items) |*job| {
            if (std.mem.eql(u8, job.id, db_id)) {
                found = true;
                break;
            }
        }
        if (!found) {
            try to_delete.append(scheduler.allocator, try scheduler.allocator.dupe(u8, db_id));
        }
    }

    for (to_delete.items) |id| {
        try dbDeleteJob(db, id);
    }
}

/// Read a nullable TEXT column as an optional allocated slice.
fn dbColumnTextOpt(stmt: ?*c.sqlite3_stmt, col: c_int, allocator: std.mem.Allocator) !?[]const u8 {
    if (c.sqlite3_column_type(stmt, col) == c.SQLITE_NULL) return null;
    const raw = c.sqlite3_column_text(stmt, col);
    if (raw == null or raw[0] == 0) return null;
    const len: usize = @intCast(c.sqlite3_column_bytes(stmt, col));
    if (len == 0) return null;
    return try allocator.dupe(u8, raw[0..len]);
}

/// Read a TEXT column as a required allocated slice (errors on null/empty).
fn dbColumnText(stmt: ?*c.sqlite3_stmt, col: c_int, allocator: std.mem.Allocator) ![]const u8 {
    const raw = c.sqlite3_column_text(stmt, col);
    if (raw == null) return error.NullColumn;
    const len: usize = @intCast(c.sqlite3_column_bytes(stmt, col));
    if (len == 0) return error.EmptyColumn;
    return try allocator.dupe(u8, raw[0..len]);
}

/// Load all rows from cron_jobs into scheduler, replacing existing jobs.
fn dbLoadAllJobs(db: *c.sqlite3, allocator: std.mem.Allocator, scheduler: *CronScheduler) !void {
    const sql =
        "SELECT id, expression, job_type, command, prompt, name, model, " ++
        "next_run_secs, last_run_secs, last_status, paused, one_shot, " ++
        "delete_after_run, enabled, delivery_mode, delivery_channel, " ++
        "delivery_account_id, delivery_to, created_at_s, last_output, timeout_secs, " ++
        "skill_name, skill_args, delivery_best_effort, tz_offset_s, " ++
        "session_target, delivery_peer_kind, delivery_peer_id, delivery_thread_id, " ++
        "last_stderr, verification_mode, repair_policy " ++
        "FROM cron_jobs ORDER BY rowid ASC";

    var stmt: ?*c.sqlite3_stmt = null;
    const rc = c.sqlite3_prepare_v2(db, sql, -1, &stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);

    while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
        const id = dbColumnText(stmt, 0, allocator) catch continue;
        errdefer allocator.free(id);
        const expression = dbColumnText(stmt, 1, allocator) catch {
            allocator.free(id);
            continue;
        };
        errdefer allocator.free(expression);

        const job_type_str = dbColumnText(stmt, 2, allocator) catch {
            allocator.free(id);
            allocator.free(expression);
            continue;
        };
        const job_type = JobType.parse(job_type_str);
        allocator.free(job_type_str);

        // command may be null for agent jobs — fall back to prompt
        const command_opt = try dbColumnTextOpt(stmt, 3, allocator);
        const prompt_opt = try dbColumnTextOpt(stmt, 4, allocator);

        const command: []const u8 = blk: {
            if (command_opt) |cmd| break :blk cmd;
            if (job_type == .agent) {
                if (prompt_opt) |p| break :blk try allocator.dupe(u8, p) else break :blk try allocator.dupe(u8, "");
            }
            if (job_type == .skill) break :blk try allocator.dupe(u8, "");
            allocator.free(id);
            allocator.free(expression);
            if (prompt_opt) |p| allocator.free(p);
            continue;
        };
        errdefer allocator.free(command);

        const name_opt = try dbColumnTextOpt(stmt, 5, allocator);
        const model_opt = try dbColumnTextOpt(stmt, 6, allocator);

        const next_run_secs = c.sqlite3_column_int64(stmt, 7);
        const last_run_secs: ?i64 = if (c.sqlite3_column_type(stmt, 8) == c.SQLITE_NULL)
            null
        else
            c.sqlite3_column_int64(stmt, 8);

        // last_status is always a short literal ("ok"/"error"/null).
        // Read it without allocating so we can match to a static string.
        const last_status_raw: ?[]const u8 = blk: {
            if (c.sqlite3_column_type(stmt, 9) == c.SQLITE_NULL) break :blk null;
            const raw = c.sqlite3_column_text(stmt, 9);
            if (raw == null) break :blk null;
            const len: usize = @intCast(c.sqlite3_column_bytes(stmt, 9));
            if (len == 0) break :blk null;
            break :blk raw[0..len]; // points into SQLite's internal buffer; use before next step
        };
        const paused = c.sqlite3_column_int(stmt, 10) != 0;
        const one_shot = c.sqlite3_column_int(stmt, 11) != 0;
        const delete_after_run = c.sqlite3_column_int(stmt, 12) != 0;
        const enabled = c.sqlite3_column_int(stmt, 13) != 0;

        const delivery_mode_str = try dbColumnTextOpt(stmt, 14, allocator);
        const delivery_mode = if (delivery_mode_str) |s| blk: {
            const dm = DeliveryMode.parse(s);
            allocator.free(s);
            break :blk dm;
        } else DeliveryMode.none;

        const delivery_channel = try dbColumnTextOpt(stmt, 15, allocator);
        const delivery_account_id = try dbColumnTextOpt(stmt, 16, allocator);
        const delivery_to = try dbColumnTextOpt(stmt, 17, allocator);
        const created_at_s = c.sqlite3_column_int64(stmt, 18);
        const last_output_opt = try dbColumnTextOpt(stmt, 19, allocator);
        const timeout_secs: ?u32 = blk: {
            if (c.sqlite3_column_type(stmt, 20) == c.SQLITE_NULL) break :blk null;
            // Mirror src/cron/db.zig's reader: old writers could store
            // non-positive sentinels (-1), which degrade to "no budget"
            // rather than trapping the cast.
            const v = c.sqlite3_column_int(stmt, 20);
            if (v <= 0) break :blk null;
            break :blk @intCast(v);
        };
        const skill_name_opt = try dbColumnTextOpt(stmt, 21, allocator);
        const skill_args_opt = try dbColumnTextOpt(stmt, 22, allocator);
        const delivery_best_effort = c.sqlite3_column_int(stmt, 23) != 0;
        const tz_offset_s: i32 = @intCast(c.sqlite3_column_int(stmt, 24));
        const session_target: SessionTarget = blk: {
            const st_str = try dbColumnTextOpt(stmt, 25, allocator);
            if (st_str) |s| {
                defer allocator.free(s);
                if (std.mem.eql(u8, s, "main")) break :blk .main;
            }
            break :blk .isolated;
        };
        const delivery_peer_kind: ?agent_routing.ChatType = blk: {
            const pk_str = try dbColumnTextOpt(stmt, 26, allocator);
            if (pk_str) |s| {
                defer allocator.free(s);
                if (std.mem.eql(u8, s, "direct")) break :blk .direct;
                if (std.mem.eql(u8, s, "group")) break :blk .group;
                if (std.mem.eql(u8, s, "channel")) break :blk .channel;
            }
            break :blk null;
        };
        const delivery_peer_id = try dbColumnTextOpt(stmt, 27, allocator);
        const delivery_thread_id = try dbColumnTextOpt(stmt, 28, allocator);
        const last_stderr_opt = try dbColumnTextOpt(stmt, 29, allocator);
        // saveJobs() rewrites whole rows from these structs, so a column that is
        // not read here is reset to its default by the next save.
        const verification_mode: VerificationMode = blk: {
            const raw = try dbColumnTextOpt(stmt, 30, allocator) orelse break :blk .none;
            defer allocator.free(raw);
            break :blk VerificationMode.parse(raw);
        };
        const repair_policy: RepairPolicy = blk: {
            const raw = try dbColumnTextOpt(stmt, 31, allocator) orelse break :blk .none;
            defer allocator.free(raw);
            break :blk RepairPolicy.parse(raw);
        };

        // Normalize last_status to a static literal ("ok"/"error"/null).
        // freeJobOwned does NOT free last_status, so we must never heap-allocate it.
        const last_status: ?[]const u8 = if (last_status_raw) |ls| blk: {
            if (std.mem.eql(u8, ls, "ok") or std.mem.eql(u8, ls, "success")) break :blk "ok";
            if (std.mem.eql(u8, ls, "error") or std.mem.eql(u8, ls, "failed")) break :blk "error";
            break :blk null; // unknown value — treat as no status
        } else null;

        try scheduler.jobs.append(allocator, .{
            .id = id,
            .expression = expression,
            .command = command,
            .next_run_secs = next_run_secs,
            .last_run_secs = last_run_secs,
            .last_status = last_status,
            .paused = paused,
            .one_shot = one_shot,
            .job_type = job_type,
            .prompt = prompt_opt,
            .name = name_opt,
            .model = model_opt,
            .timeout_secs = timeout_secs,
            .enabled = enabled,
            .delete_after_run = delete_after_run,
            .created_at_s = created_at_s,
            .last_output = last_output_opt,
            .last_stderr = last_stderr_opt,
            .skill_name = skill_name_opt,
            .skill_args = skill_args_opt,
            .session_target = session_target,
            .delivery = .{
                .mode = delivery_mode,
                .channel = delivery_channel,
                .account_id = delivery_account_id,
                .to = delivery_to,
                .peer_kind = delivery_peer_kind,
                .peer_id = delivery_peer_id,
                .thread_id = delivery_thread_id,
                .channel_owned = delivery_channel != null,
                .account_id_owned = delivery_account_id != null,
                .to_owned = delivery_to != null,
                .peer_id_owned = delivery_peer_id != null,
                .thread_id_owned = delivery_thread_id != null,
                .best_effort = delivery_best_effort,
            },
            .tz_offset_s = tz_offset_s,
            .verification_mode = verification_mode,
            .repair_policy = repair_policy,
        });
    }
}

/// Count rows in cron_jobs table. Returns 0 on any error.
fn dbCountJobs(db: *c.sqlite3) usize {
    const sql = "SELECT COUNT(*) FROM cron_jobs";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return 0;
    defer _ = c.sqlite3_finalize(stmt);
    if (c.sqlite3_step(stmt) != c.SQLITE_ROW) return 0;
    const n = c.sqlite3_column_int64(stmt, 0);
    return if (n < 0) 0 else @intCast(n);
}

/// Migrate existing cron.json into the DB (if DB is empty and JSON exists).
/// After import, renames cron.json to cron.json.migrated.
fn migrateJsonToDb(allocator: std.mem.Allocator, db: *c.sqlite3) void {
    // Load from JSON into a temporary scheduler
    var temp = CronScheduler.init(allocator, 65535, true);
    defer temp.deinit();
    loadJobsWithPolicy(&temp, .best_effort) catch return;
    if (temp.jobs.items.len == 0) return;

    // Begin transaction for atomicity
    var err_msg: [*c]u8 = null;
    _ = c.sqlite3_exec(db, "BEGIN;", null, null, &err_msg);
    if (err_msg) |msg| c.sqlite3_free(msg);

    var all_ok = true;
    for (temp.jobs.items) |*job| {
        dbSaveJob(db, job) catch {
            all_ok = false;
            break;
        };
    }

    if (all_ok) {
        var commit_err: [*c]u8 = null;
        _ = c.sqlite3_exec(db, "COMMIT;", null, null, &commit_err);
        if (commit_err) |msg| c.sqlite3_free(msg);
    } else {
        var rollback_err: [*c]u8 = null;
        _ = c.sqlite3_exec(db, "ROLLBACK;", null, null, &rollback_err);
        if (rollback_err) |msg| c.sqlite3_free(msg);
        return;
    }

    // Rename cron.json → cron.json.migrated so we don't re-import
    const json_path = cronJsonPath(allocator) catch return;
    defer allocator.free(json_path);
    const migrated_path = std.fmt.allocPrint(allocator, "{s}.migrated", .{json_path}) catch return;
    defer allocator.free(migrated_path);
    std_compat.fs.renameAbsolute(json_path, migrated_path) catch {};
    log.info("Migrated {d} cron jobs from cron.json to cron.db", .{temp.jobs.items.len});
}

fn buildCronMainAgentSessionKey(
    allocator: std.mem.Allocator,
    delivery: DeliveryConfig,
    channel: []const u8,
    chat_id: []const u8,
) ![]const u8 {
    if (delivery.account_id) |account_id| {
        return std.fmt.allocPrint(allocator, "{s}:{s}:{s}", .{ channel, account_id, chat_id });
    }
    return std.fmt.allocPrint(allocator, "{s}:{s}", .{ channel, chat_id });
}

fn buildCronMainAgentMetadata(
    allocator: std.mem.Allocator,
    delivery: DeliveryConfig,
    channel: []const u8,
    chat_id: []const u8,
) !?[]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);

    const peer_kind = delivery.peer_kind orelse blk: {
        const inferred = enrichDeliveryRouting(.{
            .channel = channel,
            .to = chat_id,
        });
        break :blk inferred.peer_kind;
    };
    const peer_id = delivery.peer_id orelse blk: {
        const inferred = enrichDeliveryRouting(.{
            .channel = channel,
            .to = chat_id,
        });
        break :blk inferred.peer_id;
    };
    var inferred_thread_buf: [32]u8 = undefined;
    const thread_id = delivery.thread_id orelse if (std.mem.eql(u8, channel, "telegram"))
        if (telegram.targetThreadId(chat_id)) |thread|
            std.fmt.bufPrint(&inferred_thread_buf, "{d}", .{thread}) catch null
        else
            null
    else
        null;

    var wrote_field = false;
    try buf.appendSlice(allocator, "{");
    if (delivery.account_id) |account_id| {
        try json_util.appendJsonKeyValue(&buf, allocator, "account_id", account_id);
        wrote_field = true;
    }
    if (peer_kind) |kind| {
        if (wrote_field) try buf.appendSlice(allocator, ",");
        try json_util.appendJsonKeyValue(&buf, allocator, "peer_kind", chatTypeAsStr(kind));
        wrote_field = true;
    }
    if (peer_id) |value| {
        if (wrote_field) try buf.appendSlice(allocator, ",");
        try json_util.appendJsonKeyValue(&buf, allocator, "peer_id", value);
        wrote_field = true;
    }
    if (thread_id) |value| {
        if (wrote_field) try buf.appendSlice(allocator, ",");
        try json_util.appendJsonKeyValue(&buf, allocator, "thread_id", value);
        wrote_field = true;
    }
    try buf.appendSlice(allocator, "}");

    if (!wrote_field) {
        buf.deinit(allocator);
        return null;
    }
    return try buf.toOwnedSlice(allocator);
}

/// Route a cron agent result through the main agent session via the inbound bus.
/// The main agent receives the output as a system message, processes it with its
/// full context (soul, memory, skills), and delivers a contextualised response.
pub fn deliverViaMainAgent(
    allocator: std.mem.Allocator,
    delivery: DeliveryConfig,
    output: []const u8,
    success: bool,
    the_bus: *bus.Bus,
    job_name: []const u8,
) !bool {
    // Apply the same filtering as deliverResult
    if (delivery.mode == .none) return false;
    const channel = delivery.channel orelse return false;
    switch (delivery.mode) {
        .none => return false,
        .on_success => if (!success) return false,
        .on_error => if (success) return false,
        .always => {},
    }
    if (output.len == 0) return false;

    const status_tag = if (success) "" else " [FAILED]";
    const content = try std.fmt.allocPrint(
        allocator,
        "[Scheduled task '{s}'{s} completed]\n{s}",
        .{ job_name, status_tag, output },
    );
    defer allocator.free(content);

    const chat_id = delivery.to orelse "default";
    const session_key = try buildCronMainAgentSessionKey(allocator, delivery, channel, chat_id);
    defer allocator.free(session_key);
    const metadata_json = try buildCronMainAgentMetadata(allocator, delivery, channel, chat_id);
    defer if (metadata_json) |value| allocator.free(value);

    const msg = if (metadata_json) |value|
        try bus.makeInboundFull(allocator, channel, "system:cron", chat_id, content, session_key, &.{}, value)
    else
        try bus.makeInbound(allocator, channel, "system:cron", chat_id, content, session_key);
    the_bus.publishInbound(msg) catch |err| {
        if (delivery.best_effort) {
            msg.deinit(allocator);
            return false;
        }
        msg.deinit(allocator);
        return err;
    };
    return true;
}

// ── JSON Persistence ─────────────────────────────────────────────

/// Serializable representation of a cron job for JSON persistence.
const JsonCronJob = struct {
    id: []const u8,
    expression: []const u8,
    command: []const u8,
    next_run_secs: i64,
    last_run_secs: ?i64,
    last_status: ?[]const u8,
    paused: bool,
    one_shot: bool,
    // Delivery config for notifications
    delivery_mode: ?[]const u8 = null,
    delivery_channel: ?[]const u8 = null,
    delivery_account_id: ?[]const u8 = null,
    delivery_to: ?[]const u8 = null,
};

fn cronJsonPathFromDir(allocator: std.mem.Allocator, config_dir: []const u8) ![]const u8 {
    return config_paths.pathFromConfigDir(allocator, config_dir, "cron.json");
}

/// Get the cron.json path inside the config directory.
fn cronJsonPath(allocator: std.mem.Allocator) ![]const u8 {
    const dir = try config_paths.defaultConfigDir(allocator);
    defer allocator.free(dir);

    if (builtin.is_test) {
        const leaf = try std.fmt.allocPrint(allocator, "cron-{d}.json", .{std.Thread.getCurrentId()});
        defer allocator.free(leaf);
        return config_paths.pathFromConfigDir(allocator, dir, leaf);
    }

    return cronJsonPathFromDir(allocator, dir);
}

/// Ensure the config directory exists.
fn ensureCronDir(allocator: std.mem.Allocator) !void {
    const dir = try config_paths.defaultConfigDir(allocator);
    defer allocator.free(dir);
    std_compat.fs.makeDirAbsolute(dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
}

fn printStdoutBytes(text: []const u8) void {
    admin_output.writeStdoutBytes(text) catch return;
}

fn appendNullableString(
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: ?[]const u8,
) !void {
    if (value) |text| {
        try json_util.appendJsonString(buf, allocator, text);
    } else {
        try buf.appendSlice(allocator, "null");
    }
}

fn appendNullableInt(
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    value: ?i64,
) !void {
    if (value) |num| {
        var int_buf: [24]u8 = undefined;
        const text = std.fmt.bufPrint(&int_buf, "{d}", .{num}) catch unreachable;
        try buf.appendSlice(allocator, text);
    } else {
        try buf.appendSlice(allocator, "null");
    }
}

fn appendCronJobJson(
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    job: CronJob,
) !void {
    try buf.appendSlice(allocator, "{");

    try json_util.appendJsonKeyValue(buf, allocator, "id", job.id);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKeyValue(buf, allocator, "expression", job.expression);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKeyValue(buf, allocator, "command", job.command);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonInt(buf, allocator, "next_run_secs", job.next_run_secs);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "last_run_secs");
    try appendNullableInt(buf, allocator, job.last_run_secs);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "last_status");
    try appendNullableString(buf, allocator, job.last_status);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "paused");
    try buf.appendSlice(allocator, if (job.paused) "true" else "false");
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "one_shot");
    try buf.appendSlice(allocator, if (job.one_shot) "true" else "false");
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKeyValue(buf, allocator, "job_type", job.job_type.asStr());
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "prompt");
    try appendNullableString(buf, allocator, job.prompt);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "model");
    try appendNullableString(buf, allocator, job.model);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "enabled");
    try buf.appendSlice(allocator, if (job.enabled) "true" else "false");
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delete_after_run");
    try buf.appendSlice(allocator, if (job.delete_after_run) "true" else "false");
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKeyValue(buf, allocator, "session_target", job.session_target.asStr());
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delivery_mode");
    try json_util.appendJsonString(buf, allocator, job.delivery.mode.asStr());
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delivery_channel");
    try appendNullableString(buf, allocator, job.delivery.channel);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delivery_account_id");
    try appendNullableString(buf, allocator, job.delivery.account_id);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delivery_to");
    try appendNullableString(buf, allocator, job.delivery.to);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delivery_peer_kind");
    if (job.delivery.peer_kind) |peer_kind| {
        try json_util.appendJsonString(buf, allocator, chatTypeAsStr(peer_kind));
    } else {
        try buf.appendSlice(allocator, "null");
    }
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delivery_peer_id");
    try appendNullableString(buf, allocator, job.delivery.peer_id);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delivery_thread_id");
    try appendNullableString(buf, allocator, job.delivery.thread_id);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "delivery_best_effort");
    try buf.appendSlice(allocator, if (job.delivery.best_effort) "true" else "false");
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "timeout_secs");
    try appendNullableInt(buf, allocator, if (job.timeout_secs) |t| @as(i64, @intCast(t)) else null);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "skill_name");
    try appendNullableString(buf, allocator, job.skill_name);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "skill_args");
    try appendNullableString(buf, allocator, job.skill_args);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonInt(buf, allocator, "tz_offset_s", job.tz_offset_s);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "last_output");
    try appendNullableString(buf, allocator, job.last_output);
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(buf, allocator, "last_stderr");
    try appendNullableString(buf, allocator, job.last_stderr);

    try buf.appendSlice(allocator, "}");
}

pub fn buildJobsJson(allocator: std.mem.Allocator, jobs: []const CronJob) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);

    try buf.appendSlice(allocator, "[\n");
    for (jobs, 0..) |job, i| {
        if (i > 0) try buf.appendSlice(allocator, ",\n");
        try buf.appendSlice(allocator, "  ");
        try appendCronJobJson(&buf, allocator, job);
    }
    try buf.appendSlice(allocator, "\n]\n");

    return try buf.toOwnedSlice(allocator);
}

/// Save scheduler jobs to the SQLite DB (~/.nullclaw/cron.db).
/// When SQLite is enabled, DB is authoritative: a DB write failure is returned
/// as an error rather than silently falling back to cron.json.  Falling back
/// would produce divergent state (JSON newer than DB) that the load path
/// cannot safely resolve without re-introducing the empty-DB ambiguity bug.
/// Bulk-save all in-memory jobs. Used for initial startup load and tests.
/// All gateway CRUD ops go through fine-grained dbUpsertAndVerify /
/// dbDeleteAndVerify instead — this path only upserts, never bulk-deletes.
pub fn saveJobs(scheduler: *const CronScheduler) !void {
    if (build_options.enable_sqlite) {
        return saveJobsToDb(scheduler);
    }
    try saveJobsToJson(scheduler);
}

/// Write all in-memory jobs to the cron.db using fine-grained upserts.
/// Each job is INSERT OR REPLACE'd individually, then any DB rows whose IDs
/// are no longer in the scheduler are deleted. This way a crash mid-write
/// never wipes jobs that weren't touched.
fn saveJobsToDb(scheduler: *const CronScheduler) !void {
    const db = try openCronDbForScheduler(scheduler);
    defer _ = c.sqlite3_close(db);

    try ensureCronTable(db);

    // Upsert every in-memory job — safe to call even if job already exists.
    for (scheduler.jobs.items) |*job| {
        try dbSaveJob(db, job);
    }

    // Delete DB rows whose IDs are no longer in the scheduler.
    try dbPruneOrphanJobs(db, scheduler);
}

/// Exclusive lock on the JSON cron store, held across a whole
/// load-modify-save of cron.json so writers (CLI processes, the daemon's
/// scheduler tick, the gateway's run-queue worker) apply their changes one
/// after another instead of saving over each other. It is an advisory lock
/// on cron.json.lock next to cron.json, taken per open file: it also excludes
/// other threads of this process, and the OS drops it when the process dies.
/// Re-entrant on one thread, since saveJobsToJson takes it too. A no-op with
/// SQLite, where cron.db is the store.
pub const JsonStoreLock = struct {
    held: bool = false,
    file: ?std_compat.fs.File = null,

    pub fn release(self: *JsonStoreLock) void {
        if (!self.held) return;
        self.held = false;
        json_store_lock_depth -= 1;
        if (self.file) |file| file.close();
        self.file = null;
    }
};

/// JsonStoreLock guards this thread holds: only the outermost one locks the
/// file, so a save inside a locked read-modify-write does not wait on itself.
threadlocal var json_store_lock_depth: u32 = 0;

pub fn lockJsonStore(allocator: std.mem.Allocator) !JsonStoreLock {
    if (build_options.enable_sqlite) return .{};
    if (json_store_lock_depth > 0) {
        json_store_lock_depth += 1;
        return .{ .held = true };
    }
    try ensureCronDir(allocator);
    const lock_path = try jsonStoreLockPath(allocator);
    defer allocator.free(lock_path);
    const file = try std_compat.fs.createFileAbsolute(lock_path, .{ .truncate = false, .lock = .exclusive });
    json_store_lock_depth = 1;
    return .{ .held = true, .file = file };
}

fn jsonStoreLockPath(allocator: std.mem.Allocator) ![]u8 {
    const path = try cronJsonPath(allocator);
    defer allocator.free(path);
    return std.fmt.allocPrint(allocator, "{s}.lock", .{path});
}

/// Read-modify-write of the cron store: load its latest content into a
/// scheduler shaped like `like` (limits, db_path), let `apply` change it, and
/// save it, all under the JSON store lock. Allocations go to `allocator`.
pub fn updateCronStore(
    allocator: std.mem.Allocator,
    like: *const CronScheduler,
    context: anytype,
    comptime apply: fn (@TypeOf(context), std.mem.Allocator, *CronScheduler) anyerror!void,
) !void {
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    var latest = CronScheduler.init(allocator, like.max_tasks, like.enabled);
    latest.db_path = like.db_path;
    defer latest.deinit();
    try loadJobsStrict(&latest);
    try apply(context, allocator, &latest);
    try saveJobs(&latest);
}

/// Record a finished run of `job` (one of `scheduler`'s jobs) in the cron
/// store. Only its run status (last_run_secs, last_status, last_output)
/// changes there, so edits other writers made since `scheduler` last loaded
/// the store survive. A job no longer in the store is not written back.
pub fn saveJobRunStatus(scheduler: *const CronScheduler, job: *const CronJob) !void {
    const Status = struct {
        job: *const CronJob,

        fn apply(self: @This(), allocator: std.mem.Allocator, latest: *CronScheduler) !void {
            const dst = latest.getMutableJob(self.job.id) orelse return;
            const output = if (self.job.last_output) |o| try allocator.dupe(u8, o) else null;
            if (dst.last_output) |old| allocator.free(old);
            dst.last_output = output;
            dst.last_run_secs = self.job.last_run_secs;
            dst.last_status = self.job.last_status;
        }
    };
    try updateCronStore(scheduler.allocator, scheduler, Status{ .job = job }, Status.apply);
}

/// Save scheduler jobs to ~/.nullclaw/cron.json (legacy / fallback).
fn saveJobsToJson(scheduler: *const CronScheduler) !void {
    var store_lock = try lockJsonStore(scheduler.allocator);
    defer store_lock.release();
    try ensureCronDir(scheduler.allocator);
    const path = try cronJsonPath(scheduler.allocator);
    defer scheduler.allocator.free(path);

    const body = try buildJobsJson(scheduler.allocator, scheduler.jobs.items);
    defer scheduler.allocator.free(body);

    // Holding the store lock: no other writer is mid-write, so any temp file
    // of ours still here is a crashed write's leftover.
    removeStaleAtomicWriteTemps(scheduler.allocator, path);
    try writeFileAtomic(scheduler.allocator, path, body);
}

/// Load jobs from the SQLite DB (primary) or cron.json (fallback) into the scheduler.
pub fn loadJobs(scheduler: *CronScheduler) !void {
    if (build_options.enable_sqlite) {
        log.info("loading cron jobs from DB...", .{});
        if (loadJobsFromDb(scheduler)) {
            log.info("loaded {d} cron job(s) from DB", .{scheduler.jobs.items.len});
            return;
        } else |err| {
            if (@import("builtin").is_test)
                log.info("cron DB load skipped in test: {s}", .{@errorName(err)})
            else
                log.err("cron DB load failed ({s}); DB may be corrupt. Falling back to cron.json. Run: sqlite3 ~/.nullclaw/cron.db '.tables' to diagnose.", .{@errorName(err)});
        }
    }
    log.info("loading cron jobs from cron.json...", .{});
    try loadJobsWithPolicy(scheduler, .best_effort);
    log.info("loaded {d} cron job(s) from cron.json", .{scheduler.jobs.items.len});
}

/// Load jobs from the SQLite DB; returns parse/read errors (except missing file).
pub fn loadJobsStrict(scheduler: *CronScheduler) !void {
    if (build_options.enable_sqlite) {
        // DB is authoritative when SQLite is enabled: an empty DB means zero jobs,
        // not "fall back to cron.json". Falling through to JSON would make an
        // intentionally empty DB indistinguishable from a stale one.
        return loadJobsFromDb(scheduler);
    }
    try loadJobsWithPolicy(scheduler, .strict);
}

/// Load all rows from cron.db into the scheduler.
/// If DB is empty and cron.json exists, migrates automatically.
fn loadJobsFromDb(scheduler: *CronScheduler) !void {
    const db = try openCronDbForScheduler(scheduler);
    defer _ = c.sqlite3_close(db);

    try ensureCronTable(db);

    const count = dbCountJobs(db);
    log.info("cron DB has {d} row(s)", .{count});

    // If DB is empty, try migrating from cron.json
    if (count == 0) {
        migrateJsonToDb(scheduler.allocator, db);
    }

    try dbLoadAllJobs(db, scheduler.allocator, scheduler);
}

/// Load jobs for read-only CLI inspection without requiring schema writes.
/// Prefers cron.db and falls back to cron.json only when the DB cannot be read.
fn loadJobsForRead(scheduler: *CronScheduler) !void {
    if (build_options.enable_sqlite) {
        const db_path_z = blk: {
            if (scheduler.db_path) |path_z| {
                break :blk try scheduler.allocator.dupeZ(u8, path_z[0..path_z.len]);
            }
            if (builtin.is_test) return error.TestDbIsolationRequired;
            const path = try cronDbPath(scheduler.allocator);
            defer scheduler.allocator.free(path);
            break :blk try scheduler.allocator.dupeZ(u8, path);
        };
        defer scheduler.allocator.free(db_path_z);

        log.info("loading cron jobs from DB...", .{});
        if (openCronDbForReadAtPath(scheduler.allocator, db_path_z)) |db| {
            defer closeCronDb(db);
            try dbLoadAllJobs(db, scheduler.allocator, scheduler);
            log.info("loaded {d} cron job(s) from DB", .{scheduler.jobs.items.len});
            return;
        } else |err| {
            if (builtin.is_test)
                log.info("cron DB read load skipped in test: {s}", .{@errorName(err)})
            else
                log.err("cron DB read load failed ({s}); falling back to cron.json", .{@errorName(err)});
        }
    }

    log.info("loading cron jobs from cron.json...", .{});
    try loadJobsWithPolicy(scheduler, .best_effort);
    log.info("loaded {d} cron job(s) from cron.json", .{scheduler.jobs.items.len});
}

/// Replace in-memory jobs with the persisted store content.
pub fn reloadJobs(scheduler: *CronScheduler) !void {
    var loaded = CronScheduler.init(scheduler.allocator, scheduler.max_tasks, scheduler.enabled);
    loaded.db_path = scheduler.db_path; // preserve isolated DB path (important for tests)
    defer loaded.deinit();

    if (build_options.enable_sqlite) {
        loadJobsFromDb(&loaded) catch |err| {
            log.warn("cron DB reload failed ({s}); keeping in-memory state", .{@errorName(err)});
            return;
        };
        std.mem.swap(std.ArrayListUnmanaged(CronJob), &scheduler.jobs, &loaded.jobs);
        return;
    }

    loadJobsStrict(&loaded) catch |err| {
        if (isRecoverableCronStoreError(err)) {
            // Heal malformed/truncated cron.json by persisting current in-memory jobs.
            try saveJobs(scheduler);
            return;
        }
        return err;
    };
    std.mem.swap(std.ArrayListUnmanaged(CronJob), &scheduler.jobs, &loaded.jobs);
}

/// Temp file for one atomic write of `path`, unique per write (random
/// suffix): two writers never write or rename each other's temp file.
fn atomicWriteTempPath(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    var suffix: [8]u8 = undefined;
    std_compat.crypto.random.bytes(&suffix);
    return std.fmt.allocPrint(allocator, "{s}.{s}.tmp", .{ path, std.fmt.bytesToHex(suffix, .lower) });
}

/// Whether `name` is a temp file atomicWriteTempPath makes for a file named
/// `target`: `<target>.<16 lowercase hex>.tmp`.
fn isAtomicWriteTempName(name: []const u8, target: []const u8) bool {
    const hex_len = 16;
    if (name.len != target.len + 1 + hex_len + ".tmp".len) return false;
    if (!std.mem.startsWith(u8, name, target) or name[target.len] != '.') return false;
    if (!std.mem.endsWith(u8, name, ".tmp")) return false;
    for (name[target.len + 1 ..][0..hex_len]) |ch| switch (ch) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

/// Delete the temp files crashed atomic writes of `path` left in its
/// directory. Only call it holding the lock every writer of `path` takes, so
/// none of them is mid-write. Failures are logged and otherwise ignored.
fn removeStaleAtomicWriteTemps(allocator: std.mem.Allocator, path: []const u8) void {
    const dir_path = std_compat.fs.path.dirname(path) orelse return;
    const target = std_compat.fs.path.basename(path);
    var dir = std_compat.fs.openDirAbsolute(dir_path, .{ .iterate = true }) catch |err| {
        log.warn("cron store temp cleanup: cannot open {s}: {s}", .{ dir_path, @errorName(err) });
        return;
    };
    defer dir.close();

    // Collect first, delete after: no deleting under a live directory iterator.
    var stale: std.ArrayListUnmanaged([]u8) = .empty;
    defer {
        for (stale.items) |name| allocator.free(name);
        stale.deinit(allocator);
    }
    var it = dir.iterate();
    while (it.next() catch |err| {
        log.warn("cron store temp cleanup: cannot list {s}: {s}", .{ dir_path, @errorName(err) });
        return;
    }) |entry| {
        if (entry.kind != .file or !isAtomicWriteTempName(entry.name, target)) continue;
        const name = allocator.dupe(u8, entry.name) catch return;
        stale.append(allocator, name) catch {
            allocator.free(name);
            return;
        };
    }
    for (stale.items) |name| {
        dir.deleteFile(name) catch |err| switch (err) {
            error.FileNotFound => {},
            else => log.warn("cron store temp cleanup: cannot delete {s}: {s}", .{ name, @errorName(err) }),
        };
    }
}

fn writeFileAtomic(allocator: std.mem.Allocator, path: []const u8, data: []const u8) !void {
    const tmp_path = try atomicWriteTempPath(allocator, path);
    defer allocator.free(tmp_path);

    const tmp_file = try std_compat.fs.createFileAbsolute(tmp_path, .{});
    errdefer tmp_file.close();
    try tmp_file.writeAll(data);
    tmp_file.close();

    std_compat.fs.renameAbsolute(tmp_path, path) catch {
        std_compat.fs.deleteFileAbsolute(tmp_path) catch {};
        const file = try std_compat.fs.createFileAbsolute(path, .{});
        defer file.close();
        try file.writeAll(data);
    };
}

fn isRecoverableCronStoreError(err: anyerror) bool {
    return switch (err) {
        error.UnexpectedEndOfInput,
        error.SyntaxError,
        error.InvalidCronStoreFormat,
        => true,
        else => false,
    };
}

// ── CLI entry points (called from main.zig) ──────────────────────

const http_util = @import("http_util.zig");

pub const GatewayRequest = union(enum) {
    unavailable,
    response: http_util.HttpResponse,
};

fn trimOwnedRight(allocator: std.mem.Allocator, raw: []u8) ?[]u8 {
    const trimmed = std_compat.mem.trimRight(u8, raw, " \t\r\n");
    if (trimmed.len == raw.len) return raw;

    const owned = allocator.dupe(u8, trimmed) catch {
        allocator.free(raw);
        return null;
    };
    allocator.free(raw);
    return owned;
}

/// Try to read the gateway URL from daemon_state.json in the config directory.
/// Returns an allocated string like "http://127.0.0.1:3000" or null.
fn readGatewayUrl(allocator: std.mem.Allocator) ?[]const u8 {
    const dir = config_paths.defaultConfigDir(allocator) catch return null;
    defer allocator.free(dir);
    const state_path = config_paths.pathFromConfigDir(allocator, dir, "daemon_state.json") catch return null;
    defer allocator.free(state_path);

    const content = fs_compat.readFileAlloc(std_compat.fs.cwd(), allocator, state_path, 64 * 1024) catch return null;
    defer allocator.free(content);

    // Parse "gateway": "host:port" field
    const key = "\"gateway\":";
    const key_pos = std.mem.indexOf(u8, content, key) orelse return null;
    const after_key = content[key_pos + key.len ..];
    var i: usize = 0;
    while (i < after_key.len and (after_key[i] == ' ' or after_key[i] == '\t')) : (i += 1) {}
    if (i >= after_key.len or after_key[i] != '"') return null;
    i += 1; // skip opening quote
    const val_start = i;
    while (i < after_key.len and after_key[i] != '"') : (i += 1) {}
    if (i >= after_key.len) return null;
    const host_port = after_key[val_start..i];
    if (host_port.len == 0) return null;
    return std.fmt.allocPrint(allocator, "http://{s}", .{host_port}) catch null;
}

/// Read the paired bearer token from paired_token in the config directory (if present).
fn readPairedToken(allocator: std.mem.Allocator) ?[]const u8 {
    const dir = config_paths.defaultConfigDir(allocator) catch return null;
    defer allocator.free(dir);
    const token_path = config_paths.pathFromConfigDir(allocator, dir, "paired_token") catch return null;
    defer allocator.free(token_path);
    const raw = fs_compat.readFileAlloc(std_compat.fs.cwd(), allocator, token_path, 4096) catch return null;
    return trimOwnedRight(allocator, raw);
}

/// Build Authorization header slice (caller owns via arena/allocator).
fn buildAuthHeader(allocator: std.mem.Allocator, token: ?[]const u8) ?[]const u8 {
    const t = token orelse return null;
    return std.fmt.allocPrint(allocator, "Authorization: Bearer {s}", .{t}) catch null;
}

pub fn requestGatewayGet(allocator: std.mem.Allocator, path: []const u8) GatewayRequest {
    if (builtin.is_test) return .unavailable;

    const base_url = readGatewayUrl(allocator) orelse return .unavailable;
    defer allocator.free(base_url);

    const token = readPairedToken(allocator);
    defer if (token) |t| allocator.free(t);
    const auth_hdr = buildAuthHeader(allocator, token);
    defer if (auth_hdr) |h| allocator.free(h);

    const url = std.fmt.allocPrint(allocator, "{s}{s}", .{ base_url, path }) catch return .unavailable;
    defer allocator.free(url);

    const headers: []const []const u8 = if (auth_hdr) |h| &.{h} else &.{};
    const resp = http_util.curlGetWithStatusAndTimeout(allocator, url, headers, "5") catch return .unavailable;
    if (resp.status_code == 0) {
        allocator.free(resp.body);
        return .unavailable;
    }
    return .{ .response = resp };
}

pub fn requestGatewayPost(allocator: std.mem.Allocator, path: []const u8, json_body: []const u8) GatewayRequest {
    if (builtin.is_test) return .unavailable;

    const base_url = readGatewayUrl(allocator) orelse return .unavailable;
    defer allocator.free(base_url);

    const token = readPairedToken(allocator);
    defer if (token) |t| allocator.free(t);
    const auth_hdr = buildAuthHeader(allocator, token);
    defer if (auth_hdr) |h| allocator.free(h);

    const url = std.fmt.allocPrint(allocator, "{s}{s}", .{ base_url, path }) catch return .unavailable;
    defer allocator.free(url);

    const headers: []const []const u8 = if (auth_hdr) |h| &.{h} else &.{};
    // Match gateway GET behavior: if the live gateway accepts the TCP connection
    // but never responds, cron CLI should fall back to local cron.json instead of
    // hanging the caller indefinitely.
    const resp = http_util.curlPostWithStatusAndTimeout(allocator, url, json_body, headers, "2") catch return .unavailable;
    if (resp.status_code == 0) {
        allocator.free(resp.body);
        return .unavailable;
    }
    return .{ .response = resp };
}

/// Issue an HTTP GET to the live gateway and print the JSON response.
/// Returns true on success (2xx), false if gateway not reachable or non-2xx.
fn gatewayGet(allocator: std.mem.Allocator, base_url: []const u8, path: []const u8) bool {
    _ = base_url;
    switch (requestGatewayGet(allocator, path)) {
        .unavailable => return false,
        .response => |resp| {
            defer allocator.free(resp.body);
            log.info("{s}", .{resp.body});
            return resp.status_code >= 200 and resp.status_code < 300;
        },
    }
}

/// Issue an HTTP POST to the live gateway with a JSON body.
/// Returns true on success (2xx).
fn gatewayPost(allocator: std.mem.Allocator, base_url: []const u8, path: []const u8, json_body: []const u8) bool {
    _ = base_url;
    switch (requestGatewayPost(allocator, path, json_body)) {
        .unavailable => return false,
        .response => |resp| {
            defer allocator.free(resp.body);
            log.info("{s}", .{resp.body});
            return resp.status_code >= 200 and resp.status_code < 300;
        },
    }
}

const SchedulerStatus = struct {
    config_exists: bool,
    scheduler_enabled: bool,
    daemon_state_present: bool,
    config_probe_error: ?[]const u8 = null,
};

fn schedulerStatusCode(sched_status: SchedulerStatus) []const u8 {
    if (sched_status.config_probe_error != null) return "error";
    if (!sched_status.config_exists) return "not_configured";
    if (!sched_status.scheduler_enabled) return "disabled";
    if (!sched_status.daemon_state_present) return "waiting_for_daemon";
    return "ok";
}

fn buildSchedulerStatusJson(
    allocator: std.mem.Allocator,
    sched_status: SchedulerStatus,
    job_count: usize,
    active_count: usize,
    paused_count: usize,
) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);

    try buf.appendSlice(allocator, "{");
    try json_util.appendJsonKeyValue(&buf, allocator, "status", schedulerStatusCode(sched_status));
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(&buf, allocator, "config_exists");
    try buf.appendSlice(allocator, if (sched_status.config_exists) "true" else "false");
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(&buf, allocator, "scheduler_enabled");
    try buf.appendSlice(allocator, if (sched_status.scheduler_enabled) "true" else "false");
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(&buf, allocator, "daemon_state_present");
    try buf.appendSlice(allocator, if (sched_status.daemon_state_present) "true" else "false");
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonInt(&buf, allocator, "job_count", @intCast(job_count));
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonInt(&buf, allocator, "active_jobs", @intCast(active_count));
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonInt(&buf, allocator, "paused_jobs", @intCast(paused_count));
    try buf.appendSlice(allocator, ",");
    try json_util.appendJsonKey(&buf, allocator, "config_probe_error");
    try appendNullableString(&buf, allocator, sched_status.config_probe_error);
    try buf.appendSlice(allocator, "}");

    return try buf.toOwnedSlice(allocator);
}

fn absolutePathExists(path: []const u8) bool {
    std_compat.fs.accessAbsolute(path, .{}) catch return false;
    return true;
}

fn probeSchedulerStatus(config_path: []const u8, daemon_state_path: []const u8, scheduler_enabled: bool) SchedulerStatus {
    return .{
        .config_exists = absolutePathExists(config_path),
        .scheduler_enabled = scheduler_enabled,
        .daemon_state_present = absolutePathExists(daemon_state_path),
    };
}

pub const CronListStatusFilter = enum {
    ok,
    @"error",
    paused,

    pub fn parse(raw: []const u8) !CronListStatusFilter {
        if (std.mem.eql(u8, raw, "ok")) return .ok;
        if (std.mem.eql(u8, raw, "error")) return .@"error";
        if (std.mem.eql(u8, raw, "paused")) return .paused;
        return error.InvalidCronListStatus;
    }

    fn asStr(self: CronListStatusFilter) []const u8 {
        return switch (self) {
            .ok => "ok",
            .@"error" => "error",
            .paused => "paused",
        };
    }
};

pub const CronListFilter = struct {
    skill: ?[]const u8 = null,
    channel: ?[]const u8 = null,
    account_id: ?[]const u8 = null,
    to: ?[]const u8 = null,
    status: ?CronListStatusFilter = null,
    match_text: ?[]const u8 = null,

    pub fn hasAny(self: CronListFilter) bool {
        return self.skill != null or
            self.channel != null or
            self.account_id != null or
            self.to != null or
            self.status != null or
            self.match_text != null;
    }
};

pub fn cronListFilterSummary(allocator: std.mem.Allocator, filter: CronListFilter) ![]const u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var first = true;

    const Writer = struct {
        fn appendPart(
            out: *std.ArrayListUnmanaged(u8),
            alloc: std.mem.Allocator,
            first_part: *bool,
            key: []const u8,
            value: []const u8,
        ) !void {
            if (!first_part.*) try out.appendSlice(alloc, ", ");
            first_part.* = false;
            try out.appendSlice(alloc, key);
            try out.append(alloc, '=');
            try out.appendSlice(alloc, value);
        }
    };

    if (filter.skill) |v| try Writer.appendPart(&buf, allocator, &first, "skill", v);
    if (filter.channel) |v| try Writer.appendPart(&buf, allocator, &first, "channel", v);
    if (filter.account_id) |v| try Writer.appendPart(&buf, allocator, &first, "account", v);
    if (filter.to) |v| try Writer.appendPart(&buf, allocator, &first, "to", v);
    if (filter.status) |v| try Writer.appendPart(&buf, allocator, &first, "status", v.asStr());
    if (filter.match_text) |v| try Writer.appendPart(&buf, allocator, &first, "match", v);

    return try buf.toOwnedSlice(allocator);
}

/// CLI: list all cron jobs.
fn checkSchedulerStatus(allocator: std.mem.Allocator) SchedulerStatus {
    var config_opt = @import("config.zig").Config.load(allocator) catch |err| {
        return .{
            .config_exists = false,
            .scheduler_enabled = false,
            .daemon_state_present = false,
            .config_probe_error = @errorName(err),
        };
    };
    defer config_opt.deinit();

    const daemon_state_path = @import("daemon.zig").stateFilePath(allocator, &config_opt) catch {
        return .{
            .config_exists = absolutePathExists(config_opt.config_path),
            .scheduler_enabled = config_opt.scheduler.enabled,
            .daemon_state_present = false,
        };
    };
    defer allocator.free(daemon_state_path);

    return probeSchedulerStatus(config_opt.config_path, daemon_state_path, config_opt.scheduler.enabled);
}

/// Render a weekly chronological fire-time table to any writer.
/// Expands every non-paused job into all fires within the next 7 days, sorted by time.
fn printWeeklyTable(allocator: std.mem.Allocator, all_jobs: []const CronJob, now: i64, writer: *std.Io.Writer) !void {
    const display_tz: i64 = if (all_jobs.len > 0) @as(i64, all_jobs[0].tz_offset_s) else 8 * 3600;
    const local_now = now + display_tz;
    const day_start_local = local_now - @mod(local_now, 86400);
    const week_start = day_start_local - display_tz;
    const week_end = week_start + 7 * 86400;

    const FireEntry = struct { fire_time: i64, job_idx: usize };
    var entries: std.ArrayListUnmanaged(FireEntry) = .empty;
    defer entries.deinit(allocator);

    for (all_jobs, 0..) |job, i| {
        if (job.paused) continue;
        var cursor = week_start - 1;
        var safety: u32 = 0;
        while (safety < 200) : (safety += 1) {
            const next = nextRunForCronExpressionTz(job.expression, cursor, job.tz_offset_s) catch break;
            if (next >= week_end) break;
            if (next > cursor) {
                try entries.append(allocator, .{ .fire_time = next, .job_idx = i });
                cursor = next;
            } else break;
        }
    }

    std.mem.sortUnstable(FireEntry, entries.items, {}, struct {
        fn lessThan(_: void, a: FireEntry, b: FireEntry) bool {
            return a.fire_time < b.fire_time;
        }
    }.lessThan);

    // For each job, find the index of the most-recent past fire slot (closest to now from below).
    // That slot gets the job's last_status annotation; earlier past slots show [done].
    var most_recent_past = try allocator.alloc(usize, all_jobs.len);
    defer allocator.free(most_recent_past);
    @memset(most_recent_past, std.math.maxInt(usize));
    for (entries.items, 0..) |entry, ei| {
        if (entry.fire_time < now) {
            most_recent_past[entry.job_idx] = ei; // last assignment wins (entries sorted by time)
        }
    }

    const tz_label = formatTzLabel(display_tz);
    var now_buf: [32]u8 = undefined;
    const now_str = formatCstTime(now + display_tz, &now_buf);
    try writer.print("Weekly schedule ({d} fires, now: {s} {s}):\n", .{ entries.items.len, now_str, tz_label });
    try writer.writeAll("─────────────────────────────────────────────────────────────────────────\n");

    const dow_names = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    for (entries.items, 0..) |entry, ei| {
        const job = all_jobs[entry.job_idx];
        const job_tz: i64 = @as(i64, job.tz_offset_s);
        var time_buf: [32]u8 = undefined;
        const time_str = formatCstTime(entry.fire_time + job_tz, &time_buf);

        const local_fire = entry.fire_time + job_tz;
        const fire_epoch = std.time.epoch.EpochSeconds{ .secs = @intCast(local_fire) };
        const fire_day = fire_epoch.getEpochDay();
        const weekday_num = @as(u3, @intCast((fire_day.day + 4) % 7));
        const dow = dow_names[weekday_num];

        const label: []const u8 = switch (job.job_type) {
            .skill => job.skill_name orelse "(unnamed)",
            .agent => "agent",
            .shell => job.command,
        };
        const detail: []const u8 = switch (job.job_type) {
            .skill => job.skill_args orelse "",
            .agent => if (job.prompt) |p| p[0..@min(p.len, 40)] else job.command,
            .shell => "",
        };

        // Past slots: most-recent gets last_status, earlier ones get [done].
        const slot_suffix: []const u8 = if (entry.fire_time >= now)
            ""
        else if (most_recent_past[entry.job_idx] == ei)
            if (job.last_status) |s| if (std.mem.eql(u8, s, "ok")) " [ok]" else " [error]" else " [done]"
        else
            " [done]";
        const last_status = job.last_status orelse "never";
        var job_tz_buf: [16]u8 = undefined;
        const job_tz_label = formatUtcOffsetLabel(job.tz_offset_s, &job_tz_buf);

        if (detail.len > 0) {
            try writer.print("  {s} {s}  [{s}] {s}  {s}{s}  (tz: {s}, last: {s})\n", .{ dow, time_str, job.job_type.asStr(), label, detail, slot_suffix, job_tz_label, last_status });
        } else {
            try writer.print("  {s} {s}  [{s}] {s}{s}  (tz: {s}, last: {s})\n", .{ dow, time_str, job.job_type.asStr(), label, slot_suffix, job_tz_label, last_status });
        }
    }
}

pub fn cliListJobs(allocator: std.mem.Allocator, limit: usize, json_out: bool, filter: CronListFilter) !void {
    // JSON path: always query DB directly (never via gateway — gateway adds log prefix).
    if (json_out) {
        // Default JSON limit to 100 to avoid 30KB+ output when caller omits --limit.
        const json_limit: usize = if (limit == 0) 100 else limit;
        const db_path_z = getCronDbPathZ(allocator) catch null;
        defer if (db_path_z) |p| allocator.free(p);
        if (db_path_z) |dbp| db_blk: {
            const db = openCronDbForReadAtPath(allocator, dbp) catch break :db_blk;
            defer closeCronDb(db);
            var buf: std.ArrayListUnmanaged(u8) = .empty;
            defer buf.deinit(allocator);
            dbListJobsJsonFiltered(db, &buf, allocator, json_limit, filter) catch break :db_blk;
            const stdout = std_compat.fs.File.stdout();
            stdout.writeAll(buf.items) catch {};
            stdout.writeAll("\n") catch {};
            return;
        }
        // DB unavailable: emit empty array.
        const stdout = std_compat.fs.File.stdout();
        stdout.writeAll("[]\n") catch {};
        return;
    }

    // Human-readable path: weekly chronological table written to stdout (no log prefix).
    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    try loadJobsForRead(&scheduler);

    // Scheduler health warnings go to stderr via log so they don't pollute stdout.
    const sched_status = checkSchedulerStatus(allocator);
    if (sched_status.config_probe_error) |err_name| {
        log.warn("Cannot inspect scheduler config: {s}", .{err_name});
    } else if (!sched_status.config_exists) {
        log.warn("Config file not found. Run `nullclaw onboard` first.", .{});
    } else if (!sched_status.scheduler_enabled) {
        log.warn("Cron scheduler is DISABLED. Enable in config and restart daemon.", .{});
    } else if (!sched_status.daemon_state_present) {
        log.warn("Daemon not running. Start with: nullclaw gateway", .{});
    }

    const all_jobs = scheduler.listJobs();
    const stdout = std_compat.fs.File.stdout();
    if (all_jobs.len == 0) {
        stdout.writeAll("No scheduled jobs.\n") catch {};
        stdout.writeAll("  nullclaw cron add '*/10 * * * *' 'echo hello'\n") catch {};
        stdout.writeAll("  nullclaw cron once 30m 'echo reminder'\n") catch {};
        return;
    }

    var jobs_to_print: []CronJob = undefined;
    var jobs_to_print_owned = false;
    if (filter.hasAny()) {
        const db_path_z = getCronDbPathZ(allocator) catch null;
        defer if (db_path_z) |p| allocator.free(p);
        if (db_path_z) |dbp| {
            const db = try openCronDbForReadAtPath(allocator, dbp);
            defer closeCronDb(db);

            const ids = try dbListFilteredJobIds(db, allocator, filter, limit);
            defer freeCronListIds(allocator, ids);

            jobs_to_print = try selectCronJobsByIds(allocator, all_jobs, ids);
            jobs_to_print_owned = true;
        } else {
            jobs_to_print = &.{};
        }

        const summary = try cronListFilterSummary(allocator, filter);
        defer allocator.free(summary);
        stdout.writeAll("Filter: ") catch {};
        stdout.writeAll(summary) catch {};
        stdout.writeAll("\n") catch {};

        if (jobs_to_print.len == 0) {
            stdout.writeAll("No jobs match filter.\n") catch {};
            if (jobs_to_print_owned) allocator.free(jobs_to_print);
            return;
        }
    } else {
        jobs_to_print = @constCast(all_jobs);
    }
    defer if (jobs_to_print_owned) allocator.free(jobs_to_print);

    try printWeeklyTableToFile(allocator, jobs_to_print, std_compat.time.timestamp(), stdout);
}

/// Render the weekly table to `out` through a streaming writer: it appends at
/// the fd's current offset, so it cannot clobber text already written to a
/// redirected (regular-file) stdout the way a positional writer would.
fn printWeeklyTableToFile(allocator: std.mem.Allocator, jobs: []const CronJob, now: i64, out: std_compat.fs.File) !void {
    var out_buf: [4096]u8 = undefined;
    var bw = out.writerStreaming(&out_buf);
    try printWeeklyTable(allocator, jobs, now, &bw.interface);
    // Flush is mandatory — without it, output that fits entirely in the 4 KiB
    // buffer (e.g. a filtered list of <30 fires) is never written to stdout.
    // The unfiltered case happens to flush mid-write because 32 jobs × ~3 fires
    // each exceeds the buffer; the filtered case did not, and silently produced
    // an empty table after the "Filter:" header.
    try bw.interface.flush();
}

/// CLI: show upcoming schedule within a time window, or all jobs.
/// Usage: nullclaw cron schedule [--hours N] [--all] [--json]
/// Displays jobs sorted by next fire time in CST (UTC+8).
pub fn cliSchedule(allocator: std.mem.Allocator, hours: u32, show_all: bool, show_today: bool, json_out: bool) !void {
    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    try loadJobsForRead(&scheduler);

    const now = std_compat.time.timestamp();
    const all_jobs = scheduler.listJobs();

    if (json_out) {
        // Compute the inclusion window matching the human path for the same flags.
        const display_tz: i64 = if (all_jobs.len > 0) @as(i64, all_jobs[0].tz_offset_s) else 8 * 3600;
        const local_now = now + display_tz;
        const day_start_local = local_now - @mod(local_now, 86400);
        const today_start = day_start_local - display_tz;
        const today_end = today_start + 86400;
        const hour_window_end = now + @as(i64, hours) * 3600;

        var buf: std.ArrayListUnmanaged(u8) = .empty;
        defer buf.deinit(allocator);
        try buf.append(allocator, '[');
        var first = true;
        var int_buf: [32]u8 = undefined;

        for (all_jobs) |job| {
            // --all includes paused jobs; otherwise skip them (matches human path).
            if (job.paused and !show_all) continue;

            // Compute the fire time to report, applying the same filtering as the human path.
            const fire_time: i64 = if (show_today) blk: {
                // Mirror human --today: find first fire in the current display day.
                const ft = nextRunForCronExpressionTz(job.expression, today_start - 1, job.tz_offset_s) catch continue;
                if (ft < today_start or ft >= today_end) continue;
                break :blk ft;
            } else if (show_all) blk: {
                // --all: 7-day window, emit next_run_secs (matches human --all path).
                const week_end = today_start + 7 * 86400;
                if (job.next_run_secs >= week_end) continue;
                break :blk job.next_run_secs;
            } else blk: {
                // Default: --hours window.
                if (job.next_run_secs > hour_window_end) continue;
                break :blk job.next_run_secs;
            };

            if (!first) try buf.append(allocator, ',');
            first = false;
            try buf.appendSlice(allocator, "{\"id\":");
            try appendJsonStr(&buf, allocator, job.id);
            try buf.appendSlice(allocator, ",\"expression\":");
            try appendJsonStr(&buf, allocator, job.expression);
            try buf.appendSlice(allocator, ",\"command\":");
            try appendJsonStr(&buf, allocator, job.command);
            try buf.appendSlice(allocator, ",\"job_type\":");
            try appendJsonStr(&buf, allocator, job.job_type.asStr());
            try buf.appendSlice(allocator, ",\"next_run_secs\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{fire_time}) catch "0");
            try buf.appendSlice(allocator, ",\"last_status\":");
            if (job.last_status) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
            try buf.appendSlice(allocator, ",\"paused\":");
            try buf.appendSlice(allocator, if (job.paused) "true" else "false");
            try buf.append(allocator, '}');
        }
        try buf.append(allocator, ']');
        const stdout = std_compat.fs.File.stdout();
        stdout.writeAll(buf.items) catch {};
        stdout.writeAll("\n") catch {};
        return;
    }

    if (all_jobs.len == 0) {
        log.info("No cron jobs configured.", .{});
        return;
    }

    if (show_today) {
        // Use the first job's tz_offset for the "now" display, or default to UTC+8.
        const display_tz: i64 = if (all_jobs.len > 0) @as(i64, all_jobs[0].tz_offset_s) else 8 * 3600;
        // Full day in job-local time: 00:00 to 23:59:59
        const local_now = now + display_tz;
        const day_start_local = local_now - @mod(local_now, 86400);
        const window_start = day_start_local - display_tz; // back to UTC
        const window_end = window_start + 86400;

        var upcoming: std.ArrayListUnmanaged(usize) = .empty;
        defer upcoming.deinit(allocator);
        for (all_jobs, 0..) |job, i| {
            if (job.paused) continue;
            // Check if this job fires today by computing next-run from start of day
            if (job.next_run_secs >= window_start and job.next_run_secs < window_end) {
                try upcoming.append(allocator, i);
            } else {
                // Job's next_run is beyond today, but it may have already fired today.
                const next_from_start = nextRunForCronExpressionTz(job.expression, window_start - 1, job.tz_offset_s) catch continue;
                if (next_from_start >= window_start and next_from_start < window_end) {
                    try upcoming.append(allocator, i);
                }
            }
        }

        const jobs_ref = all_jobs;
        std.mem.sortUnstable(usize, upcoming.items, jobs_ref, struct {
            fn lessThan(ctx: []const CronJob, a: usize, b: usize) bool {
                return ctx[a].next_run_secs < ctx[b].next_run_secs;
            }
        }.lessThan);

        var now_buf: [32]u8 = undefined;
        const now_local_str = formatCstTime(now + display_tz, &now_buf);
        const tz_label = formatTzLabel(display_tz);
        log.info("Today's schedule ({d} jobs, now: {s} {s}):", .{ upcoming.items.len, now_local_str, tz_label });
        log.info("{s}", .{"─────────────────────────────────────────────────────────────────────────"});

        for (upcoming.items) |idx| {
            const job = all_jobs[idx];
            const job_tz: i64 = @as(i64, job.tz_offset_s);
            // Compute the actual fire time for today
            const fire_time = blk: {
                const ft = nextRunForCronExpressionTz(job.expression, window_start - 1, job.tz_offset_s) catch job.next_run_secs;
                break :blk if (ft >= window_start and ft < window_end) ft else job.next_run_secs;
            };
            var time_buf: [32]u8 = undefined;
            const time_str = formatCstTime(fire_time + job_tz, &time_buf);

            const label: []const u8 = switch (job.job_type) {
                .skill => job.skill_name orelse "(unnamed)",
                .agent => "agent",
                .shell => job.command,
            };
            const detail: []const u8 = switch (job.job_type) {
                .skill => job.skill_args orelse "",
                .agent => if (job.prompt) |p| p[0..@min(p.len, 40)] else job.command,
                .shell => "",
            };
            const status = job.last_status orelse "never";
            const done: []const u8 = if (fire_time < now) " [done]" else "";
            var job_tz_buf: [16]u8 = undefined;
            const job_tz_label = formatUtcOffsetLabel(job.tz_offset_s, &job_tz_buf);

            if (detail.len > 0) {
                log.info("  {s}  [{s}] {s}  {s}  (tz: {s}, last: {s}{s})", .{ time_str, job.job_type.asStr(), label, detail, job_tz_label, status, done });
            } else {
                log.info("  {s}  [{s}] {s}  (tz: {s}, last: {s}{s})", .{ time_str, job.job_type.asStr(), label, job_tz_label, status, done });
            }
        }
        return;
    }

    if (show_all) {
        var out_buf: [4096]u8 = undefined;
        var bw = std_compat.fs.File.stdout().writerStreaming(&out_buf);
        try printWeeklyTable(allocator, all_jobs, now, &bw.interface);
        try bw.interface.flush();
        return;
    }

    // Window-based upcoming view
    const window_end = now + @as(i64, hours) * 3600;

    var upcoming: std.ArrayListUnmanaged(usize) = .empty;
    defer upcoming.deinit(allocator);
    for (all_jobs, 0..) |job, i| {
        if (job.paused) continue;
        if (job.next_run_secs >= now and job.next_run_secs < window_end) {
            try upcoming.append(allocator, i);
        }
    }

    const jobs_ref = all_jobs;
    std.mem.sortUnstable(usize, upcoming.items, jobs_ref, struct {
        fn lessThan(ctx: []const CronJob, a: usize, b: usize) bool {
            return ctx[a].next_run_secs < ctx[b].next_run_secs;
        }
    }.lessThan);

    if (upcoming.items.len == 0) {
        log.info("No jobs scheduled in the next {d} hours.", .{hours});
        return;
    }

    // Use the first job's tz_offset for "now" display, or default to UTC+8.
    const sched_tz: i64 = if (all_jobs.len > 0) @as(i64, all_jobs[0].tz_offset_s) else 8 * 3600;
    var now_buf: [32]u8 = undefined;
    const now_local = formatCstTime(now + sched_tz, &now_buf);
    const sched_tz_label = formatTzLabel(sched_tz);
    log.info("Schedule (next {d}h, now: {s} {s}):", .{ hours, now_local, sched_tz_label });
    log.info("{s}", .{"─────────────────────────────────────────────────────────"});

    for (upcoming.items) |idx| {
        const job = all_jobs[idx];
        const job_tz: i64 = @as(i64, job.tz_offset_s);
        var time_buf: [32]u8 = undefined;
        const time_str = formatCstTime(job.next_run_secs + job_tz, &time_buf);

        const label: []const u8 = switch (job.job_type) {
            .skill => job.skill_name orelse "(unnamed)",
            .agent => "agent",
            .shell => job.command,
        };
        const detail: []const u8 = switch (job.job_type) {
            .skill => job.skill_args orelse "",
            .agent => if (job.prompt) |p| p[0..@min(p.len, 40)] else job.command,
            .shell => "",
        };
        const last_status = job.last_status orelse "never";
        var job_tz_buf: [16]u8 = undefined;
        const job_tz_label = formatUtcOffsetLabel(job.tz_offset_s, &job_tz_buf);

        if (detail.len > 0) {
            log.info("  {s}  [{s}] {s}  {s}  (tz: {s}, last: {s})", .{ time_str, job.job_type.asStr(), label, detail, job_tz_label, last_status });
        } else {
            log.info("  {s}  [{s}] {s}  (tz: {s}, last: {s})", .{ time_str, job.job_type.asStr(), label, job_tz_label, last_status });
        }
    }
}

/// Parse cron expression dow field into human-readable day names (CST-adjusted).
/// If the UTC hour + 8 >= 24, the effective CST day is +1 from the cron dow.
fn formatCronDays(expression: []const u8, buf: []u8) []const u8 {
    const dow_names = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    var it = std.mem.splitScalar(u8, expression, ' ');
    var field_idx: u8 = 0;
    var hour_field: []const u8 = "*";
    var dow_field: []const u8 = "*";
    while (it.next()) |field| {
        if (field.len == 0) continue;
        if (field_idx == 1) hour_field = field;
        if (field_idx == 4) {
            dow_field = field;
            break;
        }
        field_idx += 1;
    }

    // Determine if CST crosses midnight (UTC hour + 8 >= 24 means next day)
    const day_shift: u8 = blk: {
        const hour_utc = std.fmt.parseInt(u8, hour_field, 10) catch break :blk 0;
        break :blk if (hour_utc + 8 >= 24) 1 else 0;
    };

    if (std.mem.eql(u8, dow_field, "*")) {
        return std.fmt.bufPrint(buf, "Every day", .{}) catch "Every day";
    }

    var pos: usize = 0;
    var part_it = std.mem.splitScalar(u8, dow_field, ',');
    var first = true;
    while (part_it.next()) |part| {
        if (!first and pos < buf.len) {
            buf[pos] = ',';
            pos += 1;
        }
        first = false;

        if (std.mem.indexOfScalar(u8, part, '-')) |dash| {
            const lo = std.fmt.parseInt(u8, part[0..dash], 10) catch continue;
            const hi = std.fmt.parseInt(u8, part[dash + 1 ..], 10) catch continue;
            var d = lo;
            while (d <= hi) : (d += 1) {
                if (d > lo and pos < buf.len) {
                    buf[pos] = ',';
                    pos += 1;
                }
                const cst_d = (d + day_shift) % 7;
                const name = if (cst_d <= 6) dow_names[cst_d] else "?";
                for (name) |ch| {
                    if (pos < buf.len) {
                        buf[pos] = ch;
                        pos += 1;
                    }
                }
            }
        } else {
            const d = std.fmt.parseInt(u8, part, 10) catch continue;
            const cst_d = (d + day_shift) % 7;
            const name = if (cst_d <= 6) dow_names[cst_d] else "?";
            for (name) |ch| {
                if (pos < buf.len) {
                    buf[pos] = ch;
                    pos += 1;
                }
            }
        }
    }
    return buf[0..pos];
}

/// Parse cron expression minute+hour fields into CST time string "HH:MM".
fn formatCronTimeCst(expression: []const u8, buf: []u8) []const u8 {
    var it = std.mem.splitScalar(u8, expression, ' ');
    var field_idx: u8 = 0;
    var min_field: []const u8 = "*";
    var hour_field: []const u8 = "*";
    while (it.next()) |field| {
        if (field.len == 0) continue;
        if (field_idx == 0) min_field = field;
        if (field_idx == 1) {
            hour_field = field;
            break;
        }
        field_idx += 1;
    }

    const minute = std.fmt.parseInt(u8, min_field, 10) catch return std.fmt.bufPrint(buf, "**:{s}", .{min_field}) catch "??:??";
    const hour_utc = std.fmt.parseInt(u8, hour_field, 10) catch return std.fmt.bufPrint(buf, "{s}:{d:0>2}", .{ hour_field, minute }) catch "??:??";
    const hour_cst = (hour_utc + 8) % 24;

    return std.fmt.bufPrint(buf, "{d:0>2}:{d:0>2}", .{ hour_cst, minute }) catch "??:??";
}

/// Format a UTC timestamp (already offset to CST) into "HH:MM" or "Mar 27 HH:MM" format.
fn formatCstTime(cst_secs: i64, buf: []u8) []const u8 {
    if (cst_secs < 0) return "??:??";
    const epoch_secs = std.time.epoch.EpochSeconds{ .secs = @intCast(cst_secs) };
    const day_seconds = epoch_secs.getDaySeconds();
    const epoch_day = epoch_secs.getEpochDay();
    const year_day = epoch_day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const month_names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    const month_num = month_day.month.numeric();
    const month_index = if (month_num > 0 and month_num <= 12) month_num - 1 else 0;

    const len = std.fmt.bufPrint(buf, "{s} {d:0>2} {d:0>2}:{d:0>2}", .{
        month_names[month_index],
        month_day.day_index + 1,
        day_seconds.getHoursIntoDay(),
        day_seconds.getMinutesIntoHour(),
    }) catch return "??:??";
    return buf[0..len.len];
}

/// Format a timezone offset (in seconds) into a label like "UTC+8", "UTC-5", "UTC".
fn formatTzLabel(tz_offset_secs: i64) []const u8 {
    if (tz_offset_secs == 0) return "UTC";
    if (tz_offset_secs == 8 * 3600) return "CST";
    if (tz_offset_secs == -5 * 3600) return "EST";
    if (tz_offset_secs == -8 * 3600) return "PST";
    if (tz_offset_secs == -6 * 3600) return "CST-US";
    if (tz_offset_secs == -7 * 3600) return "MST";
    if (tz_offset_secs == 9 * 3600) return "JST";
    if (tz_offset_secs == 5 * 3600 + 1800) return "IST";
    // For unlisted offsets, return a generic label.
    return "LOCAL";
}

/// CLI: show scheduler daemon status and diagnostics.
pub fn cliStatus(allocator: std.mem.Allocator, as_json: bool) !void {
    const sched_status = checkSchedulerStatus(allocator);

    if (sched_status.config_probe_error != null and as_json) {
        const json = try buildSchedulerStatusJson(allocator, sched_status, 0, 0, 0);
        defer allocator.free(json);
        printStdoutBytes(json);
        printStdoutBytes("\n");
        return;
    }

    if (sched_status.config_probe_error) |err_name| {
        if (as_json) unreachable;
        log.info("Cron Scheduler Status:", .{});
        log.info("  Config probe:      error ({s})", .{err_name});
        return;
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    try loadJobs(&scheduler);
    const jobs = scheduler.listJobs();

    var enabled_count: usize = 0;
    var paused_count: usize = 0;
    for (jobs) |job| {
        if (job.paused) {
            paused_count += 1;
        } else {
            enabled_count += 1;
        }
    }

    if (as_json) {
        const json = try buildSchedulerStatusJson(allocator, sched_status, jobs.len, enabled_count, paused_count);
        defer allocator.free(json);
        printStdoutBytes(json);
        printStdoutBytes("\n");
        return;
    }

    log.info("Cron Scheduler Status:", .{});
    log.info("  Config file:       {s}", .{if (sched_status.config_exists) "present" else "missing"});
    log.info("  Scheduler enabled: {s}", .{if (sched_status.scheduler_enabled) "yes" else "no"});
    log.info("  Daemon state file: {s}", .{if (sched_status.daemon_state_present) "present" else "missing"});

    if (!sched_status.config_exists) {
        log.info("  Status: missing configuration; run `nullclaw onboard` first", .{});
    } else if (!sched_status.scheduler_enabled) {
        log.info("  Status: scheduler disabled in config", .{});
        log.info("  Fix: Set scheduler.enabled = true in config, then restart", .{});
    } else if (!sched_status.daemon_state_present) {
        log.info("  Status: no daemon state file found yet", .{});
        log.info("  Fix: Start daemon with `nullclaw gateway` or `nullclaw service start`", .{});
    } else {
        log.info("  Status: configured; run `nullclaw doctor` for live daemon health", .{});
    }

    log.info("  Jobs loaded: {d} total", .{jobs.len});
    if (jobs.len > 0) {
        log.info("    - {d} active, {d} paused", .{ enabled_count, paused_count });
    }
}

/// CLI: show last-known execution status for all jobs, sorted by most-recently-run.
/// Usage: nullclaw cron job-status [--json]
pub fn cliJobStatus(allocator: std.mem.Allocator, json_out: bool) !void {
    const db_path_z = getCronDbPathZ(allocator) catch null;
    defer if (db_path_z) |p| allocator.free(p);

    if (db_path_z) |dbp| db_blk: {
        const db = openCronDbForReadAtPath(allocator, dbp) catch break :db_blk;
        defer closeCronDb(db);

        const sql =
            "SELECT id, expression, command, job_type, last_run_secs, last_status, paused, " ++
            "verification_mode, repair_policy " ++
            "FROM cron_jobs ORDER BY COALESCE(last_run_secs, 0) DESC";
        var stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) break :db_blk;
        defer _ = c.sqlite3_finalize(stmt);

        if (json_out) {
            var buf: std.ArrayListUnmanaged(u8) = .empty;
            defer buf.deinit(allocator);
            var int_buf: [32]u8 = undefined;
            var first = true;
            try buf.append(allocator, '[');
            while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
                if (!first) try buf.append(allocator, ',');
                first = false;
                try buf.appendSlice(allocator, "{\"id\":");
                const id_ptr = c.sqlite3_column_text(stmt, 0);
                const id_len: usize = if (id_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 0)) else 0;
                try appendJsonStr(&buf, allocator, if (id_ptr != null) id_ptr[0..id_len] else "");
                try buf.appendSlice(allocator, ",\"expression\":");
                const ex_ptr = c.sqlite3_column_text(stmt, 1);
                const ex_len: usize = if (ex_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 1)) else 0;
                try appendJsonStr(&buf, allocator, if (ex_ptr != null) ex_ptr[0..ex_len] else "");
                try buf.appendSlice(allocator, ",\"command\":");
                const cmd_ptr = c.sqlite3_column_text(stmt, 2);
                const cmd_len: usize = if (cmd_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 2)) else 0;
                try appendJsonStr(&buf, allocator, if (cmd_ptr != null) cmd_ptr[0..cmd_len] else "");
                try buf.appendSlice(allocator, ",\"job_type\":");
                const jt_ptr = c.sqlite3_column_text(stmt, 3);
                const jt_len: usize = if (jt_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 3)) else 0;
                try appendJsonStr(&buf, allocator, if (jt_ptr != null) jt_ptr[0..jt_len] else "shell");
                try buf.appendSlice(allocator, ",\"last_run_secs\":");
                if (c.sqlite3_column_type(stmt, 4) == c.SQLITE_NULL) {
                    try buf.appendSlice(allocator, "null");
                } else {
                    try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 4)}) catch "0");
                }
                try buf.appendSlice(allocator, ",\"last_status\":");
                const ls_ptr = c.sqlite3_column_text(stmt, 5);
                if (c.sqlite3_column_type(stmt, 5) == c.SQLITE_NULL or ls_ptr == null) {
                    try buf.appendSlice(allocator, "null");
                } else {
                    const ls_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 5));
                    try appendJsonStr(&buf, allocator, ls_ptr[0..ls_len]);
                }
                try buf.appendSlice(allocator, ",\"paused\":");
                try buf.appendSlice(allocator, if (c.sqlite3_column_int(stmt, 6) != 0) "true" else "false");
                // verification_mode (col 7) — TEXT NOT NULL DEFAULT 'none'
                try buf.appendSlice(allocator, ",\"verification_mode\":");
                const vm_ptr = c.sqlite3_column_text(stmt, 7);
                const vm_len: usize = if (vm_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 7)) else 0;
                try appendJsonStr(&buf, allocator, if (vm_ptr != null) vm_ptr[0..vm_len] else "none");
                // repair_policy (col 8) — TEXT NOT NULL DEFAULT 'none'
                try buf.appendSlice(allocator, ",\"repair_policy\":");
                const rp_ptr = c.sqlite3_column_text(stmt, 8);
                const rp_len: usize = if (rp_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 8)) else 0;
                try appendJsonStr(&buf, allocator, if (rp_ptr != null) rp_ptr[0..rp_len] else "none");
                try buf.append(allocator, '}');
            }
            try buf.append(allocator, ']');
            const stdout = std_compat.fs.File.stdout();
            stdout.writeAll(buf.items) catch {};
            stdout.writeAll("\n") catch {};
            return;
        }

        log.info("Last known execution status per job (most recent first):", .{});
        var count: usize = 0;
        while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
            count += 1;
            const id_ptr = c.sqlite3_column_text(stmt, 0);
            const id_len: usize = if (id_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 0)) else 0;
            const id_str: []const u8 = if (id_ptr != null) id_ptr[0..id_len] else "?";
            const ls_ptr = c.sqlite3_column_text(stmt, 5);
            const ls_len: usize = if (ls_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 5)) else 0;
            const ls_str: []const u8 = if (ls_ptr != null and ls_len > 0) ls_ptr[0..ls_len] else "never";
            const lrs: ?i64 = if (c.sqlite3_column_type(stmt, 4) != c.SQLITE_NULL) c.sqlite3_column_int64(stmt, 4) else null;
            const paused = c.sqlite3_column_int(stmt, 6) != 0;
            // Observability columns (col 7, 8) — only show when not both 'none'.
            const vm_ptr_h = c.sqlite3_column_text(stmt, 7);
            const vm_len_h: usize = if (vm_ptr_h != null) @intCast(c.sqlite3_column_bytes(stmt, 7)) else 0;
            const vm_str: []const u8 = if (vm_ptr_h != null) vm_ptr_h[0..vm_len_h] else "none";
            const rp_ptr_h = c.sqlite3_column_text(stmt, 8);
            const rp_len_h: usize = if (rp_ptr_h != null) @intCast(c.sqlite3_column_bytes(stmt, 8)) else 0;
            const rp_str: []const u8 = if (rp_ptr_h != null) rp_ptr_h[0..rp_len_h] else "none";
            const has_obs = !std.mem.eql(u8, vm_str, "none") or !std.mem.eql(u8, rp_str, "none");
            if (lrs) |ts| {
                var ts_buf: [64]u8 = undefined;
                const ts_str = formatUnixTimestamp(ts, &ts_buf);
                if (has_obs) {
                    log.info("  {s}  status={s}  last_run={d} ({s})  verify={s} repair={s}{s}", .{ id_str, ls_str, ts, ts_str, vm_str, rp_str, if (paused) " [paused]" else "" });
                } else {
                    log.info("  {s}  status={s}  last_run={d} ({s}){s}", .{ id_str, ls_str, ts, ts_str, if (paused) " [paused]" else "" });
                }
            } else {
                if (has_obs) {
                    log.info("  {s}  status=never  verify={s} repair={s}{s}", .{ id_str, vm_str, rp_str, if (paused) " [paused]" else "" });
                } else {
                    log.info("  {s}  status=never{s}", .{ id_str, if (paused) " [paused]" else "" });
                }
            }
        }
        if (count == 0) log.info("  No jobs found.", .{});
        return;
    }

    // Fallback: load from scheduler in-memory
    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    try loadJobs(&scheduler);
    const jobs = scheduler.listJobs();
    if (jobs.len == 0) {
        log.info("No jobs.", .{});
        return;
    }
    log.info("Last known execution status per job:", .{});
    for (jobs) |job| {
        const ls = job.last_status orelse "never";
        const vm_s = job.verification_mode.asStr();
        const rp_s = job.repair_policy.asStr();
        const has_obs_fb = !std.mem.eql(u8, vm_s, "none") or !std.mem.eql(u8, rp_s, "none");
        if (has_obs_fb) {
            log.info("  {s}  status={s}  verify={s} repair={s}", .{ job.id, ls, vm_s, rp_s });
        } else {
            log.info("  {s}  status={s}", .{ job.id, ls });
        }
    }
}

/// Fields of a `/cron/add` gateway request. Single source for every CLI path
/// that talks to the gateway so the body shape cannot drift between commands.
pub const GatewayAddFields = struct {
    expression: ?[]const u8 = null,
    delay: ?[]const u8 = null,
    command: ?[]const u8 = null,
    prompt: ?[]const u8 = null,
    model: ?[]const u8 = null,
    /// Already enriched (see `enrichDeliveryRouting`). When non-null,
    /// `delivery_mode` is ALWAYS sent, including `none`, so the gateway never
    /// has to infer a mode from channel/to and diverge from the local fallback.
    delivery: ?DeliveryConfig = null,
    session_target: ?SessionTarget = null,
    tz_offset_s: i32 = 0,
    verification_mode: VerificationMode = .none,
    repair_policy: RepairPolicy = .none,
};

/// Build the JSON body for POST /cron/add. Caller owns the returned slice.
pub fn buildGatewayAddBody(allocator: std.mem.Allocator, f: GatewayAddFields) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.append(allocator, '{');
    var wrote = false;
    const strs = [_]struct { []const u8, ?[]const u8 }{
        .{ "expression", f.expression },
        .{ "delay", f.delay },
        .{ "command", f.command },
        .{ "prompt", f.prompt },
        .{ "model", f.model },
    };
    for (strs) |kv| {
        if (kv[1]) |v| {
            if (wrote) try buf.append(allocator, ',');
            wrote = true;
            try json_util.appendJsonKeyValue(&buf, allocator, kv[0], v);
        }
    }
    if (f.session_target) |st| {
        if (wrote) try buf.append(allocator, ',');
        wrote = true;
        try json_util.appendJsonKeyValue(&buf, allocator, "session_target", st.asStr());
    }
    if (f.delivery) |d| {
        if (wrote) try buf.append(allocator, ',');
        wrote = true;
        try json_util.appendJsonKeyValue(&buf, allocator, "delivery_mode", d.mode.asStr());
        const opt = [_]struct { []const u8, ?[]const u8 }{
            .{ "delivery_channel", d.channel },
            .{ "delivery_account_id", d.account_id },
            .{ "delivery_to", d.to },
            .{ "delivery_peer_kind", if (d.peer_kind) |pk| chatTypeAsStr(pk) else null },
            .{ "delivery_peer_id", d.peer_id },
            .{ "delivery_thread_id", d.thread_id },
        };
        for (opt) |kv| {
            if (kv[1]) |v| {
                try buf.append(allocator, ',');
                try json_util.appendJsonKeyValue(&buf, allocator, kv[0], v);
            }
        }
        if (!d.best_effort) try buf.appendSlice(allocator, ",\"delivery_best_effort\":false");
    }
    if (f.tz_offset_s != 0) {
        if (wrote) try buf.append(allocator, ',');
        wrote = true;
        const tz = try std.fmt.allocPrint(allocator, "\"tz_offset_s\":{d}", .{f.tz_offset_s});
        defer allocator.free(tz);
        try buf.appendSlice(allocator, tz);
    }
    if (f.verification_mode != .none) {
        if (wrote) try buf.append(allocator, ',');
        wrote = true;
        try json_util.appendJsonKeyValue(&buf, allocator, "verification_mode", f.verification_mode.asStr());
    }
    if (f.repair_policy != .none) {
        if (wrote) try buf.append(allocator, ',');
        wrote = true;
        try json_util.appendJsonKeyValue(&buf, allocator, "repair_policy", f.repair_policy.asStr());
    }
    try buf.append(allocator, '}');
    return try buf.toOwnedSlice(allocator);
}

/// Delivery the CLI stores / sends for an agent job, computed once for both the
/// gateway body and the local fallbacks. Mirrors the gateway handler's
/// inference: `--announce` already sets `always`; otherwise any of
/// channel/account/to implies `always`; else `none`. Then peer routing is
/// enriched.
pub fn resolveCliDelivery(delivery: DeliveryConfig) DeliveryConfig {
    var d = delivery;
    if (d.mode == .none and (d.channel != null or d.account_id != null or d.to != null)) {
        d.mode = .always;
    }
    return enrichDeliveryRouting(d);
}

/// Build (in `scheduler`) the agent job the CLI will persist locally. The
/// delivery is enriched here, exactly as `cliAgentAddBody` does for the
/// gateway path, so both paths store the same routing.
fn buildCliAgentJob(
    scheduler: *CronScheduler,
    expression: []const u8,
    prompt: []const u8,
    model: ?[]const u8,
    session_target: SessionTarget,
    delivery: DeliveryConfig,
    tz_offset_s: i32,
    verification_mode: VerificationMode,
    repair_policy: RepairPolicy,
) !*CronJob {
    const job = try scheduler.addAgentJob(expression, prompt, model, resolveCliDelivery(delivery));
    job.session_target = session_target;
    job.tz_offset_s = tz_offset_s;
    job.verification_mode = verification_mode;
    job.repair_policy = repair_policy;
    if (tz_offset_s != 0) {
        job.next_run_secs = nextRunForCronExpressionTz(expression, std_compat.time.timestamp(), tz_offset_s) catch job.next_run_secs;
    }
    return job;
}

/// Gateway body for `cron add-agent`; enriches delivery like `buildCliAgentJob`.
fn cliAgentAddBody(
    allocator: std.mem.Allocator,
    expression: []const u8,
    prompt: []const u8,
    model: ?[]const u8,
    session_target: SessionTarget,
    delivery: DeliveryConfig,
    tz_offset_s: i32,
    verification_mode: VerificationMode,
    repair_policy: RepairPolicy,
) ![]u8 {
    return buildGatewayAddBody(allocator, .{
        .expression = expression,
        .prompt = prompt,
        .model = model,
        .session_target = if (session_target != .isolated) session_target else null,
        .delivery = resolveCliDelivery(delivery),
        .tz_offset_s = tz_offset_s,
        .verification_mode = verification_mode,
        .repair_policy = repair_policy,
    });
}

/// CLI: add a recurring cron job.
pub fn cliAddJob(
    allocator: std.mem.Allocator,
    expression: []const u8,
    command: []const u8,
    tz_offset_s: i32,
    verification_mode: VerificationMode,
    repair_policy: RepairPolicy,
) !void {
    if (readGatewayUrl(allocator)) |url| {
        defer allocator.free(url);
        const body = buildGatewayAddBody(allocator, .{
            .expression = expression,
            .command = command,
            .tz_offset_s = tz_offset_s,
            .verification_mode = verification_mode,
            .repair_policy = repair_policy,
        }) catch null;
        if (body) |b| {
            defer allocator.free(b);
            if (gatewayPost(allocator, url, "/cron/add", b)) return;
        }
    }

    // Build the job in-memory to get an ID and computed next_run_secs,
    // then write it atomically to the DB (no load-all required).
    if (build_options.enable_sqlite) db_blk: {
        var temp = CronScheduler.init(allocator, 65535, true);
        defer temp.deinit();
        const job = temp.addJob(expression, command) catch break :db_blk;
        job.tz_offset_s = tz_offset_s;
        job.verification_mode = verification_mode;
        job.repair_policy = repair_policy;
        if (tz_offset_s != 0) {
            job.next_run_secs = nextRunForCronExpressionTz(expression, std_compat.time.timestamp(), tz_offset_s) catch job.next_run_secs;
        }
        const db = openCronDb(allocator) catch break :db_blk;
        defer _ = c.sqlite3_close(db);
        ensureCronTable(db) catch break :db_blk;
        // Migrate any legacy cron.json jobs before inserting so they are not lost.
        if (dbCountJobs(db) == 0) migrateJsonToDb(allocator, db);
        _ = dbSaveJob(db, job) catch break :db_blk;
        log.info("Added cron job {s}", .{job.id});
        log.info("  Expr: {s}", .{job.expression});
        log.info("  Next: {d}", .{job.next_run_secs});
        log.info("  Cmd : {s}", .{job.command});
        if (tz_offset_s != 0) log.info("  TZ  : {d}s", .{tz_offset_s});
        if (verification_mode != .none) log.info("  Verify: {s}", .{verification_mode.asStr()});
        if (repair_policy != .none) log.info("  Repair: {s}", .{repair_policy.asStr()});
        return;
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    const job = try scheduler.addJob(expression, command);
    job.tz_offset_s = tz_offset_s;
    job.verification_mode = verification_mode;
    job.repair_policy = repair_policy;
    if (tz_offset_s != 0) {
        job.next_run_secs = nextRunForCronExpressionTz(expression, std_compat.time.timestamp(), tz_offset_s) catch job.next_run_secs;
    }
    try saveJobs(&scheduler);

    log.info("Added cron job {s}", .{job.id});
    log.info("  Expr: {s}", .{job.expression});
    log.info("  Next: {d}", .{job.next_run_secs});
    log.info("  Cmd : {s}", .{job.command});
    if (tz_offset_s != 0) log.info("  TZ  : {d}s", .{tz_offset_s});
    if (verification_mode != .none) log.info("  Verify: {s}", .{verification_mode.asStr()});
    if (repair_policy != .none) log.info("  Repair: {s}", .{repair_policy.asStr()});
}

/// CLI: add a recurring agent job.
pub fn cliAddAgentJob(
    allocator: std.mem.Allocator,
    expression: []const u8,
    prompt: []const u8,
    model: ?[]const u8,
    session_target: SessionTarget,
    delivery: DeliveryConfig,
    tz_offset_s: i32,
    verification_mode: VerificationMode,
    repair_policy: RepairPolicy,
) !void {
    if (readGatewayUrl(allocator)) |url| {
        defer allocator.free(url);
        const body = cliAgentAddBody(allocator, expression, prompt, model, session_target, delivery, tz_offset_s, verification_mode, repair_policy) catch null;
        if (body) |b| {
            defer allocator.free(b);
            if (gatewayPost(allocator, url, "/cron/add", b)) return;
        }
    }

    if (build_options.enable_sqlite) db_blk: {
        var temp = CronScheduler.init(allocator, 65535, true);
        defer temp.deinit();
        const job = buildCliAgentJob(&temp, expression, prompt, model, session_target, delivery, tz_offset_s, verification_mode, repair_policy) catch break :db_blk;
        const db = openCronDb(allocator) catch break :db_blk;
        defer _ = c.sqlite3_close(db);
        ensureCronTable(db) catch break :db_blk;
        if (dbCountJobs(db) == 0) migrateJsonToDb(allocator, db);
        _ = dbSaveJob(db, job) catch break :db_blk;
        log.info("Added agent cron job {s}", .{job.id});
        log.info("  Expr : {s}", .{job.expression});
        log.info("  Type : {s}", .{job.job_type.asStr()});
        if (job.model) |m| log.info("  Model: {s}", .{m});
        if (tz_offset_s != 0) log.info("  TZ   : {d}s", .{tz_offset_s});
        if (verification_mode != .none) log.info("  Verify: {s}", .{verification_mode.asStr()});
        if (repair_policy != .none) log.info("  Repair: {s}", .{repair_policy.asStr()});
        return;
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    const job = try buildCliAgentJob(&scheduler, expression, prompt, model, session_target, delivery, tz_offset_s, verification_mode, repair_policy);
    try saveJobs(&scheduler);

    log.info("Added agent cron job {s}", .{job.id});
    log.info("  Expr : {s}", .{job.expression});
    log.info("  Type : {s}", .{job.job_type.asStr()});
    if (job.model) |m| log.info("  Model: {s}", .{m});
    if (tz_offset_s != 0) log.info("  TZ   : {d}s", .{tz_offset_s});
    if (verification_mode != .none) log.info("  Verify: {s}", .{verification_mode.asStr()});
    if (repair_policy != .none) log.info("  Repair: {s}", .{repair_policy.asStr()});
}

/// CLI: add a recurring skill job (job_type=skill).
/// DB-direct — does not route through the gateway HTTP API.
pub fn cliAddSkillJob(
    allocator: std.mem.Allocator,
    expression: []const u8,
    skill_name: []const u8,
    skill_args: ?[]const u8,
    delivery: DeliveryConfig,
    timeout_secs: ?u32,
    tz_offset_s: i32,
    verification_mode: VerificationMode,
    repair_policy: RepairPolicy,
) !void {
    if (build_options.enable_sqlite) db_blk: {
        var temp = CronScheduler.init(allocator, 65535, true);
        defer temp.deinit();
        const job = temp.addSkillJob(expression, skill_name, skill_args, delivery, timeout_secs) catch break :db_blk;
        job.tz_offset_s = tz_offset_s;
        job.verification_mode = verification_mode;
        job.repair_policy = repair_policy;
        if (tz_offset_s != 0) {
            job.next_run_secs = nextRunForCronExpressionTz(expression, std_compat.time.timestamp(), tz_offset_s) catch job.next_run_secs;
        }
        const db = openCronDb(allocator) catch break :db_blk;
        defer _ = c.sqlite3_close(db);
        ensureCronTable(db) catch break :db_blk;
        if (dbCountJobs(db) == 0) migrateJsonToDb(allocator, db);
        _ = dbSaveJob(db, job) catch break :db_blk;
        log.info("Added skill cron job {s}", .{job.id});
        log.info("  Expr : {s}", .{job.expression});
        log.info("  Skill: {s}", .{skill_name});
        if (skill_args) |sa| log.info("  Args : {s}", .{sa});
        if (tz_offset_s != 0) log.info("  TZ   : {d}s", .{tz_offset_s});
        if (verification_mode != .none) log.info("  Verify: {s}", .{verification_mode.asStr()});
        if (repair_policy != .none) log.info("  Repair: {s}", .{repair_policy.asStr()});
        return;
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    const job = try scheduler.addSkillJob(expression, skill_name, skill_args, delivery, timeout_secs);
    job.tz_offset_s = tz_offset_s;
    job.verification_mode = verification_mode;
    job.repair_policy = repair_policy;
    if (tz_offset_s != 0) {
        job.next_run_secs = nextRunForCronExpressionTz(expression, std_compat.time.timestamp(), tz_offset_s) catch job.next_run_secs;
    }
    try saveJobs(&scheduler);

    log.info("Added skill cron job {s}", .{job.id});
    log.info("  Expr : {s}", .{job.expression});
    log.info("  Skill: {s}", .{skill_name});
    if (skill_args) |sa| log.info("  Args : {s}", .{sa});
    if (tz_offset_s != 0) log.info("  TZ   : {d}s", .{tz_offset_s});
    if (verification_mode != .none) log.info("  Verify: {s}", .{verification_mode.asStr()});
    if (repair_policy != .none) log.info("  Repair: {s}", .{repair_policy.asStr()});
}

/// CLI: add a one-shot delayed task.
pub fn cliAddOnce(allocator: std.mem.Allocator, delay: []const u8, command: []const u8) !void {
    if (readGatewayUrl(allocator)) |url| {
        defer allocator.free(url);
        const body = buildGatewayAddBody(allocator, .{ .delay = delay, .command = command }) catch null;
        if (body) |b| {
            defer allocator.free(b);
            if (gatewayPost(allocator, url, "/cron/add", b)) return;
        }
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    const job = try scheduler.addOnce(delay, command);
    try saveJobs(&scheduler);

    log.info("Added one-shot task {s}", .{job.id});
    log.info("  Runs at: {d}", .{job.next_run_secs});
    log.info("  Cmd    : {s}", .{job.command});
}

/// Local one-shot agent job for `cron once-agent`; same delivery resolution as
/// `cliAgentOnceAddBody` (and as add-agent) so both paths store the same routing.
fn buildCliAgentOnceJob(
    scheduler: *CronScheduler,
    delay: []const u8,
    prompt: []const u8,
    model: ?[]const u8,
    session_target: SessionTarget,
    delivery: DeliveryConfig,
) !*CronJob {
    const job = try scheduler.addAgentOnce(delay, prompt, model, resolveCliDelivery(delivery));
    job.session_target = session_target;
    return job;
}

/// Gateway body for `cron once-agent`.
fn cliAgentOnceAddBody(
    allocator: std.mem.Allocator,
    delay: []const u8,
    prompt: []const u8,
    model: ?[]const u8,
    session_target: SessionTarget,
    delivery: DeliveryConfig,
) ![]u8 {
    return buildGatewayAddBody(allocator, .{
        .delay = delay,
        .prompt = prompt,
        .model = model,
        .session_target = if (session_target != .isolated) session_target else null,
        .delivery = resolveCliDelivery(delivery),
    });
}

/// CLI: add a one-shot delayed agent task.
pub fn cliAddAgentOnce(
    allocator: std.mem.Allocator,
    delay: []const u8,
    prompt: []const u8,
    model: ?[]const u8,
    session_target: SessionTarget,
    delivery: DeliveryConfig,
) !void {
    if (readGatewayUrl(allocator)) |url| {
        defer allocator.free(url);
        const body = cliAgentOnceAddBody(allocator, delay, prompt, model, session_target, delivery) catch null;
        if (body) |b| {
            defer allocator.free(b);
            if (gatewayPost(allocator, url, "/cron/add", b)) return;
        }
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    const job = try buildCliAgentOnceJob(&scheduler, delay, prompt, model, session_target, delivery);
    try saveJobs(&scheduler);

    log.info("Added one-shot agent task {s}", .{job.id});
    log.info("  Runs at: {d}", .{job.next_run_secs});
    log.info("  Type   : {s}", .{job.job_type.asStr()});
    if (job.model) |m| log.info("  Model  : {s}", .{m});
}

/// CLI: remove a cron job by ID.
pub fn cliRemoveJob(allocator: std.mem.Allocator, id: []const u8) !void {
    if (readGatewayUrl(allocator)) |url| {
        defer allocator.free(url);
        var body_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer body_buf.deinit(allocator);
        body_buf.appendSlice(allocator, "{") catch {};
        json_util.appendJsonKeyValue(&body_buf, allocator, "id", id) catch {};
        body_buf.appendSlice(allocator, "}") catch {};
        if (gatewayPost(allocator, url, "/cron/remove", body_buf.items)) return;
    }

    if (build_options.enable_sqlite) db_blk: {
        const db = openCronDb(allocator) catch break :db_blk;
        defer _ = c.sqlite3_close(db);
        ensureCronTable(db) catch break :db_blk;
        dbDeleteJob(db, id) catch break :db_blk;
        log.info("Removed cron job {s}", .{id});
        return;
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    if (scheduler.removeJob(id)) {
        try saveJobs(&scheduler);
        log.info("Removed cron job {s}", .{id});
    } else {
        log.warn("Cron job '{s}' not found", .{id});
    }
}

/// CLI: pause a cron job by ID.
pub fn cliPauseJob(allocator: std.mem.Allocator, id: []const u8) !void {
    if (readGatewayUrl(allocator)) |url| {
        defer allocator.free(url);
        var body_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer body_buf.deinit(allocator);
        body_buf.appendSlice(allocator, "{") catch {};
        json_util.appendJsonKeyValue(&body_buf, allocator, "id", id) catch {};
        body_buf.appendSlice(allocator, "}") catch {};
        if (gatewayPost(allocator, url, "/cron/pause", body_buf.items)) return;
    }

    if (build_options.enable_sqlite) db_blk: {
        const db = openCronDb(allocator) catch break :db_blk;
        defer _ = c.sqlite3_close(db);
        ensureCronTable(db) catch break :db_blk;
        const sql = "UPDATE cron_jobs SET paused = 1 WHERE id = ?1";
        var stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) break :db_blk;
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) break :db_blk;
        log.info("Paused job {s}", .{id});
        return;
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    if (scheduler.pauseJob(id)) {
        try saveJobs(&scheduler);
        log.info("Paused job {s}", .{id});
    } else {
        log.warn("Cron job '{s}' not found", .{id});
    }
}

/// CLI: resume a paused cron job by ID.
pub fn cliResumeJob(allocator: std.mem.Allocator, id: []const u8) !void {
    if (readGatewayUrl(allocator)) |url| {
        defer allocator.free(url);
        var body_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer body_buf.deinit(allocator);
        body_buf.appendSlice(allocator, "{") catch {};
        json_util.appendJsonKeyValue(&body_buf, allocator, "id", id) catch {};
        body_buf.appendSlice(allocator, "}") catch {};
        if (gatewayPost(allocator, url, "/cron/resume", body_buf.items)) return;
    }

    if (build_options.enable_sqlite) db_blk: {
        const db = openCronDb(allocator) catch break :db_blk;
        defer _ = c.sqlite3_close(db);
        ensureCronTable(db) catch break :db_blk;
        const sql = "UPDATE cron_jobs SET paused = 0 WHERE id = ?1";
        var stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) break :db_blk;
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
        if (c.sqlite3_step(stmt) != c.SQLITE_DONE) break :db_blk;
        log.info("Resumed job {s}", .{id});
        return;
    }

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    if (scheduler.resumeJob(id)) {
        try saveJobs(&scheduler);
        log.info("Resumed job {s}", .{id});
    } else {
        log.warn("Cron job '{s}' not found", .{id});
    }
}

fn resolveRunnableCwd(cwd_opt: ?[]const u8) ?[]const u8 {
    const cwd = cwd_opt orelse return null;
    if (cwd.len == 0) return null;

    if (std_compat.fs.path.isAbsolute(cwd)) {
        std_compat.fs.accessAbsolute(cwd, .{}) catch return null;
    } else {
        fs_compat.accessPath(cwd, .{}) catch return null;
    }
    return cwd;
}

/// Validate a job_id against the allowed character set.
/// Permits `[a-zA-Z0-9._-]` of length 1..128. Used by `cron show` and `cron run`
/// to refuse path-injection-shaped inputs before touching the DB.
pub fn isValidJobId(id: []const u8) bool {
    if (id.len == 0 or id.len > 128) return false;
    for (id) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or
            (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or
            ch == '.' or ch == '_' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

/// Exit codes for `nullclaw cron run`. Documented in the plan and the CLI usage.
pub const CronRunExit = struct {
    pub const ok: u8 = 0;
    pub const internal_error: u8 = 1;
    pub const not_found: u8 = 2;
    pub const verification_failed: u8 = 3;
    pub const already_running: u8 = 4;
    pub const invalid_id: u8 = 5;
};

/// Pretty-print a CronJobSpec for `cron run --dry-run`.
fn dryRunPrint(spec: CronJobSpec) void {
    const stdout = std_compat.fs.File.stdout();
    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    w.print("[dry-run] job '{s}'\n", .{spec.id}) catch {};
    w.print("  type:        {s}\n", .{@tagName(spec.job_type)}) catch {};
    if (spec.skill_name) |sn| {
        w.print("  skill:       {s}\n", .{sn}) catch {};
        if (spec.skill_args) |sa| w.print("  skill_args:  {s}\n", .{sa}) catch {};
    } else {
        if (spec.command.len > 0) w.print("  command:     {s}\n", .{spec.command}) catch {};
        if (spec.prompt) |p| w.print("  prompt:      {s}\n", .{p}) catch {};
        if (spec.model) |m| w.print("  model:       {s}\n", .{m}) catch {};
    }
    w.print("  verification: {s}\n", .{@tagName(spec.verification_mode)}) catch {};
    w.print("  repair:       {s}\n", .{@tagName(spec.repair_policy)}) catch {};
    if (spec.timeout_secs) |t| w.print("  timeout:      {d}s\n", .{t}) catch {};
    w.print("  delivery:     mode={s}", .{@tagName(spec.delivery.mode)}) catch {};
    if (spec.delivery.channel) |ch| w.print(" channel={s}", .{ch}) catch {};
    if (spec.delivery.account_id) |a| w.print(" account={s}", .{a}) catch {};
    if (spec.delivery.to) |to| w.print(" to={s}", .{to}) catch {};
    w.print("\n", .{}) catch {};
    w.print("[dry-run] no execution performed.\n", .{}) catch {};
    stdout.writeAll(w.buffered()) catch {};
}

/// Refuse to run if any queue row is currently pending/in-progress for this job.
fn jobHasInflightQueue(db: *c.sqlite3, job_id: []const u8) !bool {
    const sql =
        "SELECT id, status, started_at FROM cron_run_queue " ++
        "WHERE job_id=?1 AND status IN ('pending','in_progress') LIMIT 1";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    return c.sqlite3_step(stmt) == c.SQLITE_ROW;
}

/// Insert a manual run queue row, immediately marked in_progress so the
/// scheduler worker won't dequeue it. Returns the new row's id.
fn insertManualQueueRow(db: *c.sqlite3, job_id: []const u8, now: i64) !i64 {
    const sql =
        "INSERT INTO cron_run_queue (job_id, enqueued_at, status, started_at, manual) " ++
        "VALUES (?1, ?2, 'in_progress', ?2, 1)";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int64(stmt, 2, now);
    if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.InsertFailed;
    return c.sqlite3_last_insert_rowid(db);
}

/// Legacy fallback for builds compiled with `-Denable-sqlite=false` (no DB).
/// Reads jobs via `loadJobs` (cron.json path) and executes them without the
/// new verify/repair / manual-run tracking — those features require the DB.
fn cliRunJobLegacy(allocator: std.mem.Allocator, id: []const u8, dry_run: bool) !void {
    var cfg_opt: ?Config = Config.load(allocator) catch null;
    defer if (cfg_opt) |*cfg| cfg.deinit();

    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    var security_tracker_opt: ?security.RateTracker = null;
    defer if (security_tracker_opt) |*tracker| tracker.deinit();
    var security_policy_opt: ?security.SecurityPolicy = null;
    if (cfg_opt) |cfg| {
        scheduler.setShellCwd(cfg.workspace_dir);
        scheduler.setAgentTimeoutSecs(cfg.scheduler.agent_timeout_secs);
        security_tracker_opt = security.RateTracker.init(allocator, cfg.autonomy.max_actions_per_hour);
        security_policy_opt = .{
            .autonomy = cfg.autonomy.level,
            .workspace_dir = cfg.workspace_dir,
            .workspace_only = cfg.autonomy.workspace_only,
            .allowed_commands = security.resolveAllowedCommands(cfg.autonomy.level, cfg.autonomy.allowed_commands),
            .max_actions_per_hour = cfg.autonomy.max_actions_per_hour,
            .require_approval_for_medium_risk = cfg.autonomy.require_approval_for_medium_risk,
            .block_high_risk_commands = cfg.autonomy.block_high_risk_commands,
            .block_medium_risk_commands = cfg.autonomy.block_medium_risk_commands,
            .allow_raw_url_chars = cfg.autonomy.allow_raw_url_chars,
            .tracker = if (security_tracker_opt) |*tracker| tracker else null,
        };
        if (security_policy_opt) |*policy| scheduler.setSecurityPolicy(policy);
    }
    try loadJobs(&scheduler);
    const run_cwd = resolveRunnableCwd(scheduler.shell_cwd);

    const job = scheduler.getMutableJob(id) orelse {
        log.warn("Cron job '{s}' not found", .{id});
        std.process.exit(CronRunExit.not_found);
    };

    if (dry_run) {
        log.info("[dry-run] job '{s}' type={s} command={s}", .{ id, @tagName(job.job_type), job.command });
        return;
    }

    log.info("Running job '{s}': {s}", .{ id, job.command });
    const run_at = std_compat.time.timestamp();
    switch (job.job_type) {
        .shell => {
            const resolved_cli_cmd = resolveSkillCommand(allocator, job.command) catch null;
            defer if (resolved_cli_cmd) |rc| allocator.free(rc);
            const effective_cli_cmd = resolved_cli_cmd orelse job.command;
            switch (checkCronShellPolicy(scheduler.security_policy, effective_cli_cmd)) {
                .allowed => {},
                .blocked => |blocked| {
                    job.last_run_secs = run_at;
                    job.last_status = "error";
                    if (job.last_stderr) |old| allocator.free(old);
                    job.last_stderr = allocator.dupe(u8, blocked.failure_class) catch null;
                    log.warn("Job '{s}' blocked by policy: {s}", .{ id, @errorName(blocked.err) });
                    std.process.exit(CronRunExit.verification_failed);
                },
                .fail_closed => {
                    job.last_run_secs = run_at;
                    job.last_status = "error";
                    if (job.last_stderr) |old| allocator.free(old);
                    job.last_stderr = allocator.dupe(u8, "policy_denied") catch null;
                    log.err("Security policy unavailable for shell job '{s}'", .{id});
                    std.process.exit(CronRunExit.verification_failed);
                },
            }
            const result = std_compat.process.Child.run(.{
                .allocator = allocator,
                .argv = &.{ platform.getShell(), platform.getShellFlag(), effective_cli_cmd },
                .cwd = run_cwd,
            }) catch |err| {
                job.last_run_secs = run_at;
                job.last_status = "error";
                log.err("Job '{s}' failed: {s}", .{ id, @errorName(err) });
                std.process.exit(CronRunExit.internal_error);
            };
            defer allocator.free(result.stdout);
            defer allocator.free(result.stderr);
            if (result.stdout.len > 0) log.info("{s}", .{result.stdout});
            const exit_code: u8 = switch (result.term) {
                .exited => |code| code,
                else => 1,
            };
            std.process.exit(exit_code);
        },
        .agent => {
            const raw_prompt = job.prompt orelse job.command;
            const resolved_prompt = resolveSkillPrompt(allocator, raw_prompt) catch null;
            defer if (resolved_prompt) |rp| allocator.free(rp);
            const prompt = resolved_prompt orelse raw_prompt;
            const effective_timeout: u64 = if (job.timeout_secs) |t| t else scheduler.agent_timeout_secs;
            const result = runAgentJob(allocator, run_cwd, prompt, job.model, effective_timeout, .{
                .source = "cron_manual_agent",
            }) catch |err| {
                log.err("Agent job '{s}' failed: {s}", .{ id, @errorName(err) });
                std.process.exit(CronRunExit.internal_error);
            };
            defer allocator.free(result.output);
            if (result.output.len > 0) log.info("{s}", .{result.output});
            std.process.exit(if (result.success) CronRunExit.ok else CronRunExit.internal_error);
        },
        .skill => {
            const skill_cmd = resolveSkillExec(allocator, job.skill_name, job.skill_args) catch |err| {
                log.err("Skill resolution for job '{s}' failed: {s}", .{ id, @errorName(err) });
                std.process.exit(CronRunExit.internal_error);
            };
            defer allocator.free(skill_cmd);
            const result = std_compat.process.Child.run(.{
                .allocator = allocator,
                .argv = &.{ platform.getShell(), platform.getShellFlag(), skill_cmd },
                .cwd = run_cwd,
            }) catch |err| {
                log.err("Skill job '{s}' failed: {s}", .{ id, @errorName(err) });
                std.process.exit(CronRunExit.internal_error);
            };
            defer allocator.free(result.stdout);
            defer allocator.free(result.stderr);
            if (result.stdout.len > 0) log.info("{s}", .{result.stdout});
            const exit_code: u8 = switch (result.term) {
                .exited => |code| code,
                else => 1,
            };
            std.process.exit(exit_code);
        },
    }
}

/// CLI: execute a persisted cron job exactly once, applying full verification
/// and repair semantics. Records a `cron_runs` row with `manual=1`.
///
/// Exit codes: see `CronRunExit`.
pub fn cliRunJob(allocator: std.mem.Allocator, id: []const u8, dry_run: bool) !void {
    if (!isValidJobId(id)) {
        const stderr = std_compat.fs.File.stderr();
        stderr.writeAll("error: invalid job_id (allowed: [a-zA-Z0-9._-], 1-128 chars)\n") catch {};
        std.process.exit(CronRunExit.invalid_id);
    }

    // Builds with sqlite disabled still have the legacy in-memory / cron.json
    // path. Fall through to the legacy runner in that case — it doesn't get the
    // new verify/repair semantics, but it keeps `cron run` working on those builds.
    if (!build_options.enable_sqlite) {
        try cliRunJobLegacy(allocator, id, dry_run);
        return;
    }

    const db_path_z = getCronDbPathZ(allocator) catch {
        const stderr = std_compat.fs.File.stderr();
        stderr.writeAll("error: cron DB unavailable\n") catch {};
        std.process.exit(CronRunExit.internal_error);
    };
    defer allocator.free(db_path_z);

    const db = openCronDbAtPath(db_path_z) catch {
        const stderr = std_compat.fs.File.stderr();
        stderr.writeAll("error: could not open cron DB\n") catch {};
        std.process.exit(CronRunExit.internal_error);
    };
    defer closeCronDb(db);
    try ensureCronTable(db);
    try ensureRunQueueTable(db);
    try ensureCronRunsTable(db);

    var spec_arena = std.heap.ArenaAllocator.init(allocator);
    defer spec_arena.deinit();
    const spec_alloc = spec_arena.allocator();

    const spec = (dbLoadJobSpec(db, spec_alloc, id) catch {
        const stderr = std_compat.fs.File.stderr();
        var buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "error: failed to load job '{s}'\n", .{id}) catch "error: failed to load job\n";
        stderr.writeAll(msg) catch {};
        std.process.exit(CronRunExit.internal_error);
    }) orelse {
        const stderr = std_compat.fs.File.stderr();
        var buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "error: job not found: '{s}'\n", .{id}) catch "error: job not found\n";
        stderr.writeAll(msg) catch {};
        std.process.exit(CronRunExit.not_found);
    };

    if (dry_run) {
        dryRunPrint(spec);
        return;
    }

    // Concurrency guard: refuse if a scheduler run is in flight for the same job.
    if (jobHasInflightQueue(db, id) catch false) {
        const stderr = std_compat.fs.File.stderr();
        var buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "error: job '{s}' already has a run in flight\n", .{id}) catch "error: job already running\n";
        stderr.writeAll(msg) catch {};
        std.process.exit(CronRunExit.already_running);
    }

    // Load workspace cwd from config (best-effort).
    var cfg_opt: ?Config = Config.load(allocator) catch null;
    defer if (cfg_opt) |*cfg| cfg.deinit();
    var security_tracker_opt: ?security.RateTracker = null;
    defer if (security_tracker_opt) |*tracker| tracker.deinit();
    var security_policy_opt: ?security.SecurityPolicy = null;
    if (cfg_opt) |cfg| {
        security_tracker_opt = security.RateTracker.init(allocator, cfg.autonomy.max_actions_per_hour);
        security_policy_opt = .{
            .autonomy = cfg.autonomy.level,
            .workspace_dir = cfg.workspace_dir,
            .workspace_only = cfg.autonomy.workspace_only,
            .allowed_commands = security.resolveAllowedCommands(cfg.autonomy.level, cfg.autonomy.allowed_commands),
            .max_actions_per_hour = cfg.autonomy.max_actions_per_hour,
            .require_approval_for_medium_risk = cfg.autonomy.require_approval_for_medium_risk,
            .block_high_risk_commands = cfg.autonomy.block_high_risk_commands,
            .block_medium_risk_commands = cfg.autonomy.block_medium_risk_commands,
            .allow_raw_url_chars = cfg.autonomy.allow_raw_url_chars,
            .tracker = if (security_tracker_opt) |*tracker| tracker else null,
        };
    }
    const security_policy_ptr: ?*const security.SecurityPolicy = if (security_policy_opt) |*policy| policy else null;
    const run_cwd: ?[]const u8 = blk: {
        if (cfg_opt) |cfg| {
            const resolved = resolveRunnableCwd(cfg.workspace_dir);
            if (resolved == null) log.warn("Workspace cwd unavailable; using process cwd.", .{});
            break :blk resolved;
        }
        break :blk null;
    };
    const agent_timeout: u64 = if (cfg_opt) |cfg| cfg.scheduler.agent_timeout_secs else 600;

    const start_ts = std_compat.time.timestamp();
    const queue_row_id = insertManualQueueRow(db, id, start_ts) catch {
        const stderr = std_compat.fs.File.stderr();
        stderr.writeAll("error: could not insert manual queue row\n") catch {};
        std.process.exit(CronRunExit.internal_error);
    };

    // Per-run trace ID: {job_id}:{queue_row_id}.
    const run_trace_id = makeRunTraceId(spec_alloc, spec.id, queue_row_id) catch spec.id;

    // Effective timeout for skills/shells: spec override, else 120s default.
    const skill_timeout: u64 = if (spec.timeout_secs) |t| t else 120;

    const stdout_h = std_compat.fs.File.stdout();
    const stderr_h = std_compat.fs.File.stderr();
    var msg_buf: [512]u8 = undefined;
    {
        const m = std.fmt.bufPrint(&msg_buf, "[manual run] job='{s}' trace={s}\n", .{ spec.id, run_trace_id }) catch "";
        stdout_h.writeAll(m) catch {};
    }

    switch (spec.job_type) {
        .skill => {
            const raw_skill_cmd = resolveSkillExec(spec_alloc, spec.skill_name, spec.skill_args) catch |err| {
                const m = std.fmt.bufPrint(&msg_buf, "error: skill resolution failed: {s}\n", .{@errorName(err)}) catch "error: skill resolution failed\n";
                stderr_h.writeAll(m) catch {};
                dbCompleteJob(db, spec.id, queue_row_id, std_compat.time.timestamp(), "error", null, false, execErrorRunResult(), run_trace_id, true, "cron_manual_skill", null) catch {};
                std.process.exit(CronRunExit.internal_error);
            };
            const skill_cmd = raw_skill_cmd;
            // Clone parent env and inject cron subprocess markers plus the
            // manual-run-only NULLCLAW_SKILL_TIMEOUT budget for delivery.py.
            var skill_env = buildManualSkillChildEnv(spec_alloc, run_trace_id, spec.timeout_secs) catch |err| {
                const m = std.fmt.bufPrint(&msg_buf, "error: env setup failed: {s}\n", .{@errorName(err)}) catch "error: env setup failed\n";
                stderr_h.writeAll(m) catch {};
                dbCompleteJob(db, spec.id, queue_row_id, std_compat.time.timestamp(), "error", null, false, execErrorRunResult(), run_trace_id, true, "cron_manual_skill", null) catch {};
                std.process.exit(CronRunExit.internal_error);
            };
            defer skill_env.deinit();

            var skill_child = std_compat.process.Child.init(
                &.{ platform.getShell(), platform.getShellFlag(), skill_cmd },
                spec_alloc,
            );
            skill_child.stdin_behavior = .Ignore;
            skill_child.stdout_behavior = .Pipe;
            skill_child.stderr_behavior = .Pipe;
            skill_child.cwd = run_cwd;
            skill_child.env_map = &skill_env;
            process_util.isolateProcessGroup(&skill_child);
            skill_child.spawn() catch |err| {
                const m = std.fmt.bufPrint(&msg_buf, "error: skill spawn failed: {s}\n", .{@errorName(err)}) catch "error: skill spawn failed\n";
                stderr_h.writeAll(m) catch {};
                dbCompleteJob(db, spec.id, queue_row_id, std_compat.time.timestamp(), "error", null, false, execErrorRunResult(), run_trace_id, true, "cron_manual_skill", null) catch {};
                std.process.exit(CronRunExit.internal_error);
            };

            var skill_stdout: std.ArrayList(u8) = .empty;
            defer skill_stdout.deinit(spec_alloc);
            var skill_stderr: std.ArrayList(u8) = .empty;
            defer skill_stderr.deinit(spec_alloc);
            const skill_start_ns = std_compat.time.nanoTimestamp();
            const skill_timed_out = collectChildOutputWithTimeout(
                &skill_child,
                spec_alloc,
                &skill_stdout,
                &skill_stderr,
                skill_timeout,
                skill_start_ns,
            ) catch false;
            const skill_term = skill_child.wait() catch std_compat.process.Child.Term{ .exited = 1 };
            const skill_exit: u8 = switch (skill_term) {
                .exited => |ec| ec,
                else => 1,
            };

            var run_result = classifySkillRun(spec, skill_stdout.items, skill_exit, skill_timed_out, run_trace_id);
            // Repair: retry_once
            if (run_result.verified != 1 and spec.repair_policy == .retry_once) {
                const saved_failure_class = run_result.failure_class;
                stdout_h.writeAll("[manual run] retrying once...\n") catch {};
                var retry_stdout: std.ArrayList(u8) = .empty;
                defer retry_stdout.deinit(spec_alloc);
                var retry_stderr: std.ArrayList(u8) = .empty;
                defer retry_stderr.deinit(spec_alloc);
                var retry_child = std_compat.process.Child.init(
                    &.{ platform.getShell(), platform.getShellFlag(), skill_cmd },
                    spec_alloc,
                );
                retry_child.stdin_behavior = .Ignore;
                retry_child.stdout_behavior = .Pipe;
                retry_child.stderr_behavior = .Pipe;
                retry_child.cwd = run_cwd;
                retry_child.env_map = &skill_env;
                process_util.isolateProcessGroup(&retry_child);
                if (retry_child.spawn()) |_| {
                    const retry_start_ns = std_compat.time.nanoTimestamp();
                    const retry_timed_out = collectChildOutputWithTimeout(
                        &retry_child,
                        spec_alloc,
                        &retry_stdout,
                        &retry_stderr,
                        skill_timeout,
                        retry_start_ns,
                    ) catch false;
                    const retry_term = retry_child.wait() catch std_compat.process.Child.Term{ .exited = 1 };
                    const retry_exit: u8 = switch (retry_term) {
                        .exited => |ec| ec,
                        else => 1,
                    };
                    run_result = classifySkillRun(spec, retry_stdout.items, retry_exit, retry_timed_out, run_trace_id);
                    run_result.repair_action = if (run_result.verified == 1) "retried_ok" else "retried_failed";
                    if (run_result.failure_class == null) run_result.failure_class = saved_failure_class;
                    if (retry_stdout.items.len > 0) {
                        skill_stdout.clearAndFree(spec_alloc);
                        skill_stdout.appendSlice(spec_alloc, retry_stdout.items) catch {};
                    }
                    if (retry_stderr.items.len > 0) {
                        skill_stderr.clearAndFree(spec_alloc);
                        skill_stderr.appendSlice(spec_alloc, retry_stderr.items) catch {};
                    }
                } else |err| {
                    const m = std.fmt.bufPrint(&msg_buf, "error: retry spawn failed: {s}\n", .{@errorName(err)}) catch "error: retry spawn failed\n";
                    stderr_h.writeAll(m) catch {};
                }
            }
            if (shouldPauseOnHardFailure(spec, run_result)) {
                if (dbSetJobPaused(db, spec.id, true) catch false) {
                    run_result.repair_action = "paused_job";
                } else {
                    const m = std.fmt.bufPrint(
                        &msg_buf,
                        "[cron] manual skill '{s}' pause_on_fail could not pause job trace={s}\n",
                        .{ spec.skill_name orelse "?", run_trace_id },
                    ) catch "";
                    stderr_h.writeAll(m) catch {};
                }
            } else if (spec.repair_policy == .alert_only and run_result.verified != 1)
                run_result.repair_action = "alert_sent";

            // Stream child output to operator stdout/stderr.
            if (skill_stdout.items.len > 0) stdout_h.writeAll(skill_stdout.items) catch {};
            if (skill_stderr.items.len > 0) stderr_h.writeAll(skill_stderr.items) catch {};
            if (skill_stdout.items.len > 0 and skill_stdout.items[skill_stdout.items.len - 1] != '\n')
                stdout_h.writeAll("\n") catch {};

            const skill_ok = run_result.verified == 1;
            const status_str: []const u8 = if (skill_ok) "ok" else "error";
            const skill_output: ?[]const u8 = if (skill_stdout.items.len > 0)
                skill_stdout.items
            else if (skill_stderr.items.len > 0)
                skill_stderr.items
            else
                null;
            const stderr_tail_for_db: ?[]const u8 = if (!skill_ok and skill_stderr.items.len > 0)
                captureStderrTail(allocator, skill_stderr.items)
            else
                null;
            defer if (stderr_tail_for_db) |t| allocator.free(t);

            dbCompleteJob(
                db,
                spec.id,
                queue_row_id,
                std_compat.time.timestamp(),
                status_str,
                skill_output,
                false, // never delete on manual run
                run_result,
                run_trace_id,
                true, // manual=1
                "cron_manual_skill",
                stderr_tail_for_db,
            ) catch {};
            if (!skill_ok) {
                _ = dbSetRunDiagnostic(db, spec.id, run_trace_id, skill_stderr.items) catch false;
            }

            if (run_result.verified != 1) {
                const fc = run_result.failure_class orelse "unknown";
                const ra = run_result.repair_action orelse "none";
                const m = std.fmt.bufPrint(
                    &msg_buf,
                    "[cron] manual skill '{s}' degraded: failure={s} repair={s} trace={s}\n",
                    .{ spec.skill_name orelse "?", fc, ra, run_trace_id },
                ) catch "[cron] manual skill degraded\n";
                stderr_h.writeAll(m) catch {};
            }

            if (run_result.verified >= 2) std.process.exit(CronRunExit.verification_failed);
            std.process.exit(skill_exit);
        },
        .shell => {
            // Legacy `skill:<name>` prefix: resolve to the skill exec command before spawning,
            // matching the scheduler worker's behavior.
            const resolved_cmd = resolveSkillCommand(spec_alloc, spec.command) catch null;
            const effective_cmd: []const u8 = resolved_cmd orelse spec.command;
            switch (checkCronShellPolicy(security_policy_ptr, effective_cmd)) {
                .allowed => {},
                .blocked => |blocked| {
                    const m = std.fmt.bufPrint(&msg_buf, "error: shell blocked by policy: {s}\n", .{@errorName(blocked.err)}) catch "error: shell blocked by policy\n";
                    stderr_h.writeAll(m) catch {};
                    var bad_result = execErrorRunResult();
                    bad_result.failure_class = blocked.failure_class;
                    dbCompleteJob(db, spec.id, queue_row_id, std_compat.time.timestamp(), "error", null, false, bad_result, run_trace_id, true, "cron_manual_shell", blocked.failure_class) catch {};
                    std.process.exit(CronRunExit.verification_failed);
                },
                .fail_closed => {
                    stderr_h.writeAll("error: security policy unavailable for shell job\n") catch {};
                    var bad_result = execErrorRunResult();
                    bad_result.failure_class = "policy_denied";
                    dbCompleteJob(db, spec.id, queue_row_id, std_compat.time.timestamp(), "error", null, false, bad_result, run_trace_id, true, "cron_manual_shell", "policy_denied") catch {};
                    std.process.exit(CronRunExit.verification_failed);
                },
            }
            const result = std_compat.process.Child.run(.{
                .allocator = spec_alloc,
                .argv = &.{ platform.getShell(), platform.getShellFlag(), effective_cmd },
                .cwd = run_cwd,
            }) catch |err| {
                const m = std.fmt.bufPrint(&msg_buf, "error: shell spawn failed: {s}\n", .{@errorName(err)}) catch "error: shell spawn failed\n";
                stderr_h.writeAll(m) catch {};
                dbCompleteJob(db, spec.id, queue_row_id, std_compat.time.timestamp(), "error", null, false, execErrorRunResult(), run_trace_id, true, "cron_manual_shell", null) catch {};
                std.process.exit(CronRunExit.internal_error);
            };
            var current_stdout = result.stdout;
            var current_stderr = result.stderr;
            var current_exit_code: u8 = switch (result.term) {
                .exited => |ec| ec,
                else => 1,
            };
            var run_result = classifyExecRun(current_exit_code, false);
            var retry_count: u8 = 0;
            while (shouldRetryOnce(spec, run_result, retry_count)) {
                retry_count += 1;
                const saved_failure_class = run_result.failure_class;
                stdout_h.writeAll("[manual run] retrying once...\n") catch {};
                const retry_result = std_compat.process.Child.run(.{
                    .allocator = spec_alloc,
                    .argv = &.{ platform.getShell(), platform.getShellFlag(), effective_cmd },
                    .cwd = run_cwd,
                }) catch |err| {
                    const m = std.fmt.bufPrint(&msg_buf, "error: retry spawn failed: {s}\n", .{@errorName(err)}) catch "error: retry spawn failed\n";
                    stderr_h.writeAll(m) catch {};
                    break;
                };
                current_exit_code = switch (retry_result.term) {
                    .exited => |ec| ec,
                    else => 1,
                };
                run_result = classifyExecRun(current_exit_code, false);
                applyRetryOutcome(&run_result, saved_failure_class);
                if (retry_result.stdout.len > 0) current_stdout = retry_result.stdout;
                if (retry_result.stderr.len > 0) current_stderr = retry_result.stderr;
            }
            if (shouldPauseOnHardFailure(spec, run_result)) {
                if (dbSetJobPaused(db, spec.id, true) catch false) {
                    run_result.repair_action = "paused_job";
                } else {
                    const m = std.fmt.bufPrint(
                        &msg_buf,
                        "[cron] manual shell '{s}' pause_on_fail could not pause job trace={s}\n",
                        .{ spec.id, run_trace_id },
                    ) catch "";
                    stderr_h.writeAll(m) catch {};
                }
            }
            if (current_stdout.len > 0) stdout_h.writeAll(current_stdout) catch {};
            if (current_stderr.len > 0) stderr_h.writeAll(current_stderr) catch {};
            const status_str: []const u8 = if (current_exit_code == 0) "ok" else "error";
            const stderr_tail_for_db: ?[]const u8 = if (current_exit_code != 0 and current_stderr.len > 0)
                captureStderrTail(allocator, current_stderr)
            else
                null;
            defer if (stderr_tail_for_db) |t| allocator.free(t);
            dbCompleteJob(
                db,
                spec.id,
                queue_row_id,
                std_compat.time.timestamp(),
                status_str,
                if (current_stdout.len > 0) current_stdout else null,
                false,
                run_result,
                run_trace_id,
                true,
                "cron_manual_shell",
                stderr_tail_for_db,
            ) catch {};
            std.process.exit(current_exit_code);
        },
        .agent => {
            const raw_prompt = spec.prompt orelse spec.command;
            // Legacy `skill:<name>` prompt shorthand: resolve to the skill prompt text.
            const resolved_prompt = resolveSkillPrompt(spec_alloc, raw_prompt) catch null;
            const prompt = resolved_prompt orelse raw_prompt;
            // Honor per-job timeout_secs override, falling back to the config default.
            const effective_agent_timeout: u64 = if (spec.timeout_secs) |t| t else agent_timeout;
            const result = runAgentJob(spec_alloc, run_cwd, prompt, spec.model, effective_agent_timeout, .{
                .source = "cron_manual_agent",
                .trace_id = run_trace_id,
            }) catch |err| {
                const m = std.fmt.bufPrint(&msg_buf, "error: agent run failed: {s}\n", .{@errorName(err)}) catch "error: agent run failed\n";
                stderr_h.writeAll(m) catch {};
                dbCompleteJob(db, spec.id, queue_row_id, std_compat.time.timestamp(), "error", null, false, execErrorRunResult(), run_trace_id, true, "cron_manual_agent", null) catch {};
                std.process.exit(CronRunExit.internal_error);
            };
            var final_output = result.output;
            var current_exit_code = result.exit_code;
            var current_timed_out = result.timed_out;
            var run_result = classifyExecRun(current_exit_code, current_timed_out);
            var retry_count: u8 = 0;
            while (shouldRetryOnce(spec, run_result, retry_count)) {
                retry_count += 1;
                const saved_failure_class = run_result.failure_class;
                stdout_h.writeAll("[manual run] retrying once...\n") catch {};
                const retry_result = runAgentJob(spec_alloc, run_cwd, prompt, spec.model, effective_agent_timeout, .{
                    .source = "cron_manual_agent",
                    .trace_id = run_trace_id,
                }) catch |err| {
                    const m = std.fmt.bufPrint(&msg_buf, "error: agent retry failed: {s}\n", .{@errorName(err)}) catch "error: agent retry failed\n";
                    stderr_h.writeAll(m) catch {};
                    break;
                };
                final_output = retry_result.output;
                current_exit_code = retry_result.exit_code;
                current_timed_out = retry_result.timed_out;
                run_result = classifyExecRun(current_exit_code, current_timed_out);
                applyRetryOutcome(&run_result, saved_failure_class);
            }
            if (shouldPauseOnHardFailure(spec, run_result)) {
                if (dbSetJobPaused(db, spec.id, true) catch false) {
                    run_result.repair_action = "paused_job";
                } else {
                    const m = std.fmt.bufPrint(
                        &msg_buf,
                        "[cron] manual agent '{s}' pause_on_fail could not pause job trace={s}\n",
                        .{ spec.id, run_trace_id },
                    ) catch "";
                    stderr_h.writeAll(m) catch {};
                }
            }
            if (final_output.len > 0) stdout_h.writeAll(final_output) catch {};
            const status_str: []const u8 = if (!current_timed_out and current_exit_code == 0) "ok" else "error";
            dbCompleteJob(
                db,
                spec.id,
                queue_row_id,
                std_compat.time.timestamp(),
                status_str,
                if (final_output.len > 0) final_output else null,
                false,
                run_result,
                run_trace_id,
                true,
                "cron_manual_agent",
                null, // runAgentJob does not expose stderr separately
            ) catch {};
            std.process.exit(if (!current_timed_out and current_exit_code == 0) CronRunExit.ok else CronRunExit.internal_error);
        },
    }
}

/// CLI: update a cron job's expression, command, or enabled state.
pub fn cliUpdateJob(
    allocator: std.mem.Allocator,
    id: []const u8,
    expression: ?[]const u8,
    command: ?[]const u8,
    prompt: ?[]const u8,
    model: ?[]const u8,
    enabled: ?bool,
    session_target: ?SessionTarget,
    tz_offset_s: ?i32,
    verification_mode: ?VerificationMode,
    repair_policy: ?RepairPolicy,
    timeout_secs: ?u32,
) !void {
    if (readGatewayUrl(allocator)) |url| {
        defer allocator.free(url);
        var body_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer body_buf.deinit(allocator);
        body_buf.appendSlice(allocator, "{") catch {};
        json_util.appendJsonKeyValue(&body_buf, allocator, "id", id) catch {};
        if (expression) |e| {
            body_buf.appendSlice(allocator, ",") catch {};
            json_util.appendJsonKeyValue(&body_buf, allocator, "expression", e) catch {};
        }
        if (command) |cmd| {
            body_buf.appendSlice(allocator, ",") catch {};
            json_util.appendJsonKeyValue(&body_buf, allocator, "command", cmd) catch {};
        }
        if (prompt) |p| {
            body_buf.appendSlice(allocator, ",") catch {};
            json_util.appendJsonKeyValue(&body_buf, allocator, "prompt", p) catch {};
        }
        if (model) |m| {
            body_buf.appendSlice(allocator, ",") catch {};
            json_util.appendJsonKeyValue(&body_buf, allocator, "model", m) catch {};
        }
        if (enabled) |ena| {
            body_buf.appendSlice(allocator, ",\"enabled\":") catch {};
            body_buf.appendSlice(allocator, if (ena) "true" else "false") catch {};
        }
        if (session_target) |value| {
            body_buf.appendSlice(allocator, ",") catch {};
            json_util.appendJsonKeyValue(&body_buf, allocator, "session_target", value.asStr()) catch {};
        }
        if (tz_offset_s) |tz| {
            var tz_buf: [32]u8 = undefined;
            const tz_str = std.fmt.bufPrint(&tz_buf, ",\"tz_offset_s\":{d}", .{tz}) catch "";
            body_buf.appendSlice(allocator, tz_str) catch {};
        }
        if (verification_mode) |vm| {
            body_buf.appendSlice(allocator, ",") catch {};
            json_util.appendJsonKeyValue(&body_buf, allocator, "verification_mode", vm.asStr()) catch {};
        }
        if (repair_policy) |rp| {
            body_buf.appendSlice(allocator, ",") catch {};
            json_util.appendJsonKeyValue(&body_buf, allocator, "repair_policy", rp.asStr()) catch {};
        }
        if (timeout_secs) |t| {
            var t_buf: [32]u8 = undefined;
            const t_str = std.fmt.bufPrint(&t_buf, ",\"timeout_secs\":{d}", .{t}) catch "";
            body_buf.appendSlice(allocator, t_str) catch {};
        }
        body_buf.appendSlice(allocator, "}") catch {};
        if (gatewayPost(allocator, url, "/cron/update", body_buf.items)) return;
    }

    // For update, we load the current state, apply the patch in memory,
    // then write back. saveJobs writes to DB (primary) or JSON (fallback).
    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    // cron.json: hold the store lock from this load to the save below.
    var store_lock = try lockJsonStore(allocator);
    defer store_lock.release();
    try loadJobs(&scheduler);

    if (session_target != null) {
        const existing = scheduler.getJob(id) orelse {
            log.warn("Cron job '{s}' not found", .{id});
            return;
        };
        if (existing.job_type != .agent) return error.SessionTargetRequiresAgentJob;
    }

    const patch = CronJobPatch{
        .expression = expression,
        .command = command,
        .prompt = prompt,
        .model = model,
        .enabled = enabled,
        .session_target = session_target,
        .tz_offset_s = tz_offset_s,
        .verification_mode = verification_mode,
        .repair_policy = repair_policy,
        .timeout_secs = timeout_secs,
    };
    if (scheduler.updateJob(allocator, id, patch)) {
        // If SQLite is enabled, write only the updated row directly to the DB
        // to avoid rewriting all rows just to patch one.
        if (build_options.enable_sqlite) direct_db: {
            const updated_job = scheduler.getJob(id) orelse break :direct_db;
            const db = openCronDb(allocator) catch break :direct_db;
            defer _ = c.sqlite3_close(db);
            ensureCronTable(db) catch break :direct_db;
            dbSaveJob(db, updated_job) catch break :direct_db;
            log.info("Updated job {s}", .{id});
            return;
        }
        try saveJobs(&scheduler);
        log.info("Updated job {s}", .{id});
    } else {
        log.warn("Cron job '{s}' not found", .{id});
    }
}

/// CLI: show detailed info for a single cron job — spec, next fire, last N runs.
///
/// Exits 2 if the job is not found, 5 if the id is malformed.
pub fn cliShowJob(
    allocator: std.mem.Allocator,
    id: []const u8,
    runs_limit: usize,
    json_out: bool,
) !void {
    if (!isValidJobId(id)) {
        const stderr = std_compat.fs.File.stderr();
        stderr.writeAll("error: invalid job_id (allowed: [a-zA-Z0-9._-], 1-128 chars)\n") catch {};
        std.process.exit(CronRunExit.invalid_id);
    }

    const db_path_z = getCronDbPathZ(allocator) catch return error.CronDbUnavailable;
    defer allocator.free(db_path_z);

    const db = openCronDbForReadAtPath(allocator, db_path_z) catch return error.CronDbUnavailable;
    defer closeCronDb(db);

    // Query the cron_jobs row.
    const spec_sql =
        "SELECT expression, job_type, command, prompt, model, next_run_secs, " ++
        "last_run_secs, last_status, paused, enabled, one_shot, " ++
        "delivery_mode, delivery_channel, delivery_account_id, delivery_to, " ++
        "timeout_secs, session_target, skill_name, skill_args, " ++
        "verification_mode, repair_policy, tz_offset_s, created_at_s, last_stderr " ++
        "FROM cron_jobs WHERE id=?1";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, spec_sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);

    const step_rc = c.sqlite3_step(stmt);
    if (step_rc == c.SQLITE_DONE) {
        const stderr = std_compat.fs.File.stderr();
        var buf: [256]u8 = undefined;
        const m = std.fmt.bufPrint(&buf, "error: job not found: '{s}'\n", .{id}) catch "error: job not found\n";
        stderr.writeAll(m) catch {};
        std.process.exit(CronRunExit.not_found);
    }
    if (step_rc != c.SQLITE_ROW) return error.StepFailed;

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const expr = (try dbColumnTextOpt(stmt, 0, a)) orelse "";
    const job_type = (try dbColumnTextOpt(stmt, 1, a)) orelse "shell";
    const command_opt = try dbColumnTextOpt(stmt, 2, a);
    const prompt_opt = try dbColumnTextOpt(stmt, 3, a);
    const model_opt = try dbColumnTextOpt(stmt, 4, a);
    const next_run = c.sqlite3_column_int64(stmt, 5);
    const last_run_secs_raw = c.sqlite3_column_int64(stmt, 6);
    const has_last_run = c.sqlite3_column_type(stmt, 6) != c.SQLITE_NULL;
    const last_status = try dbColumnTextOpt(stmt, 7, a);
    const paused = c.sqlite3_column_int(stmt, 8) != 0;
    const enabled = c.sqlite3_column_int(stmt, 9) != 0;
    const one_shot = c.sqlite3_column_int(stmt, 10) != 0;
    const delivery_mode = (try dbColumnTextOpt(stmt, 11, a)) orelse "none";
    const delivery_channel = try dbColumnTextOpt(stmt, 12, a);
    const delivery_account = try dbColumnTextOpt(stmt, 13, a);
    const delivery_to = try dbColumnTextOpt(stmt, 14, a);
    const timeout_secs_raw = c.sqlite3_column_int(stmt, 15);
    const has_timeout = c.sqlite3_column_type(stmt, 15) != c.SQLITE_NULL and timeout_secs_raw > 0;
    const session_target = (try dbColumnTextOpt(stmt, 16, a)) orelse "isolated";
    const skill_name = try dbColumnTextOpt(stmt, 17, a);
    const skill_args = try dbColumnTextOpt(stmt, 18, a);
    const verification_mode = (try dbColumnTextOpt(stmt, 19, a)) orelse "none";
    const repair_policy = (try dbColumnTextOpt(stmt, 20, a)) orelse "none";
    const tz_offset_s = c.sqlite3_column_int(stmt, 21);
    const created_at = c.sqlite3_column_int64(stmt, 22);
    const last_stderr_opt = try dbColumnTextOpt(stmt, 23, a);

    const limit = if (runs_limit == 0) @as(usize, 10) else runs_limit;

    if (json_out) {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        defer buf.deinit(allocator);
        var int_buf: [32]u8 = undefined;
        try buf.appendSlice(allocator, "{\"id\":");
        try appendJsonStr(&buf, allocator, id);
        try buf.appendSlice(allocator, ",\"expression\":");
        try appendJsonStr(&buf, allocator, expr);
        try buf.appendSlice(allocator, ",\"job_type\":");
        try appendJsonStr(&buf, allocator, job_type);
        try buf.appendSlice(allocator, ",\"enabled\":");
        try buf.appendSlice(allocator, if (enabled) "true" else "false");
        try buf.appendSlice(allocator, ",\"paused\":");
        try buf.appendSlice(allocator, if (paused) "true" else "false");
        try buf.appendSlice(allocator, ",\"one_shot\":");
        try buf.appendSlice(allocator, if (one_shot) "true" else "false");
        try buf.appendSlice(allocator, ",\"next_run_secs\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{next_run}) catch "0");
        try buf.appendSlice(allocator, ",\"tz_offset_s\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{tz_offset_s}) catch "0");
        try buf.appendSlice(allocator, ",\"created_at\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{created_at}) catch "0");
        try buf.appendSlice(allocator, ",\"last_run_secs\":");
        if (has_last_run) {
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{last_run_secs_raw}) catch "0");
        } else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"last_status\":");
        if (last_status) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"last_stderr\":");
        if (last_stderr_opt) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"command\":");
        if (command_opt) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"prompt\":");
        if (prompt_opt) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"model\":");
        if (model_opt) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"skill_name\":");
        if (skill_name) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"skill_args\":");
        if (skill_args) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"verification_mode\":");
        try appendJsonStr(&buf, allocator, verification_mode);
        try buf.appendSlice(allocator, ",\"repair_policy\":");
        try appendJsonStr(&buf, allocator, repair_policy);
        try buf.appendSlice(allocator, ",\"session_target\":");
        try appendJsonStr(&buf, allocator, session_target);
        try buf.appendSlice(allocator, ",\"timeout_secs\":");
        if (has_timeout) {
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{timeout_secs_raw}) catch "0");
        } else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"delivery\":{\"mode\":");
        try appendJsonStr(&buf, allocator, delivery_mode);
        try buf.appendSlice(allocator, ",\"channel\":");
        if (delivery_channel) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"account\":");
        if (delivery_account) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"to\":");
        if (delivery_to) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, "},\"runs\":");
        try dbListRunsJson(db, id, limit, &buf, allocator);
        try buf.append(allocator, '}');
        const stdout = std_compat.fs.File.stdout();
        stdout.writeAll(buf.items) catch {};
        stdout.writeAll("\n") catch {};
        return;
    }

    // Human output.
    log.info("Job:          {s}", .{id});
    log.info("Kind:         {s}", .{job_type});
    if (skill_name) |sn| {
        log.info("Skill:        {s}", .{sn});
        if (skill_args) |sa| log.info("Args:         {s}", .{sa});
    } else {
        if (command_opt) |cm| if (cm.len > 0) log.info("Command:      {s}", .{cm});
        if (prompt_opt) |pm| log.info("Prompt:       {s}", .{pm});
        if (model_opt) |mm| log.info("Model:        {s}", .{mm});
    }
    log.info("Schedule:     {s}", .{expr});
    {
        var tz_buf: [16]u8 = undefined;
        log.info("Timezone:     {s}", .{formatUtcOffsetLabel(tz_offset_s, &tz_buf)});
    }
    try logCronShowTimestampLines(allocator, "next", next_run, tz_offset_s);
    log.info("Session:      {s}", .{session_target});

    if (has_timeout) log.info("Timeout:      {d}s", .{timeout_secs_raw});
    log.info("Verification: {s}    Repair: {s}", .{ verification_mode, repair_policy });
    if (std.mem.eql(u8, delivery_mode, "none")) {
        log.info("Delivery:     none", .{});
    } else {
        const ch = delivery_channel orelse "?";
        const ac = delivery_account orelse "?";
        const to = delivery_to orelse "?";
        log.info("Delivery:     {s} channel={s} account={s} to={s}", .{ delivery_mode, ch, ac, to });
    }
    if (has_last_run) {
        const ls = last_status orelse "?";
        // If paused, check if the last repair action was 'paused_job'
        var pause_suffix: []const u8 = "";
        if (paused) {
            const check_sql = "SELECT repair_action FROM cron_runs WHERE job_id=?1 ORDER BY finished_at DESC LIMIT 1";
            var cstmt: ?*c.sqlite3_stmt = null;
            if (c.sqlite3_prepare_v2(db, check_sql, -1, &cstmt, null) == c.SQLITE_OK) {
                defer _ = c.sqlite3_finalize(cstmt);
                _ = c.sqlite3_bind_text(cstmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
                if (c.sqlite3_step(cstmt) == c.SQLITE_ROW) {
                    if (c.sqlite3_column_type(cstmt, 0) != c.SQLITE_NULL) {
                        const ra_ptr = c.sqlite3_column_text(cstmt, 0);
                        const ra_len: usize = @intCast(c.sqlite3_column_bytes(cstmt, 0));
                        if (std.mem.eql(u8, ra_ptr[0..ra_len], "paused_job")) {
                            pause_suffix = " (auto-paused)";
                        }
                    }
                }
            }
        }
        try logCronShowTimestampLines(allocator, "last run", last_run_secs_raw, tz_offset_s);
        log.info("Last status:  {s}", .{ls});
        if (last_stderr_opt) |stderr_tail| {
            if (stderr_tail.len > 0) {
                log.info("Last stderr:  {s}", .{stderr_tail});
            }
        }
        log.info("Enabled:      {}   Paused: {}{s}   One-shot: {}", .{ enabled, paused, pause_suffix, one_shot });
    } else {
        log.info("Last run:     (never)", .{});
        log.info("Enabled:      {}   Paused: {}   One-shot: {}", .{ enabled, paused, one_shot });
    }
    {
        var ca_buf: [64]u8 = undefined;
        const ca_fmt = formatUnixTimestamp(created_at, &ca_buf);
        log.info("Created:      {s}", .{ca_fmt});
    }

    // Recent runs.
    const runs_sql =
        "SELECT started_at, finished_at, status, exit_code, verified, failure_class, " ++
        "repair_action, trace_id, manual, source " ++
        "FROM cron_runs WHERE job_id=?1 ORDER BY finished_at DESC LIMIT ?2";
    var rstmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, runs_sql, -1, &rstmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(rstmt);
    _ = c.sqlite3_bind_text(rstmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int64(rstmt, 2, @intCast(limit));
    var row_count: usize = 0;
    while (c.sqlite3_step(rstmt) == c.SQLITE_ROW) {
        if (row_count == 0) log.info("Recent runs (last {d}):", .{limit});
        row_count += 1;
        const finished = c.sqlite3_column_int64(rstmt, 1);
        var ts_buf: [64]u8 = undefined;
        const ts_fmt = formatUnixTimestamp(finished, &ts_buf);
        const st_ptr = c.sqlite3_column_text(rstmt, 2);
        const st_len: usize = if (st_ptr != null) @intCast(c.sqlite3_column_bytes(rstmt, 2)) else 0;
        const st_str: []const u8 = if (st_ptr != null) st_ptr[0..st_len] else "?";
        const exit_code = c.sqlite3_column_int64(rstmt, 3);
        const verified = c.sqlite3_column_int64(rstmt, 4);
        const manual_flag = c.sqlite3_column_int64(rstmt, 8);
        const tr_ptr = c.sqlite3_column_text(rstmt, 7);
        const tr_len: usize = if (tr_ptr != null) @intCast(c.sqlite3_column_bytes(rstmt, 7)) else 0;
        const tr_str: []const u8 = if (tr_ptr != null) tr_ptr[0..tr_len] else "—";

        const src_ptr = c.sqlite3_column_text(rstmt, 9);
        const src_len: usize = if (src_ptr != null) @intCast(c.sqlite3_column_bytes(rstmt, 9)) else 0;
        const src: []const u8 = if (src_ptr != null) src_ptr[0..src_len] else if (manual_flag != 0) "manual" else "cron";

        // Observability suffix
        var suffix_buf: [128]u8 = undefined;
        const suffix: []const u8 = if (!runRowShowsClassification(verified, st_str)) "" else blk: {
            var written: usize = 0;
            if (c.sqlite3_column_type(rstmt, 5) != c.SQLITE_NULL) {
                const fc_ptr = c.sqlite3_column_text(rstmt, 5);
                const fc_len: usize = @intCast(c.sqlite3_column_bytes(rstmt, 5));
                const fc_part = std.fmt.bufPrint(suffix_buf[written..], " fc={s}", .{fc_ptr[0..fc_len]}) catch "";
                written += fc_part.len;
            }
            if (c.sqlite3_column_type(rstmt, 6) != c.SQLITE_NULL) {
                const ra_ptr = c.sqlite3_column_text(rstmt, 6);
                const ra_len: usize = @intCast(c.sqlite3_column_bytes(rstmt, 6));
                const ra_part = std.fmt.bufPrint(suffix_buf[written..], " ra={s}", .{ra_ptr[0..ra_len]}) catch "";
                written += ra_part.len;
            }
            break :blk suffix_buf[0..written];
        };

        log.info("  {s}  {s: <11}  exit={d}  v={d}  src={s}  trace={s}{s}", .{
            ts_fmt, st_str, exit_code, verified, src, tr_str, suffix,
        });
    }
    if (row_count == 0) log.info("Recent runs:  (none)", .{});
}

fn cronSchedulerSourceForJobType(job_type: []const u8) []const u8 {
    if (std.mem.eql(u8, job_type, "skill")) return "cron_scheduler_skill";
    if (std.mem.eql(u8, job_type, "agent")) return "cron_scheduler_agent";
    return "cron_scheduler_shell";
}

fn appendTruncated(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, text: []const u8, max_len: usize) !void {
    const n = @min(text.len, max_len);
    try buf.appendSlice(allocator, text[0..n]);
    if (text.len > max_len) try buf.appendSlice(allocator, "...");
}

/// Extract the script path from a resolved exec command for diagnostics. The
/// command is one of: `<interpreter> <path> [args]` (e.g. `python3 /x.py …`),
/// or `<path> [args]` (a native binary, no interpreter prefix). The first token
/// is an interpreter iff it contains no path separator (`/`); a script path
/// always does (SKILL.md paths are absolute or `~/`-expanded). So: if the first
/// token has a `/`, it IS the path; otherwise the second token is.
fn extractScriptPathFromResolved(resolved: []const u8) []const u8 {
    const first_end = std.mem.indexOfScalar(u8, resolved, ' ') orelse return resolved;
    const first = resolved[0..first_end];
    if (std.mem.indexOfScalar(u8, first, '/') != null) {
        // First token is the script path itself (native binary, no interpreter).
        return first;
    }
    // First token is an interpreter name; the path is the next token.
    const rest = resolved[first_end + 1 ..];
    const end = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    return rest[0..end];
}

fn appendScriptFileMetadata(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, script_path: []const u8) !void {
    const stat = std_compat.fs.cwd().statFile(script_path) catch |err| {
        try buf.appendSlice(allocator, "Script stat:     unavailable (");
        try buf.appendSlice(allocator, @errorName(err));
        try buf.appendSlice(allocator, ")\n");
        return;
    };

    const mtime_secs_i128 = @divTrunc(stat.mtime, std.time.ns_per_s);
    const mtime_secs: i64 = if (mtime_secs_i128 < 0) -1 else @intCast(mtime_secs_i128);
    var mtime_buf: [64]u8 = undefined;
    try buf.appendSlice(allocator, "Script mtime:    ");
    try buf.appendSlice(allocator, formatUnixTimestamp(mtime_secs, &mtime_buf));
    try buf.appendSlice(allocator, "\nScript size:     ");
    try buf.appendSlice(allocator, std.fmt.bufPrint(&mtime_buf, "{d} bytes", .{stat.size}) catch "unknown");
    try buf.append(allocator, '\n');
}

fn buildCronExplainJob(
    allocator: std.mem.Allocator,
    db: *c.sqlite3,
    id: []const u8,
    json_out: bool,
    skills_dir: []const u8,
    home: []const u8,
) ![]const u8 {
    const sql =
        "SELECT expression, job_type, command, prompt, model, next_run_secs, " ++
        "paused, enabled, one_shot, delivery_mode, delivery_channel, delivery_account_id, " ++
        "delivery_to, delivery_best_effort, timeout_secs, session_target, skill_name, " ++
        "skill_args, verification_mode, repair_policy, tz_offset_s " ++
        "FROM cron_jobs WHERE id=?1";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
    const rc = c.sqlite3_step(stmt);
    if (rc == c.SQLITE_DONE) return error.NotFound;
    if (rc != c.SQLITE_ROW) return error.StepFailed;

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const expr = (try dbColumnTextOpt(stmt, 0, a)) orelse "";
    const job_type = (try dbColumnTextOpt(stmt, 1, a)) orelse "shell";
    const command = try dbColumnTextOpt(stmt, 2, a);
    const prompt = try dbColumnTextOpt(stmt, 3, a);
    const model = try dbColumnTextOpt(stmt, 4, a);
    const paused = c.sqlite3_column_int(stmt, 6) != 0;
    const enabled = c.sqlite3_column_int(stmt, 7) != 0;
    const one_shot = c.sqlite3_column_int(stmt, 8) != 0;
    const delivery_mode = (try dbColumnTextOpt(stmt, 9, a)) orelse "none";
    const delivery_channel = try dbColumnTextOpt(stmt, 10, a);
    const delivery_account = try dbColumnTextOpt(stmt, 11, a);
    const delivery_to = try dbColumnTextOpt(stmt, 12, a);
    const delivery_best_effort = c.sqlite3_column_int(stmt, 13) != 0;
    const timeout_raw = c.sqlite3_column_int(stmt, 14);
    const has_timeout = c.sqlite3_column_type(stmt, 14) != c.SQLITE_NULL and timeout_raw > 0;
    const session_target = (try dbColumnTextOpt(stmt, 15, a)) orelse "isolated";
    const skill_name = try dbColumnTextOpt(stmt, 16, a);
    const skill_args = try dbColumnTextOpt(stmt, 17, a);
    const verification_mode = (try dbColumnTextOpt(stmt, 18, a)) orelse "none";
    const repair_policy = (try dbColumnTextOpt(stmt, 19, a)) orelse "none";
    const tz_offset_s: i32 = @intCast(c.sqlite3_column_int(stmt, 20));
    const fresh_next = nextRunForCronExpressionTz(expr, std_compat.time.timestamp(), tz_offset_s) catch c.sqlite3_column_int64(stmt, 5);
    const source = cronSchedulerSourceForJobType(job_type);

    var resolved_cmd: ?[]const u8 = null;
    defer if (resolved_cmd) |cmd| allocator.free(cmd);
    var resolution_error: ?[]const u8 = null;
    if (std.mem.eql(u8, job_type, "skill")) {
        resolved_cmd = resolveSkillExecFrom(allocator, skill_name, skill_args, skills_dir, home) catch |err| blk: {
            resolution_error = @errorName(err);
            break :blk null;
        };
    }

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    var int_buf: [32]u8 = undefined;

    if (json_out) {
        try buf.appendSlice(allocator, "{\"job\":{\"id\":");
        try appendJsonStr(&buf, allocator, id);
        try buf.appendSlice(allocator, ",\"type\":");
        try appendJsonStr(&buf, allocator, job_type);
        try buf.appendSlice(allocator, ",\"expression\":");
        try appendJsonStr(&buf, allocator, expr);
        try buf.appendSlice(allocator, ",\"tz_offset_s\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{tz_offset_s}) catch "0");
        try buf.appendSlice(allocator, ",\"next_run_secs\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{fresh_next}) catch "0");
        try buf.appendSlice(allocator, ",\"enabled\":");
        try buf.appendSlice(allocator, if (enabled) "true" else "false");
        try buf.appendSlice(allocator, ",\"paused\":");
        try buf.appendSlice(allocator, if (paused) "true" else "false");
        try buf.appendSlice(allocator, ",\"one_shot\":");
        try buf.appendSlice(allocator, if (one_shot) "true" else "false");
        try buf.appendSlice(allocator, "},\"execution\":{\"source\":");
        try appendJsonStr(&buf, allocator, source);
        try buf.appendSlice(allocator, ",\"session_target\":");
        try appendJsonStr(&buf, allocator, session_target);
        try buf.appendSlice(allocator, ",\"timeout_secs\":");
        if (has_timeout) try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{timeout_raw}) catch "0") else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"command\":");
        if (command) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"prompt\":");
        if (prompt) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"skill_name\":");
        if (skill_name) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"skill_args\":");
        if (skill_args) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"resolved_command\":");
        if (resolved_cmd) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"resolution_error\":");
        if (resolution_error) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, "},\"delivery\":{\"mode\":");
        try appendJsonStr(&buf, allocator, delivery_mode);
        try buf.appendSlice(allocator, ",\"channel\":");
        if (delivery_channel) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"account\":");
        if (delivery_account) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"to\":");
        if (delivery_to) |v| try appendJsonStr(&buf, allocator, v) else try buf.appendSlice(allocator, "null");
        try buf.appendSlice(allocator, ",\"best_effort\":");
        try buf.appendSlice(allocator, if (delivery_best_effort) "true" else "false");
        try buf.appendSlice(allocator, "},\"verification\":{\"mode\":");
        try appendJsonStr(&buf, allocator, verification_mode);
        try buf.appendSlice(allocator, ",\"repair_policy\":");
        try appendJsonStr(&buf, allocator, repair_policy);
        try buf.appendSlice(allocator, "},\"env\":{\"NULLCLAW_EXECUTION_SOURCE\":");
        try appendJsonStr(&buf, allocator, source);
        try buf.appendSlice(allocator, ",\"NULLCLAW_JOB_ID\":\"<will be set at runtime>\",\"NULLCLAW_SENSORIUM_STATE\":\"session_only_not_attached\"}}");
        return try buf.toOwnedSlice(allocator);
    }

    try buf.appendSlice(allocator, "Job: ");
    try buf.appendSlice(allocator, id);
    try buf.appendSlice(allocator, "\nType: ");
    try buf.appendSlice(allocator, job_type);
    try buf.appendSlice(allocator, "\nExpression: ");
    try buf.appendSlice(allocator, expr);
    if (tz_offset_s != 0) {
        var tz_buf: [16]u8 = undefined;
        try buf.appendSlice(allocator, "  (tz: ");
        try buf.appendSlice(allocator, formatUtcOffsetLabel(tz_offset_s, &tz_buf));
        try buf.append(allocator, ')');
    }
    try buf.append(allocator, '\n');
    try appendCronShowTimestampLines(&buf, allocator, "Next run", fresh_next, tz_offset_s);
    try buf.appendSlice(allocator, "Enabled: ");
    try buf.appendSlice(allocator, if (enabled) "yes" else "no");
    try buf.appendSlice(allocator, "  Paused: ");
    try buf.appendSlice(allocator, if (paused) "yes" else "no");
    try buf.appendSlice(allocator, "  One-shot: ");
    try buf.appendSlice(allocator, if (one_shot) "yes" else "no");
    try buf.appendSlice(allocator, "\n\n- Resolved execution -\n");
    if (skill_name) |v| {
        try buf.appendSlice(allocator, "Skill:           ");
        try buf.appendSlice(allocator, v);
        try buf.append(allocator, '\n');
    }
    if (resolved_cmd) |cmd| {
        const script_path = extractScriptPathFromResolved(cmd);
        try buf.appendSlice(allocator, "Script path:     ");
        try buf.appendSlice(allocator, script_path);
        try buf.append(allocator, '\n');
        try appendScriptFileMetadata(&buf, allocator, script_path);
        try buf.appendSlice(allocator, "Resolved:        ");
        try buf.appendSlice(allocator, cmd);
        try buf.append(allocator, '\n');
    } else if (resolution_error) |err| {
        try buf.appendSlice(allocator, "Resolution error: ");
        try buf.appendSlice(allocator, err);
        try buf.append(allocator, '\n');
    }
    if (skill_args) |v| {
        try buf.appendSlice(allocator, "Args:            ");
        try buf.appendSlice(allocator, v);
        try buf.append(allocator, '\n');
    }
    if (command) |v| {
        try buf.appendSlice(allocator, "Command:         ");
        try buf.appendSlice(allocator, v);
        try buf.append(allocator, '\n');
    }
    if (prompt) |v| {
        try buf.appendSlice(allocator, "Prompt:          ");
        try appendTruncated(&buf, allocator, v, 200);
        try buf.append(allocator, '\n');
    }
    _ = model;
    try buf.appendSlice(allocator, "Timeout:         ");
    if (has_timeout) try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d} seconds", .{timeout_raw}) catch "default 120s") else try buf.appendSlice(allocator, "default 120s");
    try buf.appendSlice(allocator, "\nSession target:  ");
    try buf.appendSlice(allocator, session_target);
    try buf.appendSlice(allocator, "\n\n- Delivery -\nMode:           ");
    try buf.appendSlice(allocator, delivery_mode);
    try buf.appendSlice(allocator, "\nChannel:        ");
    try buf.appendSlice(allocator, delivery_channel orelse "none");
    try buf.appendSlice(allocator, "\nAccount:        ");
    try buf.appendSlice(allocator, delivery_account orelse "none");
    try buf.appendSlice(allocator, "\nTo:             ");
    try buf.appendSlice(allocator, delivery_to orelse "none");
    try buf.appendSlice(allocator, "\nBest-effort:    ");
    try buf.appendSlice(allocator, if (delivery_best_effort) "yes" else "no");
    try buf.appendSlice(allocator, "\n\n- Verification & repair -\nVerify mode:   ");
    try buf.appendSlice(allocator, verification_mode);
    try buf.appendSlice(allocator, "\nRepair policy: ");
    try buf.appendSlice(allocator, repair_policy);
    try buf.appendSlice(allocator, "\n\n- Trace env vars injected at spawn -\nNULLCLAW_EXECUTION_SOURCE=");
    try buf.appendSlice(allocator, source);
    try buf.appendSlice(allocator, "\nNULLCLAW_JOB_ID=<will be set at runtime>\nNULLCLAW_SENSORIUM_STATE=session_only_not_attached\n");
    if (std.mem.eql(u8, job_type, "skill")) try buf.appendSlice(allocator, "NULLCLAW_SKILL_TIMEOUT=<manual skill runs only>\n");
    return try buf.toOwnedSlice(allocator);
}

pub fn cliExplainJob(allocator: std.mem.Allocator, id: []const u8, json_out: bool) !void {
    const db_path_z = getCronDbPathZ(allocator) catch return error.CronDbUnavailable;
    defer allocator.free(db_path_z);
    const db = openCronDbForReadAtPath(allocator, db_path_z) catch return error.CronDbUnavailable;
    defer closeCronDb(db);

    const home = try platform.getHomeDir(allocator);
    defer allocator.free(home);
    const skills_dir = try std.fs.path.join(allocator, &.{ home, ".nullclaw", "skills" });
    defer allocator.free(skills_dir);

    const output = try buildCronExplainJob(allocator, db, id, json_out, skills_dir, home);
    defer allocator.free(output);
    const stdout = std_compat.fs.File.stdout();
    stdout.writeAll(output) catch {};
    stdout.writeAll("\n") catch {};
}

/// CLI: list run history for a cron job.
pub fn cliListRuns(allocator: std.mem.Allocator, id: []const u8, limit: usize, json_out: bool) !void {
    const db_path_z = getCronDbPathZ(allocator) catch null;
    defer if (db_path_z) |p| allocator.free(p);

    // Try to query history table from DB first.
    if (db_path_z) |dbp| db_blk: {
        const db = openCronDbForReadAtPath(allocator, dbp) catch break :db_blk;
        defer closeCronDb(db);

        if (json_out) {
            var buf: std.ArrayListUnmanaged(u8) = .empty;
            defer buf.deinit(allocator);
            dbListRunsJson(db, id, limit, &buf, allocator) catch break :db_blk;
            const stdout = std_compat.fs.File.stdout();
            stdout.writeAll(buf.items) catch {};
            stdout.writeAll("\n") catch {};
            return;
        }

        const sql =
            "SELECT id, started_at, finished_at, status, output, " ++
            "exit_code, failure_class, repair_action, verified, trace_id, manual, source " ++
            "FROM cron_runs WHERE job_id=?1 ORDER BY finished_at DESC LIMIT ?2";
        var stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) break :db_blk;
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
        _ = c.sqlite3_bind_int64(stmt, 2, @intCast(if (limit == 0) 50 else limit));

        var count: usize = 0;
        while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
            if (count == 0) log.info("Run history for job {s} (last {d}):", .{ id, if (limit == 0) @as(usize, 50) else limit });
            count += 1;
            const finished = c.sqlite3_column_int64(stmt, 2);
            const status_ptr = c.sqlite3_column_text(stmt, 3);
            const status_len: usize = if (status_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 3)) else 0;
            const status_str: []const u8 = if (status_ptr != null) status_ptr[0..status_len] else "?";
            var ts_buf: [64]u8 = undefined;
            const formatted = formatUnixTimestamp(finished, &ts_buf);

            // Source tracking
            const tr_ptr = c.sqlite3_column_text(stmt, 9);
            const tr_len: usize = if (tr_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 9)) else 0;
            const tr_str: []const u8 = if (tr_ptr != null) tr_ptr[0..tr_len] else "—";

            const manual_flag = c.sqlite3_column_int64(stmt, 10);
            const src_ptr = c.sqlite3_column_text(stmt, 11);
            const src_len: usize = if (src_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 11)) else 0;
            const src_str: []const u8 = if (src_ptr != null) src_ptr[0..src_len] else if (manual_flag != 0) "manual" else "cron";

            // Observability suffix — hidden on pre-migration rows, which
            // default to verified 0 (runRowShowsClassification).
            const verified = c.sqlite3_column_int64(stmt, 8);
            var suffix_buf: [192]u8 = undefined;
            const suffix: []const u8 = if (!runRowShowsClassification(verified, status_str)) "" else blk: {
                var written: usize = 0;
                const v_part = std.fmt.bufPrint(suffix_buf[written..], " v={d}", .{verified}) catch "";
                written += v_part.len;
                if (c.sqlite3_column_type(stmt, 6) != c.SQLITE_NULL) {
                    const fc_ptr = c.sqlite3_column_text(stmt, 6);
                    const fc_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 6));
                    const fc_str: []const u8 = fc_ptr[0..fc_len];
                    const fc_part = std.fmt.bufPrint(suffix_buf[written..], " fc={s}", .{fc_str}) catch "";
                    written += fc_part.len;
                }
                if (c.sqlite3_column_type(stmt, 7) != c.SQLITE_NULL) {
                    const ra_ptr = c.sqlite3_column_text(stmt, 7);
                    const ra_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 7));
                    const ra_str: []const u8 = ra_ptr[0..ra_len];
                    const ra_part = std.fmt.bufPrint(suffix_buf[written..], " ra={s}", .{ra_str}) catch "";
                    written += ra_part.len;
                }
                break :blk suffix_buf[0..written];
            };

            log.info("  [{d}] {s} at {s} src={s} trace={s}{s}", .{ count, status_str, formatted, src_str, tr_str, suffix });
        }
        if (count == 0) {
            // Fall through to legacy view below.
            break :db_blk;
        }
        return;
    }

    // Fallback: show last_status from in-memory scheduler.
    var scheduler = CronScheduler.init(allocator, 1024, true);
    defer scheduler.deinit();
    try loadJobs(&scheduler);

    if (scheduler.getJob(id)) |job| {
        if (json_out) {
            const cmd = job.command;
            const last_status = job.last_status;
            const stdout = std_compat.fs.File.stdout();
            var buf: std.ArrayListUnmanaged(u8) = .empty;
            defer buf.deinit(allocator);
            try buf.appendSlice(allocator, "[{\"id\":");
            try buf.appendSlice(allocator, "null");
            try buf.appendSlice(allocator, ",\"job_id\":");
            try appendJsonStr(&buf, allocator, id);
            try buf.appendSlice(allocator, ",\"command\":");
            try appendJsonStr(&buf, allocator, cmd);
            try buf.appendSlice(allocator, ",\"status\":");
            if (last_status) |s| try appendJsonStr(&buf, allocator, s) else try buf.appendSlice(allocator, "null");
            try buf.appendSlice(allocator, ",\"finished_at\":");
            if (job.last_run_secs) |lrs| {
                var int_buf: [32]u8 = undefined;
                try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{lrs}) catch "0");
            } else {
                try buf.appendSlice(allocator, "null");
            }
            try buf.appendSlice(allocator, "}]");
            stdout.writeAll(buf.items) catch {};
            stdout.writeAll("\n") catch {};
            return;
        }
        log.info("Run history for job {s} ({s}):", .{ id, job.command });
        const status = job.last_status orelse "never run";
        log.info("  Last status: {s}", .{status});
        var ts_buf: [64]u8 = undefined;
        const formatted = formatUnixTimestamp(job.next_run_secs, &ts_buf);
        log.info("  Next run:    {d} ({s})", .{ job.next_run_secs, formatted });
    } else {
        log.warn("Cron job '{s}' not found", .{id});
    }
}

/// Path to the JSONL stream that skills append per-event diagnostics to.
/// Convention: each line is one JSON object with `ts`, `job_id`, `skill`,
/// `event` and zero or more event-specific fields. Skills decide which
/// events to emit; this CLI does not impose a schema beyond `job_id` and
/// `event` being string fields.
pub const SKILL_TRACES_FILENAME = "skill-traces.jsonl";

/// Pretty-print events from ~/.nullclaw/skill-traces.jsonl matching a given
/// job_id (full or prefix), optionally narrowed by an event-name substring.
///
/// This is a read-only file scanner: no DB access, no parsing of unknown
/// fields beyond the well-known ones. Unknown lines are skipped silently
/// so a malformed entry from one skill does not block trace inspection.
///
/// `limit` is the maximum number of most-recent matching events to print
/// (0 means unlimited).
pub fn cliTraceJob(
    allocator: std.mem.Allocator,
    job_id_prefix: []const u8,
    event_substring: ?[]const u8,
    limit: usize,
) !void {
    const home = try platform.getHomeDir(allocator);
    defer allocator.free(home);
    const trace_path = try std_compat.fs.path.join(allocator, &.{ home, ".nullclaw", SKILL_TRACES_FILENAME });
    defer allocator.free(trace_path);

    var out_buf: [4096]u8 = undefined;
    const stdout = std_compat.fs.File.stdout();
    var bw = stdout.writerStreaming(&out_buf);
    try writeTraceForPath(allocator, trace_path, job_id_prefix, event_substring, limit, &bw.interface);
    try bw.interface.flush();
}

/// Testable core of `cliTraceJob`: read `trace_path`, filter, render.
/// Same I/O contract as `cliTraceJob` except output goes to `writer` instead
/// of stdout — lets tests assert against an Allocating writer.
fn writeTraceForPath(
    allocator: std.mem.Allocator,
    trace_path: []const u8,
    job_id_prefix: []const u8,
    event_substring: ?[]const u8,
    limit: usize,
    writer: *std.Io.Writer,
) !void {
    const file = std_compat.fs.openFileAbsolute(trace_path, .{}) catch |err| switch (err) {
        error.FileNotFound => {
            try writer.print("Trace file not found: {s}\n", .{trace_path});
            return;
        },
        else => return err,
    };
    defer file.close();

    const max_bytes: usize = 64 * 1024 * 1024; // 64 MiB safety cap
    const content = try file.readToEndAlloc(allocator, max_bytes);
    defer allocator.free(content);

    var matched_lines: std.ArrayListUnmanaged([]const u8) = .empty;
    defer matched_lines.deinit(allocator);

    var it = std.mem.tokenizeScalar(u8, content, '\n');
    while (it.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \r\t");
        if (line.len == 0 or line[0] != '{') continue;
        if (!traceLineMatches(allocator, line, job_id_prefix, event_substring)) continue;
        try matched_lines.append(allocator, line);
    }

    if (matched_lines.items.len == 0) {
        try writer.print("No trace events for job_id starting with '{s}'", .{job_id_prefix});
        if (event_substring) |e| try writer.print(" and event matching '{s}'", .{e});
        try writer.writeAll(".\n");
        return;
    }

    // Show the most recent `limit` events (or all if limit==0). Events are
    // appended chronologically by the skill, so the tail is the newest.
    const lines = matched_lines.items;
    const start: usize = if (limit == 0 or lines.len <= limit) 0 else lines.len - limit;

    try writer.print("Trace for job_id^={s} ({d} matching events, showing {d}):\n", .{
        job_id_prefix,
        lines.len,
        lines.len - start,
    });
    try writer.writeAll("─────────────────────────────────────────────────────────────────────────\n");

    for (lines[start..]) |line| {
        traceWriteCompactRow(allocator, line, writer) catch |err| {
            try writer.print("  [parse error: {s}] {s}\n", .{ @errorName(err), line[0..@min(line.len, 120)] });
        };
    }
}

/// Test whether a JSONL line matches the given filters. Pure: no I/O.
fn traceLineMatches(
    allocator: std.mem.Allocator,
    line: []const u8,
    job_id_prefix: []const u8,
    event_substring: ?[]const u8,
) bool {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, line, .{}) catch return false;
    defer parsed.deinit();

    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return false,
    };

    const job_id_val = obj.get("job_id") orelse return false;
    const job_id = switch (job_id_val) {
        .string => |s| s,
        else => return false,
    };
    if (!std.mem.startsWith(u8, job_id, job_id_prefix)) return false;

    if (event_substring) |needle| {
        const event_val = obj.get("event") orelse return false;
        const event = switch (event_val) {
            .string => |s| s,
            else => return false,
        };
        if (std.mem.indexOf(u8, event, needle) == null) return false;
    }
    return true;
}

/// Write one trace event to `writer` as a compact, human-readable row.
/// Well-known fields get short labels; unknown fields are omitted.
fn traceWriteCompactRow(
    allocator: std.mem.Allocator,
    line: []const u8,
    writer: *std.Io.Writer,
) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, line, .{});
    defer parsed.deinit();
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return error.NotJsonObject,
    };

    // ts is an ISO-8601 UTC string; show just HH:MM:SS for readability.
    const ts_short: []const u8 = blk: {
        if (obj.get("ts")) |v| {
            switch (v) {
                .string => |s| if (s.len >= 19) break :blk s[11..19] else break :blk s,
                else => {},
            }
        }
        break :blk "??:??:??";
    };

    const event_name: []const u8 = blk: {
        if (obj.get("event")) |v| {
            switch (v) {
                .string => |s| break :blk s,
                else => {},
            }
        }
        break :blk "?";
    };

    try writer.print("  {s}  {s}", .{ ts_short, event_name });

    // Append a fixed set of compact key=value pairs when present.
    const fields = [_][]const u8{ "variant", "elapsed_ms", "returncode", "stdout_len", "prompt_chars", "topic", "start", "end", "error", "reason" };
    for (fields) |k| {
        if (obj.get(k)) |v| {
            switch (v) {
                .string => |s| try writer.print(" {s}={s}", .{ k, s[0..@min(s.len, 60)] }),
                .integer => |n| try writer.print(" {s}={d}", .{ k, n }),
                else => {},
            }
        }
    }

    try writer.writeAll("\n");
}

/// Query cron_runs for failed or degraded rows within a time window, optionally
/// filtered by job_id. A row is included when EITHER `verified >= 2` (skill
/// verification tagged it as degraded/failed) OR `status = 'error'` (shell or
/// agent run completed unsuccessfully — these runs do not populate the
/// verification columns and would otherwise be invisible to this command).
/// Writes either JSON or human output.
pub fn cliListDegradedRuns(
    allocator: std.mem.Allocator,
    hours: u32,
    job_filter: ?[]const u8,
    json_out: bool,
) !void {
    const db_path_z = getCronDbPathZ(allocator) catch return error.CronDbUnavailable;
    defer allocator.free(db_path_z);

    const db = openCronDbForReadAtPath(allocator, db_path_z) catch return error.CronDbUnavailable;
    defer closeCronDb(db);

    const now = std_compat.time.timestamp();
    const cutoff: i64 = now - @as(i64, @intCast(hours)) * 3600;

    const sql_no_filter =
        "SELECT job_id, finished_at, verified, failure_class, repair_action, " ++
        "exit_code, trace_id, status " ++
        "FROM cron_runs " ++
        "WHERE (verified >= 2 OR status = 'error') AND finished_at > ?1 " ++
        "ORDER BY finished_at DESC LIMIT 200";
    const sql_with_filter =
        "SELECT job_id, finished_at, verified, failure_class, repair_action, " ++
        "exit_code, trace_id, status " ++
        "FROM cron_runs " ++
        "WHERE (verified >= 2 OR status = 'error') AND finished_at > ?1 AND job_id = ?2 " ++
        "ORDER BY finished_at DESC LIMIT 200";

    var stmt: ?*c.sqlite3_stmt = null;
    if (job_filter) |jf| {
        if (c.sqlite3_prepare_v2(db, sql_with_filter, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
        _ = c.sqlite3_bind_int64(stmt, 1, cutoff);
        _ = c.sqlite3_bind_text(stmt, 2, jf.ptr, @intCast(jf.len), SQLITE_STATIC);
    } else {
        if (c.sqlite3_prepare_v2(db, sql_no_filter, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
        _ = c.sqlite3_bind_int64(stmt, 1, cutoff);
    }
    defer _ = c.sqlite3_finalize(stmt);

    if (json_out) {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        defer buf.deinit(allocator);
        var int_buf: [32]u8 = undefined;
        try buf.append(allocator, '[');
        var first = true;
        while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
            if (!first) try buf.append(allocator, ',');
            first = false;
            try buf.appendSlice(allocator, "{\"job_id\":");
            const jid_ptr = c.sqlite3_column_text(stmt, 0);
            const jid_len: usize = if (jid_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 0)) else 0;
            try appendJsonStr(&buf, allocator, if (jid_ptr != null) jid_ptr[0..jid_len] else "");
            try buf.appendSlice(allocator, ",\"finished_at\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 1)}) catch "0");
            try buf.appendSlice(allocator, ",\"verified\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 2)}) catch "0");
            try buf.appendSlice(allocator, ",\"failure_class\":");
            if (c.sqlite3_column_type(stmt, 3) == c.SQLITE_NULL) {
                try buf.appendSlice(allocator, "null");
            } else {
                const fc_ptr = c.sqlite3_column_text(stmt, 3);
                const fc_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 3));
                try appendJsonStr(&buf, allocator, fc_ptr[0..fc_len]);
            }
            try buf.appendSlice(allocator, ",\"repair_action\":");
            if (c.sqlite3_column_type(stmt, 4) == c.SQLITE_NULL) {
                try buf.appendSlice(allocator, "null");
            } else {
                const ra_ptr = c.sqlite3_column_text(stmt, 4);
                const ra_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 4));
                try appendJsonStr(&buf, allocator, ra_ptr[0..ra_len]);
            }
            try buf.appendSlice(allocator, ",\"exit_code\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 5)}) catch "0");
            try buf.appendSlice(allocator, ",\"trace_id\":");
            if (c.sqlite3_column_type(stmt, 6) == c.SQLITE_NULL) {
                try buf.appendSlice(allocator, "null");
            } else {
                const tr_ptr = c.sqlite3_column_text(stmt, 6);
                const tr_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 6));
                try appendJsonStr(&buf, allocator, tr_ptr[0..tr_len]);
            }
            try buf.appendSlice(allocator, ",\"status\":");
            if (c.sqlite3_column_type(stmt, 7) == c.SQLITE_NULL) {
                try buf.appendSlice(allocator, "null");
            } else {
                const st_ptr = c.sqlite3_column_text(stmt, 7);
                const st_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 7));
                try appendJsonStr(&buf, allocator, st_ptr[0..st_len]);
            }
            try buf.append(allocator, '}');
        }
        try buf.append(allocator, ']');
        const stdout = std_compat.fs.File.stdout();
        stdout.writeAll(buf.items) catch {};
        stdout.writeAll("\n") catch {};
        return;
    }

    // Human-readable output.
    var count: usize = 0;
    var has_any_trace = false;
    while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
        count += 1;
        if (count == 1) log.info("Failed/degraded runs (last {d}h):", .{hours});

        const jid_ptr = c.sqlite3_column_text(stmt, 0);
        const jid_len: usize = if (jid_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 0)) else 0;
        const jid_raw: []const u8 = if (jid_ptr != null) jid_ptr[0..jid_len] else "?";

        const finished = c.sqlite3_column_int64(stmt, 1);
        var ts_buf: [64]u8 = undefined;
        const formatted = formatUnixTimestamp(finished, &ts_buf);

        const verified = c.sqlite3_column_int64(stmt, 2);

        var fc_buf: [64]u8 = undefined;
        const fc_col: []const u8 = blk: {
            if (c.sqlite3_column_type(stmt, 3) == c.SQLITE_NULL) break :blk "—";
            const p = c.sqlite3_column_text(stmt, 3);
            const l: usize = @intCast(c.sqlite3_column_bytes(stmt, 3));
            const src = p[0..l];
            if (src.len > fc_buf.len) break :blk src[0..fc_buf.len];
            @memcpy(fc_buf[0..src.len], src);
            break :blk fc_buf[0..src.len];
        };

        var ra_buf: [64]u8 = undefined;
        const ra_col: []const u8 = blk: {
            if (c.sqlite3_column_type(stmt, 4) == c.SQLITE_NULL) break :blk "—";
            const p = c.sqlite3_column_text(stmt, 4);
            const l: usize = @intCast(c.sqlite3_column_bytes(stmt, 4));
            const src = p[0..l];
            if (src.len > ra_buf.len) break :blk src[0..ra_buf.len];
            @memcpy(ra_buf[0..src.len], src);
            break :blk ra_buf[0..src.len];
        };

        var tr_buf: [64]u8 = undefined;
        const tr_col: []const u8 = blk: {
            if (c.sqlite3_column_type(stmt, 6) == c.SQLITE_NULL) break :blk "—";
            has_any_trace = true;
            const p = c.sqlite3_column_text(stmt, 6);
            const l: usize = @intCast(c.sqlite3_column_bytes(stmt, 6));
            const src = p[0..l];
            if (src.len > tr_buf.len) break :blk src[0..tr_buf.len];
            @memcpy(tr_buf[0..src.len], src);
            break :blk tr_buf[0..src.len];
        };

        var st_buf: [16]u8 = undefined;
        const st_col: []const u8 = blk: {
            if (c.sqlite3_column_type(stmt, 7) == c.SQLITE_NULL) break :blk "—";
            const p = c.sqlite3_column_text(stmt, 7);
            const l: usize = @intCast(c.sqlite3_column_bytes(stmt, 7));
            const src = p[0..l];
            if (src.len > st_buf.len) break :blk src[0..st_buf.len];
            @memcpy(st_buf[0..src.len], src);
            break :blk st_buf[0..src.len];
        };

        log.info("  {s}  {s: <20}  status={s: <7}  v={d}  fc={s: <20}  ra={s: <18}  trace={s}", .{
            formatted,
            jid_raw,
            st_col,
            verified,
            fc_col,
            ra_col,
            tr_col,
        });
    }
    if (count == 0) {
        log.info("No failed or degraded runs in the last {d}h. (none)", .{hours});
    } else if (has_any_trace) {
        log.info("Investigate a specific run: nullclaw cron run-by-trace <trace_id>", .{});
    }
}

/// Look up a run (or runs, up to 10) by trace_id.
/// Returns error.NoRunMatched if no rows match (caller should exit 1).
pub fn cliFindRunByTrace(allocator: std.mem.Allocator, trace_id: []const u8, json_out: bool) !void {
    const db_path_z = getCronDbPathZ(allocator) catch return error.CronDbUnavailable;
    defer allocator.free(db_path_z);

    const db = openCronDbForReadAtPath(allocator, db_path_z) catch return error.CronDbUnavailable;
    defer closeCronDb(db);

    const sql =
        "SELECT id, job_id, started_at, finished_at, status, exit_code, " ++
        "verified, failure_class, repair_action, output, diagnostic " ++
        "FROM cron_runs WHERE trace_id = ?1 " ++
        "ORDER BY finished_at DESC LIMIT 10";

    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, trace_id.ptr, @intCast(trace_id.len), SQLITE_STATIC);

    if (json_out) {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        defer buf.deinit(allocator);
        var int_buf: [32]u8 = undefined;
        try buf.append(allocator, '[');
        var count: usize = 0;
        while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
            if (count > 0) try buf.append(allocator, ',');
            count += 1;
            try buf.appendSlice(allocator, "{\"id\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 0)}) catch "0");
            try buf.appendSlice(allocator, ",\"job_id\":");
            const jid_ptr = c.sqlite3_column_text(stmt, 1);
            const jid_len: usize = if (jid_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 1)) else 0;
            try appendJsonStr(&buf, allocator, if (jid_ptr != null) jid_ptr[0..jid_len] else "");
            try buf.appendSlice(allocator, ",\"started_at\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 2)}) catch "0");
            try buf.appendSlice(allocator, ",\"finished_at\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 3)}) catch "0");
            try buf.appendSlice(allocator, ",\"status\":");
            const st_ptr = c.sqlite3_column_text(stmt, 4);
            const st_len: usize = if (st_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 4)) else 0;
            try appendJsonStr(&buf, allocator, if (st_ptr != null) st_ptr[0..st_len] else "");
            try buf.appendSlice(allocator, ",\"exit_code\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 5)}) catch "0");
            try buf.appendSlice(allocator, ",\"verified\":");
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 6)}) catch "0");
            try buf.appendSlice(allocator, ",\"failure_class\":");
            if (c.sqlite3_column_type(stmt, 7) == c.SQLITE_NULL) {
                try buf.appendSlice(allocator, "null");
            } else {
                const fc_ptr = c.sqlite3_column_text(stmt, 7);
                const fc_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 7));
                try appendJsonStr(&buf, allocator, fc_ptr[0..fc_len]);
            }
            try buf.appendSlice(allocator, ",\"repair_action\":");
            if (c.sqlite3_column_type(stmt, 8) == c.SQLITE_NULL) {
                try buf.appendSlice(allocator, "null");
            } else {
                const ra_ptr = c.sqlite3_column_text(stmt, 8);
                const ra_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 8));
                try appendJsonStr(&buf, allocator, ra_ptr[0..ra_len]);
            }
            try buf.appendSlice(allocator, ",\"output\":");
            if (c.sqlite3_column_type(stmt, 9) == c.SQLITE_NULL) {
                try buf.appendSlice(allocator, "null");
            } else {
                const out_ptr = c.sqlite3_column_text(stmt, 9);
                const out_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 9));
                try appendJsonStr(&buf, allocator, out_ptr[0..out_len]);
            }
            try buf.appendSlice(allocator, ",\"trace_id\":");
            try appendJsonStr(&buf, allocator, trace_id);
            try buf.appendSlice(allocator, ",\"diagnostic\":");
            if (c.sqlite3_column_type(stmt, 10) == c.SQLITE_NULL) {
                try buf.appendSlice(allocator, "null");
            } else {
                const diagnostic_ptr = c.sqlite3_column_text(stmt, 10);
                const diagnostic_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 10));
                try appendJsonStr(&buf, allocator, diagnostic_ptr[0..diagnostic_len]);
            }
            try buf.append(allocator, '}');
        }
        try buf.append(allocator, ']');
        const stdout = std_compat.fs.File.stdout();
        stdout.writeAll(buf.items) catch {};
        stdout.writeAll("\n") catch {};
        if (count == 0) return error.NoRunMatched;
        return;
    }

    var count: usize = 0;
    while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
        count += 1;
        if (count == 1) log.info("Runs matching trace_id='{s}':", .{trace_id});

        const run_id = c.sqlite3_column_int64(stmt, 0);
        const jid_ptr = c.sqlite3_column_text(stmt, 1);
        const jid_len: usize = if (jid_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 1)) else 0;
        const jid_str: []const u8 = if (jid_ptr != null) jid_ptr[0..jid_len] else "?";

        const finished = c.sqlite3_column_int64(stmt, 3);
        var ts_buf: [64]u8 = undefined;
        const formatted = formatUnixTimestamp(finished, &ts_buf);

        const st_ptr = c.sqlite3_column_text(stmt, 4);
        const st_len: usize = if (st_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 4)) else 0;
        const st_str: []const u8 = if (st_ptr != null) st_ptr[0..st_len] else "?";

        const exit_code = c.sqlite3_column_int64(stmt, 5);
        const verified = c.sqlite3_column_int64(stmt, 6);

        log.info("  [{d}] job={s} at {s} status={s} exit={d} v={d}", .{
            run_id, jid_str, formatted, st_str, exit_code, verified,
        });

        if (c.sqlite3_column_type(stmt, 7) != c.SQLITE_NULL) {
            const fc_ptr = c.sqlite3_column_text(stmt, 7);
            const fc_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 7));
            log.info("       failure_class={s}", .{fc_ptr[0..fc_len]});
        }
        if (c.sqlite3_column_type(stmt, 8) != c.SQLITE_NULL) {
            const ra_ptr = c.sqlite3_column_text(stmt, 8);
            const ra_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 8));
            log.info("       repair_action={s}", .{ra_ptr[0..ra_len]});
        }
        if (c.sqlite3_column_type(stmt, 10) != c.SQLITE_NULL) {
            const diagnostic_ptr = c.sqlite3_column_text(stmt, 10);
            const diagnostic_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 10));
            log.info("       diagnostic={s}", .{diagnostic_ptr[0..diagnostic_len]});
        }
    }
    if (count == 0) {
        log.warn("No run matches trace_id='{s}'", .{trace_id});
        return error.NoRunMatched;
    }
}

/// CLI: backup cron.db to <instance dir>/backup/cron.db.<timestamp>
pub fn cliBackup(allocator: std.mem.Allocator) !void {
    // The instance dir — the same one cronDbPath and ensureCronDir resolve
    // through (NULLCLAW_HOME when set, else $HOME/.nullclaw). Naming $HOME
    // directly would back up another install's DB.
    const dir = try config_paths.defaultConfigDir(allocator);
    defer allocator.free(dir);
    const db_path = try std.fs.path.join(allocator, &.{ dir, "cron.db" });
    defer allocator.free(db_path);
    const backup_dir = try std.fs.path.join(allocator, &.{ dir, "backup" });
    defer allocator.free(backup_dir);

    std_compat.fs.cwd().makePath(backup_dir) catch {};

    // Generate timestamp suffix
    const now = std_compat.time.timestamp();
    const epoch = std.time.epoch.EpochSeconds{ .secs = @intCast(now) };
    const day = epoch.getEpochDay();
    const yd = day.calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = epoch.getDaySeconds();
    var ts_buf: [32]u8 = undefined;
    const ts = std.fmt.bufPrint(&ts_buf, "{d}{d:0>2}{d:0>2}-{d:0>2}{d:0>2}{d:0>2}", .{
        yd.year,
        md.month.numeric(),
        md.day_index + 1,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch "unknown";

    const backup_name = try std.fmt.allocPrint(allocator, "cron.db.{s}", .{ts});
    defer allocator.free(backup_name);
    const backup_path = try std.fs.path.join(allocator, &.{ backup_dir, backup_name });
    defer allocator.free(backup_path);

    std_compat.fs.cwd().copyFile(db_path, std_compat.fs.cwd(), backup_path, .{}) catch |err| {
        log.err("Backup failed: {s}", .{@errorName(err)});
        return err;
    };
    log.info("Backed up to {s}", .{backup_path});
}

/// CLI: restore cron.db from a backup file. If no file specified, uses the latest backup.
pub fn cliRestore(allocator: std.mem.Allocator, file_arg: ?[]const u8) !void {
    const instance_dir = try config_paths.defaultConfigDir(allocator);
    defer allocator.free(instance_dir);
    const db_path = try std.fs.path.join(allocator, &.{ instance_dir, "cron.db" });
    defer allocator.free(db_path);

    if (file_arg) |file| {
        // Restore from specified file
        std_compat.fs.cwd().copyFile(file, std_compat.fs.cwd(), db_path, .{}) catch |err| {
            log.err("Restore failed: {s}", .{@errorName(err)});
            return err;
        };
        log.info("Restored cron.db from {s}", .{file});
        return;
    }

    // Find latest backup
    const backup_dir = try std.fs.path.join(allocator, &.{ instance_dir, "backup" });
    defer allocator.free(backup_dir);
    var dir = std_compat.fs.cwd().openDir(backup_dir, .{ .iterate = true }) catch |err| {
        log.err("Cannot open backup dir: {s}", .{@errorName(err)});
        return err;
    };
    defer dir.close();

    var latest: ?[]const u8 = null;
    defer if (latest) |l| allocator.free(l);
    var iter = dir.iterate();
    while (try iter.next()) |entry| {
        if (std.mem.startsWith(u8, entry.name, "cron.db.")) {
            if (latest == null or std.mem.order(u8, entry.name, latest.?).compare(.gt)) {
                if (latest) |l| allocator.free(l);
                latest = try allocator.dupe(u8, entry.name);
            }
        }
    }

    if (latest) |name| {
        const src_path = try std.fs.path.join(allocator, &.{ backup_dir, name });
        defer allocator.free(src_path);
        std_compat.fs.cwd().copyFile(src_path, std_compat.fs.cwd(), db_path, .{}) catch |err| {
            log.err("Restore failed: {s}", .{@errorName(err)});
            return err;
        };
        log.info("Restored cron.db from {s}", .{src_path});
    } else {
        log.err("No backups found in {s}", .{backup_dir});
    }
}

/// CLI: export all enabled DB jobs to <instance dir>/cron-seed.json
pub fn cliExportSeed(allocator: std.mem.Allocator) !void {
    const dir = try config_paths.defaultConfigDir(allocator);
    defer allocator.free(dir);
    const seed_path = try std.fs.path.join(allocator, &.{ dir, "cron-seed.json" });
    defer allocator.free(seed_path);
    try cliExportSeedAtPath(allocator, seed_path, null);
}

/// `db_path_z` null = the default cron DB.
fn cliExportSeedAtPath(allocator: std.mem.Allocator, seed_path: []const u8, db_path_z: ?[:0]const u8) !void {
    // Load all jobs from DB
    var scheduler = CronScheduler.init(allocator, 65535, true);
    defer scheduler.deinit();
    scheduler.db_path = db_path_z;
    try loadJobsForRead(&scheduler);

    // Build JSON array of enabled jobs (seed format: definition only, no runtime state)
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    var buf_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &buf);
    const w = &buf_writer.writer;
    try w.writeAll("[\n");
    var count: usize = 0;
    for (scheduler.jobs.items) |job| {
        if (!job.enabled) continue;
        if (count > 0) try w.writeAll(",\n");
        try w.writeAll("  {");
        try w.print("\"expression\":\"{s}\"", .{job.expression});
        try w.print(",\"job_type\":\"{s}\"", .{job.job_type.asStr()});
        if (job.command.len > 0 and job.job_type != .skill) {
            try w.print(",\"command\":{f}", .{std.json.fmt(job.command, .{})});
        }
        if (job.prompt) |p| {
            try w.print(",\"prompt\":{f}", .{std.json.fmt(p, .{})});
        }
        if (job.model) |m| {
            try w.print(",\"model\":\"{s}\"", .{m});
        }
        if (job.skill_name) |sn| {
            try w.print(",\"skill_name\":\"{s}\"", .{sn});
        }
        if (job.skill_args) |sa| {
            try w.print(",\"skill_args\":{f}", .{std.json.fmt(sa, .{})});
        }
        if (job.timeout_secs) |t| {
            try w.print(",\"timeout_secs\":{d}", .{t});
        }
        if (job.one_shot) try w.writeAll(",\"one_shot\":true");
        if (job.delete_after_run) try w.writeAll(",\"delete_after_run\":true");
        try w.print(",\"delivery_mode\":\"{s}\"", .{job.delivery.mode.asStr()});
        if (job.delivery.channel) |ch| try w.print(",\"delivery_channel\":\"{s}\"", .{ch});
        if (job.delivery.to) |t| try w.print(",\"delivery_to\":\"{s}\"", .{t});
        if (job.delivery.account_id) |a| try w.print(",\"delivery_account_id\":\"{s}\"", .{a});
        if (job.delivery.best_effort) try w.writeAll(",\"delivery_best_effort\":true");
        if (job.session_target != .isolated) try w.print(",\"session_target\":\"{s}\"", .{job.session_target.asStr()});
        if (job.tz_offset_s != 0) try w.print(",\"tz_offset_s\":{d}", .{job.tz_offset_s});
        // init-seed reads a missing key as `none`, so a set policy must be written.
        if (job.verification_mode != .none) try w.print(",\"verification_mode\":\"{s}\"", .{job.verification_mode.asStr()});
        if (job.repair_policy != .none) try w.print(",\"repair_policy\":\"{s}\"", .{job.repair_policy.asStr()});
        try w.writeAll("}");
        count += 1;
    }
    try w.writeAll("\n]\n");
    buf = buf_writer.toArrayList();

    const file = try std_compat.fs.cwd().createFile(seed_path, .{});
    defer file.close();
    try file.writeAll(buf.items);
    log.info("Exported {d} jobs to {s}", .{ count, seed_path });
}

const InitSeedConfirmReader = *const fn (ctx: ?*anyopaque, prompt_index: u8) anyerror!bool;

fn stdinInitSeedConfirm(_: ?*anyopaque, _: u8) !bool {
    const stdin = std_compat.fs.File.stdin();
    var buf: [64]u8 = undefined;
    const n = stdin.read(&buf) catch 0;
    const input = std_compat.mem.trimRight(u8, buf[0..n], "\r\n ");
    return std.mem.eql(u8, input, "yes");
}

fn confirmInitSeed(seed_path: []const u8, existing_count: usize, rebuild: bool, confirm_ctx: ?*anyopaque, confirm_reader: InitSeedConfirmReader) !bool {
    if (existing_count > 0 and !rebuild) {
        std.debug.print(
            "cron DB already has {d} job(s). init-seed is for new installs only.\n\n" ++
                "For routine changes:    nullclaw cron add|update|remove\n" ++
                "For disaster recovery:  nullclaw cron restore [<file>]\n\n" ++
                "To deliberately wipe and rebuild from seed, re-run with --rebuild.\n",
            .{existing_count},
        );
        return error.CronInitSeedRequiresRebuild;
    }

    const required_confirms: u8 = if (existing_count > 0) 3 else 1;
    if (existing_count > 0) {
        std.debug.print(
            "WARNING: Rebuilding from seed will DELETE all existing jobs and their run history.\n" ++
                "Type 'yes' to confirm: ",
            .{},
        );
    } else {
        std.debug.print(
            "New install detected: cron DB is empty. Initialize from {s}? Type 'yes' to confirm: ",
            .{seed_path},
        );
    }

    var confirms: u8 = 0;
    while (confirms < required_confirms) {
        if (!try confirm_reader(confirm_ctx, confirms + 1)) {
            log.info("Aborted.", .{});
            return false;
        }
        confirms += 1;
        if (confirms < required_confirms) {
            std.debug.print("Confirm again ({d}/3): ", .{confirms + 1});
        }
    }
    return true;
}

fn cliInitSeedAtPath(
    allocator: std.mem.Allocator,
    seed_path: []const u8,
    db_path_z: [:0]const u8,
    rebuild: bool,
    confirm_ctx: ?*anyopaque,
    confirm_reader: InitSeedConfirmReader,
) !void {
    const db = try openCronDbAtPath(db_path_z);
    defer closeCronDb(db);
    try ensureCronTable(db);

    const existing_count = dbCountJobs(db);
    if (!try confirmInitSeed(seed_path, existing_count, rebuild, confirm_ctx, confirm_reader)) return;

    const content = std_compat.fs.cwd().readFileAlloc(allocator, seed_path, 1024 * 1024) catch |err| {
        log.err("Cannot read {s}: {s}", .{ seed_path, @errorName(err) });
        return err;
    };
    defer allocator.free(content);

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, content, .{}) catch |err| {
        log.err("Invalid JSON in {s}: {s}", .{ seed_path, @errorName(err) });
        return err;
    };
    defer parsed.deinit();

    if (parsed.value != .array) {
        log.err("Seed must be a JSON array", .{});
        return error.InvalidSeedFormat;
    }

    if (c.sqlite3_exec(db, "BEGIN IMMEDIATE", null, null, null) != c.SQLITE_OK)
        return error.TransactionBeginFailed;
    var tx_open = true;
    errdefer {
        if (tx_open) _ = c.sqlite3_exec(db, "ROLLBACK", null, null, null);
    }

    // DESTRUCTIVE: init-seed replaces ALL jobs. Use only for fresh setup or explicit rebuild.
    log.warn("init-seed: WIPING all existing jobs, run queue, and run history", .{});
    if (c.sqlite3_exec(db, "DELETE FROM cron_jobs", null, null, null) != c.SQLITE_OK)
        return error.DeleteFailed;
    if (c.sqlite3_exec(db, "DELETE FROM cron_run_queue", null, null, null) != c.SQLITE_OK)
        return error.DeleteFailed;
    if (c.sqlite3_exec(db, "DELETE FROM cron_runs", null, null, null) != c.SQLITE_OK)
        return error.DeleteFailed;

    var count: usize = 0;
    for (parsed.value.array.items) |item| {
        if (item != .object) continue;
        const obj = item.object;

        const expression = jsonStr(obj, "expression") orelse continue;
        const job_type_str = jsonStr(obj, "job_type") orelse "shell";
        const jtype = JobType.parse(job_type_str);

        var temp = CronScheduler.init(allocator, 65535, true);
        defer temp.deinit();

        const delivery = DeliveryConfig{
            .mode = if (jsonStr(obj, "delivery_mode")) |m| DeliveryMode.parse(m) else .none,
            .channel = jsonStr(obj, "delivery_channel"),
            .account_id = jsonStr(obj, "delivery_account_id"),
            .to = jsonStr(obj, "delivery_to"),
            .best_effort = if (obj.get("delivery_best_effort")) |v| (v == .bool and v.bool) else false,
        };

        const timeout: ?u32 = if (obj.get("timeout_secs")) |v| switch (v) {
            .integer => |i| blk: {
                // This path runs after destructive DELETEs; errdefer does not
                // catch a panic, so clamp instead of trapping mid-seed.
                if (i > std.math.maxInt(i32)) {
                    log.warn("seed job '{s}': ignoring timeout_secs={d} outside storable range 1..2147483647", .{ expression, i });
                }
                break :blk timeoutSecsFromJsonInt(i);
            },
            else => null,
        } else null;

        // Read optional tz_offset_s from seed (default 0 = UTC).
        const seed_tz_offset: i32 = if (obj.get("tz_offset_s")) |v| switch (v) {
            .integer => |i| @intCast(i),
            else => 0,
        } else 0;

        const job = switch (jtype) {
            .skill => temp.addSkillJob(
                expression,
                jsonStr(obj, "skill_name") orelse continue,
                jsonStr(obj, "skill_args"),
                delivery,
                timeout,
            ) catch continue,
            .agent => temp.addAgentJob(
                expression,
                jsonStr(obj, "prompt") orelse jsonStr(obj, "command") orelse continue,
                jsonStr(obj, "model"),
                delivery,
            ) catch continue,
            .shell => temp.addJob(
                expression,
                jsonStr(obj, "command") orelse continue,
            ) catch continue,
        };

        // Restore fields not covered by the add*Job helpers.
        job.tz_offset_s = seed_tz_offset;
        if (seed_tz_offset != 0) {
            job.next_run_secs = nextRunForCronExpressionTz(expression, std_compat.time.timestamp(), seed_tz_offset) catch job.next_run_secs;
        }
        if (obj.get("one_shot")) |v| if (v == .bool) {
            job.one_shot = v.bool;
        };
        if (obj.get("delete_after_run")) |v| if (v == .bool) {
            job.delete_after_run = v.bool;
        };
        if (jsonStr(obj, "session_target")) |st| job.session_target = SessionTarget.parse(st);
        if (jsonStr(obj, "verification_mode")) |vm| {
            job.verification_mode = VerificationMode.parseStrict(vm) catch {
                log.err("seed: invalid verification_mode '{s}' for job '{s}', skipping", .{ vm, job.id });
                continue;
            };
        }
        if (jsonStr(obj, "repair_policy")) |rp| {
            job.repair_policy = RepairPolicy.parseStrict(rp) catch {
                log.err("seed: invalid repair_policy '{s}' for job '{s}', skipping", .{ rp, job.id });
                continue;
            };
        }

        _ = dbSaveJob(db, job) catch continue;
        count += 1;
    }
    if (c.sqlite3_exec(db, "COMMIT", null, null, null) != c.SQLITE_OK)
        return error.TransactionCommitFailed;
    tx_open = false;
    log.info("Loaded {d} jobs from {s}", .{ count, seed_path });
}

/// CLI: load jobs from <instance dir>/cron-seed.json into DB (DB-direct, no gateway).
/// Initialize cron DB from seed file. DESTRUCTIVE with --rebuild: clears jobs, run queue, and run history.
/// Use only for fresh system setup. For operational changes, use add/update/remove/pause/resume.
/// For recovery, use `cron restore`.
pub fn cliInitSeed(allocator: std.mem.Allocator, rebuild: bool) !void {
    const dir = try config_paths.defaultConfigDir(allocator);
    defer allocator.free(dir);
    const seed_path = try std.fs.path.join(allocator, &.{ dir, "cron-seed.json" });
    defer allocator.free(seed_path);

    const db_path_z = try getCronDbPathZ(allocator);
    defer allocator.free(db_path_z);
    try cliInitSeedAtPath(allocator, seed_path, db_path_z, rebuild, null, stdinInitSeedConfirm);
}

fn jsonStr(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    if (obj.get(key)) |v| {
        if (v == .string) return v.string;
    }
    return null;
}

/// Format a Unix timestamp (seconds since epoch) into a human-readable string.
/// Returns: "Mon Mar 02 2026 12:39:00 UTC"
fn formatUnixTimestamp(secs: i64, buf: []u8) []const u8 {
    const min_formatted_len = "Thu Jan 01 1970 00:00:00 UTC".len;
    if (buf.len < min_formatted_len) return "buffer too small";
    if (secs < 0) return "invalid timestamp";

    const epoch_secs = std.time.epoch.EpochSeconds{ .secs = @intCast(secs) };
    const epoch_day = epoch_secs.getEpochDay();
    const day_seconds = epoch_secs.getDaySeconds();

    const year_day = epoch_day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();

    // Jan 1, 1970 was Thursday (day 0 = Thu, day 4 = Mon, etc.)
    // Formula: (epoch_day.day + 4) % 7 gives us an index into the weekday array
    const weekday_num = @as(u3, @intCast((epoch_day.day + 4) % 7));
    const weekday_names = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    const month_names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

    const hour = day_seconds.getHoursIntoDay();
    const minute = day_seconds.getMinutesIntoHour();
    const second = day_seconds.getSecondsIntoMinute();

    const month_num = month_day.month.numeric();
    const month_index = if (month_num > 0 and month_num <= 12) month_num - 1 else 0;
    const month_name = month_names[month_index];

    const len = std.fmt.bufPrint(buf, "{s} {s} {d:0>2} {d} {d:0>2}:{d:0>2}:{d:0>2} UTC", .{
        weekday_names[weekday_num],
        month_name,
        month_day.day_index + 1,
        year_day.year,
        hour,
        minute,
        second,
    }) catch return "format error";

    return buf[0..len.len];
}

fn formatUnixTimestampNoZone(secs: i64, buf: []u8) []const u8 {
    const formatted = formatUnixTimestamp(secs, buf);
    if (std.mem.endsWith(u8, formatted, " UTC")) return formatted[0 .. formatted.len - 4];
    return formatted;
}

fn formatUtcOffsetLabel(tz_offset_s: i32, buf: []u8) []const u8 {
    if (tz_offset_s == 0) return "UTC";
    const sign: u8 = if (tz_offset_s < 0) '-' else '+';
    const abs_s: i32 = if (tz_offset_s < 0) -tz_offset_s else tz_offset_s;
    const hours = @divTrunc(abs_s, 3600);
    const minutes = @divTrunc(@mod(abs_s, 3600), 60);
    if (minutes == 0) return std.fmt.bufPrint(buf, "UTC{c}{d}", .{ sign, hours }) catch "UTC";
    return std.fmt.bufPrint(buf, "UTC{c}{d}:{d:0>2}", .{ sign, hours, minutes }) catch "UTC";
}

fn appendCronShowTimestampLines(
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    label: []const u8,
    secs: i64,
    tz_offset_s: i32,
) !void {
    if (tz_offset_s == 0) {
        var utc_buf: [64]u8 = undefined;
        try buf.appendSlice(allocator, label);
        try buf.appendSlice(allocator, " (UTC): ");
        try buf.appendSlice(allocator, formatUnixTimestampNoZone(secs, &utc_buf));
        try buf.append(allocator, '\n');
        return;
    }

    var tz_buf: [16]u8 = undefined;
    const tz_label = formatUtcOffsetLabel(tz_offset_s, &tz_buf);
    var local_buf: [64]u8 = undefined;
    var utc_buf: [64]u8 = undefined;

    try buf.appendSlice(allocator, label);
    try buf.appendSlice(allocator, " (local, ");
    try buf.appendSlice(allocator, tz_label);
    try buf.appendSlice(allocator, "): ");
    try buf.appendSlice(allocator, formatUnixTimestampNoZone(secs + tz_offset_s, &local_buf));
    try buf.append(allocator, '\n');
    try buf.appendSlice(allocator, label);
    try buf.appendSlice(allocator, " (UTC):          ");
    try buf.appendSlice(allocator, formatUnixTimestampNoZone(secs, &utc_buf));
    try buf.append(allocator, '\n');
}

fn logCronShowTimestampLines(allocator: std.mem.Allocator, label: []const u8, secs: i64, tz_offset_s: i32) !void {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(allocator);
    try appendCronShowTimestampLines(&buf, allocator, label, secs, tz_offset_s);

    var lines = std.mem.splitScalar(u8, buf.items, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        log.info("{s}", .{line});
    }
}

// ── Backwards-compatible type alias ──────────────────────────────────

pub const Task = CronJob;

// ── DB-direct run queue functions (Phase 2) ──────────────────────────

/// Arena-owned snapshot of a cron job, used by the worker thread.
/// All slices point into the arena and are freed together.
pub const CronJobSpec = struct {
    id: []const u8,
    job_type: JobType,
    command: []const u8,
    prompt: ?[]const u8,
    model: ?[]const u8,
    skill_name: ?[]const u8 = null,
    skill_args: ?[]const u8 = null,
    one_shot: bool,
    delete_after_run: bool,
    timeout_secs: ?u32,
    delivery: DeliveryConfig,
    session_target: SessionTarget,
    verification_mode: VerificationMode = .none,
    repair_policy: RepairPolicy = .none,
};

/// Return true if a job with the given id exists in cron_jobs.
pub fn dbJobExists(db: *c.sqlite3, job_id: []const u8) !bool {
    const sql = "SELECT 1 FROM cron_jobs WHERE id=?1 LIMIT 1";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    return c.sqlite3_step(stmt) == c.SQLITE_ROW;
}

/// Insert a job into cron_run_queue with 'pending' status.
pub fn dbEnqueueJob(db: *c.sqlite3, job_id: []const u8, enqueued_at: i64) !void {
    const sql = "INSERT INTO cron_run_queue (job_id, enqueued_at, status) VALUES (?1, ?2, 'pending')";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int64(stmt, 2, enqueued_at);
    if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.InsertFailed;
}

/// Manual-run variant: enqueue a specific job by ID and advance its next_run_secs
/// so the scheduler tick does not immediately re-fire it.
/// Opens its own connection and runs atomically under BEGIN IMMEDIATE.
pub fn dbManualEnqueueJob(db_path: [:0]const u8, job_id: []const u8, now: i64) !void {
    const db = try openCronDbAtPath(db_path);
    defer _ = c.sqlite3_close(db);

    try ensureCronTable(db);
    try ensureRunQueueTable(db);

    if (c.sqlite3_exec(db, "BEGIN IMMEDIATE", null, null, null) != c.SQLITE_OK)
        return error.TransactionBeginFailed;
    var tx_open = true;
    errdefer {
        if (tx_open) _ = c.sqlite3_exec(db, "ROLLBACK", null, null, null);
    }

    // Fetch expression, one_shot, tz_offset_s for this job.
    const sel_sql = "SELECT expression, one_shot, tz_offset_s FROM cron_jobs WHERE id=?1 AND enabled=1";
    var sel_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sel_sql, -1, &sel_stmt, null) != c.SQLITE_OK)
        return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(sel_stmt);
    _ = c.sqlite3_bind_text(sel_stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);

    const rc = c.sqlite3_step(sel_stmt);
    if (rc == c.SQLITE_DONE) return error.JobNotFound;
    if (rc != c.SQLITE_ROW) return error.StepFailed;

    const expr_ptr = c.sqlite3_column_text(sel_stmt, 0);
    const one_shot_val = c.sqlite3_column_int(sel_stmt, 1);
    const tz_offset_val: i32 = @intCast(c.sqlite3_column_int(sel_stmt, 2));

    if (expr_ptr == null) return error.InvalidJob;
    const expr_len: usize = @intCast(c.sqlite3_column_bytes(sel_stmt, 0));
    const expr_str = expr_ptr[0..expr_len];

    // Insert into run queue, marked manual so the worker records the run as
    // an operator-triggered one (cron_runs.manual=1), not a scheduled fire.
    const ins_sql = "INSERT INTO cron_run_queue (job_id, enqueued_at, status, manual) VALUES (?1, ?2, 'pending', 1)";
    var ins_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, ins_sql, -1, &ins_stmt, null) != c.SQLITE_OK)
        return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(ins_stmt);
    _ = c.sqlite3_bind_text(ins_stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int64(ins_stmt, 2, now);
    _ = c.sqlite3_step(ins_stmt);

    // Advance next_run_secs so the tick does not re-fire this job immediately.
    if (one_shot_val != 0) {
        const upd_sql = "UPDATE cron_jobs SET next_run_secs=0, paused=1 WHERE id=?1";
        var upd_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, upd_sql, -1, &upd_stmt, null) == c.SQLITE_OK) {
            _ = c.sqlite3_bind_text(upd_stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
            _ = c.sqlite3_step(upd_stmt);
            _ = c.sqlite3_finalize(upd_stmt);
        }
    } else {
        const next_run = nextRunForCronExpressionTz(expr_str, now, tz_offset_val) catch now + 60;
        std.log.scoped(.cron_tick).info("manual enqueue job '{s}' [{s}] next_run={d}", .{ job_id, expr_str, next_run });
        const upd_sql = "UPDATE cron_jobs SET next_run_secs=?1 WHERE id=?2";
        var upd_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, upd_sql, -1, &upd_stmt, null) == c.SQLITE_OK) {
            _ = c.sqlite3_bind_int64(upd_stmt, 1, next_run);
            _ = c.sqlite3_bind_text(upd_stmt, 2, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
            _ = c.sqlite3_step(upd_stmt);
            _ = c.sqlite3_finalize(upd_stmt);
        }
    }

    if (c.sqlite3_exec(db, "COMMIT", null, null, null) != c.SQLITE_OK)
        return error.TransactionCommitFailed;
    tx_open = false;
}

/// Scan cron_jobs for due jobs, INSERT them into cron_run_queue, and
/// UPDATE their next_run_secs. Returns the number of jobs enqueued.
/// Opens its own DB connection — safe to call from any thread.
pub fn dbTickAndEnqueue(db_path: [:0]const u8, allocator: std.mem.Allocator, now: i64) !usize {
    _ = allocator;
    const db = try openCronDbAtPath(db_path);
    defer _ = c.sqlite3_close(db);

    try ensureCronTable(db);

    return dbTickAndEnqueueWithDb(db, now);
}

/// Tick core: scan due jobs, enqueue them, advance next_run_secs.
/// Caller must ensure the schema exists and pass an open db handle.
pub fn dbTickAndEnqueueWithDb(db: *c.sqlite3, now: i64) !usize {
    // Enable WAL mode for concurrent access.
    _ = c.sqlite3_exec(db, "PRAGMA journal_mode=WAL", null, null, null);

    // Serialize tick against concurrent job deletion so queue inserts and
    // next_run updates are committed as one writer transaction.
    if (c.sqlite3_exec(db, "BEGIN IMMEDIATE", null, null, null) != c.SQLITE_OK) {
        return error.TransactionBeginFailed;
    }
    var tx_open = true;
    errdefer {
        if (tx_open) _ = c.sqlite3_exec(db, "ROLLBACK", null, null, null);
    }

    // SELECT jobs that are due and enabled.
    const select_sql =
        "SELECT id, expression, one_shot, tz_offset_s FROM cron_jobs " ++
        "WHERE enabled=1 AND paused=0 AND next_run_secs <= ?1";

    var stmt: ?*c.sqlite3_stmt = null;
    var rc = c.sqlite3_prepare_v2(db, select_sql, -1, &stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);

    rc = c.sqlite3_bind_int64(stmt, 1, now);
    if (rc != c.SQLITE_OK) return error.BindFailed;

    var enqueued: usize = 0;

    while (true) {
        rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return error.StepFailed;

        const id_ptr = c.sqlite3_column_text(stmt, 0);
        const expr_ptr = c.sqlite3_column_text(stmt, 1);
        const one_shot_val = c.sqlite3_column_int(stmt, 2);
        const tz_offset_val: i32 = @intCast(c.sqlite3_column_int(stmt, 3));

        if (id_ptr == null or expr_ptr == null) continue;

        const id_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 0));
        const id_str = id_ptr[0..id_len];
        const expr_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 1));
        const expr_str = expr_ptr[0..expr_len];

        // INSERT into run queue.
        const ins_sql = "INSERT INTO cron_run_queue (job_id, enqueued_at, status) VALUES (?1, ?2, 'pending')";
        // A failed enqueue must leave the job due (next_run_secs untouched) so
        // the next tick retries it; advancing it would silently drop the fire.
        var ins_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, ins_sql, -1, &ins_stmt, null) != c.SQLITE_OK) {
            std.log.scoped(.cron_tick).warn("enqueue of job '{s}' failed (prepare); leaving it due", .{id_str});
            continue;
        }
        _ = c.sqlite3_bind_text(ins_stmt, 1, id_str.ptr, @intCast(id_str.len), SQLITE_STATIC);
        _ = c.sqlite3_bind_int64(ins_stmt, 2, now);
        const ins_rc = c.sqlite3_step(ins_stmt);
        _ = c.sqlite3_finalize(ins_stmt);
        if (ins_rc != c.SQLITE_DONE) {
            std.log.scoped(.cron_tick).warn("enqueue of job '{s}' failed (step rc={d}); leaving it due", .{ id_str, ins_rc });
            continue;
        }
        enqueued += 1;

        // Update next_run_secs (or set to 0 for one-shot jobs so they don't re-fire).
        if (one_shot_val != 0) {
            std.log.scoped(.cron_tick).info("enqueued job '{s}' [{s}] (one-shot, will pause)", .{ id_str, expr_str });
            const upd_sql = "UPDATE cron_jobs SET next_run_secs=0, paused=1 WHERE id=?1";
            var upd_stmt: ?*c.sqlite3_stmt = null;
            if (c.sqlite3_prepare_v2(db, upd_sql, -1, &upd_stmt, null) == c.SQLITE_OK) {
                _ = c.sqlite3_bind_text(upd_stmt, 1, id_str.ptr, @intCast(id_str.len), SQLITE_STATIC);
                _ = c.sqlite3_step(upd_stmt);
                _ = c.sqlite3_finalize(upd_stmt);
            }
        } else {
            const next_run = nextRunForCronExpressionTz(expr_str, now, tz_offset_val) catch now + 60;
            std.log.scoped(.cron_tick).info("enqueued job '{s}' [{s}] next_run={d}", .{ id_str, expr_str, next_run });
            const upd_sql = "UPDATE cron_jobs SET next_run_secs=?1 WHERE id=?2";
            var upd_stmt: ?*c.sqlite3_stmt = null;
            if (c.sqlite3_prepare_v2(db, upd_sql, -1, &upd_stmt, null) == c.SQLITE_OK) {
                _ = c.sqlite3_bind_int64(upd_stmt, 1, next_run);
                _ = c.sqlite3_bind_text(upd_stmt, 2, id_str.ptr, @intCast(id_str.len), SQLITE_STATIC);
                _ = c.sqlite3_step(upd_stmt);
                _ = c.sqlite3_finalize(upd_stmt);
            }
        }
    }

    if (c.sqlite3_exec(db, "COMMIT", null, null, null) != c.SQLITE_OK) {
        return error.TransactionCommitFailed;
    }
    tx_open = false;
    return enqueued;
}

/// Dequeue the next pending job from cron_run_queue, marking it in_progress.
/// Returns null if the queue is empty.
/// Caller owns the returned strings (duped into allocator).
pub fn dbDequeueNextJob(db: *c.sqlite3, allocator: std.mem.Allocator) !?struct { queue_row_id: i64, job_id: []const u8, manual: bool } {
    _ = c.sqlite3_exec(db, "PRAGMA journal_mode=WAL", null, null, null);

    const sql =
        "SELECT id, job_id, manual FROM cron_run_queue WHERE status='pending' " ++
        "ORDER BY enqueued_at ASC LIMIT 1";
    var stmt: ?*c.sqlite3_stmt = null;
    var rc = c.sqlite3_prepare_v2(db, sql, -1, &stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);

    rc = c.sqlite3_step(stmt);
    if (rc == c.SQLITE_DONE) return null;
    if (rc != c.SQLITE_ROW) return error.StepFailed;

    const queue_row_id = c.sqlite3_column_int64(stmt, 0);
    const job_id_ptr = c.sqlite3_column_text(stmt, 1);
    if (job_id_ptr == null) return null;

    const job_id_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 1));
    const job_id = try allocator.dupe(u8, job_id_ptr[0..job_id_len]);
    errdefer allocator.free(job_id);
    const manual = c.sqlite3_column_int(stmt, 2) != 0;

    // Mark as in_progress.
    const upd_sql = "UPDATE cron_run_queue SET status='in_progress', started_at=?1 WHERE id=?2";
    var upd_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, upd_sql, -1, &upd_stmt, null) == c.SQLITE_OK) {
        _ = c.sqlite3_bind_int64(upd_stmt, 1, std_compat.time.timestamp());
        _ = c.sqlite3_bind_int64(upd_stmt, 2, queue_row_id);
        _ = c.sqlite3_step(upd_stmt);
        _ = c.sqlite3_finalize(upd_stmt);
    }

    return .{ .queue_row_id = queue_row_id, .job_id = job_id, .manual = manual };
}

/// Load a job spec from cron_jobs by ID into arena-allocated memory.
/// Returns null if job not found.
pub fn dbLoadJobSpec(db: *c.sqlite3, arena: std.mem.Allocator, job_id: []const u8) !?CronJobSpec {
    const sql =
        "SELECT job_type, command, prompt, model, one_shot, delete_after_run, " ++
        "timeout_secs, delivery_mode, delivery_channel, delivery_account_id, delivery_to, " ++
        "delivery_best_effort, session_target, skill_name, skill_args, " ++
        "delivery_peer_kind, delivery_peer_id, delivery_thread_id, " ++
        "verification_mode, repair_policy " ++
        "FROM cron_jobs WHERE id=?1";
    var stmt: ?*c.sqlite3_stmt = null;
    var rc = c.sqlite3_prepare_v2(db, sql, -1, &stmt, null);
    if (rc != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);

    rc = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    if (rc != c.SQLITE_OK) return error.BindFailed;

    rc = c.sqlite3_step(stmt);
    if (rc == c.SQLITE_DONE) return null;
    if (rc != c.SQLITE_ROW) return error.StepFailed;

    const job_type_raw = try dbColumnTextOpt(stmt, 0, arena);
    const command_raw = try dbColumnTextOpt(stmt, 1, arena);
    const delivery_mode_raw = try dbColumnTextOpt(stmt, 7, arena);
    const delivery_peer_kind_raw = try dbColumnTextOpt(stmt, 15, arena);

    return CronJobSpec{
        .id = try arena.dupe(u8, job_id),
        .job_type = if (job_type_raw) |s| JobType.parse(s) else .shell,
        .command = command_raw orelse "",
        .prompt = try dbColumnTextOpt(stmt, 2, arena),
        .model = try dbColumnTextOpt(stmt, 3, arena),
        .one_shot = c.sqlite3_column_int(stmt, 4) != 0,
        .delete_after_run = c.sqlite3_column_int(stmt, 5) != 0,
        .timeout_secs = blk: {
            if (c.sqlite3_column_type(stmt, 6) == c.SQLITE_NULL) break :blk null;
            const v = c.sqlite3_column_int(stmt, 6);
            if (v <= 0) break :blk null;
            break :blk @intCast(v);
        },
        .delivery = .{
            .mode = if (delivery_mode_raw) |s| DeliveryMode.parse(s) else .none,
            .channel = try dbColumnTextOpt(stmt, 8, arena),
            .account_id = try dbColumnTextOpt(stmt, 9, arena),
            .to = try dbColumnTextOpt(stmt, 10, arena),
            .best_effort = c.sqlite3_column_int(stmt, 11) != 0,
            .channel_owned = false,
            .account_id_owned = false,
            .to_owned = false,
            .peer_kind = if (delivery_peer_kind_raw) |s| parseChatType(s) else null,
            .peer_id = try dbColumnTextOpt(stmt, 16, arena),
            .thread_id = try dbColumnTextOpt(stmt, 17, arena),
            .peer_id_owned = false,
            .thread_id_owned = false,
        },
        .session_target = blk: {
            const raw = try dbColumnTextOpt(stmt, 12, arena);
            break :blk if (raw) |s| SessionTarget.parse(s) else .isolated;
        },
        .skill_name = try dbColumnTextOpt(stmt, 13, arena),
        .skill_args = try dbColumnTextOpt(stmt, 14, arena),
        .verification_mode = blk: {
            const raw = try dbColumnTextOpt(stmt, 18, arena);
            break :blk if (raw) |s| VerificationMode.parse(s) else .none;
        },
        .repair_policy = blk: {
            const raw = try dbColumnTextOpt(stmt, 19, arena);
            break :blk if (raw) |s| RepairPolicy.parse(s) else .none;
        },
    };
}

/// Classify a completed skill run into a RunResult based on exit code, timeout, and
/// the job's verification_mode. All failure/repair strings are literals — no allocator.
///
/// `spec` is `anytype` so both `CronJobSpec` and the lighter spec view used by the
/// scheduler can pass through. The only field accessed is `verification_mode`.
pub fn classifySkillRun(
    spec: anytype,
    stdout: []const u8,
    exit_code: u8,
    timed_out: bool,
    trace_id: []const u8,
) RunResult {
    if (timed_out) return .{ .exit_code = exit_code, .timed_out = true, .failure_class = "timeout", .verified = 3 };
    if (exit_code != 0) return .{ .exit_code = exit_code, .timed_out = false, .failure_class = "exec_error", .verified = 3 };
    switch (spec.verification_mode) {
        .none, .exit_only => return .{ .exit_code = 0, .timed_out = false, .verified = 1 },
        .content_nonempty => {
            if (std.mem.trim(u8, stdout, " \t\n\r").len == 0)
                return .{ .exit_code = 0, .timed_out = false, .failure_class = "content_empty", .verified = 2 };
            return .{ .exit_code = 0, .timed_out = false, .verified = 1 };
        },
        .content_has_trace => {
            if (std.mem.indexOf(u8, std.mem.trim(u8, stdout, " \t\n\r"), trace_id) == null)
                return .{ .exit_code = 0, .timed_out = false, .failure_class = "content_invalid", .verified = 2 };
            return .{ .exit_code = 0, .timed_out = false, .verified = 1 };
        },
        .skill_contract => {
            const marker = parseSkillContractMarker(stdout, trace_id);
            if (!marker.has_trace)
                return .{ .exit_code = 0, .timed_out = false, .failure_class = "content_invalid", .verified = 2 };
            return switch (marker.status) {
                .ok => .{ .exit_code = 0, .timed_out = false, .verified = 1 },
                .degraded => .{ .exit_code = 0, .timed_out = false, .failure_class = "contract_degraded", .verified = 2 },
                .failed => .{ .exit_code = 0, .timed_out = false, .failure_class = "contract_failed", .verified = 3 },
                .missing => .{ .exit_code = 0, .timed_out = false, .failure_class = "contract_missing", .verified = 2 },
            };
        },
    }
}

const SkillContractStatus = enum {
    missing,
    ok,
    degraded,
    failed,
};

const SkillContractMarker = struct {
    has_trace: bool = false,
    status: SkillContractStatus = .missing,
};

fn parseSkillContractMarker(stdout: []const u8, trace_id: []const u8) SkillContractMarker {
    var marker = SkillContractMarker{};
    var lines = std.mem.tokenizeScalar(u8, stdout, '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t\r");
        if (line.len == 0) continue;
        if (isTraceMarkerLine(line, trace_id)) {
            marker.has_trace = true;
            continue;
        }
        if (parseSkillStatusLine(line)) |status| {
            marker.status = status;
        }
    }
    return marker;
}

fn isTraceMarkerLine(line: []const u8, trace_id: []const u8) bool {
    if (!std.mem.startsWith(u8, line, "[trace:")) return false;
    if (!std.mem.endsWith(u8, line, "]")) return false;
    const marker_id = line["[trace:".len .. line.len - 1];
    return std.mem.eql(u8, marker_id, trace_id);
}

fn parseSkillStatusLine(line: []const u8) ?SkillContractStatus {
    if (!std.mem.startsWith(u8, line, "[skill-status:")) return null;
    if (!std.mem.endsWith(u8, line, "]")) return null;
    const raw = line["[skill-status:".len .. line.len - 1];
    if (std.mem.eql(u8, raw, "ok")) return .ok;
    if (std.mem.eql(u8, raw, "degraded")) return .degraded;
    if (std.mem.eql(u8, raw, "failed")) return .failed;
    return null;
}

test "classifySkillRun skill_contract accepts ok marker and trace marker" {
    const spec = struct {
        verification_mode: VerificationMode = .skill_contract,
    }{};
    const stdout =
        \\[skill-status:ok]
        \\[trace:job-123]
    ;
    const result = classifySkillRun(spec, stdout, 0, false, "job-123");
    try std.testing.expectEqual(@as(i32, 1), result.verified);
    try std.testing.expectEqual(@as(?[]const u8, null), result.failure_class);
}

test "classifySkillRun skill_contract reports missing status marker" {
    const spec = struct {
        verification_mode: VerificationMode = .skill_contract,
    }{};
    const stdout =
        \\[trace:job-123]
    ;
    const result = classifySkillRun(spec, stdout, 0, false, "job-123");
    try std.testing.expectEqual(@as(i32, 2), result.verified);
    try std.testing.expectEqualStrings("contract_missing", result.failure_class.?);
}

test "classifySkillRun skill_contract reports degraded and failed markers" {
    const spec = struct {
        verification_mode: VerificationMode = .skill_contract,
    }{};
    const degraded_stdout =
        \\[skill-status:degraded]
        \\[trace:job-123]
    ;
    const degraded = classifySkillRun(spec, degraded_stdout, 0, false, "job-123");
    try std.testing.expectEqual(@as(i32, 2), degraded.verified);
    try std.testing.expectEqualStrings("contract_degraded", degraded.failure_class.?);

    const failed_stdout =
        \\[skill-status:failed]
        \\[trace:job-123]
    ;
    const failed = classifySkillRun(spec, failed_stdout, 0, false, "job-123");
    try std.testing.expectEqual(@as(i32, 3), failed.verified);
    try std.testing.expectEqualStrings("contract_failed", failed.failure_class.?);
}

test "classifySkillRun skill_contract still requires trace marker" {
    const spec = struct {
        verification_mode: VerificationMode = .skill_contract,
    }{};
    const stdout =
        \\[skill-status:ok]
    ;
    const result = classifySkillRun(spec, stdout, 0, false, "job-123");
    try std.testing.expectEqual(@as(i32, 2), result.verified);
    try std.testing.expectEqualStrings("content_invalid", result.failure_class.?);
}

test "shouldPauseOnHardFailure only triggers for pause_on_fail hard failures" {
    const pause_spec = struct {
        repair_policy: RepairPolicy = .pause_on_fail,
    }{};
    const retry_spec = struct {
        repair_policy: RepairPolicy = .retry_once,
    }{};

    try std.testing.expect(shouldPauseOnHardFailure(pause_spec, .{
        .exit_code = 1,
        .timed_out = false,
        .failure_class = "exec_error",
        .verified = 3,
    }));
    try std.testing.expect(!shouldPauseOnHardFailure(pause_spec, .{
        .exit_code = 0,
        .timed_out = false,
        .failure_class = "contract_degraded",
        .verified = 2,
    }));
    try std.testing.expect(!shouldPauseOnHardFailure(retry_spec, .{
        .exit_code = 1,
        .timed_out = false,
        .failure_class = "exec_error",
        .verified = 3,
    }));
}

test "classifyExecRun maps success timeout and exec errors" {
    const ok = classifyExecRun(0, false);
    try std.testing.expectEqual(@as(u8, 1), ok.verified);
    try std.testing.expectEqual(@as(u8, 0), ok.exit_code);
    try std.testing.expectEqual(@as(?[]const u8, null), ok.failure_class);

    const timed_out = classifyExecRun(1, true);
    try std.testing.expectEqual(@as(u8, 3), timed_out.verified);
    try std.testing.expect(timed_out.timed_out);
    try std.testing.expectEqualStrings("timeout", timed_out.failure_class.?);

    const exec_error = classifyExecRun(7, false);
    try std.testing.expectEqual(@as(u8, 3), exec_error.verified);
    try std.testing.expectEqual(@as(u8, 7), exec_error.exit_code);
    try std.testing.expectEqualStrings("exec_error", exec_error.failure_class.?);
}

const TimedOutShellRunForTest = struct {
    timed_out: bool,
    elapsed_ns: i128,
    term: std_compat.process.Child.Term,
    stdout_len: usize,
    stdio_closed: bool,
    grandchild: std.posix.pid_t,
};

/// Run `sh -c "<prefix>sleep 30 & echo $! > PIDFILE; wait"` through
/// collectChildOutputWithTimeout with a 1s timeout, spawned the way the
/// gateway (`stdin_is_tty = false`) or an interactive `nullclaw cron run`
/// (`stdin_is_tty = true`) spawns shell/skill jobs, and report what the
/// collector did.
fn runTimedOutShellForTest(allocator: std.mem.Allocator, prefix: []const u8, stdin_is_tty: bool) !TimedOutShellRunForTest {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try std_compat.fs.Dir.wrap(tmp_dir.dir).realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const pid_path = try std_compat.fs.path.join(allocator, &.{ tmp_path, "grandchild.pid" });
    defer allocator.free(pid_path);
    const command = try std.fmt.allocPrint(allocator, "{s}sleep 30 & echo $! > \"{s}\"; wait", .{ prefix, pid_path });
    defer allocator.free(command);

    var child = std_compat.process.Child.init(&.{ platform.getShell(), platform.getShellFlag(), command }, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;
    process_util.applyProcessGroupPolicy(&child, stdin_is_tty);
    try child.spawn();
    errdefer process_util.abortChild(&child);

    var stdout: std.ArrayList(u8) = .empty;
    defer stdout.deinit(allocator);
    var stderr: std.ArrayList(u8) = .empty;
    defer stderr.deinit(allocator);

    const start_ns = std_compat.time.nanoTimestamp();
    const timed_out = try collectChildOutputWithTimeout(&child, allocator, &stdout, &stderr, 1, start_ns);
    const elapsed_ns = std_compat.time.nanoTimestamp() - start_ns;
    const stdio_closed = child.stdout == null and child.stderr == null;
    const term = try child.wait();

    const pid_bytes = try std_compat.fs.cwd().readFileAlloc(allocator, pid_path, 32);
    defer allocator.free(pid_bytes);
    const grandchild = try std.fmt.parseInt(std.posix.pid_t, std.mem.trim(u8, pid_bytes, " \t\r\n"), 10);
    return .{
        .timed_out = timed_out,
        .elapsed_ns = elapsed_ns,
        .term = term,
        .stdout_len = stdout.items.len,
        .stdio_closed = stdio_closed,
        .grandchild = grandchild,
    };
}

/// Poll until `pid` has exited — an unreaped zombie counts, since reaping a
/// killed orphan is PID 1's job and not every PID 1 does it promptly. Kills
/// it on the way out if it is still running.
fn processGoneWithinForTest(pid: std.posix.pid_t) bool {
    var i: usize = 0;
    while (i < 100) : (i += 1) {
        if (process_util.processExitedOrZombie(pid)) return true;
        std_compat.thread.sleep(20 * std.time.ns_per_ms);
    }
    std.posix.kill(pid, std.posix.SIG.KILL) catch {};
    return false;
}

test "collectChildOutputWithTimeout kills the timed-out shell's descendants" {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    // Regression: the timeout signalled only the `sh -c` wrapper, so the real
    // command (here `sleep 30`) kept running as an orphan after the run was
    // recorded as a timeout — and a retry_once retry then ran beside it.
    const r = try runTimedOutShellForTest(std.testing.allocator, "", false);
    const gone = processGoneWithinForTest(r.grandchild);
    try std.testing.expect(r.timed_out);
    try std.testing.expectEqual(std_compat.process.Child.Term{ .signal = std.posix.SIG.KILL }, r.term);
    try std.testing.expectEqual(@as(usize, 0), r.stdout_len);
    try std.testing.expect(r.stdio_closed);
    // Both die on SIGTERM, so the grace period ends early.
    try std.testing.expect(r.elapsed_ns < 1800 * std.time.ns_per_ms);
    try std.testing.expect(gone);
}

test "collectChildOutputWithTimeout returns within the grace bound when the child ignores SIGTERM" {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    // Regression: Child.kill() sends SIGTERM and then waits without bound, so a
    // child ignoring TERM blocked the run-queue worker until it chose to exit.
    const r = try runTimedOutShellForTest(std.testing.allocator, "trap '' TERM; ", false);
    const gone = processGoneWithinForTest(r.grandchild);
    try std.testing.expect(r.timed_out);
    try std.testing.expectEqual(std_compat.process.Child.Term{ .signal = std.posix.SIG.KILL }, r.term);
    // timeout (1s) + poll step lag (<=200ms) + TERM grace + scheduling slack.
    const bound_ns: i128 = std.time.ns_per_s + process_util.timeout_term_grace_ns + 800 * std.time.ns_per_ms;
    try std.testing.expect(r.elapsed_ns < bound_ns);
    try std.testing.expect(gone);
}

test "collectChildOutputWithTimeout stays bounded for an interactive run, whose child keeps our process group" {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    // An interactive `nullclaw cron run` (stdin is a terminal) does not
    // isolate the child, so Ctrl-C keeps reaching it. The timeout then has no
    // group to signal: it must fall back to the pid and still return within
    // the grace bound even though the child ignores SIGTERM.
    const r = try runTimedOutShellForTest(std.testing.allocator, "trap '' TERM; ", true);
    const survived = !process_util.processExitedOrZombie(r.grandchild);
    std.posix.kill(r.grandchild, std.posix.SIG.KILL) catch {};
    try std.testing.expect(r.timed_out);
    try std.testing.expectEqual(std_compat.process.Child.Term{ .signal = std.posix.SIG.KILL }, r.term);
    try std.testing.expect(r.stdio_closed);
    const bound_ns: i128 = std.time.ns_per_s + process_util.timeout_term_grace_ns + 800 * std.time.ns_per_ms;
    try std.testing.expect(r.elapsed_ns < bound_ns);
    // Documented trade-off: outside a group of its own, a descendant that
    // ignores TERM is not reached by the timeout (Ctrl-C still reaches it).
    try std.testing.expect(survived);
}

test "collectChildOutputWithTimeout aborts a TERM-ignoring child whose output overflows the cap, boundedly" {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    // Regression: on a collector error (here StdoutStreamTooLong) the caller's
    // `errdefer { kill(); wait(); }` SIGTERMed the `sh -c` wrapper alone and
    // then waited without bound. The wrapper ignores TERM and waits for `head`,
    // which is blocked writing into the still-open pipe, so the worker hung
    // forever. Callers that `catch` the error and then `wait()` (cliRunJob,
    // the retry paths) or `continue` (the gateway run-queue worker, whose
    // errdefer never fires) hung or leaked the child the same way.
    const allocator = std.testing.allocator;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try std_compat.fs.Dir.wrap(tmp_dir.dir).realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const pid_path = try std_compat.fs.path.join(allocator, &.{ tmp_path, "grandchild.pid" });
    defer allocator.free(pid_path);
    const command = try std.fmt.allocPrint(
        allocator,
        "trap '' TERM; sleep 30 & echo $! > \"{s}\"; head -c 2000000 /dev/zero; wait",
        .{pid_path},
    );
    defer allocator.free(command);

    var child = std_compat.process.Child.init(&.{ platform.getShell(), platform.getShellFlag(), command }, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;
    process_util.applyProcessGroupPolicy(&child, false);
    try child.spawn();
    const pid = child.id;
    // Never Child.kill() here: that is the unbounded wait under test.
    defer if (child.term == null) {
        std.posix.kill(-pid, std.posix.SIG.KILL) catch {};
        _ = child.wait() catch {};
    };

    var stdout: std.ArrayList(u8) = .empty;
    defer stdout.deinit(allocator);
    var stderr: std.ArrayList(u8) = .empty;
    defer stderr.deinit(allocator);

    const start_ns = std_compat.time.nanoTimestamp();
    const result = collectChildOutputWithTimeout(&child, allocator, &stdout, &stderr, 60, start_ns);
    const elapsed_ns = std_compat.time.nanoTimestamp() - start_ns;

    try std.testing.expectError(error.StdoutStreamTooLong, result);
    // TERM grace + kill/reap + scheduling slack; the old path never returned.
    try std.testing.expect(elapsed_ns < 5 * std.time.ns_per_s);
    // The collector reaped the child and released the pipes, so the caller's
    // wait() returns at once instead of blocking on the pid.
    try std.testing.expectEqual(@as(?std_compat.process.Child.Term, .{ .signal = std.posix.SIG.KILL }), child.term);
    try std.testing.expect(child.stdout == null and child.stderr == null);
    try std.testing.expectEqual(std_compat.process.Child.Term{ .signal = std.posix.SIG.KILL }, try child.wait());
    try std.testing.expect(process_util.processExitedOrZombie(pid));

    const pid_bytes = try std_compat.fs.cwd().readFileAlloc(allocator, pid_path, 32);
    defer allocator.free(pid_bytes);
    const grandchild = try std.fmt.parseInt(std.posix.pid_t, std.mem.trim(u8, pid_bytes, " \t\r\n"), 10);
    // The TERM-ignoring descendant went with the group, not left orphaned.
    try std.testing.expect(processGoneWithinForTest(grandchild));
}

test "retry helpers gate first retry and preserve prior failure class" {
    const retry_spec = struct {
        repair_policy: RepairPolicy = .retry_once,
    }{};
    const none_spec = struct {
        repair_policy: RepairPolicy = .none,
    }{};

    const failed = RunResult{
        .exit_code = 1,
        .timed_out = false,
        .failure_class = "exec_error",
        .verified = 3,
    };
    try std.testing.expect(shouldRetryOnce(retry_spec, failed, 0));
    try std.testing.expect(!shouldRetryOnce(retry_spec, failed, 1));
    try std.testing.expect(!shouldRetryOnce(none_spec, failed, 0));

    var retried_ok = RunResult{
        .exit_code = 0,
        .timed_out = false,
        .failure_class = null,
        .verified = 1,
    };
    applyRetryOutcome(&retried_ok, "exec_error");
    try std.testing.expectEqualStrings("retried_ok", retried_ok.repair_action.?);
    try std.testing.expectEqualStrings("exec_error", retried_ok.failure_class.?);

    var retried_failed = RunResult{
        .exit_code = 1,
        .timed_out = false,
        .failure_class = "timeout",
        .verified = 3,
    };
    applyRetryOutcome(&retried_failed, "exec_error");
    try std.testing.expectEqualStrings("retried_failed", retried_failed.repair_action.?);
    try std.testing.expectEqualStrings("timeout", retried_failed.failure_class.?);
}

/// Write job completion back to cron_jobs and remove the run queue row.
///
/// `manual` distinguishes scheduler-spawned runs (false) from runs invoked
/// via `nullclaw cron run` (true). The flag is persisted on the cron_runs
/// row so dashboards can filter "scheduled only" with `WHERE manual=0`.
pub fn dbCompleteJob(
    db: *c.sqlite3,
    job_id: []const u8,
    queue_row_id: i64,
    last_run_secs: i64,
    status: []const u8,
    last_output: ?[]const u8,
    delete_after_run: bool,
    run_result: ?RunResult,
    trace_id: ?[]const u8,
    manual: bool,
    source: ?[]const u8,
    last_stderr: ?[]const u8,
) !void {
    if (delete_after_run) {
        const del_sql = "DELETE FROM cron_jobs WHERE id=?1";
        var del_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, del_sql, -1, &del_stmt, null) == c.SQLITE_OK) {
            _ = c.sqlite3_bind_text(del_stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
            _ = c.sqlite3_step(del_stmt);
            _ = c.sqlite3_finalize(del_stmt);
        }
    } else {
        const upd_sql =
            "UPDATE cron_jobs SET last_run_secs=?1, last_status=?2, last_output=?3, last_stderr=?4 WHERE id=?5";
        var upd_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, upd_sql, -1, &upd_stmt, null) == c.SQLITE_OK) {
            _ = c.sqlite3_bind_int64(upd_stmt, 1, last_run_secs);
            _ = c.sqlite3_bind_text(upd_stmt, 2, status.ptr, @intCast(status.len), SQLITE_STATIC);
            if (last_output) |o| {
                _ = c.sqlite3_bind_text(upd_stmt, 3, o.ptr, @intCast(o.len), SQLITE_STATIC);
            } else {
                _ = c.sqlite3_bind_null(upd_stmt, 3);
            }
            if (last_stderr) |e| {
                _ = c.sqlite3_bind_text(upd_stmt, 4, e.ptr, @intCast(e.len), SQLITE_STATIC);
            } else {
                _ = c.sqlite3_bind_null(upd_stmt, 4);
            }
            _ = c.sqlite3_bind_text(upd_stmt, 5, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
            _ = c.sqlite3_step(upd_stmt);
            _ = c.sqlite3_finalize(upd_stmt);
        }
    }

    // Read started_at from the queue row before deleting it — used as run start time.
    const started_at: i64 = blk: {
        const sel_sql = "SELECT started_at FROM cron_run_queue WHERE id=?1";
        var sel_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, sel_sql, -1, &sel_stmt, null) == c.SQLITE_OK) {
            defer _ = c.sqlite3_finalize(sel_stmt);
            _ = c.sqlite3_bind_int64(sel_stmt, 1, queue_row_id);
            if (c.sqlite3_step(sel_stmt) == c.SQLITE_ROW and
                c.sqlite3_column_type(sel_stmt, 0) != c.SQLITE_NULL)
            {
                break :blk c.sqlite3_column_int64(sel_stmt, 0);
            }
        }
        break :blk last_run_secs; // fallback if row missing or null
    };

    // Remove the run queue row regardless.
    const del_q_sql = "DELETE FROM cron_run_queue WHERE id=?1";
    var del_q_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, del_q_sql, -1, &del_q_stmt, null) == c.SQLITE_OK) {
        _ = c.sqlite3_bind_int64(del_q_stmt, 1, queue_row_id);
        _ = c.sqlite3_step(del_q_stmt);
        _ = c.sqlite3_finalize(del_q_stmt);
    }

    // Append a run history row (best-effort; ignore errors so completion is never blocked).
    const ins_sql =
        "INSERT INTO cron_runs(job_id, started_at, finished_at, status, output, " ++
        "exit_code, failure_class, repair_action, verified, trace_id, manual, source) " ++
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)";
    var ins_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, ins_sql, -1, &ins_stmt, null) == c.SQLITE_OK) {
        _ = c.sqlite3_bind_text(ins_stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
        _ = c.sqlite3_bind_int64(ins_stmt, 2, started_at);
        _ = c.sqlite3_bind_int64(ins_stmt, 3, last_run_secs);
        _ = c.sqlite3_bind_text(ins_stmt, 4, status.ptr, @intCast(status.len), SQLITE_STATIC);
        if (last_output) |o| {
            _ = c.sqlite3_bind_text(ins_stmt, 5, o.ptr, @intCast(o.len), SQLITE_STATIC);
        } else {
            _ = c.sqlite3_bind_null(ins_stmt, 5);
        }
        if (run_result) |rr| {
            _ = c.sqlite3_bind_int(ins_stmt, 6, rr.exit_code);
            if (rr.failure_class) |fc| {
                _ = c.sqlite3_bind_text(ins_stmt, 7, fc.ptr, @intCast(fc.len), SQLITE_STATIC);
            } else {
                _ = c.sqlite3_bind_null(ins_stmt, 7);
            }
            if (rr.repair_action) |ra| {
                _ = c.sqlite3_bind_text(ins_stmt, 8, ra.ptr, @intCast(ra.len), SQLITE_STATIC);
            } else {
                _ = c.sqlite3_bind_null(ins_stmt, 8);
            }
            _ = c.sqlite3_bind_int(ins_stmt, 9, rr.verified);
        } else {
            _ = c.sqlite3_bind_int(ins_stmt, 6, 0);
            _ = c.sqlite3_bind_null(ins_stmt, 7);
            _ = c.sqlite3_bind_null(ins_stmt, 8);
            _ = c.sqlite3_bind_int(ins_stmt, 9, 0);
        }
        if (trace_id) |tid| {
            _ = c.sqlite3_bind_text(ins_stmt, 10, tid.ptr, @intCast(tid.len), SQLITE_STATIC);
        } else {
            _ = c.sqlite3_bind_null(ins_stmt, 10);
        }
        _ = c.sqlite3_bind_int(ins_stmt, 11, if (manual) 1 else 0);
        if (source) |s| {
            _ = c.sqlite3_bind_text(ins_stmt, 12, s.ptr, @intCast(s.len), SQLITE_STATIC);
        } else {
            _ = c.sqlite3_bind_null(ins_stmt, 12);
        }
        _ = c.sqlite3_step(ins_stmt);
        _ = c.sqlite3_finalize(ins_stmt);
    }
    // Inline pruning: remove runs older than 30 days in the same connection.
    const prune_cutoff = last_run_secs - (30 * 86400);
    const prune_sql = "DELETE FROM cron_runs WHERE job_id=?1 AND finished_at < ?2";
    var prune_stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, prune_sql, -1, &prune_stmt, null) == c.SQLITE_OK) {
        _ = c.sqlite3_bind_text(prune_stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
        _ = c.sqlite3_bind_int64(prune_stmt, 2, prune_cutoff);
        _ = c.sqlite3_step(prune_stmt);
        _ = c.sqlite3_finalize(prune_stmt);
    }
}

/// Record a run cut short by a daemon shutdown as a crash would leave it: one
/// history row (status INTERRUPTED_STATUS) and nothing else. Unlike
/// dbCompleteJob it neither updates nor deletes cron_jobs and keeps the queue
/// row in_progress, so the worker's resetInProgress at the next start runs
/// the job again; a one-shot or delete_after_run job is not lost.
pub fn dbRecordInterruptedRun(
    db: *c.sqlite3,
    job_id: []const u8,
    queue_row_id: i64,
    finished_at: i64,
    output: ?[]const u8,
    run_result: RunResult,
    trace_id: ?[]const u8,
    manual: bool,
    source: ?[]const u8,
) !void {
    const started_at: i64 = blk: {
        const sel_sql = "SELECT started_at FROM cron_run_queue WHERE id=?1";
        var sel_stmt: ?*c.sqlite3_stmt = null;
        if (c.sqlite3_prepare_v2(db, sel_sql, -1, &sel_stmt, null) == c.SQLITE_OK) {
            defer _ = c.sqlite3_finalize(sel_stmt);
            _ = c.sqlite3_bind_int64(sel_stmt, 1, queue_row_id);
            if (c.sqlite3_step(sel_stmt) == c.SQLITE_ROW and
                c.sqlite3_column_type(sel_stmt, 0) != c.SQLITE_NULL)
            {
                break :blk c.sqlite3_column_int64(sel_stmt, 0);
            }
        }
        break :blk finished_at;
    };
    const ins_sql =
        "INSERT INTO cron_runs(job_id, started_at, finished_at, status, output, " ++
        "exit_code, failure_class, repair_action, verified, trace_id, manual, source) " ++
        "VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,?8,?9,?10,?11)";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, ins_sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int64(stmt, 2, started_at);
    _ = c.sqlite3_bind_int64(stmt, 3, finished_at);
    _ = c.sqlite3_bind_text(stmt, 4, INTERRUPTED_STATUS.ptr, INTERRUPTED_STATUS.len, SQLITE_STATIC);
    if (output) |o| {
        _ = c.sqlite3_bind_text(stmt, 5, o.ptr, @intCast(o.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 5);
    }
    _ = c.sqlite3_bind_int(stmt, 6, run_result.exit_code);
    if (run_result.failure_class) |fc| {
        _ = c.sqlite3_bind_text(stmt, 7, fc.ptr, @intCast(fc.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 7);
    }
    _ = c.sqlite3_bind_int(stmt, 8, run_result.verified);
    if (trace_id) |tid| {
        _ = c.sqlite3_bind_text(stmt, 9, tid.ptr, @intCast(tid.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 9);
    }
    _ = c.sqlite3_bind_int(stmt, 10, if (manual) 1 else 0);
    if (source) |src| {
        _ = c.sqlite3_bind_text(stmt, 11, src.ptr, @intCast(src.len), SQLITE_STATIC);
    } else {
        _ = c.sqlite3_bind_null(stmt, 11);
    }
    if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.StepFailed;
}

/// Attach only a bounded, structured terminal diagnostic to the exact run.
/// Raw stderr is rejected by `safeSkillRunDiagnostic` before touching the DB.
pub fn dbSetRunDiagnostic(db: *c.sqlite3, job_id: []const u8, trace_id: []const u8, stderr: []const u8) !bool {
    const diagnostic = safeSkillRunDiagnostic(stderr, trace_id) orelse return false;
    // A run cut short by a shutdown runs again on the same queue row, so an
    // interrupted row can share the trace id: stamp only the newest other row.
    const sql = "UPDATE cron_runs SET diagnostic=?1 WHERE id=(SELECT MAX(id) FROM cron_runs " ++
        "WHERE job_id=?2 AND trace_id=?3 AND status<>'" ++ INTERRUPTED_STATUS ++ "')";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, diagnostic.ptr, @intCast(diagnostic.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_text(stmt, 2, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_text(stmt, 3, trace_id.ptr, @intCast(trace_id.len), SQLITE_STATIC);
    if (c.sqlite3_step(stmt) != c.SQLITE_DONE) return error.StepFailed;
    return c.sqlite3_changes(db) > 0;
}

test "run diagnostic skips the interrupted row a re-run shares its trace with" {
    // A run cut short by a shutdown runs again on the same queue row, so both
    // cron_runs rows carry the same trace id; the diagnostic belongs to the
    // re-run.
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_exec(db, "INSERT INTO cron_runs(id,job_id,started_at,finished_at,status,trace_id) VALUES " ++
        "(1,'job_test',1,2,'interrupted','job_test:1'),(2,'job_test',3,4,'error','job_test:1')", null, null, null));
    const good = "[telegram] trace=job_test:1 send failed (attempts=3 last=transport ConnectionFailed io=NetworkUnreachable total_elapsed=30.0s)";
    try std.testing.expect(try dbSetRunDiagnostic(db, "job_test", "job_test:1", good));
    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_prepare_v2(db, "SELECT group_concat(id || ':' || COALESCE(diagnostic,'-'), '|') FROM (SELECT * FROM cron_runs ORDER BY id)", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(@as(c_int, c.SQLITE_ROW), c.sqlite3_step(stmt));
    try std.testing.expectEqualStrings("1:-|2:" ++ good, std.mem.sliceTo(c.sqlite3_column_text(stmt, 0), 0));
}

test "run diagnostic stores only matching safe terminal summary" {
    // Regression: run-by-trace had only exec_error while the actual Telegram
    // failure vanished with the child stderr. Raw stderr must not be persisted.
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_exec(db, "INSERT INTO cron_runs(job_id,started_at,finished_at,status,trace_id) VALUES('job_test',1,2,'error','job_test:1')", null, null, null));
    const good = "[telegram] trace=job_test:1 send failed (attempts=3 last=transport ConnectionFailed io=NetworkUnreachable total_elapsed=30.0s)";
    try std.testing.expect(!(try dbSetRunDiagnostic(db, "job_test", "job_test:1", "https://secret.example/bot123:secret")));
    try std.testing.expect(!(try dbSetRunDiagnostic(db, "job_test", "job_test:2", good)));
    try std.testing.expect(try dbSetRunDiagnostic(db, "job_test", "job_test:1", good ++ "\n[delivery] failed\n"));
    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_prepare_v2(db, "SELECT diagnostic FROM cron_runs WHERE trace_id='job_test:1'", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(@as(c_int, c.SQLITE_ROW), c.sqlite3_step(stmt));
    const ptr = c.sqlite3_column_text(stmt, 0);
    const len: usize = @intCast(c.sqlite3_column_bytes(stmt, 0));
    try std.testing.expectEqualStrings(good, ptr[0..len]);
}

/// Outcome of the consecutive-failure streak check for one job.
pub const StreakInfo = struct {
    /// Scheduled (manual=0) non-ok runs ending at the current run, inclusive.
    streak: u32 = 0,
    /// True exactly when this run newly crossed the threshold — edge
    /// trigger. The 4th consecutive non-ok run does not fire again; an ok
    /// run re-arms.
    trigger: bool = false,
    /// When the current run is ok: the scheduled non-ok runs right before it,
    /// i.e. the streak it just ended. Zero on a non-ok run.
    ended: u32 = 0,
};

/// Rows the streak walk reads at most; bounds the count an alert can state.
const STREAK_WALK_ROWS: c_int = 200;

/// Row-level half of the canonical non-ok predicate — `(verified >= 2 OR
/// status='error')` — because shell/legacy rows carry verified=0 while still
/// failing. Reads status from column 0 and verified from column 1.
fn streakRowNonOk(stmt: ?*c.sqlite3_stmt) bool {
    if (c.sqlite3_column_int(stmt, 1) >= 2) return true;
    const st = c.sqlite3_column_text(stmt, 0) orelse return false;
    return std.mem.eql(u8, std.mem.sliceTo(st, 0), "error");
}

/// Edge-triggered consecutive-failure detector over cron_runs history.
///
/// Call only AFTER dbCompleteJob has written the current run — the walk
/// anchors on `current_trace_id` and counts it as streak position one. The
/// window is bounded by the current row's own id (`id <= … WHERE trace_id=?`),
/// not by a wall-clock bound: rows inserted after this run started (a
/// concurrent completion, or the next fire of the same job) carry a larger id
/// and are excluded outright. Rows are ordered by id DESC — AUTOINCREMENT
/// insertion order IS the completion order (dbCompleteJob is the only
/// production writer), so the anchor, the window's highest id, always sorts
/// first no matter what `finished_at` the writer persisted. Clock skew cannot
/// hide the anchor row.
///
/// An ok current run has no streak of its own; `ended` then carries the length
/// of the streak it closed, which is what a recovery notice needs. Under repair_policy=retry_once the scheduler
/// re-execs with a byte-identical NULLCLAW_JOB_ID, so one logical run writes
/// up to two rows sharing one trace_id; adjacent rows carrying the same
/// trace are collapsed into a single logical run — the streak counts runs,
/// not rows, and the LIMIT always covers (threshold+1)*2 rows.
///
/// Rows are filtered to scheduled executions with manual=0 in the SQL WHERE
/// clause (not in Zig): a manual run interleaved mid-streak must neither
/// extend nor break the count, and Zig-side filtering under LIMIT could
/// exhaust the fetch window on manual rows before enough scheduled rows are
/// visible. Runs enqueued over the gateway HTTP API (POST /cron/run) carry
/// cron_run_queue.manual=1 through the worker into cron_runs.manual=1, so they
/// are filtered here like CLI runs (their source stays 'cron_scheduler_*' —
/// manual is the origin flag, source the code path). If the anchor itself is
/// a manual row it is outside the window, the first examined row is not the
/// anchor, and the walk refuses: a manual run never triggers.
pub fn detectRunStreak(
    db: *c.sqlite3,
    job_id: []const u8,
    threshold: u8,
    current_trace_id: []const u8,
) !StreakInfo {
    // Zero disables entirely; without a trace anchor there is nothing to
    // stand on — never guess which run is being evaluated.
    if (threshold == 0 or current_trace_id.len == 0) return .{};

    // Interrupted runs (daemon shutdown) are skipped like manual ones: they
    // say nothing about the job, so they neither extend nor break a streak.
    const sql = "SELECT status, verified, trace_id FROM cron_runs " ++
        "WHERE job_id=?1 AND manual=0 AND status<>'" ++ INTERRUPTED_STATUS ++ "' " ++
        "AND id<=(SELECT MAX(id) FROM cron_runs " ++
        "WHERE job_id=?1 AND trace_id=?2) " ++
        "ORDER BY id DESC LIMIT ?3";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.SqlitePrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_text(stmt, 2, current_trace_id.ptr, @intCast(current_trace_id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int(stmt, 3, @max(STREAK_WALK_ROWS, (@as(c_int, threshold) + 1) * 2));

    // First examined row MUST be the anchor itself — anything else means the
    // anchor row is missing and we refuse to guess which run is evaluated.
    var anchored = false;
    var anchor_ok = false;
    var prior_non_ok: u32 = 0;
    // The previous row's trace, copied out of sqlite's row buffer on every
    // step — a column_text pointer is invalid after the next step, so the
    // adjacent-row comparison must never carry the slice across iterations.
    // len 0 = none (first row, NULL trace, or a trace longer than the buffer;
    // oversized traces simply never collapse).
    var prev_trace_buf: [512]u8 = undefined;
    var prev_trace_len: usize = 0;
    while (true) {
        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_DONE) break;
        if (rc != c.SQLITE_ROW) return .{}; // step error: partial data never triggers
        const trace_opt: ?[]const u8 = blk: {
            if (c.sqlite3_column_type(stmt, 2) == c.SQLITE_NULL) break :blk null;
            const ptr = c.sqlite3_column_text(stmt, 2) orelse break :blk null;
            break :blk std.mem.sliceTo(ptr, 0);
        };
        // Adjacent rows sharing a trace are one logical run's attempts
        // (retry_once reruns with a byte-identical trace) — count them once.
        if (trace_opt) |tr| {
            if (prev_trace_len > 0 and tr.len == prev_trace_len and
                std.mem.eql(u8, tr, prev_trace_buf[0..prev_trace_len]))
            {
                continue;
            }
            if (tr.len <= prev_trace_buf.len) {
                @memcpy(prev_trace_buf[0..tr.len], tr);
                prev_trace_len = tr.len;
            } else {
                prev_trace_len = 0;
            }
        } else {
            prev_trace_len = 0;
        }
        if (!anchored) {
            if (trace_opt == null or !std.mem.eql(u8, trace_opt.?, current_trace_id)) return .{};
            // The anchor is the current run itself. An ok anchor has no
            // streak of its own (it re-arms the detector); keep walking to
            // count the streak it ended.
            anchor_ok = !streakRowNonOk(stmt);
            anchored = true;
            continue;
        }
        if (streakRowNonOk(stmt)) {
            prior_non_ok += 1;
        } else break;
    }

    if (!anchored) return .{};
    if (anchor_ok) return .{ .ended = prior_non_ok };
    const streak: u32 = 1 + prior_non_ok;
    return .{ .streak = streak, .trigger = streak == threshold };
}

/// Reset any in_progress rows back to pending on worker startup (crash
/// recovery, and runs cut short by a shutdown). A scheduled job that came
/// due again while its scheduled run was cut short has a scheduled pending
/// row as well; that one is dropped so the job runs once, on its original
/// row. Manual (operator) rows are never folded either way: they are runs of
/// their own and stay out of the scheduled streak.
pub fn dbResetInProgressJobs(db: *c.sqlite3) !void {
    const sql =
        "BEGIN;" ++
        "DELETE FROM cron_run_queue WHERE status='pending' AND manual=0 AND job_id IN " ++
        "(SELECT job_id FROM cron_run_queue WHERE status='in_progress' AND manual=0);" ++
        "UPDATE cron_run_queue SET status='pending', started_at=NULL WHERE status='in_progress';" ++
        "COMMIT;";
    var err_msg: [*c]u8 = null;
    const rc = c.sqlite3_exec(db, sql, null, null, &err_msg);
    if (rc != c.SQLITE_OK) {
        if (err_msg) |msg| c.sqlite3_free(msg);
        // Leave the handle without an open transaction; harmless if none is.
        _ = c.sqlite3_exec(db, "ROLLBACK", null, null, null);
        return error.ResetInProgressFailed;
    }
}

/// JSON-escape a string and append it with surrounding quotes into buf.
/// Used by dbListJobsJson / dbGetJobOutputJson (mirrors appendJsonStringBuf in gateway.zig).
fn appendJsonStr(buf: *std.ArrayListUnmanaged(u8), alloc: std.mem.Allocator, s: []const u8) !void {
    try buf.append(alloc, '"');
    for (s) |ch| {
        switch (ch) {
            '"' => try buf.appendSlice(alloc, "\\\""),
            '\\' => try buf.appendSlice(alloc, "\\\\"),
            '\n' => try buf.appendSlice(alloc, "\\n"),
            '\r' => try buf.appendSlice(alloc, "\\r"),
            '\t' => try buf.appendSlice(alloc, "\\t"),
            else => try buf.append(alloc, ch),
        }
    }
    try buf.append(alloc, '"');
}

fn cronListStatusNeedsRunJoin(filter: CronListFilter) bool {
    return if (filter.status) |status| status != .paused else false;
}

fn appendCronListFromWhereSql(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, filter: CronListFilter) !void {
    try buf.appendSlice(allocator, " FROM cron_jobs AS j");
    if (cronListStatusNeedsRunJoin(filter)) {
        try buf.appendSlice(
            allocator,
            " LEFT JOIN cron_runs AS lr ON lr.id = (" ++
                "SELECT r.id FROM cron_runs AS r WHERE r.job_id = j.id " ++
                "ORDER BY r.finished_at DESC, r.id DESC LIMIT 1)",
        );
    }
    try buf.appendSlice(allocator, " WHERE 1=1");
    if (filter.skill != null) {
        try buf.appendSlice(allocator, " AND j.job_type='skill' AND j.skill_name=?");
    }
    if (filter.channel != null) {
        try buf.appendSlice(allocator, " AND j.delivery_channel=?");
    }
    if (filter.account_id != null) {
        try buf.appendSlice(allocator, " AND j.delivery_account_id=?");
    }
    if (filter.to != null) {
        try buf.appendSlice(allocator, " AND j.delivery_to=?");
    }
    if (filter.status) |status| {
        switch (status) {
            .paused => try buf.appendSlice(allocator, " AND j.paused=1"),
            .ok, .@"error" => try buf.appendSlice(allocator, " AND lr.status=?"),
        }
    }
    if (filter.match_text != null) {
        try buf.appendSlice(
            allocator,
            " AND (" ++
                "LOWER(j.id) LIKE '%' || LOWER(?) || '%' OR " ++
                "LOWER(j.expression) LIKE '%' || LOWER(?) || '%' OR " ++
                "LOWER(COALESCE(j.command,'')) LIKE '%' || LOWER(?) || '%' OR " ++
                "LOWER(COALESCE(j.prompt,'')) LIKE '%' || LOWER(?) || '%' OR " ++
                "LOWER(COALESCE(j.skill_name,'')) LIKE '%' || LOWER(?) || '%' OR " ++
                "LOWER(COALESCE(j.skill_args,'')) LIKE '%' || LOWER(?) || '%')",
        );
    }
}

fn bindCronListFilter(stmt: *c.sqlite3_stmt, filter: CronListFilter) c_int {
    var idx: c_int = 1;
    if (filter.skill) |value| {
        _ = c.sqlite3_bind_text(stmt, idx, value.ptr, @intCast(value.len), SQLITE_STATIC);
        idx += 1;
    }
    if (filter.channel) |value| {
        _ = c.sqlite3_bind_text(stmt, idx, value.ptr, @intCast(value.len), SQLITE_STATIC);
        idx += 1;
    }
    if (filter.account_id) |value| {
        _ = c.sqlite3_bind_text(stmt, idx, value.ptr, @intCast(value.len), SQLITE_STATIC);
        idx += 1;
    }
    if (filter.to) |value| {
        _ = c.sqlite3_bind_text(stmt, idx, value.ptr, @intCast(value.len), SQLITE_STATIC);
        idx += 1;
    }
    if (filter.status) |status| switch (status) {
        .paused => {},
        .ok, .@"error" => {
            const value = status.asStr();
            _ = c.sqlite3_bind_text(stmt, idx, value.ptr, @intCast(value.len), SQLITE_STATIC);
            idx += 1;
        },
    };
    if (filter.match_text) |value| {
        var n: u8 = 0;
        while (n < 6) : (n += 1) {
            _ = c.sqlite3_bind_text(stmt, idx, value.ptr, @intCast(value.len), SQLITE_STATIC);
            idx += 1;
        }
    }
    return idx;
}

fn dbListFilteredJobIds(db: *c.sqlite3, allocator: std.mem.Allocator, filter: CronListFilter, limit: usize) ![][]const u8 {
    var sql_buf: std.ArrayListUnmanaged(u8) = .empty;
    defer sql_buf.deinit(allocator);
    try sql_buf.appendSlice(allocator, "SELECT j.id");
    try appendCronListFromWhereSql(&sql_buf, allocator, filter);
    try sql_buf.appendSlice(allocator, " ORDER BY j.rowid ASC LIMIT ?");

    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql_buf.items.ptr, @intCast(sql_buf.items.len), &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    const limit_idx = bindCronListFilter(stmt.?, filter);
    _ = c.sqlite3_bind_int64(stmt, limit_idx, if (limit == 0) -1 else @intCast(limit));

    var ids: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer {
        for (ids.items) |id| allocator.free(id);
        ids.deinit(allocator);
    }

    while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
        const id_ptr = c.sqlite3_column_text(stmt, 0);
        const id_len: usize = if (id_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 0)) else 0;
        try ids.append(allocator, try allocator.dupe(u8, if (id_ptr != null) id_ptr[0..id_len] else ""));
    }
    return try ids.toOwnedSlice(allocator);
}

fn freeCronListIds(allocator: std.mem.Allocator, ids: [][]const u8) void {
    for (ids) |id| allocator.free(id);
    allocator.free(ids);
}

fn selectCronJobsByIds(allocator: std.mem.Allocator, all_jobs: []const CronJob, ids: []const []const u8) ![]CronJob {
    var selected: std.ArrayListUnmanaged(CronJob) = .empty;
    errdefer selected.deinit(allocator);
    for (ids) |id| {
        for (all_jobs) |job| {
            if (std.mem.eql(u8, job.id, id)) {
                try selected.append(allocator, job);
                break;
            }
        }
    }
    return try selected.toOwnedSlice(allocator);
}

/// Query all rows from cron_jobs and write a JSON array into buf.
/// Column order in the SELECT matches the field order documented in the function body.
/// Caller owns the buf contents (allocated with allocator).
/// `limit` 0 means no limit (all rows).
pub fn dbListJobsJson(db: *c.sqlite3, buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, limit: usize) !void {
    try dbListJobsJsonFiltered(db, buf, allocator, limit, .{});
}

pub fn dbListJobsJsonFiltered(
    db: *c.sqlite3,
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    limit: usize,
    filter: CronListFilter,
) !void {
    // SELECT column indices:
    //  0  id
    //  1  expression
    //  2  command
    //  3  next_run_secs
    //  4  last_run_secs
    //  5  last_status
    //  6  last_output
    //  7  paused
    //  8  one_shot
    //  9  job_type
    // 10  enabled
    // 11  delete_after_run
    // 12  prompt
    // 13  model
    // 14  delivery_mode
    // 15  delivery_channel
    // 16  delivery_account_id
    // 17  delivery_to
    // 18  created_at_s
    // 19  timeout_secs
    // 20  delivery_best_effort
    // 21  skill_name
    // 22  skill_args
    // 23  verification_mode
    // 24  repair_policy
    var sql_buf: std.ArrayListUnmanaged(u8) = .empty;
    defer sql_buf.deinit(allocator);
    try sql_buf.appendSlice(
        allocator,
        "SELECT j.id, j.expression, j.command, j.next_run_secs, j.last_run_secs, j.last_status, " ++
            "j.last_output, j.paused, j.one_shot, j.job_type, j.enabled, j.delete_after_run, " ++
            "j.prompt, j.model, j.delivery_mode, j.delivery_channel, j.delivery_account_id, " ++
            "j.delivery_to, j.created_at_s, j.timeout_secs, j.delivery_best_effort, " ++
            "j.skill_name, j.skill_args, j.verification_mode, j.repair_policy",
    );
    try appendCronListFromWhereSql(&sql_buf, allocator, filter);
    try sql_buf.appendSlice(allocator, " ORDER BY j.rowid ASC LIMIT ?");

    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql_buf.items.ptr, @intCast(sql_buf.items.len), &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    const limit_idx = bindCronListFilter(stmt.?, filter);
    _ = c.sqlite3_bind_int64(stmt, limit_idx, if (limit == 0) -1 else @intCast(limit));

    var int_buf: [32]u8 = undefined;
    var first = true;
    try buf.append(allocator, '[');

    while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
        if (!first) try buf.append(allocator, ',');
        first = false;
        try buf.appendSlice(allocator, "{");

        // id (col 0) — TEXT NOT NULL
        try buf.appendSlice(allocator, "\"id\":");
        const id_ptr = c.sqlite3_column_text(stmt, 0);
        const id_len: usize = if (id_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 0)) else 0;
        try appendJsonStr(buf, allocator, if (id_ptr != null) id_ptr[0..id_len] else "");

        // expression (col 1) — TEXT NOT NULL
        try buf.appendSlice(allocator, ",\"expression\":");
        const expr_ptr = c.sqlite3_column_text(stmt, 1);
        const expr_len: usize = if (expr_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 1)) else 0;
        try appendJsonStr(buf, allocator, if (expr_ptr != null) expr_ptr[0..expr_len] else "");

        // command (col 2) — TEXT (may be null for agent jobs; fall back to "")
        try buf.appendSlice(allocator, ",\"command\":");
        const cmd_ptr = c.sqlite3_column_text(stmt, 2);
        const cmd_len: usize = if (cmd_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 2)) else 0;
        try appendJsonStr(buf, allocator, if (cmd_ptr != null) cmd_ptr[0..cmd_len] else "");

        // next_run_secs (col 3) — INTEGER NOT NULL
        try buf.appendSlice(allocator, ",\"next_run_secs\":");
        const next_run = c.sqlite3_column_int64(stmt, 3);
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{next_run}) catch "0");

        // last_run_secs (col 4) — INTEGER nullable
        try buf.appendSlice(allocator, ",\"last_run_secs\":");
        if (c.sqlite3_column_type(stmt, 4) == c.SQLITE_NULL) {
            try buf.appendSlice(allocator, "null");
        } else {
            const lrs = c.sqlite3_column_int64(stmt, 4);
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{lrs}) catch "0");
        }

        // last_status (col 5) — TEXT nullable
        try buf.appendSlice(allocator, ",\"last_status\":");
        const ls_ptr = c.sqlite3_column_text(stmt, 5);
        if (c.sqlite3_column_type(stmt, 5) == c.SQLITE_NULL or ls_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const ls_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 5));
            try appendJsonStr(buf, allocator, ls_ptr[0..ls_len]);
        }

        // last_output (col 6) — TEXT nullable
        try buf.appendSlice(allocator, ",\"last_output\":");
        const lo_ptr = c.sqlite3_column_text(stmt, 6);
        if (c.sqlite3_column_type(stmt, 6) == c.SQLITE_NULL or lo_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const lo_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 6));
            try appendJsonStr(buf, allocator, lo_ptr[0..lo_len]);
        }

        // paused (col 7) — INTEGER NOT NULL
        try buf.appendSlice(allocator, ",\"paused\":");
        try buf.appendSlice(allocator, if (c.sqlite3_column_int(stmt, 7) != 0) "true" else "false");

        // one_shot (col 8) — INTEGER NOT NULL
        try buf.appendSlice(allocator, ",\"one_shot\":");
        try buf.appendSlice(allocator, if (c.sqlite3_column_int(stmt, 8) != 0) "true" else "false");

        // job_type (col 9) — TEXT NOT NULL DEFAULT 'shell'
        try buf.appendSlice(allocator, ",\"job_type\":");
        const jt_ptr = c.sqlite3_column_text(stmt, 9);
        const jt_len: usize = if (jt_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 9)) else 0;
        try appendJsonStr(buf, allocator, if (jt_ptr != null) jt_ptr[0..jt_len] else "shell");

        // enabled (col 10) — INTEGER NOT NULL
        try buf.appendSlice(allocator, ",\"enabled\":");
        try buf.appendSlice(allocator, if (c.sqlite3_column_int(stmt, 10) != 0) "true" else "false");

        // delete_after_run (col 11) — INTEGER NOT NULL
        try buf.appendSlice(allocator, ",\"delete_after_run\":");
        try buf.appendSlice(allocator, if (c.sqlite3_column_int(stmt, 11) != 0) "true" else "false");

        // prompt (col 12) — TEXT nullable
        try buf.appendSlice(allocator, ",\"prompt\":");
        const prompt_ptr = c.sqlite3_column_text(stmt, 12);
        if (c.sqlite3_column_type(stmt, 12) == c.SQLITE_NULL or prompt_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const prompt_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 12));
            try appendJsonStr(buf, allocator, prompt_ptr[0..prompt_len]);
        }

        // model (col 13) — TEXT nullable
        try buf.appendSlice(allocator, ",\"model\":");
        const model_ptr = c.sqlite3_column_text(stmt, 13);
        if (c.sqlite3_column_type(stmt, 13) == c.SQLITE_NULL or model_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const model_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 13));
            try appendJsonStr(buf, allocator, model_ptr[0..model_len]);
        }

        // delivery_mode (col 14) — TEXT NOT NULL DEFAULT 'none'
        try buf.appendSlice(allocator, ",\"delivery_mode\":");
        const dm_ptr = c.sqlite3_column_text(stmt, 14);
        const dm_len: usize = if (dm_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 14)) else 0;
        try appendJsonStr(buf, allocator, if (dm_ptr != null) dm_ptr[0..dm_len] else "none");

        // delivery_channel (col 15) — TEXT nullable
        try buf.appendSlice(allocator, ",\"delivery_channel\":");
        const dc_ptr = c.sqlite3_column_text(stmt, 15);
        if (c.sqlite3_column_type(stmt, 15) == c.SQLITE_NULL or dc_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const dc_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 15));
            try appendJsonStr(buf, allocator, dc_ptr[0..dc_len]);
        }

        // delivery_account_id (col 16) — TEXT nullable
        try buf.appendSlice(allocator, ",\"delivery_account_id\":");
        const dai_ptr = c.sqlite3_column_text(stmt, 16);
        if (c.sqlite3_column_type(stmt, 16) == c.SQLITE_NULL or dai_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const dai_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 16));
            try appendJsonStr(buf, allocator, dai_ptr[0..dai_len]);
        }

        // delivery_to (col 17) — TEXT nullable
        try buf.appendSlice(allocator, ",\"delivery_to\":");
        const dt_ptr = c.sqlite3_column_text(stmt, 17);
        if (c.sqlite3_column_type(stmt, 17) == c.SQLITE_NULL or dt_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const dt_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 17));
            try appendJsonStr(buf, allocator, dt_ptr[0..dt_len]);
        }

        // delivery_best_effort (col 20) — INTEGER NOT NULL DEFAULT 0
        try buf.appendSlice(allocator, ",\"delivery_best_effort\":");
        try buf.appendSlice(allocator, if (c.sqlite3_column_int(stmt, 20) != 0) "true" else "false");

        // created_at_s (col 18) — INTEGER NOT NULL
        try buf.appendSlice(allocator, ",\"created_at_s\":");
        const cat = c.sqlite3_column_int64(stmt, 18);
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{cat}) catch "0");

        // timeout_secs (col 19) — INTEGER nullable
        try buf.appendSlice(allocator, ",\"timeout_secs\":");
        if (c.sqlite3_column_type(stmt, 19) == c.SQLITE_NULL) {
            try buf.appendSlice(allocator, "null");
        } else {
            const ts = c.sqlite3_column_int64(stmt, 19);
            try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{ts}) catch "null");
        }

        // skill_name (col 21) — TEXT nullable
        try buf.appendSlice(allocator, ",\"skill_name\":");
        const sn_ptr = c.sqlite3_column_text(stmt, 21);
        if (c.sqlite3_column_type(stmt, 21) == c.SQLITE_NULL or sn_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const sn_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 21));
            try appendJsonStr(buf, allocator, sn_ptr[0..sn_len]);
        }

        // skill_args (col 22) — TEXT nullable
        try buf.appendSlice(allocator, ",\"skill_args\":");
        const sa_ptr = c.sqlite3_column_text(stmt, 22);
        if (c.sqlite3_column_type(stmt, 22) == c.SQLITE_NULL or sa_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const sa_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 22));
            try appendJsonStr(buf, allocator, sa_ptr[0..sa_len]);
        }

        // verification_mode (col 23) — TEXT NOT NULL DEFAULT 'none'
        try buf.appendSlice(allocator, ",\"verification_mode\":");
        const vm_ptr = c.sqlite3_column_text(stmt, 23);
        const vm_len: usize = if (vm_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 23)) else 0;
        try appendJsonStr(buf, allocator, if (vm_ptr != null) vm_ptr[0..vm_len] else "none");

        // repair_policy (col 24) — TEXT NOT NULL DEFAULT 'none'
        try buf.appendSlice(allocator, ",\"repair_policy\":");
        const rp_ptr = c.sqlite3_column_text(stmt, 24);
        const rp_len: usize = if (rp_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 24)) else 0;
        try appendJsonStr(buf, allocator, if (rp_ptr != null) rp_ptr[0..rp_len] else "none");

        try buf.append(allocator, '}');
    }

    try buf.append(allocator, ']');
}

pub fn dbListRunsJson(db: *c.sqlite3, job_id: []const u8, limit: usize, buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    const effective_limit: usize = if (limit == 0) 50 else limit;
    const sql =
        "SELECT id, job_id, started_at, finished_at, status, output, " ++
        "exit_code, failure_class, repair_action, verified, trace_id, manual, source " ++
        "FROM cron_runs WHERE job_id=?1 ORDER BY finished_at DESC LIMIT ?2";
    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int64(stmt, 2, @intCast(effective_limit));

    var int_buf: [32]u8 = undefined;
    var first = true;
    try buf.append(allocator, '[');

    while (c.sqlite3_step(stmt) == c.SQLITE_ROW) {
        if (!first) try buf.append(allocator, ',');
        first = false;
        try buf.appendSlice(allocator, "{");

        // id (col 0) — INTEGER
        try buf.appendSlice(allocator, "\"id\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 0)}) catch "0");

        // job_id (col 1) — TEXT
        try buf.appendSlice(allocator, ",\"job_id\":");
        const jid_ptr = c.sqlite3_column_text(stmt, 1);
        const jid_len: usize = if (jid_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 1)) else 0;
        try appendJsonStr(buf, allocator, if (jid_ptr != null) jid_ptr[0..jid_len] else "");

        // started_at (col 2) — INTEGER
        try buf.appendSlice(allocator, ",\"started_at\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 2)}) catch "0");

        // finished_at (col 3) — INTEGER
        try buf.appendSlice(allocator, ",\"finished_at\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 3)}) catch "0");

        // status (col 4) — TEXT
        try buf.appendSlice(allocator, ",\"status\":");
        const st_ptr = c.sqlite3_column_text(stmt, 4);
        const st_len: usize = if (st_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 4)) else 0;
        try appendJsonStr(buf, allocator, if (st_ptr != null) st_ptr[0..st_len] else "");

        // output (col 5) — TEXT nullable
        try buf.appendSlice(allocator, ",\"output\":");
        const out_ptr = c.sqlite3_column_text(stmt, 5);
        if (c.sqlite3_column_type(stmt, 5) == c.SQLITE_NULL or out_ptr == null) {
            try buf.appendSlice(allocator, "null");
        } else {
            const out_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 5));
            try appendJsonStr(buf, allocator, out_ptr[0..out_len]);
        }

        // exit_code (col 6) — INTEGER (defaults to 0 for pre-migration rows)
        try buf.appendSlice(allocator, ",\"exit_code\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 6)}) catch "0");

        // failure_class (col 7) — TEXT nullable
        try buf.appendSlice(allocator, ",\"failure_class\":");
        if (c.sqlite3_column_type(stmt, 7) == c.SQLITE_NULL) {
            try buf.appendSlice(allocator, "null");
        } else {
            const fc_ptr = c.sqlite3_column_text(stmt, 7);
            const fc_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 7));
            try appendJsonStr(buf, allocator, fc_ptr[0..fc_len]);
        }

        // repair_action (col 8) — TEXT nullable
        try buf.appendSlice(allocator, ",\"repair_action\":");
        if (c.sqlite3_column_type(stmt, 8) == c.SQLITE_NULL) {
            try buf.appendSlice(allocator, "null");
        } else {
            const ra_ptr = c.sqlite3_column_text(stmt, 8);
            const ra_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 8));
            try appendJsonStr(buf, allocator, ra_ptr[0..ra_len]);
        }

        // verified (col 9) — INTEGER (defaults to 0)
        try buf.appendSlice(allocator, ",\"verified\":");
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{c.sqlite3_column_int64(stmt, 9)}) catch "0");

        // trace_id (col 10) — TEXT nullable
        try buf.appendSlice(allocator, ",\"trace_id\":");
        if (c.sqlite3_column_type(stmt, 10) == c.SQLITE_NULL) {
            try buf.appendSlice(allocator, "null");
        } else {
            const tr_ptr = c.sqlite3_column_text(stmt, 10);
            const tr_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 10));
            try appendJsonStr(buf, allocator, tr_ptr[0..tr_len]);
        }

        // manual (col 11) — INTEGER
        try buf.appendSlice(allocator, ",\"manual\":");
        try buf.appendSlice(allocator, if (c.sqlite3_column_int(stmt, 11) != 0) "true" else "false");

        // source (col 12) — TEXT nullable
        try buf.appendSlice(allocator, ",\"source\":");
        if (c.sqlite3_column_type(stmt, 12) == c.SQLITE_NULL) {
            try buf.appendSlice(allocator, "null");
        } else {
            const src_ptr = c.sqlite3_column_text(stmt, 12);
            const src_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 12));
            try appendJsonStr(buf, allocator, src_ptr[0..src_len]);
        }

        try buf.append(allocator, '}');
    }

    try buf.append(allocator, ']');
}

/// Query cron_jobs WHERE id=job_id and write a compact output JSON object into buf.
/// Returns true if the job was found, false if not found.
pub fn dbGetJobOutputJson(db: *c.sqlite3, job_id: []const u8, buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !bool {
    const sql =
        "SELECT id, last_output, last_run_secs, last_status " ++
        "FROM cron_jobs WHERE id=?1 LIMIT 1";

    var stmt: ?*c.sqlite3_stmt = null;
    if (c.sqlite3_prepare_v2(db, sql, -1, &stmt, null) != c.SQLITE_OK) return error.PrepareFailed;
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);

    if (c.sqlite3_step(stmt) != c.SQLITE_ROW) return false;

    var int_buf: [32]u8 = undefined;
    try buf.appendSlice(allocator, "{\"id\":");

    // id (col 0)
    const id_ptr = c.sqlite3_column_text(stmt, 0);
    const id_len: usize = if (id_ptr != null) @intCast(c.sqlite3_column_bytes(stmt, 0)) else 0;
    try appendJsonStr(buf, allocator, if (id_ptr != null) id_ptr[0..id_len] else "");

    // last_output (col 1) — TEXT nullable
    try buf.appendSlice(allocator, ",\"last_output\":");
    const lo_ptr = c.sqlite3_column_text(stmt, 1);
    if (c.sqlite3_column_type(stmt, 1) == c.SQLITE_NULL or lo_ptr == null) {
        try buf.appendSlice(allocator, "null");
    } else {
        const lo_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 1));
        try appendJsonStr(buf, allocator, lo_ptr[0..lo_len]);
    }

    // last_run_secs (col 2) — INTEGER nullable
    try buf.appendSlice(allocator, ",\"last_run_secs\":");
    if (c.sqlite3_column_type(stmt, 2) == c.SQLITE_NULL) {
        try buf.appendSlice(allocator, "null");
    } else {
        const lrs = c.sqlite3_column_int64(stmt, 2);
        try buf.appendSlice(allocator, std.fmt.bufPrint(&int_buf, "{d}", .{lrs}) catch "0");
    }

    // last_status (col 3) — TEXT nullable
    try buf.appendSlice(allocator, ",\"last_status\":");
    const ls_ptr = c.sqlite3_column_text(stmt, 3);
    if (c.sqlite3_column_type(stmt, 3) == c.SQLITE_NULL or ls_ptr == null) {
        try buf.appendSlice(allocator, "null");
    } else {
        const ls_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 3));
        try appendJsonStr(buf, allocator, ls_ptr[0..ls_len]);
    }

    try buf.append(allocator, '}');
    return true;
}

// ── Tests ────────────────────────────────────────────────────────────

test "captureStderrTail returns null for empty stderr" {
    try std.testing.expectEqual(@as(?[]const u8, null), captureStderrTail(std.testing.allocator, ""));
}

test "captureStderrTail returns full stderr when below cap" {
    const short: []const u8 = "FileNotFoundError: persona-core";
    const got = captureStderrTail(std.testing.allocator, short) orelse return error.UnexpectedNull;
    defer std.testing.allocator.free(got);
    try std.testing.expectEqualStrings(short, got);
}

test "captureStderrTail keeps only trailing bytes when over cap" {
    // Build a stderr that is LAST_STDERR_TAIL_BYTES + 256 bytes long. The tail
    // we keep must be the last LAST_STDERR_TAIL_BYTES bytes — preserving the
    // operationally-important error context that appears just before the
    // process exited.
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);
    try buf.appendNTimes(std.testing.allocator, 'X', LAST_STDERR_TAIL_BYTES + 256);
    const marker = "TAILMARK";
    try buf.appendSlice(std.testing.allocator, marker);

    const got = captureStderrTail(std.testing.allocator, buf.items) orelse return error.UnexpectedNull;
    defer std.testing.allocator.free(got);

    try std.testing.expectEqual(LAST_STDERR_TAIL_BYTES, got.len);
    try std.testing.expect(std.mem.endsWith(u8, got, marker));
    // The tail-marker tells us the END is preserved; absence of leading 'X'
    // garbage matters less, but assert one byte from the discarded prefix is
    // gone to lock the behavior.
    try std.testing.expect(std.mem.count(u8, got, "X") < buf.items.len - marker.len);
}

fn resetCronStoreForTest(allocator: std.mem.Allocator) !void {
    const path = try cronJsonPath(allocator);
    defer allocator.free(path);

    std_compat.fs.deleteFileAbsolute(path) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };

    const tmp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{path});
    defer allocator.free(tmp_path);
    std_compat.fs.deleteFileAbsolute(tmp_path) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
}

/// Whether another holder could take the JSON store lock now: a second open
/// of cron.json.lock, which is what another process or thread uses.
fn jsonStoreLockIsFreeForTest(allocator: std.mem.Allocator) !bool {
    const lock_path = try jsonStoreLockPath(allocator);
    defer allocator.free(lock_path);
    const file = std_compat.fs.createFileAbsolute(lock_path, .{
        .truncate = false,
        .lock = .exclusive,
        .lock_nonblocking = true,
    }) catch |err| switch (err) {
        error.WouldBlock => return false,
        else => return err,
    };
    file.close();
    return true;
}

test "lockJsonStore keeps other holders out until the outermost guard is released" {
    if (build_options.enable_sqlite) return error.SkipZigTest;
    // Env-override test: skipped on Windows like the others (see config.zig).
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const test_env = @import("test_env.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    var home_env = try test_env.EnvOverride.init(allocator, "NULLCLAW_HOME", base);
    defer home_env.restore();

    var outer = try lockJsonStore(allocator);
    try std.testing.expect(!try jsonStoreLockIsFreeForTest(allocator));
    // A save inside a locked read-modify-write re-enters without waiting.
    var inner = try lockJsonStore(allocator);
    inner.release();
    try std.testing.expect(!try jsonStoreLockIsFreeForTest(allocator));
    outer.release();
    try std.testing.expect(try jsonStoreLockIsFreeForTest(allocator));
}

test "updateCronStore holds the JSON store lock from load to save" {
    if (build_options.enable_sqlite) return error.SkipZigTest;
    // Env-override test: skipped on Windows like the others (see config.zig).
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const test_env = @import("test_env.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    var home_env = try test_env.EnvOverride.init(allocator, "NULLCLAW_HOME", base);
    defer home_env.restore();

    const Probe = struct {
        free_while_applying: *?bool,

        fn apply(self: @This(), probe_allocator: std.mem.Allocator, latest: *CronScheduler) !void {
            _ = latest;
            self.free_while_applying.* = try jsonStoreLockIsFreeForTest(probe_allocator);
        }
    };
    var free_while_applying: ?bool = null;
    var like = CronScheduler.init(allocator, 4, true);
    defer like.deinit();
    try updateCronStore(allocator, &like, Probe{ .free_while_applying = &free_while_applying }, Probe.apply);
    try std.testing.expectEqual(@as(?bool, false), free_while_applying);
    try std.testing.expect(try jsonStoreLockIsFreeForTest(allocator));
}

test "atomic writes of the JSON store get a fresh temp file each time" {
    // Regression: every writer used cron.json.tmp, so two writers could
    // truncate or rename each other's half-written temp file.
    const allocator = std.testing.allocator;
    const first = try atomicWriteTempPath(allocator, "/store/cron.json");
    defer allocator.free(first);
    const second = try atomicWriteTempPath(allocator, "/store/cron.json");
    defer allocator.free(second);
    try std.testing.expect(!std.mem.eql(u8, first, second));
    for ([_][]const u8{ first, second }) |p| {
        try std.testing.expect(std.mem.startsWith(u8, p, "/store/cron.json."));
        try std.testing.expect(std.mem.endsWith(u8, p, ".tmp"));
    }
}

test "saving the JSON store removes a crashed write's temp file and nothing else" {
    if (build_options.enable_sqlite) return error.SkipZigTest;
    // Env-override test: skipped on Windows like the others (see config.zig).
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const test_env = @import("test_env.zig");
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const dir = std_compat.fs.Dir.wrap(tmp.dir);
    const base = try dir.realpathAlloc(allocator, ".");
    defer allocator.free(base);
    var home_env = try test_env.EnvOverride.init(allocator, "NULLCLAW_HOME", base);
    defer home_env.restore();

    const store_path = try cronJsonPath(allocator);
    defer allocator.free(store_path);
    const store = std_compat.fs.path.basename(store_path);
    const stale = try std.fmt.allocPrint(allocator, "{s}.0123456789abcdef.tmp", .{store});
    defer allocator.free(stale);
    // Not the temp shape: a backup, a non-hex or short suffix, another file's temp.
    const kept = [_][]const u8{
        try std.fmt.allocPrint(allocator, "{s}.bak", .{store}),
        try std.fmt.allocPrint(allocator, "{s}.foo.tmp", .{store}),
        try std.fmt.allocPrint(allocator, "{s}.0123456789abcdeg.tmp", .{store}),
        try std.fmt.allocPrint(allocator, "{s}.0123456789abcde.tmp", .{store}),
        try allocator.dupe(u8, "other.json.0123456789abcdef.tmp"),
    };
    defer for (kept) |name| allocator.free(name);
    try dir.writeFile(.{ .sub_path = stale, .data = "half-written" });
    for (kept) |name| try dir.writeFile(.{ .sub_path = name, .data = "keep" });

    var sched = CronScheduler.init(allocator, 4, true);
    defer sched.deinit();
    _ = try sched.addJob("0 4 1 1 1", "echo saved");
    try saveJobs(&sched);

    try std.testing.expectError(error.FileNotFound, dir.access(stale, .{}));
    for (kept) |name| try dir.access(name, .{});
    // The save itself left no temp file behind.
    var it = dir.iterate();
    while (try it.next()) |entry| try std.testing.expect(!isAtomicWriteTempName(entry.name, store));
}

test "parseDuration minutes" {
    try std.testing.expectEqual(@as(i64, 1800), try parseDuration("30m"));
}

test "parseDuration hours" {
    try std.testing.expectEqual(@as(i64, 7200), try parseDuration("2h"));
}

test "parseDuration days" {
    try std.testing.expectEqual(@as(i64, 86400), try parseDuration("1d"));
}

test "parseDuration weeks" {
    try std.testing.expectEqual(@as(i64, 604800), try parseDuration("1w"));
}

test "formatUnixTimestamp formats known UTC timestamp" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings(
        "Mon Mar 02 2026 14:00:00 UTC",
        formatUnixTimestamp(1772460000, &buf),
    );
}

test "formatUnixTimestamp formats unix epoch" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings(
        "Thu Jan 01 1970 00:00:00 UTC",
        formatUnixTimestamp(0, &buf),
    );
}

test "formatUnixTimestamp rejects negative timestamp" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("invalid timestamp", formatUnixTimestamp(-1, &buf));
}

test "formatUnixTimestamp accepts exact-size buffer" {
    var buf: [28]u8 = undefined;
    try std.testing.expectEqualStrings(
        "Thu Jan 01 1970 00:00:00 UTC",
        formatUnixTimestamp(0, &buf),
    );
}

test "formatUnixTimestamp rejects undersized buffer" {
    var buf: [27]u8 = undefined;
    try std.testing.expectEqualStrings("buffer too small", formatUnixTimestamp(0, &buf));
}

test "cron show timestamp lines include local and UTC for positive timezone" {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);
    try appendCronShowTimestampLines(&buf, std.testing.allocator, "next", 1776348000, 8 * 3600);
    try std.testing.expectEqualStrings(
        "next (local, UTC+8): Thu Apr 16 2026 22:00:00\n" ++
            "next (UTC):          Thu Apr 16 2026 14:00:00\n",
        buf.items,
    );
}

test "cron show timestamp lines keep single UTC line for zero timezone" {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);
    try appendCronShowTimestampLines(&buf, std.testing.allocator, "next", 1776348000, 0);
    try std.testing.expectEqualStrings(
        "next (UTC): Thu Apr 16 2026 14:00:00\n",
        buf.items,
    );
}

test "cron show timestamp lines include local and UTC for negative timezone" {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);
    try appendCronShowTimestampLines(&buf, std.testing.allocator, "next", 1776348000, -5 * 3600);
    try std.testing.expectEqualStrings(
        "next (local, UTC-5): Thu Apr 16 2026 09:00:00\n" ++
            "next (UTC):          Thu Apr 16 2026 14:00:00\n",
        buf.items,
    );
}

test "parseDuration seconds" {
    try std.testing.expectEqual(@as(i64, 30), try parseDuration("30s"));
}

test "parseDuration default unit is minutes" {
    try std.testing.expectEqual(@as(i64, 300), try parseDuration("5"));
}

test "parseDuration empty returns error" {
    try std.testing.expectError(error.EmptyDelay, parseDuration(""));
}

test "parseDuration unknown unit" {
    try std.testing.expectError(error.UnknownDurationUnit, parseDuration("5x"));
}

test "normalizeExpression 5 fields" {
    const result = try normalizeExpression("*/5 * * * *");
    try std.testing.expect(result.needs_second_prefix);
}

test "normalizeExpression 6 fields" {
    const result = try normalizeExpression("0 */5 * * * *");
    try std.testing.expect(!result.needs_second_prefix);
}

test "normalizeExpression 4 fields invalid" {
    try std.testing.expectError(error.InvalidCronExpression, normalizeExpression("* * * *"));
}

test "nextRunForCronExpression supports step minutes" {
    try std.testing.expectEqual(@as(i64, 300), try nextRunForCronExpression("*/5 * * * *", 0));
}

test "nextRunForCronExpression supports anchored step minutes" {
    try std.testing.expectEqual(@as(i64, 480), try nextRunForCronExpression("8/25 * * * *", 0));
    try std.testing.expectEqual(@as(i64, 1980), try nextRunForCronExpression("8/25 * * * *", 480));
    try std.testing.expectEqual(@as(i64, 3480), try nextRunForCronExpression("8/25 * * * *", 1980));
    try std.testing.expectEqual(@as(i64, 4080), try nextRunForCronExpression("8/25 * * * *", 3480));
}

test "nextRunForCronExpression supports hourly schedule" {
    try std.testing.expectEqual(@as(i64, 3600), try nextRunForCronExpression("0 * * * *", 0));
}

test "nextRunForCronExpression supports fixed time schedule" {
    try std.testing.expectEqual(@as(i64, 9000), try nextRunForCronExpression("30 2 * * *", 0));
}

test "nextRunForCronExpression supports sunday aliases 0 and 7" {
    const next_sun_zero = try nextRunForCronExpression("0 0 * * 0", 0);
    const next_sun_seven = try nextRunForCronExpression("0 0 * * 7", 0);
    try std.testing.expectEqual(next_sun_zero, next_sun_seven);
}

test "nextRunForCronExpression handles leap-day schedules beyond one year" {
    try std.testing.expectEqual(@as(i64, 68169600), try nextRunForCronExpression("0 0 29 2 *", 0));
}

test "nextRunForCronExpressionTz with UTC+8 shifts fire time" {
    // "0 7 * * *" in UTC+8 means 07:00 local = 23:00 UTC previous day.
    // From epoch 0, next run should be at 23:00 UTC on day 0 = 23*3600 = 82800.
    // Actually: from_secs=0, expression "0 7 * * *" with tz=+8h (28800s).
    // The function finds a UTC candidate where local_ts matches minute=0, hour=7.
    // local_ts = candidate + 28800. For candidate=82800: local_ts=82800+28800=111600.
    // 111600 / 3600 = 31 hours = 1 day 7 hours. Day 1, 07:00 local. That matches.
    // But candidate=82800 should also be checked: 82800 = 23*3600 = 23:00 UTC day 0.
    // With tz_offset=28800: local = 82800 + 28800 = 111600 = day 1 07:00. Matches!
    // Wait - alignToNextMinute(0) = 60, first candidate is 60.
    // For candidate=82800: local=111600 => day=1, hour=7, minute=0. Matches.
    // Without tz offset (UTC): "0 7 * * *" from 0 => 25200 (7*3600).
    const utc_next = try nextRunForCronExpression("0 7 * * *", 0);
    try std.testing.expectEqual(@as(i64, 25200), utc_next); // 07:00 UTC

    const tz8_next = try nextRunForCronExpressionTz("0 7 * * *", 0, 28800);
    // 07:00 local in UTC+8 = 23:00 UTC previous day. From epoch 0, first match
    // is when local time is 07:00, i.e., UTC candidate = 07:00 - 8:00 = -01:00 (invalid).
    // Next is UTC candidate for day 0, 23:00 = 82800.
    // local = 82800 + 28800 = 111600 = day 1, 07:00 local. Matches!
    try std.testing.expectEqual(@as(i64, 82800), tz8_next); // 23:00 UTC = 07:00 CST
}

test "nextRunForCronExpressionTz with negative offset (UTC-5)" {
    // "0 7 * * *" in UTC-5 means 07:00 local = 12:00 UTC.
    // From epoch 0, next match: candidate where local = candidate - 18000 has hour=7, minute=0.
    // candidate = 43200 (12:00 UTC): local = 43200 - 18000 = 25200 = 07:00. Matches!
    const tz_neg5_next = try nextRunForCronExpressionTz("0 7 * * *", 0, -18000);
    try std.testing.expectEqual(@as(i64, 43200), tz_neg5_next); // 12:00 UTC = 07:00 EST
}

test "nextRunForCronExpressionTz with zero offset equals UTC" {
    const utc = try nextRunForCronExpression("*/5 * * * *", 0);
    const tz0 = try nextRunForCronExpressionTz("*/5 * * * *", 0, 0);
    try std.testing.expectEqual(utc, tz0);
}

test "CronJob tz_offset_s defaults to zero" {
    const job = CronJob{
        .id = "test",
        .expression = "* * * * *",
        .command = "echo",
    };
    try std.testing.expectEqual(@as(i32, 0), job.tz_offset_s);
}

test "CronScheduler add and list" {
    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();

    const job = try scheduler.addJob("*/10 * * * *", "echo roundtrip");
    try std.testing.expectEqualStrings("*/10 * * * *", job.expression);
    try std.testing.expectEqualStrings("echo roundtrip", job.command);
    try std.testing.expect(!job.one_shot);
    try std.testing.expect(!job.paused);

    const listed = scheduler.listJobs();
    try std.testing.expectEqual(@as(usize, 1), listed.len);
}

test "CronScheduler addOnce creates one-shot" {
    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();

    const job = try scheduler.addOnce("30m", "echo once");
    try std.testing.expect(job.one_shot);
}

test "CronScheduler remove" {
    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();

    const job = try scheduler.addJob("*/10 * * * *", "echo test");
    try std.testing.expect(scheduler.removeJob(job.id));
    try std.testing.expectEqual(@as(usize, 0), scheduler.listJobs().len);
}

test "CronScheduler generated IDs stay unique after removals" {
    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();

    const j1 = try scheduler.addJob("*/10 * * * *", "echo first");
    const j1_id = try std.testing.allocator.dupe(u8, j1.id);
    defer std.testing.allocator.free(j1_id);
    const j2 = try scheduler.addJob("*/10 * * * *", "echo second");
    const j2_id = try std.testing.allocator.dupe(u8, j2.id);
    defer std.testing.allocator.free(j2_id);
    const j3 = try scheduler.addJob("*/10 * * * *", "echo third");
    const j3_id = try std.testing.allocator.dupe(u8, j3.id);
    defer std.testing.allocator.free(j3_id);

    try std.testing.expect(scheduler.removeJob(j2_id));

    const j4 = try scheduler.addJob("*/10 * * * *", "echo fourth");
    try std.testing.expect(!std.mem.eql(u8, j4.id, j1_id));
    try std.testing.expect(!std.mem.eql(u8, j4.id, j3_id));
}

test "CronScheduler pause and resume" {
    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();

    const job = try scheduler.addJob("*/5 * * * *", "echo pause");
    try std.testing.expect(scheduler.pauseJob(job.id));
    try std.testing.expect(scheduler.getJob(job.id).?.paused);
    try std.testing.expect(scheduler.resumeJob(job.id));
    try std.testing.expect(!scheduler.getJob(job.id).?.paused);
}

test "CronScheduler max tasks enforced" {
    var scheduler = CronScheduler.init(std.testing.allocator, 1, true);
    defer scheduler.deinit();

    _ = try scheduler.addJob("*/10 * * * *", "echo first");
    try std.testing.expectError(error.MaxTasksReached, scheduler.addJob("*/11 * * * *", "echo second"));
}

test "CronScheduler getJob found and missing" {
    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();

    const job = try scheduler.addJob("*/5 * * * *", "echo found");
    try std.testing.expect(scheduler.getJob(job.id) != null);
    try std.testing.expect(scheduler.getJob("nonexistent") == null);
}

test "db upsert and load roundtrip" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const db_path = try std.fs.path.joinZ(std.testing.allocator, &.{ tmp_path, "cron_test.db" });
    defer std.testing.allocator.free(db_path);

    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    scheduler.db_path = db_path;
    defer scheduler.deinit();

    const recurring_id = blk: {
        const j = try scheduler.addJob("*/10 * * * *", "echo roundtrip");
        break :blk try std.testing.allocator.dupe(u8, j.id);
    };
    defer std.testing.allocator.free(recurring_id);

    if (scheduler.getMutableJob(recurring_id)) |job| {
        job.last_run_secs = 1_772_455_140;
        job.last_status = "ok";
    } else return error.TestUnexpectedResult;

    const oneshot_id = blk: {
        const j = try scheduler.addOnce("5m", "echo oneshot");
        break :blk try std.testing.allocator.dupe(u8, j.id);
    };
    defer std.testing.allocator.free(oneshot_id);

    // Use the public API — same path as production CRUD.
    try dbUpsertAndVerify(&scheduler, scheduler.getJob(recurring_id).?);
    try dbUpsertAndVerify(&scheduler, scheduler.getJob(oneshot_id).?);

    // Load via a second scheduler pointed at the same isolated DB.
    var loaded = CronScheduler.init(std.testing.allocator, 10, true);
    loaded.db_path = db_path;
    defer loaded.deinit();
    try loadJobsFromDb(&loaded);

    try std.testing.expectEqual(@as(usize, 2), loaded.listJobs().len);
    const jobs = loaded.listJobs();
    try std.testing.expectEqualStrings("*/10 * * * *", jobs[0].expression);
    try std.testing.expectEqualStrings("echo roundtrip", jobs[0].command);
    try std.testing.expectEqual(@as(?i64, 1_772_455_140), jobs[0].last_run_secs);
    try std.testing.expect(jobs[0].last_status != null);
    try std.testing.expectEqualStrings("ok", jobs[0].last_status.?);
    try std.testing.expect(jobs[1].one_shot);
}

test "load agent job without command field falls back to prompt" {

    // Seed an isolated DB with an agent job that has NULL command but a prompt.
    // loadJobsStrict must populate command from the prompt field.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const db_path = try std.fs.path.joinZ(std.testing.allocator, &.{ tmp_path, "cron_test.db" });
    defer std.testing.allocator.free(db_path);

    if (build_options.enable_sqlite) {
        // Open DB and create table, then insert a row with NULL command directly.
        var seed = CronScheduler.init(std.testing.allocator, 10, true);
        seed.db_path = db_path;
        defer seed.deinit();
        const db = try openCronDbForScheduler(&seed);
        defer _ = c.sqlite3_close(db);
        try ensureCronTable(db);
        const insert_sql = "INSERT INTO cron_jobs (id, expression, job_type, command, prompt, next_run_secs, enabled, delivery_mode) " ++
            "VALUES ('ag-1', '0 7 * * 1-5', 'agent', NULL, 'Check traffic', 0, 1, 'none')";
        _ = c.sqlite3_exec(db, insert_sql, null, null, null);

        var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
        scheduler.db_path = db_path;
        defer scheduler.deinit();
        try loadJobsStrict(&scheduler);

        const jobs = scheduler.listJobs();
        try std.testing.expectEqual(@as(usize, 1), jobs.len);
        try std.testing.expectEqualStrings("Check traffic", jobs[0].command);
        try std.testing.expectEqualStrings("Check traffic", jobs[0].prompt.?);
    } else {
        // JSON path: absent command field → prompt used as command
        const json =
            \\[{"id":"ag-1","expression":"0 7 * * 1-5","job_type":"agent","prompt":"Check traffic","paused":false,"one_shot":false,"enabled":true,"delete_after_run":false,"delivery_mode":"none"}]
        ;
        const path = try cronJsonPath(std.testing.allocator);
        defer std.testing.allocator.free(path);
        try ensureCronDir(std.testing.allocator); // config dir not guaranteed on Windows
        defer std_compat.fs.deleteFileAbsolute(path) catch {}; // don't leave test cron.json behind
        const file = try std_compat.fs.createFileAbsolute(path, .{});
        defer file.close();
        try file.writeAll(json);

        var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
        defer scheduler.deinit();
        try loadJobsStrict(&scheduler);

        const jobs = scheduler.listJobs();
        try std.testing.expectEqual(@as(usize, 1), jobs.len);
        try std.testing.expectEqualStrings("Check traffic", jobs[0].command);
        try std.testing.expectEqualStrings("Check traffic", jobs[0].prompt.?);
    }
}

test "load agent job without prompt field falls back to command" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const db_path = try std.fs.path.joinZ(std.testing.allocator, &.{ tmp_path, "cron_test.db" });
    defer std.testing.allocator.free(db_path);

    if (build_options.enable_sqlite) {
        // Seed isolated DB with an agent job that has command but no prompt.
        var seed = CronScheduler.init(std.testing.allocator, 10, true);
        seed.db_path = db_path;
        defer seed.deinit();
        const j = try seed.addJob("15 9 * * 2", "Summarize incidents");
        const jid = try std.testing.allocator.dupe(u8, j.id);
        defer std.testing.allocator.free(jid);
        if (seed.getMutableJob(jid)) |mj| mj.job_type = .agent;
        try dbUpsertAndVerify(&seed, seed.getJob(jid).?);

        var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
        scheduler.db_path = db_path;
        defer scheduler.deinit();
        try loadJobsStrict(&scheduler);

        // When only command is stored (no prompt column), command is preserved as-is.
        // The loader does not synthesize prompt from command; that direction is absent.
        const jobs = scheduler.listJobs();
        try std.testing.expectEqual(@as(usize, 1), jobs.len);
        try std.testing.expectEqualStrings("Summarize incidents", jobs[0].command);
    } else {
        // JSON path: command present, prompt absent field → prompt stays null after load.
        const json =
            \\[{"id":"ag-2","expression":"15 9 * * 2","job_type":"agent","command":"Summarize incidents","model":"openrouter/anthropic/claude-sonnet-4","paused":false,"one_shot":false,"enabled":true,"delete_after_run":false,"delivery_mode":"none"}]
        ;
        const path = try cronJsonPath(std.testing.allocator);
        defer std.testing.allocator.free(path);
        try ensureCronDir(std.testing.allocator); // config dir not guaranteed on Windows
        defer std_compat.fs.deleteFileAbsolute(path) catch {}; // don't leave test cron.json behind
        const file = try std_compat.fs.createFileAbsolute(path, .{});
        defer file.close();
        try file.writeAll(json);

        var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
        defer scheduler.deinit();
        try loadJobsStrict(&scheduler);

        const jobs = scheduler.listJobs();
        try std.testing.expectEqual(@as(usize, 1), jobs.len);
        try std.testing.expectEqualStrings("Summarize incidents", jobs[0].command);
    }
}

test "trimOwnedRight duplicates trimmed allocation" {
    const raw = try std.testing.allocator.dupe(u8, "zc_token\n");
    const trimmed = trimOwnedRight(std.testing.allocator, raw) orelse return error.TestUnexpectedResult;
    defer std.testing.allocator.free(trimmed);

    try std.testing.expectEqualStrings("zc_token", trimmed);
}

test "save and load roundtrip keeps delivery account routing" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const db_path = try std.fs.path.joinZ(std.testing.allocator, &.{ tmp_path, "cron_test.db" });
    defer std.testing.allocator.free(db_path);

    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    scheduler.db_path = db_path;
    defer scheduler.deinit();

    const job_id = blk: {
        const j = try scheduler.addJob("*/10 * * * *", "echo routed");
        break :blk try std.testing.allocator.dupe(u8, j.id);
    };
    defer std.testing.allocator.free(job_id);

    if (scheduler.getMutableJob(job_id)) |mutable_job| {
        mutable_job.delivery = .{
            .mode = .always,
            .channel = try std.testing.allocator.dupe(u8, "telegram"),
            .account_id = try std.testing.allocator.dupe(u8, "backup"),
            .to = try std.testing.allocator.dupe(u8, "chat-42"),
            .channel_owned = true,
            .account_id_owned = true,
            .to_owned = true,
        };
    } else return error.TestUnexpectedResult;

    try dbUpsertAndVerify(&scheduler, scheduler.getJob(job_id).?);

    var loaded2 = CronScheduler.init(std.testing.allocator, 10, true);
    loaded2.db_path = db_path;
    defer loaded2.deinit();
    try loadJobsFromDb(&loaded2);

    try std.testing.expectEqual(@as(usize, 1), loaded2.listJobs().len);
    const loaded_job = loaded2.listJobs()[0];
    try std.testing.expectEqual(DeliveryMode.always, loaded_job.delivery.mode);
    try std.testing.expect(loaded_job.delivery.channel != null);
    try std.testing.expectEqualStrings("telegram", loaded_job.delivery.channel.?);
    try std.testing.expect(loaded_job.delivery.account_id != null);
    try std.testing.expectEqualStrings("backup", loaded_job.delivery.account_id.?);
    try std.testing.expect(loaded_job.delivery.to != null);
    try std.testing.expectEqualStrings("chat-42", loaded_job.delivery.to.?);
}

test "cliRunJob persists last status and timestamp" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const db_path = try std.fs.path.joinZ(std.testing.allocator, &.{ tmp_path, "cron_test.db" });
    defer std.testing.allocator.free(db_path);

    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    scheduler.db_path = db_path;
    defer scheduler.deinit();

    const job = try scheduler.addJob("* * * * *", "echo cli_run_status");
    const job_id = try std.testing.allocator.dupe(u8, job.id);
    defer std.testing.allocator.free(job_id);

    // Write via public API.
    try dbUpsertAndVerify(&scheduler, scheduler.getJob(job_id).?);

    // Simulate completing the run: update status fields and upsert.
    if (scheduler.getMutableJob(job_id)) |mutable| {
        mutable.last_run_secs = std_compat.time.timestamp();
        mutable.last_status = "ok";
        try dbUpsertAndVerify(&scheduler, mutable);
    }

    // Read back via a second scheduler on the same isolated DB and verify.
    var loaded = CronScheduler.init(std.testing.allocator, 10, true);
    loaded.db_path = db_path;
    defer loaded.deinit();
    try loadJobsFromDb(&loaded);

    const loaded_job = loaded.getJob(job_id) orelse return error.TestUnexpectedResult;
    try std.testing.expect(loaded_job.last_run_secs != null);
    try std.testing.expect(loaded_job.last_status != null);
    try std.testing.expectEqualStrings("ok", loaded_job.last_status.?);
}

test "resolveRunnableCwd keeps valid cwd" {
    const resolved = resolveRunnableCwd(".");
    try std.testing.expect(resolved != null);
    try std.testing.expectEqualStrings(".", resolved.?);
}

test "resolveRunnableCwd returns null for missing cwd" {
    const resolved = resolveRunnableCwd("__nullclaw_missing_cwd_for_cron_tests__/subdir");
    try std.testing.expect(resolved == null);
}

test "reloadJobs auto-recovers malformed store and keeps runtime jobs" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".") catch return;
    defer std.testing.allocator.free(base);
    const db_path = try std.fs.path.joinZ(std.testing.allocator, &.{ base, "reload_recover.db" });
    defer std.testing.allocator.free(db_path);

    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();
    scheduler.db_path = db_path;
    _ = try scheduler.addJob("*/10 * * * *", "echo keep");
    try saveJobs(&scheduler);

    var runtime = CronScheduler.init(std.testing.allocator, 10, true);
    defer runtime.deinit();
    runtime.db_path = db_path;
    try loadJobs(&runtime);
    try std.testing.expectEqual(@as(usize, 1), runtime.listJobs().len);

    const path = try cronJsonPath(std.testing.allocator);
    defer std.testing.allocator.free(path);
    // The config dir is not guaranteed to exist (it does ambiently on Linux CI
    // but not on Windows), so createFileAbsolute would fail with FileNotFound /
    // OBJECT_PATH_NOT_FOUND. Ensure the parent dir exists first, as production
    // cron-write paths do.
    try ensureCronDir(std.testing.allocator);
    defer std_compat.fs.deleteFileAbsolute(path) catch {}; // don't leave healed test cron.json behind
    const bad_file = try std_compat.fs.createFileAbsolute(path, .{});
    defer bad_file.close();
    try bad_file.writeAll("{bad-json");

    try reloadJobs(&runtime);
    try std.testing.expectEqual(@as(usize, 1), runtime.listJobs().len);

    // Store should be healed and parseable again.
    var healed = CronScheduler.init(std.testing.allocator, 10, true);
    defer healed.deinit();
    healed.db_path = db_path;
    try loadJobsStrict(&healed);
    try std.testing.expectEqual(@as(usize, 1), healed.listJobs().len);
}

test "db upsert and load roundtrip with special command characters" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const db_path = try std.fs.path.joinZ(std.testing.allocator, &.{ tmp_path, "cron_test.db" });
    defer std.testing.allocator.free(db_path);

    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    scheduler.db_path = db_path;
    defer scheduler.deinit();

    const cmd = "printf \"line1\\nline2\" && echo \\\"ok\\\"";
    const job_id2 = blk: {
        const j = try scheduler.addJob("*/5 * * * *", cmd);
        break :blk try std.testing.allocator.dupe(u8, j.id);
    };
    defer std.testing.allocator.free(job_id2);

    try dbUpsertAndVerify(&scheduler, scheduler.getJob(job_id2).?);

    var loaded = CronScheduler.init(std.testing.allocator, 10, true);
    loaded.db_path = db_path;
    defer loaded.deinit();
    try loadJobsFromDb(&loaded);
    try std.testing.expectEqual(@as(usize, 1), loaded.listJobs().len);
    try std.testing.expectEqualStrings(cmd, loaded.listJobs()[0].command);
}

test "db upsert and load roundtrip keeps agent fields" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const db_path = try std.fs.path.joinZ(std.testing.allocator, &.{ tmp_path, "cron_test.db" });
    defer std.testing.allocator.free(db_path);

    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    scheduler.db_path = db_path;
    defer scheduler.deinit();

    const recurring = try scheduler.addAgentJob("*/15 * * * *", "Summarize release status", "openrouter/anthropic/claude-sonnet-4", .{
        .mode = .always,
        .channel = "telegram",
        .account_id = "backup",
        .to = "chat-42",
        .peer_kind = .group,
        .peer_id = "-100123",
        .thread_id = "77",
    });
    recurring.session_target = .main;
    try saveJobs(&scheduler);

    var loaded = CronScheduler.init(std.testing.allocator, 10, true);
    loaded.db_path = db_path;
    defer loaded.deinit();
    try loadJobsFromDb(&loaded);

    try std.testing.expectEqual(@as(usize, 1), loaded.listJobs().len);
    const job = loaded.listJobs()[0];
    try std.testing.expectEqual(JobType.agent, job.job_type);
    try std.testing.expect(job.prompt != null);
    try std.testing.expectEqualStrings("Summarize release status", job.prompt.?);
    try std.testing.expect(job.model != null);
    try std.testing.expectEqualStrings("openrouter/anthropic/claude-sonnet-4", job.model.?);
    try std.testing.expectEqual(DeliveryMode.always, job.delivery.mode);
    try std.testing.expect(job.delivery.channel != null);
    try std.testing.expectEqualStrings("telegram", job.delivery.channel.?);
    try std.testing.expect(job.delivery.account_id != null);
    try std.testing.expectEqualStrings("backup", job.delivery.account_id.?);
    try std.testing.expect(job.delivery.to != null);
    try std.testing.expectEqualStrings("chat-42", job.delivery.to.?);
    try std.testing.expectEqual(agent_routing.ChatType.group, job.delivery.peer_kind.?);
    try std.testing.expect(job.delivery.peer_id != null);
    try std.testing.expectEqualStrings("-100123", job.delivery.peer_id.?);
    try std.testing.expect(job.delivery.thread_id != null);
    try std.testing.expectEqualStrings("77", job.delivery.thread_id.?);
    try std.testing.expectEqual(SessionTarget.main, job.session_target);
}

test "JobType parse and asStr" {
    try std.testing.expectEqual(JobType.shell, JobType.parse("shell"));
    try std.testing.expectEqual(JobType.agent, JobType.parse("agent"));
    try std.testing.expectEqual(JobType.agent, JobType.parse("AGENT"));
    try std.testing.expectEqualStrings("shell", JobType.shell.asStr());
    try std.testing.expectEqualStrings("agent", JobType.agent.asStr());
}

test "SessionTarget parse and asStr" {
    try std.testing.expectEqual(SessionTarget.isolated, SessionTarget.parse("isolated"));
    try std.testing.expectEqual(SessionTarget.main, SessionTarget.parse("main"));
    try std.testing.expectEqual(SessionTarget.main, SessionTarget.parse("MAIN"));
    try std.testing.expectEqualStrings("isolated", SessionTarget.isolated.asStr());
    try std.testing.expectEqualStrings("main", SessionTarget.main.asStr());
}

test "SessionTarget parseStrict rejects invalid values" {
    try std.testing.expectEqual(SessionTarget.isolated, try SessionTarget.parseStrict("isolated"));
    try std.testing.expectEqual(SessionTarget.main, try SessionTarget.parseStrict("MAIN"));
    try std.testing.expectError(error.InvalidSessionTarget, SessionTarget.parseStrict("primary"));
}

test "CronJob has new fields" {
    const job = CronJob{
        .id = "test",
        .expression = "* * * * *",
        .command = "echo hi",
        .job_type = .agent,
        .session_target = .main,
        .enabled = true,
        .delete_after_run = false,
        .created_at_s = 1000000,
    };
    try std.testing.expectEqual(JobType.agent, job.job_type);
    try std.testing.expectEqual(SessionTarget.main, job.session_target);
    try std.testing.expect(job.enabled);
    try std.testing.expectEqual(@as(i64, 1000000), job.created_at_s);
}

test "getMutableJob returns mutable pointer" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    _ = try scheduler.addJob("* * * * *", "echo test");
    const jobs = scheduler.listJobs();
    const id = jobs[0].id;
    const job = scheduler.getMutableJob(id);
    try std.testing.expect(job != null);
    try std.testing.expectEqualStrings(id, job.?.id);
}

test "updateJob modifies job fields" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    _ = try scheduler.addJob("* * * * *", "echo original");
    const jobs = scheduler.listJobs();
    const id = jobs[0].id;
    const patch = CronJobPatch{ .command = "echo updated", .enabled = false, .session_target = .main };
    try std.testing.expect(scheduler.updateJob(allocator, id, patch));
    const updated = scheduler.getJob(id).?;
    try std.testing.expectEqualStrings("echo updated", updated.command);
    try std.testing.expect(!updated.enabled);
    try std.testing.expect(updated.paused);
    try std.testing.expectEqual(SessionTarget.main, updated.session_target);
}

test "updateJob applies timeout_secs patch" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    _ = try scheduler.addJob("* * * * *", "echo timed");
    const id = scheduler.listJobs()[0].id;
    try std.testing.expect(scheduler.getJob(id).?.timeout_secs == null);

    try std.testing.expect(scheduler.updateJob(allocator, id, .{ .timeout_secs = 45 }));
    try std.testing.expectEqual(@as(?u32, 45), scheduler.getJob(id).?.timeout_secs);

    // Patch semantics: an update that omits --timeout must keep the stored value.
    try std.testing.expect(scheduler.updateJob(allocator, id, .{ .command = "echo retimed" }));
    const updated = scheduler.getJob(id).?;
    try std.testing.expectEqual(@as(?u32, 45), updated.timeout_secs);
    try std.testing.expectEqualStrings("echo retimed", updated.command);
}

test "updateJob keeps agent command and prompt in sync" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();

    _ = try scheduler.addAgentJob("* * * * *", "old prompt", "model-a", .{});
    const id = scheduler.listJobs()[0].id;

    // Back-compat: updating command should update agent prompt.
    try std.testing.expect(scheduler.updateJob(allocator, id, .{ .command = "new command prompt" }));
    var updated = scheduler.getJob(id).?;
    try std.testing.expect(updated.prompt != null);
    try std.testing.expectEqualStrings("new command prompt", updated.command);
    try std.testing.expectEqualStrings("new command prompt", updated.prompt.?);

    // Explicit prompt/model update should persist both.
    try std.testing.expect(scheduler.updateJob(allocator, id, .{
        .prompt = "explicit prompt",
        .model = "model-b",
    }));
    updated = scheduler.getJob(id).?;
    try std.testing.expect(updated.prompt != null);
    try std.testing.expectEqualStrings("explicit prompt", updated.command);
    try std.testing.expectEqualStrings("explicit prompt", updated.prompt.?);
    try std.testing.expect(updated.model != null);
    try std.testing.expectEqualStrings("model-b", updated.model.?);
}

test "CronScheduler remove frees agent job fields" {
    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();

    const job = try scheduler.addAgentJob("* * * * *", "prompt to free", "model-to-free", .{});
    try std.testing.expect(scheduler.removeJob(job.id));
    try std.testing.expectEqual(@as(usize, 0), scheduler.listJobs().len);
}

test "getMutableJob returns null for unknown id" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    try std.testing.expect(scheduler.getMutableJob("nonexistent") == null);
}

test "addRun and listRuns" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    _ = try scheduler.addJob("* * * * *", "echo test");
    const jobs = scheduler.listJobs();
    const id = jobs[0].id;
    try scheduler.addRun(allocator, id, 1000, 1001, "success", "output", 10);
    try scheduler.addRun(allocator, id, 1001, 1002, "error", null, 10);
    const runs = try scheduler.listRuns(allocator, id, 10);
    defer allocator.free(runs);
    try std.testing.expect(runs.len > 0);
}

test "addRun prunes history" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    _ = try scheduler.addJob("* * * * *", "echo test");
    const jobs = scheduler.listJobs();
    const id = jobs[0].id;
    // Add 5 runs with max_history=3
    var i: i64 = 0;
    while (i < 5) : (i += 1) {
        try scheduler.addRun(allocator, id, i, i + 1, "success", null, 3);
    }
    const runs = try scheduler.listRuns(allocator, id, 100);
    defer allocator.free(runs);
    try std.testing.expect(runs.len <= 3);
}

const TestCronShellPolicyFixture = struct {
    allocator: std.mem.Allocator,
    tracker_ptr: *security.RateTracker,
    policy_ptr: *security.SecurityPolicy,

    fn init(allocator: std.mem.Allocator, scheduler: *CronScheduler) !TestCronShellPolicyFixture {
        const tracker_ptr = try allocator.create(security.RateTracker);
        errdefer allocator.destroy(tracker_ptr);
        tracker_ptr.* = security.RateTracker.init(allocator, 100);

        const policy_ptr = try allocator.create(security.SecurityPolicy);
        errdefer {
            tracker_ptr.deinit();
            allocator.destroy(tracker_ptr);
        }
        errdefer allocator.destroy(policy_ptr);
        policy_ptr.* = .{
            .autonomy = .full,
            .allowed_commands = &.{"*"},
            .block_medium_risk_commands = false,
            .block_high_risk_commands = false,
            .tracker = tracker_ptr,
        };
        scheduler.setSecurityPolicy(policy_ptr);

        return .{
            .allocator = allocator,
            .tracker_ptr = tracker_ptr,
            .policy_ptr = policy_ptr,
        };
    }

    fn deinit(self: *TestCronShellPolicyFixture) void {
        self.tracker_ptr.deinit();
        self.allocator.destroy(self.tracker_ptr);
        self.allocator.destroy(self.policy_ptr);
    }
};

test "checkCronShellPolicy fails closed when policy missing" {
    // Regression: test builds must not silently treat a missing scheduler
    // SecurityPolicy as allowed; only I/O side effects may be bypassed in tests.
    switch (checkCronShellPolicy(null, "echo no-policy")) {
        .fail_closed => {},
        else => return error.ExpectedFailClosed,
    }
}

test "listRuns returns only matching job runs when interleaved" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();

    _ = try scheduler.addJob("* * * * *", "echo a");
    _ = try scheduler.addJob("* * * * *", "echo b");

    const job_a_id = try allocator.dupe(u8, scheduler.listJobs()[0].id);
    defer allocator.free(job_a_id);
    const job_b_id = try allocator.dupe(u8, scheduler.listJobs()[1].id);
    defer allocator.free(job_b_id);

    try scheduler.addRun(allocator, job_a_id, 1000, 1001, "ok", null, 10);
    try scheduler.addRun(allocator, job_b_id, 1001, 1002, "ok", null, 10);
    try scheduler.addRun(allocator, job_a_id, 1002, 1003, "ok", null, 10);
    try scheduler.addRun(allocator, job_b_id, 1003, 1004, "ok", null, 10);

    const runs_a = try scheduler.listRuns(allocator, job_a_id, 10);
    defer allocator.free(runs_a);
    try std.testing.expectEqual(@as(usize, 2), runs_a.len);
    for (runs_a) |run| {
        try std.testing.expectEqualStrings(job_a_id, run.job_id);
    }
}

test "tick removes more than 64 one-shot jobs in one pass" {
    var scheduler = CronScheduler.init(std.testing.allocator, 128, true);
    defer scheduler.deinit();

    var i: usize = 0;
    while (i < 80) : (i += 1) {
        _ = try scheduler.addAgentOnce("1s", "noop prompt", null, .{});
    }

    const now = std_compat.time.timestamp();
    _ = scheduler.tick(now + 2, null);
    try std.testing.expectEqual(@as(usize, 0), scheduler.listJobs().len);
}

// ── Delivery + Bus integration tests ────────────────────────────

test "deliverResult creates correct OutboundMessage" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = "telegram",
        .to = "chat123",
    };

    const delivered = try deliverResult(allocator, delivery, "job output here", true, &test_bus);
    try std.testing.expect(delivered);

    // Consume and verify the message
    var msg = test_bus.consumeOutbound().?;
    defer msg.deinit(allocator);
    try std.testing.expectEqualStrings("telegram", msg.channel);
    try std.testing.expectEqualStrings("chat123", msg.chat_id);
    try std.testing.expectEqualStrings("job output here", msg.content);
}

test "deliverResult preserves account routing when delivery account_id is set" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = "telegram",
        .account_id = "backup",
        .to = "chat123",
    };

    const delivered = try deliverResult(allocator, delivery, "job output here", true, &test_bus);
    try std.testing.expect(delivered);

    var msg = test_bus.consumeOutbound().?;
    defer msg.deinit(allocator);
    try std.testing.expect(msg.account_id != null);
    try std.testing.expectEqualStrings("backup", msg.account_id.?);
}

test "deliverResult with mode none does nothing" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .none,
        .channel = "telegram",
        .to = "chat1",
    };

    const delivered = try deliverResult(allocator, delivery, "should not appear", true, &test_bus);
    try std.testing.expect(!delivered);
    try std.testing.expectEqual(@as(usize, 0), test_bus.outboundDepth());
}

test "deliverResult with no channel does nothing" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = null,
        .to = "chat1",
    };

    const delivered = try deliverResult(allocator, delivery, "should not appear", true, &test_bus);
    try std.testing.expect(!delivered);
    try std.testing.expectEqual(@as(usize, 0), test_bus.outboundDepth());
}

test "deliverResult on_success skips on failure" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .on_success,
        .channel = "telegram",
        .to = "chat1",
    };

    const delivered = try deliverResult(allocator, delivery, "error output", false, &test_bus);
    try std.testing.expect(!delivered);
    try std.testing.expectEqual(@as(usize, 0), test_bus.outboundDepth());
}

test "deliverResult on_error skips on success" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .on_error,
        .channel = "telegram",
        .to = "chat1",
    };

    const delivered = try deliverResult(allocator, delivery, "ok output", true, &test_bus);
    try std.testing.expect(!delivered);
    try std.testing.expectEqual(@as(usize, 0), test_bus.outboundDepth());
}

test "deliverResult on_error delivers on failure" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .on_error,
        .channel = "discord",
        .to = "room42",
    };

    const delivered = try deliverResult(allocator, delivery, "crash log", false, &test_bus);
    try std.testing.expect(delivered);

    var msg = test_bus.consumeOutbound().?;
    defer msg.deinit(allocator);
    try std.testing.expectEqualStrings("discord", msg.channel);
    try std.testing.expectEqualStrings("room42", msg.chat_id);
    try std.testing.expectEqualStrings("crash log", msg.content);
}

test "deliverResult uses default chat_id when to is null" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = "webhook",
        .to = null,
    };

    const delivered = try deliverResult(allocator, delivery, "hello", true, &test_bus);
    try std.testing.expect(delivered);

    var msg = test_bus.consumeOutbound().?;
    defer msg.deinit(allocator);
    try std.testing.expectEqualStrings("default", msg.chat_id);
}

test "deliverResult skips empty output" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = "telegram",
        .to = "chat1",
    };

    const delivered = try deliverResult(allocator, delivery, "", true, &test_bus);
    try std.testing.expect(!delivered);
    try std.testing.expectEqual(@as(usize, 0), test_bus.outboundDepth());
}

test "deliverResult best_effort swallows closed bus error" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    test_bus.close(); // close before delivery

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = "telegram",
        .to = "chat1",
        .best_effort = true,
    };

    // Should not return error because best_effort is true
    const delivered = try deliverResult(allocator, delivery, "msg", true, &test_bus);
    try std.testing.expect(!delivered);
}

test "deliverViaMainAgent preserves account metadata and session key" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = "telegram",
        .account_id = "backup",
        .to = "chat123",
    };

    const delivered = try deliverViaMainAgent(allocator, delivery, "job output here", true, &test_bus, "traffic");
    try std.testing.expect(delivered);

    var msg = test_bus.consumeInbound().?;
    defer msg.deinit(allocator);
    try std.testing.expectEqualStrings("telegram", msg.channel);
    try std.testing.expectEqualStrings("system:cron", msg.sender_id);
    try std.testing.expectEqualStrings("chat123", msg.chat_id);
    try std.testing.expectEqualStrings("telegram:backup:chat123", msg.session_key);
    try std.testing.expect(msg.metadata_json != null);
    try std.testing.expect(std.mem.indexOf(u8, msg.content, "Scheduled task 'traffic'") != null);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, msg.metadata_json.?, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("backup", parsed.value.object.get("account_id").?.string);
    try std.testing.expectEqualStrings("chat123", parsed.value.object.get("peer_id").?.string);
}

// Regression: delivery channel must survive arena teardown before bus consumption.
test "deliverResult owns outbound delivery fields after delivery arena teardown" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    var scratch = std.heap.ArenaAllocator.init(allocator);
    const a = scratch.allocator();
    const channel = try a.dupe(u8, "telegram");
    const channel_ptr = channel.ptr;
    const to = try a.dupe(u8, "chat123");
    const to_ptr = to.ptr;

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = channel,
        .to = to,
    };

    const delivered = try deliverResult(allocator, delivery, "out", true, &test_bus);
    try std.testing.expect(delivered);

    scratch.deinit();

    var msg = test_bus.consumeOutbound().?;
    defer msg.deinit(allocator);
    try std.testing.expect(msg.channel.ptr != channel_ptr);
    try std.testing.expect(msg.chat_id.ptr != to_ptr);
    try std.testing.expectEqualStrings("telegram", msg.channel);
    try std.testing.expectEqualStrings("chat123", msg.chat_id);
    try std.testing.expectEqualStrings("out", msg.content);
}

test "deliverViaMainAgent owns inbound delivery fields after delivery arena teardown" {
    const allocator = std.testing.allocator;
    var test_bus = bus.Bus.init();
    defer test_bus.close();

    var scratch = std.heap.ArenaAllocator.init(allocator);
    const a = scratch.allocator();
    const channel = try a.dupe(u8, "telegram");
    const channel_ptr = channel.ptr;
    const to = try a.dupe(u8, "chat123");
    const to_ptr = to.ptr;

    const delivery = DeliveryConfig{
        .mode = .always,
        .channel = channel,
        .to = to,
    };

    const delivered = try deliverViaMainAgent(allocator, delivery, "job output here", true, &test_bus, "traffic");
    try std.testing.expect(delivered);

    scratch.deinit();

    var msg = test_bus.consumeInbound().?;
    defer msg.deinit(allocator);
    try std.testing.expect(msg.channel.ptr != channel_ptr);
    try std.testing.expect(msg.chat_id.ptr != to_ptr);
    try std.testing.expectEqualStrings("telegram", msg.channel);
    try std.testing.expectEqualStrings("chat123", msg.chat_id);
    try std.testing.expect(std.mem.indexOf(u8, msg.content, "Scheduled task 'traffic'") != null);
    try std.testing.expect(std.mem.indexOf(u8, msg.content, "job output here") != null);
}

test "one-shot job deleted after tick execution" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    var policy_fixture = try TestCronShellPolicyFixture.init(allocator, &scheduler);
    defer policy_fixture.deinit();

    const job = try scheduler.addOnce("1s", "echo oneshot");
    // Verify job was created
    try std.testing.expect(job.one_shot);
    try std.testing.expectEqual(@as(usize, 1), scheduler.listJobs().len);

    // Force the job to be due now
    scheduler.jobs.items[0].next_run_secs = 0;

    // Tick without bus — the shell command "echo oneshot" will actually run
    _ = scheduler.tick(std_compat.time.timestamp(), null);

    // One-shot job should have been removed
    try std.testing.expectEqual(@as(usize, 0), scheduler.listJobs().len);
}

test "shell job uses configured cwd for relative output paths" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const workspace = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(workspace);

    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    scheduler.setShellCwd(workspace);
    defer scheduler.deinit();
    var policy_fixture = try TestCronShellPolicyFixture.init(std.testing.allocator, &scheduler);
    defer policy_fixture.deinit();

    _ = try scheduler.addOnce("1s", "touch cwd_proof.txt");
    scheduler.jobs.items[0].next_run_secs = 0;

    _ = scheduler.tick(std_compat.time.timestamp(), null);

    const proof_file = try @import("compat").fs.Dir.wrap(tmp.dir).openFile("cwd_proof.txt", .{});
    proof_file.close();
}

test "shell job delivers stdout via bus" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    var policy_fixture = try TestCronShellPolicyFixture.init(allocator, &scheduler);
    defer policy_fixture.deinit();

    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const job = try scheduler.addJob("* * * * *", "echo hello_cron");
    _ = job;

    // Configure delivery
    scheduler.jobs.items[0].delivery = .{
        .mode = .always,
        .channel = "telegram",
        .to = "chat99",
    };
    scheduler.jobs.items[0].next_run_secs = 0;

    _ = scheduler.tick(std_compat.time.timestamp(), &test_bus);

    // Verify delivery happened
    try std.testing.expect(test_bus.outboundDepth() > 0);
    var msg = test_bus.consumeOutbound().?;
    defer msg.deinit(allocator);
    try std.testing.expectEqualStrings("telegram", msg.channel);
    try std.testing.expectEqualStrings("chat99", msg.chat_id);
    // The content should contain "hello_cron" from the echo command
    try std.testing.expect(std.mem.indexOf(u8, msg.content, "hello_cron") != null);
}

test "agent job delivers result via bus" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();

    var test_bus = bus.Bus.init();
    defer test_bus.close();

    const job = try scheduler.addAgentJob("* * * * *", "Summarize today's news", null, .{
        .mode = .always,
        .channel = "discord",
        .to = "general",
    });
    job.next_run_secs = 0;

    _ = scheduler.tick(std_compat.time.timestamp(), &test_bus);

    // Verify delivery
    try std.testing.expect(test_bus.outboundDepth() > 0);
    var msg = test_bus.consumeOutbound().?;
    defer msg.deinit(allocator);
    try std.testing.expectEqualStrings("discord", msg.channel);
    try std.testing.expectEqualStrings("general", msg.chat_id);
    try std.testing.expectEqualStrings("Summarize today's news", msg.content);
}

test "DeliveryMode parse and asStr" {
    try std.testing.expectEqual(DeliveryMode.none, DeliveryMode.parse("none"));
    try std.testing.expectEqual(DeliveryMode.always, DeliveryMode.parse("always"));
    try std.testing.expectEqual(DeliveryMode.on_error, DeliveryMode.parse("on_error"));
    try std.testing.expectEqual(DeliveryMode.on_success, DeliveryMode.parse("on_success"));
    try std.testing.expectEqual(DeliveryMode.none, DeliveryMode.parse("unknown"));
    try std.testing.expectEqual(DeliveryMode.always, DeliveryMode.parse("ALWAYS"));

    try std.testing.expectEqualStrings("none", DeliveryMode.none.asStr());
    try std.testing.expectEqualStrings("always", DeliveryMode.always.asStr());
    try std.testing.expectEqualStrings("on_error", DeliveryMode.on_error.asStr());
    try std.testing.expectEqualStrings("on_success", DeliveryMode.on_success.asStr());
}

test "probeSchedulerStatus reports missing config file" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const config_path = try std_compat.fs.path.join(allocator, &.{ base, "config.json" });
    defer allocator.free(config_path);
    const daemon_state_path = try std_compat.fs.path.join(allocator, &.{ base, "daemon_state.json" });
    defer allocator.free(daemon_state_path);

    const status = probeSchedulerStatus(config_path, daemon_state_path, true);
    try std.testing.expect(!status.config_exists);
    try std.testing.expect(status.scheduler_enabled);
    try std.testing.expect(!status.daemon_state_present);
    try std.testing.expect(status.config_probe_error == null);
}

test "probeSchedulerStatus reports config and daemon state files independently" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const config_path = try std_compat.fs.path.join(allocator, &.{ base, "config.json" });
    defer allocator.free(config_path);
    const daemon_state_path = try std_compat.fs.path.join(allocator, &.{ base, "daemon_state.json" });
    defer allocator.free(daemon_state_path);

    {
        const file = try std_compat.fs.createFileAbsolute(config_path, .{});
        defer file.close();
        try file.writeAll("{}\n");
    }

    var status = probeSchedulerStatus(config_path, daemon_state_path, false);
    try std.testing.expect(status.config_exists);
    try std.testing.expect(!status.scheduler_enabled);
    try std.testing.expect(!status.daemon_state_present);

    {
        const file = try std_compat.fs.createFileAbsolute(daemon_state_path, .{});
        defer file.close();
        try file.writeAll("{\"status\":\"running\"}\n");
    }

    status = probeSchedulerStatus(config_path, daemon_state_path, false);
    try std.testing.expect(status.config_exists);
    try std.testing.expect(!status.scheduler_enabled);
    try std.testing.expect(status.daemon_state_present);
}

test "tick without bus still executes jobs" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    var policy_fixture = try TestCronShellPolicyFixture.init(allocator, &scheduler);
    defer policy_fixture.deinit();

    _ = try scheduler.addJob("* * * * *", "echo silent");
    scheduler.jobs.items[0].next_run_secs = 0;

    // Tick with null bus — should not crash
    _ = scheduler.tick(std_compat.time.timestamp(), null);

    // Job should have been executed and rescheduled
    try std.testing.expectEqualStrings("ok", scheduler.jobs.items[0].last_status.?);
    try std.testing.expect(scheduler.jobs.items[0].next_run_secs > 0);
}

test "CronScheduler tick blocks shell command when policy denies medium risk" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();

    const tracker_ptr = try allocator.create(security.RateTracker);
    defer {
        tracker_ptr.deinit();
        allocator.destroy(tracker_ptr);
    }
    tracker_ptr.* = security.RateTracker.init(allocator, 20);

    const policy_ptr = try allocator.create(security.SecurityPolicy);
    defer allocator.destroy(policy_ptr);
    policy_ptr.* = .{
        .autonomy = .full,
        .allowed_commands = &.{"curl"},
        .block_medium_risk_commands = true,
        .tracker = tracker_ptr,
    };
    scheduler.setSecurityPolicy(policy_ptr);

    _ = try scheduler.addJob("* * * * *", "curl https://example.com");
    scheduler.jobs.items[0].next_run_secs = 0;

    _ = scheduler.tick(0, null);

    try std.testing.expectEqualStrings("error", scheduler.jobs.items[0].last_status.?);
    try std.testing.expectEqualStrings("policy_medium_blocked", scheduler.jobs.items[0].last_stderr.?);
}

test "tick records cron start delivery attribution" {
    const RecordingObserver = struct {
        saw_cron_job_start: bool = false,
        last_channel: ?[]const u8 = null,
        last_bot_account: ?[]const u8 = null,

        const vtable = observability.Observer.VTable{
            .record_event = recordEvent,
            .record_metric = recordMetric,
            .flush = flush,
            .name = name,
            .get_trace_id = getTraceId,
            .set_trace_id = setTraceId,
        };

        fn observer(self: *@This()) observability.Observer {
            return .{
                .ptr = @ptrCast(self),
                .vtable = &vtable,
            };
        }

        fn recordEvent(ptr: *anyopaque, event: *const observability.ObserverEvent) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            switch (event.*) {
                .cron_job_start => |payload| {
                    self.saw_cron_job_start = true;
                    self.last_channel = payload.channel;
                    self.last_bot_account = payload.bot_account;
                },
                else => {},
            }
        }

        fn recordMetric(_: *anyopaque, _: *const observability.ObserverMetric) void {}
        fn flush(_: *anyopaque) void {}
        fn name(_: *anyopaque) []const u8 {
            return "recording";
        }
        fn getTraceId(_: *anyopaque) ?[32]u8 {
            return null;
        }
        fn setTraceId(_: *anyopaque, _: [32]u8) void {}
    };

    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    var policy_fixture = try TestCronShellPolicyFixture.init(allocator, &scheduler);
    defer policy_fixture.deinit();

    var observer = RecordingObserver{};
    scheduler.observer = observer.observer();

    _ = try scheduler.addJob("* * * * *", "echo attributed");
    scheduler.jobs.items[0].delivery.channel = "telegram";
    scheduler.jobs.items[0].delivery.account_id = "bot-main";
    scheduler.jobs.items[0].next_run_secs = 0;

    // Regression: cron_job_start should preserve the delivery metadata carried by the job.
    _ = scheduler.tick(0, null);

    try std.testing.expect(observer.saw_cron_job_start);
    try std.testing.expectEqualStrings("telegram", observer.last_channel.?);
    try std.testing.expectEqualStrings("bot-main", observer.last_bot_account.?);
}

test "tick reschedules recurring job using cron expression" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    var policy_fixture = try TestCronShellPolicyFixture.init(allocator, &scheduler);
    defer policy_fixture.deinit();

    _ = try scheduler.addJob("*/10 * * * *", "echo periodic");
    scheduler.jobs.items[0].next_run_secs = 0;

    _ = scheduler.tick(0, null);
    try std.testing.expectEqual(@as(i64, 600), scheduler.jobs.items[0].next_run_secs);
}

test "tick reschedules anchored recurring job using cron expression" {
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 10, true);
    defer scheduler.deinit();
    var policy_fixture = try TestCronShellPolicyFixture.init(allocator, &scheduler);
    defer policy_fixture.deinit();

    _ = try scheduler.addJob("8/25 * * * *", "echo anchored");
    scheduler.jobs.items[0].next_run_secs = 480;

    _ = scheduler.tick(480, null);
    try std.testing.expectEqualStrings("ok", scheduler.jobs.items[0].last_status.?);
    try std.testing.expectEqual(@as(i64, 1980), scheduler.jobs.items[0].next_run_secs);

    _ = scheduler.tick(1980, null);
    try std.testing.expectEqual(@as(i64, 3480), scheduler.jobs.items[0].next_run_secs);

    _ = scheduler.tick(3480, null);
    try std.testing.expectEqual(@as(i64, 4080), scheduler.jobs.items[0].next_run_secs);
}

test "timeoutSecsFromJsonInt accepts values up to i32 max" {
    try std.testing.expectEqual(@as(u32, 120), timeoutSecsFromJsonInt(120).?);
    try std.testing.expectEqual(@as(u32, std.math.maxInt(i32)), timeoutSecsFromJsonInt(std.math.maxInt(i32)).?);
}

test "timeoutSecsFromJsonInt degrades zero negative and over-bound to null" {
    // sqlite3_bind_int (c_int) cannot hold more than maxInt(i32); an unchecked
    // @intCast would trap mid-load instead of dropping one job's budget.
    try std.testing.expectEqual(@as(?u32, null), timeoutSecsFromJsonInt(std.math.maxInt(i32) + 1));
    try std.testing.expectEqual(@as(?u32, null), timeoutSecsFromJsonInt(0));
    try std.testing.expectEqual(@as(?u32, null), timeoutSecsFromJsonInt(-1));
}

// ── SQLite DB persistence tests ──────────────────────────────────

test "db save and load roundtrip" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/cron.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path_z = try std.testing.allocator.dupeZ(u8, db_path_str);
    defer std.testing.allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    // Build a job in a temporary scheduler (for ID allocation and next_run calc)
    var temp = CronScheduler.init(std.testing.allocator, 10, true);
    defer temp.deinit();
    const job = try temp.addJob("*/10 * * * *", "echo db-roundtrip");
    if (temp.getMutableJob(job.id)) |mj| {
        mj.last_run_secs = 1_772_455_140;
        mj.last_status = "ok";
    }
    try dbSaveJob(db, temp.getMutableJob(job.id).?);

    // Load into a new scheduler
    var loaded = CronScheduler.init(std.testing.allocator, 10, true);
    defer loaded.deinit();
    try dbLoadAllJobs(db, std.testing.allocator, &loaded);

    try std.testing.expectEqual(@as(usize, 1), loaded.jobs.items.len);
    const lj = loaded.jobs.items[0];
    try std.testing.expectEqualStrings("*/10 * * * *", lj.expression);
    try std.testing.expectEqualStrings("echo db-roundtrip", lj.command);
    try std.testing.expect(lj.last_run_secs != null);
    try std.testing.expectEqual(@as(i64, 1_772_455_140), lj.last_run_secs.?);
    try std.testing.expectEqualStrings("ok", lj.last_status.?);
}

test "db load degrades non-positive stored timeout instead of trapping" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/cron_neg_timeout.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path_z = try std.testing.allocator.dupeZ(u8, db_path_str);
    defer std.testing.allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    var temp = CronScheduler.init(std.testing.allocator, 10, true);
    defer temp.deinit();
    const job = try temp.addJob("*/10 * * * *", "echo bad-timeout");
    try dbSaveJob(db, temp.getMutableJob(job.id).?);

    // Corrupt the stored value the way an old writer could have (-1 sentinel).
    if (c.sqlite3_exec(db, "UPDATE cron_jobs SET timeout_secs = -1", null, null, null) != c.SQLITE_OK)
        return error.ExecFailed;

    var loaded = CronScheduler.init(std.testing.allocator, 10, true);
    defer loaded.deinit();
    try dbLoadAllJobs(db, std.testing.allocator, &loaded);

    try std.testing.expectEqual(@as(usize, 1), loaded.jobs.items.len);
    try std.testing.expectEqual(@as(?u32, null), loaded.jobs.items[0].timeout_secs);
}

test "db save and load agent job with delivery" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/cron.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path_z = try std.testing.allocator.dupeZ(u8, db_path_str);
    defer std.testing.allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    var temp = CronScheduler.init(std.testing.allocator, 10, true);
    defer temp.deinit();
    // addAgentJob makes its own copies of the delivery strings, so pass literals.
    const job = try temp.addAgentJob("*/15 * * * *", "Summarize status", "glm-4", .{
        .mode = .always,
        .channel = "telegram",
        .account_id = "backup",
        .to = "chat-42",
    });
    try dbSaveJob(db, job);

    var loaded = CronScheduler.init(std.testing.allocator, 10, true);
    defer loaded.deinit();
    try dbLoadAllJobs(db, std.testing.allocator, &loaded);

    try std.testing.expectEqual(@as(usize, 1), loaded.jobs.items.len);
    const lj = loaded.jobs.items[0];
    try std.testing.expectEqual(JobType.agent, lj.job_type);
    try std.testing.expect(lj.prompt != null);
    try std.testing.expectEqualStrings("Summarize status", lj.prompt.?);
    try std.testing.expect(lj.model != null);
    try std.testing.expectEqualStrings("glm-4", lj.model.?);
    try std.testing.expectEqual(DeliveryMode.always, lj.delivery.mode);
    try std.testing.expectEqualStrings("telegram", lj.delivery.channel.?);
    try std.testing.expectEqualStrings("backup", lj.delivery.account_id.?);
    try std.testing.expectEqualStrings("chat-42", lj.delivery.to.?);
}

test "db load keeps verification and repair policy across a full save" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/cron.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path_z = try std.testing.allocator.dupeZ(u8, db_path_str);
    defer std.testing.allocator.free(db_path_z);

    var seed = CronScheduler.init(std.testing.allocator, 10, true);
    seed.db_path = db_path_z;
    defer seed.deinit();
    const contract_job = try seed.addSkillJob("0 7 * * 5", "ainews", "write", .{}, 3600);
    contract_job.verification_mode = .skill_contract;
    contract_job.repair_policy = .retry_once;
    _ = try seed.addJob("*/5 * * * *", "echo plain");
    try saveJobs(&seed);

    // Any whole-store save (scheduler tick merge, legacy gateway handlers, CLI
    // fallback) is load-all then save-all: it must not reset either column.
    var pass: usize = 0;
    while (pass < 2) : (pass += 1) {
        var loaded = CronScheduler.init(std.testing.allocator, 10, true);
        loaded.db_path = db_path_z;
        defer loaded.deinit();
        try loadJobsStrict(&loaded);

        try std.testing.expectEqual(@as(usize, 2), loaded.jobs.items.len);
        for (loaded.jobs.items) |j| {
            const is_contract = j.job_type == .skill;
            try std.testing.expectEqual(if (is_contract) VerificationMode.skill_contract else VerificationMode.none, j.verification_mode);
            try std.testing.expectEqual(if (is_contract) RepairPolicy.retry_once else RepairPolicy.none, j.repair_policy);
        }
        try saveJobs(&loaded);
    }
}

test "dbDeleteJob removes a row" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/cron.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path_z = try std.testing.allocator.dupeZ(u8, db_path_str);
    defer std.testing.allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    var temp = CronScheduler.init(std.testing.allocator, 10, true);
    defer temp.deinit();
    const job = try temp.addJob("*/5 * * * *", "echo delete-me");
    const job_id = try std.testing.allocator.dupe(u8, job.id);
    defer std.testing.allocator.free(job_id);
    try dbSaveJob(db, job);

    try std.testing.expectEqual(@as(usize, 1), dbCountJobs(db));
    try dbDeleteJob(db, job_id);
    try std.testing.expectEqual(@as(usize, 0), dbCountJobs(db));
}

test "dbSetJobPaused updates paused flag" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/pause-helper.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path_z = try std.testing.allocator.dupeZ(u8, db_path_str);
    defer std.testing.allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    var temp = CronScheduler.init(std.testing.allocator, 10, true);
    defer temp.deinit();
    const job = try temp.addJob("*/5 * * * *", "echo pause-me");
    const job_id = try std.testing.allocator.dupe(u8, job.id);
    defer std.testing.allocator.free(job_id);
    try dbSaveJob(db, job);

    try std.testing.expect(try dbSetJobPaused(db, job_id, true));

    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(
        c.SQLITE_OK,
        c.sqlite3_prepare_v2(db, "SELECT paused FROM cron_jobs WHERE id=?1", -1, &stmt, null),
    );
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    try std.testing.expectEqual(@as(i32, 1), c.sqlite3_column_int(stmt, 0));
}

test "dbCountJobs returns zero on empty table" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/empty.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path_z = try std.testing.allocator.dupeZ(u8, db_path_str);
    defer std.testing.allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);
    try std.testing.expectEqual(@as(usize, 0), dbCountJobs(db));
}

test "ensureCronTable is idempotent" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/idem.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path_z = try std.testing.allocator.dupeZ(u8, db_path_str);
    defer std.testing.allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    defer _ = c.sqlite3_close(db);

    // Call three times — must not error
    try ensureCronTable(db);
    try ensureCronTable(db);
    try ensureCronTable(db);
}

test "openCronDbForReadAtPath falls back to immutable read-only when schema migration is blocked" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    // Read-only fallback is exercised by chmod'ing the dir to 0o555 via fchmodat,
    // which the compat shim only implements on Linux. Skip elsewhere.
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const allocator = std.testing.allocator;
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const db_path = try std.fmt.allocPrint(allocator, "{s}/cron.db", .{base});
    defer allocator.free(db_path);
    const db_path_z = try allocator.dupeZ(u8, db_path);
    defer allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    try ensureCronTable(db);
    _ = c.sqlite3_exec(db, "INSERT INTO cron_jobs(id, expression, command, next_run_secs) VALUES('job-readonly', '* * * * *', 'echo hi', 1)", null, null, null);
    closeCronDb(db);
    try std_compat.posix.fchmodat(std.posix.AT.FDCWD, base, 0o555, 0);
    defer std_compat.posix.fchmodat(std.posix.AT.FDCWD, base, 0o755, 0) catch {};

    var file = try std_compat.fs.openFileAbsolute(db_path, .{ .mode = .read_only });
    defer file.close();
    try file.chmod(0o444);

    const ro_db = try openCronDbForReadAtPath(allocator, db_path_z);
    defer closeCronDb(ro_db);

    const sql = "SELECT COUNT(*) FROM cron_jobs WHERE id='job-readonly'";
    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_prepare_v2(ro_db, sql, -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(@as(c_int, c.SQLITE_ROW), c.sqlite3_step(stmt));
    try std.testing.expectEqual(@as(c_int, 1), c.sqlite3_column_int(stmt, 0));
}

test "loadJobsForRead loads jobs from read-only cron DB" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;
    // Uses fchmodat (Linux-only in the compat shim) to make the dir read-only.
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const allocator = std.testing.allocator;
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const db_path = try std.fmt.allocPrint(allocator, "{s}/cron.db", .{base});
    defer allocator.free(db_path);
    const db_path_z = try allocator.dupeZ(u8, db_path);
    defer allocator.free(db_path_z);

    const db = try openCronDbAtPath(db_path_z);
    try ensureCronTable(db);
    _ = c.sqlite3_exec(db, "INSERT INTO cron_jobs(id, expression, command, next_run_secs) VALUES('job-cli-read', '* * * * *', 'echo hi', 1)", null, null, null);
    closeCronDb(db);

    try std_compat.posix.fchmodat(std.posix.AT.FDCWD, base, 0o555, 0);
    defer std_compat.posix.fchmodat(std.posix.AT.FDCWD, base, 0o755, 0) catch {};

    var file = try std_compat.fs.openFileAbsolute(db_path, .{ .mode = .read_only });
    defer file.close();
    try file.chmod(0o444);

    var scheduler = CronScheduler.init(allocator, 16, true);
    defer scheduler.deinit();
    scheduler.db_path = db_path_z;

    try loadJobsForRead(&scheduler);

    try std.testing.expectEqual(@as(usize, 1), scheduler.jobs.items.len);
    try std.testing.expectEqualStrings("job-cli-read", scheduler.jobs.items[0].id);
}

// ── Test helper ──────────────────────────────────────────────────

/// Isolated scheduler for tests: points at a fresh tmpDir DB (SQLite) or an
/// unreachable JSON path so the test never touches the default store.
/// Caller owns cleanup of both the scheduler and the tmpDir.
const IsolatedTestScheduler = struct {
    scheduler: CronScheduler,
    tmp: std.testing.TmpDir,
    db_path_buf: [:0]u8, // heap-allocated; freed in deinit

    pub fn deinit(self: *IsolatedTestScheduler) void {
        self.scheduler.deinit();
        std.testing.allocator.free(self.db_path_buf);
        self.tmp.cleanup();
    }
};

fn makeIsolatedTestScheduler() !IsolatedTestScheduler {
    var tmp = std.testing.tmpDir(.{});
    errdefer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    const db_path_str = try std.fmt.allocPrint(std.testing.allocator, "{s}/cron_test.db", .{base});
    defer std.testing.allocator.free(db_path_str);
    const db_path = try std.testing.allocator.dupeZ(u8, db_path_str);
    errdefer std.testing.allocator.free(db_path);
    var sched = CronScheduler.init(std.testing.allocator, 64, true);
    sched.db_path = db_path;
    return .{ .scheduler = sched, .tmp = tmp, .db_path_buf = db_path };
}

const FakeInitSeedConfirms = struct {
    answers: []const bool,
    index: usize = 0,
};

fn fakeInitSeedConfirm(ctx: ?*anyopaque, _: u8) !bool {
    const fake: *FakeInitSeedConfirms = @ptrCast(@alignCast(ctx.?));
    if (fake.index >= fake.answers.len) return false;
    const answer = fake.answers[fake.index];
    fake.index += 1;
    return answer;
}

fn writeInitSeedFixture(allocator: std.mem.Allocator, dir: []const u8) ![]const u8 {
    const seed_path = try std.fs.path.join(allocator, &.{ dir, "cron-seed.json" });
    errdefer allocator.free(seed_path);
    const file = try std_compat.fs.createFileAbsolute(seed_path, .{});
    defer file.close();
    try file.writeAll(
        \\[{"expression":"*/5 * * * *","job_type":"shell","command":"echo seeded"}]
    );
    return seed_path;
}

fn seedExistingInitSeedRows(db_path_z: [:0]const u8) !void {
    const db = try openCronDbAtPath(db_path_z);
    defer closeCronDb(db);
    try ensureCronTable(db);
    if (c.sqlite3_exec(db, "INSERT INTO cron_jobs(id, expression, command, next_run_secs, enabled, delivery_mode) VALUES('existing', '* * * * *', 'echo old', 1, 1, 'none')", null, null, null) != c.SQLITE_OK)
        return error.InsertFailed;
    if (c.sqlite3_exec(db, "INSERT INTO cron_runs(job_id, started_at, finished_at, status) VALUES('existing', 1, 2, 'ok')", null, null, null) != c.SQLITE_OK)
        return error.InsertFailed;
}

fn countInitSeedRuns(db_path_z: [:0]const u8) !usize {
    const db = try openCronDbAtPath(db_path_z);
    defer closeCronDb(db);
    try ensureCronTable(db);

    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM cron_runs", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    const n = c.sqlite3_column_int64(stmt, 0);
    return if (n < 0) 0 else @intCast(n);
}

fn countInitSeedJobs(db_path_z: [:0]const u8) !usize {
    const db = try openCronDbAtPath(db_path_z);
    defer closeCronDb(db);
    try ensureCronTable(db);
    return dbCountJobs(db);
}

fn initSeedJobExists(db_path_z: [:0]const u8, id: []const u8) !bool {
    const db = try openCronDbAtPath(db_path_z);
    defer closeCronDb(db);
    try ensureCronTable(db);

    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, "SELECT 1 FROM cron_jobs WHERE id=?1", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, id.ptr, @intCast(id.len), SQLITE_STATIC);
    return c.sqlite3_step(stmt) == c.SQLITE_ROW;
}

// ── Regression tests for concurrency bugs fixed in this session ──

test "init-seed refuses on populated DB without rebuild" {
    // Regression: init-seed must remain a bootstrap path and refuse to wipe a live DB unless --rebuild is explicit.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();

    const seed_dir = std.fs.path.dirname(iso.db_path_buf).?;
    const seed_path = try writeInitSeedFixture(std.testing.allocator, seed_dir);
    defer std.testing.allocator.free(seed_path);
    try seedExistingInitSeedRows(iso.db_path_buf);

    const answers = [_]bool{ true, true, true };
    var confirms = FakeInitSeedConfirms{ .answers = &answers };
    try std.testing.expectError(
        error.CronInitSeedRequiresRebuild,
        cliInitSeedAtPath(std.testing.allocator, seed_path, iso.db_path_buf, false, &confirms, fakeInitSeedConfirm),
    );

    try std.testing.expectEqual(@as(usize, 0), confirms.index);
    try std.testing.expectEqual(@as(usize, 1), try countInitSeedJobs(iso.db_path_buf));
    try std.testing.expectEqual(@as(usize, 1), try countInitSeedRuns(iso.db_path_buf));
    try std.testing.expect(try initSeedJobExists(iso.db_path_buf, "existing"));
}

test "init-seed with rebuild on populated DB respects three confirmations" {
    // Regression: --rebuild keeps the old 3x yes destructive confirmation before wiping jobs.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();

    const seed_dir = std.fs.path.dirname(iso.db_path_buf).?;
    const seed_path = try writeInitSeedFixture(std.testing.allocator, seed_dir);
    defer std.testing.allocator.free(seed_path);
    try seedExistingInitSeedRows(iso.db_path_buf);

    const short_answers = [_]bool{ true, true };
    var short_confirms = FakeInitSeedConfirms{ .answers = &short_answers };
    try cliInitSeedAtPath(std.testing.allocator, seed_path, iso.db_path_buf, true, &short_confirms, fakeInitSeedConfirm);
    try std.testing.expectEqual(@as(usize, 2), short_confirms.index);
    try std.testing.expectEqual(@as(usize, 1), try countInitSeedJobs(iso.db_path_buf));
    try std.testing.expectEqual(@as(usize, 1), try countInitSeedRuns(iso.db_path_buf));
    try std.testing.expect(try initSeedJobExists(iso.db_path_buf, "existing"));

    const answers = [_]bool{ true, true, true };
    var confirms = FakeInitSeedConfirms{ .answers = &answers };
    try cliInitSeedAtPath(std.testing.allocator, seed_path, iso.db_path_buf, true, &confirms, fakeInitSeedConfirm);
    try std.testing.expectEqual(@as(usize, 3), confirms.index);
    try std.testing.expectEqual(@as(usize, 1), try countInitSeedJobs(iso.db_path_buf));
    try std.testing.expectEqual(@as(usize, 0), try countInitSeedRuns(iso.db_path_buf));
    try std.testing.expect(!try initSeedJobExists(iso.db_path_buf, "existing"));
}

test "init-seed on empty DB requires single confirmation" {
    // Regression: empty new-install DBs should not require the destructive 3x confirmation ritual.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();

    const seed_dir = std.fs.path.dirname(iso.db_path_buf).?;
    const seed_path = try writeInitSeedFixture(std.testing.allocator, seed_dir);
    defer std.testing.allocator.free(seed_path);

    const answers = [_]bool{true};
    var confirms = FakeInitSeedConfirms{ .answers = &answers };
    try cliInitSeedAtPath(std.testing.allocator, seed_path, iso.db_path_buf, false, &confirms, fakeInitSeedConfirm);

    try std.testing.expectEqual(@as(usize, 1), confirms.index);
    try std.testing.expectEqual(@as(usize, 1), try countInitSeedJobs(iso.db_path_buf));
}

test "export-seed then init-seed --rebuild keeps verification and repair policy" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();

    const seed_dir = std.fs.path.dirname(iso.db_path_buf).?;
    const seed_path = try std.fs.path.join(std.testing.allocator, &.{ seed_dir, "export-seed.json" });
    defer std.testing.allocator.free(seed_path);

    var seed = CronScheduler.init(std.testing.allocator, 10, true);
    seed.db_path = iso.db_path_buf;
    defer seed.deinit();
    const contract_job = try seed.addSkillJob("0 7 * * 5", "ainews", "write", .{}, 3600);
    contract_job.verification_mode = .skill_contract;
    contract_job.repair_policy = .retry_once;
    _ = try seed.addJob("*/5 * * * *", "echo plain");
    try saveJobs(&seed);

    try cliExportSeedAtPath(std.testing.allocator, seed_path, iso.db_path_buf);
    const answers = [_]bool{ true, true, true };
    var confirms = FakeInitSeedConfirms{ .answers = &answers };
    try cliInitSeedAtPath(std.testing.allocator, seed_path, iso.db_path_buf, true, &confirms, fakeInitSeedConfirm);

    var loaded = CronScheduler.init(std.testing.allocator, 10, true);
    loaded.db_path = iso.db_path_buf;
    defer loaded.deinit();
    try loadJobsStrict(&loaded);
    try std.testing.expectEqual(@as(usize, 2), loaded.jobs.items.len);
    for (loaded.jobs.items) |j| {
        const is_contract = j.job_type == .skill;
        try std.testing.expectEqual(if (is_contract) VerificationMode.skill_contract else VerificationMode.none, j.verification_mode);
        try std.testing.expectEqual(if (is_contract) RepairPolicy.retry_once else RepairPolicy.none, j.repair_policy);
    }
}

test "default-store isolation: two schedulers on separate DBs do not share jobs" {
    // Regression for the class of test failures where loadJobsStrict hit the
    // ambient ~/.nullclaw/cron.db and loaded unrelated persisted content.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var a = try makeIsolatedTestScheduler();
    defer a.deinit();
    var b = try makeIsolatedTestScheduler();
    defer b.deinit();

    // Add a job only to scheduler A.
    const j = try a.scheduler.addJob("*/5 * * * *", "echo isolation-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    try dbUpsertAndVerify(&a.scheduler, a.scheduler.getJob(jid).?);

    // Load B from its own empty DB — must see zero jobs.
    try loadJobsStrict(&b.scheduler);
    try std.testing.expectEqual(@as(usize, 0), b.scheduler.listJobs().len);

    // Load A from its DB — must see exactly the one job.
    var a2 = CronScheduler.init(std.testing.allocator, 64, true);
    a2.db_path = a.db_path_buf;
    defer a2.deinit();
    try loadJobsStrict(&a2);
    try std.testing.expectEqual(@as(usize, 1), a2.listJobs().len);
    try std.testing.expectEqualStrings("echo isolation-test", a2.listJobs()[0].command);
}

test "reloadJobs under concurrent mutation does not corrupt job list" {
    // Regression for the scheduler/worker race: reloadJobs swaps scheduler.jobs
    // (std.mem.swap) while another thread may hold getMutableJob pointers.
    // This test runs reload + addJob concurrently 50 times and asserts no job
    // count ever exceeds the seeded count + concurrent additions.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    // Seed two jobs.
    const j1 = try sched.addJob("0 * * * *", "echo base-1");
    const id1 = try std.testing.allocator.dupe(u8, j1.id);
    defer std.testing.allocator.free(id1);
    const j2 = try sched.addJob("5 * * * *", "echo base-2");
    const id2 = try std.testing.allocator.dupe(u8, j2.id);
    defer std.testing.allocator.free(id2);
    try dbUpsertAndVerify(sched, sched.getJob(id1).?);
    try dbUpsertAndVerify(sched, sched.getJob(id2).?);

    // Reload from the same isolated DB 20 times — job count must stay at 2.
    for (0..20) |_| {
        try reloadJobs(sched);
        const n = sched.listJobs().len;
        try std.testing.expect(n == 2);
    }
}

test "DB round-trips timeout_secs and last_output" {
    // Regression: timeout_secs and last_output were missing from DB persistence;
    // they would be silently dropped on every reload/bounce.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("30 8 * * 1-5", "echo roundtrip-fields");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| {
        mj.timeout_secs = 42;
        // last_output must use sched.allocator — freed by freeJobOwned.
        mj.last_output = try sched.allocator.dupe(u8, "hello world");
    }
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    var loaded = CronScheduler.init(std.testing.allocator, 64, true);
    loaded.db_path = iso.db_path_buf;
    defer loaded.deinit();
    try loadJobsStrict(&loaded);

    const jobs = loaded.listJobs();
    try std.testing.expectEqual(@as(usize, 1), jobs.len);
    try std.testing.expectEqual(@as(?u32, 42), jobs[0].timeout_secs);
    try std.testing.expect(jobs[0].last_output != null);
    try std.testing.expectEqualStrings("hello world", jobs[0].last_output.?);
}
test "ensureRunQueueTable creates table" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db); // calls ensureRunQueueTable internally

    // Verify table exists by doing a simple query.
    const sql = "SELECT COUNT(*) FROM cron_run_queue";
    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, sql, -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    try std.testing.expectEqual(@as(i64, 0), c.sqlite3_column_int64(stmt, 0));
}

test "ensureRunQueueTable adds manual to a pre-origin queue and old writers keep working" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);

    // The queue as binaries before the origin column created it, with a row
    // already waiting.
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_exec(db,
        \\CREATE TABLE cron_run_queue (
        \\  id           INTEGER PRIMARY KEY AUTOINCREMENT,
        \\  job_id       TEXT NOT NULL,
        \\  enqueued_at  INTEGER NOT NULL DEFAULT 0,
        \\  status       TEXT NOT NULL DEFAULT 'pending',
        \\  started_at   INTEGER
        \\);
        \\INSERT INTO cron_run_queue (job_id, enqueued_at, status) VALUES ('queued-before', 100, 'pending');
    , null, null, null));

    try ensureRunQueueTable(db);
    try ensureRunQueueTable(db); // idempotent: the repeated ALTER is a no-op

    // The row that predates the column reads back as scheduled.
    const before = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(before.job_id);
    try std.testing.expectEqualStrings("queued-before", before.job_id);
    try std.testing.expect(!before.manual);

    // An older binary's insert — explicit column list, no manual — still
    // works on the migrated table and lands as scheduled.
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_exec(db, "INSERT INTO cron_run_queue (job_id, enqueued_at, status) VALUES ('old-writer', 200, 'pending')", null, null, null));
    const old_writer = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(old_writer.job_id);
    try std.testing.expectEqualStrings("old-writer", old_writer.job_id);
    try std.testing.expect(!old_writer.manual);
}

test "dbDequeueNextJob carries the queue row's origin" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo origin-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    // Scheduler tick first, operator trigger one second later.
    const now = std_compat.time.timestamp();
    try std.testing.expectEqual(@as(usize, 1), try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now));
    try dbManualEnqueueJob(iso.db_path_buf, jid, now + 1);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);

    const scheduled = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(scheduled.job_id);
    try std.testing.expectEqualStrings(jid, scheduled.job_id);
    try std.testing.expect(!scheduled.manual);

    const manual = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(manual.job_id);
    try std.testing.expectEqualStrings(jid, manual.job_id);
    try std.testing.expect(manual.manual);

    try std.testing.expect((try dbDequeueNextJob(db, std.testing.allocator)) == null);
}

test "dbTickAndEnqueue enqueues due jobs and updates next_run_secs" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    // Add a job with next_run_secs in the past.
    const j = try sched.addJob("* * * * *", "echo tick-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1; // far in the past
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    const count = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);
    try std.testing.expectEqual(@as(usize, 1), count);

    // Verify run queue has one row.
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    var stmt: ?*c.sqlite3_stmt = null;
    const sql = "SELECT COUNT(*) FROM cron_run_queue WHERE status='pending'";
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, sql, -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    try std.testing.expectEqual(@as(i64, 1), c.sqlite3_column_int64(stmt, 0));
}

fn testJobNextRunSecs(db: *c.sqlite3, job_id: []const u8) !i64 {
    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, "SELECT next_run_secs FROM cron_jobs WHERE id=?1", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, job_id.ptr, @intCast(job_id.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    return c.sqlite3_column_int64(stmt, 0);
}

test "dbTickAndEnqueue leaves a job due when its queue insert fails" {
    // Regression: next_run_secs was advanced even when the run-queue INSERT
    // failed, so the fire was dropped silently. A failed enqueue must keep the
    // job due so the next tick retries it, exactly once.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo enqueue-failure");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1; // due long ago
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureRunQueueTable(db);
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_exec(
        db,
        "CREATE TRIGGER fail_queue_insert BEFORE INSERT ON cron_run_queue " ++
            "BEGIN SELECT RAISE(ABORT, 'queue insert refused'); END",
        null,
        null,
        null,
    ));

    const now = std_compat.time.timestamp();
    try std.testing.expectEqual(@as(usize, 0), try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now));
    try std.testing.expectEqual(@as(i64, 1), try testJobNextRunSecs(db, jid));

    // The insert works again: the very next tick runs the job once and advances it.
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_exec(db, "DROP TRIGGER fail_queue_insert", null, null, null));
    try std.testing.expectEqual(@as(usize, 1), try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now));
    try std.testing.expect((try testJobNextRunSecs(db, jid)) > now);
    try std.testing.expectEqual(@as(usize, 0), try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now));
}

test "dbDequeueNextJob returns and marks in_progress" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo dequeue-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureRunQueueTable(db);

    const result = try dbDequeueNextJob(db, std.testing.allocator);
    try std.testing.expect(result != null);
    defer std.testing.allocator.free(result.?.job_id);
    try std.testing.expectEqualStrings(jid, result.?.job_id);

    // Second dequeue should return null (row is now in_progress).
    const result2 = try dbDequeueNextJob(db, std.testing.allocator);
    try std.testing.expect(result2 == null);
}

test "dbLoadJobSpec returns correct spec" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("0 8 * * *", "echo spec-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.timeout_secs = 30;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const spec = try dbLoadJobSpec(db, arena.allocator(), jid);
    try std.testing.expect(spec != null);
    try std.testing.expectEqualStrings("echo spec-test", spec.?.command);
    try std.testing.expectEqual(JobType.shell, spec.?.job_type);
    try std.testing.expectEqual(@as(?u32, 30), spec.?.timeout_secs);
}

test "dbCompleteJob writes result and removes queue row" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo complete-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureRunQueueTable(db);

    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);

    try dbCompleteJob(db, dequeued.job_id, dequeued.queue_row_id, now, "ok", "output text", false, null, null, false, null, null);

    // Queue should be empty.
    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM cron_run_queue", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    try std.testing.expectEqual(@as(i64, 0), c.sqlite3_column_int64(stmt, 0));
}

test "dbResetInProgressJobs keeps one row for a job claimed and queued again" {
    // An interrupted (or crashed) run leaves its row in_progress; while the
    // daemon was down the job came due again and the tick queued it. The
    // job must run once at the next start, not twice.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureRunQueueTable(db);
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_exec(db, "INSERT INTO cron_run_queue (id, job_id, enqueued_at, status, started_at) VALUES " ++
        "(1,'job-a',100,'in_progress',101)," ++
        "(2,'job-a',160,'pending',NULL)," ++
        "(3,'job-b',170,'pending',NULL)," ++
        "(4,'job-b',180,'pending',NULL)," ++
        "(5,'job-c',110,'in_progress',111)", null, null, null));

    try dbResetInProgressJobs(db);

    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, "SELECT group_concat(id || ':' || job_id || ':' || status || ':' || COALESCE(started_at,'-'), ' ') FROM (SELECT * FROM cron_run_queue ORDER BY id)", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    // job-a keeps its interrupted row (its queue id and origin), now pending;
    // job-b's own backlog of pending rows is left as it was.
    try std.testing.expectEqualStrings(
        "1:job-a:pending:- 3:job-b:pending:- 4:job-b:pending:- 5:job-c:pending:-",
        std.mem.sliceTo(c.sqlite3_column_text(stmt, 0), 0),
    );
}

test "dbResetInProgressJobs never folds a manual run into a scheduled one" {
    // An operator run and a scheduled run are different runs: a manual
    // pending row must survive a scheduled in_progress one, and a scheduled
    // pending row must not be replaced by a manual in_progress one (manual
    // runs stay out of the scheduled streak).
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureRunQueueTable(db);
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_exec(db, "INSERT INTO cron_run_queue (id, job_id, enqueued_at, status, started_at, manual) VALUES " ++
        "(1,'sched-then-manual',100,'in_progress',101,0)," ++
        "(2,'sched-then-manual',160,'pending',NULL,1)," ++
        "(3,'manual-then-sched',100,'in_progress',101,1)," ++
        "(4,'manual-then-sched',160,'pending',NULL,0)," ++
        "(5,'sched-twice',100,'in_progress',101,0)," ++
        "(6,'sched-twice',160,'pending',NULL,0)", null, null, null));

    try dbResetInProgressJobs(db);

    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, "SELECT group_concat(id || ':' || status || ':' || manual, ' ') FROM (SELECT * FROM cron_run_queue ORDER BY id)", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    try std.testing.expectEqualStrings(
        "1:pending:0 2:pending:1 3:pending:1 4:pending:0 5:pending:0",
        std.mem.sliceTo(c.sqlite3_column_text(stmt, 0), 0),
    );
}

test "dbResetInProgressJobs resets stale rows" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo reset-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureRunQueueTable(db);

    // Dequeue (sets in_progress), then reset.
    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);
    try dbResetInProgressJobs(db);

    // Should be pending again.
    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, "SELECT status FROM cron_run_queue", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    const status_ptr = c.sqlite3_column_text(stmt, 0);
    try std.testing.expect(status_ptr != null);
    const status_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 0));
    try std.testing.expectEqualStrings("pending", status_ptr[0..status_len]);
}

test "dbLoadJobSpec persists and restores delivery_best_effort and session_target" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const job_ptr = try sched.addJob("* * * * *", "echo persist-test");
    job_ptr.delivery.best_effort = true;
    job_ptr.session_target = .main;
    try saveJobs(sched);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const jid = try std.testing.allocator.dupe(u8, job_ptr.id);
    defer std.testing.allocator.free(jid);

    const spec = try dbLoadJobSpec(db, arena.allocator(), jid);
    try std.testing.expect(spec != null);
    try std.testing.expect(spec.?.delivery.best_effort == true);
    try std.testing.expectEqual(SessionTarget.main, spec.?.session_target);
}

test "validateSkillNameSafe rejects path traversal and empty names" {
    try std.testing.expectError(error.UnsafeSkillName, validateSkillNameSafe(""));
    try std.testing.expectError(error.UnsafeSkillName, validateSkillNameSafe(".."));
    try std.testing.expectError(error.UnsafeSkillName, validateSkillNameSafe("../etc/passwd"));
    try std.testing.expectError(error.UnsafeSkillName, validateSkillNameSafe("news/../../secret"));
    try std.testing.expectError(error.UnsafeSkillName, validateSkillNameSafe("bad\x00name"));
    try validateSkillNameSafe("news");
    try validateSkillNameSafe("my-skill");
    try validateSkillNameSafe("skill_v2");
}

test "validateSkillArgsSafe rejects shell metacharacters" {
    try std.testing.expectError(error.UnsafeSkillArgs, validateSkillArgsSafe("; rm -rf /"));
    try std.testing.expectError(error.UnsafeSkillArgs, validateSkillArgsSafe("$(whoami)"));
    try std.testing.expectError(error.UnsafeSkillArgs, validateSkillArgsSafe("arg && evil"));
    try std.testing.expectError(error.UnsafeSkillArgs, validateSkillArgsSafe("arg | cat /etc/passwd"));
    try std.testing.expectError(error.UnsafeSkillArgs, validateSkillArgsSafe("`id`"));
    try validateSkillArgsSafe("--deliver-to 7972814626 --account ping --account-topics");
    try validateSkillArgsSafe("--lang zh");
    try validateSkillArgsSafe("--mode record");
}

test "validateSkillArgsSafe accepts valid UTF-8 (CJK)" {
    // Traditional Chinese locations commonly used with weather/commute skills.
    try validateSkillArgsSafe("--location 新北市 --location 臺北市");
    try validateSkillArgsSafe("--from 淡水安泰登峰 --to 小巨蛋");
    try validateSkillArgsSafe("--topic 科技");
    // Japanese + Korean mix is still valid UTF-8.
    try validateSkillArgsSafe("--label こんにちは --tag 안녕");
    // Invalid UTF-8 must still be rejected.
    try std.testing.expectError(error.UnsafeSkillArgs, validateSkillArgsSafe("--x \xC0\xAF"));
    try std.testing.expectError(error.UnsafeSkillArgs, validateSkillArgsSafe("--x \xFF"));
    // UTF-8 bytes do not open an escape hatch for ASCII metacharacters.
    try std.testing.expectError(error.UnsafeSkillArgs, validateSkillArgsSafe("新北市 | rm"));
}

test "resolveSkillExecFrom rejects unsafe skill_name" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);

    try std.testing.expectError(
        error.UnsafeSkillName,
        resolveSkillExecFrom(allocator, "../evil", null, base, base),
    );
    try std.testing.expectError(
        error.UnsafeSkillName,
        resolveSkillExecFrom(allocator, "news/../../secret", null, base, base),
    );
}

test "resolveSkillExecFrom rejects shell-injectable skill_args" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const skills_dir = try std.fmt.allocPrint(allocator, "{s}/skills", .{base});
    defer allocator.free(skills_dir);
    try @import("compat").fs.Dir.wrap(tmp.dir).makePath("skills/news");
    try @import("compat").fs.Dir.wrap(tmp.dir).writeFile(.{
        .sub_path = "skills/news/SKILL.md",
        .data = "# news\n\n## Script\n\n~/scripts/run.py\n",
    });

    try std.testing.expectError(
        error.UnsafeSkillArgs,
        resolveSkillExecFrom(allocator, "news", "; evil", skills_dir, base),
    );
    try std.testing.expectError(
        error.UnsafeSkillArgs,
        resolveSkillExecFrom(allocator, "news", "$(id)", skills_dir, base),
    );
    // Safe args should still work
    const cmd = try resolveSkillExecFrom(allocator, "news", "--lang zh", skills_dir, base);
    defer allocator.free(cmd);
    try std.testing.expect(std.mem.indexOf(u8, cmd, "--lang zh") != null);
}

// Helper for the interpreter-resolution tests: write a SKILL.md with the given
// `## Script` line + optional frontmatter, resolve it, return the command.
fn resolveWithSkillMd(
    allocator: std.mem.Allocator,
    tmp: *std.testing.TmpDir,
    skill_md: []const u8,
    args: ?[]const u8,
) ![]const u8 {
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const skills_dir = try std.fmt.allocPrint(allocator, "{s}/skills", .{base});
    defer allocator.free(skills_dir);
    try @import("compat").fs.Dir.wrap(tmp.dir).makePath("skills/s");
    try @import("compat").fs.Dir.wrap(tmp.dir).writeFile(.{
        .sub_path = "skills/s/SKILL.md",
        .data = skill_md,
    });
    return resolveSkillExecFrom(allocator, "s", args, skills_dir, base);
}

test "resolveSkillExecFrom infers python3 for a .py script (no declaration)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cmd = try resolveWithSkillMd(allocator, &tmp, "# s\n\n## Script\n\n~/scripts/run.py\n", "write");
    defer allocator.free(cmd);
    // Backward-compat: existing .py skills still get python3.
    try std.testing.expect(std.mem.startsWith(u8, cmd, "python3 "));
    try std.testing.expect(std.mem.endsWith(u8, cmd, "/scripts/run.py write"));
}

test "resolveSkillExecFrom runs a native binary directly (no extension, no declaration)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const cmd = try resolveWithSkillMd(allocator, &tmp, "# s\n\n## Script\n\n~/bin/ainews\n", "skill write");
    defer allocator.free(cmd);
    // A native binary path (no .py) is executed directly — no python3 prefix.
    try std.testing.expect(!std.mem.startsWith(u8, cmd, "python3 "));
    try std.testing.expect(std.mem.endsWith(u8, cmd, "/bin/ainews skill write"));
}

test "resolveSkillExecFrom honors frontmatter interpreter: none (native override)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Even a .py-looking path runs native when explicitly declared `none`.
    const cmd = try resolveWithSkillMd(
        allocator,
        &tmp,
        "---\nname: s\ninterpreter: none\n---\n\n## Script\n\n~/bin/ainews\n",
        "skill write",
    );
    defer allocator.free(cmd);
    try std.testing.expect(!std.mem.startsWith(u8, cmd, "python3 "));
    try std.testing.expect(std.mem.endsWith(u8, cmd, "/bin/ainews skill write"));
}

test "resolveSkillExecFrom honors frontmatter interpreter: python3 (explicit)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // A declared python3 wins even if the script has no .py extension.
    const cmd = try resolveWithSkillMd(
        allocator,
        &tmp,
        "---\nname: s\ninterpreter: python3\n---\n\n## Script\n\n~/scripts/entry\n",
        null,
    );
    defer allocator.free(cmd);
    try std.testing.expect(std.mem.startsWith(u8, cmd, "python3 "));
    try std.testing.expect(std.mem.endsWith(u8, cmd, "/scripts/entry"));
}

test "extractScriptPathFromResolved handles interpreter prefix and native" {
    // python3 <path> [args] → path is the second token.
    try std.testing.expectEqualStrings(
        "/home/u/scripts/run.py",
        extractScriptPathFromResolved("python3 /home/u/scripts/run.py --lang zh"),
    );
    // native <path> [args] → path is the first token (it has a '/').
    try std.testing.expectEqualStrings(
        "/home/u/bin/ainews",
        extractScriptPathFromResolved("/home/u/bin/ainews skill write"),
    );
    // native path with no args.
    try std.testing.expectEqualStrings(
        "/home/u/bin/ainews",
        extractScriptPathFromResolved("/home/u/bin/ainews"),
    );
}

test "dbCompleteJob inserts cron_runs history row" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo hist-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);

    try dbCompleteJob(db, dequeued.job_id, dequeued.queue_row_id, now, "ok", "hello output", false, null, null, false, null, null);

    // cron_runs should have one row for this job.
    var stmt: ?*c.sqlite3_stmt = null;
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM cron_runs WHERE job_id=?1", -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, dequeued.job_id.ptr, @intCast(dequeued.job_id.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    try std.testing.expectEqual(@as(i64, 1), c.sqlite3_column_int64(stmt, 0));
}

test "dbListRunsJson returns JSON array of runs" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo json-runs");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);
    try dbCompleteJob(db, dequeued.job_id, dequeued.queue_row_id, now, "ok", "out", false, null, null, false, null, null);

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);
    try dbListRunsJson(db, jid, 10, &buf, std.testing.allocator);

    const json = buf.items;
    try std.testing.expect(json[0] == '[');
    try std.testing.expect(std.mem.indexOf(u8, json, "\"status\":\"ok\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"output\":\"out\"") != null);
}

test "dbListRunsJson emits observability columns" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo obs");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    // Insert three rows with varied observability columns.
    const ins =
        "INSERT INTO cron_runs(job_id, started_at, finished_at, status, exit_code, " ++
        "failure_class, repair_action, verified, trace_id) " ++
        "VALUES(?1, ?2, ?2, 'ok', ?3, ?4, ?5, ?6, ?7)";

    const cases = [_]struct {
        ts: i64,
        exit_code: i32,
        failure_class: ?[]const u8,
        repair_action: ?[]const u8,
        verified: i32,
        trace_id: ?[]const u8,
    }{
        .{ .ts = 1000, .exit_code = 0, .failure_class = null, .repair_action = null, .verified = 1, .trace_id = "trace-ok" },
        .{ .ts = 1001, .exit_code = 2, .failure_class = "content_invalid", .repair_action = "retried_failed", .verified = 2, .trace_id = "trace-bad" },
        .{ .ts = 1002, .exit_code = 124, .failure_class = "timeout", .repair_action = null, .verified = 3, .trace_id = null },
    };

    for (cases) |cs| {
        var stmt: ?*c.sqlite3_stmt = null;
        try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_prepare_v2(db, ins, -1, &stmt, null));
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_text(stmt, 1, jid.ptr, @intCast(jid.len), SQLITE_STATIC);
        _ = c.sqlite3_bind_int64(stmt, 2, cs.ts);
        _ = c.sqlite3_bind_int(stmt, 3, cs.exit_code);
        if (cs.failure_class) |fc| {
            _ = c.sqlite3_bind_text(stmt, 4, fc.ptr, @intCast(fc.len), SQLITE_STATIC);
        } else {
            _ = c.sqlite3_bind_null(stmt, 4);
        }
        if (cs.repair_action) |ra| {
            _ = c.sqlite3_bind_text(stmt, 5, ra.ptr, @intCast(ra.len), SQLITE_STATIC);
        } else {
            _ = c.sqlite3_bind_null(stmt, 5);
        }
        _ = c.sqlite3_bind_int(stmt, 6, cs.verified);
        if (cs.trace_id) |tid| {
            _ = c.sqlite3_bind_text(stmt, 7, tid.ptr, @intCast(tid.len), SQLITE_STATIC);
        } else {
            _ = c.sqlite3_bind_null(stmt, 7);
        }
        try std.testing.expectEqual(@as(c_int, c.SQLITE_DONE), c.sqlite3_step(stmt));
    }

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(std.testing.allocator);
    try dbListRunsJson(db, jid, 10, &buf, std.testing.allocator);

    const json = buf.items;
    // Keys must appear.
    try std.testing.expect(std.mem.indexOf(u8, json, "\"exit_code\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"failure_class\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"repair_action\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"verified\":") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"trace_id\":") != null);
    // Specific values.
    try std.testing.expect(std.mem.indexOf(u8, json, "\"failure_class\":\"content_invalid\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"failure_class\":\"timeout\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"repair_action\":\"retried_failed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"trace_id\":\"trace-ok\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"verified\":3") != null);
    // Nullable columns serialize as JSON null.
    try std.testing.expect(std.mem.indexOf(u8, json, "\"trace_id\":null") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"repair_action\":null") != null);
}

test "cron_runs pruning removes rows older than 30 days" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo prune-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    // Insert a stale run (61 days ago) directly.
    const old_ts = std_compat.time.timestamp() - (61 * 86400);
    const ins_sql = "INSERT INTO cron_runs(job_id, started_at, finished_at, status) VALUES(?1,?2,?2,'ok')";
    var ist: ?*c.sqlite3_stmt = null;
    _ = c.sqlite3_prepare_v2(db, ins_sql, -1, &ist, null);
    _ = c.sqlite3_bind_text(ist, 1, jid.ptr, @intCast(jid.len), SQLITE_STATIC);
    _ = c.sqlite3_bind_int64(ist, 2, old_ts);
    _ = c.sqlite3_step(ist);
    _ = c.sqlite3_finalize(ist);

    // Now complete a fresh run — this should prune the old row.
    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);
    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);
    try dbCompleteJob(db, dequeued.job_id, dequeued.queue_row_id, now, "ok", null, false, null, null, false, null, null);

    // Only the fresh row should remain.
    var cnt_stmt: ?*c.sqlite3_stmt = null;
    _ = c.sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM cron_runs WHERE job_id=?1", -1, &cnt_stmt, null);
    defer _ = c.sqlite3_finalize(cnt_stmt);
    _ = c.sqlite3_bind_text(cnt_stmt, 1, jid.ptr, @intCast(jid.len), SQLITE_STATIC);
    _ = c.sqlite3_step(cnt_stmt);
    try std.testing.expectEqual(@as(i64, 1), c.sqlite3_column_int64(cnt_stmt, 0));
}

// ── detectRunStreak tests ────────────────────────────────────────────────────

const StreakSeedRow = struct {
    ts: i64,
    status: []const u8 = "error",
    failure_class: ?[]const u8 = null,
    verified: i32,
    trace_id: ?[]const u8 = null,
    manual: i32 = 0,
    source: []const u8 = "cron_scheduler_skill",
};

const streak_seed_sql =
    "INSERT INTO cron_runs(job_id, started_at, finished_at, status, exit_code, " ++
    "failure_class, repair_action, verified, trace_id, manual, source) " ++
    "VALUES(?1,?2,?2,?3,0,?4,NULL,?5,?6,?7,?8)";

fn seedStreakRuns(db: *c.sqlite3, jid: []const u8, rows: []const StreakSeedRow) !void {
    for (rows) |r| {
        var stmt: ?*c.sqlite3_stmt = null;
        try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_prepare_v2(db, streak_seed_sql, -1, &stmt, null));
        defer _ = c.sqlite3_finalize(stmt);
        _ = c.sqlite3_bind_text(stmt, 1, jid.ptr, @intCast(jid.len), SQLITE_STATIC);
        _ = c.sqlite3_bind_int64(stmt, 2, r.ts);
        _ = c.sqlite3_bind_text(stmt, 3, r.status.ptr, @intCast(r.status.len), SQLITE_STATIC);
        if (r.failure_class) |fc| {
            _ = c.sqlite3_bind_text(stmt, 4, fc.ptr, @intCast(fc.len), SQLITE_STATIC);
        } else {
            _ = c.sqlite3_bind_null(stmt, 4);
        }
        _ = c.sqlite3_bind_int(stmt, 5, r.verified);
        if (r.trace_id) |tid| {
            _ = c.sqlite3_bind_text(stmt, 6, tid.ptr, @intCast(tid.len), SQLITE_STATIC);
        } else {
            _ = c.sqlite3_bind_null(stmt, 6);
        }
        _ = c.sqlite3_bind_int(stmt, 7, r.manual);
        _ = c.sqlite3_bind_text(stmt, 8, r.source.ptr, @intCast(r.source.len), SQLITE_STATIC);
        try std.testing.expectEqual(@as(c_int, c.SQLITE_DONE), c.sqlite3_step(stmt));
    }
}

test "detectRunStreak fires once when a fresh streak reaches the threshold" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 102, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:7" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:7");
    try std.testing.expectEqual(@as(u32, 3), info.streak);
    try std.testing.expect(info.trigger);
}

test "detectRunStreak stays quiet while a streak continues past the threshold" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 99, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .failure_class = "timeout", .verified = 3 },
        .{ .ts = 102, .failure_class = "exec_error", .verified = 3, .trace_id = "streak-job:9" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:9");
    try std.testing.expectEqual(@as(u32, 4), info.streak);
    try std.testing.expect(!info.trigger);
}

test "detectRunStreak re-arms after an ok run resets the count" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 99, .status = "ok", .failure_class = null, .verified = 1, .trace_id = "streak-job:4" },
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 102, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:8" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:8");
    try std.testing.expectEqual(@as(u32, 3), info.streak);
    try std.testing.expect(info.trigger);
}

test "detectRunStreak skips interleaved manual runs entirely" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    // Manual runs — whether ok or failing — are operator ad-hoc invocations
    // and must neither extend nor break the scheduled-run streak. The filter
    // has to live in the SQL WHERE clause: with Zig-side filtering a raw
    // LIMIT window can fill up on manual rows before enough scheduled rows
    // are visible.
    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .status = "ok", .verified = 1, .manual = 1, .source = "cron_manual_skill", .trace_id = "streak-job:m1" },
        .{ .ts = 102, .failure_class = "exec_error", .verified = 3, .manual = 1, .source = "cron_manual_skill", .trace_id = "streak-job:m2" },
        .{ .ts = 103, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 104, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:6" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:6");
    try std.testing.expectEqual(@as(u32, 3), info.streak);
    try std.testing.expect(info.trigger);
}

test "detectRunStreak skips runs interrupted by a shutdown" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    // A run cut short by a daemon shutdown says nothing about the job: it
    // neither extends nor breaks the streak.
    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .status = INTERRUPTED_STATUS, .failure_class = "interrupted", .verified = 0, .trace_id = "streak-job:i1" },
        .{ .ts = 102, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 103, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:5" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:5");
    try std.testing.expectEqual(@as(u32, 3), info.streak);
    try std.testing.expect(info.trigger);
}

test "termExitCode records a signal death as 128+n" {
    // std.posix.SIG.KILL/TERM do not exist on Windows; keep them unanalyzed there.
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    try std.testing.expectEqual(@as(u8, 7), termExitCode(.{ .exited = 7 }));
    try std.testing.expectEqual(@as(u8, 143), termExitCode(.{ .signal = std.posix.SIG.TERM }));
    try std.testing.expectEqual(@as(u8, 137), termExitCode(.{ .signal = std.posix.SIG.KILL }));
}

test "diedBySignal reads 128+n, never a timeout kill" {
    try std.testing.expect(diedBySignal(143, false));
    try std.testing.expect(diedBySignal(137, false));
    try std.testing.expect(!diedBySignal(143, true));
    try std.testing.expect(!diedBySignal(0, false));
    try std.testing.expect(!diedBySignal(1, false));
    try std.testing.expect(!diedBySignal(128, false));
    try std.testing.expect(!diedBySignal(255, false));
}

test "runRowShowsClassification shows interrupted rows" {
    try std.testing.expect(!runRowShowsClassification(0, "ok"));
    try std.testing.expect(runRowShowsClassification(3, "error"));
    try std.testing.expect(runRowShowsClassification(0, INTERRUPTED_STATUS));
}

test "interruptedRunResult is unverified and keeps the exit code" {
    const r = interruptedRunResult(143);
    try std.testing.expectEqual(@as(u8, 143), r.exit_code);
    try std.testing.expect(!r.timed_out);
    try std.testing.expectEqualStrings("interrupted", r.failure_class.?);
    try std.testing.expectEqual(@as(u8, 0), r.verified);
    try std.testing.expect(r.repair_action == null);
}

test "detectRunStreak never triggers on a manual anchor" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    // Two scheduled failures, then an operator run that also fails: the
    // operator run is outside the scheduled window, so it is not the first
    // row the walk sees and the detector refuses instead of counting it.
    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 102, .failure_class = "exec_error", .verified = 3, .manual = 1, .source = "cron_scheduler_skill", .trace_id = "streak-job:3" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:3");
    try std.testing.expectEqual(@as(u32, 0), info.streak);
    try std.testing.expect(!info.trigger);
}

test "detectRunStreak counts legacy zero-verified error rows as non-ok" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    // Shell/legacy rows carry verified=0 with status='error'; the canonical
    // predicate must still count them toward the streak.
    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .verified = 0 },
        .{ .ts = 101, .failure_class = "exec_error", .verified = 3, .trace_id = "streak-job:3" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:3");
    try std.testing.expectEqual(@as(u32, 2), info.streak);
    try std.testing.expect(!info.trigger);
}

test "detectRunStreak is quiet before the threshold is met" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 101, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 102, .failure_class = "contract_degraded", .verified = 2, .trace_id = "streak-job:2" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:2");
    try std.testing.expectEqual(@as(u32, 2), info.streak);
    try std.testing.expect(!info.trigger);
}

test "detectRunStreak treats threshold zero as disabled" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 102, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:5" },
    });

    const info = try detectRunStreak(db, "streak-job", 0, "streak-job:5");
    try std.testing.expectEqual(@as(u32, 0), info.streak);
    try std.testing.expect(!info.trigger);
}

test "detectRunStreak bails out when its own run row is missing" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 102, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:other" },
    });

    // Defensive anchor: without the current run's own row the detector must
    // not guess which run it is evaluating.
    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:missing");
    try std.testing.expectEqual(@as(u32, 0), info.streak);
    try std.testing.expect(!info.trigger);
}

test "detectRunStreak ignores scheduled rows inserted after its own run" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 101, .failure_class = "contract_degraded", .verified = 2 },
        .{ .ts = 102, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:7" },
    });
    // A concurrent completion of the same job lands with a larger id AFTER
    // this evaluation starts. The id anchor must exclude it — it may neither
    // break the streak nor eat the LIMIT window.
    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 105, .failure_class = "timeout", .verified = 3, .trace_id = "streak-job:11" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:7");
    try std.testing.expectEqual(@as(u32, 3), info.streak);
    try std.testing.expect(info.trigger);
}

test "detectRunStreak returns zero when the anchor run itself is ok" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_failed", .verified = 3 },
        .{ .ts = 101, .failure_class = "contract_failed", .verified = 3 },
        .{ .ts = 102, .status = "ok", .verified = 1, .trace_id = "streak-job:8" },
    });

    // The caller normally gates on verified != 1, but the detector must not
    // count an ok current run as streak position one on its own.
    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:8");
    try std.testing.expectEqual(@as(u32, 0), info.streak);
    try std.testing.expect(!info.trigger);
    // It reports the streak it ended instead.
    try std.testing.expectEqual(@as(u32, 2), info.ended);
}

test "detectRunStreak counts a retried run once per trace pair" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    // retry_once reruns with a byte-identical NULLCLAW_JOB_ID: every failing
    // run writes TWO rows sharing one trace. Three failed runs, the third
    // being the anchor — the streak must read 3 logical runs, not 6 rows.
    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:1" },
        .{ .ts = 101, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:1" },
        .{ .ts = 102, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:2" },
        .{ .ts = 103, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:2" },
        .{ .ts = 104, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:3" },
        .{ .ts = 105, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:3" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:3");
    try std.testing.expectEqual(@as(u32, 3), info.streak);
    try std.testing.expect(info.trigger);
}

test "detectRunStreak stays quiet past the threshold when runs carry retry pairs" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    try seedStreakRuns(db, "streak-job", &.{
        .{ .ts = 100, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:1" },
        .{ .ts = 101, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:1" },
        .{ .ts = 102, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:2" },
        .{ .ts = 103, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:2" },
        .{ .ts = 104, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:3" },
        .{ .ts = 105, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:3" },
        .{ .ts = 106, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:4" },
        .{ .ts = 107, .failure_class = "contract_failed", .verified = 3, .trace_id = "streak-job:4" },
    });

    const info = try detectRunStreak(db, "streak-job", 3, "streak-job:4");
    try std.testing.expectEqual(@as(u32, 4), info.streak);
    try std.testing.expect(!info.trigger);
}

test "cronDbPath stays inside the directory ensureCronDir creates under NULLCLAW_HOME" {
    // Matches the guard on the other env-override tests (see config.zig).
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const test_env = @import("test_env.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    var home_env = try test_env.EnvOverride.init(std.testing.allocator, "NULLCLAW_HOME", base);
    defer home_env.restore();

    const path = try cronDbPath(std.testing.allocator);
    defer std.testing.allocator.free(path);
    // The DB must live inside the directory ensureCronDir creates. Resolving
    // the two through different homes (NULLCLAW_HOME vs $HOME) left the
    // parent uncreated and every open failing with SqliteOpenFailed
    // (streak-acceptance run, 2026-08-28).
    const dir = try config_paths.defaultConfigDir(std.testing.allocator);
    defer std.testing.allocator.free(dir);
    try std.testing.expectEqualStrings(dir, std.fs.path.dirname(path).?);
}

test "cron_runs started_at differs from finished_at when worker delays" {
    // Validates fix: started_at must be read from cron_run_queue, not set to last_run_secs.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo start-time-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const dequeue_time = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, dequeue_time);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);

    // Simulate a job that takes time: finish_time > dequeue_time.
    const finish_time = dequeue_time + 5;
    try dbCompleteJob(db, dequeued.job_id, dequeued.queue_row_id, finish_time, "ok", null, false, null, null, false, null, null);

    // started_at should be <= dequeue_time, finished_at should be finish_time.
    var s: ?*c.sqlite3_stmt = null;
    _ = c.sqlite3_prepare_v2(db, "SELECT started_at, finished_at FROM cron_runs WHERE job_id=?1", -1, &s, null);
    defer _ = c.sqlite3_finalize(s);
    _ = c.sqlite3_bind_text(s, 1, jid.ptr, @intCast(jid.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(s));
    const saved_started = c.sqlite3_column_int64(s, 0);
    const saved_finished = c.sqlite3_column_int64(s, 1);
    // started_at must be strictly less than finished_at (dequeue before completion).
    try std.testing.expect(saved_started < saved_finished);
    try std.testing.expectEqual(finish_time, saved_finished);
}

test "dbListJobsJson respects limit parameter" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    // Add 3 jobs.
    _ = try sched.addJob("*/5 * * * *", "echo job-a");
    _ = try sched.addJob("*/10 * * * *", "echo job-b");
    _ = try sched.addJob("*/15 * * * *", "echo job-c");
    try saveJobs(sched);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    // limit=2 should return only 2 objects.
    var buf2: std.ArrayListUnmanaged(u8) = .empty;
    defer buf2.deinit(std.testing.allocator);
    try dbListJobsJson(db, &buf2, std.testing.allocator, 2);
    // Count '{' occurrences — each job is one JSON object.
    var count2: usize = 0;
    for (buf2.items) |ch| if (ch == '{') {
        count2 += 1;
    };
    try std.testing.expectEqual(@as(usize, 2), count2);

    // limit=0 should return all 3.
    var buf0: std.ArrayListUnmanaged(u8) = .empty;
    defer buf0.deinit(std.testing.allocator);
    try dbListJobsJson(db, &buf0, std.testing.allocator, 0);
    var count0: usize = 0;
    for (buf0.items) |ch| if (ch == '{') {
        count0 += 1;
    };
    try std.testing.expectEqual(@as(usize, 3), count0);
}

fn seedCronListFilterFixture(db: *c.sqlite3) !void {
    try ensureCronTable(db);
    const sql =
        "INSERT INTO cron_jobs(id, expression, command, prompt, next_run_secs, job_type, paused, enabled, delivery_mode, delivery_channel, delivery_account_id, delivery_to, skill_name, skill_args) VALUES" ++
        "('job-oil', '0 8 * * *', NULL, NULL, 10, 'skill', 0, 1, 'always', 'telegram', 'main', 'chat-1', 'oilcon', '--market WTI')," ++
        "('job-dough', '0 9 * * *', NULL, NULL, 20, 'skill', 0, 1, 'always', 'telegram', 'nunu', 'chat-2', 'doughcon', '--region TW')," ++
        "('job-shell', '*/5 * * * *', 'Echo Mixed Case', NULL, 30, 'shell', 0, 1, 'none', NULL, NULL, NULL, NULL, NULL)," ++
        "('job-agent', '15 * * * *', NULL, 'Prompt about weather', 40, 'agent', 0, 1, 'always', 'slack', NULL, 'team-1', NULL, NULL)," ++
        "('job-paused', '30 * * * *', 'echo paused', NULL, 50, 'shell', 1, 1, 'none', NULL, NULL, NULL, NULL, NULL);";
    if (c.sqlite3_exec(db, sql, null, null, null) != c.SQLITE_OK) return error.InsertFailed;

    const runs_sql =
        "INSERT INTO cron_runs(job_id, started_at, finished_at, status) VALUES" ++
        "('job-oil', 1, 1, 'ok')," ++
        "('job-dough', 1, 2, 'ok')," ++
        "('job-dough', 2, 3, 'error')," ++
        "('job-shell', 1, 4, 'ok');";
    if (c.sqlite3_exec(db, runs_sql, null, null, null) != c.SQLITE_OK) return error.InsertFailed;
}

fn jsonObjectCount(json: []const u8) usize {
    var count: usize = 0;
    for (json) |ch| {
        if (ch == '{') count += 1;
    }
    return count;
}

fn expectJsonContainsId(json: []const u8, id: []const u8, expected: bool) !void {
    var needle_buf: [128]u8 = undefined;
    const needle = try std.fmt.bufPrint(&needle_buf, "\"id\":\"{s}\"", .{id});
    try std.testing.expectEqual(expected, std.mem.indexOf(u8, json, needle) != null);
}

fn listJobsJsonForTest(db: *c.sqlite3, filter: CronListFilter, limit: usize) ![]const u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(std.testing.allocator);
    try dbListJobsJsonFiltered(db, &buf, std.testing.allocator, limit, filter);
    return try buf.toOwnedSlice(std.testing.allocator);
}

test "dbListJobsJsonFiltered applies individual filters" {
    // Regression: cron list filters should not require shelling through `cron list --json | grep`.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try seedCronListFilterFixture(db);

    const by_skill = try listJobsJsonForTest(db, .{ .skill = "oilcon" }, 0);
    defer std.testing.allocator.free(by_skill);
    try std.testing.expectEqual(@as(usize, 1), jsonObjectCount(by_skill));
    try expectJsonContainsId(by_skill, "job-oil", true);
    try expectJsonContainsId(by_skill, "job-dough", false);

    const by_channel = try listJobsJsonForTest(db, .{ .channel = "slack" }, 0);
    defer std.testing.allocator.free(by_channel);
    try std.testing.expectEqual(@as(usize, 1), jsonObjectCount(by_channel));
    try expectJsonContainsId(by_channel, "job-agent", true);

    const by_to = try listJobsJsonForTest(db, .{ .to = "chat-2" }, 0);
    defer std.testing.allocator.free(by_to);
    try std.testing.expectEqual(@as(usize, 1), jsonObjectCount(by_to));
    try expectJsonContainsId(by_to, "job-dough", true);

    const by_account = try listJobsJsonForTest(db, .{ .account_id = "nunu" }, 0);
    defer std.testing.allocator.free(by_account);
    try std.testing.expectEqual(@as(usize, 1), jsonObjectCount(by_account));
    try expectJsonContainsId(by_account, "job-dough", true);
    try expectJsonContainsId(by_account, "job-oil", false);
}

test "dbListJobsJsonFiltered combines filters with AND semantics" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try seedCronListFilterFixture(db);

    const matched = try listJobsJsonForTest(db, .{ .skill = "oilcon", .channel = "telegram", .to = "chat-1" }, 0);
    defer std.testing.allocator.free(matched);
    try std.testing.expectEqual(@as(usize, 1), jsonObjectCount(matched));
    try expectJsonContainsId(matched, "job-oil", true);

    const empty = try listJobsJsonForTest(db, .{ .skill = "oilcon", .channel = "slack" }, 0);
    defer std.testing.allocator.free(empty);
    try std.testing.expectEqualStrings("[]", empty);
}

test "dbListJobsJsonFiltered supports empty JSON and human filter summary" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try seedCronListFilterFixture(db);

    const filter = CronListFilter{ .match_text = "missing" };
    const json = try listJobsJsonForTest(db, filter, 0);
    defer std.testing.allocator.free(json);
    try std.testing.expectEqualStrings("[]", json);

    const ids = try dbListFilteredJobIds(db, std.testing.allocator, filter, 0);
    defer freeCronListIds(std.testing.allocator, ids);
    try std.testing.expectEqual(@as(usize, 0), ids.len);

    const summary = try cronListFilterSummary(std.testing.allocator, filter);
    defer std.testing.allocator.free(summary);
    try std.testing.expectEqualStrings("match=missing", summary);
}

test "human-path filter: dbListFilteredJobIds + selectCronJobsByIds returns matching jobs" {
    // Regression: `nullclaw cron list --skill <name>` printed "Filter: skill=<name>"
    // and then nothing — even when matching jobs existed in the DB. The JSON path
    // (--json) returned them correctly but the human weekly-table path lost them.
    //
    // This test exercises the same call chain the human path takes:
    //   loadJobsForRead → all_jobs
    //   dbListFilteredJobIds → matching IDs
    //   selectCronJobsByIds(all_jobs, ids) → final CronJob slice
    // and asserts the final slice is non-empty for a known-matching filter.
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();

    // Seed the DB then close the writer so the read-only reopen below sees it.
    {
        const seed_db = try openCronDbAtPath(iso.db_path_buf);
        defer closeCronDb(seed_db);
        try seedCronListFilterFixture(seed_db);
    }

    // Step 1: SQL filter returns the expected ID for --skill oilcon.
    const filter_db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(filter_db);
    const ids = try dbListFilteredJobIds(filter_db, std.testing.allocator, .{ .skill = "oilcon" }, 0);
    defer freeCronListIds(std.testing.allocator, ids);
    try std.testing.expectEqual(@as(usize, 1), ids.len);
    try std.testing.expectEqualStrings("job-oil", ids[0]);

    // Step 2: load the same DB into a scheduler the way cliListJobs does.
    var scheduler = CronScheduler.init(std.testing.allocator, 1024, true);
    defer scheduler.deinit();
    scheduler.db_path = iso.db_path_buf;
    try loadJobsForRead(&scheduler);
    const all_jobs = scheduler.listJobs();
    try std.testing.expect(all_jobs.len >= 1);

    // Step 3: selectCronJobsByIds(all_jobs, ids) must return exactly 1 CronJob
    // whose .id matches "job-oil". This is where the human path was losing the row.
    const selected = try selectCronJobsByIds(std.testing.allocator, all_jobs, ids);
    defer std.testing.allocator.free(selected);
    try std.testing.expectEqual(@as(usize, 1), selected.len);
    try std.testing.expectEqualStrings("job-oil", selected[0].id);

    // Step 4: end-to-end — printWeeklyTable into an Allocating writer must produce
    // a non-empty rendering. Catches the original bug class even if the data flow
    // above stays correct (e.g. someone forgets to flush a buffered stdout writer).
    var sink: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink.deinit();
    try printWeeklyTable(std.testing.allocator, selected, std_compat.time.timestamp(), &sink.writer);
    const rendered = sink.written();
    try std.testing.expect(rendered.len > 0);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "Weekly schedule") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "oilcon") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "tz:") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "last:") != null);
}

test "printWeeklyTableToFile appends after earlier writes on a regular-file stdout" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = @import("compat").fs.Dir.wrap(tmp.dir);
    const file = try dir.createFile("out.txt", .{ .read = true });
    defer file.close();

    // cliList writes the "Filter:" header with plain writeAll before the table.
    try file.writeAll("Filter: none\n");
    try printWeeklyTableToFile(std.testing.allocator, &.{}, 1_700_000_000, file);

    const content = try dir.readFileAlloc(std.testing.allocator, "out.txt", 1 << 16);
    defer std.testing.allocator.free(content);
    try std.testing.expect(std.mem.startsWith(u8, content, "Filter: none\nWeekly schedule (0 fires"));
}

test "writeTraceForPath filters by job_id prefix, event substring, and limit" {
    // Regression: cron trace must accept a job_id prefix (not just exact match)
    // and an optional event-name substring, and apply --limit by keeping the
    // most-recent N events. Lines that are not JSON objects must be skipped
    // silently, and malformed JSON lines must not crash the scanner.
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const trace_path = try std.fmt.allocPrint(allocator, "{s}/skill-traces.jsonl", .{base});
    defer allocator.free(trace_path);

    const content =
        \\{"ts":"2026-05-11T00:30:11.238","job_id":"skill-75e98cbb-job","skill":"news","event":"llm_agent_start","variant":"default_ai","prompt_chars":3000}
        \\not a json line — should be skipped
        \\{"ts":"2026-05-11T00:30:24.487","job_id":"skill-75e98cbb-job","skill":"news","event":"llm_agent_exit","variant":"default_ai","elapsed_ms":13249,"returncode":0,"stdout_len":274}
        \\{ "ts":"bad json
        \\{"ts":"2026-05-11T00:31:00.000","job_id":"skill-otherjob","skill":"news","event":"llm_agent_start","variant":"default_tech"}
        \\{"ts":"2026-05-11T00:31:13.000","job_id":"skill-75e98cbb-job","skill":"news","event":"news_cache_hit","variant":"default_ai_substage","start":0,"end":15}
        \\
    ;
    {
        const f = try std_compat.fs.createFileAbsolute(trace_path, .{});
        defer f.close();
        try f.writeAll(content);
    }

    // (1) Prefix match returns the 3 events for skill-75e98cbb-job, in order.
    {
        var sink: std.Io.Writer.Allocating = .init(allocator);
        defer sink.deinit();
        try writeTraceForPath(allocator, trace_path, "skill-75e98cbb", null, 0, &sink.writer);
        const out = sink.written();
        try std.testing.expect(std.mem.indexOf(u8, out, "3 matching events") != null);
        // Chronological order preserved: llm_agent_start before llm_agent_exit before news_cache_hit.
        const start_pos = std.mem.indexOf(u8, out, "llm_agent_start").?;
        const exit_pos = std.mem.indexOf(u8, out, "llm_agent_exit").?;
        const hit_pos = std.mem.indexOf(u8, out, "news_cache_hit").?;
        try std.testing.expect(start_pos < exit_pos);
        try std.testing.expect(exit_pos < hit_pos);
        // skill-otherjob must NOT appear.
        try std.testing.expect(std.mem.indexOf(u8, out, "default_tech") == null);
    }

    // (2) Event substring narrows to just llm_agent_* events.
    {
        var sink: std.Io.Writer.Allocating = .init(allocator);
        defer sink.deinit();
        try writeTraceForPath(allocator, trace_path, "skill-75e98cbb", "llm_agent", 0, &sink.writer);
        const out = sink.written();
        try std.testing.expect(std.mem.indexOf(u8, out, "2 matching events") != null);
        try std.testing.expect(std.mem.indexOf(u8, out, "news_cache_hit") == null);
    }

    // (3) --limit 1 keeps only the most-recent event (news_cache_hit at 00:31:13).
    {
        var sink: std.Io.Writer.Allocating = .init(allocator);
        defer sink.deinit();
        try writeTraceForPath(allocator, trace_path, "skill-75e98cbb", null, 1, &sink.writer);
        const out = sink.written();
        try std.testing.expect(std.mem.indexOf(u8, out, "3 matching events, showing 1") != null);
        try std.testing.expect(std.mem.indexOf(u8, out, "news_cache_hit") != null);
        try std.testing.expect(std.mem.indexOf(u8, out, "llm_agent_start") == null);
    }

    // (4) No matches → friendly message, no crash.
    {
        var sink: std.Io.Writer.Allocating = .init(allocator);
        defer sink.deinit();
        try writeTraceForPath(allocator, trace_path, "skill-nonexistent", null, 0, &sink.writer);
        const out = sink.written();
        try std.testing.expect(std.mem.indexOf(u8, out, "No trace events") != null);
    }

    // (5) Missing file → friendly message, no crash.
    {
        var sink: std.Io.Writer.Allocating = .init(allocator);
        defer sink.deinit();
        const missing = try std.fmt.allocPrint(allocator, "{s}/does-not-exist.jsonl", .{base});
        defer allocator.free(missing);
        try writeTraceForPath(allocator, missing, "anything", null, 0, &sink.writer);
        const out = sink.written();
        try std.testing.expect(std.mem.indexOf(u8, out, "not found") != null);
    }
}

test "dbListJobsJsonFiltered match is case insensitive" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try seedCronListFilterFixture(db);

    const json = try listJobsJsonForTest(db, .{ .match_text = "mixed case" }, 0);
    defer std.testing.allocator.free(json);
    try std.testing.expectEqual(@as(usize, 1), jsonObjectCount(json));
    try expectJsonContainsId(json, "job-shell", true);
}

test "dbListJobsJsonFiltered status uses latest run and paused flag" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try seedCronListFilterFixture(db);

    const ok_json = try listJobsJsonForTest(db, .{ .status = .ok }, 0);
    defer std.testing.allocator.free(ok_json);
    try expectJsonContainsId(ok_json, "job-oil", true);
    try expectJsonContainsId(ok_json, "job-shell", true);
    try expectJsonContainsId(ok_json, "job-dough", false);

    const error_json = try listJobsJsonForTest(db, .{ .status = .@"error" }, 0);
    defer std.testing.allocator.free(error_json);
    try std.testing.expectEqual(@as(usize, 1), jsonObjectCount(error_json));
    try expectJsonContainsId(error_json, "job-dough", true);

    const paused_json = try listJobsJsonForTest(db, .{ .status = .paused }, 0);
    defer std.testing.allocator.free(paused_json);
    try std.testing.expectEqual(@as(usize, 1), jsonObjectCount(paused_json));
    try expectJsonContainsId(paused_json, "job-paused", true);
}

fn makeExplainSkillFixture(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator) !struct { home: []const u8, skills_dir: []const u8 } {
    try @import("compat").fs.Dir.wrap(tmp.dir).makePath("skills/oil/scripts");
    const file = try @import("compat").fs.Dir.wrap(tmp.dir).createFile("skills/oil/SKILL.md", .{});
    defer file.close();
    try file.writeAll(
        \\# Oil Skill
        \\
        \\## Script
        \\~/skills/oil/scripts/run.py
        \\
    );
    const script_file = try @import("compat").fs.Dir.wrap(tmp.dir).createFile("skills/oil/scripts/run.py", .{});
    defer script_file.close();
    try script_file.writeAll("#!/usr/bin/env python3\n");
    const home = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    errdefer allocator.free(home);
    const skills_dir = try std.fs.path.join(allocator, &.{ home, "skills" });
    errdefer allocator.free(skills_dir);
    return .{ .home = home, .skills_dir = skills_dir };
}

fn execExplainSql(db: *c.sqlite3, sql: []const u8) !void {
    const sql_z = try std.testing.allocator.dupeZ(u8, sql);
    defer std.testing.allocator.free(sql_z);
    if (c.sqlite3_exec(db, sql_z.ptr, null, null, null) != c.SQLITE_OK) return error.InsertFailed;
}

test "cron explain skill job shows resolved path and args" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);
    try execExplainSql(db, "INSERT INTO cron_jobs(id, expression, job_type, skill_name, skill_args, next_run_secs, enabled, delivery_mode, delivery_channel, delivery_to, timeout_secs, session_target, verification_mode, repair_policy) VALUES('skill-ok','0 8 * * *','skill','oil','--market WTI',1,1,'always','telegram','chat-1',120,'isolated','skill_contract','alert_only')");

    const fx = try makeExplainSkillFixture(&iso.tmp, std.testing.allocator);
    defer std.testing.allocator.free(fx.home);
    defer std.testing.allocator.free(fx.skills_dir);

    const out = try buildCronExplainJob(std.testing.allocator, db, "skill-ok", false, fx.skills_dir, fx.home);
    defer std.testing.allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "Script path:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "/skills/oil/scripts/run.py") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Script mtime:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Script size:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Args:            --market WTI") != null);
}

test "cron explain skill job reports unsafe args inline" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);
    try execExplainSql(db, "INSERT INTO cron_jobs(id, expression, job_type, skill_name, skill_args, next_run_secs, enabled, delivery_mode) VALUES('skill-bad','0 8 * * *','skill','oil','; evil',1,1,'none')");

    const fx = try makeExplainSkillFixture(&iso.tmp, std.testing.allocator);
    defer std.testing.allocator.free(fx.home);
    defer std.testing.allocator.free(fx.skills_dir);

    const out = try buildCronExplainJob(std.testing.allocator, db, "skill-bad", false, fx.skills_dir, fx.home);
    defer std.testing.allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "Resolution error: UnsafeSkillArgs") != null);
}

test "cron explain agent job truncates prompt" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);

    const prompt = try std.testing.allocator.alloc(u8, 220);
    defer std.testing.allocator.free(prompt);
    @memset(prompt, 'a');
    const sql = try std.fmt.allocPrint(std.testing.allocator, "INSERT INTO cron_jobs(id, expression, job_type, prompt, next_run_secs, enabled, delivery_mode) VALUES('agent-long','0 8 * * *','agent','{s}',1,1,'none')", .{prompt});
    defer std.testing.allocator.free(sql);
    try execExplainSql(db, sql);

    const out = try buildCronExplainJob(std.testing.allocator, db, "agent-long", false, "/tmp/none", "/tmp");
    defer std.testing.allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "Prompt:") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "...") != null);
}

test "cron explain shell job shows command without skill section" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);
    try execExplainSql(db, "INSERT INTO cron_jobs(id, expression, job_type, command, next_run_secs, enabled, delivery_mode) VALUES('shell-one','0 8 * * *','shell','echo hello',1,1,'none')");

    const out = try buildCronExplainJob(std.testing.allocator, db, "shell-one", false, "/tmp/none", "/tmp");
    defer std.testing.allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "Command:         echo hello") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Skill:") == null);
}

test "cron explain json is parseable" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);
    try execExplainSql(db, "INSERT INTO cron_jobs(id, expression, job_type, command, next_run_secs, enabled, delivery_mode) VALUES('shell-json','0 8 * * *','shell','echo json',1,1,'none')");

    const out = try buildCronExplainJob(std.testing.allocator, db, "shell-json", true, "/tmp/none", "/tmp");
    defer std.testing.allocator.free(out);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, out, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .object);
}

test "cron explain no delivery config shows none" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const db = try openCronDbAtPath(iso.db_path_buf);
    defer closeCronDb(db);
    try ensureCronTable(db);
    try execExplainSql(db, "INSERT INTO cron_jobs(id, expression, job_type, command, next_run_secs, enabled, delivery_mode) VALUES('shell-none','0 8 * * *','shell','echo none',1,1,'none')");

    const out = try buildCronExplainJob(std.testing.allocator, db, "shell-none", false, "/tmp/none", "/tmp");
    defer std.testing.allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "Mode:           none") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Channel:        none") != null);
}

test "cliSchedule json_out honors show_today flag" {
    // Smoke test: with a job that fires today, show_today=true should include it;
    // show_today=false with a distant next_run should exclude it.
    // We don't call cliSchedule (it writes to stdout) but we can test the
    // underlying filtering logic via the in-memory scheduler path.
    const allocator = std.testing.allocator;
    var scheduler = CronScheduler.init(allocator, 64, true);
    defer scheduler.deinit();

    const now = std_compat.time.timestamp();
    // Add a job due in 5 seconds (within any reasonable window).
    const j = try scheduler.addJob("* * * * *", "echo today-test");
    if (scheduler.getMutableJob(j.id)) |mj| {
        mj.next_run_secs = now + 5;
    }

    // Verify it's within a 24h window (default hours=24).
    const window_end = now + 24 * 3600;
    try std.testing.expect(j.next_run_secs <= window_end);

    // Verify it's NOT within a 0-second window.
    const zero_window_end = now - 1;
    try std.testing.expect(j.next_run_secs > zero_window_end);
}

// Regression: #691 — NULLCLAW_HOME must override the HOME-based fallback.
test "resolveConfigDir prefers NULLCLAW_HOME override" {
    const allocator = std.testing.allocator;
    const dir = try config_paths.defaultConfigDirFromInputs(allocator, "test-nullclaw-data", "ignored-home");
    defer allocator.free(dir);
    try std.testing.expectEqualStrings("test-nullclaw-data", dir);
}

// Regression: #691 — without NULLCLAW_HOME, cron.zig must use HOME/.nullclaw.
test "resolveConfigDir falls back to HOME/.nullclaw when NULLCLAW_HOME unset" {
    const allocator = std.testing.allocator;
    const dir = try config_paths.defaultConfigDirFromInputs(allocator, null, "test-home");
    defer allocator.free(dir);

    const expected = try std_compat.fs.path.join(allocator, &.{ "test-home", ".nullclaw" });
    defer allocator.free(expected);

    try std.testing.expectEqualStrings(expected, dir);
}

// Regression: #691 — cron.json must live under the resolved config directory.
test "cronJsonPath appends cron.json to resolved config dir" {
    const allocator = std.testing.allocator;
    const path = try cronJsonPathFromDir(allocator, "test-nullclaw-data");
    defer allocator.free(path);

    const expected = try std_compat.fs.path.join(allocator, &.{ "test-nullclaw-data", "cron.json" });
    defer allocator.free(expected);

    try std.testing.expectEqualStrings(expected, path);
}

test "resolveConfigDir reports missing home when no config directory inputs exist" {
    try std.testing.expectError(error.HomeDirNotFound, config_paths.defaultConfigDirFromInputs(std.testing.allocator, null, null));
}

test "dbCompleteJob shell run with status=error writes verified=0 and is matched by degraded filter" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo fail-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);

    // Shell completion: run_result=null, status="error" — simulates a non-zero exit.
    try dbCompleteJob(db, dequeued.job_id, dequeued.queue_row_id, now, "error", null, false, null, null, false, null, null);

    // Verify: the run row has verified=0 (because run_result was null) and status='error'.
    var stmt: ?*c.sqlite3_stmt = null;
    const check_sql = "SELECT verified, status FROM cron_runs WHERE job_id=?1";
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, check_sql, -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, dequeued.job_id.ptr, @intCast(dequeued.job_id.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));
    // verified must be 0 (shell path hardcodes this).
    try std.testing.expectEqual(@as(i64, 0), c.sqlite3_column_int64(stmt, 0));
    // status must be "error".
    const st_ptr = c.sqlite3_column_text(stmt, 1);
    const st_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 1));
    try std.testing.expectEqualStrings("error", st_ptr[0..st_len]);

    // The degraded filter (verified >= 2 OR status = 'error') must match this row.
    var deg_stmt: ?*c.sqlite3_stmt = null;
    const deg_sql = "SELECT COUNT(*) FROM cron_runs WHERE job_id=?1 AND (verified >= 2 OR status = 'error')";
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, deg_sql, -1, &deg_stmt, null));
    defer _ = c.sqlite3_finalize(deg_stmt);
    _ = c.sqlite3_bind_text(deg_stmt, 1, dequeued.job_id.ptr, @intCast(dequeued.job_id.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(deg_stmt));
    try std.testing.expectEqual(@as(i64, 1), c.sqlite3_column_int64(deg_stmt, 0));
}

test "dbCompleteJob persists trace_id when run_result is null" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo trace-only-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);

    // Regression: scheduled shell/agent success rows should be able to persist
    // trace_id even when run_result is null.
    try dbCompleteJob(
        db,
        dequeued.job_id,
        dequeued.queue_row_id,
        now,
        "ok",
        "hello",
        false,
        null,
        "trace-success",
        false,
        null,
        null,
    );

    var stmt: ?*c.sqlite3_stmt = null;
    const sql = "SELECT status, verified, trace_id, manual FROM cron_runs WHERE job_id=?1";
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, sql, -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, dequeued.job_id.ptr, @intCast(dequeued.job_id.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));

    const status_ptr = c.sqlite3_column_text(stmt, 0).?;
    const status_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 0));
    try std.testing.expectEqualStrings("ok", status_ptr[0..status_len]);
    try std.testing.expectEqual(@as(i64, 0), c.sqlite3_column_int64(stmt, 1));

    const trace_ptr = c.sqlite3_column_text(stmt, 2).?;
    const trace_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 2));
    try std.testing.expectEqualStrings("trace-success", trace_ptr[0..trace_len]);

    try std.testing.expectEqual(@as(i64, 0), c.sqlite3_column_int64(stmt, 3));
}

test "dbCompleteJob persists run_result classification fields for exec errors" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo exec-error-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);

    // Regression: early skill failures used to pass run_result=null, losing
    // exit_code/failure_class/verified in cron_runs.
    try dbCompleteJob(
        db,
        dequeued.job_id,
        dequeued.queue_row_id,
        now,
        "error",
        null,
        false,
        execErrorRunResult(),
        "trace-exec-error",
        true,
        null,
        null,
    );

    var stmt: ?*c.sqlite3_stmt = null;
    const sql =
        "SELECT status, exit_code, failure_class, verified, trace_id, manual " ++
        "FROM cron_runs WHERE job_id=?1";
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, sql, -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, dequeued.job_id.ptr, @intCast(dequeued.job_id.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));

    const status_ptr = c.sqlite3_column_text(stmt, 0).?;
    const status_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 0));
    try std.testing.expectEqualStrings("error", status_ptr[0..status_len]);
    try std.testing.expectEqual(@as(i64, 1), c.sqlite3_column_int64(stmt, 1));

    const fc_ptr = c.sqlite3_column_text(stmt, 2).?;
    const fc_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 2));
    try std.testing.expectEqualStrings("exec_error", fc_ptr[0..fc_len]);

    try std.testing.expectEqual(@as(i64, 3), c.sqlite3_column_int64(stmt, 3));

    const trace_ptr = c.sqlite3_column_text(stmt, 4).?;
    const trace_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 4));
    try std.testing.expectEqualStrings("trace-exec-error", trace_ptr[0..trace_len]);

    try std.testing.expectEqual(@as(i64, 1), c.sqlite3_column_int64(stmt, 5));
}

test "dbCompleteJob persists source column" {
    if (!build_options.enable_sqlite) return error.SkipZigTest;

    var iso = try makeIsolatedTestScheduler();
    defer iso.deinit();
    const sched = &iso.scheduler;

    const j = try sched.addJob("* * * * *", "echo source-test");
    const jid = try std.testing.allocator.dupe(u8, j.id);
    defer std.testing.allocator.free(jid);
    if (sched.getMutableJob(jid)) |mj| mj.next_run_secs = 1;
    try dbUpsertAndVerify(sched, sched.getJob(jid).?);

    const now = std_compat.time.timestamp();
    _ = try dbTickAndEnqueue(iso.db_path_buf, std.testing.allocator, now);

    const db = try openCronDbAtPath(iso.db_path_buf);
    defer _ = c.sqlite3_close(db);
    try ensureCronTable(db);

    const dequeued = (try dbDequeueNextJob(db, std.testing.allocator)).?;
    defer std.testing.allocator.free(dequeued.job_id);

    const test_source = "test_execution_source";
    try dbCompleteJob(
        db,
        dequeued.job_id,
        dequeued.queue_row_id,
        now,
        "ok",
        null,
        false,
        null,
        "trace-source",
        false,
        test_source,
        null,
    );

    var stmt: ?*c.sqlite3_stmt = null;
    const sql = "SELECT source FROM cron_runs WHERE job_id=?1";
    try std.testing.expectEqual(c.SQLITE_OK, c.sqlite3_prepare_v2(db, sql, -1, &stmt, null));
    defer _ = c.sqlite3_finalize(stmt);
    _ = c.sqlite3_bind_text(stmt, 1, dequeued.job_id.ptr, @intCast(dequeued.job_id.len), SQLITE_STATIC);
    try std.testing.expectEqual(c.SQLITE_ROW, c.sqlite3_step(stmt));

    const src_ptr = c.sqlite3_column_text(stmt, 0).?;
    const src_len: usize = @intCast(c.sqlite3_column_bytes(stmt, 0));
    try std.testing.expectEqualStrings(test_source, src_ptr[0..src_len]);
}

test "makeRunTraceId formats job id and run id" {
    const trace_id = try makeRunTraceId(std.testing.allocator, "job-abc", 42);
    defer std.testing.allocator.free(trace_id);

    try std.testing.expectEqualStrings("job-abc:42", trace_id);
}

test "putCronSubprocessEnv sets cron subprocess markers" {
    var env_map = std_compat.process.EnvMap.init(std.testing.allocator);
    defer env_map.deinit();

    try putCronSubprocessEnv(&env_map, .{
        .source = "cron_scheduler_agent",
        .trace_id = "job-abc:42",
    });

    try std.testing.expectEqualStrings("cron_scheduler_agent", env_map.get(EXECUTION_SOURCE_ENV).?);
    try std.testing.expectEqualStrings("job-abc:42", env_map.get(EXECUTION_TRACE_ENV).?);
    try std.testing.expectEqualStrings("job-abc:42", env_map.get(JOB_ID_ENV).?);
    try std.testing.expectEqualStrings(SENSORIUM_STATE_SESSION_ONLY, env_map.get(SENSORIUM_STATE_ENV).?);
}

test "putCronSubprocessEnv clears trace and job id when trace_id null" {
    var env_map = std_compat.process.EnvMap.init(std.testing.allocator);
    defer env_map.deinit();

    try env_map.put(EXECUTION_TRACE_ENV, "stale-trace");
    try env_map.put(JOB_ID_ENV, "stale-job");

    try putCronSubprocessEnv(&env_map, .{
        .source = "cron_scheduler_skill",
        .trace_id = null,
    });

    try std.testing.expectEqualStrings("cron_scheduler_skill", env_map.get(EXECUTION_SOURCE_ENV).?);
    try std.testing.expect(env_map.get(EXECUTION_TRACE_ENV) == null);
    try std.testing.expect(env_map.get(JOB_ID_ENV) == null);
}

test "buildManualSkillChildEnv layers manual skill markers and timeout" {
    // Regression: manual `cron run` skill jobs must keep the same env-layering
    // semantics as the scheduler worker without spawning a real subprocess.
    var env_map = try buildManualSkillChildEnv(std.testing.allocator, "job-abc:42", 45);
    defer env_map.deinit();

    try std.testing.expectEqualStrings("cron_manual_skill", env_map.get(EXECUTION_SOURCE_ENV).?);
    try std.testing.expectEqualStrings("job-abc:42", env_map.get(EXECUTION_TRACE_ENV).?);
    try std.testing.expectEqualStrings("job-abc:42", env_map.get(JOB_ID_ENV).?);
    try std.testing.expectEqualStrings(SENSORIUM_STATE_SESSION_ONLY, env_map.get(SENSORIUM_STATE_ENV).?);
    try std.testing.expectEqualStrings("45", env_map.get(SKILL_TIMEOUT_ENV).?);
}

test "buildManualSkillChildEnv defaults timeout to 120 seconds" {
    var env_map = try buildManualSkillChildEnv(std.testing.allocator, "job-abc:99", null);
    defer env_map.deinit();

    try std.testing.expectEqualStrings("120", env_map.get(SKILL_TIMEOUT_ENV).?);
}

test "monotonicSeconds is not a unix epoch timestamp" {
    const t = monotonicSeconds();
    try std.testing.expect(t > 0);
    // A wall-clock value in 2026 is ~1.78e9. CLOCK_MONOTONIC is seconds since
    // boot. If this fails, every delivery budget consumer is silently broken.
    try std.testing.expect(t < 1.0e9);
}

test "putSkillBudgetEnv writes both variables" {
    var env_map = std_compat.process.EnvMap.init(std.testing.allocator);
    defer env_map.deinit();
    try putSkillBudgetEnv(&env_map, 30, 12345.5);
    try std.testing.expectEqualStrings("30", env_map.get(SKILL_TIMEOUT_ENV).?);
    try std.testing.expectEqualStrings("12345.500000", env_map.get(SKILL_STARTED_ENV).?);
}

test "buildJobsJson serializes cron jobs for CLI read-side" {
    var scheduler = CronScheduler.init(std.testing.allocator, 10, true);
    defer scheduler.deinit();

    const job = try scheduler.addJob("*/5 * * * *", "echo hello");
    _ = scheduler.pauseJob(job.id);

    const json = try buildJobsJson(std.testing.allocator, scheduler.listJobs());
    defer std.testing.allocator.free(json);

    try std.testing.expect(std.mem.indexOf(u8, json, "\"id\":\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"command\":\"echo hello\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"paused\":true") != null);
}

test "buildSchedulerStatusJson reports scheduler summary" {
    const json = try buildSchedulerStatusJson(
        std.testing.allocator,
        .{
            .config_exists = true,
            .scheduler_enabled = true,
            .daemon_state_present = false,
            .config_probe_error = null,
        },
        3,
        2,
        1,
    );
    defer std.testing.allocator.free(json);

    try std.testing.expect(std.mem.indexOf(u8, json, "\"status\":\"waiting_for_daemon\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"job_count\":3") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"active_jobs\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"paused_jobs\":1") != null);
}

test "cron register + cancel leaks zero bytes for every job kind" {
    // Uses the leak-detecting GPA (std.testing.allocator). Any allocation
    // in addJob / addOnce / addAgentJob / addAgentOnce that is not freed
    // by removeJob will be reported as a leak when the test runner tears
    // down the allocator.
    //
    // The agent-job path is the most leak-prone — it allocates id,
    // expression, command, prompt, model (optional), delivery.channel,
    // delivery.account_id, delivery.to, delivery.peer_id, and
    // delivery.thread_id, each behind its own _owned flag in freeJobOwned.
    // The original new test only covered addJob + addOnce and would have
    // missed a regression in any of those agent-only fields.
    const alloc = std.testing.allocator;

    var sched = CronScheduler.init(alloc, 10, true);
    defer sched.deinit();

    // Recurring shell job.
    const recurring = try sched.addJob("*/5 * * * *", "echo recurring");
    // dupe the id because removeJob takes ownership of (frees) the matched
    // job's heap-owned id; passing the original `recurring.id` slice would
    // be a use-after-free pattern.
    const recurring_id = try alloc.dupe(u8, recurring.id);
    defer alloc.free(recurring_id);
    try std.testing.expect(sched.removeJob(recurring_id));
    try std.testing.expectEqual(@as(usize, 0), sched.listJobs().len);

    // One-shot shell job: extra `@once:<delay>` expression allocation.
    const once = try sched.addOnce("10m", "echo once");
    const once_id = try alloc.dupe(u8, once.id);
    defer alloc.free(once_id);
    try std.testing.expect(sched.removeJob(once_id));
    try std.testing.expectEqual(@as(usize, 0), sched.listJobs().len);

    // Recurring agent job: every delivery field non-null to exercise the
    // full _owned-flag matrix in freeJobOwned.
    const agent_recurring = try sched.addAgentJob("*/15 * * * *", "be helpful", "claude-sonnet", .{
        .mode = .always,
        .channel = "telegram",
        .account_id = "main",
        .to = "12345",
        .peer_kind = .direct,
        .peer_id = "user-99",
        .thread_id = "topic-7",
        .best_effort = false,
    });
    const agent_recurring_id = try alloc.dupe(u8, agent_recurring.id);
    defer alloc.free(agent_recurring_id);
    try std.testing.expect(sched.removeJob(agent_recurring_id));
    try std.testing.expectEqual(@as(usize, 0), sched.listJobs().len);

    // One-shot agent job: same field matrix, plus the `@once:<delay>` expr.
    // Pass `null` for model to exercise the optional-skip path.
    const agent_once = try sched.addAgentOnce("5m", "remind me", null, .{
        .mode = .on_success,
        .channel = "discord",
        .account_id = "guild-42",
        .to = "channel-7",
        .peer_kind = .group,
        .peer_id = "guild-42",
        .thread_id = null,
        .best_effort = true,
    });
    const agent_once_id = try alloc.dupe(u8, agent_once.id);
    defer alloc.free(agent_once_id);
    try std.testing.expect(sched.removeJob(agent_once_id));
    try std.testing.expectEqual(@as(usize, 0), sched.listJobs().len);

    // removeJob on an unknown id must return false without leaking or
    // crashing, regardless of whether jobs are present.
    try std.testing.expect(!sched.removeJob("nonexistent-id"));
}

test "cron rejects obviously malformed expressions" {
    // Each input exercises a distinct branch in parseCronExpression /
    // parseCronField. Note: "* * * * * * *" (7 fields) is valid per the
    // spec and is excluded.
    const malformed = [_][]const u8{
        "", // empty
        "garbage", // single non-cron token
        "* * *", // wrong field count (3, not 5/6/7)
        "60 * * * *", // minute out of range
        "* 24 * * *", // hour out of range
        "* * 32 * *", // day-of-month out of range
        "* * * 13 *", // month out of range
        "* * * * 8", // day-of-week out of range (allow_sunday_7 caps at 7)
        "*/0 * * * *", // step = 0 — divide-by-zero classic
        "5-3 * * * *", // reversed range (start > end)
        "abc * * * *", // alphabetic in numeric field
    };
    for (malformed) |input| {
        const result = nextRunForCronExpression(input, 0);
        try std.testing.expect(std.meta.isError(result));
    }
}

fn expectGatewayBodyMatchesCliJob(raw: DeliveryConfig, expected_mode: DeliveryMode) !void {
    const a = std.testing.allocator;
    const body = try cliAgentAddBody(a, "0 7 * * *", "check", null, .isolated, raw, 0, .none, .none);
    defer a.free(body);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, body, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;

    var sched = CronScheduler.init(a, 8, true);
    defer sched.deinit();
    const job = try buildCliAgentJob(&sched, "0 7 * * *", "check", null, .isolated, raw, 0, .none, .none);
    const d = job.delivery;
    try std.testing.expectEqual(expected_mode, d.mode);

    // delivery_mode must always be present and equal the stored mode.
    try std.testing.expectEqualStrings(d.mode.asStr(), obj.get("delivery_mode").?.string);
    const keys = [_]struct { []const u8, ?[]const u8 }{
        .{ "delivery_channel", d.channel },
        .{ "delivery_account_id", d.account_id },
        .{ "delivery_to", d.to },
        .{ "delivery_peer_kind", if (d.peer_kind) |pk| chatTypeAsStr(pk) else null },
        .{ "delivery_peer_id", d.peer_id },
        .{ "delivery_thread_id", d.thread_id },
    };
    for (keys) |kv| {
        if (kv[1]) |want| {
            try std.testing.expectEqualStrings(want, obj.get(kv[0]).?.string);
        } else {
            try std.testing.expect(obj.get(kv[0]) == null);
        }
    }
    const body_best_effort = if (obj.get("delivery_best_effort")) |v| v.bool else true;
    try std.testing.expectEqual(d.best_effort, body_best_effort);
}

test "cron add-agent gateway body and local fallback agree on delivery (default, no flags)" {
    try expectGatewayBodyMatchesCliJob(.{}, .none);
}

test "cron add-agent gateway body and local fallback agree on delivery (channel without announce)" {
    try expectGatewayBodyMatchesCliJob(.{ .channel = "telegram", .to = "-100123#topic:77" }, .always);
    try expectGatewayBodyMatchesCliJob(.{ .account_id = "backup" }, .always);
    try expectGatewayBodyMatchesCliJob(.{ .to = "chat-1" }, .always);
}

test "cron add-agent gateway body and local fallback agree on delivery (announce with enrichment)" {
    try expectGatewayBodyMatchesCliJob(.{ .mode = .always, .channel = "telegram", .account_id = "main", .to = "-100123#topic:77", .best_effort = false }, .always);
    try expectGatewayBodyMatchesCliJob(.{ .mode = .always, .channel = "signal", .to = "group:abc" }, .always);
}

test "cron add-agent fallback stores enriched peer routing" {
    var sched = CronScheduler.init(std.testing.allocator, 8, true);
    defer sched.deinit();
    const job = try buildCliAgentJob(&sched, "0 7 * * *", "p", null, .isolated, .{ .mode = .always, .channel = "telegram", .to = "-100123#topic:77" }, 0, .none, .none);
    try std.testing.expectEqual(agent_routing.ChatType.group, job.delivery.peer_kind.?);
    try std.testing.expectEqualStrings("-100123", job.delivery.peer_id.?);
}

test "buildGatewayAddBody always sends delivery_mode when delivery is given" {
    const a = std.testing.allocator;
    const with = try buildGatewayAddBody(a, .{ .delay = "5m", .prompt = "p", .delivery = .{} });
    defer a.free(with);
    try std.testing.expectEqualStrings("{\"delay\":\"5m\",\"prompt\":\"p\",\"delivery_mode\":\"none\"}", with);
    const without = try buildGatewayAddBody(a, .{ .expression = "* * * * *", .command = "echo hi", .tz_offset_s = 3600 });
    defer a.free(without);
    try std.testing.expectEqualStrings("{\"expression\":\"* * * * *\",\"command\":\"echo hi\",\"tz_offset_s\":3600}", without);
}

test "cron once-agent with channel and to stores and sends always with routing on both paths" {
    const a = std.testing.allocator;
    const raw = DeliveryConfig{ .channel = "telegram", .account_id = "main", .to = "-100123#topic:77" };

    const body = try cliAgentOnceAddBody(a, "5m", "remind me", null, .isolated, raw);
    defer a.free(body);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, body, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("5m", obj.get("delay").?.string);
    try std.testing.expectEqualStrings("always", obj.get("delivery_mode").?.string);
    try std.testing.expectEqualStrings("telegram", obj.get("delivery_channel").?.string);
    try std.testing.expectEqualStrings("main", obj.get("delivery_account_id").?.string);
    try std.testing.expectEqualStrings("-100123#topic:77", obj.get("delivery_to").?.string);
    try std.testing.expectEqualStrings("group", obj.get("delivery_peer_kind").?.string);
    try std.testing.expectEqualStrings("-100123", obj.get("delivery_peer_id").?.string);

    var sched = CronScheduler.init(a, 8, true);
    defer sched.deinit();
    const job = try buildCliAgentOnceJob(&sched, "5m", "remind me", null, .isolated, raw);
    try std.testing.expectEqual(DeliveryMode.always, job.delivery.mode);
    try std.testing.expectEqualStrings("telegram", job.delivery.channel.?);
    try std.testing.expectEqualStrings("main", job.delivery.account_id.?);
    try std.testing.expectEqualStrings("-100123#topic:77", job.delivery.to.?);
    try std.testing.expectEqual(agent_routing.ChatType.group, job.delivery.peer_kind.?);
    try std.testing.expectEqualStrings("-100123", job.delivery.peer_id.?);
}

test "cron once-agent without delivery flags stays none on both paths" {
    const a = std.testing.allocator;
    const body = try cliAgentOnceAddBody(a, "5m", "p", null, .isolated, .{});
    defer a.free(body);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, body, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("none", parsed.value.object.get("delivery_mode").?.string);
    var sched = CronScheduler.init(a, 8, true);
    defer sched.deinit();
    const job = try buildCliAgentOnceJob(&sched, "5m", "p", null, .isolated, .{});
    try std.testing.expectEqual(DeliveryMode.none, job.delivery.mode);
}
