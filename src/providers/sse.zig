const std = @import("std");
const std_compat = @import("compat");
const builtin = @import("builtin");
const root = @import("root.zig");
const fs_compat = @import("../fs_compat.zig");
const http_util = @import("../http_util.zig");
const platform = @import("../platform.zig");
const temp_sweep = @import("../temp_sweep.zig");
const error_classify = @import("error_classify.zig");
const text_helpers = @import("text_helpers.zig");
const process_util = @import("../tools/process_util.zig");
const verbose = @import("../verbose.zig");
const log = std.log.scoped(.provider_sse);

// Keep large request bodies out of argv. On Linux, a single oversized `-d`
// argument can hit execve limits long before the total ARG_MAX budget.
/// The verbose curl command log line (`formatCurlCommandForLog` output plus
/// the redacted URL); shared with its test.
const curl_command_log_fmt = "curl command: {s} (url {f})";

/// Test seam: when set, a stream raises this flag right before it waits for
/// curl, as a /stop arriving in that interval would. Always null outside
/// tests; threadlocal so it cannot reach concurrently running tests.
threadlocal var test_stop_before_wait: ?*std.atomic.Value(bool) = null;

fn testStopBeforeWait() void {
    if (comptime builtin.is_test) {
        if (test_stop_before_wait) |flag| flag.store(true, .release);
    }
}

var curl_fail_fast_arg_mutex: std_compat.sync.Mutex = .{};
var curl_fail_with_body_supported_cache: ?bool = null;
const stream_stall_detection_args = [_][]const u8{
    "--speed-limit",
    "1",
    "--speed-time",
    "60",
};

fn finalizeStreamResult(
    allocator: std.mem.Allocator,
    accumulated: []const u8,
    stream_usage: ?root.TokenUsage,
    truncated: bool,
) !root.StreamChatResult {
    var content: ?[]const u8 = null;
    var reasoning_content: ?[]const u8 = null;
    if (accumulated.len > 0) {
        const split = try root.splitThinkContent(allocator, accumulated);
        content = split.visible;
        reasoning_content = split.reasoning;
    }

    var usage = stream_usage orelse root.TokenUsage{};
    if (usage.completion_tokens == 0) {
        usage.completion_tokens = @intCast((accumulated.len + 3) / 4);
    }

    return .{
        .content = content,
        .reasoning_content = reasoning_content,
        .usage = usage,
        .model = "",
        .truncated = truncated,
    };
}

/// Longest raw data payload kept as a stream error message when the payload
/// carries no readable `error.message`.
const MAX_STREAM_ERROR_RAW_BYTES: usize = 512;

/// Owned message of a mid-stream provider error: the payload's `error.message`
/// or `error.msg` (Anthropic `{"type":"error","error":{…,"message":…}}`,
/// OpenAI-compatible `{"error":{"message":…}}`, bigmodel-style `msg`) or `error`
/// when it is a string; otherwise the raw
/// payload cut to MAX_STREAM_ERROR_RAW_BYTES. With `require_error_key`, a payload
/// without a non-null top-level `error` returns null instead.
fn extractStreamErrorMessage(
    allocator: std.mem.Allocator,
    data: []const u8,
    require_error_key: bool,
) !?[]const u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, data, .{}) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (require_error_key) return null;
        return try allocator.dupe(u8, data[0..@min(data.len, MAX_STREAM_ERROR_RAW_BYTES)]);
    };
    defer parsed.deinit();

    const err_val: ?std.json.Value = if (parsed.value == .object) parsed.value.object.get("error") else null;
    if (err_val == null or err_val.? == .null) {
        if (require_error_key) return null;
    } else switch (err_val.?) {
        .string => |msg| if (msg.len > 0) return try allocator.dupe(u8, msg),
        .object => |obj| for ([_][]const u8{ "message", "msg" }) |key| {
            if (obj.get(key)) |msg| {
                if (msg == .string and msg.string.len > 0) return try allocator.dupe(u8, msg.string);
            }
        },
        else => {},
    }
    return try allocator.dupe(u8, data[0..@min(data.len, MAX_STREAM_ERROR_RAW_BYTES)]);
}

/// Longest non-SSE body kept from an Anthropic stream. Such a body is the
/// provider's answer to a non-2xx request (curl prints it in place of SSE).
const MAX_STREAM_ERROR_BODY_BYTES: usize = 16 * 1024;

/// Recorded in place of a provider message that could not be sanitized.
const API_ERROR_DETAIL_UNAVAILABLE = "provider error message unavailable (out of memory)";

/// Record a provider error message for the CLI (secrets scrubbed, one line,
/// length capped by `sanitizeApiError`). Unsanitized text is never stored.
fn recordApiErrorDetail(allocator: std.mem.Allocator, provider_name: []const u8, text: []const u8) void {
    const sanitized = root.sanitizeApiError(allocator, text) catch null;
    defer if (sanitized) |s| allocator.free(s);
    root.setLastApiErrorDetail(provider_name, sanitized orelse API_ERROR_DETAIL_UNAVAILABLE);
}

/// Classification of a JSON error envelope that arrived where a stream was
/// expected (the body of a non-2xx response), with the provider's message
/// recorded for the CLI. Null when `body` is not a JSON error envelope.
fn jsonErrorBodyKind(allocator: std.mem.Allocator, provider_name: []const u8, body: []const u8) !?error_classify.ApiErrorKind {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return null;
    };
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const kind = error_classify.classifyKnownApiError(parsed.value.object) orelse return null;

    const message = try extractStreamErrorMessage(allocator, body, true);
    defer if (message) |m| allocator.free(m);
    var summary_buf: [1024]u8 = undefined;
    const text = message orelse
        error_classify.summarizeKnownApiError(parsed.value.object, &summary_buf) orelse
        body;
    recordApiErrorDetail(allocator, provider_name, text);
    return kind;
}

/// Classification of a non-SSE body (a non-2xx response): a JSON error
/// envelope by its fields; any other body is rate limited when its text says
/// so, else `other` (ApiError). The provider's text is recorded for the CLI.
fn errorBodyKind(allocator: std.mem.Allocator, provider_name: []const u8, body: []const u8) !error_classify.ApiErrorKind {
    if (try jsonErrorBodyKind(allocator, provider_name, body)) |kind| return kind;
    const trimmed = std.mem.trim(u8, body, " \t\r\n");
    recordApiErrorDetail(allocator, provider_name, trimmed);
    return if (text_helpers.isRateLimitedText(trimmed)) .rate_limited else .other;
}

/// Record a stream error for the CLI and fail the call. Not `CurlFailed`, so
/// providers do not re-send the request non-streaming.
fn failStream(provider_name: []const u8, message: []const u8) error{ProviderStreamError} {
    root.setLastApiErrorDetail(provider_name, message);
    return error.ProviderStreamError;
}

fn parseCurlVersionComponent(component: []const u8) ?u32 {
    var end: usize = 0;
    while (end < component.len and std.ascii.isDigit(component[end])) : (end += 1) {}
    if (end == 0) return null;
    return std.fmt.parseInt(u32, component[0..end], 10) catch null;
}

fn parseCurlVersionTriplet(version_line: []const u8) ?[3]u32 {
    const prefix = "curl ";
    if (!std.mem.startsWith(u8, version_line, prefix)) return null;

    const version_tail = version_line[prefix.len..];
    const version_end = std.mem.indexOfScalar(u8, version_tail, ' ') orelse version_tail.len;
    const version_token = version_tail[0..version_end];

    var parts = std.mem.splitScalar(u8, version_token, '.');
    const major = parseCurlVersionComponent(parts.next() orelse return null) orelse return null;
    const minor = parseCurlVersionComponent(parts.next() orelse return null) orelse return null;
    const patch = parseCurlVersionComponent(parts.next() orelse return null) orelse return null;
    return .{ major, minor, patch };
}

fn curlVersionSupportsFailWithBody(version_line: []const u8) bool {
    const version = parseCurlVersionTriplet(version_line) orelse return false;
    if (version[0] != 7) return version[0] > 7;
    if (version[1] != 76) return version[1] > 76;
    return version[2] >= 0;
}

fn detectCurlFailWithBodySupport(allocator: std.mem.Allocator) bool {
    const result = std_compat.process.Child.run(.{
        .allocator = allocator,
        .argv = &.{ "curl", "--version" },
        .max_output_bytes = 1024,
    }) catch return false;
    defer allocator.free(result.stdout);
    defer allocator.free(result.stderr);

    switch (result.term) {
        .exited => |code| if (code != 0) return false,
        else => return false,
    }

    const trimmed = std.mem.trim(u8, result.stdout, " \n\r\t");
    var line_it = std.mem.splitScalar(u8, trimmed, '\n');
    return curlVersionSupportsFailWithBody(line_it.first());
}

/// Prefer `--fail-with-body` so JSON API errors remain classifiable, but fall
/// back to `-f` on curl releases older than 7.76.0 where the newer flag fails.
pub fn curlFailFastArg(allocator: std.mem.Allocator) []const u8 {
    curl_fail_fast_arg_mutex.lock();
    defer curl_fail_fast_arg_mutex.unlock();

    if (curl_fail_with_body_supported_cache == null) {
        curl_fail_with_body_supported_cache = detectCurlFailWithBodySupport(allocator);
    }

    return if (curl_fail_with_body_supported_cache.?) "--fail-with-body" else "-f";
}

pub fn appendCurlStallDetectionArgs(argv_buf: [][]const u8, argc: *usize) void {
    for (stream_stall_detection_args) |arg| {
        argv_buf[argc.*] = arg;
        argc.* += 1;
    }
}

/// Content delta from an SSE chunk.
pub const DeltaContent = union(enum) {
    text: []const u8,
    reasoning: []const u8,

    pub fn deinit(self: DeltaContent, allocator: std.mem.Allocator) void {
        switch (self) {
            .text => |t| allocator.free(t),
            .reasoning => |r| allocator.free(r),
        }
    }
};

/// Result of parsing a single SSE line.
pub const SseLineResult = union(enum) {
    /// Text or reasoning delta content (owned, caller frees).
    delta: DeltaContent,
    /// Stream is complete ([DONE] sentinel).
    done: void,
    /// Token usage from a stream chunk.
    usage: root.TokenUsage,
    /// Mid-stream error chunk (non-null top-level `error`, with or without content):
    /// its message (owned, caller frees).
    stream_error: []const u8,
    /// Line should be skipped (empty, comment, or no content).
    skip: void,
};

const THINK_OPEN_TAG = "<think>";
const THINK_CLOSE_TAG = "</think>";

fn closeReasoningBlock(
    allocator: std.mem.Allocator,
    accumulated: *std.ArrayListUnmanaged(u8),
    in_reasoning: *bool,
    callback: root.StreamCallback,
    ctx: *anyopaque,
) !void {
    if (!in_reasoning.*) return;
    in_reasoning.* = false;
    try accumulated.appendSlice(allocator, THINK_CLOSE_TAG);
    callback(ctx, root.StreamChunk.textDelta(THINK_CLOSE_TAG));
}

fn appendDeltaContent(
    allocator: std.mem.Allocator,
    accumulated: *std.ArrayListUnmanaged(u8),
    in_reasoning: *bool,
    callback: root.StreamCallback,
    ctx: *anyopaque,
    content: DeltaContent,
) !void {
    switch (content) {
        .text => |text| {
            try closeReasoningBlock(allocator, accumulated, in_reasoning, callback, ctx);
            try accumulated.appendSlice(allocator, text);
            callback(ctx, root.StreamChunk.textDelta(text));
        },
        .reasoning => |reasoning| {
            if (!in_reasoning.*) {
                in_reasoning.* = true;
                try accumulated.appendSlice(allocator, THINK_OPEN_TAG);
                callback(ctx, root.StreamChunk.textDelta(THINK_OPEN_TAG));
            }
            try accumulated.appendSlice(allocator, reasoning);
            callback(ctx, root.StreamChunk.textDelta(reasoning));
        },
    }
}

/// Parse a single SSE line in OpenAI streaming format.
///
/// Handles:
/// - `data: [DONE]` → `.done`
/// - `data: {JSON}` → extracts `choices[0].delta.content` → `.delta`
/// - Empty lines, comments (`:`) → `.skip`
pub fn parseSseLine(allocator: std.mem.Allocator, line: []const u8) !SseLineResult {
    const trimmed = std_compat.mem.trimRight(u8, line, "\r");

    if (trimmed.len == 0) return .skip;
    if (trimmed[0] == ':') return .skip;

    // SSE uses "data:" with an optional single leading space before the value.
    const prefix = "data:";
    if (!std.mem.startsWith(u8, trimmed, prefix)) return .skip;

    const data = if (trimmed.len > prefix.len and trimmed[prefix.len] == ' ')
        trimmed[prefix.len + 1 ..]
    else
        trimmed[prefix.len..];

    if (data.len == 0) return .skip;

    if (std.mem.eql(u8, data, "[DONE]")) return .done;

    // A top-level `error` wins even when the chunk also carries delta content.
    // The substring check only skips the second parse for ordinary chunks; the
    // parse decides (an escaped `\"error\"` in text or a nested key does not count).
    if (std.mem.indexOf(u8, data, "\"error\"") != null) {
        if (try extractStreamErrorMessage(allocator, data, true)) |msg| return .{ .stream_error = msg };
    }

    const content = try extractDeltaContent(allocator, data) orelse {
        // No content delta — check for usage data (sent in the final chunk).
        if (extractStreamUsage(data)) |u| return .{ .usage = u };
        return .skip;
    };
    return .{ .delta = content };
}

/// True when an OpenAI-compatible SSE line reports `choices[0].finish_reason == "length"`
/// (the output cap). A chunk carrying content and the finish reason together counts.
pub fn sseLineFinishedByLength(allocator: std.mem.Allocator, line: []const u8) !bool {
    if (std.mem.indexOf(u8, line, "\"length\"") == null) return false;

    const trimmed = std_compat.mem.trimRight(u8, line, "\r");
    const prefix = "data:";
    if (!std.mem.startsWith(u8, trimmed, prefix)) return false;
    const data = if (trimmed.len > prefix.len and trimmed[prefix.len] == ' ')
        trimmed[prefix.len + 1 ..]
    else
        trimmed[prefix.len..];

    // Heap-backed parse so a large final chunk is still read; only lines naming
    // "length" get here. Malformed JSON is "not truncated"; OOM propagates.
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, data, .{}) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return false;
    };
    defer parsed.deinit();

    if (parsed.value != .object) return false;
    const choices = parsed.value.object.get("choices") orelse return false;
    if (choices != .array or choices.array.items.len == 0) return false;
    const first = choices.array.items[0];
    if (first != .object) return false;
    const finish_reason = first.object.get("finish_reason") orelse return false;
    return finish_reason == .string and std.mem.eql(u8, finish_reason.string, "length");
}

/// Extract `usage` object from an OpenAI-compatible streaming chunk.
/// The final chunk typically has `choices:[]` and a top-level `usage` object.
/// OpenAI usage chunks may contain nested objects (prompt_tokens_details,
/// completion_tokens_details) so we use a generous 32 KB stack buffer.
fn extractStreamUsage(json_str: []const u8) ?root.TokenUsage {
    // 32 KB is sufficient for OpenAI's nested usage objects.
    var buf: [32 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const alloc = fba.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, alloc, json_str, .{}) catch
        return null;
    defer parsed.deinit();

    if (parsed.value != .object) return null;
    const obj = parsed.value.object;
    const usage_val = obj.get("usage") orelse return null;
    if (usage_val != .object) return null;

    var usage = root.TokenUsage{};
    // Handle prompt_tokens (OpenAI) or input_tokens (Anthropic/some compatible)
    const prompt_val = usage_val.object.get("prompt_tokens") orelse
        usage_val.object.get("input_tokens");
    if (prompt_val) |v| {
        switch (v) {
            .integer => |n| usage.prompt_tokens = @intCast(@max(0, n)),
            .float => |f| usage.prompt_tokens = @intFromFloat(@max(0.0, f)),
            else => {},
        }
    }

    const completion_val = usage_val.object.get("completion_tokens") orelse
        usage_val.object.get("output_tokens");
    if (completion_val) |v| {
        switch (v) {
            .integer => |n| usage.completion_tokens = @intCast(@max(0, n)),
            .float => |f| usage.completion_tokens = @intFromFloat(@max(0.0, f)),
            else => {},
        }
    }

    if (usage_val.object.get("total_tokens")) |v| {
        switch (v) {
            .integer => |n| usage.total_tokens = @intCast(@max(0, n)),
            .float => |f| usage.total_tokens = @intFromFloat(@max(0.0, f)),
            else => {},
        }
    } else {
        usage.total_tokens = usage.prompt_tokens +| usage.completion_tokens;
    }

    // Require at least one non-zero field to treat this as a valid usage chunk.
    // This guards against "usage":null being coerced into a zero struct.
    if (usage.prompt_tokens == 0 and usage.completion_tokens == 0 and usage.total_tokens == 0) {
        return null;
    }

    return usage;
}

/// Extract visible streaming text or reasoning from an SSE JSON payload.
/// Returns owned DeltaContent or null if no content found.
pub fn extractDeltaContent(allocator: std.mem.Allocator, json_str: []const u8) !?DeltaContent {
    if (verbose.isVerbose()) {
        // NOTE: No unit test for this log path; it depends on global verbose
        // logging state. Keep payload bytes out of logs because SSE chunks can
        // contain user prompts, tool results, or model output.
        log.debug("SSE JSON payload received: len={d}", .{json_str.len});
    }

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, json_str, .{}) catch |err| {
        if (verbose.isVerbose()) log.err("Failed to parse SSE JSON payload: len={d} error={s}", .{ json_str.len, @errorName(err) });
        return error.InvalidSseJson;
    };
    defer parsed.deinit();

    const obj = parsed.value.object;
    const choices = obj.get("choices") orelse return null;
    if (choices != .array or choices.array.items.len == 0) return null;

    const first = choices.array.items[0];
    if (first != .object) return null;

    const delta = first.object.get("delta") orelse return null;
    if (delta != .object) return null;

    // Check content first, but only if not empty
    if (delta.object.get("content")) |content| {
        if (content == .string and content.string.len > 0) {
            return .{ .text = try allocator.dupe(u8, content.string) };
        }
    }

    // Fallback to various reasoning fields
    const reasoning_keys = [_][]const u8{ "reasoning", "reasoning_content", "reasoning_details" };
    for (reasoning_keys) |key| {
        if (delta.object.get(key)) |val| {
            if (val == .string and val.string.len > 0) {
                return .{ .reasoning = try allocator.dupe(u8, val.string) };
            }
            if (std.mem.eql(u8, key, "reasoning_details") and val == .array) {
                if (try root.extractReasoningTextFromDetails(allocator, val)) |text| {
                    return .{ .reasoning = text };
                }
            }
        }
    }

    return null;
}

// Sensitive-header detection lives in http_util (`isSensitiveHeaderName`)
// so log redaction here and argv hygiene there share one fragment list.

/// curl flags whose value carries the request body.
const curl_data_flags = [_][]const u8{ "-d", "--data", "--data-binary", "--data-raw" };

fn isCurlDataFlag(arg: []const u8) bool {
    for (curl_data_flags) |flag| {
        if (std.mem.eql(u8, arg, flag)) return true;
    }
    return false;
}

/// Append a `Name: value` header argument with the value redacted, keeping
/// the name so the log stays useful. An argument with no colon is not a
/// parseable header: fail closed and redact it entirely.
fn appendRedactedHeaderValue(cmd_buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, arg: []const u8) !void {
    if (std.mem.indexOfScalar(u8, arg, ':')) |colon| {
        // ": ***REDACTED***" always contains a space, so the quoted form
        // matches the generic quoting rule in formatCurlCommandForLog.
        try cmd_buf.append(allocator, '"');
        try cmd_buf.appendSlice(allocator, arg[0..colon]);
        try cmd_buf.appendSlice(allocator, ": ***REDACTED***");
        try cmd_buf.append(allocator, '"');
    } else {
        try cmd_buf.appendSlice(allocator, "***REDACTED***");
    }
}

/// Append a proxy URL with its userinfo (`scheme://user:pass@host`) redacted.
/// The last `@` after the scheme is treated as the userinfo delimiter, so an
/// `@` in the path fails closed by redacting too much, never too little.
/// URLs without userinfo are appended verbatim.
fn appendRedactedProxyUrl(cmd_buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, url: []const u8) !void {
    const after_scheme: usize = if (std.mem.indexOf(u8, url, "://")) |scheme| scheme + 3 else 0;
    const rest = url[after_scheme..];
    const at = std.mem.lastIndexOfScalar(u8, rest, '@') orelse {
        try cmd_buf.appendSlice(allocator, url);
        return;
    };
    try cmd_buf.appendSlice(allocator, url[0..after_scheme]);
    try cmd_buf.appendSlice(allocator, "***REDACTED***");
    try cmd_buf.appendSlice(allocator, rest[at..]);
}

/// Render a curl argv as a single space-joined, quoted string for the debug
/// log. Credentials never reach the log: the auth header slot
/// (`auth_arg_index` — always a credential whatever its name, see the custom
/// auth style in compatible.zig), values of sensitive `-H` headers, proxy
/// userinfo, and inline request bodies are all redacted. `@file` body
/// references carry no payload and stay visible.
/// Pure helper: allocates only the output. Caller owns the returned slice.
fn formatCurlCommandForLog(allocator: std.mem.Allocator, argv: []const []const u8, auth_arg_index: ?usize) ![]u8 {
    var cmd_buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer cmd_buf.deinit(allocator);
    for (argv, 0..) |arg, i| {
        if (i > 0) try cmd_buf.append(allocator, ' ');

        // The auth header slot is always a credential, whatever its name.
        if (auth_arg_index != null and auth_arg_index.? == i) {
            try appendRedactedHeaderValue(&cmd_buf, allocator, arg);
            continue;
        }

        // The argument after -H is a header. Redact by NAME so a neutral
        // header whose value merely mentions a secret stays useful; a -H
        // value with no colon is not a parseable header and fails closed.
        if (i > 0 and std.mem.eql(u8, argv[i - 1], "-H")) {
            const sensitive = if (std.mem.indexOfScalar(u8, arg, ':')) |colon|
                http_util.isSensitiveHeaderName(arg[0..colon])
            else
                true;
            if (sensitive) {
                try appendRedactedHeaderValue(&cmd_buf, allocator, arg);
                continue;
            }
        }

        // A proxy URL may embed credentials as userinfo; redact them.
        if (i > 0 and (std.mem.eql(u8, argv[i - 1], "--proxy") or std.mem.eql(u8, argv[i - 1], "-x"))) {
            try appendRedactedProxyUrl(&cmd_buf, allocator, arg);
            continue;
        }

        // Inline request bodies (full prompts) must never reach the log;
        // print the size instead. `@...` file references stay visible.
        if (i > 0 and isCurlDataFlag(argv[i - 1]) and !std.mem.startsWith(u8, arg, "@")) {
            var size_buf: [32]u8 = undefined;
            const size_str = std.fmt.bufPrint(&size_buf, "<{d} bytes>", .{arg.len}) catch unreachable;
            try cmd_buf.appendSlice(allocator, size_str);
            continue;
        }

        // Quote arguments that contain spaces or special chars for easy copy-paste
        if (std.mem.indexOfAny(u8, arg, " \t\"'") != null or std.mem.startsWith(u8, arg, "@")) {
            try cmd_buf.append(allocator, '"');
            try cmd_buf.appendSlice(allocator, arg);
            try cmd_buf.append(allocator, '"');
        } else {
            try cmd_buf.appendSlice(allocator, arg);
        }
    }
    return cmd_buf.toOwnedSlice(allocator);
}

/// Build the curl argv for `curlStream` (extracted so tests can assert no
/// credential reaches argv without spawning curl). The auth header goes
/// through `http_util.appendCurlHeaderArgs` with `forced_secret`, and the
/// URL plus any proxy userinfo go through `http_util.appendCurlUrlAndProxyArgs`
/// via `-K <config>`, so no secret reaches argv.
fn buildCurlStreamArgs(
    allocator: std.mem.Allocator,
    url: []const u8,
    body: []const u8,
    fail_fast_arg: []const u8,
    timeout_str: ?[]const u8,
    auth_header: ?[]const u8,
    extra_headers: []const []const u8,
    proxy: ?[]const u8,
    resolve_entry: ?[]const u8,
    argv_buf: [][]const u8,
    argc: *usize,
    header_file: *?http_util.CurlHeaderFile,
    config_file: *?http_util.CurlConfigFile,
    body_file: *?http_util.CurlBodyFile,
) !void {
    argv_buf[argc.*] = "curl";
    argc.* += 1;
    argv_buf[argc.*] = "-s";
    argc.* += 1;
    argv_buf[argc.*] = "--no-buffer";
    argc.* += 1;
    argv_buf[argc.*] = fail_fast_arg;
    argc.* += 1;

    if (timeout_str) |timeout| {
        argv_buf[argc.*] = "--max-time";
        argc.* += 1;
        argv_buf[argc.*] = timeout;
        argc.* += 1;
    }

    // Kill the curl process if transfer rate drops below 1 byte/second for 60 seconds.
    // This catches providers that open the SSE connection but stall mid-stream without
    // hitting the --max-time wall (e.g. glm-5 on infini-ai hanging on large contexts).
    appendCurlStallDetectionArgs(argv_buf, argc);

    argv_buf[argc.*] = "-X";
    argc.* += 1;
    argv_buf[argc.*] = "POST";
    argc.* += 1;
    argv_buf[argc.*] = "-H";
    argc.* += 1;
    argv_buf[argc.*] = "Content-Type: application/json";
    argc.* += 1;

    http_util.appendCurlResolveArgs(argv_buf, argc, resolve_entry);

    const tail_slots: usize = 2;
    try http_util.appendCurlUrlAndProxyArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], argc, url, proxy, config_file);

    try http_util.appendCurlHeaderArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], argc, extra_headers, auth_header, header_file);

    try http_util.appendCurlBodyFileArgs(allocator, argv_buf, argc, "--data-binary", "@", body, body_file);
}

/// Build the curl argv for `curlStreamAnthropic` (extracted like
/// `buildCurlStreamArgs`); `headers` may carry the `x-api-key` credential,
/// routed through the private header file by `appendCurlHeaderArgs`, and
/// the URL plus any proxy userinfo go through `-K <config>`.
fn buildCurlStreamAnthropicArgs(
    allocator: std.mem.Allocator,
    url: []const u8,
    body: []const u8,
    fail_fast_arg: []const u8,
    headers: []const []const u8,
    proxy: ?[]const u8,
    resolve_entry: ?[]const u8,
    argv_buf: [][]const u8,
    argc: *usize,
    header_file: *?http_util.CurlHeaderFile,
    config_file: *?http_util.CurlConfigFile,
    body_file: *?http_util.CurlBodyFile,
) !void {
    argv_buf[argc.*] = "curl";
    argc.* += 1;
    argv_buf[argc.*] = "-s";
    argc.* += 1;
    argv_buf[argc.*] = "--no-buffer";
    argc.* += 1;
    // A non-2xx response exits non-zero; with --fail-with-body its body still
    // arrives on stdout and `AnthropicStream` classifies it.
    argv_buf[argc.*] = fail_fast_arg;
    argc.* += 1;
    argv_buf[argc.*] = "-X";
    argc.* += 1;
    argv_buf[argc.*] = "POST";
    argc.* += 1;
    argv_buf[argc.*] = "-H";
    argc.* += 1;
    argv_buf[argc.*] = "Content-Type: application/json";
    argc.* += 1;

    http_util.appendCurlResolveArgs(argv_buf, argc, resolve_entry);

    const tail_slots: usize = 2;
    try http_util.appendCurlUrlAndProxyArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], argc, url, proxy, config_file);

    try http_util.appendCurlHeaderArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], argc, headers, null, header_file);

    try http_util.appendCurlBodyFileArgs(allocator, argv_buf, argc, "--data-binary", "@", body, body_file);
}

/// Run curl in SSE streaming mode and parse output line by line.
///
/// Spawns `curl -s --no-buffer` with the strongest supported fail-fast flag:
/// `--fail-with-body` on curl >= 7.76.0, otherwise `-f`.
/// For each SSE delta, calls `callback(ctx, chunk)`.
/// Returns accumulated result after stream completes.
pub fn curlStream(
    allocator: std.mem.Allocator,
    url: []const u8,
    body: []const u8,
    auth_header: ?[]const u8,
    extra_headers: []const []const u8,
    timeout_secs: u64,
    callback: root.StreamCallback,
    ctx: *anyopaque,
) !root.StreamChatResult {
    // Check verbose mode once at function start
    const log_enabled = verbose.isVerbose();
    const debug_log = std.log.scoped(.sse);

    // Build argv on stack (max 40 args)
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;

    var timeout_buf: [32]u8 = undefined;
    const timeout_str: ?[]const u8 = if (timeout_secs > 0)
        std.fmt.bufPrint(&timeout_buf, "{d}", .{timeout_secs}) catch unreachable
    else
        null;

    // Add proxy from environment if set
    const proxy = http_util.getProxyFromEnv(allocator) catch null;
    defer if (proxy) |p| allocator.free(p);

    const resolve_entry = try http_util.buildSafeResolveEntryForRemoteUrl(allocator, url);
    defer if (resolve_entry) |entry| allocator.free(entry);

    // The auth header is a credential regardless of its name: the builder
    // routes it (and any sensitive extra header) through a private header
    // file, so no secret reaches argv. The file is deleted by this defer,
    // which runs only after curl has exited (every return below waits; error
    // returns reap curl first via the errdefer at the spawn).
    var header_file: ?http_util.CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?http_util.CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    // The request body (the whole prompt) goes to a private file passed as
    // `--data-binary @<path>`, never inline in argv; also no argv length
    // limit (Windows ~32767 chars) for large bodies.
    var body_file: ?http_util.CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try buildCurlStreamArgs(allocator, url, body, curlFailFastArg(allocator), timeout_str, auth_header, extra_headers, proxy, resolve_entry, argv_buf[0..], &argc, &header_file, &config_file, &body_file);

    // Debug: log the request shape; body_len is the only body signal.
    if (log_enabled) {
        debug_log.info("curl argc={d}, body_len={d}", .{ argc, body.len });
    }

    // Debug: log the full curl command. Built only when logging is enabled;
    // the formatter redacts credentials (sensitive headers, proxy
    // userinfo) and renders inline bodies as a byte count. The auth header
    // now travels in the `-H @<file>` slot, which carries no secret.
    if (log_enabled) {
        if (formatCurlCommandForLog(allocator, argv_buf[0..argc], null) catch null) |cmd_str| {
            defer allocator.free(cmd_str);
            // The URL is in the -K config file, not argv: log it redacted.
            debug_log.info(curl_command_log_fmt, .{ cmd_str, http_util.redactedUrl(url) });
        }
    }

    var child = std_compat.process.Child.init(argv_buf[0..argc], allocator);
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Ignore;

    if (log_enabled) {
        debug_log.info("spawning curl process...", .{});
    }
    try child.spawn();
    // Any error return below (an allocation failure while accumulating the
    // stream, say) must not leave curl running with nobody reading its stdout:
    // stop and reap it boundedly, before the header/body temp-file defers run.
    // A no-op once the child has been reaped by the waits below.
    // NOTE: no unit test for this errdefer — the argv hardcodes curl and a
    // spawned child sees only the startup environ snapshot (src/test_env.zig),
    // so a curl stub cannot be substituted hermetically.
    errdefer process_util.abortChild(&child);
    // /stop (the thread interrupt flag) ends curl, which ends the read loop.
    var cancel_watch = http_util.CurlCancelWatch.init();
    try cancel_watch.start(&child);
    defer cancel_watch.stop();
    if (log_enabled) {
        const pid: i64 = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(child.id)) else child.id;
        debug_log.info("curl process spawned, pid={d}", .{pid});
    }

    // Read stdout line by line, parse SSE events
    var accumulated: std.ArrayListUnmanaged(u8) = .empty;
    defer accumulated.deinit(allocator);

    var line_buf: std.ArrayListUnmanaged(u8) = .empty;
    defer line_buf.deinit(allocator);

    const stdout_file = child.stdout.?;
    var read_buf: [4096]u8 = undefined;
    var saw_done = false;
    var total_stdout: usize = 0;
    var stream_usage: ?root.TokenUsage = null;
    var in_reasoning = false;
    var truncated = false;
    var stream_error: ?[]const u8 = null;
    defer if (stream_error) |msg| allocator.free(msg);

    outer: while (true) {
        const n = stdout_file.read(&read_buf) catch |err| {
            if (log_enabled) {
                debug_log.info("stdout read error: {}", .{err});
            }
            break;
        };
        if (n == 0) {
            if (log_enabled) {
                debug_log.info("stdout read returned 0 bytes (EOF)", .{});
            }
            break;
        }
        total_stdout += n;

        if (log_enabled) {
            debug_log.info("stdout read {d} bytes", .{n});
        }

        // Check if this is JSON (starts with '{')
        if (total_stdout == n and read_buf[0] == '{') {
            if (log_enabled) {
                debug_log.info("Detected JSON response, not SSE", .{});
            }
            // This is a JSON error, not SSE: read the whole body (it may span
            // several reads) before classifying it.
            var json_response: std.ArrayListUnmanaged(u8) = .empty;
            defer json_response.deinit(allocator);
            try json_response.appendSlice(allocator, read_buf[0..n]);
            while (json_response.items.len < MAX_STREAM_ERROR_BODY_BYTES) {
                const more = stdout_file.read(&read_buf) catch break;
                if (more == 0) break;
                try json_response.appendSlice(allocator, read_buf[0..@min(more, MAX_STREAM_ERROR_BODY_BYTES - json_response.items.len)]);
            }
            // Drain the rest so curl can exit before wait().
            while (true) {
                const more = stdout_file.read(&read_buf) catch break;
                if (more == 0) break;
            }

            // Classify the error and keep the provider's message for the CLI.
            cancel_watch.stop();
            if (try jsonErrorBodyKind(allocator, "stream", json_response.items)) |kind| {
                _ = child.wait() catch {};
                return error_classify.kindToError(kind);
            }

            // Return a meaningful error
            _ = child.wait() catch {};
            debug_log.err("Server returned JSON error payload: len={d}", .{json_response.items.len});
            return error.ServerError;
        }

        for (read_buf[0..n]) |byte| {
            if (byte == '\n') {
                if (log_enabled) {
                    debug_log.info("parsing SSE line: len={d}", .{line_buf.items.len});
                }
                if (try sseLineFinishedByLength(allocator, line_buf.items)) truncated = true;
                const result = parseSseLine(allocator, line_buf.items) catch {
                    line_buf.clearRetainingCapacity();
                    continue;
                };
                line_buf.clearRetainingCapacity();
                switch (result) {
                    .delta => |content| {
                        defer content.deinit(allocator);
                        try appendDeltaContent(allocator, &accumulated, &in_reasoning, callback, ctx, content);
                    },
                    .usage => |u| stream_usage = u,
                    .stream_error => |msg| {
                        stream_error = msg;
                        break :outer;
                    },
                    .done => {
                        if (log_enabled) {
                            debug_log.info("SSE stream done", .{});
                        }
                        saw_done = true;
                        break :outer;
                    },
                    .skip => {},
                }
            } else {
                try line_buf.append(allocator, byte);
            }
        }
    }

    if (log_enabled) {
        debug_log.info("stdout stream ended, saw_done={}, accumulated_len={d}, total_stdout={d}", .{ saw_done, accumulated.items.len, total_stdout });
    }
    // A stream /stop cut short is no reply: the text so far is not returned
    // as a partial answer. The errdefer reaps the stopped curl.
    if (!saw_done and cancel_watch.interrupted()) return error.CurlInterrupted;

    // Parse a trailing line when the stream ends without a final '\n'.
    if (!saw_done and stream_error == null and line_buf.items.len > 0) {
        if (try sseLineFinishedByLength(allocator, line_buf.items)) truncated = true;
        const trailing = parseSseLine(allocator, line_buf.items) catch null;
        line_buf.clearRetainingCapacity();
        if (trailing) |result| {
            switch (result) {
                .delta => |content| {
                    defer content.deinit(allocator);
                    try appendDeltaContent(allocator, &accumulated, &in_reasoning, callback, ctx, content);
                },
                .usage => |u| stream_usage = u,
                .stream_error => |msg| stream_error = msg,
                .done => {},
                .skip => {},
            }
        }
    }

    // Drain remaining stdout to prevent deadlock on wait()
    while (true) {
        const n = stdout_file.read(&read_buf) catch break;
        if (n == 0) break;
        if (log_enabled) {
            debug_log.info("drained {d} more stdout bytes", .{n});
        }
    }

    if (log_enabled) {
        debug_log.info("waiting for curl process to exit...", .{});
    }
    // Stopped (joined) before the reap: a /stop after it must not signal a
    // reaped, possibly reused, pid. A /stop during the drain still counts.
    cancel_watch.stop();
    if (!saw_done and cancel_watch.interrupted()) return error.CurlInterrupted;
    testStopBeforeWait();
    const term = child.wait() catch |err| {
        // The recovery below returns normally, past the errdefer.
        process_util.abortChild(&child);
        log.err("curlStream child.wait failed: {}", .{err});
        if (!saw_done and cancel_watch.interrupted()) return error.CurlInterrupted;
        if (stream_error) |msg| return failStream("stream", msg);
        if (root.shouldRecoverPartialStream(accumulated.items.len, saw_done)) {
            log.warn("curlStream proceeding despite wait failure after partial stream output", .{});
            try closeReasoningBlock(allocator, &accumulated, &in_reasoning, callback, ctx);
            callback(ctx, root.StreamChunk.finalChunk());
            return finalizeStreamResult(allocator, accumulated.items, stream_usage, truncated);
        }
        return error.CurlWaitError;
    };
    if (log_enabled) {
        debug_log.info("curl process terminated: {}", .{term});
    }
    // A /stop up to the reap makes a cut stream no reply, partial or not.
    if (!saw_done and cancel_watch.interrupted()) return error.CurlInterrupted;
    // A provider error event fails the call whatever curl's exit code; the
    // text received before it is never returned as a reply.
    if (stream_error) |msg| return failStream("stream", msg);
    switch (term) {
        .exited => |code| if (code != 0) {
            if (root.shouldRecoverPartialStream(accumulated.items.len, saw_done)) {
                log.warn("curlStream exit code {d} after partial stream output; returning accumulated output", .{code});
                try closeReasoningBlock(allocator, &accumulated, &in_reasoning, callback, ctx);
                callback(ctx, root.StreamChunk.finalChunk());
                return finalizeStreamResult(allocator, accumulated.items, stream_usage, truncated);
            }
            return error.CurlFailed;
        },
        else => {
            if (root.shouldRecoverPartialStream(accumulated.items.len, saw_done)) {
                log.warn("curlStream abnormal termination after partial stream output; returning accumulated output", .{});
                try closeReasoningBlock(allocator, &accumulated, &in_reasoning, callback, ctx);
                callback(ctx, root.StreamChunk.finalChunk());
                return finalizeStreamResult(allocator, accumulated.items, stream_usage, truncated);
            }
            return error.CurlFailed;
        },
    }

    // Signal stream completion only after curl exits successfully.
    try closeReasoningBlock(allocator, &accumulated, &in_reasoning, callback, ctx);
    callback(ctx, root.StreamChunk.finalChunk());
    return finalizeStreamResult(allocator, accumulated.items, stream_usage, truncated);
}

// ════════════════════════════════════════════════════════════════════════════
// Anthropic SSE Parsing
// ════════════════════════════════════════════════════════════════════════════

/// Fields read from an Anthropic `message_delta` event.
pub const AnthropicMessageDelta = struct {
    output_tokens: ?u32 = null,
    /// `delta.stop_reason == "max_tokens"`: the reply was cut at the output cap.
    stop_max_tokens: bool = false,
};

/// Result of parsing a single Anthropic SSE line.
pub const AnthropicSseResult = union(enum) {
    /// Remember this event type (caller tracks state).
    event: []const u8,
    /// Text delta content (owned, caller frees).
    delta: []const u8,
    /// `message_delta`: output token count and whether the stop was the output cap.
    message_delta: AnthropicMessageDelta,
    /// Message of an `event: error` (owned, caller frees).
    stream_error: []const u8,
    /// Stream is complete (message_stop).
    done: void,
    /// Line should be skipped (empty, comment, or uninteresting event).
    skip: void,
};

/// Parse a single SSE line in Anthropic streaming format.
///
/// Anthropic SSE is stateful: `event:` lines set the context for subsequent `data:` lines.
/// The caller must track `current_event` across calls.
///
/// - `event: X` → `.event` (caller remembers X)
/// - `data: {JSON}` + current_event=="content_block_delta" → extracts `delta.text` → `.delta`
/// - `data: {JSON}` + current_event=="message_delta" → `usage.output_tokens` and
///   `delta.stop_reason == "max_tokens"` → `.message_delta`
/// - `data: {JSON}` + current_event=="error" → the error message → `.stream_error`
/// - `data: {JSON}` + current_event=="message_stop" → `.done`
/// - Everything else → `.skip`
pub fn parseAnthropicSseLine(allocator: std.mem.Allocator, line: []const u8, current_event: []const u8) !AnthropicSseResult {
    const trimmed = std_compat.mem.trimRight(u8, line, "\r");

    if (trimmed.len == 0) return .skip;
    if (trimmed[0] == ':') return .skip;

    // Handle "event: TYPE" lines
    const event_prefix = "event: ";
    if (std.mem.startsWith(u8, trimmed, event_prefix)) {
        return .{ .event = trimmed[event_prefix.len..] };
    }

    // Handle "data: {JSON}" lines
    const data_prefix = "data: ";
    if (!std.mem.startsWith(u8, trimmed, data_prefix)) return .skip;

    const data = trimmed[data_prefix.len..];

    if (std.mem.eql(u8, current_event, "message_stop")) return .done;

    if (std.mem.eql(u8, current_event, "content_block_delta")) {
        const text = try extractAnthropicDelta(allocator, data) orelse return .skip;
        return .{ .delta = text };
    }

    if (std.mem.eql(u8, current_event, "message_delta")) {
        return .{ .message_delta = try extractAnthropicMessageDelta(allocator, data) };
    }

    if (std.mem.eql(u8, current_event, "error")) {
        return .{ .stream_error = (try extractStreamErrorMessage(allocator, data, false)).? };
    }

    return .skip;
}

/// Read `usage.output_tokens` and `delta.stop_reason` from a message_delta payload.
fn extractAnthropicMessageDelta(allocator: std.mem.Allocator, json_str: []const u8) !AnthropicMessageDelta {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, json_str, .{}) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return error.InvalidSseJson;
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidSseJson;
    const obj = parsed.value.object;

    var result = AnthropicMessageDelta{};
    if (obj.get("usage")) |usage| {
        if (usage == .object) {
            if (usage.object.get("output_tokens")) |tokens| {
                if (tokens == .integer and tokens.integer >= 0) {
                    result.output_tokens = std.math.cast(u32, tokens.integer) orelse std.math.maxInt(u32);
                }
            }
        }
    }
    if (obj.get("delta")) |delta| {
        if (delta == .object) {
            if (delta.object.get("stop_reason")) |reason| {
                result.stop_max_tokens = reason == .string and std.mem.eql(u8, reason.string, "max_tokens");
            }
        }
    }
    return result;
}

/// A line of SSE framing: a comment or one of the SSE fields.
fn isSseFieldLine(line: []const u8) bool {
    if (line[0] == ':') return true;
    const fields = [_][]const u8{ "event:", "data:", "id:", "retry:" };
    for (fields) |field| if (std.mem.startsWith(u8, line, field)) return true;
    return false;
}

/// Stateful Anthropic SSE accumulator, fed one line at a time (curl output or a test stub).
pub const AnthropicStream = struct {
    accumulated: std.ArrayListUnmanaged(u8) = .empty,
    /// Name of the current `event:` (owned).
    current_event: ?[]const u8 = null,
    usage: root.TokenUsage = .{},
    saw_done: bool = false,
    /// A `message_delta` reported `stop_reason: "max_tokens"`.
    truncated: bool = false,
    /// Message of an `event: error` (owned); `finish` turns it into an error.
    error_message: ?[]const u8 = null,
    /// An SSE line (`event:`, `data:`, comment, ...) has been seen.
    saw_sse: bool = false,
    /// Non-SSE lines received before any SSE line: the body of a non-2xx
    /// response, e.g. `{"type":"error","error":{...}}`. `finish` turns it into
    /// an error; capped at MAX_STREAM_ERROR_BODY_BYTES.
    error_body: std.ArrayListUnmanaged(u8) = .empty,
    /// Bytes of the current, not yet terminated line (`feedBytes`).
    line_buf: std.ArrayListUnmanaged(u8) = .empty,

    /// Feed one SSE line (without its trailing '\n'). Returns true when the caller
    /// should stop reading: `message_stop` or an `error` event.
    pub fn feedLine(
        self: *AnthropicStream,
        allocator: std.mem.Allocator,
        line: []const u8,
        callback: root.StreamCallback,
        ctx: *anyopaque,
    ) !bool {
        if (!self.saw_sse) {
            const trimmed = std_compat.mem.trimRight(u8, line, "\r");
            if (trimmed.len == 0) return false;
            // Once a non-SSE line was seen, the rest is that body too (an HTML
            // page can have a `:root {` or `data:` line).
            if (self.error_body.items.len > 0 or !isSseFieldLine(trimmed)) {
                // A response body, not a stream: keep it for `finish`.
                if (self.error_body.items.len > 0) try self.appendErrorBody(allocator, "\n");
                try self.appendErrorBody(allocator, trimmed);
                return false;
            }
            self.saw_sse = true;
        }
        const result = parseAnthropicSseLine(allocator, line, self.current_event orelse "") catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return false; // unparseable data line: skip it, as before
        };
        switch (result) {
            .event => |ev| {
                // `ev` points into the caller's line buffer; keep a copy.
                const owned = try allocator.dupe(u8, ev);
                if (self.current_event) |old| allocator.free(old);
                self.current_event = owned;
            },
            .delta => |text| {
                defer allocator.free(text);
                try self.accumulated.appendSlice(allocator, text);
                callback(ctx, root.StreamChunk.textDelta(text));
            },
            .message_delta => |md| {
                if (md.output_tokens) |tokens| self.usage.completion_tokens = tokens;
                if (md.stop_max_tokens) self.truncated = true;
            },
            .stream_error => |msg| {
                if (self.error_message) |old| allocator.free(old);
                self.error_message = msg;
                return true;
            },
            .done => {
                self.saw_done = true;
                return true;
            },
            .skip => {},
        }
        return false;
    }

    /// Result of the stream so far. A recorded error event becomes
    /// `error.ProviderStreamError` (detail kept for the CLI) instead of the partial text.
    pub fn finish(self: *AnthropicStream, allocator: std.mem.Allocator) !root.StreamChatResult {
        if (self.error_message) |msg| return failStream("anthropic", msg);
        if (self.hasErrorBody()) return error_classify.kindToError(try errorBodyKind(allocator, "anthropic", self.error_body.items));
        return finalizeStreamResult(allocator, self.accumulated.items, self.usage, self.truncated);
    }

    /// The input so far is a failure: an `error` event, or a non-SSE response
    /// body (non-2xx). `finish` returns the error; check before curl's exit code.
    pub fn failed(self: *const AnthropicStream) bool {
        return self.error_message != null or self.hasErrorBody();
    }

    fn hasErrorBody(self: *const AnthropicStream) bool {
        return !self.saw_sse and self.error_body.items.len > 0;
    }

    fn appendErrorBody(self: *AnthropicStream, allocator: std.mem.Allocator, bytes: []const u8) !void {
        const room = MAX_STREAM_ERROR_BODY_BYTES -| self.error_body.items.len;
        try self.error_body.appendSlice(allocator, bytes[0..@min(bytes.len, room)]);
    }

    /// Split raw SSE bytes into lines and feed each complete one; a partial
    /// last line stays buffered for the next call or `feedEof`. Returns true
    /// when the caller should stop reading.
    pub fn feedBytes(
        self: *AnthropicStream,
        allocator: std.mem.Allocator,
        bytes: []const u8,
        callback: root.StreamCallback,
        ctx: *anyopaque,
    ) !bool {
        for (bytes) |byte| {
            if (byte == '\n') {
                const stop = try self.feedLine(allocator, self.line_buf.items, callback, ctx);
                self.line_buf.clearRetainingCapacity();
                if (stop) return true;
            } else {
                try self.line_buf.append(allocator, byte);
            }
        }
        return false;
    }

    /// End of input: feed a last line that arrived without its '\n' (a trailing
    /// `error` or `message_delta` must not be lost), unless reading already stopped.
    pub fn feedEof(
        self: *AnthropicStream,
        allocator: std.mem.Allocator,
        callback: root.StreamCallback,
        ctx: *anyopaque,
    ) !void {
        defer self.line_buf.clearRetainingCapacity();
        if (self.saw_done or self.error_message != null or self.line_buf.items.len == 0) return;
        _ = try self.feedLine(allocator, self.line_buf.items, callback, ctx);
    }

    pub fn deinit(self: *AnthropicStream, allocator: std.mem.Allocator) void {
        self.line_buf.deinit(allocator);
        self.accumulated.deinit(allocator);
        self.error_body.deinit(allocator);
        if (self.current_event) |ev| allocator.free(ev);
        if (self.error_message) |msg| allocator.free(msg);
        self.* = .{};
    }
};

/// Extract `delta.text` from an Anthropic content_block_delta JSON payload.
/// Returns owned slice or null if not a text_delta.
pub fn extractAnthropicDelta(allocator: std.mem.Allocator, json_str: []const u8) !?[]const u8 {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, json_str, .{}) catch
        return error.InvalidSseJson;
    defer parsed.deinit();

    const obj = parsed.value.object;
    const delta = obj.get("delta") orelse return null;
    if (delta != .object) return null;

    const dtype = delta.object.get("type") orelse return null;
    if (dtype != .string or !std.mem.eql(u8, dtype.string, "text_delta")) return null;

    const text = delta.object.get("text") orelse return null;
    if (text != .string) return null;
    if (text.string.len == 0) return null;

    return try allocator.dupe(u8, text.string);
}

/// Extract `usage.output_tokens` from an Anthropic message_delta JSON payload.
/// Returns token count or null if not present.
pub fn extractAnthropicUsage(json_str: []const u8) !?u32 {
    // Use a stack buffer for parsing to avoid needing an allocator
    var buf: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const allocator = fba.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, json_str, .{}) catch
        return error.InvalidSseJson;
    defer parsed.deinit();

    const obj = parsed.value.object;
    const usage = obj.get("usage") orelse return null;
    if (usage != .object) return null;

    const output_tokens = usage.object.get("output_tokens") orelse return null;
    if (output_tokens != .integer) return null;

    return @intCast(output_tokens.integer);
}

/// Run curl in SSE streaming mode for Anthropic and parse output line by line.
///
/// Similar to `curlStream()` but uses stateful Anthropic SSE parsing.
/// `headers` is a slice of pre-formatted header strings (e.g. "x-api-key: sk-...").
pub fn curlStreamAnthropic(
    allocator: std.mem.Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    callback: root.StreamCallback,
    ctx: *anyopaque,
) !root.StreamChatResult {
    // Build argv on stack (max 40 args)
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;

    // Add proxy from environment if set
    const proxy = http_util.getProxyFromEnv(allocator) catch null;
    defer if (proxy) |p| allocator.free(p);

    const resolve_entry = try http_util.buildSafeResolveEntryForRemoteUrl(allocator, url);
    defer if (resolve_entry) |entry| allocator.free(entry);

    var header_file: ?http_util.CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?http_util.CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    var body_file: ?http_util.CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try buildCurlStreamAnthropicArgs(allocator, url, body, curlFailFastArg(allocator), headers, proxy, resolve_entry, argv_buf[0..], &argc, &header_file, &config_file, &body_file);

    var child = std_compat.process.Child.init(argv_buf[0..argc], allocator);
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Ignore;

    try child.spawn();
    // Any error return below (an allocation failure while accumulating the
    // stream, say) must not leave curl running with nobody reading its stdout:
    // stop and reap it boundedly, before the header/body temp-file defers run.
    // A no-op once the child has been reaped by the wait below.
    // NOTE: no unit test for this errdefer — the argv hardcodes curl and a
    // spawned child sees only the startup environ snapshot (src/test_env.zig),
    // so a curl stub cannot be substituted hermetically.
    errdefer process_util.abortChild(&child);
    // /stop (the thread interrupt flag) ends curl, which ends the read loop.
    var cancel_watch = http_util.CurlCancelWatch.init();
    try cancel_watch.start(&child);
    defer cancel_watch.stop();

    // Read stdout line by line, parse Anthropic SSE events
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    const file = child.stdout.?;
    var read_buf: [4096]u8 = undefined;

    while (true) {
        const n = file.read(&read_buf) catch break;
        if (n == 0) break;
        if (try stream.feedBytes(allocator, read_buf[0..n], callback, ctx)) break;
    }
    // A stream /stop cut short is no reply (see curlStream).
    if (!stream.saw_done and cancel_watch.interrupted()) return error.CurlInterrupted;
    // A last line without its '\n' (e.g. a trailing error event) still counts.
    try stream.feedEof(allocator, callback, ctx);

    // Drain remaining stdout to prevent deadlock on wait()
    while (true) {
        const n = file.read(&read_buf) catch break;
        if (n == 0) break;
    }

    // Every return below goes through `stream.finish`, so `.truncated` survives,
    // and a recorded error event or error body fails the call whatever curl's
    // exit code.
    // Stopped before the reap; a /stop during the drain still counts (see
    // curlStream).
    cancel_watch.stop();
    if (!stream.saw_done and cancel_watch.interrupted()) return error.CurlInterrupted;
    testStopBeforeWait();
    const term = child.wait() catch |err| {
        // The recovery below returns normally, past the errdefer.
        process_util.abortChild(&child);
        log.err("curlStreamAnthropic child.wait failed: {}", .{err});
        if (!stream.saw_done and cancel_watch.interrupted()) return error.CurlInterrupted;
        if (stream.failed()) return stream.finish(allocator);
        if (root.shouldRecoverPartialStream(stream.accumulated.items.len, stream.saw_done)) {
            log.warn("curlStreamAnthropic proceeding despite wait failure after partial stream output", .{});
            callback(ctx, root.StreamChunk.finalChunk());
            return stream.finish(allocator);
        }
        return error.CurlWaitError;
    };
    if (!stream.saw_done and cancel_watch.interrupted()) return error.CurlInterrupted;
    if (stream.failed()) return stream.finish(allocator);
    switch (term) {
        .exited => |code| if (code != 0) {
            if (root.shouldRecoverPartialStream(stream.accumulated.items.len, stream.saw_done)) {
                log.warn("curlStreamAnthropic exit code {d} after partial stream output; returning accumulated output", .{code});
                callback(ctx, root.StreamChunk.finalChunk());
                return stream.finish(allocator);
            }
            return error.CurlFailed;
        },
        else => {
            if (root.shouldRecoverPartialStream(stream.accumulated.items.len, stream.saw_done)) {
                log.warn("curlStreamAnthropic abnormal termination after partial stream output; returning accumulated output", .{});
                callback(ctx, root.StreamChunk.finalChunk());
                return stream.finish(allocator);
            }
            return error.CurlFailed;
        },
    }

    callback(ctx, root.StreamChunk.finalChunk());
    return stream.finish(allocator);
}

// ════════════════════════════════════════════════════════════════════════════
// Tests
// ════════════════════════════════════════════════════════════════════════════

test "parseSseLine valid delta" {
    const allocator = std.testing.allocator;
    const result = try parseSseLine(allocator, "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}");
    switch (result) {
        .delta => |d| {
            defer d.deinit(allocator);
            try std.testing.expectEqualStrings("Hello", d.text);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "parseSseLine valid delta without optional space" {
    const allocator = std.testing.allocator;
    const result = try parseSseLine(allocator, "data:{\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}");
    switch (result) {
        .delta => |d| {
            defer d.deinit(allocator);
            try std.testing.expectEqualStrings("Hello", d.text);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "buildCurlStreamArgs keeps the auth header out of argv" {
    const allocator = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?http_util.CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?http_util.CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    var body_file: ?http_util.CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try buildCurlStreamArgs(allocator, "https://api.example.com/v1/chat", "body", "-f", null, "Authorization: Bearer sk-test-secret", &.{"X-Trace: abc"}, null, null, argv_buf[0..], &argc, &header_file, &config_file, &body_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "sk-test-secret") == null);
    }
    try std.testing.expect(header_file != null);
    try std.testing.expect(config_file != null);
    for (argv_buf[0..argc]) |arg| try std.testing.expect(std.mem.indexOf(u8, arg, "api.example.com") == null);
}

test "buildCurlStreamAnthropicArgs keeps secret headers out of argv" {
    const allocator = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?http_util.CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?http_util.CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    var body_file: ?http_util.CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try buildCurlStreamAnthropicArgs(allocator, "https://api.example.com/v1/messages", "body", "-f", &.{
        "x-api-key: sk-test-secret",
        "Accept: text/event-stream",
    }, null, null, argv_buf[0..], &argc, &header_file, &config_file, &body_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "sk-test-secret") == null);
    }
    try std.testing.expect(header_file != null);
    try std.testing.expect(config_file != null);
    for (argv_buf[0..argc]) |arg| try std.testing.expect(std.mem.indexOf(u8, arg, "api.example.com") == null);
}

test "buildCurlStreamArgs keeps proxy userinfo out of argv" {
    const allocator = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?http_util.CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?http_util.CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    var body_file: ?http_util.CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try buildCurlStreamArgs(allocator, "https://api.example.com/v1/chat", "body", "-f", null, null, &.{}, "http://u:p4ss@proxy:3128", null, argv_buf[0..], &argc, &header_file, &config_file, &body_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "p4ss") == null);
    }
    try std.testing.expect(config_file != null);
    const logged = try formatCurlCommandForLog(allocator, argv_buf[0..argc], null);
    defer allocator.free(logged);
    try std.testing.expect(std.mem.indexOf(u8, logged, "-K ") != null);
    try std.testing.expect(std.mem.indexOf(u8, logged, "p4ss") == null);
}

test "buildCurlStreamAnthropicArgs keeps proxy userinfo out of argv" {
    const allocator = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?http_util.CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?http_util.CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    var body_file: ?http_util.CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try buildCurlStreamAnthropicArgs(allocator, "https://api.example.com/v1/messages", "body", "-f", &.{}, "http://u:p4ss@proxy:3128", null, argv_buf[0..], &argc, &header_file, &config_file, &body_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "p4ss") == null);
    }
    try std.testing.expect(config_file != null);
}

test "appendCurlStallDetectionArgs appends curl speed flags in order" {
    // Regression: stalled SSE streams must trip curl's speed-limit instead of
    // hanging until --max-time expires with an idle-but-open connection.
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    appendCurlStallDetectionArgs(argv_buf[0..], &argc);

    try std.testing.expectEqual(@as(usize, 4), argc);
    try std.testing.expectEqualStrings("--speed-limit", argv_buf[0]);
    try std.testing.expectEqualStrings("1", argv_buf[1]);
    try std.testing.expectEqualStrings("--speed-time", argv_buf[2]);
    try std.testing.expectEqualStrings("60", argv_buf[3]);
}

test "parseSseLine DONE sentinel" {
    const result = try parseSseLine(std.testing.allocator, "data: [DONE]");
    try std.testing.expect(result == .done);
}

test "parseSseLine DONE sentinel without optional space" {
    const result = try parseSseLine(std.testing.allocator, "data:[DONE]");
    try std.testing.expect(result == .done);
}

test "curlVersionSupportsFailWithBody rejects curl older than 7.76.0" {
    try std.testing.expect(!curlVersionSupportsFailWithBody("curl 7.68.0 (x86_64-pc-linux-gnu) libcurl/7.68.0"));
}

test "curlVersionSupportsFailWithBody accepts curl 7.76.0 and newer" {
    try std.testing.expect(curlVersionSupportsFailWithBody("curl 7.76.0 (x86_64-pc-linux-gnu) libcurl/7.76.0"));
    try std.testing.expect(curlVersionSupportsFailWithBody("curl 8.17.0 (x86_64-alpine-linux-musl) libcurl/8.17.0"));
}

test "curlVersionSupportsFailWithBody tolerates suffixes in version token" {
    try std.testing.expect(curlVersionSupportsFailWithBody("curl 8.17.0-DEV (x86_64) libcurl/8.17.0"));
}

test "parseSseLine empty line" {
    const result = try parseSseLine(std.testing.allocator, "");
    try std.testing.expect(result == .skip);
}

test "parseSseLine comment" {
    const result = try parseSseLine(std.testing.allocator, ":keep-alive");
    try std.testing.expect(result == .skip);
}

test "parseSseLine empty data field" {
    const result = try parseSseLine(std.testing.allocator, "data:");
    try std.testing.expect(result == .skip);
}

test "parseSseLine delta without content" {
    const result = try parseSseLine(std.testing.allocator, "data: {\"choices\":[{\"delta\":{}}]}");
    try std.testing.expect(result == .skip);
}

test "parseSseLine empty choices" {
    const result = try parseSseLine(std.testing.allocator, "data: {\"choices\":[]}");
    try std.testing.expect(result == .skip);
}

test "parseSseLine invalid JSON" {
    try std.testing.expectError(error.InvalidSseJson, parseSseLine(std.testing.allocator, "data: not-json{{{"));
}

test "extractDeltaContent with content" {
    const allocator = std.testing.allocator;
    const d = (try extractDeltaContent(allocator, "{\"choices\":[{\"delta\":{\"content\":\"world\"}}]}")).?;
    defer d.deinit(allocator);
    try std.testing.expectEqualStrings("world", d.text);
}

test "extractDeltaContent without content" {
    const result = try extractDeltaContent(std.testing.allocator, "{\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}");
    try std.testing.expect(result == null);
}

test "extractDeltaContent empty content" {
    const result = try extractDeltaContent(std.testing.allocator, "{\"choices\":[{\"delta\":{\"content\":\"\"}}]}");
    try std.testing.expect(result == null);
}

test "extractDeltaContent falls back to reasoning_content when content empty" {
    const allocator = std.testing.allocator;
    const d = (try extractDeltaContent(allocator, "{\"choices\":[{\"delta\":{\"content\":\"\",\"reasoning_content\":\"step by step\"}}]}")).?;
    defer d.deinit(allocator);
    try std.testing.expectEqualStrings("step by step", d.reasoning);
}

// Regression: OpenRouter's documented chat stream uses delta.reasoning.
test "extractDeltaContent falls back to reasoning when content missing" {
    const allocator = std.testing.allocator;
    const d = (try extractDeltaContent(allocator, "{\"choices\":[{\"delta\":{\"reasoning\":\"step by step\"}}]}")).?;
    defer d.deinit(allocator);
    try std.testing.expectEqualStrings("step by step", d.reasoning);
}

test "extractDeltaContent falls back to reasoning_content when content missing" {
    const allocator = std.testing.allocator;
    const d = (try extractDeltaContent(allocator, "{\"choices\":[{\"delta\":{\"reasoning_content\":\"step by step\"}}]}")).?;
    defer d.deinit(allocator);
    try std.testing.expectEqualStrings("step by step", d.reasoning);
}

// Regression: OpenRouter's current normalized streaming shape uses reasoning_details.
test "extractDeltaContent falls back to reasoning_details when content missing" {
    const allocator = std.testing.allocator;
    const d = (try extractDeltaContent(
        allocator,
        "{\"choices\":[{\"delta\":{\"reasoning_details\":[{\"type\":\"reasoning.summary\",\"summary\":\"plan\"},{\"type\":\"reasoning.text\",\"text\":\"step by step\"}]}}]}",
    )).?;
    defer d.deinit(allocator);
    try std.testing.expectEqualStrings("plan\nstep by step", d.reasoning);
}

test "extractDeltaContent prefers visible content over reasoning_content" {
    const allocator = std.testing.allocator;
    const d = (try extractDeltaContent(allocator, "{\"choices\":[{\"delta\":{\"content\":\"final answer\",\"reasoning_content\":\"private\"}}]}")).?;
    defer d.deinit(allocator);
    try std.testing.expectEqualStrings("final answer", d.text);
}

test "appendDeltaContent closes reasoning before final" {
    const Collector = struct {
        buf: std.ArrayListUnmanaged(u8) = .empty,
        saw_final: bool = false,

        fn callback(ctx: *anyopaque, chunk: root.StreamChunk) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (chunk.is_final) {
                self.saw_final = true;
                return;
            }
            self.buf.appendSlice(std.testing.allocator, chunk.delta) catch unreachable;
        }
    };

    const allocator = std.testing.allocator;
    var collector = Collector{};
    defer collector.buf.deinit(allocator);
    var accumulated: std.ArrayListUnmanaged(u8) = .empty;
    defer accumulated.deinit(allocator);

    var in_reasoning = false;
    const content = DeltaContent{ .reasoning = try allocator.dupe(u8, "private") };
    defer content.deinit(allocator);

    try appendDeltaContent(allocator, &accumulated, &in_reasoning, Collector.callback, @ptrCast(&collector), content);
    try closeReasoningBlock(allocator, &accumulated, &in_reasoning, Collector.callback, @ptrCast(&collector));
    Collector.callback(@ptrCast(&collector), root.StreamChunk.finalChunk());

    try std.testing.expect(collector.saw_final);
    try std.testing.expect(!in_reasoning);
    try std.testing.expectEqualStrings("<think>private</think>", accumulated.items);
    try std.testing.expectEqualStrings("<think>private</think>", collector.buf.items);
}

test "extractDeltaContent empty reasoning_content returns null" {
    const result = try extractDeltaContent(std.testing.allocator, "{\"choices\":[{\"delta\":{\"reasoning_content\":\"\"}}]}");
    try std.testing.expect(result == null);
}

test "StreamChunk textDelta token estimate" {
    const chunk = root.StreamChunk.textDelta("12345678");
    try std.testing.expect(chunk.token_count == 2);
    try std.testing.expect(!chunk.is_final);
    try std.testing.expectEqualStrings("12345678", chunk.delta);
}

test "StreamChunk finalChunk" {
    const chunk = root.StreamChunk.finalChunk();
    try std.testing.expect(chunk.is_final);
    try std.testing.expectEqualStrings("", chunk.delta);
    try std.testing.expect(chunk.token_count == 0);
}

// ── Anthropic SSE Tests ─────────────────────────────────────────

test "parseAnthropicSseLine event line returns event" {
    const result = try parseAnthropicSseLine(std.testing.allocator, "event: content_block_delta", "");
    switch (result) {
        .event => |ev| try std.testing.expectEqualStrings("content_block_delta", ev),
        else => return error.TestUnexpectedResult,
    }
}

test "parseAnthropicSseLine data with content_block_delta returns delta" {
    const allocator = std.testing.allocator;
    const json = "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}";
    const result = try parseAnthropicSseLine(allocator, json, "content_block_delta");
    switch (result) {
        .delta => |text| {
            defer allocator.free(text);
            try std.testing.expectEqualStrings("Hello", text);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "parseAnthropicSseLine data with message_delta returns usage" {
    const json = "data: {\"type\":\"message_delta\",\"delta\":{},\"usage\":{\"output_tokens\":42}}";
    const result = try parseAnthropicSseLine(std.testing.allocator, json, "message_delta");
    switch (result) {
        .message_delta => |md| {
            try std.testing.expectEqual(@as(?u32, 42), md.output_tokens);
            try std.testing.expect(!md.stop_max_tokens);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "parseAnthropicSseLine message_delta carries a max_tokens stop" {
    const allocator = std.testing.allocator;
    const max_line = "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":8192}}";
    switch (try parseAnthropicSseLine(allocator, max_line, "message_delta")) {
        .message_delta => |md| {
            try std.testing.expectEqual(@as(?u32, 8192), md.output_tokens);
            try std.testing.expect(md.stop_max_tokens);
        },
        else => return error.TestUnexpectedResult,
    }

    const end_line = "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":8192}}";
    switch (try parseAnthropicSseLine(allocator, end_line, "message_delta")) {
        .message_delta => |md| {
            try std.testing.expectEqual(@as(?u32, 8192), md.output_tokens);
            try std.testing.expect(!md.stop_max_tokens);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "parseAnthropicSseLine error event returns its message" {
    const allocator = std.testing.allocator;
    const line = "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}";
    switch (try parseAnthropicSseLine(allocator, line, "error")) {
        .stream_error => |msg| {
            defer allocator.free(msg);
            try std.testing.expectEqualStrings("Overloaded", msg);
        },
        else => return error.TestUnexpectedResult,
    }
}

const RecordingStreamCtx = struct {
    text: std.ArrayListUnmanaged(u8) = .empty,
    final_count: usize = 0,

    fn onChunk(ctx: *anyopaque, chunk: root.StreamChunk) void {
        const self: *RecordingStreamCtx = @ptrCast(@alignCast(ctx));
        if (chunk.is_final) {
            self.final_count += 1;
            return;
        }
        self.text.appendSlice(std.testing.allocator, chunk.delta) catch @panic("OOM in test callback");
    }

    fn deinit(self: *RecordingStreamCtx) void {
        self.text.deinit(std.testing.allocator);
    }
};

fn anthropicStubSse(comptime stop_reason: []const u8) []const u8 {
    return "event: message_start\n" ++
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n" ++
        "\n" ++
        "event: content_block_start\n" ++
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n" ++
        "\n" ++
        "event: content_block_delta\n" ++
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"private plan\"}}\n" ++
        "\n" ++
        "event: content_block_start\n" ++
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n" ++
        "\n" ++
        "event: content_block_delta\n" ++
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"[\"}}\n" ++
        "\n" ++
        "event: message_delta\n" ++
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"" ++ stop_reason ++ "\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":8192}}\n" ++
        "\n" ++
        "event: message_stop\n" ++
        "data: {\"type\":\"message_stop\"}\n";
}

/// Feeds `sse_text` line by line; returns true when feedLine asked to stop.
fn feedAnthropicStub(stream: *AnthropicStream, sse_text: []const u8, rec: *RecordingStreamCtx) !bool {
    var lines = std.mem.splitScalar(u8, sse_text, '\n');
    while (lines.next()) |line| {
        if (try stream.feedLine(std.testing.allocator, line, RecordingStreamCtx.onChunk, @ptrCast(rec))) return true;
    }
    return false;
}

fn freeStreamResult(result: root.StreamChatResult) void {
    if (result.content) |c| std.testing.allocator.free(c);
    if (result.reasoning_content) |r| std.testing.allocator.free(r);
}

test "AnthropicStream flags a max_tokens stop" {
    const allocator = std.testing.allocator;
    var rec = RecordingStreamCtx{};
    defer rec.deinit();
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    try std.testing.expect(try feedAnthropicStub(&stream, anthropicStubSse("max_tokens"), &rec));
    const result = try stream.finish(allocator);
    defer freeStreamResult(result);

    try std.testing.expectEqualStrings("[", result.content.?);
    try std.testing.expect(result.truncated);
    try std.testing.expectEqual(@as(u32, 8192), result.usage.completion_tokens);
    try std.testing.expectEqualStrings("[", rec.text.items);
    try std.testing.expect(std.mem.indexOf(u8, result.content.?, "private plan") == null);
}

test "AnthropicStream end_turn is not truncated" {
    const allocator = std.testing.allocator;
    var rec = RecordingStreamCtx{};
    defer rec.deinit();
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    try std.testing.expect(try feedAnthropicStub(&stream, anthropicStubSse("end_turn"), &rec));
    const result = try stream.finish(allocator);
    defer freeStreamResult(result);

    try std.testing.expectEqualStrings("[", result.content.?);
    try std.testing.expect(!result.truncated);
}

test "AnthropicStream error event fails instead of returning partial text" {
    const allocator = std.testing.allocator;
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();
    var rec = RecordingStreamCtx{};
    defer rec.deinit();
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    const sse_text = "event: content_block_start\n" ++
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n" ++
        "\n" ++
        "event: content_block_delta\n" ++
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"AI\"}}\n" ++
        "\n" ++
        "event: error\n" ++
        "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n" ++
        "\n" ++
        "event: content_block_delta\n" ++
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\" more\"}}\n";

    try std.testing.expect(try feedAnthropicStub(&stream, sse_text, &rec));
    try std.testing.expectEqualStrings("AI", rec.text.items);
    try std.testing.expectError(error.ProviderStreamError, stream.finish(allocator));

    const detail = (try root.snapshotLastApiErrorDetail(allocator)).?;
    defer allocator.free(detail);
    try std.testing.expect(std.mem.indexOf(u8, detail, "Overloaded") != null);
}

test "parseAnthropicSseLine data with message_stop returns done" {
    const result = try parseAnthropicSseLine(std.testing.allocator, "data: {\"type\":\"message_stop\"}", "message_stop");
    try std.testing.expect(result == .done);
}

test "parseAnthropicSseLine empty line returns skip" {
    const result = try parseAnthropicSseLine(std.testing.allocator, "", "");
    try std.testing.expect(result == .skip);
}

test "parseAnthropicSseLine comment returns skip" {
    const result = try parseAnthropicSseLine(std.testing.allocator, ":keep-alive", "");
    try std.testing.expect(result == .skip);
}

test "parseAnthropicSseLine data with unknown event returns skip" {
    const json = "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_123\"}}";
    const result = try parseAnthropicSseLine(std.testing.allocator, json, "message_start");
    try std.testing.expect(result == .skip);
}

test "extractAnthropicDelta correct JSON returns text" {
    const allocator = std.testing.allocator;
    const json = "{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}";
    const result = (try extractAnthropicDelta(allocator, json)).?;
    defer allocator.free(result);
    try std.testing.expectEqualStrings("world", result);
}

test "extractAnthropicDelta without text returns null" {
    const json = "{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}";
    const result = try extractAnthropicDelta(std.testing.allocator, json);
    try std.testing.expect(result == null);
}

test "extractAnthropicUsage correct JSON returns token count" {
    const json = "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":57}}";
    const result = (try extractAnthropicUsage(json)).?;
    try std.testing.expect(result == 57);
}

// ── Stream Usage Extraction Tests ───────────────────────────────

test "extractStreamUsage returns full usage from final chunk" {
    const json = "{\"id\":\"chatcmpl-abc\",\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":263,\"total_tokens\":363}}";
    const usage = extractStreamUsage(json).?;
    try std.testing.expectEqual(@as(u32, 100), usage.prompt_tokens);
    try std.testing.expectEqual(@as(u32, 263), usage.completion_tokens);
    try std.testing.expectEqual(@as(u32, 363), usage.total_tokens);
}

test "extractStreamUsage returns null for chunk without usage" {
    const json = "{\"id\":\"chatcmpl-abc\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}";
    try std.testing.expect(extractStreamUsage(json) == null);
}

test "extractStreamUsage returns null for invalid JSON" {
    try std.testing.expect(extractStreamUsage("not-json{{{") == null);
}

test "finalizeStreamResult separates think blocks into reasoning content" {
    const result = try finalizeStreamResult(
        std.testing.allocator,
        "<think>private trace</think>Visible answer",
        .{ .completion_tokens = 4, .total_tokens = 4 },
        false,
    );
    defer {
        if (result.content) |content| std.testing.allocator.free(content);
        if (result.reasoning_content) |reasoning| std.testing.allocator.free(reasoning);
    }

    try std.testing.expectEqualStrings("Visible answer", result.content.?);
    try std.testing.expectEqualStrings("private trace", result.reasoning_content.?);
}

test "AnthropicStream flushes an unterminated trailing error line at EOF" {
    const allocator = std.testing.allocator;
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();
    var rec = RecordingStreamCtx{};
    defer rec.deinit();
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    // No final '\n': the error data line is still buffered when the body ends.
    const body = "event: content_block_delta\n" ++
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"AI\"}}\n" ++
        "\n" ++
        "event: error\n" ++
        "data: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"upstream timeout\"}}";

    try std.testing.expect(!try stream.feedBytes(allocator, body, RecordingStreamCtx.onChunk, @ptrCast(&rec)));
    try stream.feedEof(allocator, RecordingStreamCtx.onChunk, @ptrCast(&rec));
    try std.testing.expectEqualStrings("AI", rec.text.items);
    try std.testing.expectError(error.ProviderStreamError, stream.finish(allocator));

    const detail = (try root.snapshotLastApiErrorDetail(allocator)).?;
    defer allocator.free(detail);
    try std.testing.expectEqualStrings("anthropic: upstream timeout", detail);
}

test "AnthropicStream flushes an unterminated trailing max_tokens stop at EOF" {
    const allocator = std.testing.allocator;
    var rec = RecordingStreamCtx{};
    defer rec.deinit();
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    const body = "event: content_block_delta\n" ++
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"[\"}}\n" ++
        "\n" ++
        "event: message_delta\n" ++
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":8192}}";

    try std.testing.expect(!try stream.feedBytes(allocator, body, RecordingStreamCtx.onChunk, @ptrCast(&rec)));
    try stream.feedEof(allocator, RecordingStreamCtx.onChunk, @ptrCast(&rec));
    const result = try stream.finish(allocator);
    defer freeStreamResult(result);
    try std.testing.expectEqualStrings("[", result.content.?);
    try std.testing.expect(result.truncated);
    try std.testing.expectEqual(@as(u32, 8192), result.usage.completion_tokens);
}

test "AnthropicStream feedBytes stops at message_stop and ignores the rest" {
    const allocator = std.testing.allocator;
    var rec = RecordingStreamCtx{};
    defer rec.deinit();
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    const body = comptime anthropicStubSse("end_turn") ++ "\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"late\"}}";
    try std.testing.expect(try stream.feedBytes(allocator, body, RecordingStreamCtx.onChunk, @ptrCast(&rec)));
    try stream.feedEof(allocator, RecordingStreamCtx.onChunk, @ptrCast(&rec));
    const result = try stream.finish(allocator);
    defer freeStreamResult(result);
    try std.testing.expectEqualStrings("[", result.content.?);
    try std.testing.expect(!result.truncated);
}

test "parseSseLine error chunk wins over delta content" {
    const allocator = std.testing.allocator;
    const line = "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}],\"error\":{\"message\":\"content_filter\"}}";
    switch (try parseSseLine(allocator, line)) {
        .stream_error => |msg| {
            defer allocator.free(msg);
            try std.testing.expectEqualStrings("content_filter", msg);
        },
        .delta => |d| {
            d.deinit(allocator);
            return error.TestUnexpectedResult;
        },
        else => return error.TestUnexpectedResult,
    }
}

test "parseSseLine keeps a delta whose text mentions error" {
    const allocator = std.testing.allocator;
    const line = "data: {\"choices\":[{\"delta\":{\"content\":\"the \\\"error\\\" key\"},\"logprobs\":{\"error\":null}}]}";
    switch (try parseSseLine(allocator, line)) {
        .delta => |d| {
            defer d.deinit(allocator);
            try std.testing.expectEqualStrings("the \"error\" key", d.text);
        },
        .stream_error => |msg| {
            allocator.free(msg);
            return error.TestUnexpectedResult;
        },
        else => return error.TestUnexpectedResult,
    }
}

test "sseLineFinishedByLength detects length on a chunk larger than 32 KB" {
    const allocator = std.testing.allocator;
    const filler = try allocator.alloc(u8, 40 * 1024);
    defer allocator.free(filler);
    @memset(filler, 'x');
    const line = try std.fmt.allocPrint(
        allocator,
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{s}\"}},\"finish_reason\":\"length\"}}]}}",
        .{filler},
    );
    defer allocator.free(line);
    try std.testing.expect(try sseLineFinishedByLength(allocator, line));
}

test "finalizeStreamResult carries truncated" {
    const truncated = try finalizeStreamResult(std.testing.allocator, "partial", .{}, true);
    defer freeStreamResult(truncated);
    try std.testing.expect(truncated.truncated);
    try std.testing.expectEqualStrings("partial", truncated.content.?);

    const complete = try finalizeStreamResult(std.testing.allocator, "done", .{}, false);
    defer freeStreamResult(complete);
    try std.testing.expect(!complete.truncated);
}

test "sseLineFinishedByLength detects finish_reason length" {
    try std.testing.expect(try sseLineFinishedByLength(std.testing.allocator, "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"length\"}]}"));
    try std.testing.expect(!try sseLineFinishedByLength(std.testing.allocator, "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}"));
    try std.testing.expect(!try sseLineFinishedByLength(std.testing.allocator, "data: [DONE]"));
    try std.testing.expect(!try sseLineFinishedByLength(std.testing.allocator, "data: {\"choices\":[{\"delta\":{\"content\":\"length\"},\"finish_reason\":null}]}"));
}

test "parseSseLine returns stream_error for an error chunk" {
    const allocator = std.testing.allocator;
    switch (try parseSseLine(allocator, "data: {\"error\":{\"message\":\"overloaded\",\"code\":\"1305\"}}")) {
        .stream_error => |msg| {
            defer allocator.free(msg);
            try std.testing.expectEqualStrings("overloaded", msg);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "parseSseLine extracts usage from final chunk" {
    const allocator = std.testing.allocator;
    const line = "data: {\"id\":\"chatcmpl-abc\",\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":20,\"total_tokens\":70}}";
    const result = try parseSseLine(allocator, line);
    switch (result) {
        .usage => |u| {
            try std.testing.expectEqual(@as(u32, 50), u.prompt_tokens);
            try std.testing.expectEqual(@as(u32, 20), u.completion_tokens);
            try std.testing.expectEqual(@as(u32, 70), u.total_tokens);
        },
        else => return error.TestUnexpectedResult,
    }
}

// Regression: OpenAI usage chunks contain nested objects (prompt_tokens_details,
// completion_tokens_details) that exceeded the old 4096-byte FixedBufferAllocator,
// silently returning null from extractStreamUsage and causing prompt_tokens=0.
test "parseSseLine extracts usage from OpenAI nested usage chunk" {
    const allocator = std.testing.allocator;
    const line = "data: {\"id\":\"chatcmpl-De08d\",\"object\":\"chat.completion.chunk\"," ++
        "\"created\":1778426023,\"model\":\"gpt-4o-2024-08-06\"," ++
        "\"service_tier\":\"default\",\"system_fingerprint\":\"fp_5acb5510d6\"," ++
        "\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":9,\"total_tokens\":18," ++
        "\"prompt_tokens_details\":{\"cached_tokens\":0,\"audio_tokens\":0}," ++
        "\"completion_tokens_details\":{\"reasoning_tokens\":0,\"audio_tokens\":0," ++
        "\"accepted_prediction_tokens\":0,\"rejected_prediction_tokens\":0}}}";
    const result = try parseSseLine(allocator, line);
    switch (result) {
        .usage => |u| {
            try std.testing.expectEqual(@as(u32, 9), u.prompt_tokens);
            try std.testing.expectEqual(@as(u32, 9), u.completion_tokens);
            try std.testing.expectEqual(@as(u32, 18), u.total_tokens);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "extractStreamUsage returns null for null usage field" {
    // Intermediate OpenAI chunks have "usage":null — must not produce a zero struct.
    const json =
        \\{"id":"chatcmpl-abc","choices":[{"delta":{"content":"Hi"}}],"usage":null}
    ;
    try std.testing.expect(extractStreamUsage(json) == null);
}

/// bigmodel (open.bigmodel.cn Anthropic-compatible endpoint) HTTP 429 body,
/// as received 2026-12-01 (elided parts as recorded). curl prints it in place
/// of an SSE stream.
const bigmodel_quota_body =
    \\{"type":"error","error":{"type":"rate_limit_error","code":"1310","message":"[1310][您已达到每周/每月使用上限，您的限额将在 2026-12-01 21:27:34 重置。][...]"},"request_id":"..."}
;

/// Feeds a whole non-SSE HTTP body (no trailing newline, as curl prints it),
/// then asserts that `finish` fails with `expected` and records `expected_detail`.
fn expectAnthropicBodyError(body: []const u8, expected: anyerror, expected_detail: []const u8) !void {
    const allocator = std.testing.allocator;
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();
    var rec = RecordingStreamCtx{};
    defer rec.deinit();
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    try std.testing.expect(!try stream.feedBytes(allocator, body, RecordingStreamCtx.onChunk, @ptrCast(&rec)));
    try stream.feedEof(allocator, RecordingStreamCtx.onChunk, @ptrCast(&rec));
    try std.testing.expect(stream.failed());
    try std.testing.expectError(expected, stream.finish(allocator));
    try std.testing.expectEqualStrings("", rec.text.items);

    const detail = (try root.snapshotLastApiErrorDetail(allocator)).?;
    defer allocator.free(detail);
    try std.testing.expectEqualStrings(expected_detail, detail);
}

test "AnthropicStream turns the bigmodel 429 body into RateLimited with the provider message" {
    try expectAnthropicBodyError(
        bigmodel_quota_body,
        error.RateLimited,
        "anthropic: [1310][您已达到每周/每月使用上限，您的限额将在 2026-12-01 21:27:34 重置。][...]",
    );
}

test "AnthropicStream turns an OpenAI-shape 429 body into RateLimited" {
    try expectAnthropicBodyError(
        "{\"error\":{\"message\":\"Rate limit reached for requests\",\"type\":\"requests\",\"param\":null,\"code\":\"rate_limit_exceeded\"}}\n",
        error.RateLimited,
        "anthropic: Rate limit reached for requests",
    );
}

test "AnthropicStream turns a 401 body into ApiError, not RateLimited" {
    try expectAnthropicBodyError(
        "{\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"invalid api key\"},\"request_id\":\"req_1\"}",
        error.ApiError,
        "anthropic: invalid api key",
    );
}

test "AnthropicStream turns a non-JSON error body into an error by its text" {
    try expectAnthropicBodyError(
        "<html>\n<head><title>429 Too Many Requests</title></head>\n</html>\n",
        error.RateLimited,
        "anthropic: <html> <head><title>429 Too Many Requests</title></head> </html>",
    );
    try expectAnthropicBodyError(
        "<html><body>502 Bad Gateway</body></html>",
        error.ApiError,
        "anthropic: <html><body>502 Bad Gateway</body></html>",
    );
}

test "AnthropicStream with a normal stream is not failed" {
    const allocator = std.testing.allocator;
    var rec = RecordingStreamCtx{};
    defer rec.deinit();
    var stream = AnthropicStream{};
    defer stream.deinit(allocator);

    try std.testing.expect(try stream.feedBytes(allocator, anthropicStubSse("end_turn"), RecordingStreamCtx.onChunk, @ptrCast(&rec)));
    try std.testing.expect(!stream.failed());
    const result = try stream.finish(allocator);
    defer freeStreamResult(result);
    try std.testing.expectEqualStrings("[", result.content.?);
}

test "jsonErrorBodyKind classifies an OpenAI-shape 429 body and keeps its message" {
    const allocator = std.testing.allocator;
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();

    const body = "{\"error\":{\"message\":\"Rate limit reached for gpt-4o\",\"type\":\"requests\",\"param\":null,\"code\":\"rate_limit_exceeded\"}}";
    try std.testing.expectEqual(@as(?error_classify.ApiErrorKind, .rate_limited), try jsonErrorBodyKind(allocator, "stream", body));
    const detail = (try root.snapshotLastApiErrorDetail(allocator)).?;
    defer allocator.free(detail);
    try std.testing.expectEqualStrings("stream: Rate limit reached for gpt-4o", detail);
}

test "jsonErrorBodyKind classifies the bigmodel body as rate limited and a 401 as other" {
    const allocator = std.testing.allocator;
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();

    try std.testing.expectEqual(@as(?error_classify.ApiErrorKind, .rate_limited), try jsonErrorBodyKind(allocator, "stream", bigmodel_quota_body));
    try std.testing.expectEqual(
        @as(?error_classify.ApiErrorKind, .other),
        try jsonErrorBodyKind(allocator, "stream", "{\"error\":{\"message\":\"Incorrect API key provided.\",\"type\":\"invalid_request_error\",\"code\":\"invalid_api_key\"}}"),
    );
    const detail = (try root.snapshotLastApiErrorDetail(allocator)).?;
    defer allocator.free(detail);
    try std.testing.expectEqualStrings("stream: Incorrect API key provided.", detail);
}

test "jsonErrorBodyKind leaves a non-error JSON body unclassified" {
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();
    try std.testing.expectEqual(@as(?error_classify.ApiErrorKind, null), try jsonErrorBodyKind(std.testing.allocator, "stream", "{\"id\":\"x\",\"choices\":[]}"));
    try std.testing.expectEqual(@as(?error_classify.ApiErrorKind, null), try jsonErrorBodyKind(std.testing.allocator, "stream", "not json"));
    try std.testing.expect((try root.snapshotLastApiErrorDetail(std.testing.allocator)) == null);
}

test "AnthropicStream keeps an HTML error page whose later lines look like SSE" {
    // Inline CSS starts a line with ':' and page text can start with 'data:';
    // after a non-SSE first line the whole response is an error body.
    try expectAnthropicBodyError(
        "<!DOCTYPE html>\n<html><head><style>\n:root { color: #000; }\n</style></head>\n<body>\ndata: see the status page\n<h1>429 Too Many Requests</h1>\n</body></html>\n",
        error.RateLimited,
        "anthropic: <!DOCTYPE html> <html><head><style> :root { color: #000; } </style></head> <body> data: see the status page <h1>429 Too Many Requests</h1> </body></html>",
    );
}

test "jsonErrorBodyKind keeps an error.msg message" {
    const allocator = std.testing.allocator;
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();

    const body = "{\"error\":{\"code\":10007,\"msg\":\"Bad Request: image format is not supported\"}}";
    try std.testing.expectEqual(@as(?error_classify.ApiErrorKind, .other), try jsonErrorBodyKind(allocator, "stream", body));
    const detail = (try root.snapshotLastApiErrorDetail(allocator)).?;
    defer allocator.free(detail);
    try std.testing.expectEqualStrings("stream: Bad Request: image format is not supported", detail);
}

test "recordApiErrorDetail stores a placeholder, never the raw text, when sanitizing fails" {
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();

    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    recordApiErrorDetail(failing.allocator(), "anthropic", "Bearer abcdefghijklmnop leaked");
    const detail = (try root.snapshotLastApiErrorDetail(std.testing.allocator)).?;
    defer std.testing.allocator.free(detail);
    try std.testing.expectEqualStrings("anthropic: " ++ API_ERROR_DETAIL_UNAVAILABLE, detail);
}

test "formatCurlCommandForLog redacts the Authorization header value" {
    const allocator = std.testing.allocator;
    const out = try formatCurlCommandForLog(allocator, &.{ "curl", "-H", "Authorization: Bearer sk-test-123", "https://api.example.com/v1/chat" }, null);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "Authorization: ***REDACTED***") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "sk-test-123") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "Bearer") == null);
}

test "formatCurlCommandForLog redacts sensitive header names case-insensitively" {
    const allocator = std.testing.allocator;
    const cases = [_]struct { header: []const u8, want: []const u8 }{
        .{ .header = "x-api-key: abc", .want = "curl -H \"x-api-key: ***REDACTED***\"" },
        .{ .header = "AUTHORIZATION: x", .want = "curl -H \"AUTHORIZATION: ***REDACTED***\"" },
        .{ .header = "X-Api-Key: mixed", .want = "curl -H \"X-Api-Key: ***REDACTED***\"" },
        .{ .header = "X-Auth-Token: t0k3n", .want = "curl -H \"X-Auth-Token: ***REDACTED***\"" },
        .{ .header = "Apikey: k3y", .want = "curl -H \"Apikey: ***REDACTED***\"" },
        .{ .header = "Client-Secret: s3cr3t", .want = "curl -H \"Client-Secret: ***REDACTED***\"" },
        .{ .header = "X-Password: pw", .want = "curl -H \"X-Password: ***REDACTED***\"" },
        .{ .header = "Cookie: session=1", .want = "curl -H \"Cookie: ***REDACTED***\"" },
    };
    for (cases) |case| {
        const out = try formatCurlCommandForLog(allocator, &.{ "curl", "-H", case.header }, null);
        defer allocator.free(out);
        try std.testing.expectEqualStrings(case.want, out);
    }
}

test "formatCurlCommandForLog keeps non-sensitive headers verbatim" {
    const allocator = std.testing.allocator;
    const out = try formatCurlCommandForLog(allocator, &.{ "curl", "-H", "Content-Type: application/json" }, null);
    defer allocator.free(out);
    try std.testing.expectEqualStrings("curl -H \"Content-Type: application/json\"", out);
    try std.testing.expect(std.mem.indexOf(u8, out, "***REDACTED***") == null);
}

test "formatCurlCommandForLog fully redacts a -H value without a colon" {
    const allocator = std.testing.allocator;
    const out = try formatCurlCommandForLog(allocator, &.{ "curl", "-H", "looks-like-a-bearer-token-no-colon" }, null);
    defer allocator.free(out);
    try std.testing.expectEqualStrings("curl -H ***REDACTED***", out);
}

test "formatCurlCommandForLog keeps existing quoting for non-header arguments" {
    const allocator = std.testing.allocator;
    const out = try formatCurlCommandForLog(allocator, &.{ "curl", "-X", "POST", "-d", "@/tmp/body.json", "https://api.example.com/v1/chat" }, null);
    defer allocator.free(out);
    try std.testing.expectEqualStrings("curl -X POST -d \"@/tmp/body.json\" https://api.example.com/v1/chat", out);
}

test "formatCurlCommandForLog redacts the auth header slot regardless of its name" {
    const allocator = std.testing.allocator;
    // compatible.zig's custom auth style can name this header anything
    // (e.g. "X-Custom-Key"), so name matching must not gate its redaction.
    const out = try formatCurlCommandForLog(allocator, &.{ "curl", "-H", "X-Custom-Key: sk-abc", "https://api.example.com/v1/chat" }, 2);
    defer allocator.free(out);
    try std.testing.expectEqualStrings("curl -H \"X-Custom-Key: ***REDACTED***\" https://api.example.com/v1/chat", out);
    try std.testing.expect(std.mem.indexOf(u8, out, "sk-abc") == null);

    // A colon-less auth value is not a parseable header: fail closed.
    const no_colon = try formatCurlCommandForLog(allocator, &.{ "curl", "-H", "raw-token-no-colon" }, 2);
    defer allocator.free(no_colon);
    try std.testing.expectEqualStrings("curl -H ***REDACTED***", no_colon);
}

test "formatCurlCommandForLog redacts proxy credentials but keeps credential-free proxies" {
    const allocator = std.testing.allocator;
    const with_creds = try formatCurlCommandForLog(allocator, &.{ "curl", "--proxy", "http://user:pass@corp:3128", "https://api.example.com/v1/chat" }, null);
    defer allocator.free(with_creds);
    try std.testing.expectEqualStrings("curl --proxy http://***REDACTED***@corp:3128 https://api.example.com/v1/chat", with_creds);
    try std.testing.expect(std.mem.indexOf(u8, with_creds, "user:pass") == null);

    const short_flag = try formatCurlCommandForLog(allocator, &.{ "curl", "-x", "http://user:pass@corp:3128", "https://api.example.com" }, null);
    defer allocator.free(short_flag);
    try std.testing.expectEqualStrings("curl -x http://***REDACTED***@corp:3128 https://api.example.com", short_flag);

    const no_creds = try formatCurlCommandForLog(allocator, &.{ "curl", "--proxy", "http://corp:3128", "https://api.example.com" }, null);
    defer allocator.free(no_creds);
    try std.testing.expectEqualStrings("curl --proxy http://corp:3128 https://api.example.com", no_creds);
}

test "formatCurlCommandForLog renders inline request bodies as a byte count" {
    const allocator = std.testing.allocator;
    const body = "{\"messages\":\"secret prompt\"}"; // 28 bytes
    const out = try formatCurlCommandForLog(allocator, &.{ "curl", "-d", body, "https://api.example.com/v1/chat" }, null);
    defer allocator.free(out);
    try std.testing.expectEqualStrings("curl -d <28 bytes> https://api.example.com/v1/chat", out);
    try std.testing.expect(std.mem.indexOf(u8, out, "secret prompt") == null);

    const raw = try formatCurlCommandForLog(allocator, &.{ "curl", "--data-raw", "abc", "https://api.example.com" }, null);
    defer allocator.free(raw);
    try std.testing.expectEqualStrings("curl --data-raw <3 bytes> https://api.example.com", raw);

    const data = try formatCurlCommandForLog(allocator, &.{ "curl", "--data", "abc", "https://api.example.com" }, null);
    defer allocator.free(data);
    try std.testing.expectEqualStrings("curl --data <3 bytes> https://api.example.com", data);
}

test "formatCurlCommandForLog keeps file-reference data arguments unchanged" {
    const allocator = std.testing.allocator;
    const out = try formatCurlCommandForLog(allocator, &.{ "curl", "--data-binary", "@/tmp/x", "https://api.example.com" }, null);
    defer allocator.free(out);
    try std.testing.expectEqualStrings("curl --data-binary \"@/tmp/x\" https://api.example.com", out);
}

test "formatCurlCommandForLog matches sensitive names, not values" {
    const allocator = std.testing.allocator;
    // The header NAME is neutral; only the value mentions a token. Name-only
    // matching must keep the argument verbatim.
    const out = try formatCurlCommandForLog(allocator, &.{ "curl", "-H", "X-Note: session token abc", "https://api.example.com" }, null);
    defer allocator.free(out);
    try std.testing.expectEqualStrings("curl -H \"X-Note: session token abc\" https://api.example.com", out);
    try std.testing.expect(std.mem.indexOf(u8, out, "***REDACTED***") == null);
}

/// Local HTTP server for the stop tests: answers one request with a 200
/// event stream holding one text delta, then stalls (no end-of-stream event)
/// with the connection open until curl goes away. Until the request is read
/// it waits with no time limit, as long as curl may still come: the test sets
/// `client_done` once its curl call returned, which ends every wait.
const StallingSseServer = struct {
    /// The stall after the events, timed from when they were written: far
    /// beyond the tests' 2000 ms stop bound, so only the stop can end curl in
    /// time, and bounded, so a stop that fails ends the stream (and fails the
    /// latency check) rather than hanging curlStreamAnthropic, which sets no
    /// --max-time.
    const stall_ns: i128 = 30 * std.time.ns_per_s;
    const poll_slice_ms: i32 = 50;

    listener: std_compat.net.Server,
    events: []const u8,
    /// Announce a longer body than is sent and close right after the events,
    /// so curl ends at once with an error exit (partial transfer).
    close_short: bool = false,
    client_done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// Set when the stall ran out, before the server closes the stream: a
    /// stream ended by this timeout was not ended by the stop.
    stall_expired: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    /// Waits until `fd` is readable (true) or the test's call returned
    /// (false). No time limit: a slow curl is still served; a curl that hangs
    /// itself is left to the test runner's --test-timeout.
    fn waitReadable(self: *StallingSseServer, fd: std.posix.fd_t) bool {
        while (!self.client_done.load(.acquire)) {
            var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
            const ready = std.posix.poll(&fds, poll_slice_ms) catch return false;
            if (ready > 0) return true;
        }
        return false;
    }

    fn serve(self: *StallingSseServer) void {
        if (comptime builtin.os.tag == .windows) return;
        if (!self.waitReadable(self.listener.stream.handle)) return;
        var conn = self.listener.accept() catch return;
        defer conn.stream.close();
        var buf: [4096]u8 = undefined;
        var got: usize = 0;
        while (std.mem.indexOf(u8, buf[0..got], "\r\n\r\n") == null and got < buf.len) {
            if (!self.waitReadable(conn.stream.handle)) return;
            const n = conn.stream.read(buf[got..]) catch return;
            if (n == 0) return;
            got += n;
        }
        const head = if (self.close_short)
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 4096\r\n\r\n"
        else
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
        conn.stream.writeAll(head) catch return;
        conn.stream.writeAll(self.events) catch return;
        if (self.close_short) return;
        const stall_end_ns = std_compat.time.monotonicNanoTimestamp() + stall_ns;
        while (!self.client_done.load(.acquire) and std_compat.time.monotonicNanoTimestamp() < stall_end_ns) {
            var fds = [_]std.posix.pollfd{.{ .fd = conn.stream.handle, .events = std.posix.POLL.IN, .revents = 0 }};
            const ready = std.posix.poll(&fds, poll_slice_ms) catch return;
            if (ready > 0) {
                const n = conn.stream.read(&buf) catch return;
                if (n == 0) return;
            }
        }
        // The call has not returned, so the stall ran out; the deferred
        // close comes after this store.
        if (!self.client_done.load(.acquire)) self.stall_expired.store(true, .release);
    }
};

/// Records the stream; sets the thread stop flag once the partial text
/// arrived, as /stop would while the reply streams.
const StopOnDeltaRecorder = struct {
    stop: *std.atomic.Value(bool),
    stop_on_delta: bool = true,
    text: std.ArrayListUnmanaged(u8) = .empty,
    finals: u32 = 0,
    /// When the partial text first arrived (monotonic ns); with
    /// `stop_on_delta`, taken right before the stop flag is set.
    delta_ns: ?i128 = null,

    fn onChunk(ctx: *anyopaque, chunk: root.StreamChunk) void {
        const self: *StopOnDeltaRecorder = @ptrCast(@alignCast(ctx));
        if (chunk.is_final) {
            self.finals += 1;
            return;
        }
        self.text.appendSlice(std.testing.allocator, chunk.delta) catch unreachable;
        if (self.delta_ns == null) self.delta_ns = std_compat.time.monotonicNanoTimestamp();
        if (self.stop_on_delta) self.stop.store(true, .release);
    }
};

const StreamStopRun = enum { openai, anthropic };

/// When /stop arrives: while the reply streams (curl is still running), or
/// right before the stream waits for a curl that already ended with an
/// error exit after a partial reply.
const StreamStopWhen = enum { mid_stream, before_wait };

/// Streams a partial reply from a local server and stops it through the
/// thread interrupt flag: the call must end promptly with
/// error.CurlInterrupted, not wait for the stall nor return the partial
/// text as a reply.
fn expectStreamStopsOnThreadFlag(run: StreamStopRun) !void {
    try expectStreamStop(run, .mid_stream);
}

fn expectStreamStop(run: StreamStopRun, when: StreamStopWhen) !void {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    // A configured proxy would carry the request away from the local server.
    if (try http_util.getProxyFromEnv(allocator)) |proxy| {
        allocator.free(proxy);
        return error.SkipZigTest;
    }

    const addr = try std_compat.net.Address.resolveIp("127.0.0.1", 0);
    var server = StallingSseServer{
        .listener = try addr.listen(.{ .reuse_address = true }),
        .events = switch (run) {
            .openai => "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n",
            .anthropic => "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"partial\"}}\n\n",
        },
        .close_short = when == .before_wait,
    };
    defer server.listener.deinit();
    const server_thread = try std.Thread.spawn(.{}, StallingSseServer.serve, .{&server});
    defer server_thread.join();
    // Runs before the join: once the call returned, curl is gone.
    defer server.client_done.store(true, .release);

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/v1/stream", .{server.listener.listen_address.in.getPort()});

    var stop = std.atomic.Value(bool).init(false);
    const previous = http_util.currentThreadInterruptFlag();
    http_util.setThreadInterruptFlag(&stop);
    defer http_util.setThreadInterruptFlag(previous);

    var rec = StopOnDeltaRecorder{ .stop = &stop, .stop_on_delta = when == .mid_stream };
    defer rec.text.deinit(allocator);
    if (when == .before_wait) test_stop_before_wait = &stop;
    defer test_stop_before_wait = null;
    // Mid-stream, curl's --max-time (60 s) outlasts the server's 30 s stall,
    // so only the stop or that stall can end the stream, and `stall_expired`
    // tells them apart even if the partial text reached the callback late.
    // Before the wait the server closes at once: no stall to outlast.
    const max_time_secs: u64 = if (when == .mid_stream) 60 else 10;
    const result = switch (run) {
        .openai => curlStream(allocator, url, "{}", null, &.{}, max_time_secs, StopOnDeltaRecorder.onChunk, @ptrCast(&rec)),
        .anthropic => curlStreamAnthropic(allocator, url, "{}", &.{}, StopOnDeltaRecorder.onChunk, @ptrCast(&rec)),
    };
    const returned_ns = std_compat.time.monotonicNanoTimestamp();
    if (result) |reply| {
        if (reply.content) |c| allocator.free(c);
        if (reply.reasoning_content) |r| allocator.free(r);
        if (reply.model.len > 0) allocator.free(reply.model);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.CurlInterrupted, err);
    }
    try std.testing.expectEqualStrings("partial", rec.text.items);
    // No completion signal for a cancelled stream.
    try std.testing.expectEqual(@as(u32, 0), rec.finals);
    // Timed from the partial text, not from the call: curl's start and
    // connect, slow under load, are not what is measured. Mid-stream, the
    // stop was set then and the server stalls until curl goes away, so a
    // prompt return means the stop ended curl. Before the wait, the server
    // closed right after the text, so the call must not hang past it.
    const latency_ns = returned_ns - rec.delta_ns.?;
    try std.testing.expect(latency_ns < 2000 * std.time.ns_per_ms);
    // A late delta could otherwise meet the stall's end and pass the bound.
    if (when == .mid_stream) try std.testing.expect(!server.stall_expired.load(.acquire));
}

test "curlStream stops on the thread stop flag without returning the partial text" {
    try expectStreamStopsOnThreadFlag(.openai);
}

test "curlStreamAnthropic stops on the thread stop flag without returning the partial text" {
    try expectStreamStopsOnThreadFlag(.anthropic);
}

test "curlStream does not return the partial text when /stop arrives before its wait" {
    try expectStreamStop(.openai, .before_wait);
}

test "curlStreamAnthropic does not return the partial text when /stop arrives before its wait" {
    try expectStreamStop(.anthropic, .before_wait);
}

test "curlStream aborts curl and fails when its cancel watcher cannot start" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    // Regression: a failed watcher spawn was dropped and the stream then ran
    // with no way for /stop to end it.
    const allocator = std.testing.allocator;
    const addr = try std_compat.net.Address.resolveIp("127.0.0.1", 0);
    var server = StallingSseServer{
        .listener = try addr.listen(.{ .reuse_address = true }),
        .events = "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n",
    };
    defer server.listener.deinit();
    const server_thread = try std.Thread.spawn(.{}, StallingSseServer.serve, .{&server});
    defer server_thread.join();
    // Runs before the join: once the call returned, curl is gone.
    defer server.client_done.store(true, .release);
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/v1/stream", .{server.listener.listen_address.in.getPort()});

    var stop = std.atomic.Value(bool).init(false);
    const previous = http_util.currentThreadInterruptFlag();
    http_util.setThreadInterruptFlag(&stop);
    defer http_util.setThreadInterruptFlag(previous);
    var child_pid: std_compat.process.Child.Id = 0;
    http_util.test_force_cancel_watcher_spawn_failure = &child_pid;
    defer http_util.test_force_cancel_watcher_spawn_failure = null;

    var rec = StopOnDeltaRecorder{ .stop = &stop, .stop_on_delta = false };
    defer rec.text.deinit(allocator);
    const start_ns = std_compat.time.monotonicNanoTimestamp();
    const result = curlStream(allocator, url, "{}", null, &.{}, 10, StopOnDeltaRecorder.onChunk, @ptrCast(&rec));
    const elapsed_ns = std_compat.time.monotonicNanoTimestamp() - start_ns;
    if (result) |reply| {
        if (reply.content) |c| allocator.free(c);
        if (reply.reasoning_content) |r| allocator.free(r);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.SystemResources, err);
    }
    try std.testing.expect(child_pid != 0);
    // Aborted and reaped: no process (not even a zombie) is left.
    try std.testing.expect(!process_util.processExists(child_pid));
    // Timed from the call: it only spawns curl and aborts it, with no
    // network wait, so a prompt return means curl was not left streaming.
    try std.testing.expect(elapsed_ns < 2000 * std.time.ns_per_ms);
}

// Regression: a custom provider base_url may carry a credential in its path
// or under any query parameter name; no request URL may reach curl argv.
test "buildCurlStreamArgs and buildCurlStreamAnthropicArgs keep any url out of argv" {
    const allocator = std.testing.allocator;
    const url = "https://llm.internal.example/v1/tok_PATHSECRET/chat?x_custom_auth=QUERYSECRET";
    inline for (.{ false, true }) |anthropic| {
        var argv_buf: [40][]const u8 = undefined;
        var argc: usize = 0;
        var header_file: ?http_util.CurlHeaderFile = null;
        defer if (header_file) |*f| f.deinit();
        var config_file: ?http_util.CurlConfigFile = null;
        defer if (config_file) |*f| f.deinit();
        var body_file: ?http_util.CurlBodyFile = null;
        defer if (body_file) |*f| f.deinit();
        if (anthropic) {
            try buildCurlStreamAnthropicArgs(allocator, url, "body", "-f", &.{}, null, null, argv_buf[0..], &argc, &header_file, &config_file, &body_file);
        } else {
            try buildCurlStreamArgs(allocator, url, "body", "-f", null, null, &.{}, null, null, argv_buf[0..], &argc, &header_file, &config_file, &body_file);
        }
        for (argv_buf[0..argc]) |arg| {
            try std.testing.expect(std.mem.indexOf(u8, arg, "PATHSECRET") == null);
            try std.testing.expect(std.mem.indexOf(u8, arg, "QUERYSECRET") == null);
        }
        try std.testing.expect(config_file != null);
        const logged = try formatCurlCommandForLog(allocator, argv_buf[0..argc], null);
        defer allocator.free(logged);
        try std.testing.expect(std.mem.indexOf(u8, logged, "QUERYSECRET") == null);
    }
}

// Regression: the verbose curl command line must carry no URL path token,
// query value or request body: the URL and body travel in private files.
test "curl command log line carries no url token, query value or body" {
    const allocator = std.testing.allocator;
    const url = "https://llm.internal.example/v1/tok_PATHSECRET/chat?x_custom_auth=QUERYSECRET";
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?http_util.CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?http_util.CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    var body_file: ?http_util.CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try buildCurlStreamArgs(allocator, url, "{\"messages\":\"BODYSECRET\"}", "-f", null, null, &.{}, null, null, argv_buf[0..], &argc, &header_file, &config_file, &body_file);
    for (argv_buf[0..argc]) |arg| try std.testing.expect(std.mem.indexOf(u8, arg, "BODYSECRET") == null);
    const cmd = try formatCurlCommandForLog(allocator, argv_buf[0..argc], null);
    defer allocator.free(cmd);
    const line = try std.fmt.allocPrint(allocator, curl_command_log_fmt, .{ cmd, http_util.redactedUrl(url) });
    defer allocator.free(line);
    try std.testing.expect(std.mem.indexOf(u8, line, "PATHSECRET") == null);
    try std.testing.expect(std.mem.indexOf(u8, line, "QUERYSECRET") == null);
    try std.testing.expect(std.mem.indexOf(u8, line, "BODYSECRET") == null);
}

test "buildCurlStreamAnthropicArgs keeps the request body out of argv" {
    const allocator = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?http_util.CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?http_util.CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    var body_file: ?http_util.CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try buildCurlStreamAnthropicArgs(allocator, "https://api.example.com/v1/messages", "{\"messages\":\"BODYSECRET\"}", "-f", &.{}, null, null, argv_buf[0..], &argc, &header_file, &config_file, &body_file);
    for (argv_buf[0..argc]) |arg| try std.testing.expect(std.mem.indexOf(u8, arg, "BODYSECRET") == null);
}
