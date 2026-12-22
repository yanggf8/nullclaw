const std = @import("std");
const builtin = @import("builtin");
const std_compat = @import("compat");
const http_util = @import("../http_util.zig");
const platform = @import("../platform.zig");
const temp_sweep = @import("../temp_sweep.zig");
const process_util = @import("../tools/process_util.zig");
const root = @import("root.zig");
const test_env = @import("../test_env.zig");

const Provider = root.Provider;
const ChatMessage = root.ChatMessage;
const ChatRequest = root.ChatRequest;
const ChatResponse = root.ChatResponse;
const TokenUsage = root.TokenUsage;

const log = std.log.scoped(.muse_cli);

/// Provider that delegates to the locally authenticated Muse Code CLI
/// (`muse exec`), so a Muse Code subscription can serve as a model fallback.
///
/// Muse's shell, write, web and reminder tools are disabled, contributor mode
/// is pinned off, and the run happens in a fresh empty workspace so this
/// provider cannot bypass NullClaw's tool and workspace policy boundaries.
/// Metered API-key variables are removed from the child environment so they
/// cannot replace the subscription login. The reply is not streamed: the whole
/// answer is returned once the CLI finishes.
pub const MuseCliProvider = struct {
    allocator: std.mem.Allocator,
    model: []const u8,

    pub const DEFAULT_MODEL = "muse-ember-1.1";
    /// Output cap per stream. Stdout echoes the prompt twice, so this is
    /// generous on purpose.
    const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
    /// Overall wall-clock bound for one run. The CLI retries a failing model
    /// stream internally (up to 10 attempts); without a bound a stuck child
    /// would block the rest of the fallback chain.
    const TIMEOUT_MS: u64 = 120_000;
    const CLI_CONSTRAINTS =
        "Answer the user directly in plain text. Do not use any tools, shell, files, web search, or reminders.";

    pub fn init(allocator: std.mem.Allocator, model: ?[]const u8) MuseCliProvider {
        return .{
            .allocator = allocator,
            .model = model orelse DEFAULT_MODEL,
        };
    }

    pub fn provider(self: *MuseCliProvider) Provider {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable,
        };
    }

    const vtable = Provider.VTable{
        .chatWithSystem = chatWithSystemImpl,
        .chat = chatImpl,
        .supportsNativeTools = supportsNativeToolsImpl,
        .supports_vision = supportsVisionImpl,
        .getName = getNameImpl,
        .deinit = deinitImpl,
    };

    fn chatWithSystemImpl(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        system_prompt: ?[]const u8,
        message: []const u8,
        model: []const u8,
        _: f64,
    ) anyerror![]const u8 {
        const self: *MuseCliProvider = @ptrCast(@alignCast(ptr));
        const run = try runMuse(allocator, effectiveModel(model, self.model), system_prompt, message, runTimeoutMs(0));
        return run.text;
    }

    fn chatImpl(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        request: ChatRequest,
        model: []const u8,
        _: f64,
    ) anyerror!ChatResponse {
        const self: *MuseCliProvider = @ptrCast(@alignCast(ptr));
        const resolved_model = effectiveModel(model, self.model);
        const conversation = try renderPromptMessages(allocator, request.messages);
        defer allocator.free(conversation);
        const system = try joinSystemPrompts(allocator, request.messages);
        defer if (system) |s| allocator.free(s);

        const run = try runMuse(allocator, resolved_model, system, conversation, runTimeoutMs(request.timeout_secs));
        errdefer allocator.free(run.text);
        return .{
            .content = run.text,
            .usage = run.usage,
            .model = try allocator.dupe(u8, resolved_model),
        };
    }

    fn supportsNativeToolsImpl(_: *anyopaque) bool {
        return false;
    }

    fn supportsVisionImpl(_: *anyopaque) bool {
        return false;
    }

    fn getNameImpl(_: *anyopaque) []const u8 {
        return "muse-cli";
    }

    fn deinitImpl(_: *anyopaque) void {}
};

/// Env vars that would make Muse bill a metered key instead of the login.
const metered_key_env_vars = [_][]const u8{
    "META_API_KEY",
    "META_MODEL_API_KEY",
    "MODEL_API_KEY",
    "MUSE_PLAYGROUND_API_KEY",
};

const quota_phrases = [_][]const u8{
    "subscription quota exhausted",
    "usage limit reached",
};

// "not signed in" and "muse login" come from another Muse client's docs; the
// exact wording of this CLI's login failure has not been observed.
const auth_phrases = [_][]const u8{
    "not signed in",
    "muse login",
};

const Completed = struct {
    text: []u8,
    usage: TokenUsage = .{},
};

fn isMuseModel(model: []const u8) bool {
    const trimmed = std.mem.trim(u8, model, " \t\r\n");
    return std.mem.startsWith(u8, trimmed, "muse-");
}

fn effectiveModel(requested_model: []const u8, configured_model: []const u8) []const u8 {
    const requested = std.mem.trim(u8, requested_model, " \t\r\n");
    if (isMuseModel(requested)) return requested;

    const configured = std.mem.trim(u8, configured_model, " \t\r\n");
    if (isMuseModel(configured)) return configured;

    return MuseCliProvider.DEFAULT_MODEL;
}

/// The run limit: the caller's request timeout when it is shorter than the
/// provider's own bound. 0 means the caller set none.
fn runTimeoutMs(request_timeout_secs: u64) u64 {
    if (request_timeout_secs == 0) return MuseCliProvider.TIMEOUT_MS;
    return @min(request_timeout_secs *| std.time.ms_per_s, MuseCliProvider.TIMEOUT_MS);
}

/// All system messages, joined with a blank line; null when there is none.
fn joinSystemPrompts(allocator: std.mem.Allocator, messages: []const ChatMessage) !?[]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    for (messages) |message| {
        if (message.role != .system) continue;
        const content = std.mem.trim(u8, message.content, " \t\r\n");
        if (content.len == 0) continue;
        if (buf.items.len > 0) try buf.appendSlice(allocator, "\n\n");
        try buf.appendSlice(allocator, content);
    }
    if (buf.items.len == 0) {
        buf.deinit(allocator);
        return null;
    }
    return try buf.toOwnedSlice(allocator);
}

fn renderPromptMessages(allocator: std.mem.Allocator, messages: []const ChatMessage) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);

    var wrote_any = false;
    for (messages) |message| {
        if (message.role == .system) continue;

        if (wrote_any) try buf.appendSlice(allocator, "\n\n");
        wrote_any = true;

        switch (message.role) {
            .user => try buf.appendSlice(allocator, "User:\n"),
            .assistant => try buf.appendSlice(allocator, "Assistant:\n"),
            .tool => try buf.appendSlice(allocator, "Tool result:\n"),
            .system => unreachable,
        }
        try buf.appendSlice(allocator, message.content);
    }

    if (!wrote_any) return error.NoUserMessage;
    return buf.toOwnedSlice(allocator);
}

/// Muse has no system-prompt flag, so the caller's system prompt, a short
/// no-tools constraint and the conversation share one delimited prompt file.
fn buildPrompt(allocator: std.mem.Allocator, system_prompt: ?[]const u8, conversation: []const u8) ![]u8 {
    const system = if (system_prompt) |value| std.mem.trim(u8, value, " \t\r\n") else "";
    if (system.len == 0) {
        return std.fmt.allocPrint(
            allocator,
            "=== CONSTRAINTS ===\n{s}\n\n=== CONVERSATION ===\n{s}\n",
            .{ MuseCliProvider.CLI_CONSTRAINTS, conversation },
        );
    }
    return std.fmt.allocPrint(
        allocator,
        "=== SYSTEM INSTRUCTIONS ===\n{s}\n\n=== CONSTRAINTS ===\n{s}\n\n=== CONVERSATION ===\n{s}\n",
        .{ system, MuseCliProvider.CLI_CONSTRAINTS, conversation },
    );
}

/// Argument vector for `muse exec`. Borrows every string; the caller frees
/// only the returned slice. The prompt is passed by file, never inline.
fn buildArgv(
    allocator: std.mem.Allocator,
    cli_path: []const u8,
    model: []const u8,
    prompt_file: []const u8,
    workspace: []const u8,
) ![]const []const u8 {
    const args = [_][]const u8{
        cli_path,
        "exec",
        "--json",
        "--model",
        model,
        "--prompt-file",
        prompt_file,
        "--workspace",
        workspace,
        "--disable-shell",
        "--disable-write",
        "--disable-web-tools",
        "--disable-reminders",
        "--no-foreign-personal-context",
        "--no-session-log",
        "--contributor-mode",
        "off",
        "--approval-mode",
        "never",
        "--reasoning-effort",
        "low",
        "--max-model-steps",
        "2",
    };
    return allocator.dupe([]const u8, &args);
}

/// Child environment: the parent's, minus metered API keys (they would take
/// precedence over the subscription login), with self-update disabled.
fn buildChildEnv(allocator: std.mem.Allocator, parent: *const std_compat.process.EnvMap) !std_compat.process.EnvMap {
    var env = try parent.clone(allocator);
    errdefer env.deinit();
    for (metered_key_env_vars) |name| _ = env.swapRemove(name);
    try env.put("MUSE_NO_AUTO_UPDATE", "1");
    return env;
}

/// Fresh, empty, uniquely named private directory used as `--workspace` and
/// cwd, so concurrent calls never share one and Muse never sees a real tree.
const Workspace = struct {
    allocator: std.mem.Allocator,
    path: []u8,

    fn create(allocator: std.mem.Allocator) !Workspace {
        const tmp_dir_path = platform.getTempDir(allocator) catch return error.TempDirNotFound;
        defer allocator.free(tmp_dir_path);

        const hex_digits = "0123456789abcdef";
        var attempt: usize = 0;
        while (attempt < 8) : (attempt += 1) {
            var rand_bytes: [8]u8 = undefined;
            std_compat.crypto.random.bytes(&rand_bytes);
            var hex: [16]u8 = undefined;
            for (rand_bytes, 0..) |byte, i| {
                hex[i * 2] = hex_digits[byte >> 4];
                hex[i * 2 + 1] = hex_digits[byte & 0xf];
            }
            const name = try std.fmt.allocPrint(allocator, temp_sweep.muse_workspace_prefix ++ "{s}", .{hex[0..]});
            defer allocator.free(name);
            const path = try std_compat.fs.path.join(allocator, &.{ tmp_dir_path, name });
            errdefer allocator.free(path);

            // Mode 0700 on POSIX; Windows has no mode bits to set.
            const perms: std.Io.Dir.Permissions = if (comptime builtin.os.tag == .windows)
                .default_dir
            else
                std_compat.fs.permissionsFromMode(0o700);
            std.Io.Dir.createDirAbsolute(std_compat.io(), path, perms) catch |err| switch (err) {
                error.PathAlreadyExists => {
                    allocator.free(path);
                    continue;
                },
                else => return error.TempFileCreateFailed,
            };
            return .{ .allocator = allocator, .path = path };
        }
        return error.TempFileCreateFailed;
    }

    fn deinit(self: *Workspace) void {
        std_compat.fs.deleteTreeAbsolute(self.path) catch {};
        self.allocator.free(self.path);
        self.path = "";
    }
};

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    return std.ascii.findIgnoreCase(haystack, needle) != null;
}

fn containsAny(text: []const u8, phrases: []const []const u8) bool {
    for (phrases) |phrase| {
        if (containsIgnoreCase(text, phrase)) return true;
    }
    return false;
}

/// Records that describe a failure: a terminal other than `completed`, or any
/// error record. Every other record may carry prompt or answer text.
fn isFailureType(payload_type: []const u8) bool {
    if (std.mem.startsWith(u8, payload_type, "run.terminal."))
        return !std.mem.eql(u8, payload_type, "run.terminal.completed");
    return containsIgnoreCase(payload_type, "error") or containsIgnoreCase(payload_type, "failed");
}

/// Whether any string in a failure payload holds one of `phrases`. The `text`
/// and `prompt` fields are skipped: they hold answer and user text.
fn failurePayloadContains(value: std.json.Value, phrases: []const []const u8) bool {
    switch (value) {
        .string => |s| return containsAny(s, phrases),
        .array => |array| {
            for (array.items) |item| if (failurePayloadContains(item, phrases)) return true;
        },
        .object => |object| {
            var it = object.iterator();
            while (it.next()) |entry| {
                const key = entry.key_ptr.*;
                if (std.mem.eql(u8, key, "text") or std.mem.eql(u8, key, "prompt")) continue;
                if (failurePayloadContains(entry.value_ptr.*, phrases)) return true;
            }
        },
        else => {},
    }
    return false;
}

fn jsonString(value: ?std.json.Value) ?[]const u8 {
    const v = value orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn jsonCount(value: ?std.json.Value) u32 {
    const v = value orelse return 0;
    return switch (v) {
        .integer => |n| if (n < 0) 0 else @intCast(@min(n, std.math.maxInt(u32))),
        else => 0,
    };
}

/// Turns one finished run into the answer or a classified error.
///
/// The answer is `payload.text` of the last `run.terminal.*` record, and only
/// when that record is `run.terminal.completed` and the process exited 0.
/// Delta and prompt-echo records are never the answer. A record that does not
/// parse may be a cut-off terminal, so it voids any earlier one. A quota or
/// login phrase counts only in stderr, in a plain (non-JSON) stdout line or in
/// a failure record: prompt and answer text may mention either. Neither
/// prompt, answer nor stderr text is logged.
fn interpretRun(
    allocator: std.mem.Allocator,
    exited_zero: bool,
    stdout: []const u8,
    stderr: []const u8,
) !Completed {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var quota_hit = containsAny(stderr, &quota_phrases);
    var auth_hit = containsAny(stderr, &auth_phrases);
    var terminal_seen = false;
    var terminal_completed = false;
    var terminal_text: []const u8 = "";
    var usage: TokenUsage = .{};

    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0) continue;

        if (line[0] != '{') {
            if (containsAny(line, &quota_phrases)) quota_hit = true;
            if (containsAny(line, &auth_phrases)) auth_hit = true;
            continue;
        }
        const record = std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{}) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => {
                terminal_seen = false;
                terminal_completed = false;
                continue;
            },
        };
        // A line that starts with '{' and parses is an object.
        const pt = jsonString(record.object.get("payload_type")) orelse continue;
        const payload_value = record.object.get("payload") orelse std.json.Value.null;
        const payload: ?std.json.ObjectMap = switch (payload_value) {
            .object => |o| o,
            else => null,
        };
        if (isFailureType(pt)) {
            if (failurePayloadContains(payload_value, &quota_phrases)) quota_hit = true;
            if (failurePayloadContains(payload_value, &auth_phrases)) auth_hit = true;
        }

        if (std.mem.startsWith(u8, pt, "run.terminal.")) {
            terminal_seen = true;
            terminal_completed = std.mem.eql(u8, pt, "run.terminal.completed");
            terminal_text = if (payload) |p| jsonString(p.get("text")) orelse "" else "";
        } else if (std.mem.eql(u8, pt, "run.usage")) {
            const p = payload orelse continue;
            const models = p.get("models") orelse continue;
            if (models != .array or models.array.items.len == 0) continue;
            const first = models.array.items[0];
            if (first != .object) continue;
            const input = jsonCount(first.object.get("input_tokens"));
            const output = jsonCount(first.object.get("output_tokens"));
            usage = .{
                .prompt_tokens = input,
                .completion_tokens = output,
                .total_tokens = input +| output,
            };
        }
    }

    if (exited_zero and terminal_seen and terminal_completed) {
        const trimmed = std.mem.trim(u8, terminal_text, " \t\r\n");
        if (trimmed.len == 0) return error.NoResultInOutput;
        return .{ .text = try allocator.dupe(u8, trimmed), .usage = usage };
    }

    if (quota_hit) return error.RateLimited;
    if (auth_hit) return error.AuthenticationFailed;
    if (exited_zero and !terminal_seen) return error.NoResultInOutput;
    return error.CliProcessFailed;
}

fn runMuse(
    allocator: std.mem.Allocator,
    model: []const u8,
    system_prompt: ?[]const u8,
    conversation: []const u8,
    timeout_ms: u64,
) !Completed {
    const cli_path = resolveMuseCommand(allocator) orelse return error.CliNotFound;
    defer allocator.free(cli_path);
    return runMuseWith(allocator, cli_path, model, system_prompt, conversation, timeout_ms);
}

fn runMuseWith(
    allocator: std.mem.Allocator,
    cli_path: []const u8,
    model: []const u8,
    system_prompt: ?[]const u8,
    conversation: []const u8,
    timeout_ms: u64,
) !Completed {
    const prompt = try buildPrompt(allocator, system_prompt, conversation);
    defer allocator.free(prompt);

    // Both are removed on every path below, success or error.
    var prompt_file = try http_util.createPrivateTempFile(allocator, temp_sweep.muse_prompt_prefix);
    defer prompt_file.deinit();
    try prompt_file.file.writeAll(prompt);
    prompt_file.close();

    var workspace = try Workspace.create(allocator);
    defer workspace.deinit();

    const argv = try buildArgv(allocator, cli_path, model, prompt_file.path, workspace.path);
    defer allocator.free(argv);

    var parent_env = try std_compat.process.getEnvMap(allocator);
    defer parent_env.deinit();
    var child_env = try buildChildEnv(allocator, &parent_env);
    defer child_env.deinit();

    // The limit covers the whole run: on expiry the child's process group is
    // killed, escalating to SIGKILL, and the child is reaped.
    const result = process_util.run(allocator, argv, .{
        .cwd = workspace.path,
        .env_map = &child_env,
        .max_output_bytes = MuseCliProvider.MAX_OUTPUT_BYTES,
        .timeout_ns = timeout_ms *| std.time.ns_per_ms,
    }) catch |err| switch (err) {
        error.FileNotFound => return error.CliNotFound,
        else => return err,
    };
    defer result.deinit(allocator);
    if (result.timed_out) {
        log.warn("muse exec exceeded the {d} ms run limit and was killed", .{timeout_ms});
        return error.CliTimeout;
    }
    // The runtime's shared name for a turn the user cancelled.
    if (result.interrupted) return error.CurlInterrupted;

    const exited_zero = result.success;
    return interpretRun(allocator, exited_zero, result.stdout, result.stderr) catch |err| {
        // Error name only: stdout, stderr and the prompt may hold user text.
        log.warn("muse exec failed: {s} (exited_zero={})", .{ @errorName(err), exited_zero });
        return err;
    };
}

fn resolveMuseCommand(allocator: std.mem.Allocator) ?[]u8 {
    if (std_compat.process.getEnvVarOwned(allocator, "MUSE_BIN")) |configured| {
        defer allocator.free(configured);
        const trimmed = std.mem.trim(u8, configured, " \t\r\n");
        if (trimmed.len > 0) {
            if (existingAbsolutePath(allocator, &.{trimmed})) |command| return command;
        }
    } else |_| {}

    const binary_name = if (builtin.os.tag == .windows) "muse.exe" else "muse";
    if (resolveFromPath(allocator, binary_name)) |command| return command;

    const home = platform.getHomeDir(allocator) catch return null;
    defer allocator.free(home);
    return existingAbsolutePath(allocator, &.{ home, ".local", "bin", binary_name });
}

fn resolveFromPath(allocator: std.mem.Allocator, binary_name: []const u8) ?[]u8 {
    const env_path = std_compat.process.getEnvVarOwned(allocator, "PATH") catch return null;
    defer allocator.free(env_path);

    const separator: u8 = if (builtin.os.tag == .windows) ';' else ':';
    var path_it = std.mem.splitScalar(u8, env_path, separator);
    while (path_it.next()) |entry| {
        if (entry.len == 0) continue;
        if (existingAbsolutePath(allocator, &.{ entry, binary_name })) |command| return command;
    }
    return null;
}

/// The joined path when a file exists there, made absolute because the child
/// runs in another directory. Symlinks are kept: the command may be a launcher
/// that locates its files from its own name.
fn existingAbsolutePath(allocator: std.mem.Allocator, parts: []const []const u8) ?[]u8 {
    const joined = std_compat.fs.path.join(allocator, parts) catch return null;
    if (std_compat.fs.path.isAbsolute(joined)) {
        if (fileExists(joined)) return joined;
        allocator.free(joined);
        return null;
    }
    defer allocator.free(joined);
    const cwd = std_compat.fs.cwd().realpathAlloc(allocator, ".") catch return null;
    defer allocator.free(cwd);
    const absolute = std_compat.fs.path.join(allocator, &.{ cwd, joined }) catch return null;
    if (fileExists(absolute)) return absolute;
    allocator.free(absolute);
    return null;
}

fn fileExists(absolute_path: []const u8) bool {
    const file = std_compat.fs.openFileAbsolute(absolute_path, .{}) catch return false;
    file.close();
    return true;
}

// ---------------------------------------------------------------- tests

const test_system_echo_record =
    \\{"payload_type":"turn.input.user","payload":{"prompt":"Subscription quota exhausted please"}}
;

fn argvContains(argv: []const []const u8, needle: []const u8) bool {
    for (argv) |a| if (std.mem.eql(u8, a, needle)) return true;
    return false;
}

fn argvFlagValue(argv: []const []const u8, flag: []const u8) ?[]const u8 {
    for (argv, 0..) |a, i| {
        if (std.mem.eql(u8, a, flag) and i + 1 < argv.len) return argv[i + 1];
    }
    return null;
}

test "muse cli vtable has expected capabilities" {
    const provider_vtable = MuseCliProvider.vtable;
    var dummy: u8 = 0;
    try std.testing.expectEqualStrings("muse-cli", provider_vtable.getName(@ptrCast(&dummy)));
    try std.testing.expect(!provider_vtable.supportsNativeTools(@ptrCast(&dummy)));
    try std.testing.expect(provider_vtable.supports_vision != null);
    try std.testing.expect(!provider_vtable.supports_vision.?(@ptrCast(&dummy)));
}

test "muse cli fallback ignores a foreign primary model" {
    // Regression guard: a fallback provider receives the primary model name first.
    try std.testing.expectEqualStrings(
        MuseCliProvider.DEFAULT_MODEL,
        effectiveModel("MiniMax-M3", MuseCliProvider.DEFAULT_MODEL),
    );
    try std.testing.expectEqualStrings(
        MuseCliProvider.DEFAULT_MODEL,
        effectiveModel("MiniMax-M3", "grok-composer-2.5-fast"),
    );
}

test "muse cli explicit muse model overrides the configured default" {
    try std.testing.expectEqualStrings(
        "muse-ember-2",
        effectiveModel(" muse-ember-2 ", MuseCliProvider.DEFAULT_MODEL),
    );
    try std.testing.expectEqualStrings("muse-ember-1.1", MuseCliProvider.DEFAULT_MODEL);
}

test "muse cli argv carries the observed flags and the privacy pins" {
    const argv = try buildArgv(std.testing.allocator, "/bin/muse", "muse-ember-1.1", "/tmp/p.txt", "/tmp/ws");
    defer std.testing.allocator.free(argv);

    try std.testing.expectEqualStrings("/bin/muse", argv[0]);
    try std.testing.expectEqualStrings("exec", argv[1]);
    try std.testing.expect(argvContains(argv, "--json"));
    try std.testing.expectEqualStrings("muse-ember-1.1", argvFlagValue(argv, "--model").?);
    try std.testing.expectEqualStrings("/tmp/p.txt", argvFlagValue(argv, "--prompt-file").?);
    try std.testing.expectEqualStrings("/tmp/ws", argvFlagValue(argv, "--workspace").?);
    for ([_][]const u8{
        "--disable-shell",
        "--disable-write",
        "--disable-web-tools",
        "--disable-reminders",
        "--no-foreign-personal-context",
        "--no-session-log",
    }) |flag| try std.testing.expect(argvContains(argv, flag));
    // Privacy requirement: contributor mode must stay off.
    try std.testing.expectEqualStrings("off", argvFlagValue(argv, "--contributor-mode").?);
    try std.testing.expectEqualStrings("never", argvFlagValue(argv, "--approval-mode").?);
    try std.testing.expectEqualStrings("low", argvFlagValue(argv, "--reasoning-effort").?);
    try std.testing.expectEqualStrings("2", argvFlagValue(argv, "--max-model-steps").?);
}

test "muse cli argv never weakens approval, sandbox or workspace trust" {
    const argv = try buildArgv(std.testing.allocator, "/bin/muse", "muse-ember-1.1", "/tmp/p.txt", "/tmp/ws");
    defer std.testing.allocator.free(argv);
    for ([_][]const u8{ "--yolo", "--disable-approval", "--disable-sandbox", "--trust-workspace", "--prompt", "-p" }) |flag| {
        try std.testing.expect(!argvContains(argv, flag));
    }
}

test "muse cli argv does not carry the prompt text" {
    // The prompt travels in a private file: argv is visible in ps and size-limited.
    const argv = try buildArgv(std.testing.allocator, "/bin/muse", "muse-ember-1.1", "/tmp/p.txt", "/tmp/ws");
    defer std.testing.allocator.free(argv);
    for (argv) |a| try std.testing.expect(std.mem.indexOf(u8, a, "secret prompt text") == null);
}

test "muse cli child env drops metered API keys and disables auto update" {
    var parent = std_compat.process.EnvMap.init(std.testing.allocator);
    defer parent.deinit();
    try parent.put("PATH", "/usr/bin");
    try parent.put("HOME", "/home/user_a");
    try parent.put("META_API_KEY", "test-key");
    try parent.put("META_MODEL_API_KEY", "test-key");
    try parent.put("MODEL_API_KEY", "test-key");
    try parent.put("MUSE_PLAYGROUND_API_KEY", "test-key");
    try parent.put("MUSE_NO_AUTO_UPDATE", "0");

    var child_env = try buildChildEnv(std.testing.allocator, &parent);
    defer child_env.deinit();

    try std.testing.expect(child_env.get("META_API_KEY") == null);
    try std.testing.expect(child_env.get("META_MODEL_API_KEY") == null);
    try std.testing.expect(child_env.get("MODEL_API_KEY") == null);
    try std.testing.expect(child_env.get("MUSE_PLAYGROUND_API_KEY") == null);
    try std.testing.expectEqualStrings("1", child_env.get("MUSE_NO_AUTO_UPDATE").?);
    try std.testing.expectEqualStrings("/usr/bin", child_env.get("PATH").?);
    try std.testing.expectEqualStrings("/home/user_a", child_env.get("HOME").?);
    // The parent map is left untouched.
    try std.testing.expect(parent.get("META_API_KEY") != null);
}

test "muse cli prompt keeps every system message and the constraint delimited" {
    const messages = [_]ChatMessage{
        ChatMessage.system("First rule"),
        ChatMessage.user("hello"),
        ChatMessage.system("Second rule"),
        ChatMessage.assistant("hi"),
    };
    const system = try joinSystemPrompts(std.testing.allocator, &messages);
    defer if (system) |s| std.testing.allocator.free(s);
    const conversation = try renderPromptMessages(std.testing.allocator, &messages);
    defer std.testing.allocator.free(conversation);
    const prompt = try buildPrompt(std.testing.allocator, system, conversation);
    defer std.testing.allocator.free(prompt);

    const first = std.mem.indexOf(u8, prompt, "First rule").?;
    const second = std.mem.indexOf(u8, prompt, "Second rule").?;
    const constraint = std.mem.indexOf(u8, prompt, MuseCliProvider.CLI_CONSTRAINTS).?;
    const convo = std.mem.indexOf(u8, prompt, "User:\nhello").?;
    try std.testing.expect(first < second);
    try std.testing.expect(second < constraint);
    try std.testing.expect(constraint < convo);
    try std.testing.expect(std.mem.indexOf(u8, prompt, "=== CONVERSATION ===") != null);
}

test "muse cli prompt without a system message still carries the constraint" {
    const prompt = try buildPrompt(std.testing.allocator, null, "User:\nping");
    defer std.testing.allocator.free(prompt);
    try std.testing.expect(std.mem.indexOf(u8, prompt, MuseCliProvider.CLI_CONSTRAINTS) != null);
    try std.testing.expect(std.mem.indexOf(u8, prompt, "User:\nping") != null);
    try std.testing.expect(std.mem.indexOf(u8, prompt, "SYSTEM INSTRUCTIONS") == null);
}

test "muse cli renders the non-system transcript" {
    const messages = [_]ChatMessage{
        ChatMessage.system("Be concise"),
        ChatMessage.user("first"),
        ChatMessage.assistant("second"),
        ChatMessage.toolMsg("tool output", "tc1"),
    };
    const rendered = try renderPromptMessages(std.testing.allocator, &messages);
    defer std.testing.allocator.free(rendered);
    try std.testing.expectEqualStrings(
        "User:\nfirst\n\nAssistant:\nsecond\n\nTool result:\ntool output",
        rendered,
    );
}

test "muse cli rejects an all-system transcript" {
    const messages = [_]ChatMessage{ChatMessage.system("Be concise")};
    try std.testing.expectError(error.NoUserMessage, renderPromptMessages(std.testing.allocator, &messages));
}

const completed_line =
    \\{"payload_type":"run.terminal.completed","payload":{"kind":"run_terminal","terminal":"completed","text":"  the answer \n","reason":null}}
;

test "muse cli takes the text of the last completed terminal record" {
    const stdout =
        \\{"payload_type":"turn.input.user","payload":{"prompt":"the question"}}
        \\{"payload_type":"run.lifecycle.started","payload":{"prompt":"the question"}}
        \\{"payload_type":"run.output.delta","payload":{"text":"partial delta"}}
        \\not json at all
        \\{"payload_type":"run.usage","payload":{"models":[{"input_tokens":29000,"output_tokens":7}]}}
        \\{"payload_type":"run.terminal.completed","payload":{"terminal":"completed","text":"older"}}
        \\{"payload_type":"run.terminal.completed","payload":{"terminal":"completed","text":"  the answer \n"}}
        \\
    ;
    var run = try interpretRun(std.testing.allocator, true, stdout, "muse: workspace root: x\n");
    defer std.testing.allocator.free(run.text);
    try std.testing.expectEqualStrings("the answer", run.text);
    try std.testing.expectEqual(@as(u32, 29000), run.usage.prompt_tokens);
    try std.testing.expectEqual(@as(u32, 7), run.usage.completion_tokens);
    try std.testing.expectEqual(@as(u32, 29007), run.usage.total_tokens);
    _ = &run;
}

test "muse cli never treats deltas or echoed prompts as the answer" {
    const stdout =
        \\{"payload_type":"turn.input.user","payload":{"prompt":"echo","text":"echoed text"}}
        \\{"payload_type":"run.output.delta","payload":{"text":"delta text"}}
        \\
    ;
    try std.testing.expectError(error.NoResultInOutput, interpretRun(std.testing.allocator, true, stdout, ""));
}

test "muse cli rejects an empty completed answer" {
    const stdout =
        \\{"payload_type":"run.terminal.completed","payload":{"terminal":"completed","text":"  \n"}}
        \\
    ;
    try std.testing.expectError(error.NoResultInOutput, interpretRun(std.testing.allocator, true, stdout, ""));
}

test "muse cli treats a non-completed terminal as a failure" {
    const stdout =
        \\{"payload_type":"run.terminal.failed","payload":{"terminal":"failed","reason":"model_error","text":"partial"}}
        \\
    ;
    try std.testing.expectError(error.CliProcessFailed, interpretRun(std.testing.allocator, true, stdout, ""));
}

test "muse cli treats a non-zero exit as a failure even with a completed record" {
    const stdout = completed_line ++ "\n";
    try std.testing.expectError(error.CliProcessFailed, interpretRun(std.testing.allocator, false, stdout, ""));
}

test "muse cli classifies quota exhaustion from stderr" {
    try std.testing.expectError(
        error.RateLimited,
        interpretRun(std.testing.allocator, false, "", "Error: SUBSCRIPTION QUOTA EXHAUSTED. Your usage window resets at 2026-12-21T00:00:00Z\n"),
    );
    try std.testing.expectError(
        error.RateLimited,
        interpretRun(std.testing.allocator, false, "", "usage limit reached\n"),
    );
}

test "muse cli classifies quota exhaustion carried in a terminal record" {
    const stdout =
        \\{"payload_type":"run.terminal.failed","payload":{"terminal":"failed","reason":"HTTP 429: Subscription quota exhausted. Your usage window resets at x"}}
        \\
    ;
    try std.testing.expectError(error.RateLimited, interpretRun(std.testing.allocator, false, stdout, ""));
}

test "muse cli ignores quota phrases that only appear in echoed prompt records" {
    // Regression guard: the user's own text may contain the phrase; only the
    // two prompt-echo records are exempt.
    const stdout =
        \\{"payload_type":"turn.input.user","payload":{"prompt":"what does Subscription quota exhausted mean? usage limit reached"}}
        \\{"payload_type":"run.lifecycle.started","payload":{"prompt":"Subscription quota exhausted"}}
        \\{"payload_type":"run.terminal.failed","payload":{"terminal":"failed","reason":"model_error"}}
        \\
    ;
    try std.testing.expectError(error.CliProcessFailed, interpretRun(std.testing.allocator, false, stdout, ""));
}

test "muse cli completed run is a success even if the answer mentions a quota phrase" {
    const stdout =
        \\{"payload_type":"run.terminal.completed","payload":{"terminal":"completed","text":"It means subscription quota exhausted, or usage limit reached."}}
        \\
    ;
    const run = try interpretRun(std.testing.allocator, true, stdout, "");
    defer std.testing.allocator.free(run.text);
    try std.testing.expectEqualStrings("It means subscription quota exhausted, or usage limit reached.", run.text);
}

test "muse cli classifies a missing login as authentication failure" {
    try std.testing.expectError(
        error.AuthenticationFailed,
        interpretRun(std.testing.allocator, false, "", "muse: not signed in. Run `muse login`.\n"),
    );
}

test "muse cli ignores quota and login phrases in partial answer text" {
    // Regression guard: only failure records and stderr describe the failure;
    // streamed answer text may mention either phrase.
    const stdout =
        \\{"payload_type":"run.output.delta","payload":{"text":"usage limit reached means you should run muse login"}}
        \\{"payload_type":"run.terminal.failed","payload":{"terminal":"failed","reason":"model_error","text":"usage limit reached, muse login"}}
        \\
    ;
    try std.testing.expectError(error.CliProcessFailed, interpretRun(std.testing.allocator, false, stdout, ""));
}

test "muse cli rejects a completed record followed by a truncated one" {
    const stdout = completed_line ++
        \\
        \\{"payload_type":"run.terminal.failed","payload":{"termi
    ;
    try std.testing.expectError(error.NoResultInOutput, interpretRun(std.testing.allocator, true, stdout, ""));
}

test "muse cli unknown failure is a generic process failure" {
    try std.testing.expectError(
        error.CliProcessFailed,
        interpretRun(std.testing.allocator, false, "", "something unexpected\n"),
    );
}

test "muse cli workspace is a fresh unique empty directory removed on deinit" {
    var first = try Workspace.create(std.testing.allocator);
    var second = try Workspace.create(std.testing.allocator);
    try std.testing.expect(!std.mem.eql(u8, first.path, second.path));

    var dir = try std_compat.fs.openDirAbsolute(first.path, .{ .iterate = true });
    var it = dir.iterate();
    try std.testing.expect((try it.next()) == null);
    dir.close();

    const first_path = try std.testing.allocator.dupe(u8, first.path);
    defer std.testing.allocator.free(first_path);
    first.deinit();
    second.deinit();
    try std.testing.expectError(error.FileNotFound, std_compat.fs.openDirAbsolute(first_path, .{}));
}

test "muse cli workspace name matches the stale temp sweep directory shape" {
    var workspace = try Workspace.create(std.testing.allocator);
    defer workspace.deinit();
    const name = std_compat.fs.path.basename(workspace.path);
    try std.testing.expectEqual(@as(?temp_sweep.ExpectedKind, .directory), temp_sweep.matchKnownName(name));
}

fn writeFakeMuse(tmp_dir_path: []const u8, body: []const u8) ![]u8 {
    const script_path = try std_compat.fs.path.join(std.testing.allocator, &.{ tmp_dir_path, "fake-muse.sh" });
    errdefer std.testing.allocator.free(script_path);
    {
        const file = try std_compat.fs.createFileAbsolute(script_path, .{});
        defer file.close();
        try file.writeAll(body);
        try file.chmod(0o755);
    }
    return script_path;
}

test "muse cli end to end with a fake binary reads the prompt file and cleans up" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    // Records the prompt file path, its content, cwd and the metered key
    // variable, then prints a completed record. No real muse binary involved.
    const script_path = try writeFakeMuse(tmp_path,
        \\#!/bin/sh
        \\here=$(dirname "$0")
        \\while [ $# -gt 0 ]; do
        \\  case "$1" in
        \\    --prompt-file) pf="$2"; shift ;;
        \\    --workspace) ws="$2"; shift ;;
        \\  esac
        \\  shift
        \\done
        \\echo "$pf" > "$here/seen_prompt_path"
        \\echo "$ws" > "$here/seen_workspace"
        \\pwd -P > "$here/seen_cwd"
        \\cat "$pf" > "$here/seen_prompt"
        \\echo "key=${META_API_KEY:-unset} update=${MUSE_NO_AUTO_UPDATE:-unset}" > "$here/seen_env"
        \\echo '{"payload_type":"run.terminal.completed","payload":{"terminal":"completed","text":"fake answer"}}'
        \\
    );
    defer std.testing.allocator.free(script_path);

    const answer = try runMuseWith(std.testing.allocator, script_path, "muse-ember-1.1", "SYSTEM-MARK", "User:\nQUESTION-MARK", 20_000);
    defer std.testing.allocator.free(answer.text);
    try std.testing.expectEqualStrings("fake answer", answer.text);

    const prompt_seen = try tmp.dir.readFileAlloc(std.testing.io, "seen_prompt", std.testing.allocator, .limited(1 << 20));
    defer std.testing.allocator.free(prompt_seen);
    try std.testing.expect(std.mem.indexOf(u8, prompt_seen, "SYSTEM-MARK") != null);
    try std.testing.expect(std.mem.indexOf(u8, prompt_seen, "QUESTION-MARK") != null);

    const env_seen = try tmp.dir.readFileAlloc(std.testing.io, "seen_env", std.testing.allocator, .limited(4096));
    defer std.testing.allocator.free(env_seen);
    try std.testing.expect(std.mem.indexOf(u8, env_seen, "key=unset") != null);
    try std.testing.expect(std.mem.indexOf(u8, env_seen, "update=1") != null);

    // Prompt file and workspace are gone after the call, and cwd was the workspace.
    const pf_raw = try tmp.dir.readFileAlloc(std.testing.io, "seen_prompt_path", std.testing.allocator, .limited(4096));
    defer std.testing.allocator.free(pf_raw);
    const ws_raw = try tmp.dir.readFileAlloc(std.testing.io, "seen_workspace", std.testing.allocator, .limited(4096));
    defer std.testing.allocator.free(ws_raw);
    const cwd_raw = try tmp.dir.readFileAlloc(std.testing.io, "seen_cwd", std.testing.allocator, .limited(4096));
    defer std.testing.allocator.free(cwd_raw);
    const pf_path = std.mem.trim(u8, pf_raw, "\n");
    const ws_path = std.mem.trim(u8, ws_raw, "\n");
    try std.testing.expect(std.mem.indexOf(u8, pf_path, "muse") != null);
    try std.testing.expect(std.mem.endsWith(u8, std.mem.trim(u8, cwd_raw, "\n"), std_compat.fs.path.basename(ws_path)));
    try std.testing.expectError(error.FileNotFound, std_compat.fs.openFileAbsolute(pf_path, .{}));
    try std.testing.expectError(error.FileNotFound, std_compat.fs.openDirAbsolute(ws_path, .{}));
}

test "muse cli maps a failing fake binary to the classified error and cleans up" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const script_path = try writeFakeMuse(tmp_path,
        \\#!/bin/sh
        \\echo "Subscription quota exhausted. Your usage window resets at x" >&2
        \\exit 1
        \\
    );
    defer std.testing.allocator.free(script_path);
    try std.testing.expectError(
        error.RateLimited,
        runMuseWith(std.testing.allocator, script_path, "muse-ember-1.1", null, "User:\nhi", 20_000),
    );
}

test "muse cli bounds a stuck child with the run deadline" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const script_path = try writeFakeMuse(tmp_path,
        \\#!/bin/sh
        \\exec sleep 10
        \\
    );
    defer std.testing.allocator.free(script_path);
    const started = std_compat.time.milliTimestamp();
    try std.testing.expectError(
        error.CliTimeout,
        runMuseWith(std.testing.allocator, script_path, "muse-ember-1.1", null, "User:\nhi", 300),
    );
    try std.testing.expect(std_compat.time.milliTimestamp() - started < 5000);
    try std.testing.expectEqual(@as(u64, 120_000), MuseCliProvider.TIMEOUT_MS);
}

fn expectFakeMuseTimesOut(body: []const u8) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const script_path = try writeFakeMuse(tmp_path, body);
    defer std.testing.allocator.free(script_path);
    const started = std_compat.time.milliTimestamp();
    const result = runMuseWith(std.testing.allocator, script_path, "muse-ember-1.1", null, "User:\nhi", 300);
    if (result) |run| std.testing.allocator.free(run.text) else |_| {}
    try std.testing.expectError(error.CliTimeout, result);
    try std.testing.expect(std_compat.time.milliTimestamp() - started < 5000);
}

test "muse cli deadline ends a child that ignores SIGTERM" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    // Regression guard: a kill that only sends SIGTERM and then waits never
    // returns, so the next fallback is never tried.
    try expectFakeMuseTimesOut(
        \\#!/bin/sh
        \\trap '' TERM
        \\i=0
        \\while [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
        \\
    );
}

test "muse cli deadline covers a child that closed its pipes and keeps running" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    // Regression guard: a deadline on reading alone ends at EOF and leaves the
    // wait for the process itself unbounded.
    try expectFakeMuseTimesOut(
        \\#!/bin/sh
        \\exec sleep 10 >/dev/null 2>&1
        \\
    );
}

test "muse cli chat honours a shorter request timeout" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const script_path = try writeFakeMuse(tmp_path,
        \\#!/bin/sh
        \\exec sleep 10
        \\
    );
    defer std.testing.allocator.free(script_path);
    var bin_env = try test_env.EnvOverride.init(std.testing.allocator, "MUSE_BIN", script_path);
    defer bin_env.restore();

    var muse = MuseCliProvider.init(std.testing.allocator, null);
    const messages = [_]ChatMessage{ChatMessage.user("hi")};
    const started = std_compat.time.milliTimestamp();
    const result = muse.provider().chat(
        std.testing.allocator,
        .{ .messages = &messages, .timeout_secs = 1 },
        "muse-ember-1.1",
        0.0,
    );
    try std.testing.expectError(error.CliTimeout, result);
    try std.testing.expect(std_compat.time.milliTimestamp() - started < 5000);
}

test "muse cli resolves a relative command to an absolute path" {
    // Regression guard: the child runs in its own workspace, where a path
    // relative to our cwd names something else.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);
    const script_path = try writeFakeMuse(tmp_path, "");
    defer std.testing.allocator.free(script_path);
    const relative = try std_compat.fs.path.join(std.testing.allocator, &.{ ".zig-cache", "tmp", tmp.sub_path[0..], "fake-muse.sh" });
    defer std.testing.allocator.free(relative);
    var bin_env = try test_env.EnvOverride.init(std.testing.allocator, "MUSE_BIN", relative);
    defer bin_env.restore();

    const command = resolveMuseCommand(std.testing.allocator) orelse return error.TestUnexpectedResult;
    defer std.testing.allocator.free(command);
    try std.testing.expect(std_compat.fs.path.isAbsolute(command));
    try std.testing.expect(std.mem.endsWith(u8, command, "fake-muse.sh"));
}

test "muse cli run limit is the shorter of the request timeout and the provider bound" {
    try std.testing.expectEqual(MuseCliProvider.TIMEOUT_MS, runTimeoutMs(0));
    try std.testing.expectEqual(@as(u64, 10_000), runTimeoutMs(10));
    try std.testing.expectEqual(MuseCliProvider.TIMEOUT_MS, runTimeoutMs(600));
    try std.testing.expectEqual(MuseCliProvider.TIMEOUT_MS, runTimeoutMs(std.math.maxInt(u64)));
}

test "muse cli reports a missing binary" {
    try std.testing.expectError(
        error.CliNotFound,
        runMuseWith(std.testing.allocator, "/nonexistent/dir/muse", "muse-ember-1.1", null, "User:\nhi", 1000),
    );
}
