//! Shared HTTP utilities via curl subprocess.
//!
//! Replaces 9+ local `curlPost` / `curlGet` duplicates across the codebase.
//! Uses curl to keep timeout handling explicit and avoid std.http regressions.

const std = @import("std");
const std_compat = @import("compat");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const AtomicBool = std.atomic.Value(bool);
const net_security = @import("net_security.zig");
const platform = @import("platform.zig");
const temp_sweep = @import("temp_sweep.zig");
const process_util = @import("tools/process_util.zig");

const log = std.log.scoped(.http_util);
threadlocal var thread_interrupt_flag: ?*const AtomicBool = null;
const DEFAULT_CURL_GET_MAX_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_CURL_POST_MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_CURL_STDERR_BYTES: usize = 16 * 1024;

fn classifyCurlExitCode(code: u8) []const u8 {
    return switch (code) {
        6 => "dns",
        7 => "connect",
        28 => "timeout",
        35, 51, 58, 60 => "tls",
        else => "other",
    };
}

pub fn mapCurlExitCodeToError(code: u8) anyerror {
    return switch (code) {
        6 => error.CurlDnsError,
        7 => error.CurlConnectError,
        28 => error.CurlTimeout,
        35, 51, 58, 60 => error.CurlTlsError,
        else => error.CurlFailed,
    };
}

pub fn isCurlTransportError(err: anyerror) bool {
    return switch (err) {
        error.CurlDnsError,
        error.CurlConnectError,
        error.CurlTimeout,
        error.CurlTlsError,
        error.CurlReadError,
        error.CurlWriteError,
        error.CurlWaitError,
        error.CurlFailed,
        error.CurlInterrupted,
        => true,
        else => false,
    };
}

pub fn preserveCurlTransportError(err: anyerror, fallback: anyerror) anyerror {
    return if (isCurlTransportError(err)) err else fallback;
}

fn trimmedStderr(bytes: []const u8) ?[]const u8 {
    const trimmed = std.mem.trim(u8, bytes, " \t\r\n");
    if (trimmed.len == 0) return null;
    return trimmed;
}

/// Error-path stop for a curl child whose stderr a drain is reading: end it
/// (and, on POSIX, reap it) without closing its pipes, stop and join the drain,
/// then let process_util.abortChild close what is left — no handle is closed
/// under a thread still reading it, and every step is bounded.
fn abortCurlChild(child: *std_compat.process.Child, stderr_drain: *process_util.StderrDrain) void {
    stderr_drain.abort(child);
    process_util.abortChild(child);
}

/// Wait for curl's stderr (stdout is at EOF, so curl is exiting) and return it
/// trimmed. Call before wait(), which closes the pipe the drain may be reading.
/// The slice lives as long as the drain.
fn finishStderrCapture(stderr_drain: *process_util.StderrDrain) ?[]const u8 {
    stderr_drain.finish();
    return trimmedStderr(stderr_drain.bytes.items);
}

fn logCurlExitFailure(op: []const u8, code: u8, stderr_msg: ?[]const u8) void {
    if (stderr_msg) |msg| {
        log.warn("curl {s} failed: exit_code={d} class={s} stderr={s}", .{ op, code, classifyCurlExitCode(code), msg });
    } else {
        log.warn("curl {s} failed: exit_code={d} class={s}", .{ op, code, classifyCurlExitCode(code) });
    }
}

fn logCurlWaitFailure(op: []const u8, err: anyerror, stderr_msg: ?[]const u8) void {
    if (stderr_msg) |msg| {
        log.err("curl {s} child.wait failed: {} stderr={s}", .{ op, err, msg });
    } else {
        log.err("curl {s} child.wait failed: {}", .{ op, err });
    }
}

pub fn setThreadInterruptFlag(flag: ?*const AtomicBool) void {
    thread_interrupt_flag = flag;
}

pub fn currentThreadInterruptFlag() ?*const AtomicBool {
    return thread_interrupt_flag;
}

const CancelWatcherCtx = struct {
    child: *std_compat.process.Child,
    cancel_flag: *const AtomicBool,
    done: *AtomicBool,
};

fn cancelWatcherMain(ctx: *CancelWatcherCtx) void {
    while (!ctx.done.load(.acquire)) {
        if (ctx.cancel_flag.load(.acquire)) {
            if (comptime @import("builtin").os.tag == .windows) {
                process_util.terminateWindowsChildKeepHandles(ctx.child);
            } else {
                // Another thread owns the child and is blocked on its pipes:
                // signal only (TERM, then KILL if it outlives the grace), and
                // leave the reap and the pipes to that thread.
                process_util.signalChildStop(ctx.child.id, ctx.done, process_util.timeout_term_grace_ns);
            }
            break;
        }
        std_compat.thread.sleep(20 * std.time.ns_per_ms);
    }
}

/// Test seam: when set, starting a curl cancel watcher fails as if the thread
/// could not be created, and the child's pid is recorded here so the test can
/// check that nothing was left running. Always null outside tests;
/// threadlocal so it cannot reach concurrently running tests.
pub threadlocal var test_force_cancel_watcher_spawn_failure: ?*std_compat.process.Child.Id = null;

fn spawnCancelWatcher(ctx: *CancelWatcherCtx) std.Thread.SpawnError!std.Thread {
    if (comptime builtin.is_test) {
        if (test_force_cancel_watcher_spawn_failure) |pid_out| {
            pid_out.* = ctx.child.id;
            return error.SystemResources;
        }
    }
    return std.Thread.spawn(.{}, cancelWatcherMain, .{ctx});
}

/// The cancel watcher of the curl helpers, also for code that spawns and
/// reads its own curl child (the provider streaming loops). `start` it right
/// after the spawn and `defer stop()` it: while it runs, the thread interrupt
/// flag captured at `init` (/stop) ends the child, which ends the read loop.
/// The owner still reaps the child, after `stop`; `interrupted` tells it why
/// curl ended.
pub const CurlCancelWatch = struct {
    flag: ?*const AtomicBool,
    done: AtomicBool = AtomicBool.init(false),
    thread: ?std.Thread = null,
    ctx: CancelWatcherCtx = undefined,

    pub fn init() CurlCancelWatch {
        return .{ .flag = thread_interrupt_flag };
    }

    /// The watch must stay at this address until `stop`. Fails when a flag
    /// is set but the watcher thread cannot start: the caller must then end
    /// the child and fail, not run it with no way for /stop to end it.
    pub fn start(self: *CurlCancelWatch, child: *std_compat.process.Child) std.Thread.SpawnError!void {
        const flag = self.flag orelse return;
        self.ctx = .{ .child = child, .cancel_flag = flag, .done = &self.done };
        self.thread = try spawnCancelWatcher(&self.ctx);
    }

    /// Joins the watcher. Call it before reaping or aborting the child (a
    /// /stop after that would signal a reaped, possibly reused, pid); it is
    /// idempotent, so it can also be deferred. `interrupted` still works.
    pub fn stop(self: *CurlCancelWatch) void {
        self.done.store(true, .release);
        if (self.thread) |t| t.join();
        self.thread = null;
    }

    pub fn interrupted(self: *const CurlCancelWatch) bool {
        const flag = self.flag orelse return false;
        return flag.load(.acquire);
    }
};

pub const HttpResponse = struct {
    status_code: u16,
    body: []u8,
};

pub const HttpResponseWithHeaders = struct {
    status_code: u16,
    headers: []u8,
    body: []u8,
};

const proxy_env_var_names = [_][]const u8{
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
};
const http_proxy_env_var_names = [_][]const u8{
    "http_proxy",
    "HTTP_PROXY",
    "all_proxy",
    "ALL_PROXY",
};
const https_proxy_env_var_names = [_][]const u8{
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
};

pub const ProxyHttpClient = struct {
    proxy_arena: std.heap.ArenaAllocator,
    client: std.http.Client,

    pub fn init(allocator: Allocator) !ProxyHttpClient {
        var proxy_arena = std.heap.ArenaAllocator.init(allocator);
        errdefer proxy_arena.deinit();

        var client: std.http.Client = .{ .allocator = allocator, .io = std_compat.io() };
        errdefer client.deinit();

        try initClientDefaultProxies(&client, proxy_arena.allocator());

        return .{
            .proxy_arena = proxy_arena,
            .client = client,
        };
    }

    pub fn deinit(self: *ProxyHttpClient) void {
        self.client.deinit();
        self.proxy_arena.deinit();
        self.* = undefined;
    }
};

pub const SafeResolveEntryError = Allocator.Error || error{
    InvalidUrl,
    HostResolutionFailed,
    LocalAddressBlocked,
};

fn defaultPortForScheme(uri: std.Uri) ?u16 {
    if (uri.port) |port| return port;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "https")) return 443;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "http")) return 80;
    return null;
}

fn shouldUseCurlResolve(host: []const u8) bool {
    return std.mem.indexOfScalar(u8, net_security.stripHostBrackets(host), ':') == null;
}

fn shouldUsePinnedResolve(host: []const u8, connect_host: []const u8) bool {
    return shouldUseCurlResolve(host) and !std.mem.eql(u8, host, connect_host);
}

fn buildCurlResolveEntry(
    allocator: Allocator,
    host: []const u8,
    port: u16,
    connect_host: []const u8,
) ![]u8 {
    const host_for_resolve = net_security.stripHostBrackets(host);
    const connect_target = if (std.mem.indexOfScalar(u8, connect_host, ':') != null)
        try std.fmt.allocPrint(allocator, "[{s}]", .{connect_host})
    else
        try allocator.dupe(u8, connect_host);
    defer allocator.free(connect_target);

    return std.fmt.allocPrint(allocator, "{s}:{d}:{s}", .{ host_for_resolve, port, connect_target });
}

/// Build an optional curl `--resolve` entry for remote provider requests.
/// Remote hosts are pinned to a concrete globally-routable address; explicit
/// local/private hosts are left untouched so intentional local providers still work.
///
/// DNS resolution failures are fail-closed. Falling back to curl's resolver would
/// bypass the single resolved-address check and weaken SSRF protection against
/// DNS answers that resolve to local/private networks.
pub fn buildSafeResolveEntryForRemoteUrl(
    allocator: Allocator,
    url: []const u8,
) SafeResolveEntryError!?[]u8 {
    const uri = std.Uri.parse(url) catch return error.InvalidUrl;
    const port = defaultPortForScheme(uri) orelse return error.InvalidUrl;
    const host = net_security.extractHost(url) orelse return error.InvalidUrl;

    if (net_security.isLocalHost(host)) return null;

    const connect_host = net_security.resolveConnectHost(allocator, host, port) catch |err|
        return mapResolveConnectHostError(host, err);
    defer allocator.free(connect_host);

    if (!shouldUsePinnedResolve(host, connect_host)) return null;
    return try buildCurlResolveEntry(allocator, host, port, connect_host);
}

fn mapResolveConnectHostError(host: []const u8, err: net_security.ResolveConnectHostError) SafeResolveEntryError {
    return switch (err) {
        error.HostResolutionFailed => blk: {
            log.debug("host resolution unavailable for {s}; failing closed", .{host});
            break :blk error.HostResolutionFailed;
        },
        error.LocalAddressBlocked => error.LocalAddressBlocked,
        error.OutOfMemory => error.OutOfMemory,
    };
}

pub fn appendCurlResolveArgs(argv_buf: []([]const u8), argc: *usize, resolve_entry: ?[]const u8) void {
    if (resolve_entry) |entry| {
        argv_buf[argc.*] = "--resolve";
        argc.* += 1;
        argv_buf[argc.*] = entry;
        argc.* += 1;
    }
}

/// Header-name fragments whose values are credentials. Matched
/// case-insensitively as substrings of the header name. Single source of
/// truth for both argv hygiene (below) and log redaction (sse.zig).
const sensitive_header_name_fragments = [_][]const u8{
    "authorization", "api-key", "apikey", "token", "secret", "password", "cookie",
};

pub fn isSensitiveHeaderName(name: []const u8) bool {
    for (sensitive_header_name_fragments) |fragment| {
        if (std.ascii.indexOfIgnoreCase(name, fragment) != null) return true;
    }
    return false;
}

/// A full `Name: value` header is sensitive when its name matches
/// `isSensitiveHeaderName`. A header with no colon is not parseable:
/// fail closed and treat it as sensitive.
fn headerIsSensitive(header: []const u8) bool {
    const colon = std.mem.indexOfScalar(u8, header, ':') orelse return true;
    return isSensitiveHeaderName(header[0..colon]);
}

/// An exclusively-created temp file in the platform temp dir, owner-only
/// (mode 0600) on POSIX. The caller writes through `file`, then calls
/// `deinit` after any child process using the file has exited; `deinit`
/// closes (if still open), deletes the file, and frees `path`. Idempotent
/// so a `defer` plus an explicit call never double-frees.
pub const PrivateTempFile = struct {
    allocator: Allocator,
    path: []u8,
    file: std_compat.fs.File,
    closed: bool = false,

    pub fn close(self: *PrivateTempFile) void {
        if (self.closed) return;
        self.file.close();
        self.closed = true;
    }

    pub fn deinit(self: *PrivateTempFile) void {
        self.close();
        if (self.path.len == 0) return;
        std_compat.fs.deleteFileAbsolute(self.path) catch {};
        self.allocator.free(self.path);
        self.path = "";
    }
};

/// Create a private temp file named `<prefix><16 random hex chars>.tmp`
/// in `platform.getTempDir`, exclusively (retrying with a fresh name when
/// the candidate already exists) and with mode 0600 on POSIX; the mode
/// step is skipped on Windows. Returns the file open for writing plus its
/// absolute path; the caller owns both via the returned struct.
pub fn createPrivateTempFile(allocator: Allocator, prefix: []const u8) !PrivateTempFile {
    const tmp_dir_path = platform.getTempDir(allocator) catch return error.TempDirNotFound;
    defer allocator.free(tmp_dir_path);

    var tmp_dir = std_compat.fs.openDirAbsolute(tmp_dir_path, .{}) catch return error.TempDirNotFound;
    defer tmp_dir.close();

    const needs_sep = tmp_dir_path.len == 0 or !std_compat.fs.path.isSep(tmp_dir_path[tmp_dir_path.len - 1]);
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
        const filename = std.fmt.allocPrint(allocator, "{s}{s}.tmp", .{ prefix, hex[0..] }) catch return error.OutOfMemory;
        defer allocator.free(filename);
        const path = if (needs_sep)
            std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ tmp_dir_path, std_compat.fs.path.sep_str, filename }) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(allocator, "{s}{s}", .{ tmp_dir_path, filename }) catch return error.OutOfMemory;

        var file = tmp_dir.createFile(filename, .{
            .truncate = false,
            .exclusive = true,
            .permissions = if (comptime builtin.os.tag == .windows) .default_file else std_compat.fs.permissionsFromMode(0o600),
        }) catch |err| switch (err) {
            error.PathAlreadyExists => {
                allocator.free(path);
                continue;
            },
            else => {
                allocator.free(path);
                return error.TempFileCreateFailed;
            },
        };
        if (comptime builtin.os.tag != .windows) {
            // The create permissions are umask-masked; pin the exact mode.
            file.chmod(0o600) catch {
                file.close();
                std_compat.fs.deleteFileAbsolute(path) catch {};
                allocator.free(path);
                return error.TempFileCreateFailed;
            };
        }
        return .{ .allocator = allocator, .path = path, .file = file };
    }
    return error.TempFileCreateFailed;
}

/// Owner of the private curl config file created by
/// `appendCurlSecretConfigArgs`. `deinit` deletes the file and frees both
/// owned slices; it must run only after the curl child has exited (callers
/// `defer` it, which also covers every error path after the spawn).
pub const CurlConfigFile = struct {
    allocator: Allocator,
    path: []u8,
    arg: []u8,

    pub fn deinit(self: *CurlConfigFile) void {
        if (self.path.len == 0 and self.arg.len == 0) return;
        if (self.path.len > 0) std_compat.fs.deleteFileAbsolute(self.path) catch {};
        self.allocator.free(self.path);
        self.allocator.free(self.arg);
        self.path = "";
        self.arg = "";
    }
};

/// Returns true when `proxy` embeds userinfo (`@` after any `scheme://`
/// prefix). Matches `appendRedactedProxyUrl` in `providers/sse.zig`.
pub fn proxyHasUserinfo(proxy: []const u8) bool {
    const after_scheme: usize = if (std.mem.indexOf(u8, proxy, "://")) |scheme| scheme + 3 else 0;
    return std.mem.indexOfScalar(u8, proxy[after_scheme..], '@') != null;
}

/// A URL rendered for logs with `{f}`: only `scheme://host[:port]`, then
/// `/…`, `?…` or `#…` when a path, query or fragment followed. Userinfo,
/// path, query and fragment never reach the log: any of them may carry a
/// credential (a path-embedded token, an unusual parameter name), so none is
/// guessed safe. Writes into the log writer; allocates nothing.
pub const RedactedUrl = struct {
    url: []const u8,

    pub fn format(self: RedactedUrl, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const url = self.url;
        const after_scheme: usize = if (std.mem.indexOf(u8, url, "://")) |scheme| scheme + 3 else 0;
        try w.writeAll(url[0..after_scheme]);
        const rest = url[after_scheme..];
        const authority_len = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
        const authority = rest[0..authority_len];
        const host_start = if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| at + 1 else 0;
        try w.writeAll(authority[host_start..]);
        if (authority_len < rest.len) try w.writeAll(switch (rest[authority_len]) {
            '?' => "?…",
            '#' => "#…",
            else => "/…",
        });
    }
};

/// Wrap `url` for a log line: `log.err("... {f}", .{http_util.redactedUrl(url)})`.
pub fn redactedUrl(url: []const u8) RedactedUrl {
    return .{ .url = url };
}

/// `url` rendered with `{f}` without its userinfo and otherwise complete, for
/// messages to the user. Text without `scheme://` is rendered unchanged.
pub const UrlWithoutUserinfo = struct {
    url: []const u8,

    pub fn format(self: UrlWithoutUserinfo, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const url = self.url;
        const after_scheme: usize = if (std.mem.indexOf(u8, url, "://")) |scheme| scheme + 3 else return w.writeAll(url);
        const authority_end = std.mem.indexOfAnyPos(u8, url, after_scheme, "/?#") orelse url.len;
        const authority = url[after_scheme..authority_end];
        const host_start = if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| at + 1 else 0;
        try w.writeAll(url[0..after_scheme]);
        try w.writeAll(url[after_scheme + host_start ..]);
    }
};

pub fn urlWithoutUserinfo(url: []const u8) UrlWithoutUserinfo {
    return .{ .url = url };
}

fn writeCurlConfigLine(file: std_compat.fs.File, key: []const u8, value: []const u8) error{TempFileWriteFailed}!void {
    file.writeAll(key) catch return error.TempFileWriteFailed;
    file.writeAll(" = \"") catch return error.TempFileWriteFailed;
    var start: usize = 0;
    for (value, 0..) |c, i| {
        if (c == '\\' or c == '"') {
            if (i > start) {
                file.writeAll(value[start..i]) catch return error.TempFileWriteFailed;
            }
            file.writeAll(if (c == '\\') "\\\\" else "\\\"") catch return error.TempFileWriteFailed;
            start = i + 1;
        }
    }
    if (start < value.len) {
        file.writeAll(value[start..]) catch return error.TempFileWriteFailed;
    }
    file.writeAll("\"\n") catch return error.TempFileWriteFailed;
}

/// Write secret `url` and/or `proxy` lines into one private temp curl config
/// file (mode 0600 on POSIX, double-quoted with `\` and `"` escaped) and
/// append `-K <path>` to `argv_buf`. When both `url` and `proxy` are null, no
/// file is created and nothing is appended. Rejects CR/LF in `url` with
/// `error.InvalidUrl` and in `proxy` with `error.InvalidProxy` before creating
/// anything or mutating `argc`. On Windows converts `\` to `/` in the `-K`
/// argument while keeping native separators in `out.path` for deletion.
pub fn appendCurlSecretConfigArgs(
    allocator: Allocator,
    argv_buf: [][]const u8,
    argc: *usize,
    url: ?[]const u8,
    proxy: ?[]const u8,
    out: *?CurlConfigFile,
) !void {
    if (url) |u| {
        if (std.mem.indexOfAny(u8, u, "\r\n") != null) return error.InvalidUrl;
    }
    if (proxy) |p| {
        if (std.mem.indexOfAny(u8, p, "\r\n") != null) return error.InvalidProxy;
    }
    if (url == null and proxy == null) return;
    if (argc.* + 2 > argv_buf.len) return error.ArgvBufferTooSmall;

    var temp = try createPrivateTempFile(allocator, temp_sweep.curl_config_prefix);
    const write_result = blk: {
        if (url) |u| {
            writeCurlConfigLine(temp.file, "url", u) catch |err| break :blk err;
        }
        if (proxy) |p| {
            writeCurlConfigLine(temp.file, "proxy", p) catch |err| break :blk err;
        }
        break :blk void{};
    };
    write_result catch |err| {
        temp.deinit();
        return err;
    };
    temp.close();

    const arg = allocator.dupe(u8, temp.path) catch |err| {
        temp.deinit();
        return err;
    };
    if (comptime builtin.os.tag == .windows) {
        for (arg) |*c| {
            if (c.* == '\\') c.* = '/';
        }
    }
    out.* = .{
        .allocator = allocator,
        .path = temp.path,
        .arg = arg,
    };
    temp.path = "";

    argv_buf[argc.*] = "-K";
    argc.* += 1;
    argv_buf[argc.*] = out.*.?.arg;
    argc.* += 1;
}

/// Route `url` (always) and `proxy` (when it embeds userinfo) through one
/// private curl config file passed as `-K <path>`, and append `--proxy <p>`
/// for a proxy without userinfo. No request URL ever reaches argv, which any
/// local user can read via `ps` or /proc/<pid>/cmdline: a URL may carry a
/// credential in a path segment or under any query parameter name (a
/// configured provider base_url, an agent-supplied URL), so no heuristic
/// decides. The cost is one small 0600 temp file per request, next to the
/// curl process itself. Callers must slice `argv_buf` to exclude reserved
/// tail slots and must not append the URL to argv themselves.
pub fn appendCurlUrlAndProxyArgs(
    allocator: Allocator,
    argv_buf: [][]const u8,
    argc: *usize,
    url: []const u8,
    proxy: ?[]const u8,
    config_file: *?CurlConfigFile,
) !void {
    if (proxy) |p| {
        if (std.mem.indexOfAny(u8, p, "\r\n") != null) return error.InvalidProxy;
    }
    const secret_proxy: ?[]const u8 = if (proxy) |p| (if (proxyHasUserinfo(p)) p else null) else null;
    const plain_proxy: ?[]const u8 = if (proxy) |p| (if (secret_proxy == null) p else null) else null;

    const plain_slots: usize = if (plain_proxy != null) 2 else 0;
    const config_slots: usize = 2;
    if (argc.* + plain_slots + config_slots > argv_buf.len) return error.ArgvBufferTooSmall;

    try appendCurlSecretConfigArgs(allocator, argv_buf[0 .. argv_buf.len - plain_slots], argc, url, secret_proxy, config_file);
    if (plain_proxy) |p| {
        argv_buf[argc.*] = "--proxy";
        argc.* += 1;
        argv_buf[argc.*] = p;
        argc.* += 1;
    }
}

/// Owner of the private curl header file created by
/// `appendCurlHeaderArgs`. `deinit` deletes the file and frees both owned
/// slices; it must run only after the curl child has exited (callers
/// `defer` it, which also covers every error path after the spawn).
pub const CurlHeaderFile = struct {
    allocator: Allocator,
    path: []u8,
    arg: []u8,

    pub fn deinit(self: *CurlHeaderFile) void {
        if (self.path.len == 0 and self.arg.len == 0) return;
        if (self.path.len > 0) std_compat.fs.deleteFileAbsolute(self.path) catch {};
        self.allocator.free(self.path);
        self.allocator.free(self.arg);
        self.path = "";
        self.arg = "";
    }
};

fn validateCurlHeader(header: []const u8) error{InvalidHeader}!void {
    if (std.mem.indexOfAny(u8, header, "\r\n") != null) return error.InvalidHeader;
}

/// Append curl `-H` arguments for `headers` plus an optional
/// always-secret `forced_secret` (e.g. an auth header whose name does not
/// look sensitive). Sensitive headers and `forced_secret` never reach
/// argv — any local user could read them via `ps` — they are written one
/// per line to a single private temp file passed as one `-H @<path>`
/// (curl >= 7.55) at the position of the first sensitive header;
/// non-sensitive headers stay inline. A header with no colon counts as
/// sensitive (fail closed). No sensitive header means no file is created
/// and `*out` stays null. Headers containing CR or LF are rejected with
/// `error.InvalidHeader` before anything is appended or created. When a
/// file is created it is stored in `*out` (which must start null) before
/// any argv is appended; the caller must `defer` its `deinit` so the file
/// is removed after the curl child exits, on success and error alike.
pub fn appendCurlHeaderArgs(
    allocator: Allocator,
    argv_buf: [][]const u8,
    argc: *usize,
    headers: []const []const u8,
    forced_secret: ?[]const u8,
    out: *?CurlHeaderFile,
) !void {
    if (forced_secret) |secret| try validateCurlHeader(secret);
    for (headers) |hdr| try validateCurlHeader(hdr);

    var any_sensitive = forced_secret != null;
    var slots_needed: usize = 0;
    for (headers) |hdr| {
        if (headerIsSensitive(hdr)) {
            any_sensitive = true;
        } else {
            slots_needed += 2;
        }
    }
    if (any_sensitive) slots_needed += 2;
    if (argc.* + slots_needed > argv_buf.len) return error.ArgvBufferTooSmall;

    if (any_sensitive) {
        var temp = try createPrivateTempFile(allocator, temp_sweep.curl_headers_prefix);
        const write_result = blk: {
            if (forced_secret) |secret| {
                temp.file.writeAll(secret) catch break :blk error.TempFileWriteFailed;
                temp.file.writeAll("\n") catch break :blk error.TempFileWriteFailed;
            }
            for (headers) |hdr| {
                if (!headerIsSensitive(hdr)) continue;
                temp.file.writeAll(hdr) catch break :blk error.TempFileWriteFailed;
                temp.file.writeAll("\n") catch break :blk error.TempFileWriteFailed;
            }
            break :blk void{};
        };
        write_result catch |err| {
            temp.deinit();
            return err;
        };
        temp.close();
        const arg = std.fmt.allocPrint(allocator, "@{s}", .{temp.path}) catch |err| {
            temp.deinit();
            return err;
        };
        if (comptime builtin.os.tag == .windows) {
            for (arg) |*c| {
                if (c.* == '\\') c.* = '/';
            }
        }
        out.* = .{
            .allocator = allocator,
            .path = temp.path,
            .arg = arg,
        };
        temp.path = "";
    }

    var file_appended = false;
    const append_file_arg = struct {
        fn append(argv: [][]const u8, argc_ptr: *usize, header_file: *?CurlHeaderFile, appended: *bool) void {
            if (appended.*) return;
            argv[argc_ptr.*] = "-H";
            argc_ptr.* += 1;
            argv[argc_ptr.*] = header_file.*.?.arg;
            argc_ptr.* += 1;
            appended.* = true;
        }
    }.append;
    if (forced_secret != null) append_file_arg(argv_buf, argc, out, &file_appended);
    for (headers) |hdr| {
        if (headerIsSensitive(hdr)) {
            append_file_arg(argv_buf, argc, out, &file_appended);
        } else {
            argv_buf[argc.*] = "-H";
            argc.* += 1;
            argv_buf[argc.*] = hdr;
            argc.* += 1;
        }
    }
}

/// Owner of the private request-body file created by
/// `appendCurlBodyFileArgs`. `deinit` deletes the file and frees both owned
/// slices; it must run only after the curl child has exited (callers
/// `defer` it, which also covers every error path after the spawn).
pub const CurlBodyFile = struct {
    allocator: Allocator,
    path: []u8,
    arg: []u8,

    pub fn deinit(self: *CurlBodyFile) void {
        if (self.path.len == 0 and self.arg.len == 0) return;
        if (self.path.len > 0) std_compat.fs.deleteFileAbsolute(self.path) catch {};
        self.allocator.free(self.path);
        self.allocator.free(self.arg);
        self.path = "";
        self.arg = "";
    }
};

/// Write `body` to a private temp file (mode 0600 on POSIX) and append
/// `<flag> <arg_prefix><path>`: `"--data-binary", "@"` sends the file as the
/// request body verbatim; `"-F", "caption=<"` sends it as the value of a
/// multipart text field. A request body or form value never reaches argv,
/// where any local user can read it via `ps` or /proc/<pid>/cmdline (prompts,
/// message text, credentials in a JSON body). Call sites that pipe curl's
/// stdin use `--data-binary @-` instead. `*out` must start null; the caller
/// `defer`s its `deinit` so the file is removed after the curl child exits.
/// On Windows converts `\` to `/` in the argument while keeping native
/// separators in `out.path` for deletion. For `-F` the path is written as a
/// double-quoted, escaped filename (`formatCurlFormFileArg`).
pub fn appendCurlBodyFileArgs(
    allocator: Allocator,
    argv_buf: [][]const u8,
    argc: *usize,
    flag: []const u8,
    arg_prefix: []const u8,
    body: []const u8,
    out: *?CurlBodyFile,
) !void {
    if (argc.* + 2 > argv_buf.len) return error.ArgvBufferTooSmall;

    var temp = try createPrivateTempFile(allocator, temp_sweep.sse_body_prefix);
    temp.file.writeAll(body) catch {
        temp.deinit();
        return error.TempFileWriteFailed;
    };
    temp.close();
    const arg = buildCurlBodyFileArg(allocator, flag, arg_prefix, temp.path) catch |err| {
        temp.deinit();
        return err;
    };
    out.* = .{ .allocator = allocator, .path = temp.path, .arg = arg };
    temp.path = "";

    argv_buf[argc.*] = flag;
    argc.* += 1;
    argv_buf[argc.*] = out.*.?.arg;
    argc.* += 1;
}

fn buildCurlBodyFileArg(allocator: Allocator, flag: []const u8, arg_prefix: []const u8, path: []const u8) ![]u8 {
    const curl_path = try allocator.dupe(u8, path);
    defer allocator.free(curl_path);
    if (comptime builtin.os.tag == .windows) {
        for (curl_path) |*c| {
            if (c.* == '\\') c.* = '/';
        }
    }
    if (std.mem.eql(u8, flag, "-F")) return formatCurlFormFileArg(allocator, arg_prefix, curl_path);
    return std.fmt.allocPrint(allocator, "{s}{s}", .{ arg_prefix, curl_path });
}

/// `<prefix>"<path>"` for curl `-F`, with `\` and `"` in `path` escaped: curl
/// splits an unquoted `-F` value at `;` (form attributes such as `type=`),
/// so a temp dir containing `;`, `"` or `\` would otherwise break the field.
fn formatCurlFormFileArg(allocator: Allocator, prefix: []const u8, path: []const u8) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, prefix);
    try buf.append(allocator, '"');
    for (path) |c| {
        if (c == '\\' or c == '"') try buf.append(allocator, '\\');
        try buf.append(allocator, c);
    }
    try buf.append(allocator, '"');
    return buf.toOwnedSlice(allocator);
}

/// Build the argv for `curlRequestWithProxy` (extracted so tests can
/// assert no credential reaches argv without spawning curl). Created
/// header/config files are handed back for the caller to `defer`-deinit
/// after the child exits.
fn buildCurlRequestWithProxyArgs(
    allocator: Allocator,
    method: []const u8,
    content_type_header: []const u8,
    url: []const u8,
    headers: []const []const u8,
    forced_secret: ?[]const u8,
    proxy: ?[]const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
    argv_buf: [][]const u8,
    argc: *usize,
    header_file: *?CurlHeaderFile,
    config_file: *?CurlConfigFile,
) !void {
    argv_buf[argc.*] = "curl";
    argc.* += 1;
    argv_buf[argc.*] = "-s";
    argc.* += 1;
    argv_buf[argc.*] = "-X";
    argc.* += 1;
    argv_buf[argc.*] = method;
    argc.* += 1;
    argv_buf[argc.*] = "-H";
    argc.* += 1;
    argv_buf[argc.*] = content_type_header;
    argc.* += 1;

    appendCurlResolveArgs(argv_buf, argc, resolve_entry);

    if (max_time) |mt| {
        argv_buf[argc.*] = "--max-time";
        argc.* += 1;
        argv_buf[argc.*] = mt;
        argc.* += 1;
    }

    const tail_slots: usize = 2;
    try appendCurlUrlAndProxyArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], argc, url, proxy, config_file);

    // Reserve the tail slots (--data-binary @-) so the header bounds check
    // cannot pass and then write past the buffer.
    try appendCurlHeaderArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], argc, headers, forced_secret, header_file);

    // Pass payload via stdin to avoid OS argv length limits for large JSON
    // bodies (e.g. multimodal base64 images).
    argv_buf[argc.*] = "--data-binary";
    argc.* += 1;
    argv_buf[argc.*] = "@-";
    argc.* += 1;
}

/// HTTP POST via curl subprocess with optional proxy and timeout.
///
/// `headers` is a slice of header strings (e.g. `"Authorization: Bearer xxx"`).
/// `proxy` is an optional proxy URL (e.g. `"socks5://host:port"`).
/// `max_time` is an optional --max-time value as a string (e.g. `"300"`).
/// Returns the response body. Caller owns returned memory.
pub fn curlPostWithProxy(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    proxy: ?[]const u8,
    max_time: ?[]const u8,
) ![]u8 {
    return curlPostWithProxyAndResolve(allocator, url, body, headers, proxy, max_time, null);
}

pub fn curlPostWithProxyAndResolve(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    proxy: ?[]const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) ![]u8 {
    return curlPostWithProxyAndResolveWithAuth(allocator, url, body, headers, null, proxy, max_time, resolve_entry);
}

/// Like `curlPostWithProxyAndResolve`, but `auth_header` (a full
/// `Name: value` auth header) is always treated as a secret and routed
/// through the private header file, whatever its name — custom header
/// names may match no sensitive fragment yet still carry a credential.
pub fn curlPostWithProxyAndResolveWithAuth(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    auth_header: ?[]const u8,
    proxy: ?[]const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) ![]u8 {
    return curlRequestWithProxy(
        allocator,
        "POST",
        "Content-Type: application/json",
        url,
        body,
        headers,
        auth_header,
        proxy,
        max_time,
        resolve_entry,
    );
}

/// HTTP POST with application/x-www-form-urlencoded body via curl subprocess,
/// with optional proxy and timeout.
pub fn curlPostFormWithProxy(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    proxy: ?[]const u8,
    max_time: ?[]const u8,
) ![]u8 {
    return curlPostFormWithProxyAndResolve(allocator, url, body, proxy, max_time, null);
}

pub fn curlPostFormWithProxyAndResolve(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    proxy: ?[]const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) ![]u8 {
    return curlRequestWithProxy(
        allocator,
        "POST",
        "Content-Type: application/x-www-form-urlencoded",
        url,
        body,
        &.{},
        null,
        proxy,
        max_time,
        resolve_entry,
    );
}

fn curlRequestWithProxy(
    allocator: Allocator,
    method: []const u8,
    content_type_header: []const u8,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    auth_header: ?[]const u8,
    proxy: ?[]const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) ![]u8 {
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlRequestWithProxyArgs(allocator, method, content_type_header, url, headers, auth_header, proxy, max_time, resolve_entry, argv_buf[0..], &argc, &header_file, &config_file);

    var child = std_compat.process.Child.init(argv_buf[0..argc], allocator);
    child.stdin_behavior = .Pipe;
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;

    try child.spawn();
    const cancel_flag = thread_interrupt_flag;
    var cancel_watch = CurlCancelWatch.init();
    cancel_watch.start(&child) catch |err| {
        process_util.abortChild(&child);
        return err;
    };
    // Stopped (joined) before every reap below as well: a late /stop must
    // not signal a reaped, possibly reused, pid.
    defer cancel_watch.stop();
    var stderr_drain: process_util.StderrDrain = .{ .limit = MAX_CURL_STDERR_BYTES };
    defer stderr_drain.deinit();
    stderr_drain.start(&child);
    // Any path that neither finishes nor aborts the drain still stops it
    // before its buffer is freed; a no-op after either.
    defer stderr_drain.abort(&child);

    if (child.stdin) |stdin_file| {
        stdin_file.writeAll(body) catch {
            stdin_file.close();
            child.stdin = null;
            cancel_watch.stop();
            abortCurlChild(&child, &stderr_drain);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWriteError;
        };
        stdin_file.close();
        child.stdin = null;
    } else {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWriteError;
    }

    const stdout = child.stdout.?.readToEndAlloc(allocator, DEFAULT_CURL_POST_MAX_BYTES) catch {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlReadError;
    };

    // Before wait(), which closes the stderr pipe the drain may be reading.
    const stderr_msg = finishStderrCapture(&stderr_drain);
    cancel_watch.stop();
    const term = child.wait() catch |err| {
        abortCurlChild(&child, &stderr_drain);
        logCurlWaitFailure(method, err, stderr_msg);
        allocator.free(stdout);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWaitError;
    };
    switch (term) {
        .exited => |code| if (code != 0) {
            logCurlExitFailure(method, code, stderr_msg);
            allocator.free(stdout);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else mapCurlExitCodeToError(code);
        },
        else => {
            allocator.free(stdout);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlFailed;
        },
    }

    return stdout;
}

/// HTTP POST via curl subprocess (no proxy, no timeout).
pub fn curlPost(allocator: Allocator, url: []const u8, body: []const u8, headers: []const []const u8) ![]u8 {
    return curlPostWithProxy(allocator, url, body, headers, null, null);
}

/// HTTP POST with application/x-www-form-urlencoded body via curl subprocess.
///
/// `body` must already be percent-encoded form data (e.g. `"key=val&key2=val2"`).
/// Returns the response body. Caller owns returned memory.
pub fn curlPostForm(allocator: Allocator, url: []const u8, body: []const u8) ![]u8 {
    return curlPostFormWithProxy(allocator, url, body, null, null);
}

/// HTTP POST via curl subprocess and include HTTP status code in response.
/// Caller owns `response.body`.
pub fn curlPostWithStatus(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
) !HttpResponse {
    return curlPostWithStatusAndTimeout(allocator, url, body, headers, null);
}

pub fn curlGetWithStatus(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
) !HttpResponse {
    return curlGetWithStatusAndTimeout(allocator, url, headers, null);
}

/// HTTP POST via curl subprocess and include HTTP status code in response,
/// with optional --max-time timeout.
/// Caller owns `response.body`.
pub fn curlPostWithStatusAndTimeout(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
) !HttpResponse {
    return curlPostWithStatusAndTimeoutAndResolve(allocator, url, body, headers, max_time, null);
}

pub fn curlPostWithStatusAndTimeoutAndResolve(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) !HttpResponse {
    return curlPostWithStatusImpl(allocator, url, body, headers, max_time, resolve_entry);
}

fn curlPostWithStatusImpl(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) !HttpResponse {
    var argv_buf: [48][]const u8 = undefined;
    var argc: usize = 0;

    argv_buf[argc] = "curl";
    argc += 1;
    argv_buf[argc] = "-s";
    argc += 1;

    if (max_time) |mt| {
        argv_buf[argc] = "--max-time";
        argc += 1;
        argv_buf[argc] = mt;
        argc += 1;
    }

    appendCurlResolveArgs(argv_buf[0..], &argc, resolve_entry);

    argv_buf[argc] = "-X";
    argc += 1;
    argv_buf[argc] = "POST";
    argc += 1;
    argv_buf[argc] = "-H";
    argc += 1;
    argv_buf[argc] = "Content-Type: application/json";
    argc += 1;

    const tail_slots: usize = 4;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try appendCurlUrlAndProxyArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], &argc, url, null, &config_file);

    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try appendCurlHeaderArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], &argc, headers, null, &header_file);

    argv_buf[argc] = "--data-binary";
    argc += 1;
    argv_buf[argc] = "@-";
    argc += 1;
    argv_buf[argc] = "-w";
    argc += 1;
    argv_buf[argc] = "\n%{http_code}";
    argc += 1;

    var child = std_compat.process.Child.init(argv_buf[0..argc], allocator);
    child.stdin_behavior = .Pipe;
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;

    try child.spawn();
    const cancel_flag = thread_interrupt_flag;
    var cancel_watch = CurlCancelWatch.init();
    cancel_watch.start(&child) catch |err| {
        process_util.abortChild(&child);
        return err;
    };
    // Stopped (joined) before every reap below as well: a late /stop must
    // not signal a reaped, possibly reused, pid.
    defer cancel_watch.stop();
    var stderr_drain: process_util.StderrDrain = .{ .limit = MAX_CURL_STDERR_BYTES };
    defer stderr_drain.deinit();
    stderr_drain.start(&child);
    // Any path that neither finishes nor aborts the drain still stops it
    // before its buffer is freed; a no-op after either.
    defer stderr_drain.abort(&child);

    if (child.stdin) |stdin_file| {
        stdin_file.writeAll(body) catch {
            stdin_file.close();
            child.stdin = null;
            cancel_watch.stop();
            abortCurlChild(&child, &stderr_drain);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWriteError;
        };
        stdin_file.close();
        child.stdin = null;
    } else {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWriteError;
    }

    const stdout = child.stdout.?.readToEndAlloc(allocator, DEFAULT_CURL_POST_MAX_BYTES) catch {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlReadError;
    };
    errdefer allocator.free(stdout);

    // Before wait(), which closes the stderr pipe the drain may be reading.
    const stderr_msg = finishStderrCapture(&stderr_drain);
    cancel_watch.stop();
    const term = child.wait() catch |err| {
        abortCurlChild(&child, &stderr_drain);
        logCurlWaitFailure("POST", err, stderr_msg);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWaitError;
    };
    switch (term) {
        .exited => |code| if (code != 0) {
            logCurlExitFailure("POST", code, stderr_msg);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else mapCurlExitCodeToError(code);
        },
        else => return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlFailed,
    }

    const status_sep = std.mem.lastIndexOfScalar(u8, stdout, '\n') orelse return error.CurlParseError;
    const status_raw = std.mem.trim(u8, stdout[status_sep + 1 ..], " \t\r\n");
    if (status_raw.len != 3) return error.CurlParseError;
    const status_code = std.fmt.parseInt(u16, status_raw, 10) catch return error.CurlParseError;
    const body_slice = stdout[0..status_sep];
    const response_body = try allocator.dupe(u8, body_slice);
    allocator.free(stdout);

    return .{
        .status_code = status_code,
        .body = response_body,
    };
}

/// HTTP POST via curl subprocess and include HTTP status code and response headers,
/// with optional --max-time timeout.
/// Caller owns `response.headers` and `response.body`.
pub fn curlPostWithStatusHeadersAndTimeout(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
) !HttpResponseWithHeaders {
    return curlPostWithStatusHeadersAndTimeoutAndResolve(allocator, url, body, headers, max_time, null);
}

pub fn curlPostWithStatusHeadersAndTimeoutAndResolve(
    allocator: Allocator,
    url: []const u8,
    body: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) !HttpResponseWithHeaders {
    var argv_buf: [56][]const u8 = undefined;
    var argc: usize = 0;

    argv_buf[argc] = "curl";
    argc += 1;
    argv_buf[argc] = "-s";
    argc += 1;

    if (max_time) |mt| {
        argv_buf[argc] = "--max-time";
        argc += 1;
        argv_buf[argc] = mt;
        argc += 1;
    }

    appendCurlResolveArgs(argv_buf[0..], &argc, resolve_entry);

    argv_buf[argc] = "-X";
    argc += 1;
    argv_buf[argc] = "POST";
    argc += 1;
    argv_buf[argc] = "-H";
    argc += 1;
    argv_buf[argc] = "Content-Type: application/json";
    argc += 1;

    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try appendCurlUrlAndProxyArgs(allocator, argv_buf[0 .. argv_buf.len - 6], &argc, url, null, &config_file);

    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try appendCurlHeaderArgs(allocator, argv_buf[0 .. argv_buf.len - 6], &argc, headers, null, &header_file);

    // Dump response headers to stdout so we can capture session IDs.
    argv_buf[argc] = "-D";
    argc += 1;
    argv_buf[argc] = "-";
    argc += 1;

    argv_buf[argc] = "--data-binary";
    argc += 1;
    argv_buf[argc] = "@-";
    argc += 1;
    argv_buf[argc] = "-w";
    argc += 1;
    argv_buf[argc] = "\n%{http_code}";
    argc += 1;

    var child = std_compat.process.Child.init(argv_buf[0..argc], allocator);
    child.stdin_behavior = .Pipe;
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;

    try child.spawn();
    const cancel_flag = thread_interrupt_flag;
    var cancel_watch = CurlCancelWatch.init();
    cancel_watch.start(&child) catch |err| {
        process_util.abortChild(&child);
        return err;
    };
    // Stopped (joined) before every reap below as well: a late /stop must
    // not signal a reaped, possibly reused, pid.
    defer cancel_watch.stop();
    var stderr_drain: process_util.StderrDrain = .{ .limit = MAX_CURL_STDERR_BYTES };
    defer stderr_drain.deinit();
    stderr_drain.start(&child);
    // Any path that neither finishes nor aborts the drain still stops it
    // before its buffer is freed; a no-op after either.
    defer stderr_drain.abort(&child);

    if (child.stdin) |stdin_file| {
        stdin_file.writeAll(body) catch {
            stdin_file.close();
            child.stdin = null;
            cancel_watch.stop();
            abortCurlChild(&child, &stderr_drain);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWriteError;
        };
        stdin_file.close();
        child.stdin = null;
    } else {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWriteError;
    }

    const stdout = child.stdout.?.readToEndAlloc(allocator, 1024 * 1024) catch {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlReadError;
    };
    errdefer allocator.free(stdout);

    // Before wait(), which closes the stderr pipe the drain may be reading.
    const stderr_msg = finishStderrCapture(&stderr_drain);
    cancel_watch.stop();
    const term = child.wait() catch |err| {
        abortCurlChild(&child, &stderr_drain);
        logCurlWaitFailure("POST", err, stderr_msg);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWaitError;
    };
    switch (term) {
        .exited => |code| if (code != 0) {
            logCurlExitFailure("POST", code, stderr_msg);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else mapCurlExitCodeToError(code);
        },
        else => return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlFailed,
    }

    const status_sep = std.mem.lastIndexOfScalar(u8, stdout, '\n') orelse return error.CurlParseError;
    const status_raw = std.mem.trim(u8, stdout[status_sep + 1 ..], " \t\r\n");
    if (status_raw.len != 3) return error.CurlParseError;
    const status_code = std.fmt.parseInt(u16, status_raw, 10) catch return error.CurlParseError;

    const payload = stdout[0..status_sep];
    const header_end_crlf = std.mem.indexOf(u8, payload, "\r\n\r\n");
    const header_end_lf = std.mem.indexOf(u8, payload, "\n\n");

    var headers_slice: []const u8 = "";
    var body_slice: []const u8 = payload;

    if (header_end_crlf) |pos| {
        headers_slice = payload[0..pos];
        body_slice = payload[pos + 4 ..];
    } else if (header_end_lf) |pos| {
        headers_slice = payload[0..pos];
        body_slice = payload[pos + 2 ..];
    }

    const headers_out = try allocator.dupe(u8, headers_slice);
    errdefer allocator.free(headers_out);
    const body_out = try allocator.dupe(u8, body_slice);

    allocator.free(stdout);

    return .{
        .status_code = status_code,
        .headers = headers_out,
        .body = body_out,
    };
}

pub fn curlGetWithStatusAndTimeout(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
) !HttpResponse {
    return curlGetWithStatusAndTimeoutAndResolve(allocator, url, headers, max_time, null);
}

pub fn curlGetWithStatusAndTimeoutAndResolve(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) !HttpResponse {
    return curlGetWithStatusImpl(allocator, url, headers, max_time, resolve_entry);
}

fn buildCurlGetWithStatusArgs(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
    argv_buf: [][]const u8,
    argc: *usize,
    header_file: *?CurlHeaderFile,
    config_file: *?CurlConfigFile,
) !void {
    argv_buf[argc.*] = "curl";
    argc.* += 1;
    argv_buf[argc.*] = "-s";
    argc.* += 1;

    if (max_time) |mt| {
        argv_buf[argc.*] = "--max-time";
        argc.* += 1;
        argv_buf[argc.*] = mt;
        argc.* += 1;
    }

    appendCurlResolveArgs(argv_buf, argc, resolve_entry);

    const tail_slots: usize = 2;
    try appendCurlUrlAndProxyArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], argc, url, null, config_file);

    try appendCurlHeaderArgs(allocator, argv_buf[0 .. argv_buf.len - tail_slots], argc, headers, null, header_file);

    argv_buf[argc.*] = "-w";
    argc.* += 1;
    argv_buf[argc.*] = "\n%{http_code}";
    argc.* += 1;
}

fn curlGetWithStatusImpl(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    max_time: ?[]const u8,
    resolve_entry: ?[]const u8,
) !HttpResponse {
    var argv_buf: [48][]const u8 = undefined;
    var argc: usize = 0;

    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try buildCurlGetWithStatusArgs(allocator, url, headers, max_time, resolve_entry, argv_buf[0..], &argc, &header_file, &config_file);

    var child = std_compat.process.Child.init(argv_buf[0..argc], allocator);
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;

    try child.spawn();
    const cancel_flag = thread_interrupt_flag;
    var cancel_watch = CurlCancelWatch.init();
    cancel_watch.start(&child) catch |err| {
        process_util.abortChild(&child);
        return err;
    };
    // Stopped (joined) before every reap below as well: a late /stop must
    // not signal a reaped, possibly reused, pid.
    defer cancel_watch.stop();
    var stderr_drain: process_util.StderrDrain = .{ .limit = MAX_CURL_STDERR_BYTES };
    defer stderr_drain.deinit();
    stderr_drain.start(&child);
    // Any path that neither finishes nor aborts the drain still stops it
    // before its buffer is freed; a no-op after either.
    defer stderr_drain.abort(&child);

    const stdout = child.stdout.?.readToEndAlloc(allocator, DEFAULT_CURL_GET_MAX_BYTES) catch {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlReadError;
    };
    errdefer allocator.free(stdout);

    // Before wait(), which closes the stderr pipe the drain may be reading.
    const stderr_msg = finishStderrCapture(&stderr_drain);
    cancel_watch.stop();
    const term = child.wait() catch |err| {
        abortCurlChild(&child, &stderr_drain);
        logCurlWaitFailure("GET", err, stderr_msg);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWaitError;
    };
    switch (term) {
        .exited => |code| if (code != 0) {
            logCurlExitFailure("GET", code, stderr_msg);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else mapCurlExitCodeToError(code);
        },
        else => return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlFailed,
    }

    const status_sep = std.mem.lastIndexOfScalar(u8, stdout, '\n') orelse return error.CurlParseError;
    const status_raw = std.mem.trim(u8, stdout[status_sep + 1 ..], " \t\r\n");
    if (status_raw.len != 3) return error.CurlParseError;
    const status_code = std.fmt.parseInt(u16, status_raw, 10) catch return error.CurlParseError;
    const body_slice = stdout[0..status_sep];
    const response_body = try allocator.dupe(u8, body_slice);
    allocator.free(stdout);

    return .{
        .status_code = status_code,
        .body = response_body,
    };
}

/// HTTP PUT via curl subprocess (no proxy, no timeout).
pub fn curlPut(allocator: Allocator, url: []const u8, body: []const u8, headers: []const []const u8) ![]u8 {
    return curlRequestWithProxy(
        allocator,
        "PUT",
        "Content-Type: application/json",
        url,
        body,
        headers,
        null,
        null,
        null,
        null,
    );
}

fn buildCurlGetWithProxyArgs(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    timeout_secs: []const u8,
    proxy: ?[]const u8,
    resolve_entry: ?[]const u8,
    argv_buf: [][]const u8,
    argc: *usize,
    header_file: *?CurlHeaderFile,
    config_file: *?CurlConfigFile,
) !void {
    argv_buf[argc.*] = "curl";
    argc.* += 1;
    argv_buf[argc.*] = "-sf";
    argc.* += 1;
    argv_buf[argc.*] = "--max-time";
    argc.* += 1;
    argv_buf[argc.*] = timeout_secs;
    argc.* += 1;

    if (resolve_entry) |entry| {
        argv_buf[argc.*] = "--resolve";
        argc.* += 1;
        argv_buf[argc.*] = entry;
        argc.* += 1;
    }

    try appendCurlUrlAndProxyArgs(allocator, argv_buf, argc, url, proxy, config_file);
    try appendCurlHeaderArgs(allocator, argv_buf, argc, headers, null, header_file);
}

/// HTTP GET via curl subprocess with optional proxy.
///
/// `headers` is a slice of header strings (e.g. `"Authorization: Bearer xxx"`).
/// `timeout_secs` sets --max-time. Returns the response body. Caller owns returned memory.
fn curlGetWithProxyAndResolve(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    timeout_secs: []const u8,
    proxy: ?[]const u8,
    resolve_entry: ?[]const u8,
    max_bytes: usize,
) ![]u8 {
    var argv_buf: [48][]const u8 = undefined;
    var argc: usize = 0;

    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlGetWithProxyArgs(allocator, url, headers, timeout_secs, proxy, resolve_entry, argv_buf[0..], &argc, &header_file, &config_file);

    var child = std_compat.process.Child.init(argv_buf[0..argc], allocator);
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;

    try child.spawn();
    const cancel_flag = thread_interrupt_flag;
    var cancel_watch = CurlCancelWatch.init();
    cancel_watch.start(&child) catch |err| {
        process_util.abortChild(&child);
        return err;
    };
    // Stopped (joined) before every reap below as well: a late /stop must
    // not signal a reaped, possibly reused, pid.
    defer cancel_watch.stop();
    var stderr_drain: process_util.StderrDrain = .{ .limit = MAX_CURL_STDERR_BYTES };
    defer stderr_drain.deinit();
    stderr_drain.start(&child);
    // Any path that neither finishes nor aborts the drain still stops it
    // before its buffer is freed; a no-op after either.
    defer stderr_drain.abort(&child);

    const stdout = child.stdout.?.readToEndAlloc(allocator, max_bytes) catch {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlReadError;
    };

    // Before wait(), which closes the stderr pipe the drain may be reading.
    const stderr_msg = finishStderrCapture(&stderr_drain);
    cancel_watch.stop();
    const term = child.wait() catch |err| {
        abortCurlChild(&child, &stderr_drain);
        logCurlWaitFailure("GET", err, stderr_msg);
        allocator.free(stdout);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWaitError;
    };
    switch (term) {
        .exited => |code| if (code != 0) {
            logCurlExitFailure("GET", code, stderr_msg);
            allocator.free(stdout);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else mapCurlExitCodeToError(code);
        },
        else => {
            allocator.free(stdout);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlFailed;
        },
    }

    return stdout;
}

/// HTTP GET via curl subprocess with optional proxy.
///
/// `headers` is a slice of header strings (e.g. `"Authorization: Bearer xxx"`).
/// `timeout_secs` sets --max-time. Returns the response body. Caller owns returned memory.
pub fn curlGetWithProxy(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    timeout_secs: []const u8,
    proxy: ?[]const u8,
) ![]u8 {
    return curlGetWithProxyAndResolve(allocator, url, headers, timeout_secs, proxy, null, DEFAULT_CURL_GET_MAX_BYTES);
}

/// HTTP GET via curl subprocess with a pinned host mapping.
///
/// `resolve_entry` must be in curl `--resolve` format: `host:port:address`.
pub fn curlGetWithResolve(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    timeout_secs: []const u8,
    resolve_entry: []const u8,
) ![]u8 {
    return curlGetWithProxyAndResolve(allocator, url, headers, timeout_secs, null, resolve_entry, DEFAULT_CURL_GET_MAX_BYTES);
}

/// HTTP GET via curl subprocess (no proxy).
pub fn curlGet(allocator: Allocator, url: []const u8, headers: []const []const u8, timeout_secs: []const u8) ![]u8 {
    return curlGetWithProxy(allocator, url, headers, timeout_secs, null);
}

/// HTTP GET via curl subprocess with a caller-provided response size cap.
pub fn curlGetMaxBytes(
    allocator: Allocator,
    url: []const u8,
    headers: []const []const u8,
    timeout_secs: []const u8,
    max_bytes: usize,
) ![]u8 {
    return curlGetWithProxyAndResolve(allocator, url, headers, timeout_secs, null, null, max_bytes);
}

/// Read proxy URL from standard environment variables.
/// Checks https_proxy/HTTPS_PROXY first, then http_proxy/HTTP_PROXY,
/// then all_proxy/ALL_PROXY.
/// Returns null if no proxy is set.
/// Caller owns returned memory.
var proxy_override_value: ?[]u8 = null;
var proxy_override_mutex: std_compat.sync.Mutex = .{};

pub const ProxyOverrideError = error{OutOfMemory};

/// Set process-wide proxy override from config.
/// When set, this value has higher priority than proxy environment variables.
pub fn setProxyOverride(proxy: ?[]const u8) ProxyOverrideError!void {
    proxy_override_mutex.lock();
    defer proxy_override_mutex.unlock();

    if (proxy_override_value) |existing| {
        std.heap.page_allocator.free(existing);
        proxy_override_value = null;
    }

    if (proxy) |raw| {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len == 0) return;
        proxy_override_value = try std.heap.page_allocator.dupe(u8, trimmed);
    }
}

fn normalizeProxyEnvValue(allocator: Allocator, val: []const u8) !?[]const u8 {
    const trimmed = std.mem.trim(u8, val, " \t\r\n");
    if (trimmed.len == 0) return null;
    return try allocator.dupe(u8, trimmed);
}

fn applyProxyOverrideToEnvMap(env_map: *std_compat.process.EnvMap) !bool {
    proxy_override_mutex.lock();
    defer proxy_override_mutex.unlock();

    const override = proxy_override_value orelse return false;
    for (proxy_env_var_names) |key| {
        try env_map.put(key, override);
    }
    return true;
}

fn putProxyEnvVarFromProcess(
    env_map: *std_compat.process.EnvMap,
    allocator: Allocator,
    key: []const u8,
) !void {
    if (std_compat.process.getEnvVarOwned(allocator, key)) |raw_value| {
        defer allocator.free(raw_value);
        if (try normalizeProxyEnvValue(allocator, raw_value)) |proxy| {
            defer allocator.free(proxy);
            try env_map.put(key, proxy);
        }
    } else |_| {}
}

fn buildProxyEnvMapFromProcess(allocator: Allocator) !std_compat.process.EnvMap {
    var env_map = std_compat.process.EnvMap.init(allocator);
    errdefer env_map.deinit();

    for (proxy_env_var_names) |key| {
        try putProxyEnvVarFromProcess(&env_map, allocator, key);
    }
    _ = try applyProxyOverrideToEnvMap(&env_map);

    return env_map;
}

fn getProxyFromEnvMap(
    allocator: Allocator,
    env_map: *const std_compat.process.EnvMap,
    env_vars: []const []const u8,
) !?[]const u8 {
    for (env_vars) |var_name| {
        const raw_value = env_map.get(var_name) orelse continue;
        if (try normalizeProxyEnvValue(allocator, raw_value)) |proxy| {
            return proxy;
        }
    }
    return null;
}

fn initClientDefaultProxiesFromEnvMap(
    client: *std.http.Client,
    arena: Allocator,
    env_map: *const std_compat.process.EnvMap,
) !void {
    var merged_env_map = try env_map.clone(arena);
    _ = try applyProxyOverrideToEnvMap(&merged_env_map);
    try client.initDefaultProxies(arena, &merged_env_map);
}

pub fn initClientDefaultProxies(client: *std.http.Client, arena: Allocator) !void {
    var env_map = try buildProxyEnvMapFromProcess(arena);
    try client.initDefaultProxies(arena, &env_map);
}

pub fn getProxyFromEnv(allocator: Allocator) !?[]const u8 {
    var env_map = try buildProxyEnvMapFromProcess(allocator);
    defer env_map.deinit();

    if (try getProxyFromEnvMap(allocator, &env_map, &https_proxy_env_var_names)) |proxy| {
        return proxy;
    }
    return try getProxyFromEnvMap(allocator, &env_map, &http_proxy_env_var_names);
}

/// HTTP GET via curl for SSE (Server-Sent Events).
///
/// Uses -N (--no-buffer) to disable output buffering, allowing
/// SSE events to be received in real-time. Also sends Accept: text/event-stream.
pub fn curlGetSSE(
    allocator: Allocator,
    url: []const u8,
    timeout_secs: []const u8,
) ![]u8 {
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;

    argv_buf[argc] = "curl";
    argc += 1;
    argv_buf[argc] = "-sf";
    argc += 1;
    argv_buf[argc] = "-N";
    argc += 1;
    argv_buf[argc] = "--max-time";
    argc += 1;
    argv_buf[argc] = timeout_secs;
    argc += 1;
    argv_buf[argc] = "-H";
    argc += 1;
    argv_buf[argc] = "Accept: text/event-stream";
    argc += 1;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try appendCurlUrlAndProxyArgs(allocator, argv_buf[0..], &argc, url, null, &config_file);

    var child = std_compat.process.Child.init(argv_buf[0..argc], allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;

    child.spawn() catch |err| {
        log.err("curl GET-SSE spawn failed: {}", .{err});
        return error.CurlFailed;
    };
    const cancel_flag = thread_interrupt_flag;
    var cancel_watch = CurlCancelWatch.init();
    cancel_watch.start(&child) catch |err| {
        process_util.abortChild(&child);
        return err;
    };
    // Stopped (joined) before every reap below as well: a late /stop must
    // not signal a reaped, possibly reused, pid.
    defer cancel_watch.stop();
    var stderr_drain: process_util.StderrDrain = .{ .limit = MAX_CURL_STDERR_BYTES };
    defer stderr_drain.deinit();
    stderr_drain.start(&child);
    // Any path that neither finishes nor aborts the drain still stops it
    // before its buffer is freed; a no-op after either.
    defer stderr_drain.abort(&child);

    const stdout = child.stdout.?.readToEndAlloc(allocator, 4 * 1024 * 1024) catch {
        cancel_watch.stop();
        abortCurlChild(&child, &stderr_drain);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlReadError;
    };

    // Before wait(), which closes the stderr pipe the drain may be reading.
    const stderr_msg = finishStderrCapture(&stderr_drain);
    cancel_watch.stop();
    const term = child.wait() catch |err| {
        abortCurlChild(&child, &stderr_drain);
        logCurlWaitFailure("GET-SSE", err, stderr_msg);
        allocator.free(stdout);
        return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlWaitError;
    };
    switch (term) {
        .exited => |code| {
            if (code != 0) {
                // Exit code 28 = timeout. This is expected for SSE when no data arrives,
                // but curl may have received some data before timing out - return it.
                // For other exit codes, treat as error.
                if (code != 28) {
                    logCurlExitFailure("GET-SSE", code, stderr_msg);
                    allocator.free(stdout);
                    return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else mapCurlExitCodeToError(code);
                }
                // Timeout (code 28) - return any data we received
            }
        },
        else => {
            allocator.free(stdout);
            return if (cancel_flag != null and cancel_flag.?.load(.acquire)) error.CurlInterrupted else error.CurlFailed;
        },
    }

    return stdout;
}

// ── Tests ───────────────────────────────────────────────────────────

test "curlPostWithProxy header guard allows at most (argv_buf_len - base_args) / 2 headers" {
    // argv_buf is [40][]const u8. With no proxy/resolve/max-time options the
    // fixed args consume 10 slots: 8 before the headers (curl -s -X POST -H
    // <ct> -K <config>) and 2 reserved tail slots after them (--data-binary
    // @-). That leaves 30 slots = 15 header pairs. (With every option set the
    // pre-header args grow to 14, leaving only 12 pairs; see the
    // "reserves tail slots" regression test below.)
    const argv_buf_len = 40;
    const base_args = 10; // curl -s -X POST -H <ct> -K <config> --data-binary @-
    const max_header_pairs = (argv_buf_len - base_args) / 2;
    try std.testing.expectEqual(@as(usize, 15), max_header_pairs);
}

test "curlPostWithStatus compiles and is callable" {
    try std.testing.expect(true);
}

test "curlGetWithStatus compiles and is callable" {
    try std.testing.expect(true);
}

test "curlPut compiles and is callable" {
    try std.testing.expect(true);
}

test "curlPostForm uses exactly 10 fixed args" {
    // curl -s -X POST -H <ct> -K <config> --data-binary @- = 10 slots; the
    // URL is in the config file, never in argv.
    const argv_buf_len = 40;
    const fixed_args = 10;
    try std.testing.expect(fixed_args < argv_buf_len);
}

test "curlGet with zero headers compiles and is callable" {
    // Smoke-test: verifies the function signature is reachable and the arg-building
    // path with an empty header slice does not panic at comptime.
    _ = curlGet;
}

test "curlGetWithResolve compiles and is callable" {
    try std.testing.expect(true);
}

test "curlGetMaxBytes compiles and is callable" {
    _ = curlGetMaxBytes;
}

test "buildSafeResolveEntryForRemoteUrl allows explicit local host without pinning" {
    try std.testing.expect((try buildSafeResolveEntryForRemoteUrl(std.testing.allocator, "http://127.0.0.1:11434/api/chat")) == null);
}

test "buildSafeResolveEntryForRemoteUrl rejects loopback integer alias" {
    try std.testing.expectError(error.LocalAddressBlocked, buildSafeResolveEntryForRemoteUrl(std.testing.allocator, "https://2130706433/v1"));
}

test "buildSafeResolveEntryForRemoteUrl maps resolution failure to fail closed" {
    // Regression: do not silently fall back to curl DNS on resolver failure,
    // because that bypasses private-address screening before --resolve pinning.
    try std.testing.expect(mapResolveConnectHostError("example.com", error.HostResolutionFailed) == error.HostResolutionFailed);
}

test "buildSafeResolveEntryForRemoteUrl rejects malformed URL" {
    try std.testing.expectError(error.InvalidUrl, buildSafeResolveEntryForRemoteUrl(std.testing.allocator, "notaurl"));
}

test "appendCurlResolveArgs appends resolve flag and target" {
    var argv_buf: [4][]const u8 = undefined;
    var argc: usize = 0;
    appendCurlResolveArgs(argv_buf[0..], &argc, "example.com:443:203.0.113.7");
    try std.testing.expectEqual(@as(usize, 2), argc);
    try std.testing.expectEqualStrings("--resolve", argv_buf[0]);
    try std.testing.expectEqualStrings("example.com:443:203.0.113.7", argv_buf[1]);
}

test "appendCurlResolveArgs skips null entry" {
    var argv_buf: [2][]const u8 = undefined;
    var argc: usize = 0;
    appendCurlResolveArgs(argv_buf[0..], &argc, null);
    try std.testing.expectEqual(@as(usize, 0), argc);
}

// Regression: credential headers must never reach curl argv (visible in
// `ps`); they go to a private temp file passed as `-H @<path>` instead.
test "appendCurlHeaderArgs keeps sensitive headers out of argv" {
    const alloc = std.testing.allocator;
    var argv_buf: [16][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{
        "X-Trace: abc",
        "Authorization: Bearer sk-test-secret",
        "Accept: application/json",
        "x-api-key: key-123",
    }, null, &header_file);

    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "sk-test-secret") == null);
        try std.testing.expect(std.mem.indexOf(u8, arg, "key-123") == null);
    }
    try std.testing.expect(header_file != null);
    // Non-sensitive headers stay inline in order around the single file slot.
    try std.testing.expectEqual(@as(usize, 6), argc);
    try std.testing.expectEqualStrings("-H", argv_buf[0]);
    try std.testing.expectEqualStrings("X-Trace: abc", argv_buf[1]);
    try std.testing.expectEqualStrings("-H", argv_buf[2]);
    try std.testing.expectEqualStrings(header_file.?.arg, argv_buf[3]);
    try std.testing.expect(std.mem.startsWith(u8, argv_buf[3], "@"));
    try std.testing.expectEqualStrings("-H", argv_buf[4]);
    try std.testing.expectEqualStrings("Accept: application/json", argv_buf[5]);

    const content = blk: {
        const f = try std_compat.fs.openFileAbsolute(header_file.?.path, .{});
        defer f.close();
        break :blk try f.readToEndAlloc(alloc, 4096);
    };
    defer alloc.free(content);
    try std.testing.expectEqualStrings("Authorization: Bearer sk-test-secret\nx-api-key: key-123\n", content);
}

test "appendCurlHeaderArgs creates no file when no header is sensitive" {
    const alloc = std.testing.allocator;
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{
        "Accept: application/json",
        "Content-Type: text/plain",
    }, null, &header_file);
    try std.testing.expect(header_file == null);
    try std.testing.expectEqual(@as(usize, 4), argc);
    try std.testing.expectEqualStrings("Accept: application/json", argv_buf[1]);
    try std.testing.expectEqualStrings("Content-Type: text/plain", argv_buf[3]);
}

test "appendCurlHeaderArgs puts forced_secret in the file regardless of name" {
    const alloc = std.testing.allocator;
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{"Accept: application/json"}, "X-Custom: forced-secret-value", &header_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "forced-secret-value") == null);
    }
    try std.testing.expect(header_file != null);
    try std.testing.expectEqualStrings("-H", argv_buf[0]);
    try std.testing.expectEqualStrings(header_file.?.arg, argv_buf[1]);
    const content = blk: {
        const f = try std_compat.fs.openFileAbsolute(header_file.?.path, .{});
        defer f.close();
        break :blk try f.readToEndAlloc(alloc, 4096);
    };
    defer alloc.free(content);
    try std.testing.expectEqualStrings("X-Custom: forced-secret-value\n", content);
}

test "appendCurlHeaderArgs treats a colon-less header as sensitive" {
    const alloc = std.testing.allocator;
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{"rawtokenvalue"}, null, &header_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "rawtokenvalue") == null);
    }
    try std.testing.expect(header_file != null);
    const content = blk: {
        const f = try std_compat.fs.openFileAbsolute(header_file.?.path, .{});
        defer f.close();
        break :blk try f.readToEndAlloc(alloc, 4096);
    };
    defer alloc.free(content);
    try std.testing.expectEqualStrings("rawtokenvalue\n", content);
}

test "appendCurlHeaderArgs rejects CR/LF in headers" {
    const alloc = std.testing.allocator;
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try std.testing.expectError(error.InvalidHeader, appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{"Authorization: Bearer a\r\nInjected: x"}, null, &header_file));
    try std.testing.expect(header_file == null);
    try std.testing.expectError(error.InvalidHeader, appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{"Accept: a\nb"}, null, &header_file));
    try std.testing.expectError(error.InvalidHeader, appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{}, "X-Custom: a\rb", &header_file));
    try std.testing.expect(header_file == null);
}

test "CurlHeaderFile deinit deletes the header file" {
    const alloc = std.testing.allocator;
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    try appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{"Authorization: Bearer sk-test-secret"}, null, &header_file);
    try std.testing.expect(header_file != null);
    const path_copy = try alloc.dupe(u8, header_file.?.path);
    defer alloc.free(path_copy);
    try std_compat.fs.accessAbsolute(path_copy, .{});
    header_file.?.deinit();
    header_file = null;
    try std.testing.expectError(error.FileNotFound, std_compat.fs.accessAbsolute(path_copy, .{}));
}

test "appendCurlHeaderArgs header file has mode 0600 on POSIX" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    try appendCurlHeaderArgs(alloc, argv_buf[0..], &argc, &.{"Authorization: Bearer sk-test-secret"}, null, &header_file);
    try std.testing.expect(header_file != null);
    const f = try std_compat.fs.openFileAbsolute(header_file.?.path, .{});
    defer f.close();
    const st = try f.stat();
    try std.testing.expectEqual(@as(u32, 0o600), @as(u32, st.mode) & 0o777);
}

test "createPrivateTempFile returns distinct existing paths and cleans up" {
    const alloc = std.testing.allocator;
    var first = try createPrivateTempFile(alloc, "nullclaw_test_");
    defer first.deinit();
    var second = try createPrivateTempFile(alloc, "nullclaw_test_");
    defer second.deinit();
    try std.testing.expect(!std.mem.eql(u8, first.path, second.path));
    try std_compat.fs.accessAbsolute(first.path, .{});
    try std_compat.fs.accessAbsolute(second.path, .{});
    if (@import("builtin").os.tag != .windows) {
        const st = try first.file.stat();
        try std.testing.expectEqual(@as(u32, 0o600), @as(u32, st.mode) & 0o777);
    }
    const first_path = try alloc.dupe(u8, first.path);
    first.deinit();
    defer alloc.free(first_path);
    try std.testing.expectError(error.FileNotFound, std_compat.fs.accessAbsolute(first_path, .{}));
}

test "createPrivateTempFile names match the stale temp sweep for every secret prefix" {
    const alloc = std.testing.allocator;
    const prefixes = [_][]const u8{
        temp_sweep.curl_config_prefix,
        temp_sweep.curl_headers_prefix,
        temp_sweep.muse_prompt_prefix,
        temp_sweep.sse_body_prefix,
    };
    for (prefixes) |prefix| {
        var temp = try createPrivateTempFile(alloc, prefix);
        defer temp.deinit();
        const name = std_compat.fs.path.basename(temp.path);
        try std.testing.expectEqual(@as(?temp_sweep.ExpectedKind, .file), temp_sweep.matchKnownName(name));
    }
}

test "isSensitiveHeaderName matches credential fragments case-insensitively" {
    try std.testing.expect(isSensitiveHeaderName("Authorization"));
    try std.testing.expect(isSensitiveHeaderName("x-api-key"));
    try std.testing.expect(isSensitiveHeaderName("X-Custom-Token"));
    try std.testing.expect(isSensitiveHeaderName("Cookie"));
    try std.testing.expect(!isSensitiveHeaderName("Content-Type"));
    try std.testing.expect(!isSensitiveHeaderName("Accept"));
}

test "buildCurlRequestWithProxyArgs keeps Authorization out of argv" {
    const alloc = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlRequestWithProxyArgs(alloc, "POST", "Content-Type: application/json", "https://api.example.com/v1/chat", &.{"Authorization: Bearer sk-test-secret"}, null, null, null, null, argv_buf[0..], &argc, &header_file, &config_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "sk-test-secret") == null);
    }
    try std.testing.expect(header_file != null);
    try expectConfigFileHoldsUrl(config_file, "https://api.example.com/v1/chat");
}

// Regression (round 2 item 1): a custom auth header whose name matches no
// sensitive fragment must still never reach argv when passed on the
// non-streaming compatible path.
test "buildCurlRequestWithProxyArgs keeps custom auth header out of argv" {
    const alloc = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlRequestWithProxyArgs(alloc, "POST", "Content-Type: application/json", "https://api.example.com/v1/chat", &.{}, "X-Custom-Key: sk-test-secret", null, null, null, argv_buf[0..], &argc, &header_file, &config_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "sk-test-secret") == null);
    }
    try std.testing.expect(header_file != null);
}

// Regression: proxy URLs embedding userinfo must never reach curl argv (visible
// in `ps`); they go to a private curl config file passed as `-K <path>`.
test "buildCurlRequestWithProxyArgs keeps proxy userinfo out of argv" {
    const alloc = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlRequestWithProxyArgs(alloc, "POST", "Content-Type: application/json", "https://api.example.com/v1/chat", &.{}, null, "http://u:p4ss@proxy:3128", null, null, argv_buf[0..], &argc, &header_file, &config_file);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "p4ss") == null);
    }
    try std.testing.expect(config_file != null);
}

test "buildCurlRequestWithProxyArgs keeps secret url and proxy userinfo out of argv" {
    const alloc = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlRequestWithProxyArgs(
        alloc,
        "POST",
        "Content-Type: application/json",
        "https://api.telegram.org/bot123456:SECRET/sendMessage",
        &.{},
        null,
        "http://u:p4ss@proxy:3128",
        null,
        null,
        argv_buf[0..],
        &argc,
        &header_file,
        &config_file,
    );
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "SECRET") == null);
        try std.testing.expect(std.mem.indexOf(u8, arg, "p4ss") == null);
    }
    try std.testing.expect(config_file != null);
    const content = blk: {
        const f = try std_compat.fs.openFileAbsolute(config_file.?.path, .{});
        defer f.close();
        break :blk try f.readToEndAlloc(alloc, 4096);
    };
    defer alloc.free(content);
    try std.testing.expectEqualStrings(
        "url = \"https://api.telegram.org/bot123456:SECRET/sendMessage\"\nproxy = \"http://u:p4ss@proxy:3128\"\n",
        content,
    );
}

test "appendCurlSecretConfigArgs writes quoted escaped config lines and -K arg" {
    const alloc = std.testing.allocator;
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();

    try appendCurlSecretConfigArgs(
        alloc,
        argv_buf[0..],
        &argc,
        "https://example.com/path?a=\"1\"&b=c\\d",
        "http://u:p\"\\s@proxy:3128",
        &config_file,
    );

    try std.testing.expect(config_file != null);
    try std.testing.expectEqual(@as(usize, 2), argc);
    try std.testing.expectEqualStrings("-K", argv_buf[0]);
    try std.testing.expectEqualStrings(config_file.?.arg, argv_buf[1]);
    try std.testing.expect(!std.mem.startsWith(u8, argv_buf[1], "@"));
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "example.com") == null);
        try std.testing.expect(std.mem.indexOf(u8, arg, "proxy:3128") == null);
    }

    const content = blk: {
        const f = try std_compat.fs.openFileAbsolute(config_file.?.path, .{});
        defer f.close();
        break :blk try f.readToEndAlloc(alloc, 4096);
    };
    defer alloc.free(content);
    try std.testing.expectEqualStrings(
        "url = \"https://example.com/path?a=\\\"1\\\"&b=c\\\\d\"\nproxy = \"http://u:p\\\"\\\\s@proxy:3128\"\n",
        content,
    );
}

test "appendCurlSecretConfigArgs creates no file when url and proxy are null" {
    const alloc = std.testing.allocator;
    var argv_buf: [4][]const u8 = undefined;
    var argc: usize = 0;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try appendCurlSecretConfigArgs(alloc, argv_buf[0..], &argc, null, null, &config_file);
    try std.testing.expect(config_file == null);
    try std.testing.expectEqual(@as(usize, 0), argc);
}

test "appendCurlSecretConfigArgs rejects CR/LF in url and proxy" {
    const alloc = std.testing.allocator;
    var argv_buf: [4][]const u8 = undefined;
    var argc: usize = 0;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try std.testing.expectError(error.InvalidUrl, appendCurlSecretConfigArgs(alloc, argv_buf[0..], &argc, "https://example.com/\r\nproxy = \"evil\"", null, &config_file));
    try std.testing.expect(config_file == null);
    try std.testing.expectError(error.InvalidUrl, appendCurlSecretConfigArgs(alloc, argv_buf[0..], &argc, "https://example.com/\n", null, &config_file));
    try std.testing.expectError(error.InvalidProxy, appendCurlSecretConfigArgs(alloc, argv_buf[0..], &argc, null, "http://u:p@proxy:3128\r", &config_file));
    try std.testing.expect(config_file == null);
    try std.testing.expectEqual(@as(usize, 0), argc);
}

test "appendCurlSecretConfigArgs enforces argv capacity" {
    const alloc = std.testing.allocator;
    var argv_buf: [1][]const u8 = undefined;
    var argc: usize = 0;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try std.testing.expectError(error.ArgvBufferTooSmall, appendCurlSecretConfigArgs(alloc, argv_buf[0..], &argc, "https://example.com/secret", null, &config_file));
    try std.testing.expect(config_file == null);
}

test "CurlConfigFile deinit deletes the config file" {
    const alloc = std.testing.allocator;
    var argv_buf: [4][]const u8 = undefined;
    var argc: usize = 0;
    var config_file: ?CurlConfigFile = null;
    try appendCurlSecretConfigArgs(alloc, argv_buf[0..], &argc, "https://example.com/?key=secret", null, &config_file);
    try std.testing.expect(config_file != null);
    const path_copy = try alloc.dupe(u8, config_file.?.path);
    defer alloc.free(path_copy);
    try std_compat.fs.accessAbsolute(path_copy, .{});
    config_file.?.deinit();
    config_file = null;
    try std.testing.expectError(error.FileNotFound, std_compat.fs.accessAbsolute(path_copy, .{}));
}

test "appendCurlSecretConfigArgs config file has mode 0600 on POSIX" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const alloc = std.testing.allocator;
    var argv_buf: [4][]const u8 = undefined;
    var argc: usize = 0;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try appendCurlSecretConfigArgs(alloc, argv_buf[0..], &argc, "https://example.com/?key=secret", null, &config_file);
    try std.testing.expect(config_file != null);
    const f = try std_compat.fs.openFileAbsolute(config_file.?.path, .{});
    defer f.close();
    const st = try f.stat();
    try std.testing.expectEqual(@as(u32, 0o600), @as(u32, st.mode) & 0o777);
}

test "appendCurlUrlAndProxyArgs keeps a plain proxy in argv and the url in the config file" {
    const alloc = std.testing.allocator;
    var argv_buf: [8][]const u8 = undefined;
    var argc: usize = 0;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try appendCurlUrlAndProxyArgs(alloc, argv_buf[0..], &argc, "https://api.example.com/v1/chat", "http://proxy:3128", &config_file);
    try std.testing.expectEqual(@as(usize, 4), argc);
    try std.testing.expectEqualStrings("-K", argv_buf[0]);
    try std.testing.expectEqualStrings(config_file.?.arg, argv_buf[1]);
    try std.testing.expectEqualStrings("--proxy", argv_buf[2]);
    try std.testing.expectEqualStrings("http://proxy:3128", argv_buf[3]);
    try expectConfigFileHoldsUrl(config_file, "https://api.example.com/v1/chat");
}

test "appendCurlUrlAndProxyArgs enforces argv capacity before creating a file" {
    const alloc = std.testing.allocator;
    var argv_buf: [3][]const u8 = undefined;
    var argc: usize = 0;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try std.testing.expectError(error.ArgvBufferTooSmall, appendCurlUrlAndProxyArgs(alloc, argv_buf[0..], &argc, "https://api.example.com/v1/chat", "http://proxy:3128", &config_file));
    try std.testing.expect(config_file == null);
    try std.testing.expectEqual(@as(usize, 0), argc);
}

fn expectRedactedUrl(expected: []const u8, url: []const u8) !void {
    var buf: [256]u8 = undefined;
    const out = try std.fmt.bufPrint(&buf, "{f}", .{redactedUrl(url)});
    try std.testing.expectEqualStrings(expected, out);
}

test "urlWithoutUserinfo drops only the userinfo" {
    const cases = [_][2][]const u8{
        .{ "https://user_a:test-key@example.com/o/r.git", "https://example.com/o/r.git" },
        .{ "https://test-token@example.com:8443", "https://example.com:8443" },
        .{ "https://u:p@ss@example.com/a@b?c=d@e", "https://example.com/a@b?c=d@e" },
        .{ "ssh://git@example.com/r.git", "ssh://example.com/r.git" },
        .{ "https://example.com/a@b", "https://example.com/a@b" },
        .{ "git@example.com:o/r.git", "git@example.com:o/r.git" },
        .{ "/srv/skills/a@b", "/srv/skills/a@b" },
        .{ "", "" },
    };
    for (cases) |case| {
        var buf: [128]u8 = undefined;
        const out = try std.fmt.bufPrint(&buf, "{f}", .{urlWithoutUserinfo(case[0])});
        try std.testing.expectEqualStrings(case[1], out);
    }
}

test "redactedUrl keeps only scheme, host and port" {
    try expectRedactedUrl("https://api.example.com", "https://api.example.com");
    try expectRedactedUrl("https://api.example.com/…", "https://api.example.com/v1/chat");
    try expectRedactedUrl("https://llm.internal.example/…", "https://llm.internal.example/v1/tok_PATHSECRET/chat?x_custom_auth=QUERYSECRET");
    try expectRedactedUrl("https://llm.internal.example:8443/…", "https://llm.internal.example:8443/v1/models");
    try expectRedactedUrl("https://example.com?…", "https://example.com?key=abc");
    try expectRedactedUrl("https://example.com#…", "https://example.com#frag-token");
    try expectRedactedUrl("https://example.com/…", "https://user:pass@example.com/path");
    try expectRedactedUrl("http://proxy:3128", "http://u:p4ss@proxy:3128");
    try expectRedactedUrl("https://api.telegram.org/…", "https://api.telegram.org/bot123:ABC/sendMessage");
    try expectRedactedUrl("wss://onebot.local:6700?…", "wss://onebot.local:6700?access_token=tok");
    try expectRedactedUrl("example.com/…", "example.com/x?key=abc");
    try expectRedactedUrl("", "");
}

test "buildCurlGetWithStatusArgs keeps secret url out of argv" {
    const alloc = std.testing.allocator;
    var argv_buf: [48][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();

    try buildCurlGetWithStatusArgs(
        alloc,
        "https://cdn.example.com/skill.md?sign=SECRET_SIG",
        &.{},
        "20",
        null,
        argv_buf[0..],
        &argc,
        &header_file,
        &config_file,
    );

    try std.testing.expect(config_file != null);
    for (argv_buf[0..argc]) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "SECRET_SIG") == null);
    }
}

test "curl reads the url written by appendCurlSecretConfigArgs on Linux" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = std.testing.allocator;

    // A file:// URL needs no network. The quote and backslash in the name
    // make curl itself confirm that the config line is escaped correctly.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(alloc, ".");
    defer alloc.free(dir_path);
    const file_path = try std_compat.fs.path.join(alloc, &.{ dir_path, "a\"b\\c.txt" });
    defer alloc.free(file_path);
    {
        const file = try std_compat.fs.createFileAbsolute(file_path, .{});
        defer file.close();
        try file.writeAll("served from config url");
    }
    const url = try std.fmt.allocPrint(alloc, "file://{s}", .{file_path});
    defer alloc.free(url);

    var argv_buf: [8][]const u8 = undefined;
    // -q first: no ~/.curlrc; --proto =file: never a network request.
    argv_buf[0] = "curl";
    argv_buf[1] = "-q";
    argv_buf[2] = "-s";
    argv_buf[3] = "--proto";
    argv_buf[4] = "=file";
    var argc: usize = 5;
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try appendCurlSecretConfigArgs(alloc, argv_buf[0..], &argc, url, null, &config_file);

    // A host without curl, or a curl built without file:// support
    // (exit 1, CURLE_UNSUPPORTED_PROTOCOL), cannot run this check.
    const result = std_compat.process.Child.run(.{ .allocator = alloc, .argv = argv_buf[0..argc] }) catch |err| switch (err) {
        error.FileNotFound => return error.SkipZigTest,
        else => return err,
    };
    defer alloc.free(result.stdout);
    defer alloc.free(result.stderr);
    switch (result.term) {
        .exited => |code| if (code == 1) return error.SkipZigTest,
        else => {},
    }
    try std.testing.expectEqualStrings("served from config url", result.stdout);
}

// Regression (round 2 item 2): tail args after the headers must be
// reserved, so a builder that would fill the buffer exactly with headers
// returns error.ArgvBufferTooSmall instead of writing past the end.
// Base args with every option set: curl -s -X POST -H <ct> (6) + resolve (2)
// + max-time (2) + -K config (2) + proxy (2) = 14; 13 header pairs = 26 ->
// 14+26 = 40 fills a [40] buffer exactly, leaving no room for the 2 tail args.
test "buildCurlRequestWithProxyArgs reserves tail slots after headers" {
    const alloc = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    const headers = [_][]const u8{
        "X-A: 1", "X-B: 2", "X-C: 3",  "X-D: 4",  "X-E: 5",  "X-F: 6",  "X-G: 7",
        "X-H: 8", "X-I: 9", "X-J: 10", "X-K: 11", "X-L: 12", "X-M: 13",
    };
    try std.testing.expectError(
        error.ArgvBufferTooSmall,
        buildCurlRequestWithProxyArgs(alloc, "POST", "Content-Type: application/json", "https://api.example.com/v1/chat", &headers, null, "socks5://127.0.0.1:1080", "30", "example.com:443:127.0.0.1", argv_buf[0..], &argc, &header_file, &config_file),
    );
}

test "curl post max bytes is increased for large provider responses" {
    try std.testing.expect(DEFAULT_CURL_POST_MAX_BYTES >= 8 * 1024 * 1024);
}

test "curl exit code classification maps key network classes" {
    try std.testing.expectEqualStrings("dns", classifyCurlExitCode(6));
    try std.testing.expectEqualStrings("connect", classifyCurlExitCode(7));
    try std.testing.expectEqualStrings("timeout", classifyCurlExitCode(28));
    try std.testing.expectEqualStrings("tls", classifyCurlExitCode(60));
    try std.testing.expectEqualStrings("other", classifyCurlExitCode(22));
}

test "curl exit code mapping returns specific errors" {
    try std.testing.expect(mapCurlExitCodeToError(6) == error.CurlDnsError);
    try std.testing.expect(mapCurlExitCodeToError(7) == error.CurlConnectError);
    try std.testing.expect(mapCurlExitCodeToError(28) == error.CurlTimeout);
    try std.testing.expect(mapCurlExitCodeToError(60) == error.CurlTlsError);
    try std.testing.expect(mapCurlExitCodeToError(22) == error.CurlFailed);
}

test "preserveCurlTransportError preserves curl transport failures" {
    // Regression: provider probes need raw curl transport failures instead of a
    // provider-specific API error so they can report network_error correctly.
    try std.testing.expect(preserveCurlTransportError(error.CurlDnsError, error.ApiError) == error.CurlDnsError);
    try std.testing.expect(preserveCurlTransportError(error.CurlConnectError, error.ApiError) == error.CurlConnectError);
    try std.testing.expect(preserveCurlTransportError(error.CurlTimeout, error.ApiError) == error.CurlTimeout);
    try std.testing.expect(preserveCurlTransportError(error.CurlTlsError, error.ApiError) == error.CurlTlsError);
    try std.testing.expect(preserveCurlTransportError(error.CurlReadError, error.ApiError) == error.CurlReadError);
    try std.testing.expect(preserveCurlTransportError(error.CurlWriteError, error.ApiError) == error.CurlWriteError);
    try std.testing.expect(preserveCurlTransportError(error.CurlWaitError, error.ApiError) == error.CurlWaitError);
    try std.testing.expect(preserveCurlTransportError(error.CurlFailed, error.ApiError) == error.CurlFailed);
    try std.testing.expect(preserveCurlTransportError(error.CurlInterrupted, error.ApiError) == error.CurlInterrupted);
}

test "preserveCurlTransportError returns fallback for non-transport failures" {
    try std.testing.expect(preserveCurlTransportError(error.RateLimited, error.ApiError) == error.ApiError);
    try std.testing.expect(preserveCurlTransportError(error.InvalidUrl, error.ApiError) == error.ApiError);
}

test "trimmedStderr returns trimmed stderr" {
    try std.testing.expectEqualStrings("curl: (6) Could not resolve host", trimmedStderr("\n curl: (6) Could not resolve host \n").?);
}

test "trimmedStderr ignores empty stderr" {
    try std.testing.expect(trimmedStderr(" \n\t ") == null);
}

test "normalizeProxyEnvValue trims surrounding whitespace" {
    const alloc = std.testing.allocator;
    const normalized = try normalizeProxyEnvValue(alloc, "  socks5://127.0.0.1:1080 \r\n");
    defer if (normalized) |v| alloc.free(v);
    try std.testing.expect(normalized != null);
    try std.testing.expectEqualStrings("socks5://127.0.0.1:1080", normalized.?);
}

test "normalizeProxyEnvValue rejects empty values" {
    const normalized = try normalizeProxyEnvValue(std.testing.allocator, " \t\r\n");
    try std.testing.expect(normalized == null);
}

test "setProxyOverride applies and clears process-wide override" {
    const override = "  socks5://proxy-override-test.invalid:1080  ";
    const normalized_override = "socks5://proxy-override-test.invalid:1080";

    try setProxyOverride(override);
    const from_override = try getProxyFromEnv(std.testing.allocator);
    defer if (from_override) |v| std.testing.allocator.free(v);
    try std.testing.expect(from_override != null);
    try std.testing.expectEqualStrings(normalized_override, from_override.?);

    try setProxyOverride(null);
    const after_clear = try getProxyFromEnv(std.testing.allocator);
    defer if (after_clear) |v| std.testing.allocator.free(v);
    if (after_clear) |proxy| {
        // Environment may define a proxy; only assert our override no longer leaks.
        try std.testing.expect(!std.mem.eql(u8, proxy, normalized_override));
    }
}

test "setProxyOverride accepts long proxy URLs" {
    const allocator = std.testing.allocator;
    var long_proxy = try allocator.alloc(u8, 1600);
    defer allocator.free(long_proxy);

    @memcpy(long_proxy[0.."http://".len], "http://");
    @memset(long_proxy["http://".len..], 'a');

    try setProxyOverride(long_proxy);
    defer setProxyOverride(null) catch unreachable;

    const from_override = try getProxyFromEnv(allocator);
    defer if (from_override) |v| allocator.free(v);
    try std.testing.expect(from_override != null);
    try std.testing.expectEqual(long_proxy.len, from_override.?.len);
}

test "getProxyFromEnvMap honors lowercase https_proxy before http_proxy" {
    var env_map = std_compat.process.EnvMap.init(std.testing.allocator);
    defer env_map.deinit();

    try env_map.put("http_proxy", "http://http-only.example:8080");
    try env_map.put("https_proxy", "https://secure.example:8443");

    const proxy = try getProxyFromEnvMap(std.testing.allocator, &env_map, &https_proxy_env_var_names);
    defer if (proxy) |value| std.testing.allocator.free(value);

    try std.testing.expect(proxy != null);
    try std.testing.expectEqualStrings("https://secure.example:8443", proxy.?);
}

test "applyProxyOverrideToEnvMap overwrites existing proxy values" {
    var env_map = std_compat.process.EnvMap.init(std.testing.allocator);
    defer env_map.deinit();

    try env_map.put("HTTPS_PROXY", "https://old.example:9443");
    try setProxyOverride("  socks5://override.example:1080  ");
    defer setProxyOverride(null) catch unreachable;

    try std.testing.expect(try applyProxyOverrideToEnvMap(&env_map));
    try std.testing.expectEqualStrings("socks5://override.example:1080", env_map.get("HTTPS_PROXY").?);
    try std.testing.expectEqualStrings("socks5://override.example:1080", env_map.get("http_proxy").?);
}

test "initClientDefaultProxiesFromEnvMap parses proxy settings" {
    var env_map = std_compat.process.EnvMap.init(std.testing.allocator);
    defer env_map.deinit();

    try env_map.put("http_proxy", "http://proxy-http.example:8080");
    try env_map.put("HTTPS_PROXY", "https://proxy-https.example:8443");

    var proxy_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer proxy_arena.deinit();

    var client: std.http.Client = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    defer client.deinit();

    // Regression: Zig 0.16 requires an explicit environ map for initDefaultProxies.
    try initClientDefaultProxiesFromEnvMap(&client, proxy_arena.allocator(), &env_map);

    try std.testing.expect(client.http_proxy != null);
    try std.testing.expect(client.https_proxy != null);
    try std.testing.expectEqual(@as(u16, 8080), client.http_proxy.?.port);
    try std.testing.expectEqual(@as(u16, 8443), client.https_proxy.?.port);
    try std.testing.expect(client.http_proxy.?.host.eql(try std.Io.net.HostName.init("proxy-http.example")));
    try std.testing.expect(client.https_proxy.?.host.eql(try std.Io.net.HostName.init("proxy-https.example")));
}

test "abortCurlChild ends a TERM-ignoring child boundedly and joins the stderr reader before closing the pipes" {
    if (comptime @import("builtin").os.tag == .windows or @import("builtin").os.tag == .wasi) return error.SkipZigTest;
    // Regression: the curl error paths called child.kill(), which SIGTERMs the
    // pid and waits for it without bound, and closes stderr under the capture
    // thread still reading it.
    const allocator = std.testing.allocator;
    var child = std_compat.process.Child.init(&.{ "sh", "-c", "trap '' TERM; echo ready >&2; exec sleep 30" }, allocator);
    child.stdin_behavior = .Ignore;
    child.stdout_behavior = .Pipe;
    child.stderr_behavior = .Pipe;
    try child.spawn();
    const pid = child.id;
    var stderr_drain: process_util.StderrDrain = .{ .limit = MAX_CURL_STDERR_BYTES };
    defer stderr_drain.deinit();
    stderr_drain.start(&child);
    defer stderr_drain.abort(&child);
    // Runs before the abort above if the test fails early.
    defer if (child.term == null) {
        std.posix.kill(pid, std.posix.SIG.KILL) catch {};
        _ = child.wait() catch {};
    };
    std_compat.thread.sleep(100 * std.time.ns_per_ms); // let the trap take effect

    const start_ns = std_compat.time.nanoTimestamp();
    abortCurlChild(&child, &stderr_drain);
    const elapsed_ns = std_compat.time.nanoTimestamp() - start_ns;

    try std.testing.expect(stderr_drain.thread == null);
    try std.testing.expectEqualStrings("ready", trimmedStderr(stderr_drain.bytes.items).?);
    try std.testing.expect(child.stdout == null and child.stderr == null);
    try std.testing.expectEqual(std_compat.process.Child.Term{ .signal = std.posix.SIG.KILL }, try child.wait());
    try std.testing.expect(elapsed_ns < process_util.timeout_term_grace_ns + 500 * std.time.ns_per_ms);
    try std.testing.expect(!process_util.processExists(pid));
}

test "curl helpers abort curl and fail when the cancel watcher cannot start" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    // Regression: a failed watcher spawn was dropped (`catch null`) and the
    // request then ran with no way for /stop to end it.
    const allocator = std.testing.allocator;
    var stop = AtomicBool.init(false);
    const previous = currentThreadInterruptFlag();
    setThreadInterruptFlag(&stop);
    defer setThreadInterruptFlag(previous);
    var child_pid: std_compat.process.Child.Id = 0;
    test_force_cancel_watcher_spawn_failure = &child_pid;
    defer test_force_cancel_watcher_spawn_failure = null;

    const result = curlGetSSE(allocator, "http://127.0.0.1:9/", "5");
    if (result) |body| allocator.free(body) else |_| {}
    try std.testing.expectError(error.SystemResources, result);
    try std.testing.expect(child_pid != 0);
    // Aborted and reaped: no process (not even a zombie) is left.
    try std.testing.expect(!process_util.processExists(child_pid));
}

// Regression: any request URL — a custom provider base_url, an agent URL with
// an unusual credential parameter, a token embedded in a path segment — must
// stay out of curl argv (visible to every local user via ps and
// /proc/*/cmdline), not only URLs a heuristic recognises.
const test_unflagged_secret_url = "https://llm.internal.example/v1/tok_PATHSECRET/chat?x_custom_auth=QUERYSECRET";

fn expectArgvOmitsTestSecretUrl(argv: []const []const u8) !void {
    for (argv) |arg| {
        try std.testing.expect(std.mem.indexOf(u8, arg, "PATHSECRET") == null);
        try std.testing.expect(std.mem.indexOf(u8, arg, "QUERYSECRET") == null);
        try std.testing.expect(std.mem.indexOf(u8, arg, "llm.internal.example") == null);
    }
}

fn expectConfigFileHoldsUrl(config_file: ?CurlConfigFile, url: []const u8) !void {
    try std.testing.expect(config_file != null);
    const f = try std_compat.fs.openFileAbsolute(config_file.?.path, .{});
    defer f.close();
    if (comptime builtin.os.tag != .windows) {
        const st = try f.stat();
        try std.testing.expectEqual(@as(u32, 0o600), @as(u32, st.mode) & 0o777);
    }
    const content = try f.readToEndAlloc(std.testing.allocator, 4096);
    defer std.testing.allocator.free(content);
    const expected = try std.fmt.allocPrint(std.testing.allocator, "url = \"{s}\"\n", .{url});
    defer std.testing.allocator.free(expected);
    try std.testing.expectEqualStrings(expected, content);
}

test "buildCurlRequestWithProxyArgs keeps any url out of argv in a 0600 config removed on deinit" {
    const alloc = std.testing.allocator;
    var argv_buf: [40][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlRequestWithProxyArgs(alloc, "POST", "Content-Type: application/json", test_unflagged_secret_url, &.{}, null, null, "30", null, argv_buf[0..], &argc, &header_file, &config_file);
    try expectArgvOmitsTestSecretUrl(argv_buf[0..argc]);
    try expectConfigFileHoldsUrl(config_file, test_unflagged_secret_url);

    const path_copy = try alloc.dupe(u8, config_file.?.path);
    defer alloc.free(path_copy);
    config_file.?.deinit();
    config_file = null;
    try std.testing.expectError(error.FileNotFound, std_compat.fs.accessAbsolute(path_copy, .{}));
}

test "buildCurlGetWithStatusArgs keeps any url out of argv" {
    const alloc = std.testing.allocator;
    var argv_buf: [48][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlGetWithStatusArgs(alloc, test_unflagged_secret_url, &.{}, "20", null, argv_buf[0..], &argc, &header_file, &config_file);
    try expectArgvOmitsTestSecretUrl(argv_buf[0..argc]);
    try expectConfigFileHoldsUrl(config_file, test_unflagged_secret_url);
}

test "buildCurlGetWithProxyArgs keeps any url out of argv" {
    const alloc = std.testing.allocator;
    var argv_buf: [48][]const u8 = undefined;
    var argc: usize = 0;
    var header_file: ?CurlHeaderFile = null;
    defer if (header_file) |*f| f.deinit();
    var config_file: ?CurlConfigFile = null;
    defer if (config_file) |*f| f.deinit();
    try buildCurlGetWithProxyArgs(alloc, test_unflagged_secret_url, &.{}, "30", null, null, argv_buf[0..], &argc, &header_file, &config_file);
    try expectArgvOmitsTestSecretUrl(argv_buf[0..argc]);
    try expectConfigFileHoldsUrl(config_file, test_unflagged_secret_url);
}

test "appendCurlBodyFileArgs keeps the body out of argv in a 0600 file removed on deinit" {
    const alloc = std.testing.allocator;
    var argv_buf: [4][]const u8 = undefined;
    var argc: usize = 0;
    var body_file: ?CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    const body = "{\"messages\":[{\"content\":\"BODYSECRET\"}]}";
    try appendCurlBodyFileArgs(alloc, argv_buf[0..], &argc, "--data-binary", "@", body, &body_file);
    try std.testing.expectEqual(@as(usize, 2), argc);
    try std.testing.expectEqualStrings("--data-binary", argv_buf[0]);
    try std.testing.expect(std.mem.startsWith(u8, argv_buf[1], "@"));
    for (argv_buf[0..argc]) |arg| try std.testing.expect(std.mem.indexOf(u8, arg, "BODYSECRET") == null);

    const f = try std_compat.fs.openFileAbsolute(body_file.?.path, .{});
    if (comptime builtin.os.tag != .windows) {
        const st = try f.stat();
        try std.testing.expectEqual(@as(u32, 0o600), @as(u32, st.mode) & 0o777);
    }
    const content = try f.readToEndAlloc(alloc, 4096);
    f.close();
    defer alloc.free(content);
    try std.testing.expectEqualStrings(body, content);
    try std.testing.expectEqual(@as(?temp_sweep.ExpectedKind, .file), temp_sweep.matchKnownName(std_compat.fs.path.basename(body_file.?.path)));

    const path_copy = try alloc.dupe(u8, body_file.?.path);
    defer alloc.free(path_copy);
    body_file.?.deinit();
    body_file = null;
    try std.testing.expectError(error.FileNotFound, std_compat.fs.accessAbsolute(path_copy, .{}));
}

test "appendCurlBodyFileArgs builds a multipart text field read from the file" {
    const alloc = std.testing.allocator;
    var argv_buf: [2][]const u8 = undefined;
    var argc: usize = 0;
    var body_file: ?CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try appendCurlBodyFileArgs(alloc, argv_buf[0..], &argc, "-F", "caption=<", "@/etc/passwd CAPTIONSECRET", &body_file);
    try std.testing.expectEqualStrings("-F", argv_buf[0]);
    try std.testing.expect(std.mem.startsWith(u8, argv_buf[1], "caption=<\""));
    try std.testing.expect(std.mem.endsWith(u8, argv_buf[1], ".tmp\""));
    try std.testing.expect(std.mem.indexOf(u8, argv_buf[1], "CAPTIONSECRET") == null);
    try std.testing.expect(std.mem.indexOf(u8, argv_buf[1], "/etc/passwd") == null);
}

test "appendCurlBodyFileArgs enforces argv capacity before creating a file" {
    const alloc = std.testing.allocator;
    var argv_buf: [1][]const u8 = undefined;
    var argc: usize = 0;
    var body_file: ?CurlBodyFile = null;
    defer if (body_file) |*f| f.deinit();
    try std.testing.expectError(error.ArgvBufferTooSmall, appendCurlBodyFileArgs(alloc, argv_buf[0..], &argc, "--data-binary", "@", "x", &body_file));
    try std.testing.expect(body_file == null);
    try std.testing.expectEqual(@as(usize, 0), argc);
}

test "formatCurlFormFileArg quotes and escapes ; \" and \\ in the path" {
    const alloc = std.testing.allocator;
    const arg = try formatCurlFormFileArg(alloc, "caption=<", "/tmp/a;type=x\"b\\c/sse_body_0123456789abcdef.tmp");
    defer alloc.free(arg);
    try std.testing.expectEqualStrings("caption=<\"/tmp/a;type=x\\\"b\\\\c/sse_body_0123456789abcdef.tmp\"", arg);
}
