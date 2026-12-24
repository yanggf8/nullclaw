//! Removal of private temp files that a killed nullclaw process left behind.
//!
//! nullclaw writes short-lived files holding secrets or user text into the
//! platform temp dir (curl `-K` configs with bot tokens or keyed URLs, header
//! files with Authorization / x-api-key, request bodies and prompts, a Vertex
//! service-account key, Muse workspaces) and removes them with
//! `defer` once the child process exits. A SIGKILL, a timeout kill or a crash
//! skips that `defer` and the file stays forever. The long-running runtime
//! (`daemon.run`) calls `sweepTempDir` at startup and periodically to remove
//! such leftovers.
//!
//! An entry is removed only when all of these hold:
//!   - it sits directly in the swept directory (no recursion into others),
//!   - its name is a known prefix followed by exactly the generated suffix
//!     shape (`matchKnownName`); a loose prefix match is never enough,
//!   - it is owned by the current effective uid,
//!   - it is a regular file, or a directory for the Muse workspace pattern,
//!     judged without following symlinks (a symlink is never removed or
//!     followed),
//!   - it is older than `stale_after_secs`.
//!
//! Without an owner uid there is no sweep at all. On Windows
//! `platform.getTempDir` falls back to the shared `C:\Temp` when TEMP/TMP
//! are unset and entries carry no uid, so a sweep there could delete another
//! account's files; `sweepDir` removes nothing on Windows or any other
//! platform without a uid.

const std = @import("std");
const std_compat = @import("compat");
const builtin = @import("builtin");
const platform = @import("platform.zig");

const log = std.log.scoped(.temp_sweep);

// Name prefixes of the private temp entries. The creating call sites use
// these constants so the sweep cannot drift from what is actually written.

/// `http_util.createPrivateTempFile`: curl `-K` config (URL / proxy secrets).
pub const curl_config_prefix = "nullclaw_curl_config_";
/// `http_util.createPrivateTempFile`: curl `-H @file` sensitive headers.
pub const curl_headers_prefix = "nullclaw_curl_headers_";
/// `http_util.createPrivateTempFile`: Muse prompt text.
pub const muse_prompt_prefix = "nullclaw_muse_prompt_";
/// `http_util.appendCurlBodyFileArgs`: any curl request body or multipart
/// text field (the name dates from the SSE-only body file).
pub const sse_body_prefix = "sse_body_";
/// Muse `--workspace` directory (`<prefix><16 hex>`).
pub const muse_workspace_prefix = "nullclaw_muse_ws_";
/// Vertex service-account private key handed to openssl (`<prefix><hex>.pem`).
pub const vertex_key_prefix = "nullclaw-vertex-sa-";

/// Age after which a matching entry counts as leaked.
///
/// Every file covered here is read by its child at start (curl reads `-K`,
/// `-H @file` and `--data-binary @file` while parsing options; openssl reads
/// the key at once; Muse reads its prompt at start). The longest legitimate
/// holders are a
/// Telegram long poll (~45 s), a Muse run (killed at 120 s, which also bounds
/// its workspace directory) and LLM streams that can run for many minutes.
/// One hour sits far above all of them, so a live run in this or another
/// nullclaw process is never touched, while a leaked secret still goes within
/// about an hour plus one sweep interval.
pub const stale_after_secs: i64 = 60 * 60;

/// How often the running daemon repeats the sweep after the startup one.
/// Well below `stale_after_secs`, so a leak lives at most ~75 minutes.
pub const sweep_interval_secs: i64 = 15 * 60;

/// What an entry with a known name is expected to be.
pub const ExpectedKind = enum { file, directory };

/// Type of a directory entry as seen without following symlinks.
pub const EntryKind = enum { file, directory, other };

/// Metadata of one directory entry, read without following symlinks.
pub const EntryInfo = struct {
    kind: EntryKind,
    mtime_secs: i64,
    owner_uid: u32,
};

/// Returns the expected kind when `name` is exactly one of the known private
/// temp name shapes, else null.
pub fn matchKnownName(name: []const u8) ?ExpectedKind {
    // `createPrivateTempFile`: `<prefix><16 lowercase hex>.tmp`.
    const private_file_prefixes = [_][]const u8{ curl_config_prefix, curl_headers_prefix, muse_prompt_prefix, sse_body_prefix };
    for (private_file_prefixes) |prefix| {
        const rest = stripPrefix(name, prefix) orelse continue;
        const hex = stripSuffix(rest, ".tmp") orelse continue;
        if (hex.len == 16 and isLowerHex(hex)) return .file;
    }

    // Muse workspace: `<prefix><16 lowercase hex>`, a directory.
    if (stripPrefix(name, muse_workspace_prefix)) |hex| {
        if (hex.len == 16 and isLowerHex(hex)) return .directory;
    }

    // Vertex key: `<prefix><u64 as {x}>.pem` (1..16 lowercase hex).
    if (stripPrefix(name, vertex_key_prefix)) |rest| {
        if (stripSuffix(rest, ".pem")) |hex| {
            if (hex.len >= 1 and hex.len <= 16 and isLowerHex(hex)) return .file;
        }
    }

    return null;
}

fn stripPrefix(name: []const u8, prefix: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, name, prefix)) return null;
    return name[prefix.len..];
}

fn stripSuffix(name: []const u8, suffix: []const u8) ?[]const u8 {
    if (!std.mem.endsWith(u8, name, suffix)) return null;
    return name[0 .. name.len - suffix.len];
}

fn isLowerHex(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

/// Decides whether an entry with a known name may be removed.
pub fn isRemovable(
    info: EntryInfo,
    expected: ExpectedKind,
    now_secs: i64,
    max_age_secs: i64,
    current_uid: u32,
) bool {
    const kind_ok = switch (expected) {
        .file => info.kind == .file,
        .directory => info.kind == .directory,
    };
    if (!kind_ok) return false;
    if (info.owner_uid != current_uid) return false;
    const age = now_secs -| info.mtime_secs;
    // A future mtime (clock moved back) gives a negative age: keep.
    if (age < 0 or age < max_age_secs) return false;
    return true;
}

/// Platforms where an entry's type, mtime and owner uid can be read without
/// following symlinks. Elsewhere (Windows included, see the module doc) the
/// sweep removes nothing.
const sweep_supported = switch (builtin.os.tag) {
    .linux, .macos => true,
    else => false,
};

/// The effective uid files created by this process get; null where the
/// platform has no uid, which disables the sweep.
fn currentUid() ?u32 {
    return switch (builtin.os.tag) {
        .linux => std.os.linux.geteuid(),
        .macos => std.c.geteuid(),
        else => null,
    };
}

/// Reads kind, mtime and owner of `name` in `dir` without following a
/// symlink. Null when the entry cannot be read.
fn lstatEntry(dir: std_compat.fs.Dir, name: []const u8) ?EntryInfo {
    switch (builtin.os.tag) {
        .linux, .macos => {
            // Only names that passed `matchKnownName` get here (< 64 bytes).
            var name_buf: [128]u8 = undefined;
            if (name.len >= name_buf.len) return null;
            @memcpy(name_buf[0..name.len], name);
            name_buf[name.len] = 0;
            const name_z: [*:0]const u8 = name_buf[0..name.len :0];

            if (comptime builtin.os.tag == .linux) {
                const linux = std.os.linux;
                var st: linux.Statx = undefined;
                const rc = linux.statx(dir.handle, name_z, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .UID = true, .MTIME = true }, &st);
                if (linux.errno(rc) != .SUCCESS) return null;
                if (!st.mask.TYPE or !st.mask.UID or !st.mask.MTIME) return null;
                return .{ .kind = kindFromMode(st.mode, linux.S), .mtime_secs = st.mtime.sec, .owner_uid = st.uid };
            } else {
                var st: std.c.Stat = undefined;
                if (std.c.fstatat(dir.handle, name_z, &st, std.c.AT.SYMLINK_NOFOLLOW) != 0) return null;
                return .{ .kind = kindFromMode(st.mode, std.c.S), .mtime_secs = @intCast(st.mtime().sec), .owner_uid = st.uid };
            }
        },
        else => return null,
    }
}

fn kindFromMode(mode: anytype, comptime S: type) EntryKind {
    const fmt = @as(u32, mode) & S.IFMT;
    if (fmt == S.IFREG) return .file;
    if (fmt == S.IFDIR) return .directory;
    return .other;
}

/// Removes leaked private temp entries directly inside `dir_path` (absolute)
/// that are at least `max_age_secs` old at `now_secs`. Never fails: an
/// unreadable directory or entry is skipped. Returns how many were removed.
pub fn sweepDir(dir_path: []const u8, now_secs: i64, max_age_secs: i64) usize {
    // No owner uid (Windows, where the temp dir may be the shared C:\Temp):
    // nothing can be proven ours, so nothing is removed.
    if (comptime !sweep_supported) return 0;
    const uid = currentUid() orelse return 0;

    var dir = std_compat.fs.openDirAbsolute(dir_path, .{ .iterate = true }) catch return 0;
    defer dir.close();

    var removed: usize = 0;
    var iter = dir.iterate();
    while (iter.next() catch null) |entry| {
        const expected = matchKnownName(entry.name) orelse continue;
        const info = lstatEntry(dir, entry.name) orelse continue;
        if (!isRemovable(info, expected, now_secs, max_age_secs, uid)) continue;
        switch (expected) {
            .file => dir.deleteFile(entry.name) catch continue,
            // deleteTree never follows symlinks, neither the entry itself
            // (it is unlinked, not descended) nor any link inside it.
            .directory => dir.deleteTree(entry.name) catch continue,
        }
        removed += 1;
    }
    return removed;
}

/// Sweeps the platform temp dir nullclaw writes to and logs only the count.
pub fn sweepTempDir(allocator: std.mem.Allocator) void {
    const tmp_dir = platform.getTempDir(allocator) catch return;
    defer allocator.free(tmp_dir);
    const removed = sweepDir(tmp_dir, std_compat.time.timestamp(), stale_after_secs);
    if (removed > 0) log.info("removed {d} stale private temp entr{s}", .{ removed, if (removed == 1) "y" else "ies" });
}

// ── Tests ────────────────────────────────────────────────────────

const testing = std.testing;
const hex16 = "0123456789abcdef";

const TestDir = struct {
    tmp: testing.TmpDir,
    dir: std_compat.fs.Dir,
    path: []u8,

    fn init() !TestDir {
        if (comptime !sweep_supported) return error.SkipZigTest;
        var tmp = testing.tmpDir(.{ .iterate = true });
        errdefer tmp.cleanup();
        const dir = std_compat.fs.Dir.wrap(tmp.dir);
        const path = try dir.realpathAlloc(testing.allocator, ".");
        return .{ .tmp = tmp, .dir = dir, .path = path };
    }

    fn deinit(self: *TestDir) void {
        testing.allocator.free(self.path);
        self.tmp.cleanup();
    }

    fn writeFile(self: *TestDir, name: []const u8) !void {
        try self.dir.writeFile(.{ .sub_path = name, .data = "secret" });
    }

    fn exists(self: *TestDir, name: []const u8) bool {
        self.dir.access(name, .{}) catch return false;
        return true;
    }

    fn mtimeSecs(self: *TestDir, name: []const u8) !i64 {
        const stat = try self.dir.statFile(name);
        return @intCast(@divFloor(stat.mtime, std.time.ns_per_s));
    }
};

test "matchKnownName accepts every generated private temp name shape" {
    try testing.expectEqual(@as(?ExpectedKind, .file), matchKnownName(curl_config_prefix ++ hex16 ++ ".tmp"));
    try testing.expectEqual(@as(?ExpectedKind, .file), matchKnownName(curl_headers_prefix ++ hex16 ++ ".tmp"));
    try testing.expectEqual(@as(?ExpectedKind, .file), matchKnownName(muse_prompt_prefix ++ hex16 ++ ".tmp"));
    try testing.expectEqual(@as(?ExpectedKind, .file), matchKnownName(sse_body_prefix ++ hex16 ++ ".tmp"));
    try testing.expectEqual(@as(?ExpectedKind, .directory), matchKnownName(muse_workspace_prefix ++ hex16));
    try testing.expectEqual(@as(?ExpectedKind, .file), matchKnownName(vertex_key_prefix ++ hex16 ++ ".pem"));
    try testing.expectEqual(@as(?ExpectedKind, .file), matchKnownName(vertex_key_prefix ++ "1f.pem"));
}

test "matchKnownName rejects loose prefix matches and other names" {
    const rejected = [_][]const u8{
        curl_config_prefix ++ "x.tmp",
        curl_config_prefix ++ hex16 ++ ".tmp.bak",
        curl_config_prefix ++ hex16,
        curl_config_prefix ++ "0123456789ABCDEF.tmp",
        curl_config_prefix ++ "0123456789abcde.tmp",
        curl_config_prefix ++ "0123456789abcdef0.tmp",
        curl_config_prefix ++ ".tmp",
        "other_prefix_" ++ hex16 ++ ".tmp",
        "nullclaw_test_" ++ hex16 ++ ".tmp",
        "x" ++ curl_config_prefix ++ hex16 ++ ".tmp",
        muse_workspace_prefix ++ hex16 ++ ".tmp",
        muse_workspace_prefix ++ "0123456789abcdeg",
        vertex_key_prefix ++ ".pem",
        vertex_key_prefix ++ hex16 ++ "0.pem",
        vertex_key_prefix ++ hex16 ++ ".pem.old",
        // Codex replies hold model output, not credentials: never swept.
        "nullclaw_codex_1765000000000_" ++ hex16 ++ ".txt",
        "nullclaw_codex_1765000000000_0.txt",
        "nullclaw_doc_report.docx",
        "",
    };
    for (rejected) |name| {
        if (matchKnownName(name) != null) {
            std.debug.print("unexpected match: {s}\n", .{name});
            return error.TestUnexpectedResult;
        }
    }
}

test "isRemovable requires old enough, expected kind and current owner" {
    const old: EntryInfo = .{ .kind = .file, .mtime_secs = 1000, .owner_uid = 501 };
    const now: i64 = 1000 + stale_after_secs;

    try testing.expect(isRemovable(old, .file, now, stale_after_secs, 501));
    // Too young by one second.
    try testing.expect(!isRemovable(old, .file, now - 1, stale_after_secs, 501));
    // mtime in the future (clock moved back): keep.
    try testing.expect(!isRemovable(old, .file, 500, stale_after_secs, 501));
    // Owned by another uid.
    try testing.expect(!isRemovable(old, .file, now, stale_after_secs, 0));
    // Kind mismatches, symlinks and other types are never removable.
    try testing.expect(!isRemovable(old, .directory, now, stale_after_secs, 501));
    const dir: EntryInfo = .{ .kind = .directory, .mtime_secs = 1000, .owner_uid = 501 };
    try testing.expect(isRemovable(dir, .directory, now, stale_after_secs, 501));
    try testing.expect(!isRemovable(dir, .file, now, stale_after_secs, 501));
    const other: EntryInfo = .{ .kind = .other, .mtime_secs = 1000, .owner_uid = 501 };
    try testing.expect(!isRemovable(other, .file, now, stale_after_secs, 501));
    try testing.expect(!isRemovable(other, .directory, now, stale_after_secs, 501));
}

test "sweepDir removes old matching files and keeps young ones" {
    var td = try TestDir.init();
    defer td.deinit();

    const names = [_][]const u8{
        curl_config_prefix ++ hex16 ++ ".tmp",
        curl_headers_prefix ++ hex16 ++ ".tmp",
        muse_prompt_prefix ++ hex16 ++ ".tmp",
        sse_body_prefix ++ hex16 ++ ".tmp",
        vertex_key_prefix ++ "a1b2.pem",
    };
    for (names) |name| try td.writeFile(name);
    const mtime = try td.mtimeSecs(names[0]);

    // Young: one second short of the threshold, nothing goes.
    try testing.expectEqual(@as(usize, 0), sweepDir(td.path, mtime + stale_after_secs - 1, stale_after_secs));
    for (names) |name| try testing.expect(td.exists(name));

    // Old: everything matching goes.
    try testing.expectEqual(names.len, sweepDir(td.path, mtime + stale_after_secs + 5, stale_after_secs));
    for (names) |name| try testing.expect(!td.exists(name));
}

test "sweepDir keeps non-matching names and kind mismatches" {
    var td = try TestDir.init();
    defer td.deinit();

    const kept_files = [_][]const u8{
        curl_config_prefix ++ hex16 ++ ".tmp.bak",
        curl_config_prefix ++ "x.tmp",
        "other_prefix_" ++ hex16 ++ ".tmp",
        "nullclaw_test_" ++ hex16 ++ ".tmp",
        "nullclaw_codex_1765000000000_" ++ hex16 ++ ".txt",
        // A regular file with the workspace (directory) name shape.
        muse_workspace_prefix ++ hex16,
    };
    for (kept_files) |name| try td.writeFile(name);
    // A directory with a file name shape.
    const dir_with_file_name = curl_headers_prefix ++ hex16 ++ ".tmp";
    try td.dir.makeDir(dir_with_file_name);

    const mtime = try td.mtimeSecs(kept_files[0]);
    try testing.expectEqual(@as(usize, 0), sweepDir(td.path, mtime + 10 * stale_after_secs, stale_after_secs));
    for (kept_files) |name| try testing.expect(td.exists(name));
    try testing.expect(td.exists(dir_with_file_name));
}

test "sweepDir removes old muse workspace directories with their contents" {
    var td = try TestDir.init();
    defer td.deinit();

    const old_ws = muse_workspace_prefix ++ hex16;
    try td.dir.makeDir(old_ws);
    try td.dir.writeFile(.{ .sub_path = old_ws ++ "/notes.txt", .data = "user text" });
    const mtime = try td.mtimeSecs(old_ws);

    try testing.expectEqual(@as(usize, 0), sweepDir(td.path, mtime + 60, stale_after_secs));
    try testing.expect(td.exists(old_ws));

    try testing.expectEqual(@as(usize, 1), sweepDir(td.path, mtime + stale_after_secs, stale_after_secs));
    try testing.expect(!td.exists(old_ws));
}

test "sweepDir never follows or removes symlinks with matching names" {
    // Creating symlinks needs extra privileges on Windows.
    if (builtin.os.tag == .windows) return error.SkipZigTest;

    var td = try TestDir.init();
    defer td.deinit();
    var outside = try TestDir.init();
    defer outside.deinit();

    try outside.writeFile("target.txt");
    try outside.dir.makeDir("target_dir");
    try outside.dir.writeFile(.{ .sub_path = "target_dir/inner.txt", .data = "keep" });

    const target_file = try std_compat.fs.path.join(testing.allocator, &.{ outside.path, "target.txt" });
    defer testing.allocator.free(target_file);
    const target_dir = try std_compat.fs.path.join(testing.allocator, &.{ outside.path, "target_dir" });
    defer testing.allocator.free(target_dir);

    const file_link = curl_config_prefix ++ hex16 ++ ".tmp";
    const dir_link = muse_workspace_prefix ++ hex16;
    td.dir.symLink(target_file, file_link, .{}) catch return error.SkipZigTest;
    td.dir.symLink(target_dir, dir_link, .{ .is_directory = true }) catch return error.SkipZigTest;

    const mtime = try outside.mtimeSecs("target.txt");
    try testing.expectEqual(@as(usize, 0), sweepDir(td.path, mtime + 10 * stale_after_secs, stale_after_secs));

    var buf: [std_compat.fs.max_path_bytes]u8 = undefined;
    _ = try td.dir.readLink(file_link, &buf);
    _ = try td.dir.readLink(dir_link, &buf);
    try testing.expect(outside.exists("target.txt"));
    try testing.expect(outside.exists("target_dir/inner.txt"));
}

test "sweepDir on a missing directory removes nothing and does not fail" {
    var td = try TestDir.init();
    defer td.deinit();
    const missing = try std_compat.fs.path.join(testing.allocator, &.{ td.path, "missing" });
    defer testing.allocator.free(missing);
    try testing.expectEqual(@as(usize, 0), sweepDir(missing, std_compat.time.timestamp(), stale_after_secs));
}

test "sweepDir removes nothing on Windows, where entries have no owner uid" {
    if (builtin.os.tag != .windows) return error.SkipZigTest;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const dir = std_compat.fs.Dir.wrap(tmp.dir);
    const path = try dir.realpathAlloc(testing.allocator, ".");
    defer testing.allocator.free(path);

    const name = curl_config_prefix ++ hex16 ++ ".tmp";
    try dir.writeFile(.{ .sub_path = name, .data = "secret" });
    try testing.expectEqual(@as(usize, 0), sweepDir(path, std_compat.time.timestamp() + 10 * stale_after_secs, stale_after_secs));
    try dir.access(name, .{});
}
