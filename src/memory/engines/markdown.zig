//! Markdown-based memory — plain files as source of truth.
//!
//! Layout:
//!   workspace/MEMORY.md          — curated long-term memory (core)
//!   workspace/memory/YYYY-MM-DD.md — daily logs (append-only)
//!
//! This backend is append-only: forget() is a no-op to preserve audit trail.

const std = @import("std");
const std_compat = @import("compat");
const fs_compat = @import("../../fs_compat.zig");
const root = @import("../root.zig");
const Memory = root.Memory;
const MemoryCategory = root.MemoryCategory;
const MemoryEntry = root.MemoryEntry;
const log = std.log.scoped(.memory_markdown);

pub const MarkdownMemory = struct {
    workspace_dir: []const u8,
    allocator: std.mem.Allocator,
    owns_self: bool = false,

    const Self = @This();

    pub fn init(allocator: std.mem.Allocator, workspace_dir: []const u8) !Self {
        return Self{
            .workspace_dir = try allocator.dupe(u8, workspace_dir),
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *Self) void {
        self.allocator.free(self.workspace_dir);
    }

    // Parse timestamp from filename (e.g., "2024-03-04-1243.md") or return 0.
    // Supports YYYY-MM-DD, YYYY-MM-DD-HHMM, YYYY-MM-DD-HHMMSS.
    fn parseTimestamp(filename: []const u8) i64 {
        // Skip evergreen names
        if (std.mem.eql(u8, filename, "MEMORY.md") or std.mem.eql(u8, filename, "memory.md")) {
            return 0;
        }

        // Remove .md extension if present
        const name = if (std.mem.endsWith(u8, filename, ".md"))
            filename[0 .. filename.len - 3]
        else
            filename;

        // Parse YYYY-MM-DD[-HHMM[SS]]
        var parts = std.mem.splitScalar(u8, name, '-');
        const year_str = parts.next() orelse return 0;
        const month_str = parts.next() orelse return 0;
        const day_str = parts.next() orelse return 0;
        const time_str = parts.next(); // optional: HHMM or HHMMSS

        const year = std.fmt.parseInt(i16, year_str, 10) catch return 0;
        const month = std.fmt.parseInt(u8, month_str, 10) catch return 0;
        const day = std.fmt.parseInt(u8, day_str, 10) catch return 0;

        // Basic validation
        if (month < 1 or month > 12) return 0;
        if (day < 1 or day > 31) return 0;

        const epoch_day = ymdToEpochDays(year, month, day);
        var total_seconds: i64 = epoch_day * 86400;

        // If time part exists, add hours, minutes, and optional seconds
        if (time_str) |t| {
            if (t.len >= 4) {
                const hour = std.fmt.parseInt(u8, t[0..2], 10) catch 0;
                const minute = std.fmt.parseInt(u8, t[2..4], 10) catch 0;
                total_seconds += @as(i64, @intCast(hour)) * 3600 + @as(i64, @intCast(minute)) * 60;
                if (t.len >= 6) {
                    const second = std.fmt.parseInt(u8, t[4..6], 10) catch 0;
                    total_seconds += @as(i64, @intCast(second));
                }
            }
        }

        return total_seconds;
    }

    // Convert Gregorian Y-M-D to days since 1970-01-01 (epoch day 0) using Julian Day Number.
    fn ymdToEpochDays(year: i16, month: u8, day: u8) i64 {
        var y = @as(i32, @intCast(year));
        var m = @as(i32, @intCast(month));
        if (m <= 2) {
            y -= 1;
            m += 12;
        }
        const era = if (y >= 0) @divTrunc(y, 400) else @divTrunc(y - 399, 400);
        const yoe = @as(u32, @intCast(y - era * 400)); // [0, 399]
        const doy = @as(u32, @intCast(@divTrunc(153 * @as(i32, m - 3) + 2, 5))) + @as(u32, @intCast(day)) - 1; // [0, 365]
        const doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
        const days = era * 146097 + @as(i64, @intCast(doe)) - 719468;
        return days;
    }

    fn corePath(self: *const Self, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/MEMORY.md", .{self.workspace_dir});
    }

    fn rootPath(self: *const Self, allocator: std.mem.Allocator, filename: []const u8) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ self.workspace_dir, filename });
    }

    fn memoryDir(self: *const Self, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/memory", .{self.workspace_dir});
    }

    fn okfDir(self: *const Self, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/okf", .{self.workspace_dir});
    }

    fn dailyPath(self: *const Self, allocator: std.mem.Allocator) ![]u8 {
        const ts = std_compat.time.timestamp();
        const epoch: u64 = @intCast(ts);
        const es = std.time.epoch.EpochSeconds{ .secs = epoch };
        const day = es.getEpochDay().calculateYearDay();
        const md = day.calculateMonthDay();

        return std.fmt.allocPrint(allocator, "{s}/memory/{d:0>4}-{d:0>2}-{d:0>2}.md", .{
            self.workspace_dir,
            day.year,
            @intFromEnum(md.month),
            md.day_index + 1,
        });
    }

    fn ensureDir(path: []const u8) !void {
        if (std_compat.fs.path.dirname(path)) |dir| {
            std_compat.fs.makeDirAbsolute(dir) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => return err,
            };
        }
    }

    fn appendToFile(path: []const u8, content: []const u8, allocator: std.mem.Allocator) !void {
        try ensureDir(path);

        // Open (or create) without truncation and seek to end to append.
        // This avoids the read-concat-rewrite pattern which loses data if
        // the process crashes between truncation and write completion.
        const file = try fs_compat.createPath(path, .{ .truncate = false, .read = true });
        defer file.close();

        const stat = try fs_compat.stat(file);
        const size = stat.size;

        try file.seekTo(size);

        // If the file already has content and doesn't end with a newline,
        // prepend one to keep entries on separate lines.
        if (size > 0) {
            try file.seekTo(size - 1);
            var last_byte: [1]u8 = undefined;
            const n = try file.read(&last_byte);
            if (n == 1 and last_byte[0] != '\n') {
                try file.seekTo(size);
                try file.writeAll("\n");
            } else {
                try file.seekTo(size);
            }
        }

        const line = try std.fmt.allocPrint(allocator, "{s}\n", .{content});
        defer allocator.free(line);
        try file.writeAll(line);
    }

    // Modified: now receives file_timestamp as argument (computed from filename or mtime)
    fn parseEntries(text: []const u8, filename: []const u8, category: MemoryCategory, allocator: std.mem.Allocator, file_timestamp: i64) ![]MemoryEntry {
        var entries: std.ArrayList(MemoryEntry) = .empty;
        errdefer {
            for (entries.items) |*e| e.deinit(allocator);
            entries.deinit(allocator);
        }

        // Convert file_timestamp to string; if file_timestamp is 0, that's fine (unknown)
        const timestamp_str = try std.fmt.allocPrint(allocator, "{d}", .{file_timestamp});
        errdefer allocator.free(timestamp_str);

        var line_idx: usize = 0;
        var iter = std.mem.splitScalar(u8, text, '\n');
        while (iter.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0 or trimmed[0] == '#') {
                continue;
            }

            const clean = if (std.mem.startsWith(u8, trimmed, "- "))
                trimmed[2..]
            else
                trimmed;

            const id = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ filename, line_idx });
            errdefer allocator.free(id);
            const key = try allocator.dupe(u8, id);
            errdefer allocator.free(key);
            const content_dup = try allocator.dupe(u8, clean);
            errdefer allocator.free(content_dup);
            const timestamp = try allocator.dupe(u8, timestamp_str);
            errdefer allocator.free(timestamp);

            const cat = switch (category) {
                .custom => |name| MemoryCategory{ .custom = try allocator.dupe(u8, name) },
                else => category,
            };

            try entries.append(allocator, MemoryEntry{
                .id = id,
                .key = key,
                .content = content_dup,
                .category = cat,
                .timestamp = timestamp,
                .session_id = null,
            });

            line_idx += 1;
        }

        // Free the template timestamp string; each entry has its own copy.
        allocator.free(timestamp_str);

        return entries.toOwnedSlice(allocator);
    }

    // ── OKF (Open Knowledge Format) ingest ───────────────────────────
    //
    // OKF v0.1 (Google Cloud, 2026): a bundle is a directory of markdown files
    // where ONE file == ONE concept, each with YAML frontmatter. The only
    // required frontmatter field is `type`; reserved optionals are `title`,
    // `description`, `resource`, `tags`, `timestamp`. This is read-only ingest:
    // we map a concept onto a single MemoryEntry. `tags`/`resource` are not
    // modelled (no MemoryEntry field) and are deliberately ignored.

    // True if a frontmatter value is a YAML block-scalar indicator: `|` or `>`,
    // optionally followed by a single chomping/indentation modifier (`-`, `+`,
    // or a digit). We do not parse block scalars; this just detects them.
    fn isBlockScalarIndicator(value: []const u8) bool {
        if (value.len == 0 or value.len > 2) return false;
        if (value[0] != '|' and value[0] != '>') return false;
        if (value.len == 1) return true;
        return value[1] == '-' or value[1] == '+' or std.ascii.isDigit(value[1]);
    }

    // Strip surrounding matching single/double quotes from a frontmatter value.
    fn stripQuotes(value: []const u8) []const u8 {
        if (value.len >= 2) {
            const first = value[0];
            const last = value[value.len - 1];
            if ((first == '"' and last == '"') or (first == '\'' and last == '\'')) {
                return value[1 .. value.len - 1];
            }
        }
        return value;
    }

    // Parse a single OKF concept file into one MemoryEntry.
    //
    // Returns null (not an error) when the file is not an OKF concept: no
    // leading `---` frontmatter, or frontmatter without the required `type`.
    // `rel_path` is the concept identity (e.g. "okf/metrics/wau.md") and the
    // returned entry's `id`. `file_mtime_secs` is the timestamp fallback when
    // frontmatter omits `timestamp`.
    fn parseOkfConcept(
        text: []const u8,
        rel_path: []const u8,
        allocator: std.mem.Allocator,
        file_mtime_secs: i64,
    ) !?MemoryEntry {
        // Strip a leading UTF-8 BOM, if present.
        var body_text = text;
        if (std.mem.startsWith(u8, body_text, "\xEF\xBB\xBF")) {
            body_text = body_text[3..];
        }

        // Frontmatter must start with a line that is exactly `---` (tolerating a
        // trailing CR). Scan line-by-line so we can locate the closing `---`.
        var line_it = std.mem.splitScalar(u8, body_text, '\n');
        const first_line_raw = line_it.next() orelse return null;
        const first_line = std.mem.trimEnd(u8, first_line_raw, "\r");
        if (!std.mem.eql(u8, first_line, "---")) return null;

        // Collect frontmatter fields until the closing `---`.
        var type_val: ?[]const u8 = null;
        var title_val: ?[]const u8 = null;
        var description_val: ?[]const u8 = null;
        var timestamp_val: ?[]const u8 = null;
        var found_close = false;
        // Byte offset where the body (post-frontmatter) begins.
        var body_start: usize = body_text.len;

        // When a recognized field uses a YAML block scalar (`key: |` / `key: >`),
        // its value spans following indented lines. We do not parse block
        // scalars; we skip those continuation lines so they are not misread as
        // further `key: value` pairs (which would corrupt other fields).
        var skipping_block = false;
        while (line_it.next()) |raw_line| {
            const line = std.mem.trimEnd(u8, raw_line, "\r");
            if (std.mem.eql(u8, line, "---")) {
                found_close = true;
                // splitScalar consumed up to and including this line's '\n';
                // `line_it.index` points just past it (or null at EOF).
                body_start = line_it.index orelse body_text.len;
                break;
            }

            // Inside a block scalar: indented (or blank) lines are continuation
            // and are skipped; the first non-indented, non-blank line ends it.
            if (skipping_block) {
                if (line.len == 0 or line[0] == ' ' or line[0] == '\t') continue;
                skipping_block = false;
            }

            const trimmed = std.mem.trim(u8, line, " \t");
            if (trimmed.len == 0 or trimmed[0] == '#') continue;

            // Split on the FIRST ':' so values may themselves contain ':'.
            const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse continue;
            const key = std.mem.trim(u8, trimmed[0..colon], " \t");
            const value = stripQuotes(std.mem.trim(u8, trimmed[colon + 1 ..], " \t"));

            // Bare `|` / `>` (optionally with a chomping `+`/`-`) is a block
            // scalar indicator, not a real value. Treat the field as absent and
            // skip its indented block rather than capturing the literal "|".
            if (isBlockScalarIndicator(value)) {
                skipping_block = true;
                continue;
            }

            if (std.mem.eql(u8, key, "type")) {
                type_val = value;
            } else if (std.mem.eql(u8, key, "title")) {
                title_val = value;
            } else if (std.mem.eql(u8, key, "description")) {
                description_val = value;
            } else if (std.mem.eql(u8, key, "timestamp")) {
                timestamp_val = value;
            }
            // tags, resource, and any other producer fields are ignored.
        }

        // A frontmatter block with no closing `---` is not a valid concept.
        if (!found_close) return null;

        // `type` is required by OKF. Surface its absence but do not fail the
        // whole scan — this file simply is not ingested. An empty value
        // (`type:` or `type: ""`) is treated the same as missing.
        const type_str = type_val orelse "";
        if (type_str.len == 0) {
            log.debug("OKF concept missing required `type`, skipping: {s}", .{rel_path});
            return null;
        }

        // Choose content: body after the closing `---`, else `description`,
        // else the title, else the type. An OKF concept always carries SOME
        // text so it stays reachable by keyword recall (which scans content
        // only); a content-less entry would occupy a slot it can never match.
        const raw_body = std.mem.trim(u8, body_text[body_start..], " \t\r\n");
        const content_src = if (raw_body.len > 0)
            raw_body
        else if (description_val) |d|
            d
        else if (title_val) |t|
            t
        else
            type_str;

        // Build the entry with strict ownership: every returned slice is duped
        // so it survives the input `text`/`rel_path` buffers being freed, and is
        // freeable by MemoryEntry.deinit. errdefer unwinds on any later failure.
        const id = try allocator.dupe(u8, rel_path);
        errdefer allocator.free(id);

        const key_src = title_val orelse rel_path;
        const key = try allocator.dupe(u8, key_src);
        errdefer allocator.free(key);

        const content = try allocator.dupe(u8, content_src);
        errdefer allocator.free(content);

        // Downstream retrieval does parseInt(timestamp) catch 0, so a non-integer
        // OKF timestamp (e.g. ISO-8601, which OKF permits) would silently sort as
        // epoch 0. Only honor an integer `timestamp`; otherwise fall back to mtime.
        const timestamp = blk: {
            if (timestamp_val) |ts| {
                if (std.fmt.parseInt(i64, ts, 10)) |_| {
                    break :blk try allocator.dupe(u8, ts);
                } else |_| {}
            }
            break :blk try std.fmt.allocPrint(allocator, "{d}", .{file_mtime_secs});
        };
        errdefer allocator.free(timestamp);

        // OKF concepts are always a namespaced custom category: an OKF
        // `type: daily` must NOT alias the runtime's builtin .daily memory, so
        // it never collides with the agent's own MEMORY.md / daily logs.
        const category = MemoryCategory{
            .custom = try std.fmt.allocPrint(allocator, "okf:{s}", .{type_str}),
        };

        return MemoryEntry{
            .id = id,
            .key = key,
            .content = content,
            .category = category,
            .timestamp = timestamp,
            .session_id = null,
        };
    }

    // Maximum directory nesting walked under okf/. OKF bundles are shallow
    // (datasets/, tables/, metrics/); this also bounds runaway recursion since
    // we intentionally do not follow symlinks or dedup by realpath.
    const okf_max_depth: usize = 8;

    // Recursively ingest every OKF concept under `abs_dir` into `out`.
    // `rel_prefix` is the path-identity prefix (starts at "okf"). Missing dirs,
    // unreadable files, and oversize files are skipped, never fatal — a bad
    // bundle file must not sink the whole memory read.
    fn ingestOkfDir(
        self: *Self,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(MemoryEntry),
        abs_dir: []const u8,
        rel_prefix: []const u8,
        depth: usize,
    ) !void {
        if (depth > okf_max_depth) return;

        var dir = fs_compat.openDirPath(abs_dir, .{ .iterate = true }) catch return;
        defer dir.close();

        var it = dir.iterate();
        // A bad bundle file must never sink the whole memory read; iteration
        // errors end this directory rather than propagating out of readAllEntries.
        while (it.next() catch null) |entry| {
            // `entry.name` is only valid until the next it.next(); any path we
            // keep must be built (and duped) before continuing the loop.
            //
            // Some filesystems (NFS/overlay) report .unknown for every dirent;
            // treat .unknown as "could be either" and let the open/stat below
            // sort it out, mirroring the daily-log loop's tolerance.
            const kind = entry.kind;
            const maybe_dir = kind == .directory or kind == .unknown;
            const maybe_file = kind == .file or kind == .unknown;

            if (maybe_dir) {
                const child_abs = std.fmt.allocPrint(allocator, "{s}/{s}", .{ abs_dir, entry.name }) catch continue;
                defer allocator.free(child_abs);
                const child_rel = std.fmt.allocPrint(allocator, "{s}/{s}", .{ rel_prefix, entry.name }) catch continue;
                defer allocator.free(child_rel);
                // openDirPath inside the recursive call returns/`catch`es on a
                // non-directory, so an .unknown regular file is harmlessly a no-op
                // here and is then handled by the maybe_file branch below.
                self.ingestOkfDir(allocator, out, child_abs, child_rel, depth + 1) catch {};
            }

            if (maybe_file) {
                if (!std.mem.endsWith(u8, entry.name, ".md")) continue;

                const fpath = std.fmt.allocPrint(allocator, "{s}/{s}", .{ abs_dir, entry.name }) catch continue;
                defer allocator.free(fpath);

                const file = fs_compat.openPath(fpath, .{}) catch continue;
                defer file.close();
                const st = fs_compat.stat(file) catch continue;
                // readToEndAlloc raises StreamTooLong (never truncates) past
                // the cap; `catch continue` skips oversize/unreadable files.
                const content = file.readToEndAlloc(allocator, 1024 * 1024) catch continue;
                defer allocator.free(content);

                const rel_path = std.fmt.allocPrint(allocator, "{s}/{s}", .{ rel_prefix, entry.name }) catch continue;
                defer allocator.free(rel_path);

                const mtime_secs: i64 = @intCast(@divTrunc(st.mtime, std.time.ns_per_s));
                const parsed = parseOkfConcept(content, rel_path, allocator, mtime_secs) catch continue;
                if (parsed) |okf_entry| {
                    // append owns the entry on success; free it if append fails
                    // (OOM) so it is not leaked.
                    out.append(allocator, okf_entry) catch {
                        okf_entry.deinit(allocator);
                        continue;
                    };
                }
            }
        }
    }

    fn readAllEntries(self: *Self, allocator: std.mem.Allocator) ![]MemoryEntry {
        var all: std.ArrayList(MemoryEntry) = .empty;
        errdefer {
            for (all.items) |*e| e.deinit(allocator);
            all.deinit(allocator);
        }

        var seen_root_paths: std.StringHashMapUnmanaged(void) = .empty;
        defer {
            var key_it = seen_root_paths.keyIterator();
            while (key_it.next()) |key| allocator.free(key.*);
            seen_root_paths.deinit(allocator);
        }

        const root_candidates = [_]struct {
            filename: []const u8,
            label: []const u8,
        }{
            .{ .filename = "MEMORY.md", .label = "MEMORY" },
            .{ .filename = "memory.md", .label = "memory" },
        };

        for (root_candidates) |candidate| {
            const root_path = try self.rootPath(allocator, candidate.filename);
            defer allocator.free(root_path);

            // Open file, get its stat, then read content in one go.
            const file = fs_compat.openPath(root_path, .{}) catch continue;
            defer file.close();
            const stat = fs_compat.stat(file) catch continue;
            const content = file.readToEndAlloc(allocator, 1024 * 1024) catch continue;
            defer allocator.free(content);

            const canonical = std_compat.fs.realpathAlloc(allocator, root_path) catch
                try allocator.dupe(u8, root_path);
            errdefer allocator.free(canonical);
            if (seen_root_paths.contains(canonical)) {
                allocator.free(canonical);
                continue;
            }
            try seen_root_paths.put(allocator, canonical, {});

            // Resolve timestamp: parse from filename, else use file mtime (converted to seconds).
            const file_timestamp = blk: {
                const parsed = parseTimestamp(candidate.filename);
                if (parsed != 0) {
                    break :blk parsed;
                } else {
                    break :blk @as(i64, @intCast(@divTrunc(stat.mtime, std.time.ns_per_s)));
                }
            };

            const entries = try parseEntries(content, candidate.label, .core, allocator, file_timestamp);
            defer allocator.free(entries);
            for (entries) |e| try all.append(allocator, e);
        }

        const md = try self.memoryDir(allocator);
        defer allocator.free(md);
        if (fs_compat.openDirPath(md, .{ .iterate = true })) |*dir_handle| {
            var dir = dir_handle.*;
            defer dir.close();
            var it = dir.iterate();
            while (try it.next()) |entry| {
                if (!std.mem.endsWith(u8, entry.name, ".md")) continue;
                const fpath = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ md, entry.name });
                defer allocator.free(fpath);

                const file = fs_compat.openPath(fpath, .{}) catch continue;
                defer file.close();
                const stat = fs_compat.stat(file) catch continue;
                const content = file.readToEndAlloc(allocator, 1024 * 1024) catch continue;
                defer allocator.free(content);

                const fname = entry.name[0 .. entry.name.len - 3];
                const file_timestamp = blk: {
                    const parsed = parseTimestamp(entry.name);
                    if (parsed != 0) {
                        break :blk parsed;
                    } else {
                        break :blk @as(i64, @intCast(@divTrunc(stat.mtime, std.time.ns_per_s)));
                    }
                };

                const entries = try parseEntries(content, fname, .daily, allocator, file_timestamp);
                defer allocator.free(entries);
                for (entries) |e| try all.append(allocator, e);
            }
        } else |_| {}

        // Third source: optional OKF bundle under workspace/okf/ (read-only).
        const okf_dir = try self.okfDir(allocator);
        defer allocator.free(okf_dir);
        try self.ingestOkfDir(allocator, &all, okf_dir, "okf", 0);

        return all.toOwnedSlice(allocator);
    }

    // ── Memory vtable impl ────────────────────────────────────────

    fn implName(_: *anyopaque) []const u8 {
        return "markdown";
    }

    fn implStore(ptr: *anyopaque, key: []const u8, content: []const u8, category: MemoryCategory, _: ?[]const u8) anyerror!void {
        const self_: *Self = @ptrCast(@alignCast(ptr));
        const entry_text = try std.fmt.allocPrint(self_.allocator, "- **{s}**: {s}", .{ key, content });
        defer self_.allocator.free(entry_text);

        const path = switch (category) {
            .core => try self_.corePath(self_.allocator),
            else => try self_.dailyPath(self_.allocator),
        };
        defer self_.allocator.free(path);

        try appendToFile(path, entry_text, self_.allocator);
    }

    fn implRecall(ptr: *anyopaque, allocator: std.mem.Allocator, query: []const u8, limit: usize, _: ?[]const u8) anyerror![]MemoryEntry {
        const self_: *Self = @ptrCast(@alignCast(ptr));

        const all = try self_.readAllEntries(allocator);
        defer allocator.free(all);

        const query_lower = try std.ascii.allocLowerString(allocator, query);
        defer allocator.free(query_lower);

        var keywords: std.ArrayList([]const u8) = .empty;
        defer keywords.deinit(allocator);
        var kw_iter = std.mem.tokenizeAny(u8, query_lower, " \t\n\r");
        while (kw_iter.next()) |word| {
            if (keywords.items.len >= root.query_expansion.MAX_RECALL_QUERY_TOKENS) break;
            try keywords.append(allocator, word);
        }

        if (keywords.items.len == 0) {
            for (all) |*e| @constCast(e).deinit(allocator);
            return allocator.alloc(MemoryEntry, 0);
        }

        var scored: std.ArrayList(MemoryEntry) = .empty;
        errdefer {
            for (scored.items) |*e| e.deinit(allocator);
            scored.deinit(allocator);
        }

        for (all) |*entry_ptr| {
            var entry = entry_ptr.*;
            const content_lower = try std.ascii.allocLowerString(allocator, entry.content);
            defer allocator.free(content_lower);

            var matched: usize = 0;
            for (keywords.items) |kw| {
                if (std.mem.indexOf(u8, content_lower, kw) != null) matched += 1;
            }

            if (matched > 0) {
                const score: f64 = @as(f64, @floatFromInt(matched)) / @as(f64, @floatFromInt(keywords.items.len));
                entry.score = score;
                try scored.append(allocator, entry);
            } else {
                @constCast(entry_ptr).deinit(allocator);
            }
        }

        std.mem.sort(MemoryEntry, scored.items, {}, struct {
            fn lessThan(_: void, a: MemoryEntry, b: MemoryEntry) bool {
                return (b.score orelse 0) < (a.score orelse 0);
            }
        }.lessThan);

        if (scored.items.len > limit) {
            for (scored.items[limit..]) |*e| e.deinit(allocator);
            scored.shrinkRetainingCapacity(limit);
        }

        return scored.toOwnedSlice(allocator);
    }

    fn implGet(ptr: *anyopaque, allocator: std.mem.Allocator, key: []const u8) anyerror!?MemoryEntry {
        const self_: *Self = @ptrCast(@alignCast(ptr));

        const all = try self_.readAllEntries(allocator);
        defer allocator.free(all);

        var found: ?MemoryEntry = null;
        for (all) |*entry_ptr| {
            const entry = entry_ptr.*;
            const matches = blk: {
                if (std.mem.eql(u8, entry.key, key)) break :blk true;

                const trimmed = std.mem.trim(u8, entry.content, " \t\r");
                if (std.mem.startsWith(u8, trimmed, "**")) {
                    const rest = trimmed[2..];
                    if (std.mem.indexOf(u8, rest, "**:")) |suffix| {
                        if (suffix > 0 and std.mem.eql(u8, rest[0..suffix], key)) {
                            break :blk true;
                        }
                    }
                }

                break :blk std.mem.indexOf(u8, entry.content, key) != null;
            };

            if (matches) {
                if (found) |*prev| prev.deinit(allocator);
                found = entry;
            } else {
                @constCast(entry_ptr).deinit(allocator);
            }
        }

        return found;
    }

    fn implGetScoped(ptr: *anyopaque, allocator: std.mem.Allocator, key: []const u8, _: ?[]const u8) anyerror!?MemoryEntry {
        return implGet(ptr, allocator, key);
    }

    fn implList(ptr: *anyopaque, allocator: std.mem.Allocator, category: ?MemoryCategory, _: ?[]const u8) anyerror![]MemoryEntry {
        const self_: *Self = @ptrCast(@alignCast(ptr));

        const all = try self_.readAllEntries(allocator);
        defer allocator.free(all);

        if (category == null) {
            const result = try allocator.alloc(MemoryEntry, all.len);
            @memcpy(result, all);
            return result;
        }

        var filtered: std.ArrayList(MemoryEntry) = .empty;
        errdefer {
            for (filtered.items) |*e| e.deinit(allocator);
            filtered.deinit(allocator);
        }

        for (all) |*entry_ptr| {
            var entry = entry_ptr.*;
            if (entry.category.eql(category.?)) {
                try filtered.append(allocator, entry);
            } else {
                @constCast(entry_ptr).deinit(allocator);
            }
        }

        return filtered.toOwnedSlice(allocator);
    }

    fn implListPaged(ptr: *anyopaque, allocator: std.mem.Allocator, category: ?MemoryCategory, _: ?[]const u8, limit: usize, offset: usize) anyerror![]MemoryEntry {
        const self_: *Self = @ptrCast(@alignCast(ptr));

        const all = try self_.readAllEntries(allocator);
        defer allocator.free(all);

        var paged: std.ArrayList(MemoryEntry) = .empty;
        errdefer {
            for (paged.items) |*e| e.deinit(allocator);
            paged.deinit(allocator);
        }

        var skipped: usize = 0;
        for (all) |*entry_ptr| {
            const entry = entry_ptr.*;
            if (category) |cat| {
                if (!entry.category.eql(cat)) {
                    entry_ptr.deinit(allocator);
                    continue;
                }
            }
            if (skipped < offset) {
                skipped += 1;
                entry_ptr.deinit(allocator);
                continue;
            }
            if (paged.items.len < limit) {
                try paged.append(allocator, entry);
            } else {
                entry_ptr.deinit(allocator);
            }
        }

        return paged.toOwnedSlice(allocator);
    }

    fn implForget(_: *anyopaque, _: []const u8) anyerror!bool {
        return false;
    }

    fn implForgetScoped(_: *anyopaque, _: []const u8, _: ?[]const u8) anyerror!bool {
        return false;
    }

    fn implCount(ptr: *anyopaque) anyerror!usize {
        const self_: *Self = @ptrCast(@alignCast(ptr));
        const all = try self_.readAllEntries(self_.allocator);
        defer {
            for (all) |*entry| {
                @constCast(entry).deinit(self_.allocator);
            }
            self_.allocator.free(all);
        }
        return all.len;
    }

    fn implHealthCheck(_: *anyopaque) bool {
        return true;
    }

    fn implDeinit(ptr: *anyopaque) void {
        const self_: *Self = @ptrCast(@alignCast(ptr));
        self_.deinit();
        if (self_.owns_self) {
            self_.allocator.destroy(self_);
        }
    }

    const vtable = Memory.VTable{
        .name = &implName,
        .store = &implStore,
        .recall = &implRecall,
        .get = &implGet,
        .getScoped = &implGetScoped,
        .list = &implList,
        .listPaged = &implListPaged,
        .forget = &implForget,
        .forgetScoped = &implForgetScoped,
        .count = &implCount,
        .healthCheck = &implHealthCheck,
        .deinit = &implDeinit,
    };

    pub fn memory(self: *Self) Memory {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable,
        };
    }
};

// ── Tests ──────────────────────────────────────────────────────────

test "markdown forget always returns false" {
    var mem = try MarkdownMemory.init(std.testing.allocator, "/tmp/nullclaw-test-md-forget");
    defer mem.deinit();
    const m = mem.memory();

    // Multiple forget calls all return false
    try std.testing.expect(!(try m.forget("key1")));
    try std.testing.expect(!(try m.forget("key2")));
    try std.testing.expect(!(try m.forget("")));
}

test "markdown parseEntries skips empty lines" {
    const text = "line one\n\n\nline two\n";
    const entries = try MarkdownMemory.parseEntries(text, "test", .core, std.testing.allocator, 0);
    defer {
        for (entries) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(entries);
    }
    try std.testing.expectEqual(@as(usize, 2), entries.len);
    try std.testing.expectEqualStrings("line one", entries[0].content);
    try std.testing.expectEqualStrings("line two", entries[1].content);
}

test "markdown parseEntries skips headings" {
    const text = "# Heading\nContent under heading\n## Sub\nMore content";
    const entries = try MarkdownMemory.parseEntries(text, "test", .core, std.testing.allocator, 0);
    defer {
        for (entries) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(entries);
    }
    try std.testing.expectEqual(@as(usize, 2), entries.len);
    try std.testing.expectEqualStrings("Content under heading", entries[0].content);
    try std.testing.expectEqualStrings("More content", entries[1].content);
}

test "markdown parseEntries strips bullet prefix" {
    const text = "- Item one\n- Item two\nPlain line";
    const entries = try MarkdownMemory.parseEntries(text, "test", .core, std.testing.allocator, 0);
    defer {
        for (entries) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(entries);
    }
    try std.testing.expectEqual(@as(usize, 3), entries.len);
    try std.testing.expectEqualStrings("Item one", entries[0].content);
    try std.testing.expectEqualStrings("Item two", entries[1].content);
    try std.testing.expectEqualStrings("Plain line", entries[2].content);
}

test "markdown parseEntries generates sequential ids" {
    const text = "a\nb\nc";
    const entries = try MarkdownMemory.parseEntries(text, "myfile", .core, std.testing.allocator, 0);
    defer {
        for (entries) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(entries);
    }
    try std.testing.expectEqual(@as(usize, 3), entries.len);
    try std.testing.expectEqualStrings("myfile:0", entries[0].id);
    try std.testing.expectEqualStrings("myfile:1", entries[1].id);
    try std.testing.expectEqualStrings("myfile:2", entries[2].id);
}

test "markdown parseEntries empty text returns empty" {
    const entries = try MarkdownMemory.parseEntries("", "test", .core, std.testing.allocator, 0);
    defer std.testing.allocator.free(entries);
    try std.testing.expectEqual(@as(usize, 0), entries.len);
}

test "markdown parseEntries only headings returns empty" {
    const text = "# Heading\n## Another\n### Third";
    const entries = try MarkdownMemory.parseEntries(text, "test", .core, std.testing.allocator, 0);
    defer std.testing.allocator.free(entries);
    try std.testing.expectEqual(@as(usize, 0), entries.len);
}

test "markdown parseEntries preserves category" {
    const text = "content";
    const entries = try MarkdownMemory.parseEntries(text, "test", .daily, std.testing.allocator, 0);
    defer {
        for (entries) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(entries);
    }
    try std.testing.expectEqual(@as(usize, 1), entries.len);
    try std.testing.expect(entries[0].category.eql(.daily));
}

test "markdown accepts session_id param" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    // session_id is accepted but ignored by markdown backend
    try m.store("sess_key", "session data", .core, "session-123");

    const recalled = try m.recall(std.testing.allocator, "session", 10, "session-123");
    defer {
        for (recalled) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(recalled);
    }

    const listed = try m.list(std.testing.allocator, null, "session-123");
    defer {
        for (listed) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(listed);
    }
}

test "markdown getScoped returns entry inside isolated workspace" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    try m.store("scoped_key", "session data", .core, "session-123");

    const entry = (try m.getScoped(std.testing.allocator, "scoped_key", "session-123")).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.indexOf(u8, entry.content, "session data") != null);
}

test "markdown reads memory.md when MEMORY.md is absent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try @import("compat").fs.Dir.wrap(tmp.dir).writeFile(.{
        .sub_path = "memory.md",
        .data = "- legacy-memory-entry",
    });
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    const recalled = try m.recall(std.testing.allocator, "legacy", 10, null);
    defer {
        for (recalled) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(recalled);
    }

    try std.testing.expectEqual(@as(usize, 1), recalled.len);
    try std.testing.expect(std.mem.indexOf(u8, recalled[0].content, "legacy-memory-entry") != null);
}

test "markdown reads both MEMORY.md and memory.md when distinct" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try @import("compat").fs.Dir.wrap(tmp.dir).writeFile(.{
        .sub_path = "MEMORY.md",
        .data = "- primary-entry",
    });

    var has_distinct_case_files = true;
    const alt = @import("compat").fs.Dir.wrap(tmp.dir).createFile("memory.md", .{ .exclusive = true }) catch |err| switch (err) {
        error.PathAlreadyExists => blk: {
            has_distinct_case_files = false;
            break :blk null;
        },
        else => return err,
    };
    if (alt) |f| {
        defer f.close();
        try f.writeAll("- alt-entry");
    }

    if (!has_distinct_case_files) return;

    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    const listed = try m.list(std.testing.allocator, .core, null);
    defer {
        for (listed) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(listed);
    }

    var found_primary = false;
    var found_alt = false;
    for (listed) |entry| {
        if (std.mem.indexOf(u8, entry.content, "primary-entry") != null) found_primary = true;
        if (std.mem.indexOf(u8, entry.content, "alt-entry") != null) found_alt = true;
    }

    try std.testing.expect(found_primary);
    try std.testing.expect(found_alt);
}

test "markdown get returns latest matching entry for duplicate key" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    try m.store("dup_key", "old", .core, null);
    try m.store("dup_key", "new", .core, null);

    const entry = (try m.get(std.testing.allocator, "dup_key")).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expect(std.mem.indexOf(u8, entry.content, "new") != null);
}

// ── Additional timestamp tests ──────────────────────────────────────

test "markdown parseTimestamp parses YYYY-MM-DD" {
    const ts = MarkdownMemory.parseTimestamp("2024-03-04.md");
    // Should be some valid epoch (we don't assert exact value, just >0)
    try std.testing.expect(ts > 0);
}

test "markdown parseTimestamp parses YYYY-MM-DD-HHMM" {
    const ts = MarkdownMemory.parseTimestamp("2024-03-04-1243.md");
    try std.testing.expect(ts > 0);
}

test "markdown parseTimestamp parses YYYY-MM-DD-HHMMSS" {
    const ts = MarkdownMemory.parseTimestamp("2024-03-04-124530.md");
    try std.testing.expect(ts > 0);
}

test "markdown parseTimestamp returns 0 for MEMORY.md" {
    try std.testing.expectEqual(@as(i64, 0), MarkdownMemory.parseTimestamp("MEMORY.md"));
    try std.testing.expectEqual(@as(i64, 0), MarkdownMemory.parseTimestamp("memory.md"));
}

test "markdown parseTimestamp returns 0 for malformed" {
    try std.testing.expectEqual(@as(i64, 0), MarkdownMemory.parseTimestamp("not-a-date.md"));
    try std.testing.expectEqual(@as(i64, 0), MarkdownMemory.parseTimestamp("2024-13-01.md")); // invalid month
}

// ── OKF (parseOkfConcept) tests ──────────────────────────────────────

// Helper: assert `slice` does NOT point inside `[buf.ptr, buf.ptr+buf.len)`,
// proving it was duplicated rather than aliased into the input buffer.
fn expectNotAliased(slice: []const u8, buf: []const u8) !void {
    const s = @intFromPtr(slice.ptr);
    const lo = @intFromPtr(buf.ptr);
    const hi = lo + buf.len;
    try std.testing.expect(s < lo or s >= hi);
}

test "parseOkfConcept maps full frontmatter to entry fields" {
    const text =
        "---\n" ++
        "type: note\n" ++
        "title: Weekly Active Users\n" ++
        "description: a metric\n" ++
        "timestamp: 1700000000\n" ++
        "---\n" ++
        "WAU is computed over a rolling 7-day window.\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/metrics/wau.md", std.testing.allocator, 42)).?;
    defer entry.deinit(std.testing.allocator);

    try std.testing.expectEqualStrings("okf/metrics/wau.md", entry.id);
    try std.testing.expectEqualStrings("Weekly Active Users", entry.key);
    try std.testing.expectEqualStrings("WAU is computed over a rolling 7-day window.", entry.content);
    try std.testing.expectEqualStrings("1700000000", entry.timestamp);
    try std.testing.expect(entry.category.eql(.{ .custom = "okf:note" }));
}

test "parseOkfConcept returns null without frontmatter" {
    const text = "Just some plain markdown.\nNo frontmatter here.\n";
    const result = try MarkdownMemory.parseOkfConcept(text, "okf/plain.md", std.testing.allocator, 0);
    try std.testing.expect(result == null);
}

test "parseOkfConcept rejects non-exact opener line" {
    // The opener must be a line that is EXACTLY `---`. A first line that merely
    // starts with `---` (e.g. `---abc`) is NOT a frontmatter open → null.
    const text = "---abc\ntype: note\n---\nbody\n";
    const result = try MarkdownMemory.parseOkfConcept(text, "okf/notexact.md", std.testing.allocator, 0);
    try std.testing.expect(result == null);
}

test "parseOkfConcept returns null when type missing" {
    const text =
        "---\n" ++
        "title: Has Title But No Type\n" ++
        "---\n" ++
        "body\n";
    const result = try MarkdownMemory.parseOkfConcept(text, "okf/notype.md", std.testing.allocator, 0);
    try std.testing.expect(result == null);
}

test "parseOkfConcept returns null when type empty" {
    // `type:` with an empty value is treated the same as a missing type.
    const text = "---\ntype:\ntitle: T\n---\nbody\n";
    const result = try MarkdownMemory.parseOkfConcept(text, "okf/emptytype.md", std.testing.allocator, 0);
    try std.testing.expect(result == null);
}

test "parseOkfConcept only-type fills defaults" {
    const text =
        "---\n" ++
        "type: note\n" ++
        "---\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/bare.md", std.testing.allocator, 99)).?;
    defer entry.deinit(std.testing.allocator);

    try std.testing.expectEqualStrings("okf/bare.md", entry.key); // title falls back to rel_path
    try std.testing.expect(entry.category.eql(.{ .custom = "okf:note" }));
    try std.testing.expectEqualStrings("note", entry.content); // no body/description/title -> falls back to type
    try std.testing.expectEqualStrings("99", entry.timestamp); // mtime fallback
}

test "parseOkfConcept dupes custom category name" {
    // Build the input on the heap and keep it alive: the ownership check is a
    // pointer-range assertion, NOT a use-after-free.
    const text = try std.testing.allocator.dupe(u8, "---\ntype: runbook\n---\nrestart the service\n");
    defer std.testing.allocator.free(text);

    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/r.md", std.testing.allocator, 0)).?;
    defer entry.deinit(std.testing.allocator);

    try std.testing.expect(entry.category == .custom);
    try std.testing.expectEqualStrings("okf:runbook", entry.category.custom); // namespaced
    // The custom name must be a fresh allocation, not a slice into `text`.
    try expectNotAliased(entry.category.custom, text);
}

test "parseOkfConcept owns all returned slices" {
    const text = try std.testing.allocator.dupe(u8, "---\ntype: note\ntitle: T\ntimestamp: 123\n---\nthe body\n");
    defer std.testing.allocator.free(text);
    const rel_path = try std.testing.allocator.dupe(u8, "okf/owned.md");
    defer std.testing.allocator.free(rel_path);

    var entry = (try MarkdownMemory.parseOkfConcept(text, rel_path, std.testing.allocator, 0)).?;
    defer entry.deinit(std.testing.allocator);

    // Every slice freed by MemoryEntry.deinit must be owned (outside both inputs).
    inline for (.{ "id", "key", "content", "timestamp" }) |field| {
        try expectNotAliased(@field(entry, field), text);
        try expectNotAliased(@field(entry, field), rel_path);
    }
}

test "parseOkfConcept uses description when body empty" {
    const text =
        "---\n" ++
        "type: note\n" ++
        "description: fallback content\n" ++
        "---\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/d.md", std.testing.allocator, 0)).?;
    defer entry.deinit(std.testing.allocator);

    try std.testing.expectEqualStrings("fallback content", entry.content);
}

test "parseOkfConcept honors explicit timestamp" {
    const text = "---\ntype: note\ntimestamp: 1700000000\n---\nbody\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/t.md", std.testing.allocator, 555)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("1700000000", entry.timestamp);
}

test "parseOkfConcept falls back timestamp to mtime" {
    const text = "---\ntype: note\n---\nbody\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/t2.md", std.testing.allocator, 555)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("555", entry.timestamp);
}

test "parseOkfConcept strips quotes and splits on first colon" {
    const text = "---\ntype: note\ntitle: \"a: b\"\n---\nbody\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/q.md", std.testing.allocator, 0)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("a: b", entry.key);
}

test "parseOkfConcept ignores comments blanks tags and resource" {
    const text =
        "---\n" ++
        "# a comment\n" ++
        "\n" ++
        "type: note\n" ++
        "title: Clean\n" ++
        "tags: alpha, beta\n" ++
        "resource: https://example.com/x\n" ++
        "\n" ++
        "---\n" ++
        "real body\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/c.md", std.testing.allocator, 7)).?;
    defer entry.deinit(std.testing.allocator);

    // Exact field shape: ignored fields must not perturb anything.
    try std.testing.expectEqualStrings("Clean", entry.key);
    try std.testing.expectEqualStrings("real body", entry.content);
    try std.testing.expectEqualStrings("7", entry.timestamp);
    try std.testing.expect(entry.category.eql(.{ .custom = "okf:note" }));
    // tags/resource values must not leak into content.
    try std.testing.expect(std.mem.indexOf(u8, entry.content, "alpha") == null);
    try std.testing.expect(std.mem.indexOf(u8, entry.content, "example.com") == null);
}

test "parseOkfConcept recognizes BOM and CRLF frontmatter" {
    const text = "\xEF\xBB\xBF---\r\ntype: note\r\ntitle: T\r\n---\r\nbody line\r\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/bom.md", std.testing.allocator, 0)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("T", entry.key);
    try std.testing.expectEqualStrings("body line", entry.content);
    try std.testing.expect(entry.category.eql(.{ .custom = "okf:note" }));
}

test "parseOkfConcept namespaces type to avoid builtin collision" {
    // An OKF `type: core` must NOT become the runtime's builtin .core category —
    // it is namespaced as okf:core so external concepts never merge with the
    // agent's own MEMORY.md / daily logs.
    const text = "---\ntype: core\n---\nbody\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/core.md", std.testing.allocator, 0)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expect(!entry.category.eql(.core));
    try std.testing.expect(entry.category.eql(.{ .custom = "okf:core" }));
}

test "parseOkfConcept empty concept gets nonempty content" {
    // type-only concept (no body/description/title) must still carry text so
    // keyword recall can match it; content falls back to the type.
    const text = "---\ntype: note\n---\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/empty.md", std.testing.allocator, 0)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expect(entry.content.len > 0);
    try std.testing.expectEqualStrings("note", entry.content);
}

test "parseOkfConcept skips block scalar without corrupting fields" {
    // `description: |` block scalar: we don't parse it, but its indented
    // continuation lines must not be misread as further keys, and `title` after
    // it must still be captured.
    const text = "---\ntype: note\ndescription: |\n  line one\n  line two\ntitle: Real Title\n---\nbody here\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/block.md", std.testing.allocator, 0)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("Real Title", entry.key);
    try std.testing.expectEqualStrings("body here", entry.content);
    try std.testing.expect(entry.category.eql(.{ .custom = "okf:note" }));
}

test "parseOkfConcept ignores non-integer timestamp" {
    // ISO-8601 timestamp is valid OKF but not a parseable integer; fall back to
    // mtime rather than letting downstream parseInt-catch-0 sort it as epoch 0.
    const text = "---\ntype: note\ntimestamp: 2026-06-30T12:00:00Z\n---\nbody\n";
    var entry = (try MarkdownMemory.parseOkfConcept(text, "okf/iso.md", std.testing.allocator, 555)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("555", entry.timestamp); // mtime fallback, not the ISO string
}

// ── OKF ingest (filesystem) tests ────────────────────────────────────

test "markdown ingests okf concept from bundle" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tdir = @import("compat").fs.Dir.wrap(tmp.dir);

    try tdir.makePath("okf/metrics");
    try tdir.writeFile(.{
        .sub_path = "okf/metrics/wau.md",
        .data = "---\ntype: note\ntitle: Weekly Active Users\n---\nWAU rolling 7-day window\n",
    });

    const base = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    const recalled = try m.recall(std.testing.allocator, "WAU rolling", 10, null);
    defer {
        for (recalled) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(recalled);
    }
    try std.testing.expectEqual(@as(usize, 1), recalled.len);
    try std.testing.expect(std.mem.indexOf(u8, recalled[0].content, "rolling 7-day") != null);
    try std.testing.expect(recalled[0].category.eql(.{ .custom = "okf:note" }));
}

test "markdown ingests nested okf bundle dirs" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tdir = @import("compat").fs.Dir.wrap(tmp.dir);

    // Two levels deep, exercising the recursion.
    try tdir.makePath("okf/datasets");
    try tdir.writeFile(.{
        .sub_path = "okf/datasets/orders.md",
        .data = "---\ntype: dataset\ntitle: Orders DB\n---\nthe orders dataset description\n",
    });

    const base = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    const recalled = try m.recall(std.testing.allocator, "orders dataset", 10, null);
    defer {
        for (recalled) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(recalled);
    }
    try std.testing.expectEqual(@as(usize, 1), recalled.len);
    try std.testing.expectEqualStrings("okf/datasets/orders.md", recalled[0].id);
}

test "markdown okf absent dir leaves memory unchanged" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tdir = @import("compat").fs.Dir.wrap(tmp.dir);

    // Seed a known core entry; deliberately create NO okf/ directory.
    try tdir.writeFile(.{ .sub_path = "MEMORY.md", .data = "- only-known-entry" });

    const base = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    const listed = try m.list(std.testing.allocator, .core, null);
    defer {
        for (listed) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(listed);
    }
    // Exactly the seeded entry — proves the absent-okf path is a true no-op.
    try std.testing.expectEqual(@as(usize, 1), listed.len);
    try std.testing.expect(std.mem.indexOf(u8, listed[0].content, "only-known-entry") != null);
}

test "markdown okf coexists with MEMORY.md" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tdir = @import("compat").fs.Dir.wrap(tmp.dir);

    try tdir.writeFile(.{ .sub_path = "MEMORY.md", .data = "- core-side-entry" });
    try tdir.makePath("okf");
    try tdir.writeFile(.{
        .sub_path = "okf/x.md",
        .data = "---\ntype: note\n---\nokf-side-entry\n",
    });

    const base = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    const listed = try m.list(std.testing.allocator, null, null);
    defer {
        for (listed) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(listed);
    }
    var found_core = false;
    var found_okf = false;
    for (listed) |e| {
        if (std.mem.indexOf(u8, e.content, "core-side-entry") != null) found_core = true;
        if (std.mem.indexOf(u8, e.content, "okf-side-entry") != null) found_okf = true;
    }
    try std.testing.expect(found_core);
    try std.testing.expect(found_okf);
}

test "markdown okf empty dir and non-md files ignored" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tdir = @import("compat").fs.Dir.wrap(tmp.dir);

    try tdir.makePath("okf/emptysub");
    try tdir.writeFile(.{ .sub_path = "okf/notes.txt", .data = "not a concept" });

    const base = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    const listed = try m.list(std.testing.allocator, null, null);
    defer {
        for (listed) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(listed);
    }
    // No .md concept files → nothing ingested, no error, no leak.
    try std.testing.expectEqual(@as(usize, 0), listed.len);
}

test "markdown okf skips oversize file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tdir = @import("compat").fs.Dir.wrap(tmp.dir);

    try tdir.makePath("okf");
    // A small valid concept that MUST still be ingested.
    try tdir.writeFile(.{
        .sub_path = "okf/small.md",
        .data = "---\ntype: note\n---\nkeepme small concept\n",
    });
    // An oversize (>1 MiB) file that must be skipped via catch-continue.
    const big = try std.testing.allocator.alloc(u8, 1024 * 1024 + 16);
    defer std.testing.allocator.free(big);
    @memset(big, 'a');
    try tdir.writeFile(.{ .sub_path = "okf/big.md", .data = big });

    const base = try tdir.realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);
    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();

    const recalled = try m.recall(std.testing.allocator, "keepme small", 10, null);
    defer {
        for (recalled) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(recalled);
    }
    // The small concept survives; the oversize file is silently skipped.
    try std.testing.expectEqual(@as(usize, 1), recalled.len);
    try std.testing.expect(std.mem.indexOf(u8, recalled[0].content, "keepme") != null);
}

test "markdown recall caps keywords at MAX_RECALL_QUERY_TOKENS" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try @import("compat").fs.Dir.wrap(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(base);

    var mem = try MarkdownMemory.init(std.testing.allocator, base);
    defer mem.deinit();
    const m = mem.memory();
    const cap = root.query_expansion.MAX_RECALL_QUERY_TOKENS;

    try m.store("inside", "capw063 inside the cap", .core, null);
    try m.store("outside", "capw064 outside the cap", .core, null);

    var q: std.ArrayListUnmanaged(u8) = .empty;
    defer q.deinit(std.testing.allocator);
    for (0..cap + 36) |i| {
        if (i > 0) try q.append(std.testing.allocator, ' ');
        const tok = try std.fmt.allocPrint(std.testing.allocator, "capw{d:0>3}", .{i});
        defer std.testing.allocator.free(tok);
        try q.appendSlice(std.testing.allocator, tok);
    }
    const res = try m.recall(std.testing.allocator, q.items, 10, null);
    defer {
        for (res) |*e| e.deinit(std.testing.allocator);
        std.testing.allocator.free(res);
    }
    try std.testing.expectEqual(@as(usize, 1), res.len);
    try std.testing.expect(std.mem.indexOf(u8, res[0].content, "inside") != null);
}
