//! Regression test for the unix VFS lock order in the vendored SQLite.
//!
//! The unix VFS documents one rule between its mutexes: the VFS big lock
//! (SQLITE_MUTEX_STATIC_VFS1) is entered before a per-file VFS mutex
//! (an inode's pLockMutex or a -shm node's pShmMutex), never after. SQLite
//! 3.51.0 broke it: when the last connection of a WAL db closed, unixLock held
//! the inode's pLockMutex and entered the big lock through
//! unixIsSharingShmNode(), while a thread opening the same file held the big
//! lock and waited for pLockMutex, and the two deadlocked.
//!
//! The test wraps SQLite's mutex methods and checks the rule on every blocking
//! big-lock entry, so a break is caught deterministically on one thread
//! instead of by winning a race between two.
//!
//! It is its own test executable (see build.zig): it calls sqlite3_shutdown
//! and replaces SQLite's mutex methods, which is process-wide state, so no
//! other code may use SQLite in this process.

const std = @import("std");
const builtin = @import("builtin");
const std_compat = @import("compat");

const c = @cImport({
    @cInclude("sqlite3.h");
});

/// Records how SQLite uses its mutexes. SQLite is driven from one thread in
/// this test, so the bookkeeping below is plain data.
const Probe = struct {
    var orig: c.sqlite3_mutex_methods = std.mem.zeroes(c.sqlite3_mutex_methods);
    var big_lock: ?*c.sqlite3_mutex = null;
    /// Per-file VFS mutexes: dynamic mutexes (FAST or RECURSIVE, whatever
    /// type SQLite picks) allocated while the allocating thread held the big
    /// lock. In the unix VFS those are the inode pLockMutex (findInodeInfo)
    /// and the -shm pShmMutex (unixOpenSharedMemory), and the documented
    /// order puts the big lock before both. Mutexes SQLite allocates
    /// elsewhere (e.g. shared-cache BtShared) are not tracked.
    var vfs_mutexes: [16]?*c.sqlite3_mutex = @splat(null);
    /// VFS mutexes the table had no room for (their order goes unchecked).
    var untracked: u32 = 0;
    /// Blocking big-lock entries attempted while a VFS mutex was held. Counted
    /// before the entry blocks, so a would-be deadlock is still recorded.
    var violations: u32 = 0;
    /// Set around sqlite3_open_v2. Opening the db file runs findInodeInfo;
    /// the -shm is not opened until the first WAL read. So the VFS mutexes
    /// allocated meanwhile must be exactly one, the inode's pLockMutex.
    var recording_open = false;
    var open_vfs_mutex_allocs: u32 = 0;
    var inode_lock: ?*c.sqlite3_mutex = null;
    /// Set around the final sqlite3_close to collect evidence that the close
    /// path really took these locks.
    var recording_close = false;
    var close_inode_lock_entries: u32 = 0;
    var close_big_lock_entries: u32 = 0;
    threadlocal var big_lock_held = false;
    threadlocal var vfs_mutexes_held: u32 = 0;

    fn isVfsMutex(p: ?*c.sqlite3_mutex) bool {
        if (p == null) return false;
        for (vfs_mutexes) |m| if (m == p) return true;
        return false;
    }

    fn alloc(kind: c_int) callconv(.c) ?*c.sqlite3_mutex {
        const p = orig.xMutexAlloc.?(kind);
        if (p == null) return p;
        if (kind == c.SQLITE_MUTEX_STATIC_VFS1) big_lock = p;
        const dynamic = kind == c.SQLITE_MUTEX_FAST or kind == c.SQLITE_MUTEX_RECURSIVE;
        if (dynamic and big_lock_held) {
            if (recording_open) {
                open_vfs_mutex_allocs += 1;
                inode_lock = p;
            }
            for (&vfs_mutexes) |*slot| {
                if (slot.* == null) {
                    slot.* = p;
                    break;
                }
            } else untracked += 1;
        }
        return p;
    }

    fn free(p: ?*c.sqlite3_mutex) callconv(.c) void {
        for (&vfs_mutexes) |*slot| if (slot.* == p) {
            slot.* = null;
        };
        orig.xMutexFree.?(p);
    }

    fn entered(p: ?*c.sqlite3_mutex) void {
        if (p != null and p == big_lock) {
            big_lock_held = true;
        } else if (isVfsMutex(p)) {
            vfs_mutexes_held += 1;
            if (recording_close and p == inode_lock) close_inode_lock_entries += 1;
        }
    }

    fn enter(p: ?*c.sqlite3_mutex) callconv(.c) void {
        if (p != null and p == big_lock) {
            if (vfs_mutexes_held > 0) violations += 1;
            if (recording_close) close_big_lock_entries += 1;
        }
        orig.xMutexEnter.?(p);
        entered(p);
    }

    /// A try-enter never blocks, so it cannot take part in a deadlock and is
    /// not checked against the order.
    fn tryEnter(p: ?*c.sqlite3_mutex) callconv(.c) c_int {
        const rc = orig.xMutexTry.?(p);
        if (rc == c.SQLITE_OK) entered(p);
        return rc;
    }

    fn leave(p: ?*c.sqlite3_mutex) callconv(.c) void {
        if (p != null and p == big_lock) {
            big_lock_held = false;
        } else if (isVfsMutex(p)) {
            vfs_mutexes_held -= 1;
        }
        orig.xMutexLeave.?(p);
    }

    fn check(rc: c_int) !void {
        if (rc != c.SQLITE_OK) return error.SqliteCallFailed;
    }

    /// Restart SQLite with the wrapped mutex methods. On failure SQLite is
    /// left running with its default methods again.
    fn install() !void {
        // Initialising fills in the default mutex methods to wrap; they can
        // only be read and replaced while SQLite is shut down.
        try check(c.sqlite3_initialize());
        try check(c.sqlite3_shutdown());
        errdefer reinitializeOrReport();
        try check(c.sqlite3_config(c.SQLITE_CONFIG_GETMUTEX, &orig));
        if (orig.xMutexAlloc == null or orig.xMutexFree == null or orig.xMutexEnter == null or
            orig.xMutexTry == null or orig.xMutexLeave == null) return error.NoDefaultMutexMethods;

        var wrapped = orig;
        wrapped.xMutexAlloc = alloc;
        wrapped.xMutexFree = free;
        wrapped.xMutexEnter = enter;
        wrapped.xMutexTry = tryEnter;
        wrapped.xMutexLeave = leave;
        try check(c.sqlite3_config(c.SQLITE_CONFIG_MUTEX, &wrapped));
        errdefer restoreOrReport();
        try check(c.sqlite3_initialize());
    }

    /// Put SQLite's default mutex methods back. Every SQLite object must be
    /// closed first.
    fn uninstall() !void {
        try check(c.sqlite3_shutdown());
        try check(c.sqlite3_config(c.SQLITE_CONFIG_MUTEX, &orig));
        try check(c.sqlite3_initialize());
    }

    fn reinitializeOrReport() void {
        check(c.sqlite3_initialize()) catch
            std.debug.print("sqlite lock-order probe: re-initialising SQLite failed\n", .{});
    }

    /// For failure paths: the test has already failed, so a restore error is
    /// reported rather than returned.
    fn restoreOrReport() void {
        uninstall() catch
            std.debug.print("sqlite lock-order probe: restoring SQLite's mutex methods failed\n", .{});
    }
};

/// Fails the test executable if the test has not finished in time, so a real
/// deadlock in SQLite ends the run instead of hanging it.
const Watchdog = struct {
    var done = std.atomic.Value(bool).init(false);
    const timeout_ms: u64 = 30_000;
    const poll_ms: u64 = 50;

    fn run() void {
        var waited_ms: u64 = 0;
        while (waited_ms < timeout_ms) : (waited_ms += poll_ms) {
            if (done.load(.acquire)) return;
            std_compat.thread.sleep(poll_ms * std.time.ns_per_ms);
        }
        // The test may have finished during the last sleep.
        if (done.load(.acquire)) return;
        std.debug.print("sqlite lock-order test still running after {d} ms; SQLite is probably deadlocked\n", .{timeout_ms});
        std.process.exit(1);
    }

    fn start() !std.Thread {
        done.store(false, .release);
        return std.Thread.spawn(.{}, run, .{});
    }

    fn stop(thread: std.Thread) void {
        done.store(true, .release);
        thread.join();
    }
};

fn fileExists(path: []const u8) bool {
    std_compat.fs.accessAbsolute(path, .{}) catch return false;
    return true;
}

test "last close of a WAL db never enters the unix VFS big lock under a per-file VFS mutex" {
    // The rule is the unix VFS's own; the Windows VFS has different locks.
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;

    const watchdog = try Watchdog.start();
    defer Watchdog.stop(watchdog);

    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std_compat.fs.Dir.wrap(tmp.dir).realpathAlloc(allocator, ".");
    defer allocator.free(base);
    const db_path = try std.fmt.allocPrintSentinel(allocator, "{s}/lock-order.db", .{base}, 0);
    defer allocator.free(db_path);
    const wal_path = try std.fmt.allocPrint(allocator, "{s}-wal", .{db_path});
    defer allocator.free(wal_path);
    const shm_path = try std.fmt.allocPrint(allocator, "{s}-shm", .{db_path});
    defer allocator.free(shm_path);

    try Probe.install();
    errdefer Probe.restoreOrReport();
    try std.testing.expect(Probe.big_lock != null);

    var db: ?*c.sqlite3 = null;
    // Runs before the restore above: nothing may outlive the wrapped methods.
    errdefer if (db) |d| {
        _ = c.sqlite3_close(d);
    };
    Probe.recording_open = true;
    const open_rc = c.sqlite3_open_v2(
        db_path.ptr,
        &db,
        c.SQLITE_OPEN_READWRITE | c.SQLITE_OPEN_CREATE,
        null,
    );
    Probe.recording_open = false;
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), open_rc);
    // The inode lock is identified and tracked, whatever its mutex type.
    try std.testing.expectEqual(@as(u32, 1), Probe.open_vfs_mutex_allocs);
    try std.testing.expect(Probe.isVfsMutex(Probe.inode_lock));
    // Same journal settings as openCronDbAtPath in src/cron.zig.
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), c.sqlite3_exec(
        db,
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;" ++
            "CREATE TABLE t(x); INSERT INTO t VALUES (1);",
        null,
        null,
        null,
    ));

    // Evidence the close below runs the WAL last-close path: the WAL and its
    // shared-memory index are live.
    try std.testing.expect(fileExists(wal_path));
    try std.testing.expect(fileExists(shm_path));

    Probe.recording_close = true;
    const close_rc = c.sqlite3_close(db);
    Probe.recording_close = false;
    try std.testing.expectEqual(@as(c_int, c.SQLITE_OK), close_rc);
    db = null;

    try std.testing.expectEqual(@as(u32, 0), Probe.violations);
    try std.testing.expectEqual(@as(u32, 0), Probe.untracked);
    try std.testing.expectEqual(@as(u32, 0), Probe.vfs_mutexes_held);
    // The close took the inode lock and the big lock, and it deleted the WAL
    // and -shm, which sqlite3WalClose does only after unixLock granted it an
    // EXCLUSIVE lock with the -shm still attached: the step where 3.51.0
    // entered the big lock under the inode lock.
    try std.testing.expect(Probe.close_inode_lock_entries > 0);
    try std.testing.expect(Probe.close_big_lock_entries > 0);
    try std.testing.expect(!fileExists(wal_path));
    try std.testing.expect(!fileExists(shm_path));

    try Probe.uninstall();
}
