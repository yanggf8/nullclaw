const std = @import("std");
const std_compat = @import("compat");
const builtin = @import("builtin");
const fs_compat = @import("../fs_compat.zig");
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const log = std.log.scoped(.secrets);

/// Length of the random encryption key in bytes (256-bit).
pub const KEY_LEN: usize = 32;

/// ChaCha20-Poly1305 nonce length in bytes.
pub const NONCE_LEN: usize = 12;

/// Tag length
pub const TAG_LEN: usize = ChaCha20Poly1305.tag_length;
const KEY_ROTATION_MAX_AGE_DAYS: i64 = 90;
const NS_PER_DAY: i128 = std.time.ns_per_day;
const LOCK_STALE_NS: i128 = 60 * std.time.ns_per_s;

/// Encrypt data using ChaCha20-Poly1305 (Zig stdlib).
pub fn encrypt(key: [32]u8, nonce: [12]u8, plaintext: []const u8, buf: []u8) ![]const u8 {
    if (buf.len < plaintext.len + ChaCha20Poly1305.tag_length) return error.BufferTooSmall;
    var tag: [ChaCha20Poly1305.tag_length]u8 = undefined;
    ChaCha20Poly1305.encrypt(
        buf[0..plaintext.len],
        &tag,
        plaintext,
        "",
        nonce,
        key,
    );
    @memcpy(buf[plaintext.len..][0..ChaCha20Poly1305.tag_length], &tag);
    return buf[0 .. plaintext.len + ChaCha20Poly1305.tag_length];
}

/// Decrypt data using ChaCha20-Poly1305.
pub fn decrypt(key: [32]u8, nonce: [12]u8, ciphertext: []const u8, buf: []u8) ![]const u8 {
    if (ciphertext.len < ChaCha20Poly1305.tag_length) return error.CiphertextTooShort;
    const data_len = ciphertext.len - ChaCha20Poly1305.tag_length;
    const tag: [ChaCha20Poly1305.tag_length]u8 = ciphertext[data_len..][0..ChaCha20Poly1305.tag_length].*;
    ChaCha20Poly1305.decrypt(
        buf[0..data_len],
        ciphertext[0..data_len],
        tag,
        "",
        nonce,
        key,
    ) catch return error.DecryptionFailed;
    return buf[0..data_len];
}

/// HMAC-SHA256 for webhook signature verification.
pub fn hmacSha256(key: []const u8, message: []const u8) [HmacSha256.mac_length]u8 {
    var out: [HmacSha256.mac_length]u8 = undefined;
    var h = HmacSha256.init(key);
    h.update(message);
    h.final(&out);
    return out;
}

/// Hex-encode bytes to a lowercase hex string.
pub fn hexEncode(data: []const u8, buf: []u8) []const u8 {
    const charset = "0123456789abcdef";
    const len = @min(data.len * 2, buf.len);
    var i: usize = 0;
    while (i < data.len and i * 2 + 1 < buf.len) : (i += 1) {
        buf[i * 2] = charset[data[i] >> 4];
        buf[i * 2 + 1] = charset[data[i] & 0x0f];
    }
    return buf[0..len];
}

/// Hex-decode a hex string to bytes.
pub fn hexDecode(hex: []const u8, buf: []u8) ![]const u8 {
    if (hex.len & 1 != 0) return error.OddHexLength;
    const byte_len = hex.len / 2;
    if (buf.len < byte_len) return error.BufferTooSmall;
    for (0..byte_len) |i| {
        const hi: u8 = hexVal(hex[i * 2]) orelse return error.InvalidHex;
        const lo: u8 = hexVal(hex[i * 2 + 1]) orelse return error.InvalidHex;
        buf[i] = (hi << 4) | lo;
    }
    return buf[0..byte_len];
}

fn hexVal(c: u8) ?u4 {
    if (c >= '0' and c <= '9') return @intCast(c - '0');
    if (c >= 'a' and c <= 'f') return @intCast(c - 'a' + 10);
    if (c >= 'A' and c <= 'F') return @intCast(c - 'A' + 10);
    return null;
}

/// Manages encrypted storage of secrets (API keys, tokens, etc.)
/// Secrets are encrypted using ChaCha20-Poly1305 AEAD with a random key
/// stored on disk with restrictive file permissions.
pub const SecretStore = struct {
    /// Path to the key file
    key_path_buf: [std_compat.fs.max_path_bytes]u8 = undefined,
    key_path_len: usize,
    /// Whether encryption is enabled
    enabled: bool,

    /// Create a new secret store rooted at the given directory.
    pub fn init(dir: []const u8, enabled: bool) SecretStore {
        var store = SecretStore{
            .key_path_len = 0,
            .enabled = enabled,
        };
        const key_name = "/.secret_key";
        const total = @min(dir.len + key_name.len, store.key_path_buf.len);
        const dir_len = @min(dir.len, store.key_path_buf.len);
        @memcpy(store.key_path_buf[0..dir_len], dir[0..dir_len]);
        if (total > dir_len) {
            const rest_len = total - dir_len;
            @memcpy(store.key_path_buf[dir_len..][0..rest_len], key_name[0..rest_len]);
        }
        store.key_path_len = total;
        return store;
    }

    fn keyPath(self: *const SecretStore) []const u8 {
        return self.key_path_buf[0..self.key_path_len];
    }

    fn prevKeyPath(self: *const SecretStore, buf: *[std_compat.fs.max_path_bytes]u8) ![]const u8 {
        return std.fmt.bufPrint(buf, "{s}.prev", .{self.keyPath()});
    }

    fn archivedPrevKeyPath(
        self: *const SecretStore,
        buf: *[std_compat.fs.max_path_bytes]u8,
        stamp_ns: i128,
        suffix: usize,
    ) ![]const u8 {
        if (suffix == 0) {
            return std.fmt.bufPrint(buf, "{s}.prev.{d}", .{ self.keyPath(), stamp_ns });
        }
        return std.fmt.bufPrint(buf, "{s}.prev.{d}.{d}", .{ self.keyPath(), stamp_ns, suffix });
    }

    /// Whether a directory entry may be a key archive. `.unknown` is accepted
    /// because readdir reports DT_UNKNOWN on XFS ftype=0, NFS and FUSE; the
    /// no-follow, no-directory open that follows guards the actual type.
    fn isArchiveCandidate(kind: std_compat.fs.File.Kind, name: []const u8, prefix: []const u8) bool {
        if (kind != .file and kind != .unknown) return false;
        // `.tmp.` files are uncommitted writes (they may vanish or never be
        // linked), so they are never an archive.
        if (std.mem.indexOf(u8, name, ".tmp.") != null) return false;
        return std.mem.startsWith(u8, name, prefix);
    }

    /// True if `key` is already stored in `.prev` or any `.prev.*` archive.
    fn archiveHasKey(self: *const SecretStore, key: [KEY_LEN]u8) bool {
        var prev_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
        if (self.prevKeyPath(&prev_buf)) |prev_path| {
            if (self.loadKeyFromPath(prev_path)) |k| {
                if (std.mem.eql(u8, &k, &key)) return true;
            } else |_| {}
        } else |_| {}

        const key_path = self.keyPath();
        const key_dir = std_compat.fs.path.dirname(key_path) orelse ".";
        const key_name = std_compat.fs.path.basename(key_path);
        var prefix_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
        const prefix = std.fmt.bufPrint(&prefix_buf, "{s}.prev.", .{key_name}) catch return false;
        var dir = fs_compat.openDirPath(key_dir, .{ .iterate = true }) catch return false;
        defer dir.close();
        var iter = dir.iterate();
        while (iter.next() catch null) |entry| {
            if (!isArchiveCandidate(entry.kind, entry.name, prefix)) continue;
            const file = dir.openFile(entry.name, .{
                .allow_directory = false,
                .follow_symlinks = comptime builtin.os.tag == .windows,
            }) catch continue;
            defer file.close();
            const k = self.readKeyFromFile(file) catch continue;
            if (std.mem.eql(u8, &k, &key)) return true;
        }
        return false;
    }

    /// Copy `key` into a uniquely named `<key>.prev.<ns>[.<n>]` archive using
    /// the no-replace publish, so an archive is never overwritten. Archives
    /// are only ever added by rotation. Returns the archive path (in `buf`).
    fn archiveKeyAt(self: *const SecretStore, key: [KEY_LEN]u8, buf: *[std_compat.fs.max_path_bytes]u8) ![]const u8 {
        const stamp_ns: i128 = @as(i128, std_compat.time.nanoTimestamp());
        var suffix: usize = 0;
        while (suffix < 1000) : (suffix += 1) {
            const archived_path = self.archivedPrevKeyPath(buf, stamp_ns, suffix) catch {
                return error.KeyRotateFailed;
            };
            self.writeKeyToPath(archived_path, key) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return error.KeyRotateFailed,
            };
            return archived_path;
        }
        return error.KeyRotateFailed;
    }

    fn lockPath(self: *const SecretStore, buf: *[std_compat.fs.max_path_bytes]u8) ![]const u8 {
        return std.fmt.bufPrint(buf, "{s}.rotate.lock", .{self.keyPath()});
    }

    fn lockIsStale(mtime_ns: i128, now_ns: i128) bool {
        const age = now_ns - mtime_ns;
        // Also stale when the mtime is far in the future (clock stepped back).
        return age > LOCK_STALE_NS or age < -LOCK_STALE_NS;
    }

    /// Take the rotation lock (exclusive create). This is only an anti-storm
    /// optimisation: safety does not depend on it (see `publishRotated`).
    /// A stale or unreadable lock is removed once; a fresh one makes the
    /// caller skip rotation with error.KeyRotateFailed.
    fn acquireRotateLock(self: *const SecretStore, buf: *[std_compat.fs.max_path_bytes]u8) ![]const u8 {
        const lock_path = self.lockPath(buf) catch return error.KeyRotateFailed;
        var attempt: usize = 0;
        while (attempt < 2) : (attempt += 1) {
            if (fs_compat.createPath(lock_path, .{
                .exclusive = true,
                .permissions = std_compat.fs.permissionsFromMode(0o600),
            })) |file| {
                file.close();
                return lock_path;
            } else |err| switch (err) {
                error.PathAlreadyExists => {
                    if (fs_compat.statPath(lock_path)) |st| {
                        if (!lockIsStale(st.mtime, @as(i128, std_compat.time.nanoTimestamp()))) {
                            return error.KeyRotateFailed;
                        }
                    } else |_| {} // unreadable (dangling link, bad mode): do not block forever
                    fs_compat.deletePath(lock_path) catch {};
                    continue;
                },
                else => return error.KeyRotateFailed,
            }
        }
        return error.KeyRotateFailed;
    }

    /// Per-key-path cooldown for automatic (mtime-triggered) rotation, so a
    /// persistently failing rotation cannot repeat on every call, while a
    /// long-running process still rotates again whenever the key ages out.
    const AUTO_ROTATE_COOLDOWN_NS: i128 = 3600 * std.time.ns_per_s;
    const COOLDOWN_SLOTS = 16;
    const CooldownSlot = struct { hash: u64 = 0, at_ns: i128 = 0, used: bool = false };
    var cooldown_mutex: std_compat.sync.Mutex = .{};
    var cooldown_slots: [COOLDOWN_SLOTS]CooldownSlot = [_]CooldownSlot{.{}} ** COOLDOWN_SLOTS;
    var cooldown_next: usize = 0;
    /// Test seams (ignored outside test builds).
    var test_now_ns: ?i128 = null;
    var test_cooldown_ns: ?i128 = null;

    /// Returns true (and records the attempt) if an automatic rotation for
    /// `path` may run now; false if one was attempted within the cooldown.
    fn claimAutoRotation(path: []const u8) bool {
        const now_ns: i128 = if (builtin.is_test and test_now_ns != null) test_now_ns.? else @as(i128, std_compat.time.nanoTimestamp());
        const cooldown: i128 = if (builtin.is_test and test_cooldown_ns != null) test_cooldown_ns.? else AUTO_ROTATE_COOLDOWN_NS;
        const hash = std.hash.Wyhash.hash(0, path);
        cooldown_mutex.lock();
        defer cooldown_mutex.unlock();
        for (&cooldown_slots) |*slot| {
            if (slot.used and slot.hash == hash) {
                const elapsed = now_ns - slot.at_ns;
                if (elapsed >= 0 and elapsed < cooldown) return false;
                slot.at_ns = now_ns;
                return true;
            }
        }
        const slot = &cooldown_slots[cooldown_next % COOLDOWN_SLOTS];
        cooldown_next +%= 1;
        slot.* = .{ .hash = hash, .at_ns = now_ns, .used = true };
        return true;
    }

    /// Test seam: how the final publish step behaves.
    const PublishMode = enum {
        real,
        /// rename "fails" without doing anything
        fail,
        /// rename "fails" and the temp file is gone (ambiguous NFS reply)
        lose_tmp,
        /// rename really happens but reports an error
        commit_but_report_error,
    };
    var test_publish_mode: PublishMode = .real;

    pub fn rotateKey(self: *const SecretStore, allocator: std.mem.Allocator) !void {
        _ = allocator;
        const current = self.loadKeyFromPath(self.keyPath()) catch return error.KeyRotateFailed;
        try self.rotateKeyFrom(current);
    }

    /// Rotate only if the key on disk is still `observed`; otherwise another
    /// process already rotated and this is a no-op. The lock only reduces
    /// duplicate work. Safety comes from `publishRotated`'s invariant.
    fn rotateKeyFrom(self: *const SecretStore, observed: [KEY_LEN]u8) !void {
        const path = self.keyPath();
        var lock_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
        const lock_path = try self.acquireRotateLock(&lock_buf);
        defer fs_compat.deletePath(lock_path) catch {}; // best effort

        const current = self.loadKeyFromPath(path) catch return error.KeyRotateFailed;
        if (!std.crypto.timing_safe.eql([KEY_LEN]u8, current, observed)) return; // lost the race; key is already fresh
        try self.publishRotated(current);
    }

    /// Core invariant: every key is archived BEFORE it can be published, so
    /// any key that was ever in the key file also exists in an archive and no
    /// interleaving, stale-lock break or crash can make a used key
    /// unrecoverable. Order: archive current (skipped if already archived),
    /// archive the new key, then replace-rename the new key over the key file.
    /// If the publish fails the new key was never visible, so its archive is
    /// removed again.
    fn publishRotated(self: *const SecretStore, current: [KEY_LEN]u8) !void {
        const path = self.keyPath();
        if (!self.archiveHasKey(current)) {
            var cur_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
            _ = try self.archiveKeyAt(current, &cur_buf);
        }

        var new_key: [KEY_LEN]u8 = undefined;
        std_compat.crypto.random.bytes(&new_key);
        var new_arch_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
        const new_archive = try self.archiveKeyAt(new_key, &new_arch_buf);

        var tmp_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
        const tmp_path = writeTempKey(path, new_key, &tmp_buf) catch {
            fs_compat.deletePath(new_archive) catch {};
            return error.KeyRotateFailed;
        };

        var attempt: usize = 0;
        while (true) : (attempt += 1) {
            const failed = blk: {
                if (builtin.is_test) switch (test_publish_mode) {
                    .real => {},
                    .fail => break :blk true,
                    .lose_tmp => {
                        fs_compat.deletePath(tmp_path) catch {};
                        break :blk true;
                    },
                    .commit_but_report_error => {
                        fs_compat.renamePath(tmp_path, path) catch {};
                        break :blk true;
                    },
                };
                break :blk if (fs_compat.renamePath(tmp_path, path)) |_| false else |_| true;
            };
            if (!failed) return;
            // Transient sharing violations (Windows) get a short retry.
            if (attempt + 1 < 5) {
                std_compat.thread.sleep(20 * std.time.ns_per_ms);
                continue;
            }
            // A failed rename may still have committed (lost reply on
            // NFS/FUSE). Only removing the still-present temp file proves it
            // did not; then, and only then, the new key's archive may go.
            if (fs_compat.deletePath(tmp_path)) |_| {
                fs_compat.deletePath(new_archive) catch {};
                return error.KeyRotateFailed;
            } else |_| {
                if (self.loadKeyFromPath(path)) |live| {
                    if (std.mem.eql(u8, &live, &new_key)) return; // it did commit
                } else |_| {}
                return error.KeyRotateFailed; // archive kept: harmless, never lossy
            }
        }
    }

    /// Encrypt a plaintext secret. Returns hex-encoded ciphertext prefixed with "enc2:".
    /// Format: enc2:<hex(nonce || ciphertext || tag)> (12 + N + 16 bytes).
    /// If encryption is disabled, returns the plaintext as-is.
    pub fn encryptSecret(self: *const SecretStore, allocator: std.mem.Allocator, plaintext: []const u8) ![]u8 {
        if (!self.enabled or plaintext.len == 0) {
            return try allocator.dupe(u8, plaintext);
        }

        const key = try self.loadOrCreateKey();

        // Generate random nonce
        var nonce: [NONCE_LEN]u8 = undefined;
        std_compat.crypto.random.bytes(&nonce);

        // Encrypt
        const ct_len = plaintext.len + TAG_LEN;
        var ct_buf = try allocator.alloc(u8, ct_len);
        defer allocator.free(ct_buf);

        var tag: [TAG_LEN]u8 = undefined;
        ChaCha20Poly1305.encrypt(
            ct_buf[0..plaintext.len],
            &tag,
            plaintext,
            "",
            nonce,
            key,
        );
        @memcpy(ct_buf[plaintext.len..][0..TAG_LEN], &tag);

        // Build blob: nonce || ciphertext || tag
        const blob_len = NONCE_LEN + ct_len;
        var blob = try allocator.alloc(u8, blob_len);
        defer allocator.free(blob);
        @memcpy(blob[0..NONCE_LEN], &nonce);
        @memcpy(blob[NONCE_LEN..][0..ct_len], ct_buf);

        // Hex encode and prepend "enc2:"
        const hex_len = blob_len * 2;
        const result = try allocator.alloc(u8, 5 + hex_len); // "enc2:" + hex
        @memcpy(result[0..5], "enc2:");
        _ = hexEncode(blob, result[5..]);

        return result;
    }

    /// Decrypt a secret.
    /// - "enc2:" prefix -> ChaCha20-Poly1305
    /// - No prefix -> returned as-is (plaintext)
    pub fn decryptSecret(self: *const SecretStore, allocator: std.mem.Allocator, value: []const u8) ![]u8 {
        if (value.len > 5 and std.mem.eql(u8, value[0..5], "enc2:")) {
            return self.decryptChacha20(allocator, value[5..]);
        }
        return try allocator.dupe(u8, value);
    }

    fn decryptChacha20(self: *const SecretStore, allocator: std.mem.Allocator, hex_str: []const u8) ![]u8 {
        // Decode hex
        var decode_buf: [8192]u8 = undefined;
        const blob = hexDecode(hex_str, &decode_buf) catch return error.CorruptHex;
        if (blob.len <= NONCE_LEN) return error.CiphertextTooShort;

        const nonce: [NONCE_LEN]u8 = blob[0..NONCE_LEN].*;
        const ciphertext = blob[NONCE_LEN..];

        const key = try self.loadOrCreateKey();

        // Use the top-level decrypt with a stack buffer (avoids segfault
        // in ChaCha20Poly1305.decrypt when tag verification fails with
        // heap-allocated output on Zig 0.15/macOS).
        var plain_buf: [8192]u8 = undefined;
        const decrypted = decrypt(key, nonce, ciphertext, &plain_buf) catch blk: {
            const prev = self.loadPreviousKey() catch null;
            if (prev) |prev_key| {
                const old_decrypted = decrypt(prev_key, nonce, ciphertext, &plain_buf) catch null;
                if (old_decrypted) |plaintext| break :blk plaintext;
            }

            const archived = self.decryptWithArchivedKeys(nonce, ciphertext, &plain_buf) catch null;
            if (archived) |plaintext| {
                break :blk plaintext;
            }
            return error.DecryptionFailed;
        };

        return try allocator.dupe(u8, decrypted);
    }

    fn decryptWithArchivedKeys(
        self: *const SecretStore,
        nonce: [NONCE_LEN]u8,
        ciphertext: []const u8,
        plain_buf: []u8,
    ) !?[]const u8 {
        const key_path = self.keyPath();
        const key_dir = std_compat.fs.path.dirname(key_path) orelse ".";
        const key_name = std_compat.fs.path.basename(key_path);

        var prefix_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
        const prefix = std.fmt.bufPrint(&prefix_buf, "{s}.prev.", .{key_name}) catch return error.KeyReadFailed;

        var dir = fs_compat.openDirPath(key_dir, .{ .iterate = true }) catch return error.KeyReadFailed;
        defer dir.close();

        var iter = dir.iterate();
        while (try iter.next()) |entry| {
            if (!isArchiveCandidate(entry.kind, entry.name, prefix)) continue;

            const file = dir.openFile(entry.name, .{
                .allow_directory = false,
                .follow_symlinks = comptime builtin.os.tag == .windows,
            }) catch continue;
            defer file.close();

            const archived_key = self.readKeyFromFile(file) catch continue;
            const decrypted = decrypt(archived_key, nonce, ciphertext, plain_buf) catch continue;
            return decrypted;
        }
        return null;
    }

    fn loadPreviousKey(self: *const SecretStore) !?[KEY_LEN]u8 {
        var prev_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
        const prev_path = self.prevKeyPath(&prev_buf) catch return error.KeyReadFailed;
        const key = self.loadKeyFromPath(prev_path) catch |err| switch (err) {
            error.KeyReadFailed, error.KeyNotFound => return null,
            else => return err,
        };
        return key;
    }

    /// Check if a value is encrypted
    pub fn isEncrypted(value: []const u8) bool {
        return value.len >= 5 and std.mem.eql(u8, value[0..5], "enc2:");
    }

    /// Open a key file without following a symlink at `path` (O_NOFOLLOW on
    /// POSIX). Windows skips the check: its no-follow semantics differ and
    /// key files there live under the user profile ACLs.
    fn openKeyFile(path: []const u8) !std_compat.fs.File {
        return fs_compat.openPath(path, .{
            .allow_directory = false,
            .follow_symlinks = comptime builtin.os.tag == .windows,
        }) catch |err| switch (err) {
            error.SymLinkLoop => return error.KeySymlink,
            else => |e| return e,
        };
    }

    /// Load the encryption key from disk, or create one if it doesn't exist.
    fn loadOrCreateKey(self: *const SecretStore) ![KEY_LEN]u8 {
        const path = self.keyPath();

        // Try to read existing key
        if (openKeyFile(path)) |file| {
            var key = self.readKeyFromFile(file) catch |err| {
                file.close();
                return err;
            };
            const mtime: ?i128 = if (file.stat()) |st| st.mtime else |_| null;
            // Close before rotating: an open handle blocks the replace-rename
            // on some Windows filesystems.
            file.close();

            if (mtime) |m| {
                if (shouldRotateByMtime(m) and claimAutoRotation(path)) {
                    self.rotateKeyFrom(key) catch |err| {
                        log.warn("secret key rotation failed, continuing with existing key: {}", .{err});
                        return key;
                    };
                    key = self.loadKeyWithRetry(path, 20, 10) catch return error.KeyReadFailed;
                }
            }
            return key;
        } else |open_err| switch (open_err) {
            error.KeySymlink => return error.KeySymlink,
            error.FileNotFound => {
                // Generate new key. Publication never replaces an existing
                // key: if another process won the race, use its key.
                var key: [KEY_LEN]u8 = undefined;
                std_compat.crypto.random.bytes(&key);
                self.writeKeyToPath(path, key) catch |err| switch (err) {
                    error.PathAlreadyExists => return self.loadKeyWithRetry(path, 20, 10),
                    else => |e| return e,
                };
                return key;
            },
            else => return error.KeyReadFailed,
        }
    }

    fn shouldRotateByMtime(mtime_ns: i128) bool {
        if (mtime_ns <= 0) return false;
        const now_ns: i128 = @as(i128, std_compat.time.nanoTimestamp());
        const age_ns = now_ns - mtime_ns;
        return age_ns > (KEY_ROTATION_MAX_AGE_DAYS * NS_PER_DAY);
    }

    /// Parse the on-disk key format: exactly KEY_LEN bytes as 2*KEY_LEN hex
    /// characters, optionally surrounded by whitespace. Anything else
    /// (short, long, non-hex, empty) is rejected, never padded or truncated.
    fn readKeyFromFile(self: *const SecretStore, file: std_compat.fs.File) ![KEY_LEN]u8 {
        _ = self;
        var hex_buf: [KEY_LEN * 2 + 16]u8 = undefined; // some slack for whitespace
        const bytes_read = file.readAll(&hex_buf) catch return error.KeyReadFailed;
        // A completely filled buffer means the file may be larger than we read.
        if (bytes_read == hex_buf.len) return error.KeyCorrupt;
        const hex_str = std.mem.trim(u8, hex_buf[0..bytes_read], " \t\r\n");
        if (hex_str.len != KEY_LEN * 2) return error.KeyCorrupt;
        var key: [KEY_LEN]u8 = undefined;
        const decoded = hexDecode(hex_str, &key) catch return error.KeyCorrupt;
        if (decoded.len != KEY_LEN) return error.KeyCorrupt;
        return key;
    }

    /// Load a key, retrying briefly on FileNotFound. Rotation by this code
    /// never leaves the key path empty, but an older nullclaw rotating
    /// concurrently (rename-then-publish) can. Never creates a key.
    fn loadKeyWithRetry(self: *const SecretStore, path: []const u8, attempts: usize, sleep_ms: u64) ![KEY_LEN]u8 {
        var i: usize = 0;
        while (true) : (i += 1) {
            if (self.loadKeyFromPath(path)) |key| return key else |err| {
                if (err != error.KeyNotFound or i + 1 >= attempts) {
                    return if (err == error.KeyNotFound) error.KeyReadFailed else err;
                }
            }
            std_compat.thread.sleep(sleep_ms * std.time.ns_per_ms);
        }
    }

    fn loadKeyFromPath(self: *const SecretStore, path: []const u8) ![KEY_LEN]u8 {
        const file = openKeyFile(path) catch |err| switch (err) {
            error.KeySymlink => return error.KeySymlink,
            error.FileNotFound => return error.KeyNotFound,
            else => return error.KeyReadFailed,
        };
        defer file.close();
        return self.readKeyFromFile(file);
    }

    /// Write `key` to a fresh `<path>.tmp.<random>` file (exclusive create,
    /// 0600 on POSIX), synced and closed. On failure the temp file is removed
    /// after it is closed.
    fn writeTempKey(path: []const u8, key: [KEY_LEN]u8, tmp_buf: *[std_compat.fs.max_path_bytes]u8) ![]const u8 {
        var hex_buf: [KEY_LEN * 2]u8 = undefined;
        _ = hexEncode(&key, &hex_buf);
        var rnd: [8]u8 = undefined;
        std_compat.crypto.random.bytes(&rnd);
        var rnd_hex: [16]u8 = undefined;
        _ = hexEncode(&rnd, &rnd_hex);
        const tmp_path = std.fmt.bufPrint(tmp_buf, "{s}.tmp.{s}", .{ path, rnd_hex }) catch return error.KeyWriteFailed;

        const file = fs_compat.createPath(tmp_path, .{
            .exclusive = true,
            .permissions = std_compat.fs.permissionsFromMode(0o600),
        }) catch return error.KeyWriteFailed;
        const wrote = blk: {
            file.writeAll(&hex_buf) catch break :blk false;
            file.sync() catch {};
            break :blk true;
        };
        file.close(); // close before any delete (required on Windows)
        if (!wrote) {
            fs_compat.deletePath(tmp_path) catch {};
            return error.KeyWriteFailed;
        }
        return tmp_path;
    }

    /// Publish `key` at `path` atomically without replacing an existing file.
    /// The key is written to a uniquely named temp file (exclusive create,
    /// 0600 on POSIX) in the same directory, then hard-linked to `path`, which
    /// fails with PathAlreadyExists instead of overwriting. Readers therefore
    /// only ever see a complete key, even if this process dies mid-write.
    fn writeKeyToPath(self: *const SecretStore, path: []const u8, key: [KEY_LEN]u8) !void {
        _ = self;
        if (std_compat.fs.path.dirname(path)) |parent| {
            fs_compat.makePath(parent) catch |err| {
                log.err("failed to create parent dir {s}: {}", .{ parent, err });
            };
        }

        var tmp_buf: [std_compat.fs.max_path_bytes]u8 = undefined;
        const tmp_path = try writeTempKey(path, key, &tmp_buf);
        defer fs_compat.deletePath(tmp_path) catch {};

        const cwd = std_compat.fs.cwd();
        if (comptime builtin.os.tag == .windows) {
            // Zig 0.16 hardLink is OperationUnsupported on Windows; its
            // renamePreserve is a real no-replace rename there.
            cwd.renamePreserve(tmp_path, cwd, path) catch |err| switch (err) {
                error.PathAlreadyExists => return error.PathAlreadyExists,
                else => return error.KeyWriteFailed,
            };
        } else {
            cwd.hardLink(tmp_path, cwd, path, .{}) catch |err| switch (err) {
                error.PathAlreadyExists => return error.PathAlreadyExists,
                else => return error.KeyWriteFailed,
            };
        }
    }
};

// ── Tests ──────────────────────────────────────────────────────────────

test "encrypt then decrypt roundtrip" {
    const key = [_]u8{0x42} ** 32;
    const nonce = [_]u8{0x01} ** 12;
    const plaintext = "hello nullclaw";

    var enc_buf: [256]u8 = undefined;
    const encrypted = try encrypt(key, nonce, plaintext, &enc_buf);

    var dec_buf: [256]u8 = undefined;
    const decrypted = try decrypt(key, nonce, encrypted, &dec_buf);

    try std.testing.expectEqualStrings(plaintext, decrypted);
}

test "hmac produces correct length" {
    const result = hmacSha256("secret", "message");
    try std.testing.expectEqual(@as(usize, 32), result.len);
}

test "hex encode decode roundtrip" {
    const data = [_]u8{ 0x00, 0x01, 0xfe, 0xff, 0xab, 0xcd };
    var enc_buf: [12]u8 = undefined;
    const encoded = hexEncode(&data, &enc_buf);
    try std.testing.expectEqualStrings("0001feffabcd", encoded);

    var dec_buf: [6]u8 = undefined;
    const decoded = try hexDecode(encoded, &dec_buf);
    try std.testing.expectEqualSlices(u8, &data, decoded);
}

test "hex decode odd length fails" {
    var buf: [4]u8 = undefined;
    try std.testing.expectError(error.OddHexLength, hexDecode("abc", &buf));
}

test "hex decode invalid chars fails" {
    var buf: [4]u8 = undefined;
    try std.testing.expectError(error.InvalidHex, hexDecode("zzzz", &buf));
}

test "secret store encrypt decrypt roundtrip" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);
    const secret = "sk-my-secret-api-key-12345";

    const encrypted = try store.encryptSecret(std.testing.allocator, secret);
    defer std.testing.allocator.free(encrypted);

    try std.testing.expect(std.mem.startsWith(u8, encrypted, "enc2:"));
    try std.testing.expect(!std.mem.eql(u8, encrypted, secret));

    const decrypted = try store.decryptSecret(std.testing.allocator, encrypted);
    defer std.testing.allocator.free(decrypted);

    try std.testing.expectEqualStrings(secret, decrypted);
}

test "secret store encrypt empty returns empty" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);
    const result = try store.encryptSecret(std.testing.allocator, "");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("", result);
}

test "secret store decrypt plaintext passthrough" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);
    const result = try store.decryptSecret(std.testing.allocator, "sk-plaintext-key");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("sk-plaintext-key", result);
}

test "secret store disabled returns plaintext" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, false);
    const result = try store.encryptSecret(std.testing.allocator, "sk-secret");
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("sk-secret", result);
}

test "secret store is encrypted detects prefix" {
    try std.testing.expect(SecretStore.isEncrypted("enc2:aabbcc"));
    try std.testing.expect(!SecretStore.isEncrypted("sk-plaintext"));
    try std.testing.expect(!SecretStore.isEncrypted(""));
}

test "secret store encrypting same value produces different ciphertext" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);
    const e1 = try store.encryptSecret(std.testing.allocator, "secret");
    defer std.testing.allocator.free(e1);
    const e2 = try store.encryptSecret(std.testing.allocator, "secret");
    defer std.testing.allocator.free(e2);

    try std.testing.expect(!std.mem.eql(u8, e1, e2));

    // Both should decrypt to same value
    const d1 = try store.decryptSecret(std.testing.allocator, e1);
    defer std.testing.allocator.free(d1);
    const d2 = try store.decryptSecret(std.testing.allocator, e2);
    defer std.testing.allocator.free(d2);
    try std.testing.expectEqualStrings("secret", d1);
    try std.testing.expectEqualStrings("secret", d2);
}

test "secret store different dirs cannot decrypt each other" {
    var tmp1 = std.testing.tmpDir(.{});
    defer tmp1.cleanup();
    const path1 = try @import("compat").fs.Dir.wrap(tmp1.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(path1);

    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();
    const path2 = try @import("compat").fs.Dir.wrap(tmp2.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(path2);

    const store1 = SecretStore.init(path1, true);
    const store2 = SecretStore.init(path2, true);

    const encrypted = try store1.encryptSecret(std.testing.allocator, "secret-for-store1");
    defer std.testing.allocator.free(encrypted);

    const result = store2.decryptSecret(std.testing.allocator, encrypted);
    try std.testing.expectError(error.DecryptionFailed, result);
}

test "secret store same dir interop" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store1 = SecretStore.init(tmp_path, true);
    const store2 = SecretStore.init(tmp_path, true);

    const encrypted = try store1.encryptSecret(std.testing.allocator, "cross-store-secret");
    defer std.testing.allocator.free(encrypted);

    const decrypted = try store2.decryptSecret(std.testing.allocator, encrypted);
    defer std.testing.allocator.free(decrypted);
    try std.testing.expectEqualStrings("cross-store-secret", decrypted);
}

test "secret store decrypts data encrypted before key rotation" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);

    const old_encrypted = try store.encryptSecret(std.testing.allocator, "old-secret");
    defer std.testing.allocator.free(old_encrypted);

    try store.rotateKey(std.testing.allocator);

    const new_encrypted = try store.encryptSecret(std.testing.allocator, "new-secret");
    defer std.testing.allocator.free(new_encrypted);

    const old_decrypted = try store.decryptSecret(std.testing.allocator, old_encrypted);
    defer std.testing.allocator.free(old_decrypted);
    try std.testing.expectEqualStrings("old-secret", old_decrypted);

    const new_decrypted = try store.decryptSecret(std.testing.allocator, new_encrypted);
    defer std.testing.allocator.free(new_decrypted);
    try std.testing.expectEqualStrings("new-secret", new_decrypted);
}

test "secret store preserves decryptability across multiple key rotations" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);

    const oldest_encrypted = try store.encryptSecret(std.testing.allocator, "oldest-secret");
    defer std.testing.allocator.free(oldest_encrypted);

    try store.rotateKey(std.testing.allocator);

    const middle_encrypted = try store.encryptSecret(std.testing.allocator, "middle-secret");
    defer std.testing.allocator.free(middle_encrypted);

    try store.rotateKey(std.testing.allocator);

    const newest_encrypted = try store.encryptSecret(std.testing.allocator, "newest-secret");
    defer std.testing.allocator.free(newest_encrypted);

    const oldest_decrypted = try store.decryptSecret(std.testing.allocator, oldest_encrypted);
    defer std.testing.allocator.free(oldest_decrypted);
    try std.testing.expectEqualStrings("oldest-secret", oldest_decrypted);

    const middle_decrypted = try store.decryptSecret(std.testing.allocator, middle_encrypted);
    defer std.testing.allocator.free(middle_decrypted);
    try std.testing.expectEqualStrings("middle-secret", middle_decrypted);

    const newest_decrypted = try store.decryptSecret(std.testing.allocator, newest_encrypted);
    defer std.testing.allocator.free(newest_decrypted);
    try std.testing.expectEqualStrings("newest-secret", newest_decrypted);
}

// ── Additional encryption tests ──────────────────────────────────

test "secret store unicode roundtrip" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);
    const secret = "sk-\xc3\xa9mojis-\xf0\x9f\xa6\x80-test";

    const encrypted = try store.encryptSecret(std.testing.allocator, secret);
    defer std.testing.allocator.free(encrypted);

    const decrypted = try store.decryptSecret(std.testing.allocator, encrypted);
    defer std.testing.allocator.free(decrypted);
    try std.testing.expectEqualStrings(secret, decrypted);
}

test "secret store key file created on first encrypt" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);

    const encrypted = try store.encryptSecret(std.testing.allocator, "trigger-key-creation");
    defer std.testing.allocator.free(encrypted);

    // Key file should exist now
    const key_path = store.keyPath();
    const file = try fs_compat.openPath(key_path, .{});
    defer file.close();
    var buf: [128]u8 = undefined;
    const bytes_read = try file.readAll(&buf);
    // Key is hex-encoded 32 bytes = 64 hex chars
    try std.testing.expectEqual(@as(usize, KEY_LEN * 2), bytes_read);
}

fn testTmpPath(tmp_dir: anytype) ![]u8 {
    return try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
}

test "secret store rejects wrong-length or malformed key files" {
    const bad_keys = [_][]const u8{
        "", // empty
        "00", // one byte
        "0" ** (KEY_LEN * 2 - 2), // truncated, even length
        "0" ** (KEY_LEN * 2 - 1), // truncated, odd length
        "0" ** (KEY_LEN * 2 + 2), // oversized
        "0" ** 400, // far oversized (beyond the read buffer)
        "g" ** (KEY_LEN * 2), // right length, not hex
        "dGhpcyBpcyBhIGJhc2U2NCBrZXkgbm90IGhleA==", // base64, not hex
    };
    for (bad_keys) |content| {
        var tmp_dir = std.testing.tmpDir(.{});
        defer tmp_dir.cleanup();
        const tmp_path = try testTmpPath(&tmp_dir);
        defer std.testing.allocator.free(tmp_path);
        try @import("compat").fs.Dir.wrap(tmp_dir.dir).writeFile(.{ .sub_path = ".secret_key", .data = content });

        const store = SecretStore.init(tmp_path, true);
        try std.testing.expectError(
            error.KeyCorrupt,
            store.encryptSecret(std.testing.allocator, "must-not-encrypt"),
        );
        // The bad file is left untouched (never replaced by a fresh key).
        const after = try fs_compat.readFileAlloc(tmp_dir.dir, std.testing.allocator, ".secret_key", 1024);
        defer std.testing.allocator.free(after);
        try std.testing.expectEqualStrings(content, after);
    }
}

test "secret store refuses symlinked key path without following it" {
    if (@import("builtin").os.tag == .windows or @import("builtin").os.tag == .wasi) return error.SkipZigTest;

    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    // Valid-looking key behind the link: following it would "work".
    const victim = [_]u8{'a'} ** (KEY_LEN * 2);
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).writeFile(.{ .sub_path = "victim-key", .data = &victim });
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).symLink("victim-key", ".secret_key", .{});

    const store = SecretStore.init(tmp_path, true);
    try std.testing.expectError(error.KeySymlink, store.encryptSecret(std.testing.allocator, "x"));
    try std.testing.expectError(error.KeySymlink, store.decryptSecret(std.testing.allocator, "enc2:" ++ "00" ** 40));

    // Dangling symlink: must not be "created through" either.
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).deleteFile(".secret_key");
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).symLink("does-not-exist", ".secret_key", .{});
    try std.testing.expectError(error.KeySymlink, store.encryptSecret(std.testing.allocator, "x"));
    try std.testing.expectError(error.FileNotFound, tmp_dir.dir.access(std.testing.io, "does-not-exist", .{}));

    const unchanged = try fs_compat.readFileAlloc(tmp_dir.dir, std.testing.allocator, "victim-key", 128);
    defer std.testing.allocator.free(unchanged);
    try std.testing.expectEqualStrings(&victim, unchanged);
}

test "secret store key creation does not replace an existing key" {
    var tmp_dir = std.testing.tmpDir(.{ .iterate = true });
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);

    const existing = [_]u8{0x5a} ** KEY_LEN;
    var existing_hex: [KEY_LEN * 2]u8 = undefined;
    _ = hexEncode(&existing, &existing_hex);
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).writeFile(.{ .sub_path = ".secret_key", .data = &existing_hex });

    // Direct publish onto an existing key must refuse and leave it intact.
    const other = [_]u8{0x11} ** KEY_LEN;
    try std.testing.expectError(error.PathAlreadyExists, store.writeKeyToPath(store.keyPath(), other));
    const after = try fs_compat.readFileAlloc(tmp_dir.dir, std.testing.allocator, ".secret_key", 128);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualStrings(&existing_hex, after);

    // No temp files are left behind.
    var count: usize = 0;
    var it = tmp_dir.dir.iterate();
    while (try it.next(std.testing.io)) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 1), count);
}

test "secret store two creations in sequence yield the same key" {
    var tmp_dir = std.testing.tmpDir(.{ .iterate = true });
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);

    const first = SecretStore.init(tmp_path, true);
    const second = SecretStore.init(tmp_path, true);
    const key_a = try first.loadOrCreateKey();
    const key_b = try second.loadOrCreateKey();
    try std.testing.expectEqualSlices(u8, &key_a, &key_b);

    // Loser of a create race (write refused) adopts the winner's key.
    const loser_key = [_]u8{0x77} ** KEY_LEN;
    try std.testing.expectError(error.PathAlreadyExists, second.writeKeyToPath(second.keyPath(), loser_key));
    const key_c = try second.loadOrCreateKey();
    try std.testing.expectEqualSlices(u8, &key_a, &key_c);

    // Only the key file remains (temp file cleaned up).
    var count: usize = 0;
    var it = tmp_dir.dir.iterate();
    while (try it.next(std.testing.io)) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 1), count);
}

test "secret store valid key round-trips and legacy-format ciphertext still decrypts" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);

    // Legacy format: 64 hex chars, here with a trailing newline as older
    // versions/editors may have left.
    const legacy_key = [_]u8{0x42} ** KEY_LEN;
    var legacy_hex: [KEY_LEN * 2 + 1]u8 = undefined;
    _ = hexEncode(&legacy_key, legacy_hex[0 .. KEY_LEN * 2]);
    legacy_hex[KEY_LEN * 2] = '\n';
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).writeFile(.{ .sub_path = ".secret_key", .data = &legacy_hex });

    // Ciphertext produced independently of SecretStore: enc2:<hex(nonce||ct||tag)>.
    const nonce = [_]u8{0x09} ** NONCE_LEN;
    var ct_buf: [64]u8 = undefined;
    const ct = try encrypt(legacy_key, nonce, "sk-legacy-secret", &ct_buf);
    var blob: [NONCE_LEN + 64]u8 = undefined;
    @memcpy(blob[0..NONCE_LEN], &nonce);
    @memcpy(blob[NONCE_LEN..][0..ct.len], ct);
    var hex_blob: [(NONCE_LEN + 64) * 2]u8 = undefined;
    const hex = hexEncode(blob[0 .. NONCE_LEN + ct.len], &hex_blob);
    var enc_buf: [5 + hex_blob.len]u8 = undefined;
    const legacy_value = try std.fmt.bufPrint(&enc_buf, "enc2:{s}", .{hex});

    const store = SecretStore.init(tmp_path, true);
    const decrypted = try store.decryptSecret(std.testing.allocator, legacy_value);
    defer std.testing.allocator.free(decrypted);
    try std.testing.expectEqualStrings("sk-legacy-secret", decrypted);

    // And a fresh round trip with the same store.
    const enc = try store.encryptSecret(std.testing.allocator, "round-trip");
    defer std.testing.allocator.free(enc);
    const dec = try store.decryptSecret(std.testing.allocator, enc);
    defer std.testing.allocator.free(dec);
    try std.testing.expectEqualStrings("round-trip", dec);
}

test "secret store stale concurrent rotation cannot destroy a key" {
    var tmp_dir = std.testing.tmpDir(.{ .iterate = true });
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);

    const ct0 = try store.encryptSecret(std.testing.allocator, "secret-under-k0");
    defer std.testing.allocator.free(ct0);
    const k0 = try store.loadOrCreateKey();

    // Process A and process B both observed K0 and both decide to rotate.
    // A completes first.
    try store.rotateKeyFrom(k0);
    const k1 = try store.loadOrCreateKey();
    try std.testing.expect(!std.mem.eql(u8, &k0, &k1));
    const ct1 = try store.encryptSecret(std.testing.allocator, "secret-under-k1");
    defer std.testing.allocator.free(ct1);

    // B now runs its (stale) rotation. It must not touch K1 or K0.
    try store.rotateKeyFrom(k0);
    const still = try store.loadOrCreateKey();
    try std.testing.expectEqualSlices(u8, &k1, &still);

    const d0 = try store.decryptSecret(std.testing.allocator, ct0);
    defer std.testing.allocator.free(d0);
    try std.testing.expectEqualStrings("secret-under-k0", d0);
    const d1 = try store.decryptSecret(std.testing.allocator, ct1);
    defer std.testing.allocator.free(d1);
    try std.testing.expectEqualStrings("secret-under-k1", d1);

    // Key file never disappeared, and no lock/temp files linger.
    var it = tmp_dir.dir.iterate();
    while (try it.next(std.testing.io)) |entry| {
        try std.testing.expect(std.mem.indexOf(u8, entry.name, ".tmp.") == null);
        try std.testing.expect(!std.mem.endsWith(u8, entry.name, ".rotate.lock"));
    }
}

test "secret store rotation is refused while the rotation lock is held" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);
    const k0 = try store.loadOrCreateKey();

    try @import("compat").fs.Dir.wrap(tmp_dir.dir).writeFile(.{ .sub_path = ".secret_key.rotate.lock", .data = "" });
    try std.testing.expectError(error.KeyRotateFailed, store.rotateKeyFrom(k0));
    const unchanged = try store.loadOrCreateKey();
    try std.testing.expectEqualSlices(u8, &k0, &unchanged);
}

test "secret store key re-read retries through a missing-key gap" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);

    const key = [_]u8{0x3c} ** KEY_LEN;
    const Publisher = struct {
        fn run(s: *const SecretStore, k: [KEY_LEN]u8) void {
            std_compat.thread.sleep(40 * std.time.ns_per_ms);
            s.writeKeyToPath(s.keyPath(), k) catch {};
        }
    };
    const t = try std.Thread.spawn(.{}, Publisher.run, .{ &store, key });
    defer t.join();
    const got = try store.loadKeyWithRetry(store.keyPath(), 50, 10);
    try std.testing.expectEqualSlices(u8, &key, &got);

    // A key that never appears is reported as a read failure, not created.
    var empty_dir = std.testing.tmpDir(.{});
    defer empty_dir.cleanup();
    const empty_path = try testTmpPath(&empty_dir);
    defer std.testing.allocator.free(empty_path);
    const empty_store = SecretStore.init(empty_path, true);
    try std.testing.expectError(error.KeyReadFailed, empty_store.loadKeyWithRetry(empty_store.keyPath(), 2, 1));
    try std.testing.expectError(error.FileNotFound, empty_dir.dir.access(std.testing.io, ".secret_key", .{}));
}

fn countEntries(dir: std.Io.Dir, prefix: []const u8) !usize {
    var count: usize = 0;
    var it = dir.iterate();
    while (try it.next(std.testing.io)) |entry| {
        if (std.mem.startsWith(u8, entry.name, prefix)) count += 1;
    }
    return count;
}

test "secret store key published by a broken-lock rotation stays recoverable" {
    var tmp_dir = std.testing.tmpDir(.{ .iterate = true });
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);

    const k0 = try store.loadOrCreateKey();
    // Both rotations passed the observed-key check on K0 (the lock was
    // broken under the first). The first publishes K1...
    try store.publishRotated(k0);
    const k1 = try store.loadOrCreateKey();
    try std.testing.expect(!std.mem.eql(u8, &k0, &k1));
    const ct1 = try store.encryptSecret(std.testing.allocator, "secret-under-k1");
    defer std.testing.allocator.free(ct1);
    // ...and the second, still holding K0 as "current", publishes K2 over it.
    try store.publishRotated(k0);
    const k2 = try store.loadOrCreateKey();
    try std.testing.expect(!std.mem.eql(u8, &k1, &k2));

    const d1 = try store.decryptSecret(std.testing.allocator, ct1);
    defer std.testing.allocator.free(d1);
    try std.testing.expectEqualStrings("secret-under-k1", d1);
    try std.testing.expect(store.archiveHasKey(k0));
    try std.testing.expect(store.archiveHasKey(k1));
    try std.testing.expect(store.archiveHasKey(k2));
}

test "secret store archive candidate filter accepts unknown entry kinds" {
    const prefix = ".secret_key.prev.";
    try std.testing.expect(SecretStore.isArchiveCandidate(.file, ".secret_key.prev.1", prefix));
    try std.testing.expect(SecretStore.isArchiveCandidate(.unknown, ".secret_key.prev.1", prefix));
    try std.testing.expect(!SecretStore.isArchiveCandidate(.directory, ".secret_key.prev.1", prefix));
    try std.testing.expect(!SecretStore.isArchiveCandidate(.file, ".secret_key.tmp.1", prefix));
}

test "secret store lock with future or ancient mtime is stale" {
    const now: i128 = 1_000_000 * std.time.ns_per_s;
    try std.testing.expect(!SecretStore.lockIsStale(now - 5 * std.time.ns_per_s, now));
    try std.testing.expect(SecretStore.lockIsStale(now - 120 * std.time.ns_per_s, now));
    try std.testing.expect(SecretStore.lockIsStale(now + 120 * std.time.ns_per_s, now));
    try std.testing.expect(!SecretStore.lockIsStale(now + 5 * std.time.ns_per_s, now));
}

test "secret store dangling symlink lock does not block rotation" {
    if (@import("builtin").os.tag == .windows or @import("builtin").os.tag == .wasi) return error.SkipZigTest;
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);
    const k0 = try store.loadOrCreateKey();
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).symLink("nowhere", ".secret_key.rotate.lock", .{});
    try store.rotateKeyFrom(k0);
    const k1 = try store.loadOrCreateKey();
    try std.testing.expect(!std.mem.eql(u8, &k0, &k1));
}

test "secret store failed rotation leaves no new files" {
    var tmp_dir = std.testing.tmpDir(.{ .iterate = true });
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);
    const k0 = try store.loadOrCreateKey();

    SecretStore.test_publish_mode = .fail;
    defer SecretStore.test_publish_mode = .real;
    var round: usize = 0;
    while (round < 3) : (round += 1) {
        try std.testing.expectError(error.KeyRotateFailed, store.rotateKeyFrom(k0));
        // Only the single archive of the current key (added once, reused
        // after) may exist; nothing for the unpublished new key, no temp files.
        try std.testing.expectEqual(@as(usize, 1), try countEntries(tmp_dir.dir, ".secret_key.prev."));
        try std.testing.expectEqual(@as(usize, 0), try countEntries(tmp_dir.dir, ".secret_key.tmp."));
        try std.testing.expectEqual(@as(usize, 0), try countEntries(tmp_dir.dir, ".secret_key.rotate.lock"));
    }
    const same = try store.loadOrCreateKey();
    try std.testing.expectEqualSlices(u8, &k0, &same);
}

test "secret store uncommitted archive temp file does not count as archived" {
    var tmp_dir = std.testing.tmpDir(.{ .iterate = true });
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);

    const k0 = [_]u8{0x21} ** KEY_LEN;
    var hex: [KEY_LEN * 2]u8 = undefined;
    _ = hexEncode(&k0, &hex);
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).writeFile(.{ .sub_path = ".secret_key.prev.123.tmp.abcd", .data = &hex });
    try std.testing.expect(!store.archiveHasKey(k0));
    try @import("compat").fs.Dir.wrap(tmp_dir.dir).writeFile(.{ .sub_path = ".secret_key.prev.123", .data = &hex });
    try std.testing.expect(store.archiveHasKey(k0));
}

test "secret store ambiguous publish failure keeps the new key archive" {
    var tmp_dir = std.testing.tmpDir(.{ .iterate = true });
    defer tmp_dir.cleanup();
    const tmp_path = try testTmpPath(&tmp_dir);
    defer std.testing.allocator.free(tmp_path);
    const store = SecretStore.init(tmp_path, true);
    const k0 = try store.loadOrCreateKey();
    defer SecretStore.test_publish_mode = .real;

    // Rename reported failure and the temp file is gone: it may have
    // committed, so the new key's archive must be kept (current + new).
    SecretStore.test_publish_mode = .lose_tmp;
    try std.testing.expectError(error.KeyRotateFailed, store.publishRotated(k0));
    try std.testing.expectEqual(@as(usize, 2), try countEntries(tmp_dir.dir, ".secret_key.prev."));

    // Rename really committed but reported an error: treated as success and
    // the live key is archived.
    SecretStore.test_publish_mode = .commit_but_report_error;
    try store.publishRotated(k0);
    const live = try store.loadOrCreateKey();
    try std.testing.expect(!std.mem.eql(u8, &k0, &live));
    try std.testing.expect(store.archiveHasKey(live));
}

test "secret store auto-rotation cooldown is per key path and expires" {
    defer {
        SecretStore.test_now_ns = null;
        SecretStore.test_cooldown_ns = null;
    }
    SecretStore.test_now_ns = 5_000 * std.time.ns_per_s;
    SecretStore.test_cooldown_ns = 100 * std.time.ns_per_s;
    const a = "/cooldown-test/a/.secret_key";
    const b = "/cooldown-test/b/.secret_key";
    try std.testing.expect(SecretStore.claimAutoRotation(a));
    try std.testing.expect(!SecretStore.claimAutoRotation(a)); // within cooldown
    try std.testing.expect(SecretStore.claimAutoRotation(b)); // other path unaffected
    SecretStore.test_now_ns = 5_099 * std.time.ns_per_s;
    try std.testing.expect(!SecretStore.claimAutoRotation(a));
    SecretStore.test_now_ns = 5_101 * std.time.ns_per_s;
    try std.testing.expect(SecretStore.claimAutoRotation(a)); // cooled down: runs again
    try std.testing.expect(!SecretStore.claimAutoRotation(a));
}

test "secret store tampered ciphertext detected" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);
    const encrypted = try store.encryptSecret(std.testing.allocator, "sensitive-data");
    defer std.testing.allocator.free(encrypted);

    // Flip a byte in the hex ciphertext (after "enc2:" prefix)
    // We need to decode hex, tamper, then re-encode
    const hex_str = encrypted[5..];
    var decode_buf: [8192]u8 = undefined;
    const blob = try hexDecode(hex_str, &decode_buf);

    // Tamper with a byte after the nonce
    var tampered_blob: [8192]u8 = undefined;
    @memcpy(tampered_blob[0..blob.len], blob);
    if (blob.len > NONCE_LEN) {
        tampered_blob[NONCE_LEN] ^= 0xff;
    }

    // Re-encode to hex
    var hex_out: [16384]u8 = undefined;
    const tampered_hex = hexEncode(tampered_blob[0..blob.len], &hex_out);

    // Build tampered string: "enc2:" + tampered_hex
    var tampered_full: [16400]u8 = undefined;
    @memcpy(tampered_full[0..5], "enc2:");
    @memcpy(tampered_full[5..][0..tampered_hex.len], tampered_hex);
    const tampered_str = tampered_full[0 .. 5 + tampered_hex.len];

    const result = store.decryptSecret(std.testing.allocator, tampered_str);
    try std.testing.expectError(error.DecryptionFailed, result);
}

test "secret store truncated ciphertext returns error" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);
    // Trigger key creation first
    const setup = try store.encryptSecret(std.testing.allocator, "setup");
    defer std.testing.allocator.free(setup);

    // Only a few bytes — shorter than nonce
    const result = store.decryptSecret(std.testing.allocator, "enc2:aabbccdd");
    try std.testing.expectError(error.CiphertextTooShort, result);
}

test "secret store corrupt hex returns error" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);
    // Trigger key creation
    const setup = try store.encryptSecret(std.testing.allocator, "setup");
    defer std.testing.allocator.free(setup);

    const result = store.decryptSecret(std.testing.allocator, "enc2:not-valid-hex!!");
    try std.testing.expectError(error.CorruptHex, result);
}

test "encrypt with different nonce produces different output" {
    const key = [_]u8{0x42} ** 32;
    const nonce1 = [_]u8{0x01} ** 12;
    const nonce2 = [_]u8{0x02} ** 12;
    const plaintext = "same input";

    var enc1_buf: [256]u8 = undefined;
    const e1 = try encrypt(key, nonce1, plaintext, &enc1_buf);

    var enc2_buf: [256]u8 = undefined;
    const e2 = try encrypt(key, nonce2, plaintext, &enc2_buf);

    // Different nonces -> different ciphertext
    try std.testing.expect(!std.mem.eql(u8, e1, e2));

    // Both decrypt to same value
    var dec1_buf: [256]u8 = undefined;
    const d1 = try decrypt(key, nonce1, e1, &dec1_buf);
    try std.testing.expectEqualStrings(plaintext, d1);

    var dec2_buf: [256]u8 = undefined;
    const d2 = try decrypt(key, nonce2, e2, &dec2_buf);
    try std.testing.expectEqualStrings(plaintext, d2);
}

test "decrypt with wrong key fails" {
    const key1 = [_]u8{0x01} ** 32;
    const key2 = [_]u8{0x02} ** 32;
    const nonce = [_]u8{0xAB} ** 12;
    const plaintext = "secret message";

    var enc_buf: [256]u8 = undefined;
    const encrypted = try encrypt(key1, nonce, plaintext, &enc_buf);

    var dec_buf: [256]u8 = undefined;
    const result = decrypt(key2, nonce, encrypted, &dec_buf);
    try std.testing.expectError(error.DecryptionFailed, result);
}

test "encrypt buffer too small fails" {
    const key = [_]u8{0x42} ** 32;
    const nonce = [_]u8{0x01} ** 12;
    const plaintext = "hello";

    var tiny_buf: [5]u8 = undefined; // Too small (needs plaintext.len + 16 for tag)
    const result = encrypt(key, nonce, plaintext, &tiny_buf);
    try std.testing.expectError(error.BufferTooSmall, result);
}

test "decrypt ciphertext too short fails" {
    const key = [_]u8{0x42} ** 32;
    const nonce = [_]u8{0x01} ** 12;

    // Less than tag length
    var dec_buf: [256]u8 = undefined;
    const result = decrypt(key, nonce, "short", &dec_buf);
    try std.testing.expectError(error.CiphertextTooShort, result);
}

test "hmac same input same output" {
    const r1 = hmacSha256("key", "message");
    const r2 = hmacSha256("key", "message");
    try std.testing.expectEqualSlices(u8, &r1, &r2);
}

test "hmac different keys different output" {
    const r1 = hmacSha256("key1", "message");
    const r2 = hmacSha256("key2", "message");
    try std.testing.expect(!std.mem.eql(u8, &r1, &r2));
}

test "hmac different messages different output" {
    const r1 = hmacSha256("key", "message1");
    const r2 = hmacSha256("key", "message2");
    try std.testing.expect(!std.mem.eql(u8, &r1, &r2));
}

test "hex encode empty" {
    var buf: [4]u8 = undefined;
    const result = hexEncode(&[_]u8{}, &buf);
    try std.testing.expectEqual(@as(usize, 0), result.len);
}

test "hex decode empty" {
    var buf: [4]u8 = undefined;
    const result = try hexDecode("", &buf);
    try std.testing.expectEqual(@as(usize, 0), result.len);
}

test "hex encode all bytes" {
    const data = [_]u8{ 0x00, 0xff };
    var buf: [4]u8 = undefined;
    const result = hexEncode(&data, &buf);
    try std.testing.expectEqualStrings("00ff", result);
}

test "hex decode uppercase" {
    var buf: [2]u8 = undefined;
    const result = try hexDecode("AABB", &buf);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB }, result);
}

test "hex decode mixed case" {
    var buf: [2]u8 = undefined;
    const result = try hexDecode("aAbB", &buf);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB }, result);
}

test "secret store is encrypted short strings" {
    try std.testing.expect(!SecretStore.isEncrypted("enc"));
    try std.testing.expect(!SecretStore.isEncrypted("enc2"));
    try std.testing.expect(SecretStore.isEncrypted("enc2:x"));
    try std.testing.expect(!SecretStore.isEncrypted("ENC2:x"));
}

test "secret store encrypt decrypt multiple values same store" {
    var tmp_dir = std.testing.tmpDir(.{});
    defer tmp_dir.cleanup();
    const tmp_path = try @import("compat").fs.Dir.wrap(tmp_dir.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(tmp_path);

    const store = SecretStore.init(tmp_path, true);

    const secrets = [_][]const u8{ "secret-1", "secret-2", "secret-3" };
    var encrypted: [3][]u8 = undefined;

    for (secrets, 0..) |s, i| {
        encrypted[i] = try store.encryptSecret(std.testing.allocator, s);
    }
    defer for (&encrypted) |e| std.testing.allocator.free(e);

    for (secrets, 0..) |expected, i| {
        const dec = try store.decryptSecret(std.testing.allocator, encrypted[i]);
        defer std.testing.allocator.free(dec);
        try std.testing.expectEqualStrings(expected, dec);
    }
}

test "ChaCha20Poly1305.decrypt tag failure returns DecryptionFailed not segfault" {
    const key: [32]u8 = [_]u8{1} ** 32;
    const nonce: [12]u8 = [_]u8{2} ** 12;
    const plaintext = "secret data";

    // Encrypt to a stack buffer.
    var ct_buf: [64]u8 = undefined;
    const ct = try encrypt(key, nonce, plaintext, &ct_buf);

    // Tamper the last byte (corrupts the auth tag).
    var tampered: [64]u8 = ct_buf;
    tampered[ct.len - 1] ^= 0xFF;

    // Decrypt MUST return error, not segfault. Stack buffer is the
    // only allowed output target per AGENTS.md §10.
    var pt_buf: [64]u8 = undefined;
    const result = decrypt(key, nonce, tampered[0..ct.len], &pt_buf);
    try std.testing.expectError(error.DecryptionFailed, result);

    // Tamper at start-of-tag boundary (offset = ct.len - 16, the first byte
    // of Poly1305 tag) — catches a hypothetical regression where only the
    // tag-trailing byte is checked.
    var tampered2: [64]u8 = ct_buf;
    const tag_start = ct.len - 16;
    tampered2[tag_start] ^= 0xFF;
    var pt_buf2: [64]u8 = undefined;
    try std.testing.expectError(error.DecryptionFailed, decrypt(key, nonce, tampered2[0..ct.len], &pt_buf2));

    // Tamper a ciphertext byte (before the tag) — the AEAD must reject
    // the modification because it invalidates the Poly1305 MAC.
    var tampered3: [64]u8 = ct_buf;
    tampered3[0] ^= 0xFF;
    var pt_buf3: [64]u8 = undefined;
    try std.testing.expectError(error.DecryptionFailed, decrypt(key, nonce, tampered3[0..ct.len], &pt_buf3));
}
