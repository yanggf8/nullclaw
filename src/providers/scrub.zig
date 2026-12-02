const std = @import("std");
const std_compat = @import("compat");
const builtin = @import("builtin");
const util = @import("../util.zig");

const DEFAULT_MAX_API_ERROR_CHARS: usize = 200;
const MIN_MAX_API_ERROR_CHARS: usize = 200;
const MAX_MAX_API_ERROR_CHARS: usize = 10_000;

const NO_API_ERROR_LIMIT_OVERRIDE: usize = 0;
var max_api_error_chars_override: std.atomic.Value(usize) =
    std.atomic.Value(usize).init(NO_API_ERROR_LIMIT_OVERRIDE);

pub const ApiErrorLimitOverrideError = error{OutOfRange};

/// Set process-wide API error truncation limit from config.
/// Null clears the override and falls back to env/default behavior.
pub fn setApiErrorLimitOverride(limit: ?u32) ApiErrorLimitOverrideError!void {
    if (limit) |v| {
        const n: usize = @intCast(v);
        if (n < MIN_MAX_API_ERROR_CHARS or n > MAX_MAX_API_ERROR_CHARS) {
            return error.OutOfRange;
        }
        max_api_error_chars_override.store(n, .release);
        return;
    }
    max_api_error_chars_override.store(NO_API_ERROR_LIMIT_OVERRIDE, .release);
}

fn readMaxApiErrorCharsFromEnv() usize {
    if (std_compat.process.getEnvVarOwned(std.heap.page_allocator, "NULLCLAW_MAX_ERROR_CHARS")) |env_val| {
        defer std.heap.page_allocator.free(env_val);
        const val = std.fmt.parseInt(usize, env_val, 10) catch DEFAULT_MAX_API_ERROR_CHARS;
        return if (val < MIN_MAX_API_ERROR_CHARS)
            MIN_MAX_API_ERROR_CHARS
        else if (val > MAX_MAX_API_ERROR_CHARS)
            MAX_MAX_API_ERROR_CHARS
        else
            val;
    } else |_| {
        return DEFAULT_MAX_API_ERROR_CHARS;
    }
}

fn getMaxApiErrorChars() usize {
    const override = max_api_error_chars_override.load(.acquire);
    if (override != NO_API_ERROR_LIMIT_OVERRIDE) return override;
    if (builtin.is_test) return DEFAULT_MAX_API_ERROR_CHARS;
    return readMaxApiErrorCharsFromEnv();
}

/// Characters of a prefixed token or a `key=value` secret. Deliberately
/// without `/`, `+`, `=`: tool output is full of paths, URLs and `==`.
fn isSecretChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == ':';
}

/// Characters of a credential that is known to be one (Bearer / Basic value,
/// `key=` query value): also base64 / URL-encoding `/`, `+`, `=`, so such a
/// value is redacted whole.
fn isCredentialChar(c: u8) bool {
    return isSecretChar(c) or c == '/' or c == '+' or c == '=';
}

fn tokenEnd(input: []const u8, from: usize) usize {
    var end = from;
    for (input[from..]) |c| {
        if (isSecretChar(c)) {
            end += 1;
        } else {
            break;
        }
    }
    return end;
}

fn credentialEnd(input: []const u8, from: usize) usize {
    var end = from;
    while (end < input.len and isCredentialChar(input[end])) end += 1;
    return end;
}

/// A token prefix starts a token only at the start of the text or after a
/// character that cannot be part of a word (`task-runner`, `flask-admin` are
/// not tokens). A `/` does start one: clone URLs (`https://ghp_...@github.com`)
/// and URL paths (`/keys/sk-...`) carry tokens.
fn isTokenStart(input: []const u8, pos: usize) bool {
    if (pos == 0) return true;
    const c = input[pos - 1];
    return !(std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.');
}

/// npm's environment variables without a further `_` after `npm_`.
const npm_env_names_without_underscore = [_][]const u8{ "execpath", "command" };

/// `npm_<name>=` where `<name>` is one of npm's environment variables
/// (`npm_config_registry`, `npm_package_name`, `npm_execpath`, ...), not an
/// npm token (`npm_` + 36 base62 characters, no `_`).
fn isNpmEnvAssignment(prefix: []const u8, input: []const u8, content_start: usize, end: usize) bool {
    if (!std.mem.eql(u8, prefix, "npm_")) return false;
    if (end >= input.len or input[end] != '=') return false;
    const name = input[content_start..end];
    if (std.mem.indexOfScalar(u8, name, '_') != null) return true;
    for (npm_env_names_without_underscore) |known| {
        if (std.mem.eql(u8, name, known)) return true;
    }
    return false;
}

/// Scrub known secret-like token prefixes from text.
/// Redacts tokens with prefixes like `sk-`, `xoxb-`, `ghp_`, etc.
pub fn scrubSecretPatterns(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const prefixes = [_][]const u8{
        "sk-",  "xoxb-", "xoxp-", "ghp_",
        "gho_", "ghs_",  "ghu_",  "glpat-",
        "AKIA", "pypi-", "npm_",  "shpat_",
    };
    const redacted = "[REDACTED]";

    var result: std.ArrayListUnmanaged(u8) = .empty;
    errdefer result.deinit(allocator);

    var i: usize = 0;
    while (i < input.len) {
        // 1. Check key-value patterns: api_key=VALUE, token=VALUE, etc.
        if (matchKeyValueSecret(input, i)) |kv| {
            // Keep key + separator, redact the value (show first 4 chars)
            try result.appendSlice(allocator, input[i..kv.value_start]);
            const val = input[kv.value_start..kv.value_end];
            if (val.len > 4) {
                try result.appendSlice(allocator, val[0..4]);
            }
            try result.appendSlice(allocator, redacted);
            i = kv.value_end;
            continue;
        }

        // 2. Check "bearer TOKEN" (case-insensitive)
        if (matchBearerToken(input, i)) |bt| {
            try result.appendSlice(allocator, input[i .. i + bt.prefix_len]);
            const val = input[i + bt.prefix_len .. bt.end];
            if (val.len > 4) {
                try result.appendSlice(allocator, val[0..4]);
            }
            try result.appendSlice(allocator, redacted);
            i = bt.end;
            continue;
        }

        // 2b. "Authorization: Basic CREDENTIALS": the value is user:password
        // in base64, so none of it is kept.
        if (matchBasicAuth(input, i)) |ba| {
            try result.appendSlice(allocator, input[i..ba.value_start]);
            try result.appendSlice(allocator, redacted);
            i = ba.value_end;
            continue;
        }

        // 2c. URL userinfo: "scheme://user:pass@host" keeps "://" and "@host".
        if (matchUrlUserinfo(input, i)) |at| {
            try result.appendSlice(allocator, "://");
            try result.appendSlice(allocator, redacted);
            i = at;
            continue;
        }

        // 2d. A `key=` query parameter (`?key=` / `&key=`, e.g. Google API keys).
        if (matchQueryKey(input, i)) |kv| {
            try result.appendSlice(allocator, input[i..kv.value_start]);
            const val = input[kv.value_start..kv.value_end];
            if (val.len > 4) {
                try result.appendSlice(allocator, val[0..4]);
            }
            try result.appendSlice(allocator, redacted);
            i = kv.value_end;
            continue;
        }

        // 3. Check prefix-based tokens
        var matched = false;
        for (prefixes) |prefix| {
            if (i + prefix.len <= input.len and std.mem.eql(u8, input[i..][0..prefix.len], prefix) and isTokenStart(input, i)) {
                const content_start = i + prefix.len;
                const end = tokenEnd(input, content_start);
                if (end > content_start and !isNpmEnvAssignment(prefix, input, content_start, end)) {
                    try result.appendSlice(allocator, redacted);
                    i = end;
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            try result.append(allocator, input[i]);
            i += 1;
        }
    }

    return try result.toOwnedSlice(allocator);
}

const KeyValueMatch = struct { value_start: usize, value_end: usize };

/// Match patterns like `api_key=VALUE`, `token=VALUE`, `password: VALUE`, `secret=VALUE`.
fn matchKeyValueSecret(input: []const u8, pos: usize) ?KeyValueMatch {
    const keywords = [_][]const u8{
        "api_key", "api-key",    "apikey",
        "token",   "password",   "passwd",
        "secret",  "api_secret", "access_key",
    };
    for (keywords) |kw| {
        if (pos + kw.len >= input.len) continue;
        if (!eqlLowercase(input[pos..][0..kw.len], kw)) continue;
        // Check separator after keyword: `=`, `:`, `= `, `: `
        var sep_end = pos + kw.len;
        if (sep_end < input.len and (input[sep_end] == '=' or input[sep_end] == ':')) {
            sep_end += 1;
            // Skip optional space after separator
            while (sep_end < input.len and input[sep_end] == ' ') sep_end += 1;
            // Skip optional quotes
            var quote: u8 = 0;
            if (sep_end < input.len and (input[sep_end] == '"' or input[sep_end] == '\'')) {
                quote = input[sep_end];
                sep_end += 1;
            }
            const value_start = sep_end;
            var value_end = value_start;
            if (quote != 0) {
                // Read until closing quote
                while (value_end < input.len and input[value_end] != quote) value_end += 1;
                if (value_end < input.len) value_end += 1; // skip closing quote
            } else {
                value_end = tokenEnd(input, value_start);
            }
            if (value_end > value_start) {
                return .{ .value_start = value_start, .value_end = value_end };
            }
        }
    }
    return null;
}

const BearerMatch = struct { prefix_len: usize, end: usize };

/// Match "Bearer TOKEN" or "bearer TOKEN" pattern.
fn matchBearerToken(input: []const u8, pos: usize) ?BearerMatch {
    const bearer_variants = [_][]const u8{ "Bearer ", "bearer ", "BEARER " };
    for (bearer_variants) |prefix| {
        if (pos + prefix.len <= input.len and std.mem.eql(u8, input[pos..][0..prefix.len], prefix)) {
            const token_start = pos + prefix.len;
            const end = credentialEnd(input, token_start);
            if (end > token_start) {
                return .{ .prefix_len = prefix.len, .end = end };
            }
        }
    }
    return null;
}

/// Match `authorization:` + optional spaces + `basic` + spaces + credentials
/// (case-insensitive) at `pos`.
fn matchBasicAuth(input: []const u8, pos: usize) ?KeyValueMatch {
    const header = "authorization:";
    if (pos + header.len > input.len or !eqlLowercase(input[pos..][0..header.len], header)) return null;
    var j = pos + header.len;
    while (j < input.len and input[j] == ' ') j += 1;
    const scheme = "basic";
    if (j + scheme.len > input.len or !eqlLowercase(input[j..][0..scheme.len], scheme)) return null;
    j += scheme.len;
    const spaces_start = j;
    while (j < input.len and input[j] == ' ') j += 1;
    if (j == spaces_start) return null;
    const end = credentialEnd(input, j);
    if (end == j) return null;
    return .{ .value_start = j, .value_end = end };
}

/// Match `://user:password@` at `pos`; returns the index of the `@`, so the
/// caller keeps `@host`. Username-only userinfo (`ssh://git@host`) is not a
/// secret; the scan stops at the end of the URL.
fn matchUrlUserinfo(input: []const u8, pos: usize) ?usize {
    if (pos + 3 > input.len or !std.mem.eql(u8, input[pos..][0..3], "://")) return null;
    var has_password = false;
    var j = pos + 3;
    while (j < input.len) : (j += 1) {
        switch (input[j]) {
            '@' => return if (j > pos + 3 and has_password) j else null,
            ':' => has_password = true,
            '/', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', '<', '>', ',', ')', '(', ';', ']', '[' => return null,
            else => {},
        }
    }
    return null;
}

/// Shortest bare `key=` query value treated as a credential (API keys are
/// long; `?key=PROJ-123` is an identifier).
const MIN_QUERY_KEY_VALUE_LEN: usize = 16;

const QueryKeyName = struct { name: []const u8, min_len: usize };

/// Query parameters whose value is a credential. `api_key` and its spellings
/// name one outright; a bare `key` only when the value is key-sized.
const query_key_names = [_]QueryKeyName{
    .{ .name = "key=", .min_len = MIN_QUERY_KEY_VALUE_LEN },
    .{ .name = "api_key=", .min_len = 1 },
    .{ .name = "apikey=", .min_len = 1 },
    .{ .name = "api-key=", .min_len = 1 },
};

/// Match a credential query parameter (`?key=VALUE`, `&api_key=VALUE`, ...)
/// at `pos` (the `?` or `&`); the value may hold base64 / URL-encoding
/// characters.
fn matchQueryKey(input: []const u8, pos: usize) ?KeyValueMatch {
    if (input[pos] != '?' and input[pos] != '&') return null;
    for (query_key_names) |q| {
        if (pos + 1 + q.name.len > input.len or !eqlLowercase(input[pos + 1 ..][0..q.name.len], q.name)) continue;
        const value_start = pos + 1 + q.name.len;
        const value_end = credentialEnd(input, value_start);
        if (value_end - value_start < q.min_len) return null;
        return .{ .value_start = value_start, .value_end = value_end };
    }
    return null;
}

/// Case-insensitive comparison (input can be mixed case, kw is lowercase).
fn eqlLowercase(input: []const u8, kw: []const u8) bool {
    if (input.len != kw.len) return false;
    for (input, kw) |a, b| {
        if (std.ascii.toLower(a) != b) return false;
    }
    return true;
}

/// Maximum tool output length before truncation.
/// Set high enough to accommodate paginated MCP tool responses (e.g. full
/// task lists from Vikunja) while still bounding pathological cases.
const MAX_TOOL_OUTPUT_CHARS: usize = 100_000;

/// Scrub credentials from tool execution output and truncate if too long.
/// Returns an owned slice. Caller must free.
pub fn scrubToolOutput(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    // First truncate if too long
    const preview = util.previewUtf8(input, MAX_TOOL_OUTPUT_CHARS);
    const truncated = if (preview.truncated) blk: {
        const suffix = "\n[output truncated]";
        var buf = try allocator.alloc(u8, preview.slice.len + suffix.len);
        @memcpy(buf[0..preview.slice.len], preview.slice);
        @memcpy(buf[preview.slice.len..], suffix);
        break :blk buf;
    } else try allocator.dupe(u8, input);
    defer allocator.free(truncated);

    // Then scrub secrets
    return scrubSecretPatterns(allocator, truncated);
}

/// Sanitize API error text by scrubbing secrets, flattening it to one line
/// (CR, LF and tab become spaces) and truncating length.
pub fn sanitizeApiError(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const scrubbed = try scrubSecretPatterns(allocator, input);
    for (scrubbed) |*c| {
        if (c.* == '\r' or c.* == '\n' or c.* == '\t') c.* = ' ';
    }

    const max_chars = getMaxApiErrorChars();
    if (scrubbed.len <= max_chars) {
        return scrubbed;
    }

    // Truncate
    const preview = util.previewUtf8(scrubbed, max_chars);
    var truncated = try allocator.alloc(u8, preview.slice.len + 3);
    @memcpy(truncated[0..preview.slice.len], preview.slice);
    @memcpy(truncated[preview.slice.len..][0..3], "...");
    allocator.free(scrubbed);
    return truncated;
}

// ════════════════════════════════════════════════════════════════════════════
// Tests
// ════════════════════════════════════════════════════════════════════════════

test "scrubSecretPatterns redacts sk- tokens" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "request failed: sk-1234567890abcdef");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "sk-1234567890abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
}

test "scrubSecretPatterns handles multiple prefixes" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "keys sk-abcdef xoxb-12345 xoxp-67890");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "sk-abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "xoxb-12345") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "xoxp-67890") == null);
}

test "scrubSecretPatterns keeps bare prefix" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "only prefix sk- present");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "sk-") != null);
}

test "sanitizeApiError truncates long errors" {
    const allocator = std.testing.allocator;
    const long = try allocator.alloc(u8, 400);
    defer allocator.free(long);
    @memset(long, 'a');
    const result = try sanitizeApiError(allocator, long);
    defer allocator.free(result);
    try std.testing.expect(result.len <= DEFAULT_MAX_API_ERROR_CHARS + 3);
    try std.testing.expect(std.mem.endsWith(u8, result, "..."));
}

test "sanitizeApiError keeps UTF-8 intact when truncating" {
    const allocator = std.testing.allocator;
    try setApiErrorLimitOverride(200);
    defer setApiErrorLimitOverride(null) catch unreachable;

    const prefix = "a" ** 199;
    const result = try sanitizeApiError(allocator, prefix ++ "\xd0\x99tail");
    defer allocator.free(result);

    try std.testing.expect(std.unicode.utf8ValidateSlice(result));
    try std.testing.expect(std.mem.endsWith(u8, result, "..."));
    try std.testing.expect(std.mem.indexOf(u8, result, "\xd0\x99tail") == null);
}

test "sanitizeApiError no secret no change" {
    const allocator = std.testing.allocator;
    const result = try sanitizeApiError(allocator, "simple upstream timeout");
    defer allocator.free(result);
    try std.testing.expectEqualStrings("simple upstream timeout", result);
}

test "sanitizeApiError respects config override limit" {
    try setApiErrorLimitOverride(350);
    defer setApiErrorLimitOverride(null) catch unreachable;

    const allocator = std.testing.allocator;
    const long = try allocator.alloc(u8, 500);
    defer allocator.free(long);
    @memset(long, 'b');

    const result = try sanitizeApiError(allocator, long);
    defer allocator.free(result);
    try std.testing.expect(result.len <= 353);
    try std.testing.expect(std.mem.endsWith(u8, result, "..."));
}

test "setApiErrorLimitOverride rejects out-of-range values" {
    try std.testing.expectError(error.OutOfRange, setApiErrorLimitOverride(10));
    try std.testing.expectError(error.OutOfRange, setApiErrorLimitOverride(20_000));
}

test "scrubSecretPatterns redacts ghp_ GitHub tokens" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "token is ghp_ABCDef123456789012345678901234567890");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "ghp_") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
}

test "scrubSecretPatterns redacts gho_ GitHub OAuth tokens" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "got gho_abcdef12345");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "gho_abcdef") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
}

test "scrubSecretPatterns redacts glpat- GitLab tokens" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "gitlab glpat-ABCDEF123456");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "glpat-ABCDEF") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
}

test "scrubSecretPatterns redacts AKIA AWS keys" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "aws AKIAIOSFODNN7EXAMPLE");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "AKIAIOSFODNN7EXAMPLE") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
}

test "scrubSecretPatterns redacts api_key=VALUE pattern" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "config: api_key=sk_live_1234567890abcdef");
    defer allocator.free(result);
    // Should keep key name and first 4 chars of value
    try std.testing.expect(std.mem.indexOf(u8, result, "api_key=") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "sk_l") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
    // Full value should not be present
    try std.testing.expect(std.mem.indexOf(u8, result, "sk_live_1234567890abcdef") == null);
}

test "scrubSecretPatterns redacts token: VALUE pattern" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "token: mySecretToken123");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "token: ") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "mySecretToken123") == null);
}

test "scrubSecretPatterns redacts password=VALUE pattern" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "PASSWORD=hunter2 rest");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "hunter2") == null);
}

test "scrubSecretPatterns redacts Bearer TOKEN pattern" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "Bearer ") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret") == null);
}

test "scrubSecretPatterns redacts secret= with quoted value" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "secret=\"my_very_secret_value\" next");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "my_very_secret_value") == null);
}

test "scrubSecretPatterns no false positives on normal text" {
    const allocator = std.testing.allocator;
    const result = try scrubSecretPatterns(allocator, "the password policy requires 8 chars. See token docs.");
    defer allocator.free(result);
    // "password" and "token" without separator should not trigger redaction
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") == null);
}

test "scrubToolOutput truncates long output" {
    const allocator = std.testing.allocator;
    const long = try allocator.alloc(u8, 110_000);
    defer allocator.free(long);
    @memset(long, 'x');
    const result = try scrubToolOutput(allocator, long);
    defer allocator.free(result);
    try std.testing.expect(result.len < 110_000);
    try std.testing.expect(std.mem.endsWith(u8, result, "[output truncated]"));
}

test "scrubToolOutput keeps UTF-8 intact when truncating" {
    const allocator = std.testing.allocator;
    const prefix = "x" ** (MAX_TOOL_OUTPUT_CHARS - 1);
    const result = try scrubToolOutput(allocator, prefix ++ "\xd0\x99tail");
    defer allocator.free(result);

    try std.testing.expect(std.unicode.utf8ValidateSlice(result));
    try std.testing.expect(std.mem.endsWith(u8, result, "[output truncated]"));
    try std.testing.expect(std.mem.indexOf(u8, result, "\xd0\x99tail") == null);
}

test "scrubToolOutput scrubs secrets and truncates" {
    const allocator = std.testing.allocator;
    const result = try scrubToolOutput(allocator, "cat .env output: api_key=sk_live_abcdef123456");
    defer allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "[REDACTED]") != null);
    try std.testing.expect(std.mem.indexOf(u8, result, "sk_live_abcdef123456") == null);
}

test "scrubToolOutput passes through clean short output" {
    const allocator = std.testing.allocator;
    const result = try scrubToolOutput(allocator, "ls output: file1.txt file2.txt");
    defer allocator.free(result);
    try std.testing.expectEqualStrings("ls output: file1.txt file2.txt", result);
}

test "scrubSecretPatterns handles multiple patterns in one string" {
    const allocator = std.testing.allocator;
    const input = "keys: api_key=abc123 token=xyz789 ghp_TokenHere sk-mykey123";
    const result = try scrubSecretPatterns(allocator, input);
    defer allocator.free(result);
    // All secrets should be redacted
    try std.testing.expect(std.mem.indexOf(u8, result, "abc123") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "xyz789") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "ghp_TokenHere") == null);
    try std.testing.expect(std.mem.indexOf(u8, result, "sk-mykey123") == null);
}

test "eqlLowercase matches case-insensitively" {
    try std.testing.expect(eqlLowercase("API_KEY", "api_key"));
    try std.testing.expect(eqlLowercase("api_key", "api_key"));
    try std.testing.expect(eqlLowercase("Api_Key", "api_key"));
    try std.testing.expect(!eqlLowercase("api_keys", "api_key")); // different length — won't match
}

fn expectScrubbed(input: []const u8, expected: []const u8) !void {
    const result = try scrubSecretPatterns(std.testing.allocator, input);
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings(expected, result);
}

test "scrubSecretPatterns redacts a key= query parameter" {
    try expectScrubbed(
        "GET https://example.com/v1/models?key=AIzaSyA1b2C3d4E5f6G7h8 failed",
        "GET https://example.com/v1/models?key=AIza[REDACTED] failed",
    );
    try expectScrubbed("https://example.com/x?a=1&key=s3cr3tvalue0123456&b=2", "https://example.com/x?a=1&key=s3cr[REDACTED]&b=2");
}

test "scrubSecretPatterns redacts a whole base64 or URL-encoded token value" {
    try expectScrubbed("url ?api_key=abcd/efgh+ijkl==&x=1", "url ?api_key=abcd[REDACTED]&x=1");
    try expectScrubbed("Authorization: Bearer abcd/efgh+ijkl==", "Authorization: Bearer abcd[REDACTED]");
}

test "scrubSecretPatterns redacts Authorization Basic credentials" {
    try expectScrubbed("Authorization: Basic dXNlcjpwYXNzd29yZA== rejected", "Authorization: Basic [REDACTED] rejected");
    try expectScrubbed("authorization:basic dXNlcjpwYXNzd29yZA==", "authorization:basic [REDACTED]");
}

test "scrubSecretPatterns redacts URL userinfo" {
    try expectScrubbed(
        "proxy https://alice:s3cr3t@proxy.example.com:8080 refused",
        "proxy https://[REDACTED]@proxy.example.com:8080 refused",
    );
}

test "scrubSecretPatterns leaves look-alikes of the new shapes alone" {
    const clean = [_][]const u8{
        "monkey=5 donkey: 7",
        "Basic usage of the API is free",
        "see https://example.com/a:b/c and mail user@example.com",
        "path /v1/key=value is not a query",
    };
    for (clean) |text| try expectScrubbed(text, text);
}

test "sanitizeApiError flattens line breaks and tabs to spaces" {
    const allocator = std.testing.allocator;
    const result = try sanitizeApiError(allocator, "line one\r\nline\ttwo\nthree");
    defer allocator.free(result);
    try std.testing.expectEqualStrings("line one  line two three", result);
}

// Tool output (scrubToolOutput) runs through the same scrubber: ordinary
// paths, URLs, env assignments and comparisons must come through unchanged.
test "scrubSecretPatterns keeps a path containing a token prefix inside a word" {
    try expectScrubbed("/home/user/task-runner/src/main.zig", "/home/user/task-runner/src/main.zig");
}

test "scrubSecretPatterns keeps a URL containing a token prefix inside a word" {
    const url = "https://github.com/org/flask-admin/blob/main/README.md";
    try expectScrubbed(url, url);
}

test "scrubSecretPatterns keeps an env assignment whose name starts like a token" {
    const line = "npm_config_registry=https://registry.npmjs.org/";
    try expectScrubbed(line, line);
}

test "scrubSecretPatterns keeps a file path after token:" {
    try expectScrubbed("token: /var/run/secrets/k8s/token", "token: /var/run/secrets/k8s/token");
}

test "scrubSecretPatterns keeps a file path after password:" {
    try expectScrubbed("password: /etc/shadow", "password: /etc/shadow");
}

test "scrubSecretPatterns keeps a token == null comparison" {
    try expectScrubbed("if (token==null)", "if (token==null)");
}

test "scrubSecretPatterns keeps a token == 0 comparison" {
    try expectScrubbed("if (token==0)", "if (token==0)");
}

test "scrubSecretPatterns redacts a short api_key query value whole" {
    try expectScrubbed("url ?api_key=ab/c+d=&x=1", "url ?api_key=ab/c[REDACTED]&x=1");
}

test "scrubSecretPatterns keeps a short non-secret key= query value" {
    try expectScrubbed("https://jira.example.com/browse?key=PROJ-123", "https://jira.example.com/browse?key=PROJ-123");
}

test "scrubSecretPatterns keeps username-only userinfo" {
    try expectScrubbed("ssh://git@github.com/org/repo", "ssh://git@github.com/org/repo");
}

test "scrubSecretPatterns ends a URL at a comma before looking for userinfo" {
    const text = "https://a.example.com,admin:pw@host";
    try expectScrubbed(text, text);
}

// A prefixed token followed by `=` is still a token; only npm's own
// environment variable names (`npm_config_*`, `npm_execpath`, ...) escape.
test "scrubSecretPatterns redacts a prefixed token followed by =" {
    try expectScrubbed("sk-1234567890=invalid", "[REDACTED]=invalid");
    try expectScrubbed("pypi-AgEIcHlwaS5vcmc==", "[REDACTED]==");
    try expectScrubbed("AKIAIOSFODNN7EXAMPLE=us-east-1", "[REDACTED]=us-east-1");
    try expectScrubbed("ghp_TokenHere1234=", "[REDACTED]=");
    try expectScrubbed("OPENAI_KEY=sk-1234567890=", "OPENAI_KEY=[REDACTED]=");
    try expectScrubbed("npm_AbCdEf0123456789AbCdEf0123456789AbCd=", "[REDACTED]=");
    // The `_` exemption is npm's alone: another prefix's token may hold `_`.
    try expectScrubbed("sk-ant-api03-abc_DEF123=", "[REDACTED]=");
}

test "scrubSecretPatterns exempts an npm variable name only in an assignment" {
    // As before this branch: outside `name=` the text is redacted.
    try expectScrubbed("run npm_execpath now", "run [REDACTED] now");
    try expectScrubbed("run npm_config_registry now", "run [REDACTED] now");
}

test "scrubSecretPatterns keeps npm environment variable names before =" {
    const lines = [_][]const u8{
        "npm_package_name=nullclaw",
        "npm_lifecycle_event=test",
        "npm_execpath=/usr/lib/node_modules/npm/bin/npm-cli.js",
        "npm_node_execpath=/usr/bin/node",
        "npm_command=run-script",
    };
    for (lines) |line| try expectScrubbed(line, line);
}

// A token after `/` (clone URL userinfo, a path segment) is still a token.
test "scrubSecretPatterns redacts a prefixed token after a slash" {
    try expectScrubbed("https://ghp_ABCDef1234567890@github.com/org/repo.git", "https://[REDACTED]@github.com/org/repo.git");
    try expectScrubbed("https://glpat-ABCDEF123456@gitlab.com/org/repo.git", "https://[REDACTED]@gitlab.com/org/repo.git");
    try expectScrubbed("https://gho_abc123def456@github.com/org/repo", "https://[REDACTED]@github.com/org/repo");
    try expectScrubbed("https://ghs_abc123def456@github.com/org/repo", "https://[REDACTED]@github.com/org/repo");
    try expectScrubbed("GET /v1/keys/sk-1234567890abcdef", "GET /v1/keys/[REDACTED]");
    try expectScrubbed("/aws/AKIAIOSFODNN7EXAMPLE", "/aws/[REDACTED]");
}
