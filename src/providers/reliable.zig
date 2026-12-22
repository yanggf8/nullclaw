const std = @import("std");
const std_compat = @import("compat");
const root = @import("root.zig");
const http_util = @import("../http_util.zig");
const model_refs = @import("../model_refs.zig");

const text_helpers = @import("text_helpers.zig");

const Provider = root.Provider;
const ChatRequest = root.ChatRequest;
const ChatResponse = root.ChatResponse;

const log = std.log.scoped(.reliable);

/// Check if an error message indicates a non-retryable client error (4xx except 429/408).
/// `CliTimeout` is a local CLI run cut off after its full time limit: trying the
/// same target again would hold up the rest of the fallback chain for as long.
pub fn isNonRetryable(err_msg: []const u8) bool {
    if (std.mem.eql(u8, err_msg, "AuthenticationFailed") or
        std.mem.eql(u8, err_msg, "CliNotFound") or
        std.mem.eql(u8, err_msg, "CliTimeout"))
    {
        return true;
    }

    // Look for 4xx status codes
    var i: usize = 0;
    while (i < err_msg.len) {
        // Find a digit sequence
        if (std.ascii.isDigit(err_msg[i])) {
            var end = i;
            while (end < err_msg.len and std.ascii.isDigit(err_msg[end])) {
                end += 1;
            }
            if (end - i == 3) {
                const code = std.fmt.parseInt(u16, err_msg[i..end], 10) catch {
                    i = end;
                    continue;
                };
                if (code >= 400 and code < 500) {
                    return code != 429 and code != 408;
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    return false;
}

/// Check if an error message indicates context window exhaustion.
pub fn isContextExhausted(err_msg: []const u8) bool {
    return text_helpers.isContextExhaustedText(err_msg);
}

/// Check if an error message indicates a rate-limit (429) error.
pub fn isRateLimited(err_msg: []const u8) bool {
    return text_helpers.isRateLimitedText(err_msg);
}

/// Try to extract a Retry-After value (in milliseconds) from an error message.
pub fn parseRetryAfterMs(err_msg: []const u8) ?u64 {
    const prefixes = [_][]const u8{
        "retry-after:",
        "retry_after:",
        "retry-after ",
        "retry_after ",
    };

    // Case-insensitive search
    var lower_buf: [4096]u8 = undefined;
    const check_len = @min(err_msg.len, lower_buf.len);
    for (err_msg[0..check_len], 0..) |c, idx| {
        lower_buf[idx] = std.ascii.toLower(c);
    }
    const lower = lower_buf[0..check_len];

    for (prefixes) |prefix| {
        if (std.mem.indexOf(u8, lower, prefix)) |pos| {
            const after_start = pos + prefix.len;
            if (after_start >= check_len) continue;

            // Skip whitespace
            var start = after_start;
            while (start < check_len and (err_msg[start] == ' ' or err_msg[start] == '\t')) {
                start += 1;
            }

            // Parse number
            var end = start;
            var has_dot = false;
            while (end < check_len) {
                if (std.ascii.isDigit(err_msg[end])) {
                    end += 1;
                } else if (err_msg[end] == '.' and !has_dot) {
                    has_dot = true;
                    end += 1;
                } else {
                    break;
                }
            }

            if (end > start) {
                const num_str = err_msg[start..end];
                if (std.fmt.parseFloat(f64, num_str)) |secs| {
                    if (std.math.isFinite(secs) and secs >= 0.0) {
                        const millis = @as(u64, @intFromFloat(secs * 1000.0));
                        return millis;
                    }
                } else |_| {}
            }
        }
    }

    return null;
}

/// Forwards stream chunks and notes whether any reached the caller.
const StreamEmitGuard = struct {
    callback: root.StreamCallback,
    ctx: *anyopaque,
    emitted: bool = false,

    fn onChunk(ptr: *anyopaque, chunk: root.StreamChunk) void {
        const self: *StreamEmitGuard = @ptrCast(@alignCast(ptr));
        self.emitted = true;
        self.callback(self.ctx, chunk);
    }
};

/// A named provider entry for the fallback chain.
pub const ProviderEntry = struct {
    name: []const u8,
    provider: Provider,
    /// True for an extra that serves the same provider as the primary (a
    /// rotating API key). Such an extra may retry any model name; a
    /// cross-provider extra may not when the model has its own fallback chain.
    same_provider: bool = false,
};

/// A model fallback mapping: when `model` fails, try `fallbacks` in order.
pub const ModelFallbackEntry = struct {
    model: []const u8,
    fallbacks: []const []const u8,
};

const ResolvedProviderTarget = struct {
    provider: Provider,
    model: []const u8,
    explicit: bool,
};

/// Buffer large enough for any fallback log line with realistic provider and
/// model names; longer names degrade to a name-free line instead of truncating.
const FALLBACK_LINE_BUF_LEN = 512;

/// Format the line logged when a provider/model target is given up on and a
/// later target takes over. Pure formatting so tests can pin the exact string.
fn fallbackSwitchLine(buf: []u8, provider: []const u8, model: []const u8, err_name: []const u8) []const u8 {
    return std.fmt.bufPrint(buf, "model fallback: {s} / {s} failed ({s}), trying the next fallback", .{ provider, model, err_name }) catch
        "model fallback: a target failed, trying the next fallback";
}

/// Format the line logged when a request is answered by a target other than
/// the first one tried. The count is of TARGETS (provider/model pairs), not
/// HTTP requests: each target can retry up to provider_retries times.
fn fallbackAnsweredLine(buf: []u8, provider: []const u8, model: []const u8, failed_targets: usize, requested: []const u8) []const u8 {
    const noun = if (failed_targets == 1) "target" else "targets";
    return std.fmt.bufPrint(buf, "model fallback: answered by {s} / {s} after {d} failed {s} (requested {s})", .{ provider, model, failed_targets, noun, requested }) catch
        "model fallback: answered by a fallback target";
}

/// Format the line logged when the whole fallback chain failed.
fn fallbackAllFailedLine(buf: []u8, targets: usize, requested: []const u8, err_name: []const u8) []const u8 {
    if (targets == 1) {
        return std.fmt.bufPrint(buf, "model fallback: the only target failed for {s}, last error {s}", .{ requested, err_name }) catch
            "model fallback: all targets failed";
    }
    return std.fmt.bufPrint(buf, "model fallback: all {d} targets failed for {s}, last error {s}", .{ targets, requested, err_name }) catch
        "model fallback: all targets failed";
}

/// Format the line logged when a failed stream is retried through chatChain.
fn streamFallbackLine(buf: []u8, provider: []const u8, model: []const u8, err_name: []const u8) []const u8 {
    return std.fmt.bufPrint(buf, "model fallback: stream on {s} / {s} failed ({s}), retrying through the fallback chain", .{ provider, model, err_name }) catch
        "model fallback: stream failed, retrying through the fallback chain";
}

/// Tracks one walk of the provider/model fallback chain and produces its log
/// lines. The walk records which target is being attempted and what happened
/// to the previous one; lines are returned to the caller to log, keeping the
/// trace itself pure and unit-testable. Only targets that are actually
/// attempted count (vision-gated or skipped targets do not), except failures
/// that happened before the walk: those arrive via `prior_failures`.
const FallbackTrace = struct {
    /// The model the caller asked for (named in answered/all-failed lines).
    requested_model: []const u8,
    /// Targets that failed before this walk started: the stream on the first
    /// target when chatChain runs with `skip_first`. They count toward the
    /// answered/all-failed totals but get no switch line — the stream already
    /// logged its own failure line for them.
    prior_failures: usize = 0,
    /// Targets actually attempted so far.
    attempts: usize = 0,
    /// Targets this walk gave up on so far (each backed by a noteFailure
    /// call in the walk). Together with `prior_failures` this is the count
    /// the answered line reports.
    failures: usize = 0,
    /// The target currently being attempted.
    cur_provider: []const u8 = "",
    cur_model: []const u8 = "",
    /// Set when the current target was given up on. Its switch line is held
    /// back until a later target actually starts — the last failure is
    /// reported by the all-failed line instead.
    cur_failed: bool = false,
    err_buf: [64]u8 = undefined,
    err_len: usize = 0,
    line_buf: [FALLBACK_LINE_BUF_LEN]u8 = undefined,

    /// Trace for a fresh chain walk. `skip_first` is set when the first
    /// target already failed before the walk (a failed stream): that one
    /// failure counts toward the totals.
    fn initial(model: []const u8, skip_first: bool) FallbackTrace {
        return .{ .requested_model = model, .prior_failures = if (skip_first) 1 else 0 };
    }

    /// Record that `provider` / `model` is about to be attempted. Returns the
    /// switch line for the previously failed target, if any.
    fn noteAttempt(self: *FallbackTrace, provider: []const u8, model: []const u8) ?[]const u8 {
        var line: ?[]const u8 = null;
        if (self.cur_failed) {
            line = fallbackSwitchLine(&self.line_buf, self.cur_provider, self.cur_model, self.err_buf[0..self.err_len]);
        }
        self.cur_provider = provider;
        self.cur_model = model;
        self.cur_failed = false;
        self.attempts += 1;
        return line;
    }

    /// Record that the current target was given up on with `err_name` (the
    /// last error name, `lastErrorSlice()` at the call site).
    fn noteFailure(self: *FallbackTrace, err_name: []const u8) void {
        self.cur_failed = true;
        self.failures += 1;
        const copy_len = @min(err_name.len, self.err_buf.len);
        @memcpy(self.err_buf[0..copy_len], err_name[0..copy_len]);
        self.err_len = copy_len;
    }

    /// Line for a target that answered; null when nothing failed before it
    /// (the happy first-target path). Counted from `failures` (not derived
    /// from `attempts`) so a walk that skips a noteFailure call reports the
    /// wrong count instead of silently looking right.
    fn noteAnswered(self: *FallbackTrace) ?[]const u8 {
        const failed_targets = self.prior_failures + self.failures;
        if (failed_targets == 0) return null;
        return fallbackAnsweredLine(&self.line_buf, self.cur_provider, self.cur_model, failed_targets, self.requested_model);
    }

    /// Line for a fully failed chain; null when nothing was attempted.
    fn noteAllFailed(self: *FallbackTrace, err_name: []const u8) ?[]const u8 {
        const targets = self.prior_failures + self.attempts;
        if (targets == 0) return null;
        return fallbackAllFailedLine(&self.line_buf, targets, self.requested_model, err_name);
    }
};

/// Provider wrapper with retry, multi-provider fallback, and model failover.
///
/// Wraps a primary inner provider and optional extra providers as a fallback chain.
/// Retries on transient errors with exponential backoff. Skips retries for
/// non-retryable client errors (4xx except 429/408). On rate-limit errors,
/// rotates API keys if available. Supports per-model fallback chains.
pub const ReliableProvider = struct {
    /// The wrapped primary inner provider to delegate calls to.
    inner: Provider,
    /// Additional fallback providers (empty by default for backward compat).
    extras: []const ProviderEntry = &.{},
    /// Per-model fallback chains.
    model_fallbacks: []const ModelFallbackEntry = &.{},
    /// List of provider names (for diagnostics/logging).
    provider_names: []const []const u8,
    max_retries: u32,
    base_backoff_ms: u64,
    /// Extra API keys for rotation on rate-limit errors.
    api_keys: []const []const u8,
    key_index: usize,
    /// Last error message from failed attempt (for retry-after parsing).
    last_error_msg: [256]u8,
    last_error_len: usize,

    pub fn init(
        provider_names: []const []const u8,
        max_retries: u32,
        base_backoff_ms: u64,
    ) ReliableProvider {
        return .{
            .inner = undefined,
            .provider_names = provider_names,
            .max_retries = max_retries,
            .base_backoff_ms = @max(base_backoff_ms, 50),
            .api_keys = &.{},
            .key_index = 0,
            .last_error_msg = undefined,
            .last_error_len = 0,
        };
    }

    /// Initialize with an inner provider to wrap.
    pub fn initWithProvider(
        inner: Provider,
        max_retries: u32,
        base_backoff_ms: u64,
    ) ReliableProvider {
        return .{
            .inner = inner,
            .provider_names = &.{},
            .max_retries = max_retries,
            .base_backoff_ms = @max(base_backoff_ms, 50),
            .api_keys = &.{},
            .key_index = 0,
            .last_error_msg = undefined,
            .last_error_len = 0,
        };
    }

    pub fn withApiKeys(self: *ReliableProvider, keys: []const []const u8) *ReliableProvider {
        self.api_keys = keys;
        return self;
    }

    /// Set the inner provider to wrap.
    pub fn withInner(self: *ReliableProvider, inner: Provider) *ReliableProvider {
        self.inner = inner;
        return self;
    }

    /// Set additional fallback providers.
    pub fn withExtras(self: ReliableProvider, extras: []const ProviderEntry) ReliableProvider {
        var r = self;
        r.extras = extras;
        return r;
    }

    /// Set per-model fallback chains.
    pub fn withModelFallbacks(self: ReliableProvider, fallbacks: []const ModelFallbackEntry) ReliableProvider {
        var r = self;
        r.model_fallbacks = fallbacks;
        return r;
    }

    /// Returns the model chain for a given model: [model, fallback1, fallback2, ...].
    /// If no fallbacks configured for this model, returns a single-element slice.
    /// Caller must free the returned slice.
    pub fn modelChain(self: *const ReliableProvider, allocator: std.mem.Allocator, model: []const u8) ![]const []const u8 {
        // Find fallbacks for this model
        for (self.model_fallbacks) |entry| {
            if (std.mem.eql(u8, entry.model, model)) {
                // Build chain: [model] ++ fallbacks
                const chain = try allocator.alloc([]const u8, 1 + entry.fallbacks.len);
                chain[0] = model;
                for (entry.fallbacks, 0..) |fb, i| {
                    chain[1 + i] = fb;
                }
                return chain;
            }
        }
        // No fallbacks: single-element slice
        const chain = try allocator.alloc([]const u8, 1);
        chain[0] = model;
        return chain;
    }

    /// Fallback models of the first `model_fallbacks` entry for `model` (the
    /// same first-match rule as `modelChain`); empty when there is none.
    fn chainFallbacks(self: *const ReliableProvider, model: []const u8) []const []const u8 {
        for (self.model_fallbacks) |entry| {
            if (std.mem.eql(u8, entry.model, model)) return entry.fallbacks;
        }
        return &.{};
    }

    /// Whether the model has an explicit, non-empty `model_fallbacks` chain.
    fn hasModelChain(self: *const ReliableProvider, model: []const u8) bool {
        return self.chainFallbacks(model).len > 0;
    }

    /// Whether provider-level fallback may retry the model name on `entry`.
    /// A model with its own `model_fallbacks` chain falls back through the
    /// chain entries (each resolved to its own provider); cross-provider
    /// extras would only receive a model name they cannot serve.
    fn extraMayServeModel(entry: ProviderEntry, chain_has_fallbacks: bool) bool {
        return entry.same_provider or !chain_has_fallbacks;
    }

    fn matchesProvider(provider_name: []const u8, requested: []const u8) bool {
        return std.ascii.eqlIgnoreCase(provider_name, requested);
    }

    fn resolveProviderTarget(self: *const ReliableProvider, model_ref: []const u8) ResolvedProviderTarget {
        var best_target: ?ResolvedProviderTarget = null;
        var best_prefix_len: usize = 0;

        if (model_refs.matchExplicitProviderPrefix(model_ref, self.inner.getName())) |split| {
            best_target = .{
                .provider = self.inner,
                .model = split.model,
                .explicit = true,
            };
            best_prefix_len = self.inner.getName().len;
        }

        for (self.extras) |entry| {
            if (model_refs.matchExplicitProviderPrefix(model_ref, entry.name)) |split| {
                if (entry.name.len > best_prefix_len) {
                    best_target = .{
                        .provider = entry.provider,
                        .model = split.model,
                        .explicit = true,
                    };
                    best_prefix_len = entry.name.len;
                }
            }
            const provider_runtime_name = entry.provider.getName();
            if (model_refs.matchExplicitProviderPrefix(model_ref, provider_runtime_name)) |split| {
                if (provider_runtime_name.len > best_prefix_len) {
                    best_target = .{
                        .provider = entry.provider,
                        .model = split.model,
                        .explicit = true,
                    };
                    best_prefix_len = provider_runtime_name.len;
                }
            }
        }

        const split = model_refs.splitProviderModel(model_ref) orelse model_refs.ProviderModelRef{
            .provider = null,
            .model = model_ref,
        };
        if (best_target) |target| return target;
        if (std.mem.eql(u8, self.inner.getName(), "router")) {
            return .{
                .provider = self.inner,
                .model = model_ref,
                .explicit = split.provider != null,
            };
        }
        if (split.provider) |requested_provider| {
            for (self.extras) |entry| {
                if (matchesProvider(entry.name, requested_provider) or
                    matchesProvider(entry.provider.getName(), requested_provider))
                {
                    return .{
                        .provider = entry.provider,
                        .model = split.model,
                        .explicit = true,
                    };
                }
            }
            if (matchesProvider(self.inner.getName(), requested_provider)) {
                return .{
                    .provider = self.inner,
                    .model = split.model,
                    .explicit = true,
                };
            }
        }

        return .{
            .provider = self.inner,
            .model = model_ref,
            .explicit = false,
        };
    }

    /// Advance to the next API key (round-robin) and return it.
    pub fn rotateKey(self: *ReliableProvider) ?[]const u8 {
        if (self.api_keys.len == 0) return null;
        const idx = self.key_index % self.api_keys.len;
        self.key_index += 1;
        return self.api_keys[idx];
    }

    /// Compute backoff duration, respecting Retry-After if present.
    pub fn computeBackoff(_: ReliableProvider, base: u64, err_msg: []const u8) u64 {
        if (parseRetryAfterMs(err_msg)) |retry_after| {
            // Cap at 30s
            return @max(@min(retry_after, 30_000), base);
        }
        return base;
    }

    /// Store an error name for retry-after inspection.
    fn storeErrorName(self: *ReliableProvider, err: anyerror) void {
        const name = @errorName(err);
        const copy_len = @min(name.len, self.last_error_msg.len);
        @memcpy(self.last_error_msg[0..copy_len], name[0..copy_len]);
        self.last_error_len = copy_len;
    }

    /// Get the last stored error message.
    fn lastErrorSlice(self: *const ReliableProvider) []const u8 {
        return self.last_error_msg[0..self.last_error_len];
    }

    fn maybeRecordFallbackErrorDetail(prov: Provider, err: anyerror) void {
        if (err == error.ApiError or
            err == error.RateLimited or
            err == error.ContextLengthExceeded or
            err == error.ProviderDoesNotSupportVision)
        {
            return;
        }
        root.setLastApiErrorDetail(prov.getName(), @errorName(err));
    }

    fn finalFailureError(self: *const ReliableProvider) anyerror {
        const err_slice = self.lastErrorSlice();
        // Check rate limiting BEFORE context exhaustion — rate limit errors
        // often contain "token" + "exceed" which false-matches context checks.
        if (isRateLimited(err_slice)) return error.RateLimited;
        if (isContextExhausted(err_slice)) return error.ContextLengthExceeded;
        if (std.mem.eql(u8, err_slice, "ProviderDoesNotSupportVision")) return error.ProviderDoesNotSupportVision;
        return error.AllProvidersFailed;
    }

    // ── Provider vtable implementation ──

    const vtable_impl = Provider.VTable{
        .chatWithSystem = chatWithSystemImpl,
        .chat = chatImpl,
        .supportsNativeTools = supportsNativeToolsImpl,
        .supports_vision = supportsVisionImpl,
        .supports_vision_for_model = supportsVisionForModelImpl,
        .supports_streaming = supportsStreamingImpl,
        .stream_chat = streamChatImpl,
        .getName = getNameImpl,
        .deinit = deinitImpl,
        .warmup = warmupImpl,
    };

    /// Create a Provider interface from this ReliableProvider.
    pub fn provider(self: *ReliableProvider) Provider {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable_impl,
        };
    }

    /// Try a single provider with retries for chatWithSystem. Null when it
    /// failed and the walk may go on; `error.CurlInterrupted` when the user
    /// cancelled the turn, which ends the whole walk (see `isUserCancel`).
    fn tryChatWithSystemProvider(
        self: *ReliableProvider,
        prov: Provider,
        allocator: std.mem.Allocator,
        system_prompt: ?[]const u8,
        message: []const u8,
        current_model: []const u8,
    ) error{CurlInterrupted}!?[]const u8 {
        var backoff_ms = self.base_backoff_ms;
        var attempt: u32 = 0;
        while (attempt <= self.max_retries) : (attempt += 1) {
            // Every attempt, and so every further target, starts only
            // while the turn is not stopped.
            if (turnStopped()) return error.CurlInterrupted;
            root.clearLastApiErrorDetail();
            if (prov.chatWithSystem(allocator, system_prompt, message, current_model, 0.7)) |result| {
                return result;
            } else |err| {
                if (isUserCancel(err)) return error.CurlInterrupted;
                maybeRecordFallbackErrorDetail(prov, err);
                self.storeErrorName(err);
                const err_slice = self.lastErrorSlice();

                if (isNonRetryable(err_slice)) break;

                if (isRateLimited(err_slice)) {
                    if (self.extras.len > 0) break;
                    _ = self.rotateKey();
                }

                if (attempt < self.max_retries) {
                    const wait = self.computeBackoff(backoff_ms, err_slice);
                    if (!sleepUnlessStopped(wait)) return error.CurlInterrupted;
                    backoff_ms = @min(backoff_ms *| 2, 10_000);
                }
            }
        }
        return null;
    }

    /// Try a single provider with retries for chat. Null when it failed and
    /// the walk may go on; `error.CurlInterrupted` when the user cancelled the
    /// turn, which ends the whole walk (see `isUserCancel`).
    fn tryChatProvider(
        self: *ReliableProvider,
        prov: Provider,
        allocator: std.mem.Allocator,
        request: ChatRequest,
        current_model: []const u8,
    ) error{CurlInterrupted}!?ChatResponse {
        var backoff_ms = self.base_backoff_ms;
        var attempt: u32 = 0;
        while (attempt <= self.max_retries) : (attempt += 1) {
            // Every attempt, and so every further target, starts only
            // while the turn is not stopped.
            if (turnStopped()) return error.CurlInterrupted;
            root.clearLastApiErrorDetail();
            var resolved_request = request;
            resolved_request.model = current_model;
            if (prov.chat(allocator, resolved_request, current_model, request.temperature)) |result| {
                var annotated = result;
                if (annotated.provider.len == 0) {
                    annotated.provider = allocator.dupe(u8, prov.getName()) catch "";
                }
                if (annotated.model.len == 0) {
                    annotated.model = allocator.dupe(u8, current_model) catch "";
                }
                return annotated;
            } else |err| {
                if (isUserCancel(err)) return error.CurlInterrupted;
                maybeRecordFallbackErrorDetail(prov, err);
                self.storeErrorName(err);
                const err_slice = self.lastErrorSlice();

                if (isNonRetryable(err_slice)) break;

                if (isRateLimited(err_slice)) {
                    if (self.extras.len > 0) break;
                    _ = self.rotateKey();
                }

                if (attempt < self.max_retries) {
                    const wait = self.computeBackoff(backoff_ms, err_slice);
                    if (!sleepUnlessStopped(wait)) return error.CurlInterrupted;
                    backoff_ms = @min(backoff_ms *| 2, 10_000);
                }
            }
        }
        return null;
    }

    fn chatWithSystemImpl(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        system_prompt: ?[]const u8,
        message: []const u8,
        model: []const u8,
        temperature: f64,
    ) anyerror![]const u8 {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        _ = temperature;
        var trace = FallbackTrace.initial(model, false);
        return self.chatWithSystemWithTrace(allocator, system_prompt, message, model, &trace);
    }

    /// chatWithSystem with the trace supplied by the caller, so tests can
    /// observe the walk's noteAttempt/noteFailure wiring and the lines it
    /// produced. The trace must already reflect the walk's prior failures
    /// (`FallbackTrace.initial`); there is no stream-skip case here, so
    /// production callers pass a fresh trace with no prior failures.
    fn chatWithSystemWithTrace(
        self: *ReliableProvider,
        allocator: std.mem.Allocator,
        system_prompt: ?[]const u8,
        message: []const u8,
        model: []const u8,
        trace: *FallbackTrace,
    ) anyerror![]const u8 {
        root.clearLastApiErrorDetail();

        const models = try self.modelChain(allocator, model);
        defer allocator.free(models);
        const chain_has_fallbacks = self.hasModelChain(model);

        // NOTE: No unit test captures the log lines in this walk directly —
        // the test runner owns logFn. The FallbackTrace walk tests pin the
        // trace state (attempts/failures/lines) that produces their content.
        for (models) |current_model| {
            const target = self.resolveProviderTarget(current_model);

            if (target.explicit) {
                if (trace.noteAttempt(target.provider.getName(), target.model)) |line| log.warn("{s}", .{line});
                if (try self.tryChatWithSystemProvider(
                    target.provider,
                    allocator,
                    system_prompt,
                    message,
                    target.model,
                )) |result| {
                    if (trace.noteAnswered()) |line| log.info("{s}", .{line});
                    return result;
                }
                trace.noteFailure(self.lastErrorSlice());
                continue;
            }

            // Try primary provider
            if (trace.noteAttempt(self.inner.getName(), current_model)) |line| log.warn("{s}", .{line});
            if (try self.tryChatWithSystemProvider(
                self.inner,
                allocator,
                system_prompt,
                message,
                current_model,
            )) |result| {
                if (trace.noteAnswered()) |line| log.info("{s}", .{line});
                return result;
            }
            trace.noteFailure(self.lastErrorSlice());

            // Try extra providers
            for (self.extras) |entry| {
                if (!extraMayServeModel(entry, chain_has_fallbacks)) continue;
                if (trace.noteAttempt(entry.provider.getName(), current_model)) |line| log.warn("{s}", .{line});
                if (try self.tryChatWithSystemProvider(
                    entry.provider,
                    allocator,
                    system_prompt,
                    message,
                    current_model,
                )) |result| {
                    if (trace.noteAnswered()) |line| log.info("{s}", .{line});
                    return result;
                }
                trace.noteFailure(self.lastErrorSlice());
            }
        }

        if (trace.noteAllFailed(self.lastErrorSlice())) |line| log.warn("{s}", .{line});
        return self.finalFailureError();
    }

    fn chatImpl(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        request: ChatRequest,
        model: []const u8,
        temperature: f64,
    ) anyerror!ChatResponse {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        _ = temperature;
        return self.chatChain(allocator, request, model, false);
    }

    /// The provider/model fallback chain behind `chat`. With `skip_first`, the
    /// first attempt (the explicit target or the primary for the first model)
    /// is left out: a failed stream already made it.
    fn chatChain(
        self: *ReliableProvider,
        allocator: std.mem.Allocator,
        request: ChatRequest,
        model: []const u8,
        skip_first: bool,
    ) anyerror!ChatResponse {
        var trace = FallbackTrace.initial(model, skip_first);
        return self.chatChainWithTrace(allocator, request, model, &trace);
    }

    /// chatChain with the trace supplied by the caller, so tests can observe
    /// the walk's noteAttempt/noteFailure wiring and the lines it produced.
    /// The trace must already carry the walk's prior failures
    /// (`FallbackTrace.initial`); `skip_first` is derived from them, so the
    /// trace is the single source of truth for what happened before the walk.
    fn chatChainWithTrace(
        self: *ReliableProvider,
        allocator: std.mem.Allocator,
        request: ChatRequest,
        model: []const u8,
        trace: *FallbackTrace,
    ) anyerror!ChatResponse {
        const skip_first = trace.prior_failures > 0;
        root.clearLastApiErrorDetail();

        const needs_vision = hasImageParts(request);
        var attempted_vision_provider = skip_first and needs_vision;
        const models = try self.modelChain(allocator, model);
        defer allocator.free(models);
        const chain_has_fallbacks = self.hasModelChain(model);

        // NOTE: No unit test captures the log lines in this walk directly —
        // the test runner owns logFn. The FallbackTrace walk tests pin the
        // trace state (attempts/failures/lines) that produces their content.
        for (models, 0..) |current_model, model_index| {
            const target = self.resolveProviderTarget(current_model);
            const skip_this = skip_first and model_index == 0;

            if (target.explicit) {
                if (skip_this) continue;
                if (!needs_vision or target.provider.supportsVisionForModel(target.model)) {
                    if (needs_vision) attempted_vision_provider = true;
                    if (trace.noteAttempt(target.provider.getName(), target.model)) |line| log.warn("{s}", .{line});
                    if (try self.tryChatProvider(
                        target.provider,
                        allocator,
                        request,
                        target.model,
                    )) |result| {
                        if (trace.noteAnswered()) |line| log.info("{s}", .{line});
                        return result;
                    }
                    trace.noteFailure(self.lastErrorSlice());
                }
                continue;
            }

            // Try primary provider (skip if it lacks vision and request needs it)
            if (!skip_this and (!needs_vision or self.inner.supportsVisionForModel(current_model))) {
                if (needs_vision) attempted_vision_provider = true;
                if (trace.noteAttempt(self.inner.getName(), current_model)) |line| log.warn("{s}", .{line});
                if (try self.tryChatProvider(
                    self.inner,
                    allocator,
                    request,
                    current_model,
                )) |result| {
                    if (trace.noteAnswered()) |line| log.info("{s}", .{line});
                    return result;
                }
                trace.noteFailure(self.lastErrorSlice());
            }

            // Try extra providers
            for (self.extras) |entry| {
                if (!extraMayServeModel(entry, chain_has_fallbacks)) continue;
                if (!needs_vision or entry.provider.supportsVisionForModel(current_model)) {
                    if (needs_vision) attempted_vision_provider = true;
                    if (trace.noteAttempt(entry.provider.getName(), current_model)) |line| log.warn("{s}", .{line});
                    if (try self.tryChatProvider(
                        entry.provider,
                        allocator,
                        request,
                        current_model,
                    )) |result| {
                        if (trace.noteAnswered()) |line| log.info("{s}", .{line});
                        return result;
                    }
                    trace.noteFailure(self.lastErrorSlice());
                }
            }
        }

        // Defensive: if we skipped everything due to vision, return a clear error.
        // Normally caught upstream by buildProviderMessages, but handled here for
        // callers that invoke chatImpl directly (e.g. tests, gateway).
        if (needs_vision and !attempted_vision_provider) {
            return error.ProviderDoesNotSupportVision;
        }

        if (trace.noteAllFailed(self.lastErrorSlice())) |line| log.warn("{s}", .{line});
        return self.finalFailureError();
    }

    fn supportsStreamingImpl(ptr: *anyopaque) bool {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        if (self.inner.supportsStreaming()) return true;
        for (self.extras) |entry| {
            if (entry.provider.supportsStreaming()) return true;
        }
        return false;
    }

    fn streamChatImpl(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        request: root.ChatRequest,
        model: []const u8,
        temperature: f64,
        callback: root.StreamCallback,
        callback_ctx: *anyopaque,
    ) anyerror!root.StreamChatResult {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        if (turnStopped()) return error.CurlInterrupted;
        const needs_vision = hasImageParts(request);
        const target = self.resolveProviderTarget(model);

        if (target.explicit) {
            if (needs_vision and !target.provider.supportsVisionForModel(target.model)) {
                if (!self.hasModelChain(model)) return error.ProviderDoesNotSupportVision;
                // chatChain skips this target and continues down the chain.
                var response = try self.chatChain(allocator, request, model, false);
                return root.emitChatResponseAsStream(allocator, &response, callback, callback_ctx);
            }
            var resolved_request = request;
            resolved_request.model = target.model;
            return self.streamWithFallback(target.provider, allocator, request, resolved_request, target.model, model, temperature, callback, callback_ctx);
        }

        // Streaming cannot recover mid-stream (doing so would require buffering the
        // entire response, defeating the purpose of streaming). Provider selection is
        // therefore proactive: pick the first vision-capable provider before starting.
        // A stream that fails before emitting anything (e.g. a non-2xx answer:
        // rate limit, quota, bad key) falls back to the rest of the chain.
        if (!needs_vision or self.inner.supportsVisionForModel(model)) {
            return self.streamWithFallback(self.inner, allocator, request, request, model, model, temperature, callback, callback_ctx);
        }
        if (self.hasModelChain(model)) {
            // The model has its own chain: its name must not reach cross-provider
            // extras, and a failed attempt must continue down the chain. Walk it
            // non-streaming (chatChain applies the vision filter and the extras
            // gate) and emit the answer as one chunk.
            var response = try self.chatChain(allocator, request, model, false);
            return root.emitChatResponseAsStream(allocator, &response, callback, callback_ctx);
        }
        for (self.extras) |entry| {
            if (entry.provider.supportsVisionForModel(model)) {
                return entry.provider.streamChat(allocator, request, model, temperature, callback, callback_ctx);
            }
        }
        return error.ProviderDoesNotSupportVision;
    }

    /// Stream from `prov`; when that fails before any chunk reached the caller,
    /// run the rest of the fallback chain (with its usual retries, key rotation
    /// and extras) non-streaming and emit its answer as one chunk. Without a
    /// fallback, or once text was streamed, the stream's error is returned as is.
    fn streamWithFallback(
        self: *ReliableProvider,
        prov: Provider,
        allocator: std.mem.Allocator,
        request: root.ChatRequest,
        prov_request: root.ChatRequest,
        prov_model: []const u8,
        model: []const u8,
        temperature: f64,
        callback: root.StreamCallback,
        callback_ctx: *anyopaque,
    ) anyerror!root.StreamChatResult {
        var guard = StreamEmitGuard{ .callback = callback, .ctx = callback_ctx };
        if (prov.streamChat(allocator, prov_request, prov_model, temperature, StreamEmitGuard.onChunk, @ptrCast(&guard))) |result| {
            return result;
        } else |err| {
            if (isUserCancel(err)) return error.CurlInterrupted;
            if (guard.emitted or !streamErrorAllowsFallback(err)) return err;
            // No eligible attempt left: keep the stream's error and its recorded
            // provider message (chatChain would clear it and report nothing).
            if (!try self.chainHasFallback(allocator, model, hasImageParts(request))) return err;
            // NOTE: No unit test captures this log line directly — the test
            // runner owns logFn. The streamFallbackLine tests pin its content.
            var line_buf: [FALLBACK_LINE_BUF_LEN]u8 = undefined;
            log.warn("{s}", .{streamFallbackLine(&line_buf, prov.getName(), prov_model, @errorName(err))});
            var response = try self.chatChain(allocator, request, model, true);
            return root.emitChatResponseAsStream(allocator, &response, callback, callback_ctx);
        }
    }

    /// Whether `chatChain(.., skip_first = true)` would make any attempt: the
    /// same targets it walks, with the same vision filter.
    fn chainHasFallback(self: *const ReliableProvider, allocator: std.mem.Allocator, model: []const u8, needs_vision: bool) !bool {
        const models = try self.modelChain(allocator, model);
        defer allocator.free(models);
        const chain_has_fallbacks = self.hasModelChain(model);
        for (models, 0..) |current_model, model_index| {
            const target = self.resolveProviderTarget(current_model);
            if (target.explicit) {
                if (model_index == 0) continue;
                if (!needs_vision or target.provider.supportsVisionForModel(target.model)) return true;
                continue;
            }
            if (model_index > 0 and (!needs_vision or self.inner.supportsVisionForModel(current_model))) return true;
            for (self.extras) |entry| {
                if (!extraMayServeModel(entry, chain_has_fallbacks)) continue;
                if (!needs_vision or entry.provider.supportsVisionForModel(current_model)) return true;
            }
        }
        return false;
    }

    /// The user stopped the turn: providers report a cancelled request as
    /// `error.CurlInterrupted` (the curl paths in http_util; CLI providers map
    /// their interrupted run to it). An attempt that failed otherwise while
    /// the turn's /stop flag (the thread interrupt flag the agent installs
    /// around its model calls) is set counts as a cancel too: a provider may
    /// map the cut request to its own error. Neither a retry nor another
    /// target may run after that, so the walk returns error.CurlInterrupted
    /// to the caller at once.
    fn isUserCancel(err: anyerror) bool {
        return err == error.CurlInterrupted or turnStopped();
    }

    /// The turn's /stop flag (the thread interrupt flag the agent installs
    /// around its model calls) is set.
    fn turnStopped() bool {
        const stop_flag = http_util.currentThreadInterruptFlag() orelse return false;
        return stop_flag.load(.acquire);
    }

    /// How often a retry backoff looks at the /stop flag.
    const backoff_stop_poll_ms: u64 = 20;

    /// Sleep a retry backoff of `ms`, in short slices so /stop ends it at
    /// once (a Retry-After backoff can last 30 s). False when stopped.
    fn sleepUnlessStopped(ms: u64) bool {
        var left = ms;
        while (left > 0) {
            if (turnStopped()) return false;
            const slice: u64 = @min(left, backoff_stop_poll_ms);
            std_compat.thread.sleep(slice * std.time.ns_per_ms);
            left -= slice;
        }
        return !turnStopped();
    }

    /// Errors another provider cannot fix, or that the caller handles itself.
    fn streamErrorAllowsFallback(err: anyerror) bool {
        return err != error.OutOfMemory and
            !isUserCancel(err) and
            err != error.ProviderDoesNotSupportVision;
    }

    fn supportsNativeToolsImpl(ptr: *anyopaque) bool {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        if (self.inner.supportsNativeTools()) return true;
        for (self.extras) |entry| {
            if (entry.provider.supportsNativeTools()) return true;
        }
        return false;
    }

    fn supportsVisionImpl(ptr: *anyopaque) bool {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        if (self.inner.supportsVision()) return true;
        for (self.extras) |entry| {
            if (entry.provider.supportsVision()) return true;
        }
        return false;
    }

    fn supportsVisionForModelImpl(ptr: *anyopaque, model: []const u8) bool {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        const target = self.resolveProviderTarget(model);
        const fallbacks = self.chainFallbacks(model);
        if (target.explicit) {
            // chatChain tries only the explicit target for this model, then the
            // chain; inner and extras never see `model` itself.
            if (target.provider.supportsVisionForModel(target.model)) return true;
        } else {
            if (self.inner.supportsVisionForModel(model)) return true;
            for (self.extras) |entry| {
                if (!extraMayServeModel(entry, fallbacks.len > 0)) continue;
                if (entry.provider.supportsVisionForModel(model)) return true;
            }
        }
        // Chain entries are tried too: each resolves to its own provider.
        for (fallbacks) |fb| {
            const fb_target = self.resolveProviderTarget(fb);
            if (fb_target.explicit) {
                if (fb_target.provider.supportsVisionForModel(fb_target.model)) return true;
                continue;
            }
            if (self.inner.supportsVisionForModel(fb)) return true;
            for (self.extras) |entry| {
                if (entry.same_provider and entry.provider.supportsVisionForModel(fb)) return true;
            }
        }
        return false;
    }

    fn getNameImpl(ptr: *anyopaque) []const u8 {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        return self.inner.getName();
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        self.inner.deinit();
        for (self.extras) |entry| {
            entry.provider.deinit();
        }
    }

    fn warmupImpl(ptr: *anyopaque) void {
        const self: *ReliableProvider = @ptrCast(@alignCast(ptr));
        self.inner.warmup();
        for (self.extras) |entry| {
            entry.provider.warmup();
        }
    }
};

/// Returns true if any message in the request has image content_parts
/// (image_url or image_base64), indicating vision capability is required.
fn hasImageParts(request: ChatRequest) bool {
    for (request.messages) |msg| {
        const parts = msg.content_parts orelse continue;
        for (parts) |part| {
            switch (part) {
                .image_url, .image_base64 => return true,
                .text => {},
            }
        }
    }
    return false;
}

// ════════════════════════════════════════════════════════════════════════════
// Tests
// ════════════════════════════════════════════════════════════════════════════

test "isContextExhausted detects common patterns" {
    try std.testing.expect(isContextExhausted("context length exceeded"));
    try std.testing.expect(isContextExhausted("maximum context length"));
    try std.testing.expect(isContextExhausted("token limit exceeded"));
    try std.testing.expect(isContextExhausted("ContextLengthExceeded"));
    try std.testing.expect(isContextExhausted("too many tokens in context"));
    try std.testing.expect(isContextExhausted("maximum token limit"));
    try std.testing.expect(isContextExhausted("HTTP 413 Payload Too Large"));
    try std.testing.expect(!isContextExhausted("500 Internal Server Error"));
    try std.testing.expect(!isContextExhausted("connection reset"));
    try std.testing.expect(!isContextExhausted(""));
}

test "isNonRetryable detects common patterns" {
    try std.testing.expect(isNonRetryable("400 Bad Request"));
    try std.testing.expect(isNonRetryable("401 Unauthorized"));
    try std.testing.expect(isNonRetryable("403 Forbidden"));
    try std.testing.expect(isNonRetryable("404 Not Found"));
    try std.testing.expect(isNonRetryable("AuthenticationFailed"));
    try std.testing.expect(isNonRetryable("CliNotFound"));
    try std.testing.expect(isNonRetryable("CliTimeout"));
    try std.testing.expect(!isNonRetryable("Timeout"));
    try std.testing.expect(!isNonRetryable("429 Too Many Requests"));
    try std.testing.expect(!isNonRetryable("408 Request Timeout"));
    try std.testing.expect(!isNonRetryable("500 Internal Server Error"));
    try std.testing.expect(!isNonRetryable("502 Bad Gateway"));
    try std.testing.expect(!isNonRetryable("timeout"));
    try std.testing.expect(!isNonRetryable("connection reset"));
}

test "isRateLimited detection" {
    try std.testing.expect(isRateLimited("429 Too Many Requests"));
    try std.testing.expect(isRateLimited("HTTP 429 rate limit exceeded"));
    try std.testing.expect(isRateLimited("RateLimited"));
    try std.testing.expect(!isRateLimited("401 Unauthorized"));
    try std.testing.expect(!isRateLimited("500 Internal Server Error"));
}

test "parseRetryAfterMs integer" {
    try std.testing.expect(parseRetryAfterMs("429 Too Many Requests, Retry-After: 5").? == 5000);
}

test "parseRetryAfterMs float" {
    try std.testing.expect(parseRetryAfterMs("Rate limited. retry_after: 2.5 seconds").? == 2500);
}

test "parseRetryAfterMs missing" {
    try std.testing.expect(parseRetryAfterMs("500 Internal Server Error") == null);
}

test "ReliableProvider computeBackoff uses retry-after" {
    const prov = ReliableProvider.init(&.{}, 0, 500);
    try std.testing.expect(prov.computeBackoff(500, "429 Retry-After: 3") == 3000);
}

test "ReliableProvider computeBackoff caps at 30s" {
    const prov = ReliableProvider.init(&.{}, 0, 500);
    try std.testing.expect(prov.computeBackoff(500, "429 Retry-After: 120") == 30_000);
}

test "ReliableProvider computeBackoff falls back to base" {
    const prov = ReliableProvider.init(&.{}, 0, 500);
    try std.testing.expect(prov.computeBackoff(500, "500 Server Error") == 500);
}

test "ReliableProvider auth rotation cycles keys" {
    const keys = [_][]const u8{ "key-a", "key-b", "key-c" };
    var prov = ReliableProvider.init(&.{}, 0, 1);
    _ = prov.withApiKeys(&keys);

    // Rotate 5 times, verify round-robin
    try std.testing.expectEqualStrings("key-a", prov.rotateKey().?);
    try std.testing.expectEqualStrings("key-b", prov.rotateKey().?);
    try std.testing.expectEqualStrings("key-c", prov.rotateKey().?);
    try std.testing.expectEqualStrings("key-a", prov.rotateKey().?);
    try std.testing.expectEqualStrings("key-b", prov.rotateKey().?);
}

test "ReliableProvider auth rotation returns null when empty" {
    var prov = ReliableProvider.init(&.{}, 0, 1);
    try std.testing.expect(prov.rotateKey() == null);
}

test "isNonRetryable embedded in longer message" {
    try std.testing.expect(isNonRetryable("Error: got 401 from upstream API"));
    try std.testing.expect(!isNonRetryable("Server returned 500 error"));
}

test "isRateLimited requires both 429 and keyword" {
    // Just "429" alone without rate/limit/Too Many should be false
    try std.testing.expect(!isRateLimited("error code 429"));
    // With proper keywords
    try std.testing.expect(isRateLimited("429 rate exceeded"));
    try std.testing.expect(isRateLimited("429 limit reached"));
}

test "isRateLimited empty string" {
    try std.testing.expect(!isRateLimited(""));
}

test "parseRetryAfterMs with underscore separator" {
    try std.testing.expect(parseRetryAfterMs("retry_after: 10").? == 10000);
}

test "parseRetryAfterMs with space separator" {
    try std.testing.expect(parseRetryAfterMs("retry-after 7").? == 7000);
}

test "parseRetryAfterMs zero value" {
    try std.testing.expect(parseRetryAfterMs("Retry-After: 0").? == 0);
}

test "parseRetryAfterMs case insensitive" {
    try std.testing.expect(parseRetryAfterMs("RETRY-AFTER: 3").? == 3000);
    try std.testing.expect(parseRetryAfterMs("Retry-After: 3").? == 3000);
}

test "parseRetryAfterMs ignores non-numeric" {
    try std.testing.expect(parseRetryAfterMs("Retry-After: abc") == null);
}

test "ReliableProvider init enforces min backoff 50ms" {
    const prov = ReliableProvider.init(&.{}, 0, 10);
    try std.testing.expect(prov.base_backoff_ms == 50);
}

test "ReliableProvider computeBackoff uses base when retry-after is smaller" {
    const prov = ReliableProvider.init(&.{}, 0, 5000);
    // Retry-After: 1 second = 1000ms, but base is 5000ms -> max(1000, 5000) = 5000
    try std.testing.expect(prov.computeBackoff(5000, "429 Retry-After: 1") == 5000);
}

// ════════════════════════════════════════════════════════════════════════════
// Mock provider for vtable retry tests
// ════════════════════════════════════════════════════════════════════════════

const MockInnerProvider = struct {
    call_count: u32,
    fail_until: u32,
    fail_error: anyerror = error.ProviderError,
    supports_tools: bool,
    supports_vision: bool = true,
    warmed_up: bool = false,
    name: []const u8 = "MockProvider",
    /// Raised by every call before it answers, as /stop arriving meanwhile.
    stop_on_call: ?*std.atomic.Value(bool) = null,

    const vtable_mock = Provider.VTable{
        .chatWithSystem = mockChatWithSystem,
        .chat = mockChat,
        .supportsNativeTools = mockSupportsNativeTools,
        .supports_vision = mockSupportsVision,
        .getName = mockGetName,
        .deinit = mockDeinit,
        .warmup = mockWarmup,
    };

    fn toProvider(self: *MockInnerProvider) Provider {
        return .{ .ptr = @ptrCast(self), .vtable = &vtable_mock };
    }

    fn mockChatWithSystem(
        ptr: *anyopaque,
        _: std.mem.Allocator,
        _: ?[]const u8,
        _: []const u8,
        _: []const u8,
        _: f64,
    ) anyerror![]const u8 {
        const self: *MockInnerProvider = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        if (self.stop_on_call) |stop| stop.store(true, .release);
        if (self.call_count <= self.fail_until) {
            return self.fail_error;
        }
        return "mock response";
    }

    fn mockChat(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        _: ChatRequest,
        _: []const u8,
        _: f64,
    ) anyerror!ChatResponse {
        const self: *MockInnerProvider = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        if (self.stop_on_call) |stop| stop.store(true, .release);
        if (self.call_count <= self.fail_until) {
            return self.fail_error;
        }
        return ChatResponse{ .content = try allocator.dupe(u8, "mock chat") };
    }

    fn mockSupportsNativeTools(ptr: *anyopaque) bool {
        const self: *MockInnerProvider = @ptrCast(@alignCast(ptr));
        return self.supports_tools;
    }

    fn mockSupportsVision(ptr: *anyopaque) bool {
        const self: *MockInnerProvider = @ptrCast(@alignCast(ptr));
        return self.supports_vision;
    }

    fn mockGetName(ptr: *anyopaque) []const u8 {
        const self: *MockInnerProvider = @ptrCast(@alignCast(ptr));
        return self.name;
    }

    fn mockDeinit(_: *anyopaque) void {}

    fn mockWarmup(ptr: *anyopaque) void {
        const self: *MockInnerProvider = @ptrCast(@alignCast(ptr));
        self.warmed_up = true;
    }
};

/// Mock that records which model was used for each call.
const ModelAwareMock = struct {
    call_count: u32 = 0,
    models_seen_buf: [16][]const u8 = undefined,
    models_seen_len: usize = 0,
    fail_models_buf: [8][]const u8 = undefined,
    fail_models_len: usize = 0,
    response: []const u8 = "ok",
    fail_error: anyerror = error.ModelUnavailable,
    supports_tools: bool = false,
    supports_vision: bool = true,

    const vtable_model = Provider.VTable{
        .chatWithSystem = modelChatWithSystem,
        .chat = modelChat,
        .supportsNativeTools = modelSupportsNativeTools,
        .supports_vision = modelSupportsVision,
        .getName = modelGetName,
        .deinit = modelDeinit,
    };

    fn toProvider(self: *ModelAwareMock) Provider {
        return .{ .ptr = @ptrCast(self), .vtable = &vtable_model };
    }

    fn initWithFailModels(fail_models: []const []const u8, response: []const u8) ModelAwareMock {
        var mock = ModelAwareMock{
            .response = response,
        };
        const copy_len = @min(fail_models.len, mock.fail_models_buf.len);
        for (fail_models[0..copy_len], 0..) |m, i| {
            mock.fail_models_buf[i] = m;
        }
        mock.fail_models_len = copy_len;
        return mock;
    }

    fn failsModel(self: *const ModelAwareMock, model: []const u8) bool {
        for (self.fail_models_buf[0..self.fail_models_len]) |m| {
            if (std.mem.eql(u8, m, model)) return true;
        }
        return false;
    }

    fn recordModel(self: *ModelAwareMock, model: []const u8) void {
        if (self.models_seen_len < self.models_seen_buf.len) {
            self.models_seen_buf[self.models_seen_len] = model;
            self.models_seen_len += 1;
        }
    }

    fn modelsSeen(self: *const ModelAwareMock) []const []const u8 {
        return self.models_seen_buf[0..self.models_seen_len];
    }

    fn modelChatWithSystem(
        ptr: *anyopaque,
        _: std.mem.Allocator,
        _: ?[]const u8,
        _: []const u8,
        model: []const u8,
        _: f64,
    ) anyerror![]const u8 {
        const self: *ModelAwareMock = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        self.recordModel(model);
        if (self.failsModel(model)) {
            return self.fail_error;
        }
        return self.response;
    }

    fn modelChat(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        _: ChatRequest,
        model: []const u8,
        _: f64,
    ) anyerror!ChatResponse {
        const self: *ModelAwareMock = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        self.recordModel(model);
        if (self.failsModel(model)) {
            return self.fail_error;
        }
        return ChatResponse{ .content = try allocator.dupe(u8, self.response) };
    }

    fn modelSupportsNativeTools(ptr: *anyopaque) bool {
        const self: *ModelAwareMock = @ptrCast(@alignCast(ptr));
        return self.supports_tools;
    }

    fn modelSupportsVision(ptr: *anyopaque) bool {
        const self: *ModelAwareMock = @ptrCast(@alignCast(ptr));
        return self.supports_vision;
    }

    fn modelGetName(_: *anyopaque) []const u8 {
        return "ModelAwareMock";
    }

    fn modelDeinit(_: *anyopaque) void {}
};

const VisionByModelMock = struct {
    call_count: u32 = 0,
    vision_model: []const u8,

    const vtable = Provider.VTable{
        .chatWithSystem = chatWithSystem,
        .chat = chat,
        .supportsNativeTools = supportsNativeTools,
        .supports_vision = supportsVision,
        .supports_vision_for_model = supportsVisionForModel,
        .getName = getName,
        .deinit = deinit,
    };

    fn toProvider(self: *VisionByModelMock) Provider {
        return .{ .ptr = @ptrCast(self), .vtable = &vtable };
    }

    fn chatWithSystem(
        ptr: *anyopaque,
        _: std.mem.Allocator,
        _: ?[]const u8,
        _: []const u8,
        _: []const u8,
        _: f64,
    ) anyerror![]const u8 {
        const self: *VisionByModelMock = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        return "vision by model";
    }

    fn chat(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        _: ChatRequest,
        _: []const u8,
        _: f64,
    ) anyerror!ChatResponse {
        const self: *VisionByModelMock = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        return ChatResponse{ .content = try allocator.dupe(u8, "vision by model") };
    }

    fn supportsNativeTools(_: *anyopaque) bool {
        return false;
    }

    fn supportsVision(_: *anyopaque) bool {
        return true;
    }

    fn supportsVisionForModel(ptr: *anyopaque, model: []const u8) bool {
        const self: *VisionByModelMock = @ptrCast(@alignCast(ptr));
        return std.mem.eql(u8, model, self.vision_model);
    }

    fn getName(_: *anyopaque) []const u8 {
        return "VisionByModelMock";
    }

    fn deinit(_: *anyopaque) void {}
};

test "ReliableProvider vtable succeeds without retry" {
    var mock = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = true };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 3, 50);
    const prov = reliable.provider();

    const result = try prov.chatWithSystem(std.testing.allocator, null, "hello", "test-model", 0.7);
    try std.testing.expectEqualStrings("mock response", result);
    try std.testing.expect(mock.call_count == 1);
}

test "ReliableProvider vtable retries then recovers" {
    var mock = MockInnerProvider{ .call_count = 0, .fail_until = 2, .supports_tools = false };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 3, 50);
    const prov = reliable.provider();

    const result = try prov.chatWithSystem(std.testing.allocator, "system", "hello", "model", 0.5);
    try std.testing.expectEqualStrings("mock response", result);
    // Should have been called 3 times: 2 failures + 1 success
    try std.testing.expect(mock.call_count == 3);
}

test "ReliableProvider vtable exhausts retries and returns error" {
    var mock = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 2, 50);
    const prov = reliable.provider();

    const result = prov.chatWithSystem(std.testing.allocator, null, "hello", "model", 0.5);
    try std.testing.expectError(error.AllProvidersFailed, result);
    // max_retries=2 means 3 attempts (0, 1, 2)
    try std.testing.expect(mock.call_count == 3);
}

test "ReliableProvider records fallback detail for non-classified errors" {
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();

    var mock = MockInnerProvider{
        .call_count = 0,
        .fail_until = 100,
        .fail_error = error.ProviderError,
        .supports_tools = false,
    };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50);
    const prov = reliable.provider();

    const result = prov.chatWithSystem(std.testing.allocator, null, "hello", "model", 0.5);
    try std.testing.expectError(error.AllProvidersFailed, result);

    const detail = (try root.snapshotLastApiErrorDetail(std.testing.allocator)).?;
    defer std.testing.allocator.free(detail);
    try std.testing.expectEqualStrings("MockProvider: ProviderError", detail);
}

test "ReliableProvider propagates context errors for recovery" {
    var mock = MockInnerProvider{
        .call_count = 0,
        .fail_until = 100,
        .fail_error = error.ContextLengthExceeded,
        .supports_tools = false,
    };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 1, 50);
    const prov = reliable.provider();

    const result = prov.chatWithSystem(std.testing.allocator, null, "hello", "model", 0.5);
    try std.testing.expectError(error.ContextLengthExceeded, result);
}

test "ReliableProvider vtable chat retries then recovers" {
    var mock = MockInnerProvider{ .call_count = 0, .fail_until = 1, .supports_tools = true };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 2, 50);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const request = ChatRequest{ .messages = &msgs };
    const result = try prov.chat(std.testing.allocator, request, "model", 0.5);
    defer if (result.content) |c| std.testing.allocator.free(c);
    defer if (result.provider.len > 0) std.testing.allocator.free(result.provider);
    defer if (result.model.len > 0) std.testing.allocator.free(result.model);
    try std.testing.expectEqualStrings("mock chat", result.content.?);
    try std.testing.expectEqualStrings("MockProvider", result.provider);
    try std.testing.expectEqualStrings("model", result.model);
    try std.testing.expect(mock.call_count == 2);
}

test "ReliableProvider vtable delegates supportsNativeTools" {
    var mock_yes = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = true };
    var reliable_yes = ReliableProvider.initWithProvider(mock_yes.toProvider(), 0, 50);
    try std.testing.expect(reliable_yes.provider().supportsNativeTools() == true);

    var mock_no = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    var reliable_no = ReliableProvider.initWithProvider(mock_no.toProvider(), 0, 50);
    try std.testing.expect(reliable_no.provider().supportsNativeTools() == false);
}

test "ReliableProvider supportsVision checks full provider chain" {
    var inner = MockInnerProvider{
        .call_count = 0,
        .fail_until = 0,
        .supports_tools = false,
        .supports_vision = false,
    };
    var extra = MockInnerProvider{
        .call_count = 0,
        .fail_until = 0,
        .supports_tools = false,
        .supports_vision = true,
    };
    const extras = [_]ProviderEntry{
        .{ .name = "extra", .provider = extra.toProvider() },
    };

    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();
    try std.testing.expect(prov.supportsVision());
    try std.testing.expect(prov.supportsVisionForModel("any-model"));
}

test "ReliableProvider vtable delegates getName" {
    var mock = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50);
    try std.testing.expectEqualStrings("MockProvider", reliable.provider().getName());
}

test "ReliableProvider resolves explicit custom url provider refs" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    const extras = [_]ProviderEntry{
        .{ .name = "custom:http://127.0.0.1:8000/v1", .provider = extra.toProvider() },
    };

    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const request = ChatRequest{ .messages = &msgs };
    const result = try prov.chat(std.testing.allocator, request, "custom:http://127.0.0.1:8000/v1/claude-haiku-4.5", 0.5);
    defer if (result.content) |c| std.testing.allocator.free(c);
    defer if (result.provider.len > 0) std.testing.allocator.free(result.provider);
    defer if (result.model.len > 0) std.testing.allocator.free(result.model);

    try std.testing.expectEqualStrings("mock chat", result.content.?);
    try std.testing.expectEqualStrings("claude-haiku-4.5", result.model);
    try std.testing.expectEqual(@as(u32, 1), extra.call_count);
    try std.testing.expectEqual(@as(u32, 0), inner.call_count);
}

test "ReliableProvider honors explicit fallback refs before router inner" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "router" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "fallback-custom" };
    const extras = [_]ProviderEntry{
        .{ .name = "custom:https://fb.example.com/v1", .provider = extra.toProvider() },
    };

    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const request = ChatRequest{ .messages = &msgs };
    const result = try prov.chat(std.testing.allocator, request, "custom:https://fb.example.com/v1/model-a", 0.5);
    defer if (result.content) |c| std.testing.allocator.free(c);
    defer if (result.provider.len > 0) std.testing.allocator.free(result.provider);
    defer if (result.model.len > 0) std.testing.allocator.free(result.model);

    try std.testing.expectEqualStrings("mock chat", result.content.?);
    try std.testing.expectEqualStrings("model-a", result.model);
    try std.testing.expectEqual(@as(u32, 1), extra.call_count);
    try std.testing.expectEqual(@as(u32, 0), inner.call_count);
}

test "ReliableProvider vtable zero retries fails immediately" {
    var mock = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50);
    const prov = reliable.provider();

    const result = prov.chatWithSystem(std.testing.allocator, null, "hello", "model", 0.5);
    try std.testing.expectError(error.AllProvidersFailed, result);
    // With 0 retries, only 1 attempt
    try std.testing.expect(mock.call_count == 1);
}

// ════════════════════════════════════════════════════════════════════════════
// New tests: model fallback chain
// ════════════════════════════════════════════════════════════════════════════

test "modelChain with no fallbacks returns single element" {
    const reliable = ReliableProvider.init(&.{}, 0, 50);
    const chain = try reliable.modelChain(std.testing.allocator, "claude-opus");
    defer std.testing.allocator.free(chain);

    try std.testing.expect(chain.len == 1);
    try std.testing.expectEqualStrings("claude-opus", chain[0]);
}

test "modelChain with fallbacks returns full chain" {
    const fallbacks = [_]ModelFallbackEntry{
        .{ .model = "claude-opus", .fallbacks = &.{ "claude-sonnet", "claude-haiku" } },
    };
    const reliable = ReliableProvider.init(&.{}, 0, 50).withModelFallbacks(&fallbacks);
    const chain = try reliable.modelChain(std.testing.allocator, "claude-opus");
    defer std.testing.allocator.free(chain);

    try std.testing.expect(chain.len == 3);
    try std.testing.expectEqualStrings("claude-opus", chain[0]);
    try std.testing.expectEqualStrings("claude-sonnet", chain[1]);
    try std.testing.expectEqualStrings("claude-haiku", chain[2]);
}

test "modelChain with unrelated model returns single element" {
    const fallbacks = [_]ModelFallbackEntry{
        .{ .model = "claude-opus", .fallbacks = &.{"claude-sonnet"} },
    };
    const reliable = ReliableProvider.init(&.{}, 0, 50).withModelFallbacks(&fallbacks);
    const chain = try reliable.modelChain(std.testing.allocator, "gpt-4");
    defer std.testing.allocator.free(chain);

    try std.testing.expect(chain.len == 1);
    try std.testing.expectEqualStrings("gpt-4", chain[0]);
}

test "withModelFallbacks builder preserves other fields" {
    const fallbacks = [_]ModelFallbackEntry{
        .{ .model = "m1", .fallbacks = &.{"m2"} },
    };
    const reliable = ReliableProvider.init(&.{}, 3, 200).withModelFallbacks(&fallbacks);
    try std.testing.expect(reliable.max_retries == 3);
    try std.testing.expect(reliable.base_backoff_ms == 200);
    try std.testing.expect(reliable.model_fallbacks.len == 1);
}

test "withExtras builder preserves other fields" {
    var mock = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    const extras = [_]ProviderEntry{
        .{ .name = "fallback", .provider = mock.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 2, 100).withExtras(&extras);
    try std.testing.expect(reliable.max_retries == 2);
    try std.testing.expect(reliable.base_backoff_ms == 100);
    try std.testing.expect(reliable.extras.len == 1);
    try std.testing.expectEqualStrings("fallback", reliable.extras[0].name);
    _ = &reliable;
}

test "warmup calls inner and extras" {
    var inner_mock = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    var extra_mock = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };

    const extras = [_]ProviderEntry{
        .{ .name = "extra", .provider = extra_mock.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(inner_mock.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();
    prov.warmup();

    try std.testing.expect(inner_mock.warmed_up);
    try std.testing.expect(extra_mock.warmed_up);
}

test "multi-provider fallback: primary fails, extra succeeds" {
    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false };
    var fallback = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = true };

    const extras = [_]ProviderEntry{
        .{ .name = "fallback", .provider = fallback.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const result = try prov.chatWithSystem(std.testing.allocator, null, "hello", "model", 0.7);
    try std.testing.expectEqualStrings("mock response", result);
    // Primary tried once (0 retries), then fallback succeeded on first try
    try std.testing.expect(primary.call_count == 1);
    try std.testing.expect(fallback.call_count == 1);
}

test "model failover tries fallback model" {
    const fail_models = [_][]const u8{"claude-opus"};
    var mock = ModelAwareMock.initWithFailModels(&fail_models, "ok from sonnet");
    const fb = [_]ModelFallbackEntry{
        .{ .model = "claude-opus", .fallbacks = &.{"claude-sonnet"} },
    };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50).withModelFallbacks(&fb);
    const prov = reliable.provider();

    const result = try prov.chatWithSystem(std.testing.allocator, null, "hello", "claude-opus", 0.7);
    try std.testing.expectEqualStrings("ok from sonnet", result);

    const seen = mock.modelsSeen();
    try std.testing.expect(seen.len == 2);
    try std.testing.expectEqualStrings("claude-opus", seen[0]);
    try std.testing.expectEqualStrings("claude-sonnet", seen[1]);
}

test "model failover all models fail returns error" {
    const fail_models = [_][]const u8{ "model-a", "model-b", "model-c" };
    var mock = ModelAwareMock.initWithFailModels(&fail_models, "never");
    const fb = [_]ModelFallbackEntry{
        .{ .model = "model-a", .fallbacks = &.{ "model-b", "model-c" } },
    };
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50).withModelFallbacks(&fb);
    const prov = reliable.provider();

    const result = prov.chatWithSystem(std.testing.allocator, null, "hello", "model-a", 0.7);
    try std.testing.expectError(error.AllProvidersFailed, result);

    const seen = mock.modelsSeen();
    try std.testing.expect(seen.len == 3);
}

test "supportsNativeTools returns true if any extra supports it" {
    var inner_mock = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    var extra_mock = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = true };

    const extras = [_]ProviderEntry{
        .{ .name = "extra", .provider = extra_mock.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(inner_mock.toProvider(), 0, 50).withExtras(&extras);
    try std.testing.expect(reliable.provider().supportsNativeTools() == true);
}

test "multi-provider chat fallback" {
    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false };
    var fallback = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = true };

    const extras = [_]ProviderEntry{
        .{ .name = "fallback", .provider = fallback.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const request = ChatRequest{ .messages = &msgs };
    const result = try prov.chat(std.testing.allocator, request, "model", 0.5);
    defer if (result.content) |c| std.testing.allocator.free(c);
    defer if (result.provider.len > 0) std.testing.allocator.free(result.provider);
    defer if (result.model.len > 0) std.testing.allocator.free(result.model);
    try std.testing.expectEqualStrings("mock chat", result.content.?);
    try std.testing.expect(result.provider.len > 0);
    try std.testing.expectEqualStrings("model", result.model);
    try std.testing.expect(primary.call_count == 1);
    try std.testing.expect(fallback.call_count == 1);
}

// ════════════════════════════════════════════════════════════════════════════
// Vision routing tests
// ════════════════════════════════════════════════════════════════════════════

test "hasImageParts returns false with no content_parts" {
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const request = ChatRequest{ .messages = &msgs };
    try std.testing.expect(!hasImageParts(request));
}

test "hasImageParts returns false with text-only content_parts" {
    const parts = [_]root.ContentPart{.{ .text = "some text" }};
    const msgs = [_]root.ChatMessage{.{
        .role = .user,
        .content = "some text",
        .content_parts = &parts,
    }};
    const request = ChatRequest{ .messages = &msgs };
    try std.testing.expect(!hasImageParts(request));
}

test "hasImageParts returns true with image_url part" {
    const parts = [_]root.ContentPart{
        .{ .text = "look at this" },
        .{ .image_url = .{ .url = "https://example.com/cat.png" } },
    };
    const msgs = [_]root.ChatMessage{.{
        .role = .user,
        .content = "look at this",
        .content_parts = &parts,
    }};
    const request = ChatRequest{ .messages = &msgs };
    try std.testing.expect(hasImageParts(request));
}

test "hasImageParts returns true with image_base64 part" {
    const parts = [_]root.ContentPart{
        .{ .image_base64 = .{ .data = "abc123", .media_type = "image/png" } },
    };
    const msgs = [_]root.ChatMessage{.{
        .role = .user,
        .content = "",
        .content_parts = &parts,
    }};
    const request = ChatRequest{ .messages = &msgs };
    try std.testing.expect(hasImageParts(request));
}

test "chatImpl skips non-vision inner and routes image request to vision-capable extra" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = false };
    var vision_extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = true };
    const extras = [_]ProviderEntry{
        .{ .name = "vision-extra", .provider = vision_extra.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const parts = [_]root.ContentPart{.{ .image_base64 = .{ .data = "abc", .media_type = "image/png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    const request = ChatRequest{ .messages = &msgs };
    const result = try prov.chat(std.testing.allocator, request, "codex", 0.7);
    defer if (result.content) |c| std.testing.allocator.free(c);
    defer if (result.provider.len > 0) std.testing.allocator.free(result.provider);
    defer if (result.model.len > 0) std.testing.allocator.free(result.model);

    try std.testing.expect(inner.call_count == 0);
    try std.testing.expect(vision_extra.call_count == 1);
}

test "chatImpl non-image request routes to inner even if inner lacks vision" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = false };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("plain text, no image")};
    const request = ChatRequest{ .messages = &msgs };
    const result = try prov.chat(std.testing.allocator, request, "codex", 0.7);
    defer if (result.content) |c| std.testing.allocator.free(c);
    defer if (result.provider.len > 0) std.testing.allocator.free(result.provider);
    defer if (result.model.len > 0) std.testing.allocator.free(result.model);

    try std.testing.expect(inner.call_count == 1);
}

test "chatImpl returns ProviderDoesNotSupportVision when all providers lack vision" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = false };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = false };
    const extras = [_]ProviderEntry{.{ .name = "also-no-vision", .provider = extra.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const parts = [_]root.ContentPart{.{ .image_url = .{ .url = "https://example.com/img.png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    const request = ChatRequest{ .messages = &msgs };

    try std.testing.expectError(error.ProviderDoesNotSupportVision, prov.chat(std.testing.allocator, request, "codex", 0.7));
    try std.testing.expect(inner.call_count == 0);
    try std.testing.expect(extra.call_count == 0);
}

test "chatImpl returns ProviderDoesNotSupportVision when vision exists only for other models" {
    var inner = VisionByModelMock{ .vision_model = "vision-model" };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50);
    const prov = reliable.provider();

    const parts = [_]root.ContentPart{.{ .image_base64 = .{ .data = "abc", .media_type = "image/png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    const request = ChatRequest{ .messages = &msgs };

    try std.testing.expectError(
        error.ProviderDoesNotSupportVision,
        prov.chat(std.testing.allocator, request, "text-model", 0.7),
    );
    try std.testing.expect(inner.call_count == 0);
}

test "streamChatImpl routes image request to vision-capable extra, skips inner" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = false };
    var vision_extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = true };
    const extras = [_]ProviderEntry{.{ .name = "vision-extra", .provider = vision_extra.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const parts = [_]root.ContentPart{.{ .image_url = .{ .url = "https://example.com/img.png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    const request = ChatRequest{ .messages = &msgs };

    const NoopCtx = struct {
        fn cb(_: *anyopaque, _: root.StreamChunk) void {}
    };
    var dummy: u8 = 0;
    const sr = try prov.streamChat(std.testing.allocator, request, "codex", 0.7, NoopCtx.cb, &dummy);
    defer if (sr.content) |c| std.testing.allocator.free(c);
    defer if (sr.model.len > 0) std.testing.allocator.free(sr.model);

    try std.testing.expect(inner.call_count == 0);
    try std.testing.expect(vision_extra.call_count == 1);
}

test "streamChatImpl returns ProviderDoesNotSupportVision when all providers lack vision" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = false };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50);
    const prov = reliable.provider();

    const parts = [_]root.ContentPart{.{ .image_base64 = .{ .data = "abc", .media_type = "image/png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    const request = ChatRequest{ .messages = &msgs };

    const NoopCtx = struct {
        fn cb(_: *anyopaque, _: root.StreamChunk) void {}
    };
    var dummy: u8 = 0;
    try std.testing.expectError(
        error.ProviderDoesNotSupportVision,
        prov.streamChat(std.testing.allocator, request, "codex", 0.7, NoopCtx.cb, &dummy),
    );
    try std.testing.expect(inner.call_count == 0);
}

// ════════════════════════════════════════════════════════════════════════════
// Streaming fallback tests
// ════════════════════════════════════════════════════════════════════════════

/// Records streamed text and whether the final chunk arrived.
const StreamRecorder = struct {
    text: std.ArrayListUnmanaged(u8) = .empty,
    finals: u32 = 0,

    fn onChunk(ptr: *anyopaque, chunk: root.StreamChunk) void {
        const self: *StreamRecorder = @ptrCast(@alignCast(ptr));
        if (chunk.is_final) {
            self.finals += 1;
            return;
        }
        self.text.appendSlice(std.testing.allocator, chunk.delta) catch {};
    }

    fn deinit(self: *StreamRecorder) void {
        self.text.deinit(std.testing.allocator);
    }
};

fn freeStreamTestResult(result: root.StreamChatResult) void {
    if (result.content) |c| std.testing.allocator.free(c);
    if (result.reasoning_content) |r| std.testing.allocator.free(r);
    if (result.model.len > 0) std.testing.allocator.free(result.model);
}

/// Streaming provider that emits `partial` (when non-empty) and then fails.
const PartialStreamFailMock = struct {
    call_count: u32 = 0,
    partial: []const u8 = "",
    fail_error: anyerror = error.ApiError,
    /// Provider message recorded before failing, as a real provider does.
    detail: []const u8 = "",
    /// Raised by the stream before it fails, as /stop arriving meanwhile.
    stop_on_call: ?*std.atomic.Value(bool) = null,

    const vtable = Provider.VTable{
        .chatWithSystem = chatWithSystem,
        .chat = chat,
        .supportsNativeTools = supportsNativeTools,
        .supports_vision = supportsVision,
        .supports_streaming = supportsStreaming,
        .stream_chat = streamChat,
        .getName = getName,
        .deinit = deinit,
    };

    fn toProvider(self: *PartialStreamFailMock) Provider {
        return .{ .ptr = @ptrCast(self), .vtable = &vtable };
    }

    fn chatWithSystem(ptr: *anyopaque, _: std.mem.Allocator, _: ?[]const u8, _: []const u8, _: []const u8, _: f64) anyerror![]const u8 {
        const self: *PartialStreamFailMock = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        return self.fail_error;
    }

    fn chat(ptr: *anyopaque, _: std.mem.Allocator, _: ChatRequest, _: []const u8, _: f64) anyerror!ChatResponse {
        const self: *PartialStreamFailMock = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        return self.fail_error;
    }

    fn streamChat(
        ptr: *anyopaque,
        _: std.mem.Allocator,
        _: ChatRequest,
        _: []const u8,
        _: f64,
        callback: root.StreamCallback,
        callback_ctx: *anyopaque,
    ) anyerror!root.StreamChatResult {
        const self: *PartialStreamFailMock = @ptrCast(@alignCast(ptr));
        self.call_count += 1;
        if (self.stop_on_call) |stop| stop.store(true, .release);
        if (self.partial.len > 0) callback(callback_ctx, root.StreamChunk.textDelta(self.partial));
        if (self.detail.len > 0) root.setLastApiErrorDetail("primary", self.detail);
        return self.fail_error;
    }

    fn supportsNativeTools(_: *anyopaque) bool {
        return false;
    }

    fn supportsVision(_: *anyopaque) bool {
        return true;
    }

    fn supportsStreaming(_: *anyopaque) bool {
        return true;
    }

    fn getName(_: *anyopaque) []const u8 {
        return "PartialStreamFailMock";
    }

    fn deinit(_: *anyopaque) void {}
};

test "streamChat falls back to an extra provider when the primary fails before streaming" {
    var primary = PartialStreamFailMock{ .fail_error = error.ApiError };
    var fallback = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    const extras = [_]ProviderEntry{.{ .name = "fallback", .provider = fallback.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    var rec = StreamRecorder{};
    defer rec.deinit();
    const result = try prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "model", 0.7, StreamRecorder.onChunk, @ptrCast(&rec));
    defer freeStreamTestResult(result);

    try std.testing.expectEqualStrings("mock chat", result.content.?);
    try std.testing.expectEqualStrings("mock chat", rec.text.items);
    try std.testing.expectEqual(@as(u32, 1), rec.finals);
    // The primary's failed stream is its attempt: it is not re-sent.
    try std.testing.expectEqual(@as(u32, 1), primary.call_count);
    try std.testing.expectEqual(@as(u32, 1), fallback.call_count);
}

test "streamChat falls back to the model chain when the primary is rate limited before streaming" {
    const fail_models = [_][]const u8{"model-a"};
    var mock = ModelAwareMock.initWithFailModels(&fail_models, "ok from model-b");
    const fb = [_]ModelFallbackEntry{.{ .model = "model-a", .fallbacks = &.{"model-b"} }};
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50).withModelFallbacks(&fb);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    var rec = StreamRecorder{};
    defer rec.deinit();
    const result = try prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "model-a", 0.7, StreamRecorder.onChunk, @ptrCast(&rec));
    defer freeStreamTestResult(result);

    try std.testing.expectEqualStrings("ok from model-b", result.content.?);
    const seen = mock.modelsSeen();
    try std.testing.expectEqual(@as(usize, 2), seen.len);
    try std.testing.expectEqualStrings("model-a", seen[0]);
    try std.testing.expectEqualStrings("model-b", seen[1]);
}

test "streamChat without a fallback returns the primary error unchanged" {
    var primary = PartialStreamFailMock{ .fail_error = error.RateLimited };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 2, 50);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    var rec = StreamRecorder{};
    defer rec.deinit();
    try std.testing.expectError(
        error.RateLimited,
        prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "model", 0.7, StreamRecorder.onChunk, @ptrCast(&rec)),
    );
    try std.testing.expectEqual(@as(u32, 1), primary.call_count);
}

test "streamChat does not fall back once the primary has streamed text" {
    var primary = PartialStreamFailMock{ .partial = "half an answer", .fail_error = error.ProviderStreamError };
    var fallback = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    const extras = [_]ProviderEntry{.{ .name = "fallback", .provider = fallback.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    var rec = StreamRecorder{};
    defer rec.deinit();
    try std.testing.expectError(
        error.ProviderStreamError,
        prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "model", 0.7, StreamRecorder.onChunk, @ptrCast(&rec)),
    );
    try std.testing.expectEqualStrings("half an answer", rec.text.items);
    try std.testing.expectEqual(@as(u32, 0), fallback.call_count);
}

test "streamChat does not fall back on a vision error" {
    var primary = PartialStreamFailMock{ .fail_error = error.ProviderDoesNotSupportVision };
    var fallback = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false };
    const extras = [_]ProviderEntry{.{ .name = "fallback", .provider = fallback.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    var rec = StreamRecorder{};
    defer rec.deinit();
    try std.testing.expectError(
        error.ProviderDoesNotSupportVision,
        prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "model", 0.7, StreamRecorder.onChunk, @ptrCast(&rec)),
    );
    try std.testing.expectEqual(@as(u32, 0), fallback.call_count);
}

test "streamChat with no eligible fallback returns the stream error and keeps its detail" {
    root.clearLastApiErrorDetail();
    defer root.clearLastApiErrorDetail();

    // The request needs vision; the only extra cannot see images, so nothing
    // in the chain can take over from the failed primary stream.
    var primary = PartialStreamFailMock{ .fail_error = error.RateLimited, .detail = "[1310] weekly cap" };
    var blind = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .supports_vision = false };
    const extras = [_]ProviderEntry{.{ .name = "blind", .provider = blind.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    const parts = [_]root.ContentPart{.{ .image_url = .{ .url = "https://example.com/img.png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    var rec = StreamRecorder{};
    defer rec.deinit();
    try std.testing.expectError(
        error.RateLimited,
        prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "model", 0.7, StreamRecorder.onChunk, @ptrCast(&rec)),
    );
    try std.testing.expectEqual(@as(u32, 1), primary.call_count);
    try std.testing.expectEqual(@as(u32, 0), blind.call_count);

    const detail = (try root.snapshotLastApiErrorDetail(std.testing.allocator)).?;
    defer std.testing.allocator.free(detail);
    try std.testing.expectEqualStrings("primary: [1310] weekly cap", detail);
}

test "model with a fallback chain is not retried on cross-provider extras" {
    const primary_fail = [_][]const u8{"primary-model"};
    var primary = ModelAwareMock.initWithFailModels(&primary_fail, "never");
    primary.fail_error = error.RateLimited;
    var cross = ModelAwareMock{ .response = "from chain" };
    const extras = [_]ProviderEntry{.{ .name = "other", .provider = cross.toProvider() }};
    const fb = [_]ModelFallbackEntry{
        .{ .model = "primary-model", .fallbacks = &.{"other/chain-model"} },
    };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50)
        .withExtras(&extras).withModelFallbacks(&fb);
    const prov = reliable.provider();

    const result = try prov.chatWithSystem(std.testing.allocator, null, "hello", "primary-model", 0.7);
    try std.testing.expectEqualStrings("from chain", result);
    try std.testing.expectEqual(@as(usize, 1), cross.modelsSeen().len);
    try std.testing.expectEqualStrings("chain-model", cross.modelsSeen()[0]);

    // Same through chat().
    cross = ModelAwareMock{ .response = "from chain" };
    primary.models_seen_len = 0;
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    var resp = try prov.chat(std.testing.allocator, .{ .messages = &msgs }, "primary-model", 0.7);
    defer resp.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("from chain", resp.content.?);
    try std.testing.expectEqual(@as(usize, 1), cross.modelsSeen().len);
    try std.testing.expectEqualStrings("chain-model", cross.modelsSeen()[0]);
}

test "CLI run timeout moves to the next fallback without a retry" {
    // Regression guard: a CLI run is cut off after minutes, so retrying the
    // same target would hold up the rest of the chain for several more.
    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false, .name = "primary" };
    var muse = MockInnerProvider{ .call_count = 0, .fail_until = 100, .fail_error = error.CliTimeout, .supports_tools = false, .name = "muse-cli" };
    var last = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "deepseek" };
    const extras = [_]ProviderEntry{
        .{ .name = "muse-cli", .provider = muse.toProvider() },
        .{ .name = "deepseek", .provider = last.toProvider() },
    };
    const fallbacks = [_][]const u8{ "muse-cli/muse-ember-1.1", "deepseek/deepseek-flash" };
    const model_fallbacks = [_]ModelFallbackEntry{.{ .model = "MiniMax-M3", .fallbacks = &fallbacks }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 2, 1)
        .withExtras(&extras)
        .withModelFallbacks(&model_fallbacks);

    const text = try reliable.provider().chatWithSystem(std.testing.allocator, null, "hi", "MiniMax-M3", 0.7);
    try std.testing.expectEqualStrings("mock response", text);
    try std.testing.expectEqual(@as(u32, 3), primary.call_count);
    try std.testing.expectEqual(@as(u32, 1), muse.call_count);
    try std.testing.expectEqual(@as(u32, 1), last.call_count);

    const messages = [_]root.ChatMessage{.{ .role = .user, .content = "hi" }};
    var response = try reliable.provider().chat(std.testing.allocator, .{ .messages = &messages }, "MiniMax-M3", 0.7);
    defer response.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 2), muse.call_count);
}

test "user cancel on the primary stops the chain: no retry, no extra, no fallback model" {
    // Regression: a cancelled turn (CurlInterrupted) was retried with backoff
    // and then handed to every further provider and fallback model, running
    // (and billing) more models after the user pressed stop.
    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 100, .fail_error = error.CurlInterrupted, .supports_tools = false, .name = "primary" };
    var muse = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "muse-cli" };
    var last = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "deepseek" };
    const extras = [_]ProviderEntry{
        .{ .name = "muse-cli", .provider = muse.toProvider() },
        .{ .name = "deepseek", .provider = last.toProvider() },
    };
    const fallbacks = [_][]const u8{ "muse-cli/muse-ember-1.1", "deepseek/deepseek-flash" };
    const model_fallbacks = [_]ModelFallbackEntry{.{ .model = "MiniMax-M3", .fallbacks = &fallbacks }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 2, 1)
        .withExtras(&extras)
        .withModelFallbacks(&model_fallbacks);
    const prov = reliable.provider();

    try std.testing.expectError(error.CurlInterrupted, prov.chatWithSystem(std.testing.allocator, null, "hi", "MiniMax-M3", 0.7));
    try std.testing.expectEqual(@as(u32, 1), primary.call_count);
    try std.testing.expectEqual(@as(u32, 0), muse.call_count);
    try std.testing.expectEqual(@as(u32, 0), last.call_count);

    const messages = [_]root.ChatMessage{.{ .role = .user, .content = "hi" }};
    try std.testing.expectError(error.CurlInterrupted, prov.chat(std.testing.allocator, .{ .messages = &messages }, "MiniMax-M3", 0.7));
    try std.testing.expectEqual(@as(u32, 2), primary.call_count);
    try std.testing.expectEqual(@as(u32, 0), muse.call_count);
    try std.testing.expectEqual(@as(u32, 0), last.call_count);
}

test "user cancel on a fallback target stops the rest of the chain" {
    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false, .name = "primary" };
    var muse = MockInnerProvider{ .call_count = 0, .fail_until = 100, .fail_error = error.CurlInterrupted, .supports_tools = false, .name = "muse-cli" };
    var last = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "deepseek" };
    const extras = [_]ProviderEntry{
        .{ .name = "muse-cli", .provider = muse.toProvider() },
        .{ .name = "deepseek", .provider = last.toProvider() },
    };
    const fallbacks = [_][]const u8{ "muse-cli/muse-ember-1.1", "deepseek/deepseek-flash" };
    const model_fallbacks = [_]ModelFallbackEntry{.{ .model = "MiniMax-M3", .fallbacks = &fallbacks }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 2, 1)
        .withExtras(&extras)
        .withModelFallbacks(&model_fallbacks);
    const prov = reliable.provider();

    try std.testing.expectError(error.CurlInterrupted, prov.chatWithSystem(std.testing.allocator, null, "hi", "MiniMax-M3", 0.7));
    // An ordinary failure is still retried; the cancel is not.
    try std.testing.expectEqual(@as(u32, 3), primary.call_count);
    try std.testing.expectEqual(@as(u32, 1), muse.call_count);
    try std.testing.expectEqual(@as(u32, 0), last.call_count);

    const messages = [_]root.ChatMessage{.{ .role = .user, .content = "hi" }};
    try std.testing.expectError(error.CurlInterrupted, prov.chat(std.testing.allocator, .{ .messages = &messages }, "MiniMax-M3", 0.7));
    try std.testing.expectEqual(@as(u32, 6), primary.call_count);
    try std.testing.expectEqual(@as(u32, 2), muse.call_count);
    try std.testing.expectEqual(@as(u32, 0), last.call_count);
}

test "user cancel on the primary skips cross-provider extras for a model without a chain" {
    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 100, .fail_error = error.CurlInterrupted, .supports_tools = false, .name = "primary" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "other" };
    const extras = [_]ProviderEntry{.{ .name = "other", .provider = extra.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 2, 1).withExtras(&extras);
    const prov = reliable.provider();

    try std.testing.expectError(error.CurlInterrupted, prov.chatWithSystem(std.testing.allocator, null, "hi", "model", 0.7));
    const messages = [_]root.ChatMessage{.{ .role = .user, .content = "hi" }};
    try std.testing.expectError(error.CurlInterrupted, prov.chat(std.testing.allocator, .{ .messages = &messages }, "model", 0.7));
    try std.testing.expectEqual(@as(u32, 2), primary.call_count);
    try std.testing.expectEqual(@as(u32, 0), extra.call_count);
}

test "a failure after the turn's stop flag is set ends the chain as a cancel" {
    // A provider that does not report the stop as CurlInterrupted (its own
    // error mapping, or a CLI it cannot end) must not hand the turn to a
    // retry or another model once /stop is set on this thread.
    var stop = std.atomic.Value(bool).init(false);
    const previous = http_util.currentThreadInterruptFlag();
    http_util.setThreadInterruptFlag(&stop);
    defer http_util.setThreadInterruptFlag(previous);

    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 100, .fail_error = error.ProviderError, .supports_tools = false, .name = "primary", .stop_on_call = &stop };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "other" };
    const extras = [_]ProviderEntry{.{ .name = "other", .provider = extra.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 2, 1).withExtras(&extras);
    const prov = reliable.provider();

    try std.testing.expectError(error.CurlInterrupted, prov.chatWithSystem(std.testing.allocator, null, "hi", "model", 0.7));
    stop.store(false, .release);
    const messages = [_]root.ChatMessage{.{ .role = .user, .content = "hi" }};
    try std.testing.expectError(error.CurlInterrupted, prov.chat(std.testing.allocator, .{ .messages = &messages }, "model", 0.7));
    try std.testing.expectEqual(@as(u32, 2), primary.call_count);
    try std.testing.expectEqual(@as(u32, 0), extra.call_count);

    stop.store(false, .release);
    var stream_primary = PartialStreamFailMock{ .fail_error = error.ApiError, .stop_on_call = &stop };
    var stream_reliable = ReliableProvider.initWithProvider(stream_primary.toProvider(), 0, 50).withExtras(&extras);
    var rec = StreamRecorder{};
    defer rec.deinit();
    try std.testing.expectError(error.CurlInterrupted, stream_reliable.provider().streamChat(std.testing.allocator, .{ .messages = &messages }, "model", 0.7, StreamRecorder.onChunk, @ptrCast(&rec)));
    try std.testing.expectEqual(@as(u32, 1), stream_primary.call_count);
    try std.testing.expectEqual(@as(u32, 0), extra.call_count);
}

/// Sets the stop flag after `delay_ms`, as /stop arriving from another thread.
fn raiseStopAfter(stop: *std.atomic.Value(bool), delay_ms: u64) void {
    std_compat.thread.sleep(delay_ms * std.time.ns_per_ms);
    stop.store(true, .release);
}

test "a stop during the retry backoff ends the walk at once with no further call" {
    // Regression: the backoff slept to its end and the next attempt (or the
    // next target) still ran after /stop.
    var stop = std.atomic.Value(bool).init(false);
    const previous = http_util.currentThreadInterruptFlag();
    http_util.setThreadInterruptFlag(&stop);
    defer http_util.setThreadInterruptFlag(previous);

    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 100, .fail_error = error.ProviderError, .supports_tools = false, .name = "primary" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "other" };
    const extras = [_]ProviderEntry{.{ .name = "other", .provider = extra.toProvider() }};
    // A 3 s backoff between attempts.
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 2, 3000).withExtras(&extras);
    const prov = reliable.provider();
    const messages = [_]root.ChatMessage{.{ .role = .user, .content = "hi" }};

    {
        const stopper = try std.Thread.spawn(.{}, raiseStopAfter, .{ &stop, 100 });
        const start_ms = std_compat.time.milliTimestamp();
        const result = prov.chat(std.testing.allocator, .{ .messages = &messages }, "model", 0.7);
        const elapsed_ms = std_compat.time.milliTimestamp() - start_ms;
        stopper.join();
        if (result) |r| {
            var resp = r;
            resp.deinit(std.testing.allocator);
        } else |_| {}
        try std.testing.expectError(error.CurlInterrupted, result);
        try std.testing.expect(elapsed_ms < 1500);
        try std.testing.expectEqual(@as(u32, 1), primary.call_count);
        try std.testing.expectEqual(@as(u32, 0), extra.call_count);
    }

    stop.store(false, .release);
    {
        const stopper = try std.Thread.spawn(.{}, raiseStopAfter, .{ &stop, 100 });
        const start_ms = std_compat.time.milliTimestamp();
        const result = prov.chatWithSystem(std.testing.allocator, null, "hi", "model", 0.7);
        const elapsed_ms = std_compat.time.milliTimestamp() - start_ms;
        stopper.join();
        try std.testing.expectError(error.CurlInterrupted, result);
        try std.testing.expect(elapsed_ms < 1500);
        try std.testing.expectEqual(@as(u32, 2), primary.call_count);
        try std.testing.expectEqual(@as(u32, 0), extra.call_count);
    }
}

test "a stop already set starts no attempt" {
    var stop = std.atomic.Value(bool).init(true);
    const previous = http_util.currentThreadInterruptFlag();
    http_util.setThreadInterruptFlag(&stop);
    defer http_util.setThreadInterruptFlag(previous);

    var primary = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "primary" };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 2, 50);
    const prov = reliable.provider();
    const messages = [_]root.ChatMessage{.{ .role = .user, .content = "hi" }};
    try std.testing.expectError(error.CurlInterrupted, prov.chatWithSystem(std.testing.allocator, null, "hi", "model", 0.7));
    try std.testing.expectError(error.CurlInterrupted, prov.chat(std.testing.allocator, .{ .messages = &messages }, "model", 0.7));
    var rec = StreamRecorder{};
    defer rec.deinit();
    try std.testing.expectError(error.CurlInterrupted, prov.streamChat(std.testing.allocator, .{ .messages = &messages }, "model", 0.7, StreamRecorder.onChunk, @ptrCast(&rec)));
    try std.testing.expectEqual(@as(u32, 0), primary.call_count);
}

test "model without a fallback chain still falls back across extras" {
    const primary_fail = [_][]const u8{"primary-model"};
    var primary = ModelAwareMock.initWithFailModels(&primary_fail, "never");
    primary.fail_error = error.RateLimited;
    var cross = ModelAwareMock{ .response = "from extra" };
    const extras = [_]ProviderEntry{.{ .name = "other", .provider = cross.toProvider() }};
    const fb = [_]ModelFallbackEntry{
        .{ .model = "some-other-model", .fallbacks = &.{"other/chain-model"} },
    };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50)
        .withExtras(&extras).withModelFallbacks(&fb);

    const result = try reliable.provider().chatWithSystem(std.testing.allocator, null, "hello", "primary-model", 0.7);
    try std.testing.expectEqualStrings("from extra", result);
    try std.testing.expectEqualStrings("primary-model", cross.modelsSeen()[0]);
}

test "same-provider rotating key extra still retries a model with a fallback chain" {
    const primary_fail = [_][]const u8{"primary-model"};
    var primary = ModelAwareMock.initWithFailModels(&primary_fail, "never");
    primary.fail_error = error.RateLimited;
    var rotated = ModelAwareMock{ .response = "from rotated key" };
    const extras = [_]ProviderEntry{.{ .name = "primary", .provider = rotated.toProvider(), .same_provider = true }};
    const fb = [_]ModelFallbackEntry{
        .{ .model = "primary-model", .fallbacks = &.{"other/chain-model"} },
    };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50)
        .withExtras(&extras).withModelFallbacks(&fb);

    const result = try reliable.provider().chatWithSystem(std.testing.allocator, null, "hello", "primary-model", 0.7);
    try std.testing.expectEqualStrings("from rotated key", result);
    try std.testing.expectEqualStrings("primary-model", rotated.modelsSeen()[0]);
}

test "streamChat with image and non-vision primary walks the chain, not the primary's model name on extras" {
    var primary = ModelAwareMock{ .supports_vision = false };
    var cross = ModelAwareMock{ .response = "from chain" };
    const extras = [_]ProviderEntry{.{ .name = "other", .provider = cross.toProvider() }};
    const fb = [_]ModelFallbackEntry{
        .{ .model = "primary-model", .fallbacks = &.{"other/chain-model"} },
    };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50)
        .withExtras(&extras).withModelFallbacks(&fb);
    const prov = reliable.provider();

    const parts = [_]root.ContentPart{.{ .image_url = .{ .url = "https://example.com/img.png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    var rec = StreamRecorder{};
    defer rec.deinit();
    const result = try prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "primary-model", 0.7, StreamRecorder.onChunk, @ptrCast(&rec));
    defer freeStreamTestResult(result);

    try std.testing.expectEqualStrings("from chain", result.content.?);
    try std.testing.expectEqual(@as(usize, 0), primary.modelsSeen().len);
    try std.testing.expectEqual(@as(usize, 1), cross.modelsSeen().len);
    try std.testing.expectEqualStrings("chain-model", cross.modelsSeen()[0]);
}

test "supportsVisionForModel ignores a gated cross-provider extra but sees vision chain entries" {
    var primary = ModelAwareMock{ .supports_vision = false };
    var cross = ModelAwareMock{ .supports_vision = true };
    var blind = ModelAwareMock{ .supports_vision = false };
    const extras = [_]ProviderEntry{
        .{ .name = "other", .provider = cross.toProvider() },
        .{ .name = "blind", .provider = blind.toProvider() },
    };
    const fb = [_]ModelFallbackEntry{
        .{ .model = "no-vision-chain", .fallbacks = &.{"blind/x"} },
        .{ .model = "vision-chain", .fallbacks = &.{"other/y"} },
    };
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50)
        .withExtras(&extras).withModelFallbacks(&fb);
    const prov = reliable.provider();

    try std.testing.expect(!prov.supportsVisionForModel("no-vision-chain"));
    try std.testing.expect(prov.supportsVisionForModel("vision-chain"));
    // No chain: provider-level fallback to the vision-capable extra stays.
    try std.testing.expect(prov.supportsVisionForModel("plain-model"));
}

test "model entry with empty fallbacks still allows cross-provider extras" {
    const primary_fail = [_][]const u8{"primary-model"};
    var primary = ModelAwareMock.initWithFailModels(&primary_fail, "never");
    primary.fail_error = error.RateLimited;
    var cross = ModelAwareMock{ .response = "from extra" };
    const extras = [_]ProviderEntry{.{ .name = "other", .provider = cross.toProvider() }};
    const fb = [_]ModelFallbackEntry{.{ .model = "primary-model", .fallbacks = &.{} }};
    var reliable = ReliableProvider.initWithProvider(primary.toProvider(), 0, 50)
        .withExtras(&extras).withModelFallbacks(&fb);

    const result = try reliable.provider().chatWithSystem(std.testing.allocator, null, "hello", "primary-model", 0.7);
    try std.testing.expectEqualStrings("from extra", result);
    try std.testing.expectEqualStrings("primary-model", cross.modelsSeen()[0]);
}

test "explicit non-vision target falls through to a vision chain entry for probe and stream" {
    var blind = ModelAwareMock{ .supports_vision = false };
    var seeing = ModelAwareMock{ .response = "from chain" };
    var inner = ModelAwareMock{ .supports_vision = true };
    const extras = [_]ProviderEntry{
        .{ .name = "blind", .provider = blind.toProvider() },
        .{ .name = "seeing", .provider = seeing.toProvider() },
    };
    const fb = [_]ModelFallbackEntry{
        .{ .model = "blind/m1", .fallbacks = &.{"seeing/m2"} },
    };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50)
        .withExtras(&extras).withModelFallbacks(&fb);
    const prov = reliable.provider();

    try std.testing.expect(prov.supportsVisionForModel("blind/m1"));

    const parts = [_]root.ContentPart{.{ .image_url = .{ .url = "https://example.com/img.png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    var rec = StreamRecorder{};
    defer rec.deinit();
    const result = try prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "blind/m1", 0.7, StreamRecorder.onChunk, @ptrCast(&rec));
    defer freeStreamTestResult(result);
    try std.testing.expectEqualStrings("from chain", result.content.?);
    try std.testing.expectEqual(@as(usize, 0), blind.modelsSeen().len);
    try std.testing.expectEqual(@as(usize, 0), inner.modelsSeen().len);
    try std.testing.expectEqualStrings("m2", seeing.modelsSeen()[0]);
}

test "explicit non-vision target without a chain says no for probe and stream" {
    var blind = ModelAwareMock{ .supports_vision = false };
    var inner = ModelAwareMock{ .supports_vision = true };
    const extras = [_]ProviderEntry{.{ .name = "blind", .provider = blind.toProvider() }};
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);
    const prov = reliable.provider();

    try std.testing.expect(!prov.supportsVisionForModel("blind/m1"));

    const parts = [_]root.ContentPart{.{ .image_url = .{ .url = "https://example.com/img.png" } }};
    const msgs = [_]root.ChatMessage{.{ .role = .user, .content = "", .content_parts = &parts }};
    var rec = StreamRecorder{};
    defer rec.deinit();
    try std.testing.expectError(
        error.ProviderDoesNotSupportVision,
        prov.streamChat(std.testing.allocator, .{ .messages = &msgs }, "blind/m1", 0.7, StreamRecorder.onChunk, @ptrCast(&rec)),
    );
}

// ════════════════════════════════════════════════════════════════════════════
// Fallback logging tests
// ════════════════════════════════════════════════════════════════════════════

test "fallback switch line names provider model and error" {
    var buf: [FALLBACK_LINE_BUF_LEN]u8 = undefined;
    try std.testing.expectEqualStrings(
        "model fallback: minimax-anthropic / MiniMax-M3.1-Flash failed (RateLimited), trying the next fallback",
        fallbackSwitchLine(&buf, "minimax-anthropic", "MiniMax-M3.1-Flash", "RateLimited"),
    );
}

test "fallback answered line counts failed targets" {
    var buf: [FALLBACK_LINE_BUF_LEN]u8 = undefined;
    try std.testing.expectEqualStrings(
        "model fallback: answered by openrouter / meta/muse-ember-1.1:free after 1 failed target (requested MiniMax-M3.1-Flash)",
        fallbackAnsweredLine(&buf, "openrouter", "meta/muse-ember-1.1:free", 1, "MiniMax-M3.1-Flash"),
    );
    try std.testing.expectEqualStrings(
        "model fallback: answered by openrouter / meta/muse-ember-1.1:free after 2 failed targets (requested MiniMax-M3.1-Flash)",
        fallbackAnsweredLine(&buf, "openrouter", "meta/muse-ember-1.1:free", 2, "MiniMax-M3.1-Flash"),
    );
}

test "fallback all failed line counts targets and names last error" {
    var buf: [FALLBACK_LINE_BUF_LEN]u8 = undefined;
    try std.testing.expectEqualStrings(
        "model fallback: all 3 targets failed for MiniMax-M3.1-Flash, last error RateLimited",
        fallbackAllFailedLine(&buf, 3, "MiniMax-M3.1-Flash", "RateLimited"),
    );
}

test "fallback all failed line uses the singular for one target" {
    var buf: [FALLBACK_LINE_BUF_LEN]u8 = undefined;
    try std.testing.expectEqualStrings(
        "model fallback: the only target failed for MiniMax-M3.1-Flash, last error RateLimited",
        fallbackAllFailedLine(&buf, 1, "MiniMax-M3.1-Flash", "RateLimited"),
    );
}

test "stream fallback line names provider model and error" {
    var buf: [FALLBACK_LINE_BUF_LEN]u8 = undefined;
    try std.testing.expectEqualStrings(
        "model fallback: stream on openrouter / model-a failed (RateLimited), retrying through the fallback chain",
        streamFallbackLine(&buf, "openrouter", "model-a", "RateLimited"),
    );
}

test "fallback lines degrade without names when the buffer is too small" {
    var tiny: [8]u8 = undefined;
    try std.testing.expectEqualStrings(
        "model fallback: a target failed, trying the next fallback",
        fallbackSwitchLine(&tiny, "p", "m", "RateLimited"),
    );
    try std.testing.expectEqualStrings(
        "model fallback: answered by a fallback target",
        fallbackAnsweredLine(&tiny, "p", "m", 1, "req"),
    );
    try std.testing.expectEqualStrings(
        "model fallback: all targets failed",
        fallbackAllFailedLine(&tiny, 3, "req", "RateLimited"),
    );
    try std.testing.expectEqualStrings(
        "model fallback: stream failed, retrying through the fallback chain",
        streamFallbackLine(&tiny, "p", "m", "RateLimited"),
    );
}

test "fallback trace reports the serving target after one failure" {
    var trace = FallbackTrace{ .requested_model = "MiniMax-M3.1-Flash" };

    // First target starts: nothing to switch away from yet.
    try std.testing.expect(trace.noteAttempt("minimax-anthropic", "MiniMax-M3.1-Flash") == null);
    trace.noteFailure("RateLimited");

    // The switch line fires only once a later target actually starts.
    const switch_line = trace.noteAttempt("openrouter", "meta/muse-ember-1.1:free").?;
    try std.testing.expectEqualStrings(
        "model fallback: minimax-anthropic / MiniMax-M3.1-Flash failed (RateLimited), trying the next fallback",
        switch_line,
    );

    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by openrouter / meta/muse-ember-1.1:free after 1 failed target (requested MiniMax-M3.1-Flash)",
        answered,
    );
    try std.testing.expect(trace.attempts == 2);
}

test "fallback trace stays silent on the happy path" {
    var trace = FallbackTrace{ .requested_model = "model-a" };
    try std.testing.expect(trace.noteAttempt("primary", "model-a") == null);
    try std.testing.expect(trace.noteAnswered() == null);
    try std.testing.expect(trace.attempts == 1);
}

test "fallback trace reports all failures without a switch line for the last target" {
    var trace = FallbackTrace{ .requested_model = "model-a" };

    try std.testing.expect(trace.noteAttempt("p1", "model-a") == null);
    trace.noteFailure("RateLimited");
    try std.testing.expect(trace.noteAttempt("p2", "model-b") != null);
    trace.noteFailure("ApiError");
    const last_switch = trace.noteAttempt("p3", "model-c").?;
    try std.testing.expectEqualStrings(
        "model fallback: p2 / model-b failed (ApiError), trying the next fallback",
        last_switch,
    );
    trace.noteFailure("ContextLengthExceeded");

    // The last failure has no later target: only the all-failed line covers it.
    const all_failed = trace.noteAllFailed("ContextLengthExceeded").?;
    try std.testing.expectEqualStrings(
        "model fallback: all 3 targets failed for model-a, last error ContextLengthExceeded",
        all_failed,
    );
}

test "fallback trace with a prior failure reports the fallback that answered" {
    var trace = FallbackTrace.initial("model-a", true);
    try std.testing.expect(trace.prior_failures == 1);

    // The skipped first target gets no switch line: the failed stream on it
    // already logged its own line before chatChain started.
    try std.testing.expect(trace.noteAttempt("ModelAwareMock", "model-b") == null);
    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by ModelAwareMock / model-b after 1 failed target (requested model-a)",
        answered,
    );
    try std.testing.expect(trace.attempts == 1);
}

test "fallback trace with a prior failure counts it in the all failed total" {
    var trace = FallbackTrace.initial("model-a", true);
    try std.testing.expect(trace.noteAttempt("p1", "model-b") == null);
    trace.noteFailure("RateLimited");
    try std.testing.expect(trace.noteAttempt("p2", "model-c") != null);
    trace.noteFailure("ApiError");
    const all_failed = trace.noteAllFailed("ApiError").?;
    try std.testing.expectEqualStrings(
        "model fallback: all 3 targets failed for model-a, last error ApiError",
        all_failed,
    );
}

test "fallback trace single target failure reports only all failed" {
    var trace = FallbackTrace{ .requested_model = "model-a" };
    try std.testing.expect(trace.noteAttempt("primary", "model-a") == null);
    trace.noteFailure("RateLimited");
    const all_failed = trace.noteAllFailed("RateLimited").?;
    try std.testing.expectEqualStrings(
        "model fallback: the only target failed for model-a, last error RateLimited",
        all_failed,
    );
}

test "fallback trace all failed stays silent when nothing was attempted" {
    var trace = FallbackTrace{ .requested_model = "model-a" };
    try std.testing.expect(trace.noteAllFailed("RateLimited") == null);
}

test "chatChain with skip_first counts the failed stream and names the fallback that answered" {
    const fail_models = [_][]const u8{"model-a"};
    var mock = ModelAwareMock.initWithFailModels(&fail_models, "ok from model-b");
    const fb = [_]ModelFallbackEntry{.{ .model = "model-a", .fallbacks = &.{"model-b"} }};
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50).withModelFallbacks(&fb);

    // The walk streamWithFallback starts after a failed stream on model-a:
    // chatChain skips that target, and the trace it builds must count it.
    // skip_first itself is derived from trace.prior_failures.
    var trace = FallbackTrace.initial("model-a", true);
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const response = try reliable.chatChainWithTrace(std.testing.allocator, .{ .messages = &msgs }, "model-a", &trace);
    defer if (response.content) |c| std.testing.allocator.free(c);
    defer if (response.provider.len > 0) std.testing.allocator.free(response.provider);
    defer if (response.model.len > 0) std.testing.allocator.free(response.model);
    try std.testing.expectEqualStrings("ok from model-b", response.content.?);
    try std.testing.expectEqual(@as(usize, 1), mock.call_count);

    // model-b is the first in-chain target, yet it is a fallback: the line
    // names it and counts the failed stream as the one failed target.
    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by ModelAwareMock / model-b after 1 failed target (requested model-a)",
        answered,
    );
    try std.testing.expect(trace.attempts == 1);
    try std.testing.expect(trace.failures == 0);
}

// Walk tests through chatChainWithTrace: they pin the noteAttempt/noteFailure
// wiring inside the walk itself — `attempts` only advances when the walk calls
// noteAttempt for the target it is about to try, and `failures` (and with it
// the answered/all-failed lines) only when it calls noteFailure for a target
// it gave up on. Deleting any of those calls makes the matching test fail.

test "chatChainWithTrace counts both chain targets when the first model fails" {
    const fail_models = [_][]const u8{"model-a"};
    var mock = ModelAwareMock.initWithFailModels(&fail_models, "ok from model-b");
    const fb = [_]ModelFallbackEntry{.{ .model = "model-a", .fallbacks = &.{"model-b"} }};
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50).withModelFallbacks(&fb);

    var trace = FallbackTrace.initial("model-a", false);
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const response = try reliable.chatChainWithTrace(std.testing.allocator, .{ .messages = &msgs }, "model-a", &trace);
    defer if (response.content) |c| std.testing.allocator.free(c);
    defer if (response.provider.len > 0) std.testing.allocator.free(response.provider);
    defer if (response.model.len > 0) std.testing.allocator.free(response.model);
    try std.testing.expectEqualStrings("ok from model-b", response.content.?);

    // model-a was attempted and given up on, model-b answered.
    try std.testing.expect(trace.attempts == 2);
    try std.testing.expect(trace.failures == 1);
    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by ModelAwareMock / model-b after 1 failed target (requested model-a)",
        answered,
    );
}

test "chatChainWithTrace counts an explicit target failure and the fallback that answers" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "primary" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 1, .supports_tools = false, .name = "fb-extra" };
    const extras = [_]ProviderEntry{
        .{ .name = "fb-extra", .provider = extra.toProvider() },
    };
    const fb = [_]ModelFallbackEntry{.{ .model = "fb-extra/model-x", .fallbacks = &.{"model-y"} }};
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras).withModelFallbacks(&fb);

    // The requested model is a provider/model ref that resolves to an
    // explicit extra target; it fails and the chain's plain model answers.
    var trace = FallbackTrace.initial("fb-extra/model-x", false);
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const response = try reliable.chatChainWithTrace(std.testing.allocator, .{ .messages = &msgs }, "fb-extra/model-x", &trace);
    defer if (response.content) |c| std.testing.allocator.free(c);
    defer if (response.provider.len > 0) std.testing.allocator.free(response.provider);
    defer if (response.model.len > 0) std.testing.allocator.free(response.model);
    try std.testing.expectEqualStrings("mock chat", response.content.?);
    try std.testing.expectEqual(@as(u32, 1), extra.call_count);

    try std.testing.expect(trace.attempts == 2);
    try std.testing.expect(trace.failures == 1);
    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by primary / model-y after 1 failed target (requested fb-extra/model-x)",
        answered,
    );
}

test "chatChainWithTrace counts the primary failure and the extra that answers" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false, .name = "primary" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "extra" };
    const extras = [_]ProviderEntry{
        .{ .name = "extra", .provider = extra.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);

    var trace = FallbackTrace.initial("model-a", false);
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const response = try reliable.chatChainWithTrace(std.testing.allocator, .{ .messages = &msgs }, "model-a", &trace);
    defer if (response.content) |c| std.testing.allocator.free(c);
    defer if (response.provider.len > 0) std.testing.allocator.free(response.provider);
    defer if (response.model.len > 0) std.testing.allocator.free(response.model);
    try std.testing.expectEqualStrings("mock chat", response.content.?);
    try std.testing.expectEqual(@as(u32, 1), inner.call_count);
    try std.testing.expectEqual(@as(u32, 1), extra.call_count);

    try std.testing.expect(trace.attempts == 2);
    try std.testing.expect(trace.failures == 1);
    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by extra / model-a after 1 failed target (requested model-a)",
        answered,
    );
}

test "chatChainWithTrace all failed line counts attempted targets plus prior failures" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false, .name = "primary" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false, .name = "extra" };
    const extras = [_]ProviderEntry{
        .{ .name = "extra", .provider = extra.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);

    // prior_failures = 1 stands for the failed stream on model-a: the walk
    // skips the primary for it and only the extra is attempted, yet the
    // all-failed total must count both targets.
    var trace = FallbackTrace.initial("model-a", true);
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const result = reliable.chatChainWithTrace(std.testing.allocator, .{ .messages = &msgs }, "model-a", &trace);
    try std.testing.expectError(error.AllProvidersFailed, result);
    try std.testing.expectEqual(@as(u32, 0), inner.call_count);
    try std.testing.expectEqual(@as(u32, 1), extra.call_count);

    try std.testing.expect(trace.attempts == 1);
    try std.testing.expect(trace.failures == 1);
    try std.testing.expect(trace.cur_failed);
    const all_failed = trace.noteAllFailed(reliable.lastErrorSlice()).?;
    try std.testing.expectEqualStrings(
        "model fallback: all 2 targets failed for model-a, last error ProviderError",
        all_failed,
    );
}

// Walk tests through chatWithSystemWithTrace: same pinning rationale as the
// chatChainWithTrace tests above — `attempts` only advances when the walk
// calls noteAttempt for the target it is about to try, and `failures` (and
// with it the answered/all-failed lines) only when it calls noteFailure for
// a target it gave up on. Deleting any of those calls makes the matching
// test fail.

test "chatWithSystemWithTrace counts both chain targets when the first model fails" {
    const fail_models = [_][]const u8{"model-a"};
    var mock = ModelAwareMock.initWithFailModels(&fail_models, "ok from model-b");
    const fb = [_]ModelFallbackEntry{.{ .model = "model-a", .fallbacks = &.{"model-b"} }};
    var reliable = ReliableProvider.initWithProvider(mock.toProvider(), 0, 50).withModelFallbacks(&fb);

    var trace = FallbackTrace.initial("model-a", false);
    const result = try reliable.chatWithSystemWithTrace(std.testing.allocator, null, "hello", "model-a", &trace);
    try std.testing.expectEqualStrings("ok from model-b", result);

    // model-a was attempted and given up on, model-b answered.
    try std.testing.expect(trace.attempts == 2);
    try std.testing.expect(trace.failures == 1);
    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by ModelAwareMock / model-b after 1 failed target (requested model-a)",
        answered,
    );
}

test "chatWithSystemWithTrace counts an explicit target failure and the fallback that answers" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "primary" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 1, .supports_tools = false, .name = "fb-extra" };
    const extras = [_]ProviderEntry{
        .{ .name = "fb-extra", .provider = extra.toProvider() },
    };
    const fb = [_]ModelFallbackEntry{.{ .model = "fb-extra/model-x", .fallbacks = &.{"model-y"} }};
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras).withModelFallbacks(&fb);

    // The requested model is a provider/model ref that resolves to an
    // explicit extra target; it fails and the chain's plain model answers.
    var trace = FallbackTrace.initial("fb-extra/model-x", false);
    const result = try reliable.chatWithSystemWithTrace(std.testing.allocator, null, "hello", "fb-extra/model-x", &trace);
    try std.testing.expectEqualStrings("mock response", result);
    try std.testing.expectEqual(@as(u32, 1), extra.call_count);
    try std.testing.expectEqual(@as(u32, 1), inner.call_count);

    try std.testing.expect(trace.attempts == 2);
    try std.testing.expect(trace.failures == 1);
    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by primary / model-y after 1 failed target (requested fb-extra/model-x)",
        answered,
    );
}

test "chatWithSystemWithTrace counts the primary failure and the extra that answers" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false, .name = "primary" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 0, .supports_tools = false, .name = "extra" };
    const extras = [_]ProviderEntry{
        .{ .name = "extra", .provider = extra.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);

    var trace = FallbackTrace.initial("model-a", false);
    const result = try reliable.chatWithSystemWithTrace(std.testing.allocator, null, "hello", "model-a", &trace);
    try std.testing.expectEqualStrings("mock response", result);
    try std.testing.expectEqual(@as(u32, 1), inner.call_count);
    try std.testing.expectEqual(@as(u32, 1), extra.call_count);

    try std.testing.expect(trace.attempts == 2);
    try std.testing.expect(trace.failures == 1);
    const answered = trace.noteAnswered().?;
    try std.testing.expectEqualStrings(
        "model fallback: answered by extra / model-a after 1 failed target (requested model-a)",
        answered,
    );
}

test "chatWithSystemWithTrace all failed line counts both attempted targets" {
    var inner = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false, .name = "primary" };
    var extra = MockInnerProvider{ .call_count = 0, .fail_until = 100, .supports_tools = false, .name = "extra" };
    const extras = [_]ProviderEntry{
        .{ .name = "extra", .provider = extra.toProvider() },
    };
    var reliable = ReliableProvider.initWithProvider(inner.toProvider(), 0, 50).withExtras(&extras);

    var trace = FallbackTrace.initial("model-a", false);
    const result = reliable.chatWithSystemWithTrace(std.testing.allocator, null, "hello", "model-a", &trace);
    try std.testing.expectError(error.AllProvidersFailed, result);
    try std.testing.expectEqual(@as(u32, 1), inner.call_count);
    try std.testing.expectEqual(@as(u32, 1), extra.call_count);

    try std.testing.expect(trace.attempts == 2);
    try std.testing.expect(trace.failures == 2);
    try std.testing.expect(trace.cur_failed);
    const all_failed = trace.noteAllFailed(reliable.lastErrorSlice()).?;
    try std.testing.expectEqualStrings(
        "model fallback: all 2 targets failed for model-a, last error ProviderError",
        all_failed,
    );
}
