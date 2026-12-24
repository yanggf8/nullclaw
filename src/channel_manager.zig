//! Channel Manager — centralizes channel lifecycle (init, start, supervise, stop).
//!
//! Replaces the hardcoded Telegram/Signal-only logic in daemon.zig with a
//! generic system that handles all configured channels.

const std = @import("std");
const builtin = @import("builtin");
const std_compat = @import("compat");
const Allocator = std.mem.Allocator;
const bus_mod = @import("bus.zig");
const Config = @import("config.zig").Config;
const config_types = @import("config_types.zig");
const channel_catalog = @import("channel_catalog.zig");
const channel_adapters = @import("channel_adapters.zig");
const dispatch = @import("channels/dispatch.zig");
const channel_loop = @import("channel_loop.zig");
const health = @import("health.zig");
const daemon = @import("daemon.zig");
const channels_mod = @import("channels/root.zig");
const telegram = channels_mod.telegram;
const mattermost = channels_mod.mattermost;
const discord = channels_mod.discord;
const dingtalk = channels_mod.dingtalk;
const imessage = channels_mod.imessage;
const qq = channels_mod.qq;
const onebot = channels_mod.onebot;
const maixcam = channels_mod.maixcam;
const external = channels_mod.external;
const slack = channels_mod.slack;
const irc = channels_mod.irc;
const web = channels_mod.web;
const Channel = channels_mod.Channel;

const log = std.log.scoped(.channel_manager);

pub const ListenerType = enum {
    /// Telegram, Signal — poll in a loop
    polling,
    /// Discord, Mattermost, Slack, IRC, QQ(websocket), OneBot — internal socket/WebSocket loop
    gateway_loop,
    /// WhatsApp, Line, Lark — HTTP gateway receives
    webhook_only,
    /// Outbound-only channel lifecycle (start/stop/send, no inbound listener thread yet)
    send_only,
    /// Channel exists but no listener yet
    not_implemented,
};

pub const Entry = struct {
    name: []const u8,
    adapter_key: []const u8,
    account_id: []const u8 = "default",
    channel: Channel,
    listener_type: ListenerType,
    supervised: dispatch.SupervisedChannel,
    thread: ?std.Thread = null,
    polling_state: ?PollingState = null,
    /// Polling channels: failed health probes in a row (see evaluatePollingHealth).
    probe_failures: u32 = 0,
    /// Polling channels: set when a respawn failed and the thread is down; the
    /// next respawn may be tried from this time on (epoch ms, see
    /// evaluateRespawn). Null while the thread runs. Stays set after
    /// supervision gave up, so the entry stays down.
    respawn_at_ms: ?i64 = null,
};

pub const PollingState = channel_loop.PollingState;

/// A polling thread that has not finished a poll for this long is stuck.
const STALE_THRESHOLD_SECS: i64 = 600;

/// A poll that got a successful API response this recently proves the channel
/// works, so the supervisor skips its own probe. It must exceed one full
/// Telegram long-poll cycle (30 s server hold, 45 s curl max-time), or an idle
/// but healthy loop would be probed between two polls.
const RECENT_POLL_SUCCESS_SECS: i64 = 60;

/// Failed probes in a row before a polling channel is restarted. One probe runs
/// per supervision pass (10 s), so 3 is about 30 s of sustained failure; a lone
/// failed probe (e.g. a getMe curl timeout) does not restart a working loop.
const PROBE_FAILURES_BEFORE_RESTART: u32 = 3;

pub const PollingVerdict = enum {
    /// The thread is alive and the API is reachable (recent successful poll,
    /// or the probe passed).
    healthy,
    /// The probe failed, but fewer than PROBE_FAILURES_BEFORE_RESTART times in a row.
    degraded,
    /// The thread is stale, or the probe failed PROBE_FAILURES_BEFORE_RESTART
    /// times in a row.
    restart,
};

pub const PollingHealthCheck = struct {
    verdict: PollingVerdict,
    /// Whether the channel's healthCheck() probe was called.
    probed: bool,
    /// The failed-probe streak to keep for the next pass (0 after a restart).
    probe_failures: u32,
    reason: []const u8 = "",
};

/// Decide one supervision pass for a polling channel. `last_successful_poll`
/// is null for loops that do not record one (they always fall back to the
/// probe) and 0 before the first successful poll. `prober.healthCheck()` is
/// called only when the thread is not stale and no successful poll is recent.
pub fn evaluatePollingHealth(
    now: i64,
    last_activity: i64,
    last_successful_poll: ?i64,
    probe_failures: u32,
    prober: anytype,
) PollingHealthCheck {
    if (now - last_activity > STALE_THRESHOLD_SECS) {
        return .{ .verdict = .restart, .probed = false, .probe_failures = 0, .reason = "polling thread stale" };
    }

    if (last_successful_poll) |at| {
        const age = now - at;
        if (at > 0 and age >= 0 and age <= RECENT_POLL_SUCCESS_SECS) {
            return .{ .verdict = .healthy, .probed = false, .probe_failures = 0 };
        }
    }

    if (prober.healthCheck()) {
        return .{ .verdict = .healthy, .probed = true, .probe_failures = 0 };
    }

    const failures = probe_failures + 1;
    if (failures >= PROBE_FAILURES_BEFORE_RESTART) {
        return .{
            .verdict = .restart,
            .probed = true,
            .probe_failures = 0,
            .reason = std.fmt.comptimePrint("health check failed {d} times in a row", .{PROBE_FAILURES_BEFORE_RESTART}),
        };
    }
    return .{ .verdict = .degraded, .probed = true, .probe_failures = failures, .reason = "health check failed" };
}

/// Health reason while a polling thread is down after a failed spawn.
const POLLING_DOWN_REASON = "polling thread down: spawn failed";
const GAVE_UP_REASON = "gave up after max restarts";
const GATEWAY_FAILING_REASON = "gateway health check failed";

pub const RespawnDecision = enum {
    /// The backoff has passed: try to respawn the thread now.
    retry_now,
    /// The backoff has not passed yet: leave the thread down this pass.
    wait,
    /// Supervision gave up after max_restarts: never respawn again.
    gave_up,
};

/// Decide one supervision pass for a polling channel whose thread is down
/// after a failed respawn (`respawn_at_ms` from recordRespawnFailure).
pub fn evaluateRespawn(now_ms: i64, respawn_at_ms: i64, supervised: *const dispatch.SupervisedChannel) RespawnDecision {
    if (supervised.state == .gave_up) return .gave_up;
    if (now_ms < respawn_at_ms) return .wait;
    return .retry_now;
}

/// Count a failed respawn against max_restarts and grow the backoff. Returns
/// when the next respawn may be tried, or null once supervision gave up.
pub fn recordRespawnFailure(supervised: *dispatch.SupervisedChannel, now_ms: i64) ?i64 {
    supervised.recordFailure();
    if (supervised.state == .gave_up) return null;
    return now_ms +| std.math.lossyCast(i64, supervised.currentBackoffMs());
}

/// Record a failed spawn of a polling thread, at startup or on a respawn:
/// the entry is down, its next spawn is scheduled with the supervisor's
/// backoff from `now_ms`, the moment the spawn failed (or supervision gives
/// up), and its health says so.
fn markPollingSpawnFailed(entry: *Entry, now_ms: i64, err: anyerror) void {
    if (recordRespawnFailure(&entry.supervised, now_ms)) |at| {
        entry.respawn_at_ms = at;
        log.warn("Failed to spawn {s} thread: {}; retrying in {d} ms (restart {d}/{d})", .{
            entry.name,
            err,
            at - now_ms,
            entry.supervised.restart_count,
            entry.supervised.max_restarts,
        });
        health.markComponentError(entry.name, POLLING_DOWN_REASON);
    } else {
        entry.respawn_at_ms = now_ms;
        // Test runs drive this path on purpose; a logged error fails them.
        if (!builtin.is_test) log.err("Failed to spawn {s} thread: {}; gave up after {d} restarts", .{
            entry.name,
            err,
            entry.supervised.restart_count,
        });
        health.markComponentError(entry.name, GAVE_UP_REASON);
    }
}

/// Start a polling entry's thread at startup. A failed spawn leaves the entry
/// down for supervision to retry, like a failed respawn. Returns whether the
/// thread started.
fn startPollingEntry(entry: *Entry, spawner: anytype) bool {
    spawner.spawn(entry) catch |err| {
        markPollingSpawnFailed(entry, spawner.nowMs(), err);
        return false;
    };
    entry.supervised.recordSuccess();
    return true;
}

/// Try to respawn a polling channel's thread. On failure the entry stays down
/// with the next attempt scheduled (or supervision gives up); on success it
/// returns to normal supervision. The backoff counts from when the spawn
/// failed (`spawner.nowMs()`), not from when the pass began: earlier entries
/// and the old thread's join may have taken long.
fn respawnPollingThread(entry: *Entry, spawner: anytype) void {
    spawner.spawn(entry) catch |err| {
        markPollingSpawnFailed(entry, spawner.nowMs(), err);
        return;
    };
    entry.respawn_at_ms = null;
    entry.probe_failures = 0;
    entry.supervised.recordSuccess();
    health.markComponentOk(entry.name);
}

/// Why the "channels" component is down after a supervision pass, or null
/// when it is up: a polling entry that gave up or is down after a failed
/// respawn, or a gateway-loop entry that gave up or is failing its health
/// check. The worst state wins.
pub fn channelsDownReason(entries: []const Entry) ?[]const u8 {
    var polling_down = false;
    var gateway_failing = false;
    for (entries) |entry| {
        switch (entry.listener_type) {
            .polling => {
                if (entry.supervised.state == .gave_up) return GAVE_UP_REASON;
                if (entry.respawn_at_ms != null) polling_down = true;
            },
            .gateway_loop => {
                if (entry.supervised.state == .gave_up) return GAVE_UP_REASON;
                if (entry.supervised.state == .restarting) gateway_failing = true;
            },
            .webhook_only, .send_only, .not_implemented => {},
        }
    }
    if (polling_down) return POLLING_DOWN_REASON;
    if (gateway_failing) return GATEWAY_FAILING_REASON;
    return null;
}

/// Set the "channels" status (daemon state and health) from all entries at
/// the end of a supervision pass, so one entry's healthy pass cannot hide
/// another entry's outage. The daemon state's error is set only when it
/// changes, so a lasting outage does not bump its restart count every pass.
fn updateChannelsStatus(state: *daemon.DaemonState, entries: []const Entry) void {
    if (channelsDownReason(entries)) |reason| {
        if (!channelsMarkedDown(state, reason)) state.markError("channels", reason);
        health.markComponentError("channels", reason);
    } else {
        state.markRunning("channels");
        health.markComponentOk("channels");
    }
}

fn channelsMarkedDown(state: *const daemon.DaemonState, reason: []const u8) bool {
    for (state.components[0..state.component_count]) |comp_opt| {
        const comp = comp_opt orelse continue;
        if (!std.mem.eql(u8, comp.name, "channels")) continue;
        const last_error = comp.last_error orelse return false;
        return !comp.running and std.mem.eql(u8, last_error, reason);
    }
    return false;
}

/// One supervision pass for a polling channel whose thread is down after a
/// failed respawn: retry once the backoff has passed, else keep its health
/// marked as down. Never sleeps. "channels" is set by updateChannelsStatus.
fn superviseDownPollingEntry(entry: *Entry, now_ms: i64, spawner: anytype) void {
    const respawn_at_ms = entry.respawn_at_ms orelse return;
    switch (evaluateRespawn(now_ms, respawn_at_ms, &entry.supervised)) {
        .gave_up => health.markComponentError(entry.name, GAVE_UP_REASON),
        .wait => health.markComponentError(entry.name, POLLING_DOWN_REASON),
        .retry_now => {
            log.info("Respawning {s} thread (restart {d}/{d})", .{ entry.name, entry.supervised.restart_count, entry.supervised.max_restarts });
            respawnPollingThread(entry, spawner);
        },
    }
}

pub const ChannelManager = struct {
    allocator: Allocator,
    config: *const Config,
    registry: *dispatch.ChannelRegistry,
    runtime: ?*channel_loop.ChannelRuntime = null,
    event_bus: ?*bus_mod.Bus = null,
    entries: std.ArrayListUnmanaged(Entry) = .empty,

    pub fn init(allocator: Allocator, config: *const Config, registry: *dispatch.ChannelRegistry) !*ChannelManager {
        const self = try allocator.create(ChannelManager);
        self.* = .{
            .allocator = allocator,
            .config = config,
            .registry = registry,
        };
        return self;
    }

    pub fn deinit(self: *ChannelManager) void {
        // Stop all threads
        self.stopAll();

        self.entries.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn setRuntime(self: *ChannelManager, rt: *channel_loop.ChannelRuntime) void {
        self.runtime = rt;
    }

    pub fn setEventBus(self: *ChannelManager, eb: *bus_mod.Bus) void {
        self.event_bus = eb;
    }

    fn pollingLastActivity(state: PollingState) i64 {
        return switch (state) {
            .telegram => |ls| ls.last_activity.load(.acquire),
            .signal => |ls| ls.last_activity.load(.acquire),
            .weixin => |ls| ls.last_activity.load(.acquire),
            .matrix => |ls| ls.last_activity.load(.acquire),
            .max => |ls| ls.last_activity.load(.acquire),
        };
    }

    /// Null for loops without a clear "the API answered" point (Signal's SSE
    /// read and Matrix/Max return empty on error replies): those keep probing.
    fn pollingLastSuccessfulPoll(state: PollingState) ?i64 {
        return switch (state) {
            .telegram => |ls| ls.last_successful_poll.load(.acquire),
            .weixin => |ls| ls.last_successful_poll.load(.acquire),
            .signal, .matrix, .max => null,
        };
    }

    fn requestPollingStop(state: PollingState) void {
        switch (state) {
            .telegram => |ls| ls.stop_requested.store(true, .release),
            .signal => |ls| ls.stop_requested.store(true, .release),
            .weixin => |ls| ls.stop_requested.store(true, .release),
            .matrix => |ls| ls.stop_requested.store(true, .release),
            .max => |ls| ls.stop_requested.store(true, .release),
        }
    }

    fn destroyPollingState(self: *ChannelManager, state: PollingState) void {
        switch (state) {
            .telegram => |ls| self.allocator.destroy(ls),
            .signal => |ls| self.allocator.destroy(ls),
            .weixin => |ls| self.allocator.destroy(ls),
            .matrix => |ls| self.allocator.destroy(ls),
            .max => |ls| self.allocator.destroy(ls),
        }
    }

    fn spawnPollingThread(self: *ChannelManager, entry: *Entry, rt: *channel_loop.ChannelRuntime) !void {
        const polling_desc = channel_adapters.findPollingDescriptor(entry.adapter_key) orelse
            return error.UnsupportedChannel;
        const spawned = try polling_desc.spawn(self.allocator, self.config, rt, entry.channel);
        entry.polling_state = spawned.state;
        entry.thread = spawned.thread;
    }

    /// Spawns polling threads for startPollingEntry / respawnPollingThread,
    /// and reads the clock when a spawn fails.
    const PollingSpawner = struct {
        manager: *ChannelManager,

        fn spawn(self: PollingSpawner, entry: *Entry) !void {
            const rt = self.manager.runtime orelse return error.NoRuntime;
            try self.manager.spawnPollingThread(entry, rt);
        }

        fn nowMs(_: PollingSpawner) i64 {
            return std_compat.time.milliTimestamp();
        }
    };

    /// Whether a polling entry claims its polling source: its thread runs,
    /// or it is down after a failed spawn and will retry. A down entry keeps
    /// its claim, so a second entry for the same source is never started
    /// beside it (two Telegram pollers on one token get 409 Conflict).
    fn claimsPollingSource(entry: Entry) bool {
        return entry.polling_state != null or entry.supervised.state == .running or entry.respawn_at_ms != null;
    }

    /// startAll: whether an earlier entry already claims the polling source
    /// of entries[current_index].
    fn isPollingSourceDuplicate(
        allocator: Allocator,
        entries: []const Entry,
        current_index: usize,
        polling_desc: *const channel_adapters.PollingDescriptor,
    ) bool {
        return pollingSourceClaimedByOther(allocator, entries, current_index, entries[0..current_index], polling_desc);
    }

    /// Whether any entry in `others` other than entries[current_index]
    /// claims the polling source of entries[current_index].
    fn pollingSourceClaimedByOther(
        allocator: Allocator,
        entries: []const Entry,
        current_index: usize,
        others: []const Entry,
        polling_desc: *const channel_adapters.PollingDescriptor,
    ) bool {
        const source_key_fn = polling_desc.source_key orelse return false;
        const current = entries[current_index];
        if (!std.mem.eql(u8, current.adapter_key, polling_desc.channel_name)) return false;
        if (current.listener_type != .polling) return false;

        const current_source = source_key_fn(allocator, current.channel) orelse return false;
        defer allocator.free(current_source);

        for (others, 0..) |other, i| {
            if (i == current_index) continue;
            if (!std.mem.eql(u8, other.adapter_key, polling_desc.channel_name)) continue;
            if (other.listener_type != .polling) continue;
            if (!claimsPollingSource(other)) continue;

            const other_source = source_key_fn(allocator, other.channel) orelse continue;
            const duplicate = std.mem.eql(u8, other_source, current_source);
            allocator.free(other_source);
            if (duplicate) return true;
        }
        return false;
    }

    /// A down polling entry about to retry stands down when another entry
    /// already claims its source: it returns to the state of a duplicate
    /// skipped at startup (idle, no retry, not counted as down), because the
    /// source is being polled and a second poller would fight the first.
    /// Returns whether it stood down.
    fn yieldClaimedPollingSource(self: *ChannelManager, index: usize) bool {
        const entry = &self.entries.items[index];
        const polling_desc = channel_adapters.findPollingDescriptor(entry.adapter_key) orelse return false;
        if (!pollingSourceClaimedByOther(self.allocator, self.entries.items, index, self.entries.items, polling_desc)) return false;
        log.warn("{s} account_id={s}: another entry polls the same source; not respawning this one", .{ entry.name, entry.account_id });
        entry.respawn_at_ms = null;
        entry.supervised = dispatch.spawnSupervisedChannel(entry.channel, entry.supervised.max_restarts);
        return true;
    }

    fn stopPollingThread(self: *ChannelManager, entry: *Entry) void {
        if (entry.polling_state) |state| {
            requestPollingStop(state);
        }

        if (entry.thread) |t| {
            t.join();
            entry.thread = null;
        }

        if (entry.polling_state) |state| {
            self.destroyPollingState(state);
            entry.polling_state = null;
        }
    }

    fn listenerTypeFromMode(mode: channel_catalog.ListenerMode) ListenerType {
        return switch (mode) {
            .polling => .polling,
            .gateway_loop => .gateway_loop,
            .webhook_only => .webhook_only,
            .send_only => .send_only,
            .none => .not_implemented,
        };
    }

    fn listenerTypeForField(comptime field_name: []const u8) ListenerType {
        const meta = channel_catalog.findByKey(field_name) orelse
            @compileError("missing channel_catalog metadata for channel field: " ++ field_name);
        return listenerTypeFromMode(meta.listener_mode);
    }

    fn accountIdFromConfig(cfg: anytype) []const u8 {
        if (comptime @hasField(@TypeOf(cfg), "account_id")) {
            return cfg.account_id;
        }
        return "default";
    }

    fn maybeAttachBus(self: *ChannelManager, channel_ptr: anytype) void {
        const ChannelType = @TypeOf(channel_ptr.*);
        if (self.event_bus) |eb| {
            if (comptime @hasDecl(ChannelType, "setBus")) {
                channel_ptr.setBus(eb);
            }
        }
    }

    fn appendChannelFromConfig(self: *ChannelManager, comptime field_name: []const u8, cfg: anytype) !void {
        const channel_module = @field(channels_mod, field_name);
        const ChannelType = channelTypeForModule(channel_module, field_name);

        const ch_ptr = try self.allocator.create(ChannelType);
        ch_ptr.* = ChannelType.initFromConfig(self.allocator, cfg);
        if (comptime std.mem.eql(u8, field_name, "telegram")) {
            ch_ptr.text_debounce_secs = telegram.TelegramChannel.textDebounceSecsFromMs(
                self.config.messages.inbound.debounce_ms,
            );
        }
        self.maybeAttachBus(ch_ptr);

        const ch = ch_ptr.channel();
        const account_id = accountIdFromConfig(cfg);
        try self.registry.registerWithAccount(ch, account_id);

        var listener_type = comptime listenerTypeForField(field_name);
        if (comptime std.mem.eql(u8, field_name, "qq") or std.mem.eql(u8, field_name, "lark")) {
            listener_type = if (cfg.receive_mode == .webhook) .webhook_only else .gateway_loop;
        }
        if (comptime std.mem.eql(u8, field_name, "max")) {
            listener_type = if (cfg.mode == .webhook) .webhook_only else .polling;
        }
        try self.entries.append(self.allocator, .{
            .name = ch.name(),
            .adapter_key = field_name,
            .account_id = account_id,
            .channel = ch,
            .listener_type = listener_type,
            .supervised = dispatch.spawnSupervisedChannel(ch, 5),
        });
    }

    fn channelTypeForModule(comptime module: type, comptime field_name: []const u8) type {
        inline for (std.meta.declarations(module)) |decl| {
            const candidate = @field(module, decl.name);
            if (comptime @TypeOf(candidate) == type) {
                const T = candidate;
                if (comptime @hasDecl(T, "initFromConfig") and @hasDecl(T, "channel")) {
                    return T;
                }
            }
        }
        @compileError("channel module has no type with initFromConfig+channel methods: " ++ field_name);
    }

    /// Scan config, create channel instances, register in registry.
    pub fn collectConfiguredChannels(self: *ChannelManager) !void {
        inline for (std.meta.fields(config_types.ChannelsConfig)) |field| {
            if (comptime std.mem.eql(u8, field.name, "cli") or std.mem.eql(u8, field.name, "webhook")) {
                continue;
            }
            if (comptime !channel_catalog.isBuildEnabledByKey(field.name)) {
                continue;
            }
            if (comptime !@hasDecl(channels_mod, field.name)) {
                @compileError("channels/root.zig is missing module export for channel: " ++ field.name);
            }

            switch (@typeInfo(field.type)) {
                .pointer => |ptr| {
                    if (ptr.size != .slice) continue;
                    const items = @field(self.config.channels, field.name);
                    for (items) |cfg| {
                        try self.appendChannelFromConfig(field.name, cfg);
                    }
                },
                .optional => |opt| {
                    if (@field(self.config.channels, field.name)) |cfg| {
                        const inner = comptime blk: {
                            const info = @typeInfo(opt.child);
                            break :blk info == .pointer and info.pointer.size == .one;
                        };
                        if (inner) {
                            try self.appendChannelFromConfig(field.name, cfg.*);
                        } else {
                            try self.appendChannelFromConfig(field.name, cfg);
                        }
                    }
                },
                else => {},
            }
        }
    }

    /// Spawn listener threads for polling/gateway channels.
    pub fn startAll(self: *ChannelManager) !usize {
        var started: usize = 0;
        const runtime_available = self.runtime != null;

        for (self.entries.items, 0..) |*entry, index| {
            switch (entry.listener_type) {
                .polling => {
                    if (!runtime_available) {
                        log.warn("Cannot start {s}: no runtime available", .{entry.name});
                        continue;
                    }

                    if (channel_adapters.findPollingDescriptor(entry.adapter_key)) |polling_desc| {
                        if (isPollingSourceDuplicate(self.allocator, self.entries.items, index, polling_desc)) {
                            log.warn("Skipping duplicate {s} polling source for account_id={s}", .{ entry.name, entry.account_id });
                            continue;
                        }
                    }

                    // A failed spawn leaves the entry down; supervision retries it.
                    if (!startPollingEntry(entry, PollingSpawner{ .manager = self })) continue;
                    started += 1;
                    log.info("{s} polling thread started", .{entry.name});
                },
                .gateway_loop => {
                    if (!runtime_available) {
                        log.warn("Cannot start {s} gateway: no runtime available", .{entry.name});
                        continue;
                    }
                    // Gateway-loop channels (Discord, Mattermost, Slack, IRC, QQ, OneBot)
                    // manage their own connection/read loops.
                    entry.channel.start() catch |err| {
                        // Counted as a failure: supervision retries it (its
                        // health check fails) and "channels" shows it.
                        log.warn("Failed to start {s} gateway: {}", .{ entry.name, err });
                        entry.supervised.recordFailure();
                        health.markComponentError(entry.name, "gateway start failed");
                        continue;
                    };
                    started += 1;
                    log.info("{s} gateway started", .{entry.name});
                },
                .webhook_only => {
                    if (!runtime_available) {
                        log.warn("Cannot register {s} webhook: no runtime available", .{entry.name});
                        continue;
                    }
                    // Webhook channels don't need a thread — they receive via the HTTP gateway
                    entry.channel.start() catch |err| {
                        log.warn("Failed to start {s}: {}", .{ entry.name, err });
                        continue;
                    };
                    started += 1;
                    log.info("{s} registered (webhook-only)", .{entry.name});
                },
                .send_only => {
                    entry.channel.start() catch |err| {
                        log.warn("Failed to start {s}: {}", .{ entry.name, err });
                        continue;
                    };
                    started += 1;
                    log.info("{s} started (send-only)", .{entry.name});
                },
                .not_implemented => {
                    log.info("{s} configured but not implemented — skipping", .{entry.name});
                },
            }
        }

        return started;
    }

    /// Signal all threads to stop and join them.
    pub fn stopAll(self: *ChannelManager) void {
        for (self.entries.items) |*entry| {
            switch (entry.listener_type) {
                .polling => self.stopPollingThread(entry),
                .gateway_loop, .webhook_only, .send_only => entry.channel.stop(),
                .not_implemented => {},
            }
        }
    }

    /// Whether an entry failed to start and waits for supervision to retry
    /// it (a polling spawn or gateway start that failed). Entries skipped on
    /// purpose (duplicate polling source, no runtime, not implemented) do not
    /// count: their supervised state stays idle and respawn_at_ms null.
    pub fn hasFailedStarts(self: *const ChannelManager) bool {
        for (self.entries.items) |entry| {
            switch (entry.listener_type) {
                .polling => if (entry.respawn_at_ms != null) return true,
                .gateway_loop => if (entry.supervised.state == .restarting or entry.supervised.state == .gave_up) return true,
                .webhook_only, .send_only, .not_implemented => {},
            }
        }
        return false;
    }

    /// Whether the daemon must run supervisionLoop after startAll returned
    /// `started`: something runs, or something failed to start and must be
    /// retried (even when nothing started).
    pub fn shouldSupervise(self: *const ChannelManager, started: usize) bool {
        return started > 0 or self.hasFailedStarts();
    }

    /// Waits out restart backoffs in supervisePass.
    const BackoffSleeper = struct {
        fn sleepMs(_: BackoffSleeper, ms: u64) void {
            std_compat.thread.sleep(ms * std.time.ns_per_ms);
        }
    };

    /// Monitoring loop: check health, restart failed channels with backoff.
    /// Blocks until shutdown. Sets "channels" from the entries right away, then
    /// after every pass.
    pub fn supervisionLoop(self: *ChannelManager, state: *daemon.DaemonState) void {
        const WATCH_INTERVAL_SECS: u64 = 10;

        updateChannelsStatus(state, self.entries.items);
        while (!daemon.isShutdownRequested()) {
            std_compat.thread.sleep(WATCH_INTERVAL_SECS * std.time.ns_per_s);
            if (daemon.isShutdownRequested()) break;
            self.supervisePass(state, PollingSpawner{ .manager = self }, BackoffSleeper{});
        }
    }

    /// One supervision pass over every entry. Entries only mark their own
    /// health component; "channels" (daemon state and health) is written only
    /// by updateChannelsStatus at the end, from all entries. `spawner`
    /// (re)spawns polling threads and reads the clock (`nowMs`);
    /// `sleeper.sleepMs` waits out restart backoffs.
    fn supervisePass(self: *ChannelManager, state: *daemon.DaemonState, spawner: anytype, sleeper: anytype) void {
        for (self.entries.items, 0..) |*entry, index| {
            switch (entry.listener_type) {
                .gateway_loop => superviseGatewayEntry(entry, sleeper),
                .polling => self.supervisePollingEntry(index, spawner, sleeper),
                .webhook_only, .send_only, .not_implemented => {},
            }
        }
        updateChannelsStatus(state, self.entries.items);
    }

    /// Gateway-loop channels: health check, restart on failure.
    fn superviseGatewayEntry(entry: *Entry, sleeper: anytype) void {
        if (entry.channel.healthCheck()) {
            health.markComponentOk(entry.name);
            if (entry.supervised.state != .running) entry.supervised.recordSuccess();
            return;
        }

        log.warn("{s} gateway health check failed", .{entry.name});
        health.markComponentError(entry.name, GATEWAY_FAILING_REASON);
        entry.supervised.recordFailure();

        if (entry.supervised.shouldRestart()) {
            log.info("Restarting {s} gateway (attempt {d})", .{ entry.name, entry.supervised.restart_count });
            entry.channel.stop();
            sleeper.sleepMs(entry.supervised.currentBackoffMs());
            entry.channel.start() catch |err| {
                log.err("Failed to restart {s} gateway: {}", .{ entry.name, err });
                return;
            };
            entry.supervised.recordSuccess();
            health.markComponentOk(entry.name);
        } else if (entry.supervised.state == .gave_up) {
            health.markComponentError(entry.name, GAVE_UP_REASON);
        }
    }

    fn supervisePollingEntry(self: *ChannelManager, index: usize, spawner: anytype, sleeper: anytype) void {
        const entry = &self.entries.items[index];
        // Read the clock per entry, not once per pass: earlier entries'
        // probes, joins and backoffs take time, and a successful poll newer
        // than a pass-start time would look like a negative age and be probed.
        const now_ms = spawner.nowMs();
        if (entry.respawn_at_ms) |respawn_at_ms| {
            // Re-check the source claim before a retry spawns a second poller.
            if (evaluateRespawn(now_ms, respawn_at_ms, &entry.supervised) == .retry_now and
                self.yieldClaimedPollingSource(index)) return;
            superviseDownPollingEntry(entry, now_ms, spawner);
            return;
        }

        const polling_state = entry.polling_state orelse return;
        const prev_probe_failures = entry.probe_failures;
        const check = evaluatePollingHealth(
            @divFloor(now_ms, std.time.ms_per_s),
            pollingLastActivity(polling_state),
            pollingLastSuccessfulPoll(polling_state),
            prev_probe_failures,
            entry.channel,
        );
        entry.probe_failures = check.probe_failures;

        switch (check.verdict) {
            .healthy => {
                if (prev_probe_failures > 0) {
                    log.info("{s} healthy again after {d} failed health check(s)", .{ entry.name, prev_probe_failures });
                }
                health.markComponentOk(entry.name);
                if (entry.supervised.state != .running) entry.supervised.recordSuccess();
            },
            .degraded => {
                // Below the restart threshold: the poll loop may still be
                // working, so leave the health status alone and warn once
                // per streak.
                if (check.probe_failures == 1) {
                    log.warn("{s} health check failed; restarting if it fails {d} times in a row", .{ entry.name, PROBE_FAILURES_BEFORE_RESTART });
                } else {
                    log.debug("{s} health check failed ({d}/{d})", .{ entry.name, check.probe_failures, PROBE_FAILURES_BEFORE_RESTART });
                }
            },
            .restart => {
                const reason = check.reason;
                log.warn("{s} issue: {s}", .{ entry.name, reason });
                health.markComponentError(entry.name, reason);

                entry.supervised.recordFailure();

                if (entry.supervised.shouldRestart()) {
                    log.info("Restarting {s} (attempt {d})", .{ entry.name, entry.supervised.restart_count });
                    self.stopPollingThread(entry);
                    sleeper.sleepMs(entry.supervised.currentBackoffMs());
                    // A failure leaves the entry down and later passes retry
                    // it (superviseDownPollingEntry).
                    respawnPollingThread(entry, spawner);
                } else if (entry.supervised.state == .gave_up) {
                    health.markComponentError(entry.name, GAVE_UP_REASON);
                }
            },
        }
    }

    /// Get all configured channel entries.
    pub fn channelEntries(self: *const ChannelManager) []const Entry {
        return self.entries.items;
    }

    /// Return the number of configured channels.
    pub fn count(self: *const ChannelManager) usize {
        return self.entries.items.len;
    }
};

// ════════════════════════════════════════════════════════════════════════════
// Tests
// ════════════════════════════════════════════════════════════════════════════

test "PollingState has telegram signal weixin matrix and max variants" {
    try std.testing.expect(@intFromEnum(@as(std.meta.Tag(PollingState), .telegram)) !=
        @intFromEnum(@as(std.meta.Tag(PollingState), .signal)));
    try std.testing.expect(@intFromEnum(@as(std.meta.Tag(PollingState), .signal)) !=
        @intFromEnum(@as(std.meta.Tag(PollingState), .weixin)));
    try std.testing.expect(@intFromEnum(@as(std.meta.Tag(PollingState), .weixin)) !=
        @intFromEnum(@as(std.meta.Tag(PollingState), .matrix)));
    try std.testing.expect(@intFromEnum(@as(std.meta.Tag(PollingState), .matrix)) !=
        @intFromEnum(@as(std.meta.Tag(PollingState), .max)));
}

test "ListenerType enum values distinct" {
    try std.testing.expect(@intFromEnum(ListenerType.polling) != @intFromEnum(ListenerType.gateway_loop));
    try std.testing.expect(@intFromEnum(ListenerType.gateway_loop) != @intFromEnum(ListenerType.webhook_only));
    try std.testing.expect(@intFromEnum(ListenerType.webhook_only) != @intFromEnum(ListenerType.not_implemented));
}

/// Stand-in for Channel.healthCheck(): fixed answer, counts calls.
const FakeProbe = struct {
    ok: bool,
    calls: u32 = 0,

    fn healthCheck(self: *FakeProbe) bool {
        self.calls += 1;
        return self.ok;
    }
};

// A realistic epoch; the thread polled 5 s ago unless a test says otherwise.
const test_now: i64 = 1_766_000_000;
const test_alive: i64 = test_now - 5;

test "evaluatePollingHealth single failed probe degrades without restart" {
    var probe = FakeProbe{ .ok = false };
    const check = evaluatePollingHealth(test_now, test_alive, null, 0, &probe);
    try std.testing.expectEqual(PollingVerdict.degraded, check.verdict);
    try std.testing.expect(check.probed);
    try std.testing.expectEqual(@as(u32, 1), check.probe_failures);
    try std.testing.expectEqual(@as(u32, 1), probe.calls);
}

test "evaluatePollingHealth restarts after consecutive failed probes" {
    var probe = FakeProbe{ .ok = false };
    var failures: u32 = 0;
    var pass: u32 = 1;
    while (pass < PROBE_FAILURES_BEFORE_RESTART) : (pass += 1) {
        const check = evaluatePollingHealth(test_now, test_alive, null, failures, &probe);
        try std.testing.expectEqual(PollingVerdict.degraded, check.verdict);
        try std.testing.expectEqual(pass, check.probe_failures);
        failures = check.probe_failures;
    }
    const check = evaluatePollingHealth(test_now, test_alive, null, failures, &probe);
    try std.testing.expectEqual(PollingVerdict.restart, check.verdict);
    try std.testing.expectEqual(@as(u32, 0), check.probe_failures);
    try std.testing.expect(std.mem.indexOf(u8, check.reason, "health check failed") != null);
    try std.testing.expectEqual(PROBE_FAILURES_BEFORE_RESTART, probe.calls);
}

test "evaluatePollingHealth successful probe resets the failure streak" {
    var probe = FakeProbe{ .ok = true };
    const check = evaluatePollingHealth(test_now, test_alive, null, PROBE_FAILURES_BEFORE_RESTART - 1, &probe);
    try std.testing.expectEqual(PollingVerdict.healthy, check.verdict);
    try std.testing.expect(check.probed);
    try std.testing.expectEqual(@as(u32, 0), check.probe_failures);

    // The next failure starts a new streak instead of reaching the threshold.
    probe.ok = false;
    const after = evaluatePollingHealth(test_now, test_alive, null, check.probe_failures, &probe);
    try std.testing.expectEqual(PollingVerdict.degraded, after.verdict);
    try std.testing.expectEqual(@as(u32, 1), after.probe_failures);
}

test "evaluatePollingHealth recent successful poll skips the probe" {
    var probe = FakeProbe{ .ok = false };
    const check = evaluatePollingHealth(
        test_now,
        test_alive,
        test_now - RECENT_POLL_SUCCESS_SECS,
        PROBE_FAILURES_BEFORE_RESTART - 1,
        &probe,
    );
    try std.testing.expectEqual(PollingVerdict.healthy, check.verdict);
    try std.testing.expect(!check.probed);
    try std.testing.expectEqual(@as(u32, 0), probe.calls);
    // A successful poll also resets the streak.
    try std.testing.expectEqual(@as(u32, 0), check.probe_failures);
}

test "evaluatePollingHealth probes when the last successful poll is old or missing" {
    const last_successful_polls = [_]?i64{
        test_now - RECENT_POLL_SUCCESS_SECS - 1, // too old
        0, // no successful poll yet
        null, // loop does not record one
        test_now + 30, // clock went backwards: not trusted
    };
    for (last_successful_polls) |lsp| {
        var probe = FakeProbe{ .ok = true };
        const check = evaluatePollingHealth(test_now, test_alive, lsp, 0, &probe);
        try std.testing.expectEqual(PollingVerdict.healthy, check.verdict);
        try std.testing.expect(check.probed);
        try std.testing.expectEqual(@as(u32, 1), probe.calls);
    }
}

test "evaluatePollingHealth stale thread restarts regardless of probe and polls" {
    var probe = FakeProbe{ .ok = true };
    const check = evaluatePollingHealth(
        test_now,
        test_now - STALE_THRESHOLD_SECS - 1,
        test_now - 1,
        0,
        &probe,
    );
    try std.testing.expectEqual(PollingVerdict.restart, check.verdict);
    try std.testing.expectEqualStrings("polling thread stale", check.reason);
    try std.testing.expect(!check.probed);
    try std.testing.expectEqual(@as(u32, 0), probe.calls);
}

/// Stand-in for ChannelManager.PollingSpawner: fails while `fail` is set,
/// counts calls.
const FakeSpawner = struct {
    fail: bool,
    calls: u32 = 0,
    /// When set, each call records whether this daemon state's "channels"
    /// component (index 0) read running at that moment of the pass.
    watch: ?*const daemon.DaemonState = null,
    saw_channels_running: ?bool = null,
    /// What nowMs() reads.
    clock_ms: i64 = test_now_ms,
    /// How long each spawn call takes on that clock (a slow spawn).
    spawn_takes_ms: i64 = 0,

    fn spawn(self: *FakeSpawner, entry: *Entry) !void {
        _ = entry;
        self.calls += 1;
        self.clock_ms += self.spawn_takes_ms;
        if (self.watch) |ds| self.saw_channels_running = ds.components[0].?.running;
        if (self.fail) return error.SpawnFailed;
    }

    fn nowMs(self: *FakeSpawner) i64 {
        return self.clock_ms;
    }
};

/// Stand-in for ChannelManager.BackoffSleeper: adds up instead of sleeping.
const FakeSleeper = struct {
    slept_ms: u64 = 0,
    /// When set, sleeping moves this spawner's clock forward.
    clock: ?*FakeSpawner = null,

    fn sleepMs(self: *FakeSleeper, ms: u64) void {
        self.slept_ms += ms;
        if (self.clock) |spawner| spawner.clock_ms += @intCast(ms);
    }
};

/// A gateway-loop channel with a settable health check that counts starts.
const FakeGatewayChannel = struct {
    healthy: bool = false,
    starts: u32 = 0,
    checks: u32 = 0,

    const vtable = Channel.VTable{
        .start = start,
        .stop = stop,
        .send = send,
        .name = name,
        .healthCheck = healthCheck,
    };

    fn channel(self: *FakeGatewayChannel) Channel {
        return .{ .ptr = @ptrCast(self), .vtable = &vtable };
    }
    fn start(ptr: *anyopaque) anyerror!void {
        const self: *FakeGatewayChannel = @ptrCast(@alignCast(ptr));
        self.starts += 1;
    }
    fn stop(_: *anyopaque) void {}
    fn send(_: *anyopaque, _: []const u8, _: []const u8, _: []const []const u8) anyerror!void {}
    fn name(_: *anyopaque) []const u8 {
        return "fake-gateway";
    }
    fn healthCheck(ptr: *anyopaque) bool {
        const self: *FakeGatewayChannel = @ptrCast(@alignCast(ptr));
        self.checks += 1;
        return self.healthy;
    }
};

fn testGatewayEntry(gw: *FakeGatewayChannel, entry_name: []const u8) Entry {
    return .{
        .name = entry_name,
        .adapter_key = "discord",
        .channel = gw.channel(),
        .listener_type = .gateway_loop,
        .supervised = dispatch.spawnSupervisedChannel(gw.channel(), 5),
    };
}

/// An idle polling entry, as collectConfiguredChannels leaves it.
fn testIdlePollingEntry(sig: *@import("channels/signal.zig").SignalChannel, entry_name: []const u8) Entry {
    return .{
        .name = entry_name,
        .adapter_key = "signal",
        .channel = sig.channel(),
        .listener_type = .polling,
        .supervised = dispatch.spawnSupervisedChannel(sig.channel(), 5),
    };
}

const test_manager_config = Config{
    .workspace_dir = "/tmp",
    .config_path = "/tmp/config.json",
    .allocator = std.testing.allocator,
};

const test_now_ms: i64 = test_now * std.time.ms_per_s;

/// A running polling entry whose restart was just decided (the supervisor
/// calls recordFailure before it respawns), as in supervisionLoop.
fn testRestartingEntry(sig: *@import("channels/signal.zig").SignalChannel, name: []const u8) Entry {
    var supervised = dispatch.spawnSupervisedChannel(sig.channel(), 5);
    supervised.recordSuccess();
    supervised.recordFailure();
    return .{
        .name = name,
        .adapter_key = "signal",
        .channel = sig.channel(),
        .listener_type = .polling,
        .supervised = supervised,
    };
}

fn testSignalChannel() @import("channels/signal.zig").SignalChannel {
    return @import("channels/signal.zig").SignalChannel.init(
        std.testing.allocator,
        "http://127.0.0.1:8080",
        "+15550001111",
        &.{},
        &.{},
        false,
        false,
    );
}

fn testDaemonState() daemon.DaemonState {
    var ds = daemon.DaemonState{};
    ds.addComponent("channels");
    return ds;
}

fn expectComponentError(name: []const u8, reason: []const u8) !void {
    const h = health.getComponentHealth(name) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("error", h.status);
    try std.testing.expectEqualStrings(reason, h.last_error orelse "");
}

test "evaluateRespawn waits for the backoff and respects gave_up" {
    var sig = testSignalChannel();
    var supervised = dispatch.spawnSupervisedChannel(sig.channel(), 5);
    supervised.recordFailure();
    try std.testing.expectEqual(RespawnDecision.wait, evaluateRespawn(test_now_ms - 1, test_now_ms, &supervised));
    try std.testing.expectEqual(RespawnDecision.retry_now, evaluateRespawn(test_now_ms, test_now_ms, &supervised));
    try std.testing.expectEqual(RespawnDecision.retry_now, evaluateRespawn(test_now_ms + 1, test_now_ms, &supervised));
    supervised.state = .gave_up;
    try std.testing.expectEqual(RespawnDecision.gave_up, evaluateRespawn(test_now_ms + 1, test_now_ms, &supervised));
}

test "failed respawn leaves the polling entry down and a later pass retries it" {
    var sig = testSignalChannel();
    var entry = testRestartingEntry(&sig, "test-respawn-retry");
    var ds = testDaemonState();
    var spawner = FakeSpawner{ .fail = true };

    respawnPollingThread(&entry, &spawner);
    try std.testing.expectEqual(@as(u32, 1), spawner.calls);
    const respawn_at = entry.respawn_at_ms orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(test_now_ms + @as(i64, @intCast(entry.supervised.currentBackoffMs())), respawn_at);
    try std.testing.expect(respawn_at > test_now_ms);
    try expectComponentError("test-respawn-retry", POLLING_DOWN_REASON);
    updateChannelsStatus(&ds, &.{entry});
    try std.testing.expect(!ds.components[0].?.running);

    // Before the backoff has passed: no attempt, still reported down.
    superviseDownPollingEntry(&entry, respawn_at - 1, &spawner);
    try std.testing.expectEqual(@as(u32, 1), spawner.calls);
    try expectComponentError("test-respawn-retry", POLLING_DOWN_REASON);

    // Once it has passed: retried.
    superviseDownPollingEntry(&entry, respawn_at, &spawner);
    try std.testing.expectEqual(@as(u32, 2), spawner.calls);
    try std.testing.expect(entry.respawn_at_ms != null);
}

test "repeated respawn failures grow the backoff and give up after max_restarts" {
    var sig = testSignalChannel();
    var entry = testRestartingEntry(&sig, "test-respawn-give-up");
    var ds = testDaemonState();
    var spawner = FakeSpawner{ .fail = true };

    var now = test_now_ms;
    respawnPollingThread(&entry, &spawner);
    var prev_delay = (entry.respawn_at_ms orelse return error.TestUnexpectedResult) - now;
    var passes: u32 = 0;
    while (entry.supervised.state != .gave_up) : (passes += 1) {
        if (passes > entry.supervised.max_restarts) return error.TestUnexpectedResult;
        try expectComponentError("test-respawn-give-up", POLLING_DOWN_REASON);
        now = entry.respawn_at_ms orelse return error.TestUnexpectedResult;
        spawner.clock_ms = now;
        superviseDownPollingEntry(&entry, now, &spawner);
        if (entry.supervised.state == .gave_up) break;
        const delay = (entry.respawn_at_ms orelse return error.TestUnexpectedResult) - now;
        try std.testing.expect(delay > prev_delay);
        prev_delay = delay;
    }

    // The restart decision counts once, each failed respawn once more.
    try std.testing.expectEqual(entry.supervised.max_restarts, entry.supervised.restart_count);
    try std.testing.expectEqual(entry.supervised.max_restarts - 1, spawner.calls);
    try expectComponentError("test-respawn-give-up", GAVE_UP_REASON);
    updateChannelsStatus(&ds, &.{entry});
    try std.testing.expectEqualStrings(GAVE_UP_REASON, ds.components[0].?.last_error.?);
    try std.testing.expect(!ds.components[0].?.running);

    // Given up: no further attempts, however long we wait; still down.
    superviseDownPollingEntry(&entry, now + std.time.ms_per_hour, &spawner);
    try std.testing.expectEqual(entry.supervised.max_restarts - 1, spawner.calls);
    try std.testing.expect(entry.respawn_at_ms != null);
    try expectComponentError("test-respawn-give-up", GAVE_UP_REASON);
}

test "successful respawn after a failed one returns to normal supervision" {
    var sig = testSignalChannel();
    var entry = testRestartingEntry(&sig, "test-respawn-recover");
    var ds = testDaemonState();
    var spawner = FakeSpawner{ .fail = true };

    respawnPollingThread(&entry, &spawner);
    try expectComponentError("test-respawn-recover", POLLING_DOWN_REASON);

    spawner.fail = false;
    superviseDownPollingEntry(&entry, entry.respawn_at_ms orelse return error.TestUnexpectedResult, &spawner);
    try std.testing.expectEqual(@as(u32, 2), spawner.calls);
    try std.testing.expect(entry.respawn_at_ms == null);
    try std.testing.expectEqual(dispatch.SupervisedChannel.State.running, entry.supervised.state);
    try std.testing.expectEqual(@as(u32, 0), entry.supervised.restart_count);
    try std.testing.expectEqualStrings("ok", health.getComponentHealth("test-respawn-recover").?.status);
    updateChannelsStatus(&ds, &.{entry});
    try std.testing.expect(ds.components[0].?.running);

    // Back up: the down-entry pass leaves it alone.
    superviseDownPollingEntry(&entry, test_now_ms + std.time.ms_per_hour, &spawner);
    try std.testing.expectEqual(@as(u32, 2), spawner.calls);
}

test "channelsDownReason reports the worst entry state" {
    var sig = testSignalChannel();
    var up = testRestartingEntry(&sig, "test-agg-up");
    up.supervised.recordSuccess();
    var down = testRestartingEntry(&sig, "test-agg-down");
    down.respawn_at_ms = test_now_ms;
    var gave_up = testRestartingEntry(&sig, "test-agg-gave-up");
    gave_up.respawn_at_ms = test_now_ms;
    gave_up.supervised.state = .gave_up;
    var gateway = testRestartingEntry(&sig, "test-agg-gateway");
    gateway.listener_type = .gateway_loop;

    try std.testing.expectEqual(@as(?[]const u8, null), channelsDownReason(&.{up}));
    try std.testing.expectEqualStrings(POLLING_DOWN_REASON, channelsDownReason(&.{ up, down }).?);
    try std.testing.expectEqualStrings(GAVE_UP_REASON, channelsDownReason(&.{ down, gave_up, up }).?);
    // A gateway entry failing its health check (recordFailure → restarting).
    try std.testing.expectEqualStrings(GATEWAY_FAILING_REASON, channelsDownReason(&.{ up, gateway }).?);
    gateway.supervised.recordSuccess();
    try std.testing.expectEqual(@as(?[]const u8, null), channelsDownReason(&.{ up, gateway }));
}

test "channels stays error while one polling entry gave up and another is healthy" {
    var sig = testSignalChannel();
    var healthy = testRestartingEntry(&sig, "test-agg-healthy");
    healthy.supervised.recordSuccess();
    var gave_up = testRestartingEntry(&sig, "test-agg-given-up");
    gave_up.respawn_at_ms = test_now_ms;
    gave_up.supervised.state = .gave_up;
    var ds = testDaemonState();

    // Whatever a pass marked before (e.g. a healthy entry, or a gateway
    // restart), the end-of-pass status shows the outage.
    ds.markRunning("channels");
    health.markComponentOk("channels");
    updateChannelsStatus(&ds, &.{ healthy, gave_up });
    try std.testing.expect(!ds.components[0].?.running);
    try std.testing.expectEqualStrings(GAVE_UP_REASON, ds.components[0].?.last_error.?);
    try expectComponentError("channels", GAVE_UP_REASON);

    // A lasting outage is not counted again on every pass.
    const restarts = ds.components[0].?.restart_count;
    updateChannelsStatus(&ds, &.{ healthy, gave_up });
    try std.testing.expectEqual(restarts, ds.components[0].?.restart_count);

    // Once no entry is down, "channels" is running again.
    updateChannelsStatus(&ds, &.{healthy});
    try std.testing.expect(ds.components[0].?.running);
    try std.testing.expectEqualStrings("ok", health.getComponentHealth("channels").?.status);
}

test "initial spawn failure leaves the polling entry down, supervised and retried" {
    var reg = dispatch.ChannelRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var sig = testSignalChannel();
    const mgr = try ChannelManager.init(std.testing.allocator, &test_manager_config, &reg);
    defer mgr.deinit();
    try mgr.entries.append(std.testing.allocator, testIdlePollingEntry(&sig, "test-start-fail"));
    const entry = &mgr.entries.items[0];
    var ds = testDaemonState();
    var spawner = FakeSpawner{ .fail = true };
    var sleeper = FakeSleeper{};

    // startAll's spawn fails: nothing started, but the entry is down, not skipped.
    try std.testing.expect(!startPollingEntry(entry, &spawner));
    const respawn_at = entry.respawn_at_ms orelse return error.TestUnexpectedResult;
    try expectComponentError("test-start-fail", POLLING_DOWN_REASON);
    // Nothing started, yet the daemon still runs supervision.
    try std.testing.expect(mgr.shouldSupervise(0));

    // Passes before the backoff: still down, "channels" says so.
    spawner.clock_ms = respawn_at - 1;
    mgr.supervisePass(&ds, &spawner, &sleeper);
    try std.testing.expectEqual(@as(u32, 1), spawner.calls);
    try std.testing.expect(!ds.components[0].?.running);
    try std.testing.expectEqualStrings(POLLING_DOWN_REASON, ds.components[0].?.last_error.?);
    try expectComponentError("channels", POLLING_DOWN_REASON);

    // Once it has passed the spawn is retried; success brings it back.
    spawner.fail = false;
    spawner.clock_ms = respawn_at;
    mgr.supervisePass(&ds, &spawner, &sleeper);
    try std.testing.expectEqual(@as(u32, 2), spawner.calls);
    try std.testing.expect(entry.respawn_at_ms == null);
    try std.testing.expect(ds.components[0].?.running);
    try std.testing.expect(!mgr.shouldSupervise(0));
}

test "entries skipped on purpose are not failed starts" {
    var reg = dispatch.ChannelRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var sig = testSignalChannel();
    var gw = FakeGatewayChannel{};
    const mgr = try ChannelManager.init(std.testing.allocator, &test_manager_config, &reg);
    defer mgr.deinit();
    // A duplicate polling source or a channel without runtime stays idle.
    try mgr.entries.append(std.testing.allocator, testIdlePollingEntry(&sig, "test-skip-polling"));
    try mgr.entries.append(std.testing.allocator, testGatewayEntry(&gw, "test-skip-gateway"));

    try std.testing.expect(!mgr.hasFailedStarts());
    try std.testing.expect(!mgr.shouldSupervise(0));
    try std.testing.expect(mgr.shouldSupervise(1));
    try std.testing.expectEqual(@as(?[]const u8, null), channelsDownReason(mgr.entries.items));

    // A gateway whose start failed (startAll records the failure) counts.
    mgr.entries.items[1].supervised.recordFailure();
    try std.testing.expect(mgr.shouldSupervise(0));
}

test "a given-up gateway does not bump the channels restart count every pass" {
    var reg = dispatch.ChannelRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var gw = FakeGatewayChannel{ .healthy = false };
    const mgr = try ChannelManager.init(std.testing.allocator, &test_manager_config, &reg);
    defer mgr.deinit();
    var entry = testGatewayEntry(&gw, "test-gw-gave-up");
    entry.supervised.restart_count = entry.supervised.max_restarts;
    entry.supervised.state = .gave_up;
    try mgr.entries.append(std.testing.allocator, entry);
    var ds = testDaemonState();
    var spawner = FakeSpawner{ .fail = false };
    var sleeper = FakeSleeper{};

    const before = ds.components[0].?.restart_count;
    var pass: u32 = 0;
    while (pass < 3) : (pass += 1) mgr.supervisePass(&ds, &spawner, &sleeper);

    try std.testing.expectEqual(before + 1, ds.components[0].?.restart_count);
    try std.testing.expectEqualStrings(GAVE_UP_REASON, ds.components[0].?.last_error.?);
    try expectComponentError("test-gw-gave-up", GAVE_UP_REASON);
    try std.testing.expectEqual(@as(u32, 0), gw.starts);
}

test "a gateway restart does not show channels running while another entry is down" {
    var reg = dispatch.ChannelRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var gw = FakeGatewayChannel{ .healthy = false };
    var sig = testSignalChannel();
    const mgr = try ChannelManager.init(std.testing.allocator, &test_manager_config, &reg);
    defer mgr.deinit();
    var gateway = testGatewayEntry(&gw, "test-gw-restart");
    gateway.supervised.recordSuccess();
    try mgr.entries.append(std.testing.allocator, gateway);
    var down = testIdlePollingEntry(&sig, "test-gw-mixed-down");
    down.supervised.recordFailure();
    down.respawn_at_ms = test_now_ms;
    try mgr.entries.append(std.testing.allocator, down);

    var ds = testDaemonState();
    updateChannelsStatus(&ds, mgr.entries.items);
    try std.testing.expect(!ds.components[0].?.running);

    // The gateway (first) restarts successfully; the down polling entry
    // (second) is retried in the same pass and fails again. Its spawner looks
    // at "channels" mid-pass, after the gateway restart.
    var spawner = FakeSpawner{ .fail = true, .watch = &ds };
    var sleeper = FakeSleeper{};
    mgr.supervisePass(&ds, &spawner, &sleeper);

    try std.testing.expectEqual(@as(u32, 1), gw.starts);
    try std.testing.expectEqual(dispatch.SupervisedChannel.State.running, mgr.entries.items[0].supervised.state);
    try std.testing.expect(sleeper.slept_ms > 0);
    try std.testing.expectEqual(@as(?bool, false), spawner.saw_channels_running);
    try std.testing.expect(!ds.components[0].?.running);
    try std.testing.expectEqualStrings(POLLING_DOWN_REASON, ds.components[0].?.last_error.?);
    try expectComponentError("channels", POLLING_DOWN_REASON);
}

test "a polling entry down after a failed spawn keeps its source claim" {
    var sig_a = testSignalChannel();
    var sig_b = testSignalChannel();
    var spawner = FakeSpawner{ .fail = true };
    var entries = [_]Entry{
        testIdlePollingEntry(&sig_a, "test-claim-a"),
        testIdlePollingEntry(&sig_b, "test-claim-b"),
    };
    // startAll: the first account's spawn fails...
    try std.testing.expect(!startPollingEntry(&entries[0], &spawner));
    // ...and the second account on the same source is still a duplicate.
    const desc = channel_adapters.findPollingDescriptor("signal").?;
    try std.testing.expect(ChannelManager.isPollingSourceDuplicate(std.testing.allocator, &entries, 1, desc));
}

test "a down polling entry stands down instead of respawning beside a live owner" {
    var reg = dispatch.ChannelRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var sig_a = testSignalChannel();
    var sig_b = testSignalChannel();
    const mgr = try ChannelManager.init(std.testing.allocator, &test_manager_config, &reg);
    defer mgr.deinit();
    var owner = testIdlePollingEntry(&sig_a, "test-yield-owner");
    owner.supervised.recordSuccess();
    try mgr.entries.append(std.testing.allocator, owner);
    var down = testIdlePollingEntry(&sig_b, "test-yield-down");
    down.supervised.recordFailure();
    down.respawn_at_ms = test_now_ms;
    try mgr.entries.append(std.testing.allocator, down);
    var ds = testDaemonState();
    var spawner = FakeSpawner{ .fail = false };
    var sleeper = FakeSleeper{};

    mgr.supervisePass(&ds, &spawner, &sleeper);

    // Not spawned: it is now a skipped duplicate, not down and not retried.
    try std.testing.expectEqual(@as(u32, 0), spawner.calls);
    const yielded = mgr.entries.items[1];
    try std.testing.expect(yielded.respawn_at_ms == null);
    try std.testing.expectEqual(dispatch.SupervisedChannel.State.idle, yielded.supervised.state);
    try std.testing.expect(ds.components[0].?.running);
    try std.testing.expect(!mgr.hasFailedStarts());
}

test "a failed respawn late in a slow pass still waits its backoff" {
    var reg = dispatch.ChannelRegistry.init(std.testing.allocator);
    defer reg.deinit();
    var sig = testSignalChannel();
    const mgr = try ChannelManager.init(std.testing.allocator, &test_manager_config, &reg);
    defer mgr.deinit();
    var down = testIdlePollingEntry(&sig, "test-slow-pass");
    down.supervised.recordFailure();
    down.respawn_at_ms = test_now_ms;
    try mgr.entries.append(std.testing.allocator, down);
    var ds = testDaemonState();
    // The retry is due at test_now_ms, but the spawn takes 2 minutes to fail.
    const failed_at = test_now_ms + 2 * std.time.ms_per_min;
    var spawner = FakeSpawner{ .fail = true, .spawn_takes_ms = 2 * std.time.ms_per_min };
    var sleeper = FakeSleeper{};

    mgr.supervisePass(&ds, &spawner, &sleeper);

    try std.testing.expectEqual(@as(u32, 1), spawner.calls);
    const respawn_at = mgr.entries.items[0].respawn_at_ms orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(failed_at + @as(i64, @intCast(mgr.entries.items[0].supervised.currentBackoffMs())), respawn_at);
    try std.testing.expect(respawn_at > failed_at);
}

test "a pass reads the clock per entry, so a poll after the pass began is recent" {
    const allocator = std.testing.allocator;
    var reg = dispatch.ChannelRegistry.init(allocator);
    defer reg.deinit();
    var gw = FakeGatewayChannel{ .healthy = false };
    var poller = FakeGatewayChannel{ .healthy = false };
    const mgr = try ChannelManager.init(allocator, &test_manager_config, &reg);
    defer mgr.deinit();

    // First entry: a gateway restart whose backoff takes the pass past 1 s.
    var gateway = testGatewayEntry(&gw, "test-clock-gateway");
    gateway.supervised.recordSuccess();
    try mgr.entries.append(allocator, gateway);

    // Second entry: a Telegram loop that polled successfully 1 s after the
    // pass began (mgr.deinit frees the loop state).
    const tg = try allocator.create(channel_loop.TelegramLoopState);
    tg.* = channel_loop.TelegramLoopState.init();
    tg.recordPoll(test_now + 1, true);
    try mgr.entries.append(allocator, .{
        .name = "test-clock-poller",
        .adapter_key = "telegram",
        .channel = poller.channel(),
        .listener_type = .polling,
        .supervised = dispatch.spawnSupervisedChannel(poller.channel(), 5),
        .polling_state = .{ .telegram = tg },
    });

    var ds = testDaemonState();
    var spawner = FakeSpawner{ .fail = false };
    var sleeper = FakeSleeper{ .clock = &spawner };
    mgr.supervisePass(&ds, &spawner, &sleeper);

    try std.testing.expectEqual(@as(u32, 1), gw.starts);
    try std.testing.expect(spawner.clock_ms >= test_now_ms + std.time.ms_per_s);
    // The poll is recent at the time this entry was checked: no probe, no
    // failed-probe streak toward a restart.
    try std.testing.expectEqual(@as(u32, 0), poller.checks);
    try std.testing.expectEqual(@as(u32, 0), mgr.entries.items[1].probe_failures);
    try std.testing.expectEqualStrings("ok", health.getComponentHealth("test-clock-poller").?.status);
}

test "pollingLastSuccessfulPoll is tracked for telegram and weixin only" {
    var tg = channel_loop.TelegramLoopState.init();
    tg.recordPoll(test_now, true);
    try std.testing.expectEqual(@as(?i64, test_now), ChannelManager.pollingLastSuccessfulPoll(.{ .telegram = &tg }));

    var wx = channel_loop.WeixinLoopState.init();
    try std.testing.expectEqual(@as(?i64, 0), ChannelManager.pollingLastSuccessfulPoll(.{ .weixin = &wx }));

    var sg = channel_loop.SignalLoopState.init();
    try std.testing.expectEqual(@as(?i64, null), ChannelManager.pollingLastSuccessfulPoll(.{ .signal = &sg }));
    var mx = channel_loop.MatrixLoopState.init();
    try std.testing.expectEqual(@as(?i64, null), ChannelManager.pollingLastSuccessfulPoll(.{ .matrix = &mx }));
    var max_state = channel_loop.MaxLoopState.init();
    try std.testing.expectEqual(@as(?i64, null), ChannelManager.pollingLastSuccessfulPoll(.{ .max = &max_state }));
}

test "isPollingSourceDuplicate detects duplicate signal source" {
    const allocator = std.testing.allocator;

    var sig_a = @import("channels/signal.zig").SignalChannel.init(
        allocator,
        "http://127.0.0.1:8080",
        "+15550001111",
        &.{},
        &.{},
        false,
        false,
    );
    sig_a.account_id = "main";
    var sig_b = @import("channels/signal.zig").SignalChannel.init(
        allocator,
        "http://127.0.0.1:8080",
        "+15550001111",
        &.{},
        &.{},
        false,
        false,
    );
    sig_b.account_id = "backup";

    var sup_a = dispatch.spawnSupervisedChannel(sig_a.channel(), 5);
    sup_a.recordSuccess();
    const sup_b = dispatch.spawnSupervisedChannel(sig_b.channel(), 5);

    var entries = [_]Entry{
        .{
            .name = "signal",
            .adapter_key = "signal",
            .account_id = "main",
            .channel = sig_a.channel(),
            .listener_type = .polling,
            .supervised = sup_a,
            .thread = null,
        },
        .{
            .name = "signal",
            .adapter_key = "signal",
            .account_id = "backup",
            .channel = sig_b.channel(),
            .listener_type = .polling,
            .supervised = sup_b,
            .thread = null,
        },
    };

    const desc = channel_adapters.findPollingDescriptor("signal").?;
    try std.testing.expect(ChannelManager.isPollingSourceDuplicate(allocator, &entries, 1, desc));
}

test "isPollingSourceDuplicate ignores distinct signal source" {
    const allocator = std.testing.allocator;

    var sig_a = @import("channels/signal.zig").SignalChannel.init(
        allocator,
        "http://127.0.0.1:8080",
        "+15550001111",
        &.{},
        &.{},
        false,
        false,
    );
    var sig_b = @import("channels/signal.zig").SignalChannel.init(
        allocator,
        "http://127.0.0.1:8080",
        "+15550002222",
        &.{},
        &.{},
        false,
        false,
    );

    var sup_a = dispatch.spawnSupervisedChannel(sig_a.channel(), 5);
    sup_a.recordSuccess();
    const sup_b = dispatch.spawnSupervisedChannel(sig_b.channel(), 5);

    var entries = [_]Entry{
        .{
            .name = "signal",
            .adapter_key = "signal",
            .account_id = "main",
            .channel = sig_a.channel(),
            .listener_type = .polling,
            .supervised = sup_a,
            .thread = null,
        },
        .{
            .name = "signal",
            .adapter_key = "signal",
            .account_id = "backup",
            .channel = sig_b.channel(),
            .listener_type = .polling,
            .supervised = sup_b,
            .thread = null,
        },
    };

    const desc = channel_adapters.findPollingDescriptor("signal").?;
    try std.testing.expect(!ChannelManager.isPollingSourceDuplicate(allocator, &entries, 1, desc));
}

test "isPollingSourceDuplicate detects duplicate telegram source" {
    const allocator = std.testing.allocator;

    var tg_a = @import("channels/telegram.zig").TelegramChannel.init(
        allocator,
        "same-token",
        &.{},
        &.{},
        "allowlist",
    );
    tg_a.account_id = "main";
    var tg_b = @import("channels/telegram.zig").TelegramChannel.init(
        allocator,
        "same-token",
        &.{},
        &.{},
        "allowlist",
    );
    tg_b.account_id = "backup";

    var sup_a = dispatch.spawnSupervisedChannel(tg_a.channel(), 5);
    sup_a.recordSuccess();
    const sup_b = dispatch.spawnSupervisedChannel(tg_b.channel(), 5);

    var entries = [_]Entry{
        .{
            .name = "telegram",
            .adapter_key = "telegram",
            .account_id = "main",
            .channel = tg_a.channel(),
            .listener_type = .polling,
            .supervised = sup_a,
            .thread = null,
        },
        .{
            .name = "telegram",
            .adapter_key = "telegram",
            .account_id = "backup",
            .channel = tg_b.channel(),
            .listener_type = .polling,
            .supervised = sup_b,
            .thread = null,
        },
    };

    const desc = channel_adapters.findPollingDescriptor("telegram").?;
    try std.testing.expect(ChannelManager.isPollingSourceDuplicate(allocator, &entries, 1, desc));
}

test "isPollingSourceDuplicate ignores distinct telegram source" {
    const allocator = std.testing.allocator;

    var tg_a = @import("channels/telegram.zig").TelegramChannel.init(
        allocator,
        "token-a",
        &.{},
        &.{},
        "allowlist",
    );
    var tg_b = @import("channels/telegram.zig").TelegramChannel.init(
        allocator,
        "token-b",
        &.{},
        &.{},
        "allowlist",
    );

    var sup_a = dispatch.spawnSupervisedChannel(tg_a.channel(), 5);
    sup_a.recordSuccess();
    const sup_b = dispatch.spawnSupervisedChannel(tg_b.channel(), 5);

    var entries = [_]Entry{
        .{
            .name = "telegram",
            .adapter_key = "telegram",
            .account_id = "main",
            .channel = tg_a.channel(),
            .listener_type = .polling,
            .supervised = sup_a,
            .thread = null,
        },
        .{
            .name = "telegram",
            .adapter_key = "telegram",
            .account_id = "backup",
            .channel = tg_b.channel(),
            .listener_type = .polling,
            .supervised = sup_b,
            .thread = null,
        },
    };

    const desc = channel_adapters.findPollingDescriptor("telegram").?;
    try std.testing.expect(!ChannelManager.isPollingSourceDuplicate(allocator, &entries, 1, desc));
}

test "ChannelManager init and deinit" {
    const allocator = std.testing.allocator;
    var reg = dispatch.ChannelRegistry.init(allocator);
    defer reg.deinit();
    const config = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
    };
    const mgr = try ChannelManager.init(allocator, &config, &reg);
    try std.testing.expectEqual(@as(usize, 0), mgr.count());
    mgr.deinit();
}

test "ChannelManager no channels configured" {
    const allocator = std.testing.allocator;
    var reg = dispatch.ChannelRegistry.init(allocator);
    defer reg.deinit();
    const config = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
    };
    const mgr = try ChannelManager.init(allocator, &config, &reg);
    defer mgr.deinit();

    try mgr.collectConfiguredChannels();
    try std.testing.expectEqual(@as(usize, 0), mgr.count());
    try std.testing.expectEqual(@as(usize, 0), mgr.channelEntries().len);
}

fn countEntriesByListenerType(entries: []const Entry, listener_type: ListenerType) usize {
    var count: usize = 0;
    for (entries) |entry| {
        if (entry.listener_type == listener_type) count += 1;
    }
    return count;
}

fn findEntryByNameAccount(entries: []const Entry, name: []const u8, account_id: []const u8) ?*const Entry {
    for (entries) |*entry| {
        if (std.mem.eql(u8, entry.name, name) and std.mem.eql(u8, entry.account_id, account_id)) {
            return entry;
        }
    }
    return null;
}

fn expectEntryPresence(entries: []const Entry, name: []const u8, account_id: []const u8, should_exist: bool) !void {
    try std.testing.expectEqual(should_exist, findEntryByNameAccount(entries, name, account_id) != null);
}

test "ChannelManager collectConfiguredChannels wires listener types accounts and bus" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const telegram_accounts = [_]@import("config_types.zig").TelegramConfig{
        .{ .account_id = "main", .bot_token = "tg-main-token" },
        .{ .account_id = "backup", .bot_token = "tg-backup-token" },
    };
    const signal_accounts = [_]@import("config_types.zig").SignalConfig{
        .{
            .account_id = "sig-main",
            .http_url = "http://localhost:8080",
            .account = "+15550001111",
        },
    };
    const discord_accounts = [_]@import("config_types.zig").DiscordConfig{
        .{ .account_id = "dc-main", .token = "discord-token" },
    };
    const qq_accounts = [_]@import("config_types.zig").QQConfig{
        .{
            .account_id = "qq-main",
            .app_id = "appid",
            .app_secret = "appsecret",
            .bot_token = "bottoken",
            .receive_mode = .websocket,
        },
    };
    const onebot_accounts = [_]@import("config_types.zig").OneBotConfig{
        .{ .account_id = "ob-main", .url = "ws://localhost:6700" },
    };
    const mattermost_accounts = [_]@import("config_types.zig").MattermostConfig{
        .{
            .account_id = "mm-main",
            .bot_token = "mm-token",
            .base_url = "https://chat.example.com",
            .allow_from = &.{"user-a"},
            .group_policy = "allowlist",
        },
    };
    const slack_allow = [_][]const u8{"slack-admin"};
    const slack_accounts = [_]@import("config_types.zig").SlackConfig{
        .{
            .account_id = "sl-main",
            .bot_token = "xoxb-token",
            .allow_from = &slack_allow,
            .dm_policy = "deny",
            .group_policy = "allowlist",
        },
    };
    const maixcam_accounts = [_]@import("config_types.zig").MaixCamConfig{
        .{ .account_id = "cam-main", .name = "maixcam-main" },
    };
    const external_accounts = [_]@import("config_types.zig").ExternalChannelConfig{
        .{
            .account_id = "ext-main",
            .runtime_name = "whatsapp_web",
            .transport = .{
                .command = "nullclaw-plugin-whatsapp-web",
            },
            .plugin_config_json = "{\"allow_from\":[\"*\"]}",
        },
    };
    const max_accounts = [_]@import("config_types.zig").MaxConfig{
        .{
            .account_id = "max-poll",
            .bot_token = "max-token-poll",
            .mode = .polling,
        },
        .{
            .account_id = "max-webhook",
            .bot_token = "max-token-hook",
            .mode = .webhook,
            .webhook_url = "https://example.com/max",
        },
    };

    const config = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
        .channels = .{
            .telegram = &telegram_accounts,
            .signal = &signal_accounts,
            .discord = &discord_accounts,
            .qq = &qq_accounts,
            .onebot = &onebot_accounts,
            .mattermost = &mattermost_accounts,
            .slack = &slack_accounts,
            .maixcam = &maixcam_accounts,
            .external = &external_accounts,
            .max = &max_accounts,
            .whatsapp = &[_]@import("config_types.zig").WhatsAppConfig{
                .{
                    .account_id = "wa-main",
                    .access_token = "wa-access",
                    .phone_number_id = "123456",
                    .verify_token = "wa-verify",
                },
            },
            .line = &[_]@import("config_types.zig").LineConfig{
                .{
                    .account_id = "line-main",
                    .access_token = "line-token",
                    .channel_secret = "line-secret",
                },
            },
            .lark = &[_]@import("config_types.zig").LarkConfig{
                .{
                    .account_id = "lark-main",
                    .app_id = "cli_xxx",
                    .app_secret = "secret_xxx",
                },
            },
            .matrix = &[_]@import("config_types.zig").MatrixConfig{
                .{
                    .account_id = "mx-main",
                    .homeserver = "https://matrix.example",
                    .access_token = "mx-token",
                    .room_id = "!room:example",
                },
            },
            .irc = &[_]@import("config_types.zig").IrcConfig{
                .{
                    .account_id = "irc-main",
                    .host = "irc.example.net",
                    .nick = "nullclaw",
                },
            },
            .imessage = &[_]@import("config_types.zig").IMessageConfig{
                .{
                    .account_id = "imain",
                    .allow_from = &.{"user@example.com"},
                    .enabled = true,
                },
            },
            .email = &[_]@import("config_types.zig").EmailConfig{
                .{
                    .account_id = "email-main",
                    .username = "bot@example.com",
                    .password = "secret",
                    .from_address = "bot@example.com",
                },
            },
            .dingtalk = &[_]@import("config_types.zig").DingTalkConfig{
                .{
                    .account_id = "ding-main",
                    .client_id = "ding-id",
                    .client_secret = "ding-secret",
                },
            },
        },
    };

    var reg = dispatch.ChannelRegistry.init(allocator);
    defer reg.deinit();

    var event_bus = bus_mod.Bus.init();

    const mgr = try ChannelManager.init(allocator, &config, &reg);
    defer mgr.deinit();
    mgr.setEventBus(&event_bus);

    try mgr.collectConfiguredChannels();

    var expected_total: usize = 0;
    var expected_polling: usize = 0;
    var expected_gateway_loop: usize = 0;
    var expected_webhook_only: usize = 0;
    var expected_send_only: usize = 0;

    if (channel_catalog.isBuildEnabled(.telegram)) {
        expected_total += telegram_accounts.len;
        expected_polling += telegram_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.signal)) {
        expected_total += signal_accounts.len;
        expected_polling += signal_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.discord)) {
        expected_total += discord_accounts.len;
        expected_gateway_loop += discord_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.qq)) {
        expected_total += qq_accounts.len;
        expected_gateway_loop += qq_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.onebot)) {
        expected_total += onebot_accounts.len;
        expected_gateway_loop += onebot_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.mattermost)) {
        expected_total += mattermost_accounts.len;
        expected_gateway_loop += mattermost_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.slack)) {
        expected_total += slack_accounts.len;
        expected_gateway_loop += slack_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.maixcam)) {
        expected_total += maixcam_accounts.len;
        expected_send_only += maixcam_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.external)) {
        expected_total += external_accounts.len;
        expected_gateway_loop += external_accounts.len;
    }
    if (channel_catalog.isBuildEnabled(.max)) {
        expected_total += max_accounts.len;
        for (max_accounts) |max_cfg| {
            if (max_cfg.mode == .webhook) {
                expected_webhook_only += 1;
            } else {
                expected_polling += 1;
            }
        }
    }
    if (channel_catalog.isBuildEnabled(.whatsapp)) {
        expected_total += config.channels.whatsapp.len;
        expected_webhook_only += config.channels.whatsapp.len;
    }
    if (channel_catalog.isBuildEnabled(.line)) {
        expected_total += config.channels.line.len;
        expected_webhook_only += config.channels.line.len;
    }
    if (channel_catalog.isBuildEnabled(.lark)) {
        expected_total += config.channels.lark.len;
        for (config.channels.lark) |lark_cfg| {
            if (lark_cfg.receive_mode == .webhook) {
                expected_webhook_only += 1;
            } else {
                expected_gateway_loop += 1;
            }
        }
    }
    if (channel_catalog.isBuildEnabled(.matrix)) {
        expected_total += config.channels.matrix.len;
        expected_polling += config.channels.matrix.len;
    }
    if (channel_catalog.isBuildEnabled(.irc)) {
        expected_total += config.channels.irc.len;
        expected_gateway_loop += config.channels.irc.len;
    }
    if (channel_catalog.isBuildEnabled(.imessage)) {
        expected_total += config.channels.imessage.len;
        expected_gateway_loop += config.channels.imessage.len;
    }
    if (channel_catalog.isBuildEnabled(.email)) {
        expected_total += config.channels.email.len;
        expected_send_only += config.channels.email.len;
    }
    if (channel_catalog.isBuildEnabled(.dingtalk)) {
        expected_total += config.channels.dingtalk.len;
        expected_gateway_loop += config.channels.dingtalk.len;
    }

    try std.testing.expectEqual(expected_total, mgr.count());
    try std.testing.expectEqual(expected_total, reg.count());

    const entries = mgr.channelEntries();
    try std.testing.expectEqual(expected_polling, countEntriesByListenerType(entries, .polling));
    try std.testing.expectEqual(expected_gateway_loop, countEntriesByListenerType(entries, .gateway_loop));
    try std.testing.expectEqual(expected_webhook_only, countEntriesByListenerType(entries, .webhook_only));
    try std.testing.expectEqual(expected_send_only, countEntriesByListenerType(entries, .send_only));
    try std.testing.expectEqual(@as(usize, 0), countEntriesByListenerType(entries, .not_implemented));

    try expectEntryPresence(entries, "telegram", "main", channel_catalog.isBuildEnabled(.telegram));
    try expectEntryPresence(entries, "telegram", "backup", channel_catalog.isBuildEnabled(.telegram));
    try expectEntryPresence(entries, "signal", "sig-main", channel_catalog.isBuildEnabled(.signal));
    try expectEntryPresence(entries, "discord", "dc-main", channel_catalog.isBuildEnabled(.discord));
    try expectEntryPresence(entries, "qq", "qq-main", channel_catalog.isBuildEnabled(.qq));
    try expectEntryPresence(entries, "onebot", "ob-main", channel_catalog.isBuildEnabled(.onebot));
    try expectEntryPresence(entries, "mattermost", "mm-main", channel_catalog.isBuildEnabled(.mattermost));
    try expectEntryPresence(entries, "slack", "sl-main", channel_catalog.isBuildEnabled(.slack));
    try expectEntryPresence(entries, "maixcam-main", "cam-main", channel_catalog.isBuildEnabled(.maixcam));
    try expectEntryPresence(entries, "whatsapp_web", "ext-main", channel_catalog.isBuildEnabled(.external));
    try expectEntryPresence(entries, "max", "max-poll", channel_catalog.isBuildEnabled(.max));
    try expectEntryPresence(entries, "max", "max-webhook", channel_catalog.isBuildEnabled(.max));
    try expectEntryPresence(entries, "whatsapp", "wa-main", channel_catalog.isBuildEnabled(.whatsapp));
    try expectEntryPresence(entries, "line", "line-main", channel_catalog.isBuildEnabled(.line));
    try expectEntryPresence(entries, "lark", "lark-main", channel_catalog.isBuildEnabled(.lark));
    try expectEntryPresence(entries, "matrix", "mx-main", channel_catalog.isBuildEnabled(.matrix));
    try expectEntryPresence(entries, "irc", "irc-main", channel_catalog.isBuildEnabled(.irc));
    try expectEntryPresence(entries, "imessage", "imain", channel_catalog.isBuildEnabled(.imessage));
    try expectEntryPresence(entries, "email", "email-main", channel_catalog.isBuildEnabled(.email));
    try expectEntryPresence(entries, "dingtalk", "ding-main", channel_catalog.isBuildEnabled(.dingtalk));

    if (channel_catalog.isBuildEnabled(.discord)) {
        const discord_entry = findEntryByNameAccount(entries, "discord", "dc-main") orelse
            return error.TestUnexpectedResult;
        const discord_ptr: *discord.DiscordChannel = @ptrCast(@alignCast(discord_entry.channel.ptr));
        try std.testing.expect(discord_ptr.bus == &event_bus);
    }

    if (channel_catalog.isBuildEnabled(.qq)) {
        const qq_entry = findEntryByNameAccount(entries, "qq", "qq-main") orelse
            return error.TestUnexpectedResult;
        const qq_ptr: *qq.QQChannel = @ptrCast(@alignCast(qq_entry.channel.ptr));
        try std.testing.expect(qq_ptr.event_bus == &event_bus);
    }

    if (channel_catalog.isBuildEnabled(.onebot)) {
        const onebot_entry = findEntryByNameAccount(entries, "onebot", "ob-main") orelse
            return error.TestUnexpectedResult;
        const onebot_ptr: *onebot.OneBotChannel = @ptrCast(@alignCast(onebot_entry.channel.ptr));
        try std.testing.expect(onebot_ptr.event_bus == &event_bus);
    }

    if (channel_catalog.isBuildEnabled(.mattermost)) {
        const mattermost_entry = findEntryByNameAccount(entries, "mattermost", "mm-main") orelse
            return error.TestUnexpectedResult;
        const mattermost_ptr: *mattermost.MattermostChannel = @ptrCast(@alignCast(mattermost_entry.channel.ptr));
        try std.testing.expect(mattermost_ptr.bus == &event_bus);
    }

    if (channel_catalog.isBuildEnabled(.irc)) {
        const irc_entry = findEntryByNameAccount(entries, "irc", "irc-main") orelse
            return error.TestUnexpectedResult;
        const irc_ptr: *irc.IrcChannel = @ptrCast(@alignCast(irc_entry.channel.ptr));
        try std.testing.expect(irc_ptr.bus == &event_bus);
    }

    if (channel_catalog.isBuildEnabled(.imessage)) {
        const imessage_entry = findEntryByNameAccount(entries, "imessage", "imain") orelse
            return error.TestUnexpectedResult;
        const imessage_ptr: *imessage.IMessageChannel = @ptrCast(@alignCast(imessage_entry.channel.ptr));
        try std.testing.expect(imessage_ptr.bus == &event_bus);
    }

    if (channel_catalog.isBuildEnabled(.maixcam)) {
        const maixcam_entry = findEntryByNameAccount(entries, "maixcam-main", "cam-main") orelse
            return error.TestUnexpectedResult;
        const maixcam_ptr: *maixcam.MaixCamChannel = @ptrCast(@alignCast(maixcam_entry.channel.ptr));
        try std.testing.expect(maixcam_ptr.event_bus == &event_bus);
    }

    if (channel_catalog.isBuildEnabled(.external)) {
        const external_entry = findEntryByNameAccount(entries, "whatsapp_web", "ext-main") orelse
            return error.TestUnexpectedResult;
        const external_ptr: *external.ExternalChannel = @ptrCast(@alignCast(external_entry.channel.ptr));
        try std.testing.expectEqualStrings("external", external_entry.adapter_key);
        try std.testing.expectEqual(ListenerType.gateway_loop, external_entry.listener_type);
        try std.testing.expect(external_ptr.event_bus == &event_bus);
    }

    if (channel_catalog.isBuildEnabled(.slack)) {
        const slack_entry = findEntryByNameAccount(entries, "slack", "sl-main") orelse
            return error.TestUnexpectedResult;
        const slack_ptr: *slack.SlackChannel = @ptrCast(@alignCast(slack_entry.channel.ptr));
        try std.testing.expect(slack_ptr.bus == &event_bus);
        try std.testing.expect(slack_ptr.policy.dm == .deny);
        try std.testing.expect(slack_ptr.policy.group == .allowlist);
        try std.testing.expectEqual(@as(usize, 1), slack_ptr.policy.allowlist.len);
        try std.testing.expectEqualStrings("slack-admin", slack_ptr.policy.allowlist[0]);
    }

    if (channel_catalog.isBuildEnabled(.dingtalk)) {
        const dingtalk_entry = findEntryByNameAccount(entries, "dingtalk", "ding-main") orelse
            return error.TestUnexpectedResult;
        const dingtalk_ptr: *dingtalk.DingTalkChannel = @ptrCast(@alignCast(dingtalk_entry.channel.ptr));
        try std.testing.expectEqual(ListenerType.gateway_loop, dingtalk_entry.listener_type);
        try std.testing.expect(dingtalk_ptr.event_bus == &event_bus);
    }
}

test "ChannelManager marks qq webhook receive_mode as webhook_only" {
    if (!channel_catalog.isBuildEnabled(.qq)) return;

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const qq_accounts = [_]config_types.QQConfig{
        .{
            .account_id = "qq-main",
            .app_id = "appid",
            .app_secret = "appsecret",
            .bot_token = "bottoken",
            .receive_mode = .webhook,
        },
    };

    const config = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
        .channels = .{
            .qq = &qq_accounts,
        },
    };

    var reg = dispatch.ChannelRegistry.init(allocator);
    defer reg.deinit();

    const mgr = try ChannelManager.init(allocator, &config, &reg);
    defer mgr.deinit();

    try mgr.collectConfiguredChannels();
    const qq_entry = findEntryByNameAccount(mgr.channelEntries(), "qq", "qq-main") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(ListenerType.webhook_only, qq_entry.listener_type);
}

test "ChannelManager marks lark websocket receive_mode as gateway_loop" {
    if (!channel_catalog.isBuildEnabled(.lark)) return;

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const lark_accounts = [_]config_types.LarkConfig{
        .{
            .account_id = "lark-main",
            .app_id = "cli_xxx",
            .app_secret = "secret_xxx",
            .use_feishu = true,
            .receive_mode = .websocket,
        },
    };

    const config = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
        .channels = .{
            .lark = &lark_accounts,
        },
    };

    var reg = dispatch.ChannelRegistry.init(allocator);
    defer reg.deinit();

    const mgr = try ChannelManager.init(allocator, &config, &reg);
    defer mgr.deinit();

    try mgr.collectConfiguredChannels();
    const lark_entry = findEntryByNameAccount(mgr.channelEntries(), "lark", "lark-main") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(ListenerType.gateway_loop, lark_entry.listener_type);
}

test "ChannelManager marks lark webhook receive_mode as webhook_only" {
    if (!channel_catalog.isBuildEnabled(.lark)) return;

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const lark_accounts = [_]config_types.LarkConfig{
        .{
            .account_id = "lark-main",
            .app_id = "cli_xxx",
            .app_secret = "secret_xxx",
            .receive_mode = .webhook,
        },
    };

    const config = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
        .channels = .{
            .lark = &lark_accounts,
        },
    };

    var reg = dispatch.ChannelRegistry.init(allocator);
    defer reg.deinit();

    const mgr = try ChannelManager.init(allocator, &config, &reg);
    defer mgr.deinit();

    try mgr.collectConfiguredChannels();
    const lark_entry = findEntryByNameAccount(mgr.channelEntries(), "lark", "lark-main") orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(ListenerType.webhook_only, lark_entry.listener_type);
}

test "ChannelManager collects web channel from config" {
    if (comptime !channel_catalog.isBuildEnabled(.web)) return;

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const web_accounts = [_]config_types.WebConfig{
        .{
            .account_id = "local",
            .port = 32123,
            .path = "/relay/",
            .auth_token = "relay-token-0123456789",
        },
    };

    const config = Config{
        .workspace_dir = "/tmp",
        .config_path = "/tmp/config.json",
        .allocator = allocator,
        .channels = .{
            .web = &web_accounts,
        },
    };

    var reg = dispatch.ChannelRegistry.init(allocator);
    defer reg.deinit();

    var event_bus = bus_mod.Bus.init();

    const mgr = try ChannelManager.init(allocator, &config, &reg);
    defer mgr.deinit();
    mgr.setEventBus(&event_bus);

    try mgr.collectConfiguredChannels();

    try expectEntryPresence(mgr.channelEntries(), "web", "local", true);

    // Verify it was registered with correct listener type
    const web_entry = findEntryByNameAccount(mgr.channelEntries(), "web", "local").?;
    try std.testing.expectEqual(ListenerType.gateway_loop, web_entry.listener_type);

    const web_ptr: *web.WebChannel = @ptrCast(@alignCast(web_entry.channel.ptr));
    try std.testing.expect(web_ptr.bus == &event_bus);
    try std.testing.expectEqualStrings("/relay", web_ptr.ws_path);
    try std.testing.expectEqualStrings("relay-token-0123456789", web_ptr.configured_auth_token.?);
}
