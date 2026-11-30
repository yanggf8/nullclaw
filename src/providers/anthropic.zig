const std = @import("std");
const log = std.log.scoped(.anthropic);
const root = @import("root.zig");
const sse = @import("sse.zig");
const error_classify = @import("error_classify.zig");
const config_types = @import("../config_types.zig");

const Provider = root.Provider;
const ChatMessage = root.ChatMessage;
const ChatRequest = root.ChatRequest;
const ChatResponse = root.ChatResponse;
const ContentPart = root.ContentPart;
const ToolCall = root.ToolCall;
const ToolSpec = root.ToolSpec;
const TokenUsage = root.TokenUsage;

/// Anthropic Claude API provider.
///
/// Supports:
/// - x-api-key authentication (standard API keys)
/// - Bearer token authentication (setup/OAuth tokens starting with sk-ant-oat01-)
/// - Custom base URLs for proxies/self-hosted endpoints
pub const AnthropicProvider = struct {
    credential: ?[]const u8,
    base_url: []const u8,
    allocator: std.mem.Allocator,

    const DEFAULT_BASE_URL = "https://api.anthropic.com";
    const API_VERSION = "2023-06-01";
    const DEFAULT_MAX_TOKENS: u32 = config_types.DEFAULT_MODEL_MAX_TOKENS;

    pub fn init(allocator: std.mem.Allocator, api_key: ?[]const u8, base_url: ?[]const u8) AnthropicProvider {
        const url = if (base_url) |u| trimTrailingSlash(u) else DEFAULT_BASE_URL;

        var credential: ?[]const u8 = null;
        if (api_key) |key| {
            const trimmed = std.mem.trim(u8, key, " \t\r\n");
            if (trimmed.len > 0) {
                credential = trimmed;
            }
        }

        return .{
            .credential = credential,
            .base_url = url,
            .allocator = allocator,
        };
    }

    fn trimTrailingSlash(s: []const u8) []const u8 {
        if (s.len > 0 and s[s.len - 1] == '/') {
            return s[0 .. s.len - 1];
        }
        return s;
    }

    /// Check if the credential is a setup/OAuth token (Bearer auth).
    pub fn isSetupToken(token: []const u8) bool {
        return std.mem.startsWith(u8, token, "sk-ant-oat01-");
    }

    /// Build the messages endpoint URL.
    pub fn messagesUrl(self: AnthropicProvider, allocator: std.mem.Allocator) ![]const u8 {
        return std.fmt.allocPrint(allocator, "{s}/v1/messages", .{self.base_url});
    }

    /// Build a simple chat request JSON body.
    pub fn buildSimpleRequestBody(
        allocator: std.mem.Allocator,
        system_prompt: ?[]const u8,
        message: []const u8,
        model: []const u8,
        temperature: f64,
    ) ![]const u8 {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        errdefer buf.deinit(allocator);

        try buf.appendSlice(allocator, "{\"model\":");
        try root.appendJsonString(&buf, allocator, model);
        try buf.appendSlice(allocator, ",\"max_tokens\":");
        var max_buf: [16]u8 = undefined;
        const max_str = std.fmt.bufPrint(&max_buf, "{d}", .{DEFAULT_MAX_TOKENS}) catch unreachable;
        try buf.appendSlice(allocator, max_str);

        if (system_prompt) |sys| {
            try buf.appendSlice(allocator, ",\"system\":");
            try root.appendJsonString(&buf, allocator, sys);
        }

        try buf.appendSlice(allocator, ",\"messages\":[{\"role\":\"user\",\"content\":");
        try root.appendJsonString(&buf, allocator, message);
        try buf.appendSlice(allocator, "}]");
        try appendTemperature(&buf, allocator, model, temperature);
        try buf.append(allocator, '}');

        return try buf.toOwnedSlice(allocator);
    }

    /// Build the authorization header value based on credential type.
    pub fn authHeaderValue(allocator: std.mem.Allocator, credential: []const u8) !AuthHeader {
        if (isSetupToken(credential)) {
            return .{
                .header_name = "authorization",
                .header_value = try std.fmt.allocPrint(allocator, "Bearer {s}", .{credential}),
                .needs_free = true,
            };
        } else {
            return .{
                .header_name = "x-api-key",
                .header_value = credential,
                .needs_free = false,
            };
        }
    }

    /// Parse text content from an Anthropic response body.
    pub fn parseTextResponse(allocator: std.mem.Allocator, body: []const u8) ![]const u8 {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
        defer parsed.deinit();
        const root_obj = parsed.value.object;

        if (error_classify.classifyKnownApiError(root_obj)) |kind| {
            const mapped_err = error_classify.kindToError(kind);
            var summary_buf: [1024]u8 = undefined;
            const summary = error_classify.summarizeKnownApiError(root_obj, &summary_buf) orelse @errorName(mapped_err);
            const sanitized = root.sanitizeApiError(allocator, summary) catch null;
            defer if (sanitized) |s| allocator.free(s);
            root.setLastApiErrorDetail("anthropic", sanitized orelse summary);
            return mapped_err;
        }

        if (root_obj.get("content")) |content_arr| {
            if (content_arr == .array) {
                for (content_arr.array.items) |block| {
                    const obj = block.object;
                    if (obj.get("type")) |kind| {
                        if (kind == .string and std.mem.eql(u8, kind.string, "text")) {
                            if (obj.get("text")) |text| {
                                if (text == .string) {
                                    return try allocator.dupe(u8, text.string);
                                }
                            }
                        }
                    }
                }
            }
        }

        return error.NoResponseContent;
    }

    /// Parse a native tool-calling response into ChatResponse.
    pub fn parseNativeResponse(allocator: std.mem.Allocator, body: []const u8) !ChatResponse {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
        defer parsed.deinit();
        const root_obj = parsed.value.object;

        if (error_classify.classifyKnownApiError(root_obj)) |kind| {
            const mapped_err = error_classify.kindToError(kind);
            var summary_buf: [1024]u8 = undefined;
            const summary = error_classify.summarizeKnownApiError(root_obj, &summary_buf) orelse @errorName(mapped_err);
            const sanitized = root.sanitizeApiError(allocator, summary) catch null;
            defer if (sanitized) |s| allocator.free(s);
            root.setLastApiErrorDetail("anthropic", sanitized orelse summary);
            return mapped_err;
        }

        var text_parts: std.ArrayListUnmanaged(u8) = .empty;
        defer text_parts.deinit(allocator);

        var thinking_parts: std.ArrayListUnmanaged(u8) = .empty;
        defer thinking_parts.deinit(allocator);

        var tool_calls_list: std.ArrayListUnmanaged(ToolCall) = .empty;

        if (root_obj.get("content")) |content_arr| {
            if (content_arr == .array) {
                for (content_arr.array.items) |block| {
                    const obj = block.object;
                    const kind = if (obj.get("type")) |t| (if (t == .string) t.string else "") else "";

                    if (std.mem.eql(u8, kind, "thinking")) {
                        if (obj.get("thinking")) |thinking| {
                            if (thinking == .string and thinking.string.len > 0) {
                                if (thinking_parts.items.len > 0) {
                                    try thinking_parts.append(allocator, '\n');
                                }
                                try thinking_parts.appendSlice(allocator, thinking.string);
                            }
                        }
                    } else if (std.mem.eql(u8, kind, "text")) {
                        if (obj.get("text")) |text| {
                            if (text == .string) {
                                const trimmed = std.mem.trim(u8, text.string, " \t\r\n");
                                if (trimmed.len > 0) {
                                    if (text_parts.items.len > 0) {
                                        try text_parts.append(allocator, '\n');
                                    }
                                    try text_parts.appendSlice(allocator, trimmed);
                                }
                            }
                        }
                    } else if (std.mem.eql(u8, kind, "tool_use")) {
                        const name = if (obj.get("name")) |n| (if (n == .string) n.string else "") else "";
                        if (name.len == 0) continue;

                        const id = if (obj.get("id")) |i| (if (i == .string) i.string else "unknown") else "unknown";

                        var arguments: []const u8 = "{}";
                        if (obj.get("input")) |input| {
                            arguments = try std.fmt.allocPrint(allocator, "{f}", .{std.json.fmt(input, .{})});
                        }

                        try tool_calls_list.append(allocator, .{
                            .id = try allocator.dupe(u8, id),
                            .name = try allocator.dupe(u8, name),
                            .arguments = arguments,
                        });
                    }
                }
            }
        }

        // Parse usage if present
        var usage = TokenUsage{};
        if (root_obj.get("usage")) |usage_obj| {
            if (usage_obj == .object) {
                if (usage_obj.object.get("input_tokens")) |v| {
                    if (v == .integer) usage.prompt_tokens = @intCast(v.integer);
                }
                if (usage_obj.object.get("output_tokens")) |v| {
                    if (v == .integer) usage.completion_tokens = @intCast(v.integer);
                }
                usage.total_tokens = usage.prompt_tokens + usage.completion_tokens;
            }
        }

        const model_str = if (root_obj.get("model")) |m| (if (m == .string) m.string else "") else "";
        const truncated = if (root_obj.get("stop_reason")) |sr|
            sr == .string and std.mem.eql(u8, sr.string, "max_tokens")
        else
            false;

        return .{
            .content = if (text_parts.items.len > 0) try text_parts.toOwnedSlice(allocator) else null,
            .reasoning_content = if (thinking_parts.items.len > 0) try thinking_parts.toOwnedSlice(allocator) else null,
            .tool_calls = try tool_calls_list.toOwnedSlice(allocator),
            .usage = usage,
            .model = try allocator.dupe(u8, model_str),
            .truncated = truncated,
        };
    }

    /// Create a Provider interface from this AnthropicProvider.
    pub fn provider(self: *AnthropicProvider) Provider {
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
        .stream_chat = streamChatImpl,
        .supports_streaming = supportsStreamingImpl,
    };

    fn chatWithSystemImpl(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        system_prompt: ?[]const u8,
        message: []const u8,
        model: []const u8,
        temperature: f64,
    ) anyerror![]const u8 {
        const self: *AnthropicProvider = @ptrCast(@alignCast(ptr));
        const credential = self.credential orelse return error.CredentialsNotSet;
        const is_oauth = isSetupToken(credential);

        // URL: stack-allocated (base_url + path is bounded)
        var url_buf: [2048]u8 = undefined;
        const url = if (is_oauth)
            std.fmt.bufPrint(&url_buf, "{s}/v1/messages?beta=true", .{self.base_url}) catch return error.AnthropicApiError
        else
            std.fmt.bufPrint(&url_buf, "{s}/v1/messages", .{self.base_url}) catch return error.AnthropicApiError;

        const body = try buildSimpleRequestBody(allocator, system_prompt, message, model, temperature);
        defer allocator.free(body);

        // Build auth header directly on stack (avoids intermediate heap alloc)
        var auth_hdr_buf: [512]u8 = undefined;
        const auth_hdr = if (is_oauth)
            std.fmt.bufPrint(&auth_hdr_buf, "authorization: Bearer {s}", .{credential}) catch return error.AnthropicApiError
        else
            std.fmt.bufPrint(&auth_hdr_buf, "x-api-key: {s}", .{credential}) catch return error.AnthropicApiError;

        var version_hdr_buf: [64]u8 = undefined;
        const version_hdr = std.fmt.bufPrint(&version_hdr_buf, "anthropic-version: {s}", .{API_VERSION}) catch return error.AnthropicApiError;

        var headers_buf: [4][]const u8 = undefined;
        var hdr_count: usize = 0;
        headers_buf[hdr_count] = auth_hdr;
        hdr_count += 1;
        headers_buf[hdr_count] = version_hdr;
        hdr_count += 1;
        if (is_oauth) {
            headers_buf[hdr_count] = "anthropic-beta: oauth-2025-04-20";
            hdr_count += 1;
            headers_buf[hdr_count] = "User-Agent: claude-cli/2.1.2 (external, cli)";
            hdr_count += 1;
        }

        const resp_body = root.curlPostTimed(allocator, url, body, headers_buf[0..hdr_count], 0) catch |err| return root.preserveCurlTransportError(err, error.AnthropicApiError);
        defer allocator.free(resp_body);

        return parseTextResponse(allocator, resp_body);
    }

    fn chatImpl(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        request: ChatRequest,
        model: []const u8,
        temperature: f64,
    ) anyerror!ChatResponse {
        const self: *AnthropicProvider = @ptrCast(@alignCast(ptr));
        const credential = self.credential orelse return error.CredentialsNotSet;
        const is_oauth = isSetupToken(credential);

        // URL: stack-allocated (base_url + path is bounded)
        var url_buf: [2048]u8 = undefined;
        const url = if (is_oauth)
            std.fmt.bufPrint(&url_buf, "{s}/v1/messages?beta=true", .{self.base_url}) catch return error.AnthropicApiError
        else
            std.fmt.bufPrint(&url_buf, "{s}/v1/messages", .{self.base_url}) catch return error.AnthropicApiError;

        const body = try buildChatRequestBody(allocator, request, model, temperature);
        defer allocator.free(body);

        // Build auth header directly on stack (avoids intermediate heap alloc)
        var auth_hdr_buf: [512]u8 = undefined;
        const auth_hdr = if (is_oauth)
            std.fmt.bufPrint(&auth_hdr_buf, "authorization: Bearer {s}", .{credential}) catch return error.AnthropicApiError
        else
            std.fmt.bufPrint(&auth_hdr_buf, "x-api-key: {s}", .{credential}) catch return error.AnthropicApiError;

        var version_hdr_buf: [64]u8 = undefined;
        const version_hdr = std.fmt.bufPrint(&version_hdr_buf, "anthropic-version: {s}", .{API_VERSION}) catch return error.AnthropicApiError;

        var headers_buf: [4][]const u8 = undefined;
        var hdr_count: usize = 0;
        headers_buf[hdr_count] = auth_hdr;
        hdr_count += 1;
        headers_buf[hdr_count] = version_hdr;
        hdr_count += 1;
        if (is_oauth) {
            headers_buf[hdr_count] = "anthropic-beta: oauth-2025-04-20";
            hdr_count += 1;
            headers_buf[hdr_count] = "User-Agent: claude-cli/2.1.2 (external, cli)";
            hdr_count += 1;
        }

        const resp_body = root.curlPostTimed(allocator, url, body, headers_buf[0..hdr_count], request.timeout_secs) catch |err| return root.preserveCurlTransportError(err, error.AnthropicApiError);
        defer allocator.free(resp_body);

        return parseNativeResponse(allocator, resp_body);
    }

    fn supportsNativeToolsImpl(_: *anyopaque) bool {
        return true;
    }

    fn supportsVisionImpl(_: *anyopaque) bool {
        return true;
    }

    fn getNameImpl(_: *anyopaque) []const u8 {
        return "Anthropic";
    }

    fn deinitImpl(_: *anyopaque) void {}

    fn supportsStreamingImpl(_: *anyopaque) bool {
        return true;
    }

    fn streamChatImpl(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        request: ChatRequest,
        model: []const u8,
        temperature: f64,
        callback: root.StreamCallback,
        callback_ctx: *anyopaque,
    ) anyerror!root.StreamChatResult {
        const self: *AnthropicProvider = @ptrCast(@alignCast(ptr));
        const credential = self.credential orelse return error.CredentialsNotSet;

        var url_buf: [2048]u8 = undefined;
        const url = std.fmt.bufPrint(&url_buf, "{s}/v1/messages", .{self.base_url}) catch return error.AnthropicApiError;

        const body = try buildStreamingChatRequestBody(allocator, request, model, temperature);
        defer allocator.free(body);

        // Build auth header directly on stack
        const is_oauth = isSetupToken(credential);
        var auth_hdr_buf: [512]u8 = undefined;
        const auth_hdr = if (is_oauth)
            std.fmt.bufPrint(&auth_hdr_buf, "authorization: Bearer {s}", .{credential}) catch return error.AnthropicApiError
        else
            std.fmt.bufPrint(&auth_hdr_buf, "x-api-key: {s}", .{credential}) catch return error.AnthropicApiError;

        var version_hdr_buf: [64]u8 = undefined;
        const version_hdr = std.fmt.bufPrint(&version_hdr_buf, "anthropic-version: {s}", .{API_VERSION}) catch return error.AnthropicApiError;

        // Build headers array (up to 4: auth, version, optional beta, optional user-agent)
        var headers_buf: [4][]const u8 = undefined;
        var hdr_count: usize = 0;
        headers_buf[hdr_count] = auth_hdr;
        hdr_count += 1;
        headers_buf[hdr_count] = version_hdr;
        hdr_count += 1;
        if (isSetupToken(credential)) {
            headers_buf[hdr_count] = "anthropic-beta: oauth-2025-04-20";
            hdr_count += 1;
        }

        return sse.curlStreamAnthropic(allocator, url, body, headers_buf[0..hdr_count], callback, callback_ctx) catch |err| {
            if (err == error.CurlWaitError or err == error.CurlFailed) {
                log.warn("Anthropic streaming failed with {}; falling back to non-streaming response", .{err});
                var fallback = try chatImpl(ptr, allocator, request, model, temperature);
                return root.emitChatResponseAsStream(allocator, &fallback, callback, callback_ctx);
            }
            return err;
        };
    }
};

/// Serialize a single message's content field in Anthropic format.
/// Plain text → JSON string, multimodal → content array with type:text / type:image blocks.
fn serializeAnthropicContent(buf: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, msg: ChatMessage) !void {
    if (msg.content_parts) |parts| {
        try buf.append(allocator, '[');
        for (parts, 0..) |part, j| {
            if (j > 0) try buf.append(allocator, ',');
            switch (part) {
                .text => |text| {
                    try buf.appendSlice(allocator, "{\"type\":\"text\",\"text\":");
                    try root.appendJsonString(buf, allocator, text);
                    try buf.append(allocator, '}');
                },
                .image_url => |img| {
                    try buf.appendSlice(allocator, "{\"type\":\"image\",\"source\":{\"type\":\"url\",\"url\":");
                    try root.appendJsonString(buf, allocator, img.url);
                    try buf.appendSlice(allocator, "}}");
                },
                .image_base64 => |img| {
                    try buf.appendSlice(allocator, "{\"type\":\"image\",\"source\":{\"type\":\"base64\",\"media_type\":");
                    try root.appendJsonString(buf, allocator, img.media_type);
                    try buf.appendSlice(allocator, ",\"data\":");
                    try root.appendJsonString(buf, allocator, img.data);
                    try buf.appendSlice(allocator, "}}");
                },
            }
        }
        try buf.append(allocator, ']');
    } else {
        try root.appendJsonString(buf, allocator, msg.content);
    }
}

/// Build a full chat request JSON body from a ChatRequest (Anthropic messages format).
/// System messages are extracted and placed in the top-level "system" field.
/// User/assistant/tool messages go in the "messages" array.
fn buildChatRequestBody(
    allocator: std.mem.Allocator,
    request: ChatRequest,
    model: []const u8,
    temperature: f64,
) ![]const u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);

    // Extract system prompt (Anthropic puts it top-level, not in messages array)
    var system_prompt: ?[]const u8 = null;
    for (request.messages) |msg| {
        if (msg.role == .system) {
            system_prompt = msg.content;
            break;
        }
    }

    try buf.appendSlice(allocator, "{\"model\":\"");
    try buf.appendSlice(allocator, model);
    try buf.appendSlice(allocator, "\",\"max_tokens\":");
    const max_tokens = request.max_tokens orelse AnthropicProvider.DEFAULT_MAX_TOKENS;
    var max_buf: [16]u8 = undefined;
    const max_str = std.fmt.bufPrint(&max_buf, "{d}", .{max_tokens}) catch return error.AnthropicApiError;
    try buf.appendSlice(allocator, max_str);

    if (system_prompt) |sys| {
        try buf.appendSlice(allocator, ",\"system\":");
        try root.appendJsonString(&buf, allocator, sys);
    }

    try buf.appendSlice(allocator, ",\"messages\":[");
    var count: usize = 0;
    for (request.messages) |msg| {
        if (msg.role == .system) continue;
        if (count > 0) try buf.append(allocator, ',');
        count += 1;
        // Anthropic only supports "user" and "assistant" roles in messages
        const role_str: []const u8 = switch (msg.role) {
            .user, .tool => "user",
            .assistant => "assistant",
            .system => unreachable,
        };
        try buf.appendSlice(allocator, "{\"role\":\"");
        try buf.appendSlice(allocator, role_str);
        try buf.appendSlice(allocator, "\",\"content\":");
        try serializeAnthropicContent(&buf, allocator, msg);
        try buf.append(allocator, '}');
    }

    try buf.append(allocator, ']');
    try appendTemperature(&buf, allocator, model, temperature);

    if (request.tools) |tools| {
        if (tools.len > 0) {
            try buf.appendSlice(allocator, ",\"tools\":");
            try root.convertToolsAnthropic(&buf, allocator, tools);
        }
    }
    try appendAnthropicThinkingConfig(&buf, allocator, max_tokens, request.reasoning_effort);

    try buf.append(allocator, '}');
    return try buf.toOwnedSlice(allocator);
}

/// Build a streaming chat request JSON body (same as buildChatRequestBody but with "stream":true).
fn buildStreamingChatRequestBody(
    allocator: std.mem.Allocator,
    request: ChatRequest,
    model: []const u8,
    temperature: f64,
) ![]const u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);

    // Extract system prompt (Anthropic puts it top-level, not in messages array)
    var system_prompt: ?[]const u8 = null;
    for (request.messages) |msg| {
        if (msg.role == .system) {
            system_prompt = msg.content;
            break;
        }
    }

    try buf.appendSlice(allocator, "{\"model\":\"");
    try buf.appendSlice(allocator, model);
    try buf.appendSlice(allocator, "\",\"max_tokens\":");
    const max_tokens = request.max_tokens orelse AnthropicProvider.DEFAULT_MAX_TOKENS;
    var max_buf2: [16]u8 = undefined;
    const max_str = std.fmt.bufPrint(&max_buf2, "{d}", .{max_tokens}) catch return error.AnthropicApiError;
    try buf.appendSlice(allocator, max_str);

    if (system_prompt) |sys| {
        try buf.appendSlice(allocator, ",\"system\":");
        try root.appendJsonString(&buf, allocator, sys);
    }

    try buf.appendSlice(allocator, ",\"messages\":[");
    var count: usize = 0;
    for (request.messages) |msg| {
        if (msg.role == .system) continue;
        if (count > 0) try buf.append(allocator, ',');
        count += 1;
        const role_str: []const u8 = switch (msg.role) {
            .user, .tool => "user",
            .assistant => "assistant",
            .system => unreachable,
        };
        try buf.appendSlice(allocator, "{\"role\":\"");
        try buf.appendSlice(allocator, role_str);
        try buf.appendSlice(allocator, "\",\"content\":");
        try serializeAnthropicContent(&buf, allocator, msg);
        try buf.append(allocator, '}');
    }

    try buf.append(allocator, ']');
    try appendTemperature(&buf, allocator, model, temperature);

    if (request.tools) |tools| {
        if (tools.len > 0) {
            try buf.appendSlice(allocator, ",\"tools\":");
            try root.convertToolsAnthropic(&buf, allocator, tools);
        }
    }
    try appendAnthropicThinkingConfig(&buf, allocator, max_tokens, request.reasoning_effort);

    try buf.appendSlice(allocator, ",\"stream\":true}");
    return try buf.toOwnedSlice(allocator);
}

/// Whether `model` still accepts the `temperature` sampling field.
/// Anthropic rejects it with HTTP 400 ("`temperature` is deprecated for this
/// model") from Opus 4.7 onward (measured 2026-11-30: Opus 4.7/4.8/5/5.5,
/// Sonnet 5/5.5, Haiku 5.5, Fable 5.2 reject; Claude 3.x and the 4.0-4.6
/// generation accept). An unknown Claude id is assumed to be newer and gets
/// no temperature. Non-Claude ids (MiniMax, GLM behind an anthropic-custom
/// base URL) keep it.
pub fn acceptsTemperature(model: []const u8) bool {
    var buf: [128]u8 = undefined;
    const id = canonicalClaudeId(model, &buf) orelse return true;
    // The old naming put the generation first: claude-2.1, claude-3-5-sonnet,
    // claude-instant-1.2.
    const after = id["claude-".len..];
    if (after.len > 0 and std.ascii.isDigit(after[0])) return true;
    if (std.mem.startsWith(u8, after, "instant")) return true;
    const families = [_][]const u8{ "claude-opus-4", "claude-sonnet-4", "claude-haiku-4" };
    for (families) |fam| {
        if (!std.mem.startsWith(u8, id, fam)) continue;
        const rest = id[fam.len..];
        if (rest.len == 0) return true; // claude-opus-4
        if (rest[0] != '-') return false;
        var it = std.mem.splitScalar(u8, rest[1..], '-');
        const seg = it.first();
        if (seg.len == 8) return true; // dated 4.0 snapshot, e.g. claude-opus-4-20250514
        return seg.len == 1 and seg[0] >= '0' and seg[0] <= '6';
    }
    return false;
}

/// The first-party Claude id inside `model`, lower-cased and with version
/// dots as dashes, or null when `model` does not name a Claude model.
/// Gateways and clouds wrap the same id: `anthropic/claude-sonnet-4.6`,
/// Bedrock's `us.anthropic.claude-opus-4-6-v1:0`, Vertex's `...@date`, and
/// Claude Code's `[1m]` context suffix.
fn canonicalClaudeId(model: []const u8, buf: *[128]u8) ?[]const u8 {
    var s = model;
    if (std.mem.lastIndexOfScalar(u8, s, '/')) |i| s = s[i + 1 ..];
    if (std.mem.indexOfAny(u8, s, "[@:")) |i| s = s[0..i];
    if (s.len > buf.len) return null;
    for (s, 0..) |c, i| buf[i] = if (c == '.') '-' else std.ascii.toLower(c);
    const lowered = buf[0..s.len];
    const at = std.mem.indexOf(u8, lowered, "claude-") orelse return null;
    // Only a cloud's own qualifier may precede the id; `myclaude-x` is not Claude.
    if (at != 0 and !std.mem.endsWith(u8, lowered[0..at], "anthropic-")) return null;
    return lowered[at..];
}

fn appendTemperature(
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    model: []const u8,
    temperature: f64,
) !void {
    if (!acceptsTemperature(model)) return;
    try buf.appendSlice(allocator, ",\"temperature\":");
    var temp_buf: [16]u8 = undefined;
    const temp_str = std.fmt.bufPrint(&temp_buf, "{d:.2}", .{temperature}) catch return error.AnthropicApiError;
    try buf.appendSlice(allocator, temp_str);
}

fn appendAnthropicThinkingConfig(
    buf: *std.ArrayListUnmanaged(u8),
    allocator: std.mem.Allocator,
    max_tokens: u32,
    reasoning_effort: ?[]const u8,
) !void {
    const effort = root.normalizeOpenAiReasoningEffort(reasoning_effort) orelse return;
    if (std.ascii.eqlIgnoreCase(effort, "none")) {
        // Explicitly requested: turn thinking off (some compatible endpoints
        // ignore budget_tokens, so this is the only reliable lever). Unset
        // (null, handled above) leaves the provider default untouched.
        try buf.appendSlice(allocator, ",\"thinking\":{\"type\":\"disabled\"}");
        return;
    }

    // Anthropic extended thinking requires a budget. Keep a conservative floor
    // and never exceed output budget.
    const budget: u32 = if (std.ascii.eqlIgnoreCase(effort, "low"))
        @min(max_tokens, 1024)
    else if (std.ascii.eqlIgnoreCase(effort, "medium"))
        @min(max_tokens, 4096)
    else
        @min(max_tokens, 8192);

    try buf.appendSlice(allocator, ",\"thinking\":{\"type\":\"enabled\",\"budget_tokens\":");
    var budget_buf: [16]u8 = undefined;
    const budget_str = std.fmt.bufPrint(&budget_buf, "{d}", .{budget}) catch return error.AnthropicApiError;
    try buf.appendSlice(allocator, budget_str);
    try buf.append(allocator, '}');
}

pub const AuthHeader = struct {
    header_name: []const u8,
    header_value: []const u8,
    needs_free: bool,
};

// ════════════════════════════════════════════════════════════════════════════
// Tests
// ════════════════════════════════════════════════════════════════════════════

test "creates with empty key" {
    const p = AnthropicProvider.init(std.testing.allocator, "", null);
    try std.testing.expect(p.credential == null);
}

test "creates with whitespace key" {
    const p = AnthropicProvider.init(std.testing.allocator, "  sk-ant-test123  ", null);
    try std.testing.expectEqualStrings("sk-ant-test123", p.credential.?);
}

test "creates with custom base url" {
    const p = AnthropicProvider.init(std.testing.allocator, "sk-ant-test", "https://api.example.com");
    try std.testing.expectEqualStrings("https://api.example.com", p.base_url);
    try std.testing.expectEqualStrings("sk-ant-test", p.credential.?);
}

test "custom base url trims trailing slash" {
    const p = AnthropicProvider.init(std.testing.allocator, null, "https://api.example.com/");
    try std.testing.expectEqualStrings("https://api.example.com", p.base_url);
}

test "default base url when none provided" {
    const p = AnthropicProvider.init(std.testing.allocator, null, null);
    try std.testing.expectEqualStrings("https://api.anthropic.com", p.base_url);
}

test "setup token detection works" {
    try std.testing.expect(AnthropicProvider.isSetupToken("sk-ant-oat01-abcdef"));
    try std.testing.expect(!AnthropicProvider.isSetupToken("sk-ant-api-key"));
}

test "messages url is correct" {
    const p = AnthropicProvider.init(std.testing.allocator, null, null);
    const url = try p.messagesUrl(std.testing.allocator);
    defer std.testing.allocator.free(url);
    try std.testing.expectEqualStrings("https://api.anthropic.com/v1/messages", url);
}

test "messages url with custom base" {
    const p = AnthropicProvider.init(std.testing.allocator, null, "https://proxy.example.com");
    const url = try p.messagesUrl(std.testing.allocator);
    defer std.testing.allocator.free(url);
    try std.testing.expectEqualStrings("https://proxy.example.com/v1/messages", url);
}

test "auth header for regular key" {
    const auth = try AnthropicProvider.authHeaderValue(std.testing.allocator, "sk-ant-regular-key");
    defer if (auth.needs_free) std.testing.allocator.free(auth.header_value);
    try std.testing.expectEqualStrings("x-api-key", auth.header_name);
    try std.testing.expectEqualStrings("sk-ant-regular-key", auth.header_value);
    try std.testing.expect(!auth.needs_free);
}

test "auth header for setup token" {
    const auth = try AnthropicProvider.authHeaderValue(std.testing.allocator, "sk-ant-oat01-mytoken");
    defer if (auth.needs_free) std.testing.allocator.free(auth.header_value);
    try std.testing.expectEqualStrings("authorization", auth.header_name);
    try std.testing.expectEqualStrings("Bearer sk-ant-oat01-mytoken", auth.header_value);
    try std.testing.expect(auth.needs_free);
}

test "buildSimpleRequestBody without system prompt" {
    const body = try AnthropicProvider.buildSimpleRequestBody(
        std.testing.allocator,
        null,
        "hello",
        "claude-3-opus",
        0.7,
    );
    defer std.testing.allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "claude-3-opus") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "hello") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "system") == null);
}

test "buildSimpleRequestBody with system prompt" {
    const body = try AnthropicProvider.buildSimpleRequestBody(
        std.testing.allocator,
        "You are helpful",
        "hello",
        "claude-3-opus",
        0.7,
    );
    defer std.testing.allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "system") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "You are helpful") != null);
}

test "buildSimpleRequestBody escapes quotes and newlines in message" {
    const allocator = std.testing.allocator;
    const system_prompt = "sys with \"quote\"";
    const message = "say \"hello\"\nand bye";

    const body = try AnthropicProvider.buildSimpleRequestBody(
        allocator,
        system_prompt,
        message,
        "claude-3-opus",
        0.7,
    );
    defer allocator.free(body);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    const root_obj = parsed.value.object;
    const system_val = root_obj.get("system").?;
    try std.testing.expect(system_val == .string);
    try std.testing.expectEqualStrings(system_prompt, system_val.string);

    const messages_val = root_obj.get("messages").?;
    try std.testing.expect(messages_val == .array);
    try std.testing.expectEqual(@as(usize, 1), messages_val.array.items.len);

    const content_val = messages_val.array.items[0].object.get("content").?;
    try std.testing.expect(content_val == .string);
    try std.testing.expectEqualStrings(message, content_val.string);
}

test "parseTextResponse extracts text" {
    const body =
        \\{"content":[{"type":"text","text":"Hello there!"}]}
    ;
    const result = try AnthropicProvider.parseTextResponse(std.testing.allocator, body);
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("Hello there!", result);
}

test "parseTextResponse empty content fails" {
    const body =
        \\{"content":[]}
    ;
    try std.testing.expectError(error.NoResponseContent, AnthropicProvider.parseTextResponse(std.testing.allocator, body));
}

test "parseTextResponse null content fails" {
    // Regression: provider response parsing must tolerate `"content": null`.
    const body =
        \\{"content":null}
    ;
    try std.testing.expectError(error.NoResponseContent, AnthropicProvider.parseTextResponse(std.testing.allocator, body));
}

test "parseTextResponse classifies rate-limit errors" {
    const body =
        \\{"error":{"type":"rate_limit_error","message":"Too many requests","status":429}}
    ;
    try std.testing.expectError(error.RateLimited, AnthropicProvider.parseTextResponse(std.testing.allocator, body));
}

test "parseNativeResponse with text and tool_use" {
    const body =
        \\{"content":[{"type":"text","text":"Let me check"},{"type":"tool_use","id":"call_1","name":"shell","input":{"cmd":"ls"}}],"usage":{"input_tokens":10,"output_tokens":20},"model":"claude-3-opus"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c| std.testing.allocator.free(c);
        for (response.tool_calls) |tc| {
            std.testing.allocator.free(tc.id);
            std.testing.allocator.free(tc.name);
            std.testing.allocator.free(tc.arguments);
        }
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expectEqualStrings("Let me check", response.content.?);
    try std.testing.expect(response.tool_calls.len == 1);
    try std.testing.expectEqualStrings("shell", response.tool_calls[0].name);
    try std.testing.expect(response.usage.prompt_tokens == 10);
    try std.testing.expect(response.usage.completion_tokens == 20);
    try std.testing.expect(response.usage.total_tokens == 30);
}

test "supportsNativeTools returns true" {
    var p = AnthropicProvider.init(std.testing.allocator, "key", null);
    const prov = p.provider();
    try std.testing.expect(prov.supportsNativeTools());
}

test "parseTextResponse multiple blocks returns first text" {
    const body =
        \\{"content":[{"type":"text","text":"First"},{"type":"text","text":"Second"}]}
    ;
    const result = try AnthropicProvider.parseTextResponse(std.testing.allocator, body);
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("First", result);
}

test "parseNativeResponse text only no tool calls" {
    const body =
        \\{"content":[{"type":"text","text":"Just text"}],"model":"claude-3-opus"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expectEqualStrings("Just text", response.content.?);
    try std.testing.expect(response.tool_calls.len == 0);
}

test "parseNativeResponse tool_use only no text" {
    const body =
        \\{"content":[{"type":"tool_use","id":"call_2","name":"read_file","input":{"path":"a.txt"}}],"model":"claude-3-opus"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        for (response.tool_calls) |tc| {
            std.testing.allocator.free(tc.id);
            std.testing.allocator.free(tc.name);
            std.testing.allocator.free(tc.arguments);
        }
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expect(response.content == null);
    try std.testing.expect(response.tool_calls.len == 1);
    try std.testing.expectEqualStrings("read_file", response.tool_calls[0].name);
    try std.testing.expectEqualStrings("call_2", response.tool_calls[0].id);
}

test "parseNativeResponse empty content array" {
    const body =
        \\{"content":[],"model":"claude-3"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expect(response.content == null);
    try std.testing.expect(response.tool_calls.len == 0);
}

test "parseNativeResponse null content does not crash" {
    // Regression: provider response parsing must tolerate `"content": null`.
    const body =
        \\{"content":null,"model":"claude-3"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expect(response.content == null);
    try std.testing.expectEqual(@as(usize, 0), response.tool_calls.len);
    try std.testing.expectEqualStrings("claude-3", response.model);
}

test "parseNativeResponse skips tool_use with empty name" {
    const body =
        \\{"content":[{"type":"tool_use","id":"call_x","name":"","input":{}}],"model":"claude-3"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expect(response.tool_calls.len == 0);
}

test "parseNativeResponse multiple tool calls" {
    const body =
        \\{"content":[{"type":"tool_use","id":"c1","name":"shell","input":{"cmd":"ls"}},{"type":"tool_use","id":"c2","name":"read","input":{"path":"x"}}],"model":"claude-3"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        for (response.tool_calls) |tc| {
            std.testing.allocator.free(tc.id);
            std.testing.allocator.free(tc.name);
            std.testing.allocator.free(tc.arguments);
        }
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expect(response.tool_calls.len == 2);
    try std.testing.expectEqualStrings("shell", response.tool_calls[0].name);
    try std.testing.expectEqualStrings("read", response.tool_calls[1].name);
}

test "parseNativeResponse model field extracted" {
    const body =
        \\{"content":[{"type":"text","text":"Hi"}],"model":"claude-sonnet-4-20250514"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expectEqualStrings("claude-sonnet-4-20250514", response.model);
}

test "parseNativeResponse trims whitespace text" {
    const body =
        \\{"content":[{"type":"text","text":"  trimmed  "}],"model":"m"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expectEqualStrings("trimmed", response.content.?);
}

test "parseNativeResponse skips whitespace-only text blocks" {
    const body =
        \\{"content":[{"type":"text","text":"   "}],"model":"m"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expect(response.content == null);
}

test "provider getName returns Anthropic" {
    var p = AnthropicProvider.init(std.testing.allocator, "key", null);
    const prov = p.provider();
    try std.testing.expectEqualStrings("Anthropic", prov.getName());
}

test "parseNativeResponse thinking block populates reasoning_content" {
    const body =
        \\{"content":[{"type":"thinking","thinking":"I should reason carefully"},{"type":"text","text":"Here is my answer"}],"model":"claude-opus-4-5-20250514"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        if (response.reasoning_content) |rc| std.testing.allocator.free(rc);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expectEqualStrings("Here is my answer", response.content.?);
    try std.testing.expectEqualStrings("I should reason carefully", response.reasoning_content.?);
}

test "parseNativeResponse thinking block only no visible text" {
    const body =
        \\{"content":[{"type":"thinking","thinking":"silent reasoning"}],"model":"m"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        if (response.reasoning_content) |rc| std.testing.allocator.free(rc);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expect(response.content == null);
    try std.testing.expectEqualStrings("silent reasoning", response.reasoning_content.?);
}

test "parseNativeResponse flags a max_tokens stop" {
    const allocator = std.testing.allocator;
    const truncated_body =
        \\{"content":[{"type":"text","text":"["}],"stop_reason":"max_tokens","model":"m"}
    ;
    const truncated = try AnthropicProvider.parseNativeResponse(allocator, truncated_body);
    defer {
        if (truncated.content) |c_val| allocator.free(c_val);
        allocator.free(truncated.tool_calls);
        allocator.free(truncated.model);
    }
    try std.testing.expectEqualStrings("[", truncated.content.?);
    try std.testing.expect(truncated.truncated);

    const complete_body =
        \\{"content":[{"type":"text","text":"["}],"stop_reason":"end_turn","model":"m"}
    ;
    const complete = try AnthropicProvider.parseNativeResponse(allocator, complete_body);
    defer {
        if (complete.content) |c_val| allocator.free(c_val);
        allocator.free(complete.tool_calls);
        allocator.free(complete.model);
    }
    try std.testing.expect(!complete.truncated);
}

test "parseNativeResponse usage missing defaults to zero" {
    const body =
        \\{"content":[{"type":"text","text":"Hi"}],"model":"m"}
    ;
    const response = try AnthropicProvider.parseNativeResponse(std.testing.allocator, body);
    defer {
        if (response.content) |c_val| std.testing.allocator.free(c_val);
        std.testing.allocator.free(response.tool_calls);
        std.testing.allocator.free(response.model);
    }
    try std.testing.expect(response.usage.prompt_tokens == 0);
    try std.testing.expect(response.usage.completion_tokens == 0);
    try std.testing.expect(response.usage.total_tokens == 0);
}

// ── Streaming Tests ─────────────────────────────────────────────

test "buildStreamingChatRequestBody contains stream true" {
    const allocator = std.testing.allocator;
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const req = root.ChatRequest{ .messages = &msgs };
    const body = try buildStreamingChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"stream\":true") != null);
}

test "buildChatRequestBody defaults max_tokens to runtime fallback" {
    const allocator = std.testing.allocator;
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const req = root.ChatRequest{ .messages = &msgs };
    const body = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();
    const max_tokens = parsed.value.object.get("max_tokens").?;
    try std.testing.expect(max_tokens == .integer);
    try std.testing.expectEqual(@as(i64, config_types.DEFAULT_MODEL_MAX_TOKENS), max_tokens.integer);
}

test "buildChatRequestBody emits thinking config when reasoning_effort is set" {
    const allocator = std.testing.allocator;
    const msgs = [_]ChatMessage{
        .{ .role = .user, .content = "hello" },
    };
    const req = ChatRequest{
        .messages = &msgs,
        .reasoning_effort = "high",
    };

    const body = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);

    try std.testing.expect(std.mem.indexOf(u8, body, "\"thinking\":{\"type\":\"enabled\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"budget_tokens\":") != null);
}

test "buildChatRequestBody low effort with max_tokens 32000 gives a 1024 thinking budget" {
    const allocator = std.testing.allocator;
    const msgs = [_]ChatMessage{
        .{ .role = .user, .content = "hello" },
    };
    const req = ChatRequest{
        .messages = &msgs,
        .max_tokens = 32000,
        .reasoning_effort = "low",
    };

    const body = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);

    try std.testing.expect(std.mem.indexOf(u8, body, "\"thinking\":{\"type\":\"enabled\",\"budget_tokens\":1024}") != null);
}

test "reasoning_effort none disables thinking in both request builders" {
    const allocator = std.testing.allocator;
    const msgs = [_]ChatMessage{
        .{ .role = .user, .content = "hello" },
    };
    const req = ChatRequest{
        .messages = &msgs,
        .reasoning_effort = "none",
    };

    const body = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"thinking\":{\"type\":\"disabled\"}") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "budget_tokens") == null);

    const sbody = try buildStreamingChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(sbody);
    try std.testing.expect(std.mem.indexOf(u8, sbody, "\"thinking\":{\"type\":\"disabled\"}") != null);
    try std.testing.expect(std.mem.indexOf(u8, sbody, "budget_tokens") == null);
}

test "unset reasoning_effort emits no thinking key in either request builder" {
    const allocator = std.testing.allocator;
    const msgs = [_]ChatMessage{
        .{ .role = .user, .content = "hello" },
    };
    const req = ChatRequest{ .messages = &msgs };

    const body = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"thinking\"") == null);

    const sbody = try buildStreamingChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(sbody);
    try std.testing.expect(std.mem.indexOf(u8, sbody, "\"thinking\"") == null);
}

test "buildStreamingChatRequestBody contains same messages as non-streaming" {
    const allocator = std.testing.allocator;
    const msgs = [_]root.ChatMessage{
        root.ChatMessage.system("Be helpful"),
        root.ChatMessage.user("hello"),
    };
    const req = root.ChatRequest{ .messages = &msgs };
    const streaming = try buildStreamingChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(streaming);
    const blocking = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(blocking);
    // Both should contain the model and message content
    try std.testing.expect(std.mem.indexOf(u8, streaming, "claude-3-opus") != null);
    try std.testing.expect(std.mem.indexOf(u8, streaming, "hello") != null);
    try std.testing.expect(std.mem.indexOf(u8, streaming, "Be helpful") != null);
    // Non-streaming should NOT have stream:true
    try std.testing.expect(std.mem.indexOf(u8, blocking, "\"stream\":true") == null);
}

test "supportsStreamingImpl returns true" {
    var p = AnthropicProvider.init(std.testing.allocator, "key", null);
    const prov = p.provider();
    try std.testing.expect(prov.supportsStreaming());
}

test "vtable stream_chat is not null" {
    try std.testing.expect(AnthropicProvider.vtable.stream_chat != null);
}

test "vtable supports_streaming is not null" {
    try std.testing.expect(AnthropicProvider.vtable.supports_streaming != null);
}

// ── Multimodal Serialization Tests ──────────────────────────────

test "buildChatRequestBody without content_parts serializes plain string" {
    const allocator = std.testing.allocator;
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("plain text")};
    const req = root.ChatRequest{ .messages = &msgs };
    const body = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    const messages = parsed.value.object.get("messages").?.array;
    const content = messages.items[0].object.get("content").?;
    try std.testing.expect(content == .string);
    try std.testing.expectEqualStrings("plain text", content.string);
}

test "buildChatRequestBody with base64 image serializes Anthropic format" {
    const allocator = std.testing.allocator;
    const parts = [_]root.ContentPart{
        root.makeTextPart("What is this?"),
        root.makeBase64ImagePart("iVBORw0KGgo=", "image/png"),
    };
    const msgs = [_]root.ChatMessage{.{
        .role = .user,
        .content = "",
        .content_parts = &parts,
    }};
    const req = root.ChatRequest{ .messages = &msgs };
    const body = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    const messages = parsed.value.object.get("messages").?.array;
    const content = messages.items[0].object.get("content").?;
    try std.testing.expect(content == .array);
    try std.testing.expect(content.array.items.len == 2);

    // First part: text
    const text_part = content.array.items[0].object;
    try std.testing.expectEqualStrings("text", text_part.get("type").?.string);
    try std.testing.expectEqualStrings("What is this?", text_part.get("text").?.string);

    // Second part: image with base64 source
    const img_part = content.array.items[1].object;
    try std.testing.expectEqualStrings("image", img_part.get("type").?.string);
    const source = img_part.get("source").?.object;
    try std.testing.expectEqualStrings("base64", source.get("type").?.string);
    try std.testing.expectEqualStrings("image/png", source.get("media_type").?.string);
    try std.testing.expectEqualStrings("iVBORw0KGgo=", source.get("data").?.string);
}

test "buildChatRequestBody with image URL serializes Anthropic URL source" {
    const allocator = std.testing.allocator;
    const parts = [_]root.ContentPart{
        root.makeImageUrlPart("https://example.com/photo.jpg"),
    };
    const msgs = [_]root.ChatMessage{.{
        .role = .user,
        .content = "",
        .content_parts = &parts,
    }};
    const req = root.ChatRequest{ .messages = &msgs };
    const body = try buildChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);

    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    const messages = parsed.value.object.get("messages").?.array;
    const content = messages.items[0].object.get("content").?.array;
    const img_part = content.items[0].object;
    try std.testing.expectEqualStrings("image", img_part.get("type").?.string);
    const source = img_part.get("source").?.object;
    try std.testing.expectEqualStrings("url", source.get("type").?.string);
    try std.testing.expectEqualStrings("https://example.com/photo.jpg", source.get("url").?.string);
}

test "buildStreamingChatRequestBody with content_parts serializes correctly" {
    const allocator = std.testing.allocator;
    const parts = [_]root.ContentPart{
        root.makeTextPart("Describe"),
        root.makeBase64ImagePart("AAAA", "image/jpeg"),
    };
    const msgs = [_]root.ChatMessage{.{
        .role = .user,
        .content = "",
        .content_parts = &parts,
    }};
    const req = root.ChatRequest{ .messages = &msgs };
    const body = try buildStreamingChatRequestBody(allocator, req, "claude-3-opus", 0.7);
    defer allocator.free(body);

    // Should have stream:true and the image data
    try std.testing.expect(std.mem.indexOf(u8, body, "\"stream\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "\"type\":\"image\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "AAAA") != null);
}

test "acceptsTemperature splits Claude generations at Opus 4.7" {
    const accepts = [_][]const u8{
        "claude-3-opus",          "claude-3-5-sonnet-20241022", "claude-opus-4",
        "claude-opus-4-20250514", "claude-opus-4-1",            "claude-sonnet-4-5-20250929",
        "claude-haiku-4-5",       "claude-sonnet-4-6",          "claude-opus-4-6",
        "MiniMax-M3",             "glm-5.4",
    };
    for (accepts) |m| try std.testing.expect(acceptsTemperature(m));
    const rejects = [_][]const u8{
        "claude-opus-4-7", "claude-opus-4-8",   "claude-opus-5",    "claude-opus-5-5",
        "claude-sonnet-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2",
    };
    for (rejects) |m| try std.testing.expect(!acceptsTemperature(m));
}

test "acceptsTemperature sees through gateway, cloud and suffix forms of an id" {
    const accepts = [_][]const u8{
        "claude-sonnet-4.6",
        "anthropic/claude-sonnet-4.6",
        "claude-opus-4-6[1m]",
        "claude-opus-4-6@20251101",
        "us.anthropic.claude-opus-4-6-v1:0",
        "anthropic.claude-3-5-sonnet-20240620-v1:0",
        "claude-2.1",
        "claude-instant-1.2",
        "myclaude-opus-5",
    };
    for (accepts) |m| {
        errdefer std.debug.print("should accept: {s}\n", .{m});
        try std.testing.expect(acceptsTemperature(m));
    }
    const rejects = [_][]const u8{
        "anthropic/claude-opus-5-5",
        "us.anthropic.claude-opus-5-5-v1:0",
        "Claude-Opus-5-5",
        "claude-opus-5-5[1m]",
        "claude-opus-4.7",
        "claude-fable-5-2@20261101",
    };
    for (rejects) |m| {
        errdefer std.debug.print("should reject: {s}\n", .{m});
        try std.testing.expect(!acceptsTemperature(m));
    }
}

test "request bodies omit temperature for models that reject it" {
    const allocator = std.testing.allocator;
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const req = root.ChatRequest{ .messages = &msgs };
    const bodies = [_][]const u8{
        try buildChatRequestBody(allocator, req, "claude-opus-5-5", 0.7),
        try buildStreamingChatRequestBody(allocator, req, "claude-opus-5-5", 0.7),
        try AnthropicProvider.buildSimpleRequestBody(allocator, null, "hello", "claude-opus-5-5", 0.7),
    };
    defer for (bodies) |b| allocator.free(b);
    for (bodies) |b| {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, b, .{});
        defer parsed.deinit();
        try std.testing.expect(parsed.value.object.get("temperature") == null);
    }
}

test "request bodies keep temperature for models that accept it" {
    const allocator = std.testing.allocator;
    const msgs = [_]root.ChatMessage{root.ChatMessage.user("hello")};
    const req = root.ChatRequest{ .messages = &msgs };
    const bodies = [_][]const u8{
        try buildChatRequestBody(allocator, req, "MiniMax-M3", 0.7),
        try buildStreamingChatRequestBody(allocator, req, "claude-sonnet-4-6", 0.7),
        try AnthropicProvider.buildSimpleRequestBody(allocator, null, "hello", "claude-opus-4-6", 0.7),
    };
    defer for (bodies) |b| allocator.free(b);
    for (bodies) |b| {
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, b, .{});
        defer parsed.deinit();
        const t = parsed.value.object.get("temperature").?;
        try std.testing.expect(t == .float and t.float == 0.7);
    }
}
