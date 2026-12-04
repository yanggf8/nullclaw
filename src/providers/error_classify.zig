const std = @import("std");
const text_helpers = @import("text_helpers.zig");

pub const ApiErrorKind = enum {
    rate_limited,
    context_exhausted,
    vision_unsupported,
    other,
};

pub fn kindToError(kind: ApiErrorKind) anyerror {
    return switch (kind) {
        .rate_limited => error.RateLimited,
        .context_exhausted => error.ContextLengthExceeded,
        .vision_unsupported => error.ProviderDoesNotSupportVision,
        .other => error.ApiError,
    };
}

fn lookupMessageField(obj: anytype) ?[]const u8 {
    if (obj.get("message")) |value| {
        if (value == .string) return value.string;
    }
    if (obj.get("msg")) |value| {
        if (value == .string) return value.string;
    }
    return null;
}

fn parseStatusCode(value: std.json.Value) ?u16 {
    return switch (value) {
        .integer => |i| blk: {
            if (i < 0 or i > std.math.maxInt(u16)) break :blk null;
            break :blk @intCast(i);
        },
        .string => |s| std.fmt.parseInt(u16, std.mem.trim(u8, s, " \t\r\n"), 10) catch null,
        else => null,
    };
}

fn extractErrorFields(root_obj: anytype) ?struct {
    status: ?u16,
    code: ?[]const u8,
    type_name: ?[]const u8,
    message: ?[]const u8,
} {
    var status: ?u16 = null;
    var code: ?[]const u8 = null;
    var type_name: ?[]const u8 = null;
    var message: ?[]const u8 = null;
    var has_error_signal = false;

    if (root_obj.get("error")) |err_value| {
        has_error_signal = true;
        if (err_value == .string) {
            message = err_value.string;
        } else if (err_value == .object) {
            const err_obj = err_value.object;

            if (err_obj.get("status")) |v| {
                status = parseStatusCode(v);
            }

            if (err_obj.get("code")) |v| {
                switch (v) {
                    .string => |s| {
                        code = s;
                        if (status == null) status = parseStatusCode(v);
                    },
                    .integer => {
                        if (status == null) status = parseStatusCode(v);
                    },
                    else => {},
                }
            }

            if (err_obj.get("type")) |v| {
                if (v == .string) type_name = v.string;
            }
            if (message == null) message = lookupMessageField(err_obj);
        }
    }

    if (message == null) message = lookupMessageField(root_obj);

    if (status == null) {
        if (root_obj.get("status")) |v| {
            status = parseStatusCode(v);
            if (status != null) has_error_signal = true;
        }
    }

    if (code == null) {
        if (root_obj.get("code")) |v| {
            has_error_signal = true;
            switch (v) {
                .string => |s| code = s,
                .integer => {
                    if (status == null) status = parseStatusCode(v);
                },
                else => {},
            }
        }
    }

    if (type_name == null) {
        if (root_obj.get("type")) |v| {
            if (v == .string) {
                type_name = v.string;
                if (text_helpers.containsAsciiFold(v.string, "error")) has_error_signal = true;
            }
        }
    }

    if (!has_error_signal and message == null and status == null and code == null and type_name == null) {
        return null;
    }

    return .{
        .status = status,
        .code = code,
        .type_name = type_name,
        .message = message,
    };
}

fn appendBounded(out: []u8, idx: *usize, text: []const u8) void {
    if (text.len == 0 or idx.* >= out.len) return;
    const n = @min(out.len - idx.*, text.len);
    @memcpy(out[idx.* .. idx.* + n], text[0..n]);
    idx.* += n;
}

fn appendFieldPrefix(out: []u8, idx: *usize, wrote_any: *bool, name: []const u8) void {
    if (wrote_any.*) appendBounded(out, idx, " ");
    appendBounded(out, idx, name);
    appendBounded(out, idx, "=");
    wrote_any.* = true;
}

fn appendMessageValue(out: []u8, idx: *usize, raw: []const u8) void {
    for (raw) |c| {
        if (idx.* >= out.len) break;
        out[idx.*] = switch (c) {
            '\r', '\n', '\t' => ' ',
            else => c,
        };
        idx.* += 1;
    }
}

/// Build a compact summary for known provider API errors.
/// Returns null when the payload does not look like an error envelope.
pub fn summarizeKnownApiError(root_obj: anytype, out: []u8) ?[]const u8 {
    if (out.len == 0) return null;
    const fields = extractErrorFields(root_obj) orelse return null;

    var idx: usize = 0;
    var wrote_any = false;

    if (fields.status) |status| {
        appendFieldPrefix(out, &idx, &wrote_any, "status");
        var status_buf: [16]u8 = undefined;
        const status_str = std.fmt.bufPrint(&status_buf, "{d}", .{status}) catch "0";
        appendBounded(out, &idx, status_str);
    }
    if (fields.code) |code| {
        appendFieldPrefix(out, &idx, &wrote_any, "code");
        appendBounded(out, &idx, std.mem.trim(u8, code, " \t\r\n"));
    }
    if (fields.type_name) |type_name| {
        appendFieldPrefix(out, &idx, &wrote_any, "type");
        appendBounded(out, &idx, std.mem.trim(u8, type_name, " \t\r\n"));
    }
    if (fields.message) |message| {
        appendFieldPrefix(out, &idx, &wrote_any, "message");
        appendMessageValue(out, &idx, std.mem.trim(u8, message, " \t\r\n"));
    }

    if (!wrote_any or idx == 0) return null;
    return out[0..idx];
}

fn classifyFromFields(
    status: ?u16,
    code: ?[]const u8,
    type_name: ?[]const u8,
    message: ?[]const u8,
) ApiErrorKind {
    if (status) |status_code| {
        if (status_code == 429 or status_code == 408) return .rate_limited;
        if (status_code == 413) return .context_exhausted;
    }

    // Structured rate-limit signals win over any message heuristic: a quota
    // message such as "Token Plan usage limit reached" must not be read as
    // context exhaustion.
    if (type_name) |typ| {
        if (text_helpers.isRateLimitedText(typ)) return .rate_limited;
    }
    if (code) |raw_code| {
        if (text_helpers.isRateLimitedText(raw_code)) return .rate_limited;
    }

    if (message) |msg| {
        if (text_helpers.isRateLimitedText(msg)) return .rate_limited;
        if (text_helpers.isContextExhaustedText(msg)) return .context_exhausted;
        if (text_helpers.isVisionUnsupportedText(msg)) return .vision_unsupported;
    }
    if (type_name) |typ| {
        if (text_helpers.isRateLimitedText(typ)) return .rate_limited;
        if (text_helpers.isContextExhaustedText(typ)) return .context_exhausted;
        if (text_helpers.isVisionUnsupportedText(typ)) return .vision_unsupported;
    }
    if (code) |raw_code| {
        if (text_helpers.isRateLimitedText(raw_code)) return .rate_limited;
        if (text_helpers.isContextExhaustedText(raw_code)) return .context_exhausted;
        if (text_helpers.isVisionUnsupportedText(raw_code)) return .vision_unsupported;
    }

    return .other;
}

/// Classify `{"error": {...}}` payloads used by OpenAI-compatible,
/// Anthropic, and Gemini APIs.
pub fn classifyErrorObject(root_obj: anytype) ?ApiErrorKind {
    const err_value = root_obj.get("error") orelse return null;
    if (err_value == .null) return null;
    if (err_value == .string) {
        return classifyFromFields(null, null, null, err_value.string);
    }
    if (err_value != .object) return .other;
    const err_obj = err_value.object;

    var status: ?u16 = null;
    if (err_obj.get("status")) |v| {
        status = parseStatusCode(v);
    }

    var code: ?[]const u8 = null;
    if (err_obj.get("code")) |v| {
        switch (v) {
            .string => |s| {
                code = s;
                if (status == null) status = parseStatusCode(v);
            },
            .integer => {
                if (status == null) status = parseStatusCode(v);
            },
            else => {},
        }
    }

    var type_name: ?[]const u8 = null;
    if (err_obj.get("type")) |v| {
        if (v == .string) type_name = v.string;
    }

    var message: ?[]const u8 = lookupMessageField(err_obj);
    if (message == null) message = lookupMessageField(root_obj);

    return classifyFromFields(status, code, type_name, message);
}

fn classifyTopLevelError(root_obj: anytype) ?ApiErrorKind {
    var has_error_signal = false;

    var status: ?u16 = null;
    if (root_obj.get("status")) |v| {
        status = parseStatusCode(v);
        if (status != null) has_error_signal = true;
    }

    var code: ?[]const u8 = null;
    if (root_obj.get("code")) |v| {
        has_error_signal = true;
        switch (v) {
            .string => |s| code = s,
            .integer => {
                if (status == null) status = parseStatusCode(v);
            },
            else => {},
        }
    }

    var type_name: ?[]const u8 = null;
    if (root_obj.get("type")) |v| {
        if (v == .string) {
            type_name = v.string;
            if (text_helpers.containsAsciiFold(v.string, "error")) has_error_signal = true;
        }
    }

    const message = lookupMessageField(root_obj);

    if (!has_error_signal) return null;
    return classifyFromFields(status, code, type_name, message);
}

/// Classify known API error envelopes.
/// Returns null when no error envelope is present.
pub fn classifyKnownApiError(root_obj: anytype) ?ApiErrorKind {
    if (classifyErrorObject(root_obj)) |kind| return kind;
    return classifyTopLevelError(root_obj);
}

test "classifyKnownApiError detects rate-limit payloads" {
    const body = "{\"error\":{\"message\":\"Rate limit exceeded\",\"type\":\"rate_limit_error\",\"code\":429}}";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    try std.testing.expectEqual(.rate_limited, classifyKnownApiError(parsed.value.object).?);
}

test "classifyKnownApiError classifies MiniMax token plan 429 as rate limited" {
    const body = "{\"type\":\"error\",\"error\":{\"type\":\"rate_limit_error\",\"message\":\"Token Plan usage limit reached: Upgrade your Token Plan or purchase Credits for more usage. (2056)\"},\"request_id\":\"abc\"}";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    try std.testing.expectEqual(.rate_limited, classifyKnownApiError(parsed.value.object).?);
}

test "classifyKnownApiError prefers rate_limit_error type over context-like message" {
    const body = "{\"error\":{\"type\":\"rate_limit_error\",\"message\":\"Token usage exceeded for this key\"}}";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    try std.testing.expectEqual(.rate_limited, classifyKnownApiError(parsed.value.object).?);
}

test "classifyKnownApiError keeps Anthropic and OpenAI context wordings" {
    const bodies = [_][]const u8{
        "{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"prompt is too long: 250000 tokens > 200000 maximum\"}}",
        "{\"error\":{\"message\":\"This model's maximum context length is 128000 tokens. However, your messages resulted in 130000 tokens.\",\"type\":\"invalid_request_error\",\"code\":\"context_length_exceeded\"}}",
    };
    for (bodies) |body| {
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(.context_exhausted, classifyKnownApiError(parsed.value.object).?);
    }
}

test "classifyKnownApiError detects context payloads" {
    const body = "{\"error\":{\"message\":\"This model's maximum context length is 128000 tokens\",\"type\":\"invalid_request_error\"}}";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    try std.testing.expectEqual(.context_exhausted, classifyKnownApiError(parsed.value.object).?);
}

test "classifyKnownApiError detects vision unsupported payloads" {
    const body = "{\"error\":{\"message\":\"No endpoints found that support image input\",\"code\":404}}";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    try std.testing.expectEqual(.vision_unsupported, classifyKnownApiError(parsed.value.object).?);
    try std.testing.expect(kindToError(.vision_unsupported) == error.ProviderDoesNotSupportVision);
}

test "classifyKnownApiError returns null for non-error payload" {
    const body = "{\"choices\":[{\"message\":{\"content\":\"ok\"}}]}";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    try std.testing.expect(classifyKnownApiError(parsed.value.object) == null);
}

test "classifyKnownApiError returns null for error:null" {
    const body = "{\"error\":null,\"output\":[{\"role\":\"assistant\",\"content\":[{\"text\":\"ok\"}]}]}";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    try std.testing.expect(classifyKnownApiError(parsed.value.object) == null);
}

test "summarizeKnownApiError captures status code and message" {
    const body =
        \\{"error":{"code":503,"message":"This model is currently experiencing high demand.","status":"UNAVAILABLE"}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    var buf: [512]u8 = undefined;
    const summary = summarizeKnownApiError(parsed.value.object, &buf).?;
    try std.testing.expect(std.mem.indexOf(u8, summary, "status=503") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "message=This model is currently experiencing high demand.") != null);
}

test "summarizeKnownApiError returns null for non-error payload" {
    const body = "{\"choices\":[{\"message\":{\"content\":\"ok\"}}]}";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    var buf: [128]u8 = undefined;
    try std.testing.expect(summarizeKnownApiError(parsed.value.object, &buf) == null);
}

// infini-ai: uses top-level "code" (integer) and "msg" (string) instead of
// the standard "error": { "message": ... } envelope.
// Actual payload: {"code":10007,"msg":"Bad Request: [message type 'image_url' is not supported for model 'glm-5']"}
test "classifyKnownApiError detects infini-ai vision-unsupported via top-level msg field" {
    const body =
        \\{"code":10007,"msg":"Bad Request: [message type 'image_url' is not supported for model 'glm-5']"}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    const kind = classifyKnownApiError(parsed.value.object);
    try std.testing.expectEqual(ApiErrorKind.vision_unsupported, kind.?);
    try std.testing.expect(kindToError(.vision_unsupported) == error.ProviderDoesNotSupportVision);
}

// Regression: OpenAI-compatible providers may return error.msg instead of error.message.
test "classifyKnownApiError detects vision-unsupported via nested error msg field" {
    const body =
        \\{"error":{"code":10007,"msg":"Bad Request: [message type 'image_url' is not supported for model 'glm-5']"}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    const kind = classifyKnownApiError(parsed.value.object);
    try std.testing.expectEqual(ApiErrorKind.vision_unsupported, kind.?);
}

test "isVisionUnsupportedText matches infini-ai phrasing" {
    const text = "Bad Request: [message type 'image_url' is not supported for model 'glm-5']";
    try std.testing.expect(text_helpers.isVisionUnsupportedText(text));
}

test "isVisionUnsupportedText does not false-positive on unrelated image mention" {
    // "image" alone without "not supported" should not trigger
    const text = "Please provide an image description";
    try std.testing.expect(!text_helpers.isVisionUnsupportedText(text));
}

// Regression: generic image validation failures must not disable vision support.
test "classifyKnownApiError does not treat unsupported image format as vision unsupported" {
    const body =
        \\{"code":10008,"msg":"Bad Request: image format is not supported"}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    const kind = classifyKnownApiError(parsed.value.object);
    try std.testing.expectEqual(ApiErrorKind.other, kind.?);
}

test "summarizeKnownApiError captures infini-ai msg field" {
    const body =
        \\{"code":10007,"msg":"Bad Request: [message type 'image_url' is not supported for model 'glm-5']"}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    var buf: [512]u8 = undefined;
    const summary = summarizeKnownApiError(parsed.value.object, &buf).?;
    try std.testing.expect(std.mem.indexOf(u8, summary, "message=") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "image_url") != null);
}

test "summarizeKnownApiError captures nested error msg field" {
    const body =
        \\{"error":{"code":10007,"msg":"Bad Request: [message type 'image_url' is not supported for model 'glm-5']"}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    var buf: [512]u8 = undefined;
    const summary = summarizeKnownApiError(parsed.value.object, &buf).?;
    try std.testing.expect(std.mem.indexOf(u8, summary, "message=") != null);
    try std.testing.expect(std.mem.indexOf(u8, summary, "image_url") != null);
}

/// bigmodel (open.bigmodel.cn Anthropic-compatible endpoint) HTTP 429 body,
/// as received 2026-12-01 (elided parts as recorded).
const bigmodel_quota_body =
    \\{"type":"error","error":{"type":"rate_limit_error","code":"1310","message":"[1310][您已达到每周/每月使用上限，您的限额将在 2026-12-01 21:27:34 重置。][...]"},"request_id":"..."}
;

test "classifyKnownApiError treats the bigmodel quota body as rate limited" {
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bigmodel_quota_body, .{});
    defer parsed.deinit();

    try std.testing.expectEqual(ApiErrorKind.rate_limited, classifyKnownApiError(parsed.value.object).?);
}

test "classifyKnownApiError treats a Chinese quota message without a rate-limit type as rate limited" {
    // Same message through an OpenAI-shape envelope: no `type`, a code that is
    // not 429, only the Chinese text says it is a usage limit.
    const body =
        \\{"error":{"code":"1310","message":"[1310][您已达到每周/每月使用上限，您的限额将在 2026-12-01 21:27:34 重置。]"}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();

    try std.testing.expectEqual(ApiErrorKind.rate_limited, classifyKnownApiError(parsed.value.object).?);
}

test "classifyKnownApiError treats each Chinese rate or quota term as rate limited" {
    // One term per message, so each term is covered on its own.
    const bodies = [_][]const u8{
        "{\"error\":{\"code\":\"1308\",\"message\":\"已达到5小时的使用上限\"}}",
        "{\"error\":{\"code\":\"1304\",\"message\":\"该API的调用限额已用完\"}}",
        "{\"error\":{\"code\":\"1304\",\"message\":\"該API的調用限額已用完\"}}",
        "{\"error\":{\"code\":\"1303\",\"message\":\"您当前使用该API的频率过高\"}}",
        "{\"error\":{\"code\":\"1303\",\"message\":\"您目前使用該API的頻率過高\"}}",
        "{\"error\":{\"code\":\"1302\",\"message\":\"请求速率超过上限\"}}",
        "{\"error\":{\"message\":\"请求频率超出限制\"}}",
        "{\"error\":{\"message\":\"触发频率限制\"}}",
        "{\"error\":{\"message\":\"請求頻率超出限制\"}}",
        "{\"error\":{\"message\":\"觸發頻率限制\"}}",
        "{\"error\":{\"message\":\"触发速率限制\"}}",
        "{\"error\":{\"message\":\"已达速率上限\"}}",
    };
    for (bodies) |body| {
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(ApiErrorKind.rate_limited, classifyKnownApiError(parsed.value.object).?);
    }
}

test "classifyKnownApiError treats OpenAI-shape 429 and quota bodies as rate limited" {
    const bodies = [_][]const u8{
        "{\"error\":{\"message\":\"Rate limit reached for gpt-4o on requests per min (RPM): Limit 3, Used 3, Requested 1.\",\"type\":\"requests\",\"param\":null,\"code\":\"rate_limit_exceeded\"}}",
        "{\"error\":{\"message\":\"You exceeded your current quota, please check your plan and billing details.\",\"type\":\"insufficient_quota\",\"param\":null,\"code\":\"insufficient_quota\"}}",
        "{\"error\":{\"message\":\"Too Many Requests\",\"code\":429}}",
        "{\"error\":{\"message\":\"Rate limit reached, retry later\"}}",
    };
    for (bodies) |body| {
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(ApiErrorKind.rate_limited, classifyKnownApiError(parsed.value.object).?);
    }
}

test "classifyKnownApiError does not treat auth or model errors as rate limited" {
    const bodies = [_][]const u8{
        "{\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"invalid x-api-key\"},\"request_id\":\"req_1\"}",
        "{\"error\":{\"code\":\"1211\",\"message\":\"模型不存在，请检查模型代码。\"}}",
        "{\"error\":{\"message\":\"Incorrect API key provided.\",\"type\":\"invalid_request_error\",\"code\":\"invalid_api_key\"}}",
    };
    for (bodies) |body| {
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(ApiErrorKind.other, classifyKnownApiError(parsed.value.object).?);
    }
}

test "classifyKnownApiError does not treat frequency or rate nouns without a limit as rate limited" {
    const bodies = [_][]const u8{
        // frequency_penalty validation: 频率 is the parameter name, not a limit.
        "{\"error\":{\"code\":\"1214\",\"message\":\"参数 frequency_penalty(频率惩罚) 必须在 [-2.0, 2.0] 之间\"}}",
        "{\"error\":{\"code\":\"1214\",\"message\":\"音频采样速率不受支持\"}}",
        "{\"error\":{\"message\":\"Invalid value for quota_project_id\",\"type\":\"invalid_request_error\"}}",
    };
    for (bodies) |body| {
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(ApiErrorKind.other, classifyKnownApiError(parsed.value.object).?);
    }
}

test "classifyKnownApiError lets a context error that mentions quota stay a context error" {
    const body =
        \\{"error":{"message":"This model's maximum context length is 8192 tokens; see the quota docs","type":"invalid_request_error"}}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(ApiErrorKind.context_exhausted, classifyKnownApiError(parsed.value.object).?);
}

test "classifyKnownApiError counts a bare quota or rate limit mention only with status 429 or a rate_limit type" {
    const limited = [_][]const u8{
        "{\"error\":{\"message\":\"quota\",\"code\":429}}",
        "{\"error\":{\"message\":\"see rate limit docs\",\"type\":\"rate_limit_error\"}}",
    };
    for (limited) |body| {
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, body, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(ApiErrorKind.rate_limited, classifyKnownApiError(parsed.value.object).?);
    }
}

test "isRateLimitedText needs a limit qualifier for quota and rate limit" {
    try std.testing.expect(!text_helpers.isRateLimitedText("403 Forbidden. See Rate Limit Docs and quota settings."));
    try std.testing.expect(text_helpers.isRateLimitedText("Rate limit exceeded for this key"));
    try std.testing.expect(text_helpers.isRateLimitedText("You exceeded your current quota"));
    try std.testing.expect(text_helpers.isRateLimitedText("insufficient_quota"));
    try std.testing.expect(text_helpers.isRateLimitedText("Quota exhausted for project"));
    try std.testing.expect(text_helpers.isRateLimitedText("Your quota is depleted"));
    try std.testing.expect(text_helpers.isRateLimitedText("Project is out of quota"));
}
