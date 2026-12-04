const std = @import("std");

/// Case-insensitive byte-level string equality.
pub fn sliceEqlAsciiFold(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ca, cb| {
        if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
    }
    return true;
}

/// Case-insensitive substring search.
pub fn containsAsciiFold(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (sliceEqlAsciiFold(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

/// Phrases that say a limit was hit, for the generic words "quota" and
/// "rate limit" (alone they also appear in docs links, parameter names and
/// settings pages).
const limit_hit_qualifiers = [_][]const u8{ "exceed", "insufficient", "exhaust", "reached", "deplet", "out of" };

/// Chinese usage-limit phrases (bigmodel and others say it only in Chinese,
/// with codes like 1310 that are not 429). Bare 频率/速率 (frequency, rate)
/// are not enough: they also name parameters such as frequency_penalty.
const chinese_limit_phrases = [_][]const u8{
    "使用上限",
    "限额",
    "限額",
    "频率过高",
    "频率超",
    "频率限制",
    "頻率過高",
    "頻率超",
    "頻率限制",
    "速率超",
    "速率限制",
    "速率上限",
};

fn containsLimitHitQualifier(text: []const u8) bool {
    for (limit_hit_qualifiers) |q| if (containsAsciiFold(text, q)) return true;
    return false;
}

/// Returns true if `text` indicates a rate-limit or usage-quota error.
/// "quota" and "rate limit" count only with a limit-hit qualifier; a status
/// 429 or an error type `rate_limit_error` is classified by the caller.
pub fn isRateLimitedText(text: []const u8) bool {
    if (text.len == 0) return false;
    if (containsAsciiFold(text, "ratelimited") or
        containsAsciiFold(text, "rate limited") or
        containsAsciiFold(text, "rate_limit") or
        containsAsciiFold(text, "too many requests") or
        containsAsciiFold(text, "throttle"))
    {
        return true;
    }
    if ((containsAsciiFold(text, "quota") or containsAsciiFold(text, "rate limit")) and
        containsLimitHitQualifier(text))
    {
        return true;
    }
    for (chinese_limit_phrases) |phrase| {
        if (std.mem.indexOf(u8, text, phrase) != null) return true;
    }
    return containsAsciiFold(text, "429") and
        (containsAsciiFold(text, "rate") or
            containsAsciiFold(text, "limit") or
            containsAsciiFold(text, "too many"));
}

/// Returns true if `text` indicates a context-window exhaustion error.
pub fn isContextExhaustedText(text: []const u8) bool {
    if (text.len == 0) return false;
    if (containsAsciiFold(text, "context length exceeded") or
        containsAsciiFold(text, "contextlengthexceeded") or
        containsAsciiFold(text, "maximum context length") or
        containsAsciiFold(text, "context window") or
        containsAsciiFold(text, "prompt is too long") or
        containsAsciiFold(text, "input is too long"))
    {
        return true;
    }
    const has_context = containsAsciiFold(text, "context");
    const has_token = containsAsciiFold(text, "token");
    if (has_context and (containsAsciiFold(text, "length") or
        containsAsciiFold(text, "maximum") or
        containsAsciiFold(text, "window") or
        containsAsciiFold(text, "exceed")))
    {
        return true;
    }
    // Bare "token" + "limit" is not enough: "Token Plan usage limit reached"
    // is a quota/rate-limit error, not context exhaustion.
    if (has_token and (containsAsciiFold(text, "maximum") or
        containsAsciiFold(text, "too many") or
        containsAsciiFold(text, "exceed")))
    {
        return true;
    }
    return containsAsciiFold(text, "413") and containsAsciiFold(text, "too large");
}

/// Returns true if `text` indicates a vision-unsupported error.
pub fn isVisionUnsupportedText(text: []const u8) bool {
    if (text.len == 0) return false;
    if (containsAsciiFold(text, "does not support image") or
        containsAsciiFold(text, "doesn't support image") or
        containsAsciiFold(text, "image input not supported") or
        containsAsciiFold(text, "no endpoints found that support image input") or
        containsAsciiFold(text, "vision not supported") or
        containsAsciiFold(text, "multimodal not supported") or
        containsAsciiFold(text, "not a multimodal model"))
    {
        return true;
    }

    // infini-ai reports unsupported vision inputs as:
    // "message type 'image_url' is not supported for model 'glm-5'"
    if (containsAsciiFold(text, "image_url") and containsAsciiFold(text, "not supported")) {
        return true;
    }

    return false;
}

test "isVisionUnsupportedText matches infini-ai phrasing" {
    const text = "Bad Request: [message type 'image_url' is not supported for model 'glm-5']";
    try std.testing.expect(isVisionUnsupportedText(text));
}

test "isVisionUnsupportedText does not false-positive on unrelated image mention" {
    const text = "Please provide an image description";
    try std.testing.expect(!isVisionUnsupportedText(text));
}

test "isContextExhaustedText ignores bare token plus limit" {
    try std.testing.expect(!isContextExhaustedText("Token Plan usage limit reached: Upgrade your Token Plan (2056)"));
    try std.testing.expect(isContextExhaustedText("prompt is too long: 250000 tokens > 200000 maximum"));
    try std.testing.expect(isContextExhaustedText("maximum context length is 128000 tokens"));
}
