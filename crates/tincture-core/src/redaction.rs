//! Pure-Rust secret redaction helpers for logs, HTTP spans, and diagnostic exports.

const SENSITIVE_FIELD_SUBSTRINGS: &[&str] = &[
    "passphrase",
    "password",
    "secret",
    "token",
    "authorization",
    "cookie",
    "set-cookie",
    "pairing_code",
    "bootstrap_pin",
    "access_key",
    "code_verifier",
    "authorization_code",
    "auth_code",
];

const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "x-amz-credential",
    "x-amz-signature",
    "passphrase",
    "password",
    "secret",
    "token",
    "pair",
    "bootstrap_pin",
    "code",
    "state",
    "code_verifier",
    "access_token",
    "refresh_token",
    "id_token",
    "oauth_token",
    "client_secret",
];

/// Returns `true` if a structured log field key should always have its value redacted.
pub fn is_sensitive_field_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_FIELD_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
}

fn is_token_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn starts_word_boundary(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn match_tinc_token(input: &str, idx: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if !starts_word_boundary(bytes, idx) {
        return None;
    }
    let rest = &bytes[idx..];
    let prefix_len = if rest.starts_with(b"tinc_adm_") {
        "tinc_adm_".len()
    } else if rest.starts_with(b"tinc_sess_") {
        "tinc_sess_".len()
    } else if rest.starts_with(b"tinc_usr_") {
        "tinc_usr_".len()
    } else if rest.starts_with(b"tinc_usess_") {
        "tinc_usess_".len()
    } else if rest.starts_with(b"tinc_sh_") {
        "tinc_sh_".len()
    } else if rest.starts_with(b"tinc_") {
        "tinc_".len()
    } else {
        return None;
    };

    let mut end = idx + prefix_len;
    while end < bytes.len() && is_token_ident_byte(bytes[end]) {
        end += 1;
    }
    if end > idx + prefix_len {
        Some(end)
    } else {
        None
    }
}

fn match_session_cookie(input: &str, idx: usize) -> Option<(String, usize)> {
    const PREFIXES: &[(&str, &[u8])] = &[
        ("tincture_user_session=", b"tincture_user_session="),
        ("tincture_session=", b"tincture_session="),
    ];
    let bytes = input.as_bytes();
    if !starts_word_boundary(bytes, idx) {
        return None;
    }
    if bytes
        .get(idx..)
        .is_some_and(|slice| slice.len() > 15 && slice[..15].eq_ignore_ascii_case(b"tincture_share_"))
    {
        if let Some(eq_rel) = input[idx..].find('=') {
            let prefix_slice = &input[idx..idx + eq_rel + 1];
            if !prefix_slice.chars().any(|c| c.is_whitespace() || c == ';') {
                let val_start = idx + eq_rel + 1;
                let mut val_len = 0;
                for (off, ch) in input[val_start..].char_indices() {
                    if ch == ';' || ch == '"' || ch == '\'' || ch.is_whitespace() {
                        break;
                    }
                    val_len = off + ch.len_utf8();
                }
                if val_len > 0 {
                    return Some((prefix_slice.to_string(), val_start + val_len));
                }
            }
        }
    }
    let (prefix_str, prefix_bytes) = PREFIXES.iter().copied().find(|(_, p)| {
        bytes
            .get(idx..idx + p.len())
            .is_some_and(|slice| slice.eq_ignore_ascii_case(p))
    })?;
    let val_start = idx + prefix_bytes.len();
    let mut val_len = 0;
    for (off, ch) in input[val_start..].char_indices() {
        if ch == ';' || ch == '"' || ch == '\'' || ch.is_whitespace() {
            break;
        }
        val_len = off + ch.len_utf8();
    }
    if val_len > 0 {
        Some((prefix_str.to_string(), val_start + val_len))
    } else {
        None
    }
}

fn is_share_url_path_start(input: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prefix = &input[..idx];
    let Some(prev) = prefix.chars().next_back() else {
        return true;
    };
    if prev.is_whitespace() || matches!(prev, '"' | '\'' | '(' | '[' | '=' | ',' | ';') {
        return true;
    }
    // Allow authority before path, e.g. `https://nas.local:7462/s/<token>`
    for (byte_idx, ch) in prefix.char_indices().rev() {
        if ch == '/' {
            return prefix[..byte_idx].ends_with(":/");
        }
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | '(' | '[' | '=' | ',' | ';') {
            return false;
        }
    }
    false
}

fn match_share_url_token(input: &str, idx: usize) -> Option<(&'static str, usize)> {
    let rest = &input[idx..];
    let prefix = if rest.starts_with("/api/public/shares/") {
        "/api/public/shares/"
    } else if rest.starts_with("/s/") && is_share_url_path_start(input, idx) {
        "/s/"
    } else {
        return None;
    };

    let val_start = idx + prefix.len();
    let mut val_len = 0;
    for (off, ch) in input[val_start..].char_indices() {
        if ch.is_whitespace()
            || matches!(ch, '/' | '?' | '#' | '"' | '\'' | ')' | ']' | ',' | ';')
        {
            break;
        }
        val_len = off + ch.len_utf8();
    }
    if val_len > 0 {
        Some((prefix, val_start + val_len))
    } else {
        None
    }
}

fn match_auth_scheme<'a>(input: &'a str, idx: usize) -> Option<(&'a str, usize)> {
    let bytes = input.as_bytes();
    if !starts_word_boundary(bytes, idx) {
        return None;
    }
    let rest = &input[idx..];
    let (scheme_len, is_sigv4) = if rest
        .as_bytes()
        .get(..16)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"AWS4-HMAC-SHA256"))
    {
        (16, true)
    } else if rest
        .as_bytes()
        .get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"Bearer"))
    {
        (6, false)
    } else if rest
        .as_bytes()
        .get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"Basic"))
    {
        (5, false)
    } else {
        return None;
    };

    let after_scheme = idx + scheme_len;
    let mut ws_end = after_scheme;
    while ws_end < bytes.len() && (bytes[ws_end] == b' ' || bytes[ws_end] == b'\t') {
        ws_end += 1;
    }
    if ws_end == after_scheme {
        return None;
    }

    let mut cred_len = 0;
    let mut prev_comma = false;
    for (off, ch) in input[ws_end..].char_indices() {
        if ch == '\r' || ch == '\n' || ch == '"' || ch == '\'' {
            break;
        }
        if is_sigv4 {
            if ch == ' ' || ch == '\t' {
                if !prev_comma {
                    break;
                }
            } else if ch.is_whitespace() {
                break;
            }
        } else if ch.is_whitespace() || ch == ';' || ch == ',' {
            break;
        }
        prev_comma = ch == ',';
        cred_len = off + ch.len_utf8();
    }

    if cred_len > 0 {
        Some((&input[idx..after_scheme], ws_end + cred_len))
    } else {
        None
    }
}

fn match_sensitive_query_param(input: &str, idx: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    if bytes[idx] != b'?' && bytes[idx] != b'&' {
        return None;
    }
    let after_sep = idx + 1;
    let rest_bytes = &bytes[after_sep..];

    for param in SENSITIVE_QUERY_PARAMS {
        let plen = param.len();
        if rest_bytes.len() > plen
            && rest_bytes[..plen].eq_ignore_ascii_case(param.as_bytes())
            && rest_bytes[plen] == b'='
        {
            let val_start = after_sep + plen + 1;
            let mut val_len = 0;
            for (off, ch) in input[val_start..].char_indices() {
                if ch == '&' || ch == '"' || ch == '\'' || ch.is_whitespace() {
                    break;
                }
                val_len = off + ch.len_utf8();
            }
            if val_len > 0 {
                return Some((val_start, val_start + val_len));
            }
        }
    }

    None
}

fn match_inline_json_kv(input: &str, idx: usize) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let (quote_bytes, escaped_mode): (&[u8], bool) = if bytes[idx..].starts_with(b"\\\"") {
        (b"\\\"", true)
    } else if bytes[idx] == b'"' {
        (b"\"", false)
    } else {
        return None;
    };

    let qlen = quote_bytes.len();
    let key_start = idx + qlen;
    let mut k = key_start;
    let mut key_end = None;
    while k + qlen <= bytes.len() && k - key_start <= 128 {
        if bytes[k] == b'\n' || bytes[k] == b'\r' {
            return None;
        }
        if bytes[k..].starts_with(quote_bytes) {
            key_end = Some(k);
            break;
        }
        if bytes[k] == b'\\' && !escaped_mode {
            k += 2;
        } else {
            k += 1;
        }
    }
    let key_end = key_end?;
    let key = &input[key_start..key_end];
    if !is_sensitive_field_key(key) {
        return None;
    }

    let mut pos = key_end + qlen;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    if pos >= bytes.len() || bytes[pos] != b':' {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    if !bytes.get(pos..).is_some_and(|s| s.starts_with(quote_bytes)) {
        return None;
    }

    let val_start = pos + qlen;
    let mut v = val_start;
    while v + qlen <= bytes.len() {
        if escaped_mode {
            if bytes[v..].starts_with(b"\\\\\"") {
                v += 3;
                continue;
            }
            if bytes[v..].starts_with(b"\\\"") {
                return Some((val_start, v));
            }
            v += 1;
        } else {
            if bytes[v] == b'\\' {
                v += 2;
                continue;
            }
            if bytes[v] == b'"' {
                return Some((val_start, v));
            }
            v += 1;
        }
    }

    None
}

/// Redacts Tincture bearer/admin/session tokens, session cookies, HTTP auth headers,
/// AWS SigV4 credentials, inline sensitive JSON key/value strings, and sensitive URL
/// query parameters from free-form text.
pub fn redact_sensitive_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < input.len() {
        if let Some((share_prefix, end)) = match_share_url_token(input, i) {
            out.push_str(share_prefix);
            out.push_str("[REDACTED]");
            i = end;
            continue;
        }

        if let Some(end) = match_tinc_token(input, i) {
            out.push_str("[REDACTED]");
            i = end;
            continue;
        }

        if let Some((cookie_prefix, end)) = match_session_cookie(input, i) {
            out.push_str(&cookie_prefix);
            out.push_str("[REDACTED]");
            i = end;
            continue;
        }

        if let Some((scheme, end)) = match_auth_scheme(input, i) {
            out.push_str(scheme);
            out.push_str(" [REDACTED]");
            i = end;
            continue;
        }

        if let Some((val_start, val_end)) = match_inline_json_kv(input, i) {
            out.push_str(&input[i..val_start]);
            out.push_str("[REDACTED]");
            i = val_end;
            continue;
        }

        if let Some((val_start, end)) = match_sensitive_query_param(input, i) {
            out.push_str(&input[i..val_start]);
            out.push_str("[REDACTED]");
            i = end;
            continue;
        }

        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Masks embedded credentials, path tokens, query strings, and fragments in a webhook URL,
/// preserving only `scheme://host[:port]` plus `/***` when any path/query is present.
pub fn redact_webhook_url(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let Some(scheme_sep) = trimmed.find("://") else {
        return "[REDACTED_URL]".to_string();
    };
    let scheme = trimmed[..scheme_sep].to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return "[REDACTED_URL]".to_string();
    }
    let rest = &trimmed[scheme_sep + 3..];
    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let suffix = &rest[split_idx..];

    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return "[REDACTED_URL]".to_string();
    }

    let has_sensitive_suffix = !suffix.is_empty() && suffix != "/";
    if has_sensitive_suffix {
        format!("{scheme}://{host_port}/***")
    } else {
        format!("{scheme}://{host_port}/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_field_key_detection_is_case_insensitive() {
        assert!(is_sensitive_field_key("passphrase"));
        assert!(is_sensitive_field_key("ADMIN_PASSWORD"));
        assert!(is_sensitive_field_key("secret_access_key"));
        assert!(is_sensitive_field_key("api_token"));
        assert!(is_sensitive_field_key("Authorization"));
        assert!(is_sensitive_field_key("Cookie"));
        assert!(is_sensitive_field_key("Set-Cookie"));
        assert!(is_sensitive_field_key("pairing_code"));
        assert!(is_sensitive_field_key("aws_access_key_id"));

        assert!(!is_sensitive_field_key("space_slug"));
        assert!(!is_sensitive_field_key("drive_id"));
        assert!(!is_sensitive_field_key("virtual_path"));
        assert!(!is_sensitive_field_key("blake3_hash"));
    }

    #[test]
    fn redacts_tincture_tokens_cookies_auth_headers_and_query_params() {
        assert_eq!(
            redact_sensitive_text("issued tinc_adm_abc123-XYZ and tinc_sess_999_aa and tinc_stream01"),
            "issued [REDACTED] and [REDACTED] and [REDACTED]"
        );

        assert_eq!(
            redact_sensitive_text("Cookie: tincture_session=tinc_sess_secret123; theme=dark"),
            "Cookie: tincture_session=[REDACTED]; theme=dark"
        );
        assert_eq!(
            redact_sensitive_text("Set-Cookie: tincture_session=; Max-Age=0"),
            "Set-Cookie: tincture_session=; Max-Age=0"
        );

        assert_eq!(
            redact_sensitive_text("authorization: bearer super_secret.jwt.token"),
            "authorization: bearer [REDACTED]"
        );
        assert_eq!(
            redact_sensitive_text("Authorization: Basic c3R1ZGlvOnBhc3M="),
            "Authorization: Basic [REDACTED]"
        );
        assert_eq!(
            redact_sensitive_text(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261213/us-west-004/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=47d9ecdfd7 status=200"
            ),
            "AWS4-HMAC-SHA256 [REDACTED] status=200"
        );

        assert_eq!(
            redact_sensitive_text(
                "GET /api/v1/stream/vault/clip.mov?token=tinc_abc123&pair=CODE42&passphrase=mysecret&secret=s1&password=p1&X-Amz-Signature=deadbeef&X-Amz-Credential=AKIA%2F123&quality=720p"
            ),
            "GET /api/v1/stream/vault/clip.mov?token=[REDACTED]&pair=[REDACTED]&passphrase=[REDACTED]&secret=[REDACTED]&password=[REDACTED]&X-Amz-Signature=[REDACTED]&X-Amz-Credential=[REDACTED]&quality=720p"
        );

        // Benign text and Unicode remain intact
        assert_eq!(
            redact_sensitive_text("distinct_value café /api/v1/spaces/dailies/files?path=/Day1"),
            "distinct_value café /api/v1/spaces/dailies/files?path=/Day1"
        );

        // Inline JSON key-value pairs (both raw and debug-escaped)
        assert_eq!(
            redact_sensitive_text(
                r#"body={"nested":{"passphrase":"hunter2","access_key":"AKIA123","region":"us-west"}}"#
            ),
            r#"body={"nested":{"passphrase":"[REDACTED]","access_key":"[REDACTED]","region":"us-west"}}"#
        );
        assert_eq!(
            redact_sensitive_text(
                r#"debug="{\"password\":\"top-secret\",\"ok\":true}""#
            ),
            r#"debug="{\"password\":\"[REDACTED]\",\"ok\":true}""#
        );

        assert_eq!(
            redact_sensitive_text(
                "GET /api/v1/cloud/gdrive/oauth/callback?code=4/0Asecret_auth_code&state=csrf_nonce_123"
            ),
            "GET /api/v1/cloud/gdrive/oauth/callback?code=[REDACTED]&state=[REDACTED]"
        );

        assert_eq!(
            redact_webhook_url("https://hooks.slack.com/services/T123/B456/secretToken999"),
            "https://hooks.slack.com/***"
        );
        assert_eq!(
            redact_webhook_url("https://user:pass@discord.com:8443/api/webhooks/1/tok?wait=true"),
            "https://discord.com:8443/***"
        );
        assert_eq!(
            redact_webhook_url("https://example.com"),
            "https://example.com/"
        );
        assert_eq!(redact_webhook_url("not-a-url"), "[REDACTED_URL]");

        // Guest share URLs & public share API paths redact token cleanly
        assert_eq!(
            redact_sensitive_text("GET /s/tinc_sh_abc123def456 HTTP/1.1"),
            "GET /s/[REDACTED] HTTP/1.1"
        );
        assert_eq!(
            redact_sensitive_text("https://studio.local:7462/s/custom-guest-tok?foo=bar"),
            "https://studio.local:7462/s/[REDACTED]?foo=bar"
        );
        assert_eq!(
            redact_sensitive_text("GET /api/public/shares/my_secret_tok/items/node1/stream"),
            "GET /api/public/shares/[REDACTED]/items/node1/stream"
        );
        assert_eq!(
            redact_sensitive_text("GET /api/v1/spaces/s/files"),
            "GET /api/v1/spaces/s/files"
        );
        assert_eq!(
            redact_sensitive_text("Cookie: tincture_share_abc=hmac.sig; other=1"),
            "Cookie: tincture_share_abc=[REDACTED]; other=1"
        );
    }
}
