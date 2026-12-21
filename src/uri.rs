use compact_str::ToCompactString as _;
use urlencoding::decode;

use std::borrow::Cow;
use vetis::{VetisResult, errors::VetisError};

const MAX_DECODE_PASSES: usize = 8;

/// Dot-prefixed segments allowed at specific positions in the path.
#[derive(Debug, Clone, Copy)]
enum AllowedDotRule {
    /// Allowed only as the first non-empty path segment (e.g., `/.well-known/...`).
    RootSegment(&'static str),
    /// Allowed as an exact segment name anywhere in the path (e.g., `.nojekyll`).
    AnySegment(&'static str),
}

const DEFAULT_ALLOWED_DOT_RULES: &[AllowedDotRule] = &[AllowedDotRule::RootSegment(".well-known")];

/// Check if Uri is safe of path traversal
pub fn check_uri<'a>(uri: &'a str) -> VetisResult<bool> {
    let raw_path = strip_query_and_fragment(uri);

    if has_invalid_percent_encoding(raw_path) {
        return Ok(true);
    }

    let mut current: Cow<'_, str> = Cow::Borrowed(raw_path);
    for pass in 0..=MAX_DECODE_PASSES {
        if inspect_decoded_path(&current, DEFAULT_ALLOWED_DOT_RULES) {
            return Ok(true);
        }

        if has_invalid_percent_encoding(&current) {
            return Ok(true);
        }

        let next = decode(&current).map_err(|e| VetisError::hook(e.to_compact_string()))?;
        if next.as_ref() == current.as_ref() {
            break;
        }

        if pass == MAX_DECODE_PASSES {
            return Ok(true);
        }

        current = Cow::Owned(next.into_owned());
    }

    Ok(false)
}

fn strip_query_and_fragment(uri: &str) -> &str {
    let without_frag = uri.split_once('#').map_or(uri, |(before, _)| before);
    without_frag
        .split_once('?')
        .map_or(without_frag, |(before, _)| before)
}

fn is_allowed_dot_segment(segment: &str, segment_index: usize, rules: &[AllowedDotRule]) -> bool {
    rules.iter().any(|rule| match *rule {
        AllowedDotRule::RootSegment(name) => segment_index == 0 && segment == name,
        AllowedDotRule::AnySegment(name) => segment == name,
    })
}

fn has_invalid_percent_encoding(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

fn inspect_decoded_path(path: &str, allowed_dots: &[AllowedDotRule]) -> bool {
    if path.chars().any(|c| {
        c.is_control()
            || c == '\u{FFFD}'
            || matches!(
                c,
                '\u{FF0E}'
                    | '\u{2024}'
                    | '\u{FE52}'
                    | '\u{FF0F}'
                    | '\u{2044}'
                    | '\u{2215}'
                    | '\u{FF3C}'
                    | '\u{FE68}'
                    | '\u{29F5}'
            )
    }) {
        return true;
    }

    if path.contains('\\') {
        return true;
    }

    let trimmed = path.trim_start_matches('/');
    let trimmed_bytes = trimmed.as_bytes();
    if trimmed_bytes.len() >= 2
        && trimmed_bytes[0].is_ascii_alphabetic()
        && trimmed_bytes[1] == b':'
    {
        return true;
    }
    if path.starts_with("//") {
        return true;
    }

    let mut segment_index = 0usize;
    for segment in path.split('/') {
        if segment.is_empty() {
            continue;
        }

        // Never allow `.` or `..`, regardless of allowlist entries.
        if segment == "." || segment == ".." || segment.ends_with('.') || segment.ends_with(' ') {
            return true;
        }

        // Reject dot-prefixed segments (`.env`, `.git`, `.htaccess`, etc.)
        // unless they match an explicit allowlist rule.
        if segment.starts_with('.') && !is_allowed_dot_segment(segment, segment_index, allowed_dots)
        {
            return true;
        }

        if segment.contains(':') {
            return true;
        }

        let stem = segment.split('.').next().unwrap_or(segment);
        if is_windows_reserved_name(stem) {
            return true;
        }

        segment_index += 1;
    }

    false
}

fn is_windows_reserved_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
