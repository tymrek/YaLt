// SPDX-License-Identifier: MIT OR Apache-2.0
// Shared version formatting and git-describe validation, included by both build.rs and src/main.rs.
// No external crate dependencies.

#[allow(dead_code)]
const MAX_GIT_DESCRIBE_LEN: usize = 64;

/// Validate and sanitize a raw `git describe` string.
///
/// Treats git output as hostile: allows only non-empty ASCII strings of at most 64 bytes
/// consisting of `[0-9A-Za-z._+-]`. Anything else (missing git, empty, whitespace, control
/// characters, non-ASCII, or >64 bytes) fails closed to `"unknown"`.
#[allow(dead_code)]
pub(crate) fn sanitize_git_describe(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return "unknown".to_string();
    };
    let trimmed = s.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.len() > MAX_GIT_DESCRIBE_LEN {
        return "unknown".to_string();
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        trimmed.to_string()
    } else {
        "unknown".to_string()
    }
}

/// Format the version portion used by both `--version` and `--help`.
///
/// - Exact clean release tag `v<pkg_version>` -> `<pkg_version>` (e.g. `0.3.0`)
/// - Anything else (commits after tag, `-dirty`, tag mismatch, bare hash, or `unknown`)
///   -> `<pkg_version> (git <describe>)`
#[allow(dead_code)]
pub(crate) fn format_version_suffix(pkg_version: &str, git_describe: Option<&str>) -> String {
    let desc = sanitize_git_describe(git_describe);
    if desc.strip_prefix('v') == Some(pkg_version) {
        pkg_version.to_string()
    } else {
        format!("{pkg_version} (git {desc})")
    }
}

/// Format the full `yalt --version` line.
#[allow(dead_code)]
pub(crate) fn format_version_line(pkg_version: &str, git_describe: Option<&str>) -> String {
    format!("yalt {}", format_version_suffix(pkg_version, git_describe))
}
