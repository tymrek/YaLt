// SPDX-License-Identifier: MIT OR Apache-2.0
//! Optional timestamped connection-lifecycle debug logger (`--debug`, `--debug-log FILE`,
//! or `YALT_DEBUG_LOG`).
//!
//! Logs only connection state transitions (spawn, live, quiet/stale, reconnect, backoff, exit,
//! timeout, worker panic) with UTC ISO-8601 timestamps. Never logs remote log-line payloads,
//! credentials, or SSH keys.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const MAX_DETAIL_CHARS: usize = 200;

static GLOBAL_LOGGER: OnceLock<DebugLogger> = OnceLock::new();

pub struct DebugLogger {
    path: PathBuf,
    file: Mutex<Option<File>>,
}

impl DebugLogger {
    pub fn open(path: PathBuf) -> std::io::Result<Self> {
        let f = open_log_file(&path)?;
        Ok(Self {
            path,
            file: Mutex::new(Some(f)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn log(&self, source: &str, event: &str, detail: &str) {
        let ts = format_utc_timestamp(SystemTime::now());
        let src = sanitize_field(source, 64);
        let ev = sanitize_field(event, 48);
        let det = sanitize_field(detail, MAX_DETAIL_CHARS);
        let pid = std::process::id();
        let line = if det.is_empty() {
            format!("{ts} pid={pid} source={src:?} event={ev}\n")
        } else {
            format!("{ts} pid={pid} source={src:?} event={ev} detail={det:?}\n")
        };
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = guard.as_mut() {
            let _ = f.write_all(line.as_bytes());
            let _ = f.flush();
        }
    }
}

fn open_log_file(path: &Path) -> std::io::Result<File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() >= MAX_LOG_BYTES {
            let mut backup = path.as_os_str().to_os_string();
            backup.push(".1");
            let _ = std::fs::rename(path, PathBuf::from(backup));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

pub fn init_global(path: PathBuf) -> std::io::Result<&'static Path> {
    let logger = DebugLogger::open(path)?;
    let _ = GLOBAL_LOGGER.set(logger);
    Ok(GLOBAL_LOGGER
        .get()
        .expect("global debug logger initialized")
        .path())
}

pub fn log_event(source: &str, event: &str, detail: &str) {
    if let Some(logger) = GLOBAL_LOGGER.get() {
        logger.log(source, event, detail);
    }
}

pub fn default_debug_log_path_for(
    is_windows: bool,
    localappdata: Option<&str>,
    xdg_state: Option<&str>,
    home: &str,
) -> PathBuf {
    if is_windows {
        let base = match localappdata.filter(|s| !s.is_empty()) {
            Some(ad) => ad.trim_end_matches(['\\', '/']).to_string(),
            None => format!("{}\\AppData\\Local", home.trim_end_matches(['\\', '/'])),
        };
        PathBuf::from(format!("{base}\\yalt\\debug.log"))
    } else {
        let base = match xdg_state.filter(|s| !s.is_empty()) {
            Some(x) => x.trim_end_matches('/').to_string(),
            None => format!("{}/.local/state", home.trim_end_matches('/')),
        };
        PathBuf::from(format!("{base}/yalt/debug.log"))
    }
}

/// Resolve debug log path from CLI args (`--debug`, `--debug=FILE`, `--debug-log FILE`) and
/// optional `YALT_DEBUG_LOG` environment variable. CLI flags take precedence over the env var.
pub fn parse_debug_log_target(
    args: &[String],
    env_val: Option<&str>,
    default_path: PathBuf,
    expand_fn: impl Fn(&str) -> String,
) -> Result<Option<PathBuf>, String> {
    let mut i = 1;
    let mut cli_choice: Option<PathBuf> = None;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--debug" {
            cli_choice = Some(default_path.clone());
        } else if let Some(raw) = a.strip_prefix("--debug=") {
            cli_choice = Some(validate_log_path(raw, &expand_fn)?);
        } else if a == "--debug-log" {
            let next = args
                .get(i + 1)
                .ok_or_else(|| "--debug-log needs a file path".to_string())?;
            cli_choice = Some(validate_log_path(next, &expand_fn)?);
            i += 1;
        } else if let Some(raw) = a.strip_prefix("--debug-log=") {
            cli_choice = Some(validate_log_path(raw, &expand_fn)?);
        }
        i += 1;
    }
    if cli_choice.is_some() {
        return Ok(cli_choice);
    }
    if let Some(raw) = env_val {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("0")
            || trimmed.eq_ignore_ascii_case("false")
            || trimmed.eq_ignore_ascii_case("no")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return Ok(None);
        }
        if trimmed.eq_ignore_ascii_case("1")
            || trimmed.eq_ignore_ascii_case("true")
            || trimmed.eq_ignore_ascii_case("yes")
            || trimmed.eq_ignore_ascii_case("on")
        {
            return Ok(Some(default_path));
        }
        return Ok(Some(validate_log_path(trimmed, &expand_fn)?));
    }
    Ok(None)
}

fn validate_log_path(raw: &str, expand_fn: &impl Fn(&str) -> String) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("debug log path must not be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("debug log path must not contain NUL bytes".to_string());
    }
    Ok(PathBuf::from(expand_fn(trimmed)))
}

/// Strip control characters (including CR/LF/NUL/ESC) and cap length so remote stderr cannot
/// forge extra log lines (CWE-117).
pub fn sanitize_field(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, ch) in s.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Format a `SystemTime` as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`) using Howard Hinnant's
/// civil-from-days algorithm (pure `std`, no external crate needed).
pub fn format_utc_timestamp(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let sod = total_secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn utc_timestamp_matches_known_dates() {
        assert_eq!(
            format_utc_timestamp(UNIX_EPOCH),
            "1970-01-01T00:00:00.000Z"
        );
        // 2024-02-29T23:59:59.456Z (leap day): 19782 days * 86400 + 86399 = 1709251199
        let leap = UNIX_EPOCH + Duration::new(1_709_251_199, 456_000_000);
        assert_eq!(format_utc_timestamp(leap), "2024-02-29T23:59:59.456Z");
        // 2026-12-20T11:45:03.007Z: 20807 days * 86400 + 11*3600 + 45*60 + 3 = 1797767103
        let now_sample = UNIX_EPOCH + Duration::new(1_797_767_103, 7_000_000);
        assert_eq!(
            format_utc_timestamp(now_sample),
            "2026-12-20T11:45:03.007Z"
        );
    }

    #[test]
    fn sanitize_strips_control_chars_and_bounds_length() {
        assert_eq!(
            sanitize_field("ok\nforged=1\r\t\x1b[31m", 64),
            "ok forged=1   [31m"
        );
        let long = "a".repeat(300);
        let cleaned = sanitize_field(&long, 20);
        assert_eq!(cleaned.chars().count(), 21);
        assert!(cleaned.ends_with('…'));
    }

    #[test]
    fn parse_debug_log_target_cli_and_env() {
        let def = PathBuf::from("/state/yalt/debug.log");
        let id = |s: &str| s.replace('~', "/home/alice");

        assert_eq!(
            parse_debug_log_target(&["yalt".into()], None, def.clone(), id).unwrap(),
            None
        );
        assert_eq!(
            parse_debug_log_target(&["yalt".into(), "--debug".into()], None, def.clone(), id)
                .unwrap(),
            Some(def.clone())
        );
        assert_eq!(
            parse_debug_log_target(
                &["yalt".into(), "--debug-log".into(), "~/d.log".into()],
                None,
                def.clone(),
                id
            )
            .unwrap(),
            Some(PathBuf::from("/home/alice/d.log"))
        );
        assert_eq!(
            parse_debug_log_target(&["yalt".into()], Some("1"), def.clone(), id).unwrap(),
            Some(def.clone())
        );
        assert_eq!(
            parse_debug_log_target(&["yalt".into()], Some("0"), def.clone(), id).unwrap(),
            None
        );
        assert_eq!(
            parse_debug_log_target(&["yalt".into()], Some("~/env.log"), def.clone(), id).unwrap(),
            Some(PathBuf::from("/home/alice/env.log"))
        );
        // CLI takes precedence over env
        assert_eq!(
            parse_debug_log_target(
                &["yalt".into(), "--debug=/tmp/cli.log".into()],
                Some("/tmp/env.log"),
                def.clone(),
                id
            )
            .unwrap(),
            Some(PathBuf::from("/tmp/cli.log"))
        );
        assert!(parse_debug_log_target(
            &["yalt".into(), "--debug-log".into()],
            None,
            def,
            id
        )
        .is_err());
    }

    #[test]
    fn debug_logger_writes_timestamped_lines_with_0600_mode() {
        let dir = std::env::temp_dir().join(format!("yalt-dbglog-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("debug.log");
        let logger = DebugLogger::open(path.clone()).unwrap();
        logger.log("Web · www", "stale_timeout", "silent_secs=300\ninjected");
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 1);
        assert!(content.contains("source=\"Web · www\""));
        assert!(content.contains("event=stale_timeout"));
        assert!(content.contains("detail=\"silent_secs=300 injected\""));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
