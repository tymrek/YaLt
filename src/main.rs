// SPDX-License-Identifier: MIT OR Apache-2.0
//! YaLt (Yet another Log tool) — tail remote logs over SSH in tabs.
//!
//! One tab per configured source, each fed by a remote command over ssh (`journalctl -f`,
//! `tail -F`, or custom read-only viewers). Every host-specific setting (title, ssh host and
//! arguments, tabs, optional WireGuard interface/unit, optional heartbeat source, and optional
//! local digest file) is read at startup from `--config FILE` or `~/.config/yalt/yalt.toml`
//! (falling back once to the legacy `~/.config/clusterwatch/config.toml` if the new path is
//! missing). Tabs highlight on new activity and turn red when configured checks report problems.

mod debug_log;
mod version;

use eframe::egui::{self, text::LayoutJob, Color32, FontId, RichText, TextFormat};
use std::collections::{BTreeSet, VecDeque};
use std::io::{BufRead, BufReader};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_LINES: usize = 5000;
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_STDERR_LINES: usize = 32;
const MAX_STDERR_LINE_BYTES: usize = 4 * 1024;
const MAX_QUEUE_MSGS: usize = MAX_LINES * 2;
const MAX_DRAIN_PER_FRAME: usize = 500;
const RECONNECT_BACKLOG: usize = 20;
const RECONNECTED_MARKER: &str = "\u{1b}[90m--- reconnected ---\u{1b}[0m";
const DIGEST_POLL_SECS: u64 = 60;
const DEFAULT_STALE_SECS: u64 = 300;
const DEFAULT_STALE_MAX_SECS: u64 = 3600;
const QUIET_WARN_SECS: u64 = 30;
const RECONNECT_BACKOFF_MIN_SECS: u64 = 2;
const RECONNECT_BACKOFF_MAX_SECS: u64 = 30;
const HEALTH_CMD_TIMEOUT_SECS: u64 = 30;
const CLEAR_UNDO_WINDOW: Duration = Duration::from_secs(10);
const FILTER_INPUT_WIDTH: f32 = 260.0;
const FILTER_CLEAR_BTN_WIDTH: f32 = 18.0;
/// Toolbar width kept free at the right edge for "Clear view" (button plus a gap).
const CLEAR_VIEW_RESERVED_WIDTH: f32 = 100.0;

fn default_tab_mode() -> String {
    "stream".into()
}

fn default_tab_interval() -> u64 {
    60
}

fn default_stale_secs() -> u64 {
    DEFAULT_STALE_SECS
}

fn default_stale_max_secs() -> u64 {
    DEFAULT_STALE_MAX_SECS
}

fn default_true() -> bool {
    true
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// One tab definition in `yalt.toml` (`[[tabs]]`).
#[derive(serde::Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct TabConfig {
    /// Tab title shown in the tab bar.
    title: String,
    /// Remote command tokens (whitespace-separated) executed over ssh.
    command: String,
    /// `"stream"` (tail continuously) or `"every"` (re-run every `interval_secs`).
    #[serde(default = "default_tab_mode")]
    mode: String,
    /// Poll interval in seconds when `mode = "every"`.
    #[serde(default = "default_tab_interval")]
    interval_secs: u64,
    /// Append `-n <lines>` to stream commands (200 on initial connect, 20 on reconnect).
    #[serde(default = "default_true")]
    append_lines_flag: bool,
    /// Optional per-tab override of `stale_secs` (`0` disables forced reconnect on silence).
    #[serde(default)]
    stale_secs: Option<u64>,
    /// Optional per-tab cap in seconds for quiet-only staleness backoff (`>= 1`; defaults to global `stale_max_secs`).
    #[serde(default)]
    stale_max_secs: Option<u64>,
    /// Optional command timeout in seconds when `mode = "every"` (defaults to `interval_secs.clamp(30, 300)`).
    #[serde(default)]
    timeout_secs: Option<u64>,
}

impl TabConfig {
    fn kind(&self) -> Result<Kind, String> {
        if self.stale_max_secs == Some(0) {
            return Err(format!("tab {:?}: stale_max_secs must be >= 1", self.title));
        }
        if self.timeout_secs == Some(0) {
            return Err(format!("tab {:?}: timeout_secs must be >= 1", self.title));
        }
        match self.mode.as_str() {
            "stream" => Ok(Kind::Stream),
            "every" => {
                if self.interval_secs == 0 {
                    Err(format!("tab {:?}: interval_secs must be >= 1", self.title))
                } else {
                    Ok(Kind::Every(self.interval_secs))
                }
            }
            other => Err(format!(
                "tab {:?}: unknown mode {:?} (expected \"stream\" or \"every\")",
                self.title, other
            )),
        }
    }

    fn effective_stale_secs(&self, global_stale_secs: u64) -> u64 {
        self.stale_secs.unwrap_or(global_stale_secs)
    }

    fn effective_stale_max_secs(&self, global_stale_max_secs: u64) -> u64 {
        self.stale_max_secs.unwrap_or(global_stale_max_secs)
    }

    fn every_timeout(&self) -> Duration {
        Duration::from_secs(
            self.timeout_secs
                .unwrap_or_else(|| self.interval_secs.clamp(30, 300)),
        )
    }

    fn remote_args(&self) -> Result<Vec<String>, String> {
        let args: Vec<String> = self.command.split_whitespace().map(String::from).collect();
        if args.is_empty() {
            Err(format!("tab {:?}: command must not be empty", self.title))
        } else {
            Ok(args)
        }
    }
}

fn default_tabs() -> Vec<TabConfig> {
    vec![
        TabConfig {
            title: "System".into(),
            command: "journalctl -f".into(),
            mode: "stream".into(),
            interval_secs: 60,
            append_lines_flag: true,
            stale_secs: None,
            stale_max_secs: None,
            timeout_secs: None,
        },
        TabConfig {
            title: "Auth".into(),
            command: "journalctl -u ssh -f".into(),
            mode: "stream".into(),
            interval_secs: 60,
            append_lines_flag: true,
            stale_secs: None,
            stale_max_secs: None,
            timeout_secs: None,
        },
        TabConfig {
            title: "Status".into(),
            command: "uptime".into(),
            mode: "every".into(),
            interval_secs: 60,
            append_lines_flag: true,
            stale_secs: None,
            stale_max_secs: None,
            timeout_secs: None,
        },
    ]
}

/// Settings, read once at startup. Nothing host-specific is compiled in: these defaults are
/// generic placeholder values (`yalt.example.toml`), used only for keys the file leaves out.
#[derive(serde::Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
struct Config {
    /// Window title.
    title: String,
    /// What `ssh` connects to: an alias from ~/.ssh/config or user@address.
    ssh_host: String,
    /// Extra ssh arguments, e.g. ["-i", "~/.ssh/id_ed25519"].
    ssh_args: Vec<String>,
    /// Optional WireGuard interface to check before connecting ("" = don't check).
    wg_interface: String,
    /// Optional systemd unit started on Linux if `wg_interface` is down at launch ("" = don't start).
    wg_unit: String,
    /// Optional rsync source of a status-bar heartbeat file ("" = disabled).
    heartbeat_remote: String,
    /// ssh key for the heartbeat rsync (~ is expanded).
    heartbeat_key: String,
    /// Optional local digest file ("" = hide the Digest tab).
    digest_file: String,
    /// Silence timeout in seconds before a stream tab recycles its SSH session (default 300; 0 disables).
    #[serde(default = "default_stale_secs")]
    stale_secs: u64,
    /// Upper bound in seconds for quiet-only staleness backoff (default 3600; >= 1).
    /// When a staleness reconnect receives zero new lines beyond the deduplicated backlog,
    /// the next silence threshold doubles up to this cap and resets immediately on any new line.
    #[serde(default = "default_stale_max_secs")]
    stale_max_secs: u64,
    /// Tabs to open over ssh (`[[tabs]]`); generic journalctl/uptime defaults when omitted.
    tabs: Vec<TabConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            title: "YaLt · example.com".into(),
            ssh_host: "user@198.51.100.10".into(),
            ssh_args: Vec::new(),
            wg_interface: String::new(),
            wg_unit: String::new(),
            heartbeat_remote: String::new(),
            heartbeat_key: String::new(),
            digest_file: String::new(),
            stale_secs: DEFAULT_STALE_SECS,
            stale_max_secs: DEFAULT_STALE_MAX_SECS,
            tabs: default_tabs(),
        }
    }
}

static CFG: std::sync::OnceLock<Config> = std::sync::OnceLock::new();

fn cfg() -> &'static Config {
    CFG.get().expect("config is loaded in main")
}

/// Expand leading `~`, `~/`, `~\`, and (on Windows) `%USERPROFILE%` / `%APPDATA%` in paths and
/// `IdentityFile=` / `UserKnownHostsFile=` ssh `-o` arguments.
fn expand_path_for(p: &str, home: &str, appdata: Option<&str>, is_windows: bool) -> String {
    for prefix in ["IdentityFile=", "UserKnownHostsFile="] {
        if let Some(val) = p.strip_prefix(prefix) {
            let expanded = expand_path_for(val, home, appdata, is_windows);
            return format!("{prefix}{expanded}");
        }
    }
    let home = home.trim_end_matches(['/', '\\']);
    if p == "~" {
        return home.to_string();
    }
    if let Some(rest) = p.strip_prefix("~/").or_else(|| {
        if is_windows {
            p.strip_prefix("~\\")
        } else {
            None
        }
    }) {
        if is_windows {
            let rest = rest.replace('/', "\\");
            return format!("{home}\\{rest}");
        }
        return format!("{home}/{rest}");
    }
    if is_windows {
        let mut out = p.to_string();
        if out.contains("%USERPROFILE%") {
            out = out.replace("%USERPROFILE%", home);
        }
        if let Some(ad) = appdata.filter(|s| !s.is_empty()) {
            let ad = ad.trim_end_matches(['/', '\\']);
            if out.contains("%APPDATA%") {
                out = out.replace("%APPDATA%", ad);
            }
        }
        return out;
    }
    p.to_string()
}

fn expand(p: &str) -> String {
    let appdata = std::env::var("APPDATA").ok();
    expand_path_for(p, &home(), appdata.as_deref(), cfg!(windows))
}

fn config_path_for(
    app: &str,
    filename: &str,
    is_windows: bool,
    appdata: Option<&str>,
    xdg: Option<&str>,
    home: &str,
) -> String {
    if is_windows {
        let base = match appdata.filter(|s| !s.is_empty()) {
            Some(ad) => ad.trim_end_matches(['/', '\\']).to_string(),
            None => format!("{}\\AppData\\Roaming", home.trim_end_matches(['/', '\\'])),
        };
        format!("{base}\\{app}\\{filename}")
    } else {
        let base = match xdg.filter(|s| !s.is_empty()) {
            Some(x) => x.trim_end_matches('/').to_string(),
            None => format!("{}/.config", home.trim_end_matches('/')),
        };
        format!("{base}/{app}/{filename}")
    }
}

fn default_config_path_for(
    is_windows: bool,
    appdata: Option<&str>,
    xdg: Option<&str>,
    home: &str,
) -> String {
    config_path_for("yalt", "yalt.toml", is_windows, appdata, xdg, home)
}

fn legacy_config_path_for(
    is_windows: bool,
    appdata: Option<&str>,
    xdg: Option<&str>,
    home: &str,
) -> String {
    config_path_for(
        "clusterwatch",
        "config.toml",
        is_windows,
        appdata,
        xdg,
        home,
    )
}

fn default_config_path() -> String {
    let appdata = std::env::var("APPDATA").ok();
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    default_config_path_for(cfg!(windows), appdata.as_deref(), xdg.as_deref(), &home())
}

fn legacy_config_path() -> String {
    let appdata = std::env::var("APPDATA").ok();
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    legacy_config_path_for(cfg!(windows), appdata.as_deref(), xdg.as_deref(), &home())
}

fn state_digest_seen_path_for(
    app: &str,
    is_windows: bool,
    localappdata: Option<&str>,
    xdg_state: Option<&str>,
    home: &str,
) -> PathBuf {
    if is_windows {
        let base = match localappdata.filter(|s| !s.is_empty()) {
            Some(ad) => ad.trim_end_matches(['/', '\\']).to_string(),
            None => format!("{}\\AppData\\Local", home.trim_end_matches(['/', '\\'])),
        };
        PathBuf::from(format!("{base}\\{app}\\digest-seen"))
    } else {
        let base = match xdg_state.filter(|s| !s.is_empty()) {
            Some(x) => x.trim_end_matches('/').to_string(),
            None => format!("{}/.local/state", home.trim_end_matches('/')),
        };
        PathBuf::from(format!("{base}/{app}/digest-seen"))
    }
}

fn default_digest_seen_path_for(
    is_windows: bool,
    localappdata: Option<&str>,
    xdg_state: Option<&str>,
    home: &str,
) -> PathBuf {
    state_digest_seen_path_for("yalt", is_windows, localappdata, xdg_state, home)
}

fn legacy_digest_seen_path_for(
    is_windows: bool,
    localappdata: Option<&str>,
    xdg_state: Option<&str>,
    home: &str,
) -> PathBuf {
    state_digest_seen_path_for("clusterwatch", is_windows, localappdata, xdg_state, home)
}

fn default_digest_seen_path() -> PathBuf {
    let localappdata = std::env::var("LOCALAPPDATA").ok();
    let xdg_state = std::env::var("XDG_STATE_HOME").ok();
    default_digest_seen_path_for(
        cfg!(windows),
        localappdata.as_deref(),
        xdg_state.as_deref(),
        &home(),
    )
}

fn legacy_digest_seen_path() -> PathBuf {
    let localappdata = std::env::var("LOCALAPPDATA").ok();
    let xdg_state = std::env::var("XDG_STATE_HOME").ok();
    legacy_digest_seen_path_for(
        cfg!(windows),
        localappdata.as_deref(),
        xdg_state.as_deref(),
        &home(),
    )
}

/// Load the seen digest hash from `primary`, falling back once to `legacy` if `primary` is
/// missing or unreadable. Returns `(hash, used_legacy_fallback)`.
fn load_digest_seen_with_fallback(primary: &Path, legacy: &Path) -> (Option<String>, bool) {
    if let Some(h) = load_digest_seen(primary) {
        return (Some(h), false);
    }
    match load_digest_seen(legacy) {
        Some(h) => (Some(h), true),
        None => (None, false),
    }
}

/// SHA-256 digest returning 64 lowercase hex characters.
fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Load the last-seen Digest SHA-256 hash. Missing, unreadable, oversized, or corrupt -> `None`.
fn load_digest_seen(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > 256 {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if is_sha256_hex(trimmed) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

static DIGEST_SEEN_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Persist the seen Digest SHA-256 hash atomically (temp file in same directory + rename).
/// Directory mode 0700 and file mode 0600 on Unix.
fn save_digest_seen(path: &Path, hash: &str) -> std::io::Result<()> {
    if !is_sha256_hex(hash) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid sha256 hash",
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let seq = DIGEST_SEEN_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("digest-seen");
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut f = opts.open(&tmp)?;
        f.write_all(hash.to_ascii_lowercase().as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(parent) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn persist_digest_seen_async(path: PathBuf, hash: String) {
    thread::spawn(move || {
        let _ = save_digest_seen(&path, &hash);
    });
}

/// Load config from `explicit` (`--config FILE`), else `primary` (`yalt/yalt.toml`),
/// falling back once to `legacy` (`clusterwatch/config.toml`) when `primary` is missing.
/// Returns `(config, loaded_path, optional_fallback_notice)`.
fn load_config_from_paths(
    explicit: Option<&str>,
    primary: &str,
    legacy: &str,
) -> Result<(Config, String, Option<String>), String> {
    let (path, fallback_notice) = match explicit {
        Some(p) => (p.to_string(), None),
        None => {
            if Path::new(primary).exists() {
                (primary.to_string(), None)
            } else if Path::new(legacy).exists() {
                (
                    legacy.to_string(),
                    Some(format!(
                        "yalt: {primary} not found; reading legacy config {legacy} (move it to {primary})"
                    )),
                )
            } else {
                (primary.to_string(), None)
            }
        }
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{path}: {e}\ncopy yalt.example.toml there and set your values"))?;
    let mut c: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    if c.stale_max_secs == 0 {
        return Err(format!("{path}: stale_max_secs must be >= 1"));
    }
    if c.tabs.is_empty() {
        return Err(format!("{path}: [[tabs]] must define at least one tab"));
    }
    for t in &c.tabs {
        t.kind().map_err(|e| format!("{path}: {e}"))?;
        t.remote_args().map_err(|e| format!("{path}: {e}"))?;
    }
    c.heartbeat_key = expand(&c.heartbeat_key);
    // SR-36: the key path goes into rsync -e, whose tokenizer doesn't undo shell quoting: a
    // quote, backslash or control character can't be passed safely, so it is refused here.
    // Only where rsync runs: never on Windows (no heartbeat there; its paths have backslashes)
    if !cfg!(windows) && !c.heartbeat_remote.is_empty() && !rsync_e_safe(&c.heartbeat_key) {
        return Err(format!(
            "{path}: heartbeat_key {:?}: quotes, backslashes and control characters aren't allowed in the path: rename the file",
            c.heartbeat_key
        ));
    }
    c.digest_file = expand(&c.digest_file);
    c.ssh_args = c.ssh_args.iter().map(|a| expand(a)).collect();
    Ok((c, path, fallback_notice))
}

/// `--config FILE`, else `%APPDATA%\yalt\yalt.toml` on Windows or
/// `$XDG_CONFIG_HOME` (or `~/.config`)/yalt/yalt.toml on Linux (with a one-time read
/// fallback to the legacy clusterwatch config path).
/// A missing file is an error: YaLt never guesses where to connect.
fn load_config() -> Result<(Config, String), String> {
    let args: Vec<String> = std::env::args().collect();
    let explicit = match args.iter().position(|a| a == "--config") {
        Some(i) => Some(args.get(i + 1).cloned().ok_or("--config needs a file")?),
        None => None,
    };
    let primary = default_config_path();
    let legacy = legacy_config_path();
    let (c, path, notice) = load_config_from_paths(explicit.as_deref(), &primary, &legacy)?;
    if let Some(msg) = notice {
        eprintln!("{msg}");
    }
    Ok((c, path))
}

/// SR-36: a path that can go into rsync -e as one quoted word (rsync's own tokenizer doesn't
/// undo shell quoting, so no quote, backslash or control character).
fn rsync_e_safe(p: &str) -> bool {
    !p.chars()
        .any(|ch| ch == '\'' || ch == '"' || ch == '\\' || ch.is_control())
}

struct TabQueueInner {
    msgs: VecDeque<Msg>,
    closed: bool,
    dropped_lines: u64,
}

#[derive(Clone)]
struct TabTx {
    inner: Arc<Mutex<TabQueueInner>>,
    cap: usize,
}

struct TabRx {
    inner: Arc<Mutex<TabQueueInner>>,
}

impl Drop for TabRx {
    fn drop(&mut self) {
        lock_unpoisoned(&self.inner).closed = true;
    }
}

fn tab_channel() -> (TabTx, TabRx) {
    tab_channel_with_cap(MAX_QUEUE_MSGS)
}

fn tab_channel_with_cap(cap: usize) -> (TabTx, TabRx) {
    let inner = Arc::new(Mutex::new(TabQueueInner {
        msgs: VecDeque::new(),
        closed: false,
        dropped_lines: 0,
    }));
    (
        TabTx {
            inner: inner.clone(),
            cap: cap.max(1),
        },
        TabRx { inner },
    )
}

impl TabTx {
    /// Non-blocking bounded enqueue: never blocks worker threads even if the UI window is
    /// minimized, and never grows unboundedly in RAM. Drops the oldest queued `Msg::Line` if
    /// full while preserving `Msg::Status`, `Msg::Replace`, and `Msg::ReplaceDigest`.
    fn send(&self, msg: Msg) -> bool {
        let mut q = lock_unpoisoned(&self.inner);
        if q.closed {
            return false;
        }
        if q.msgs.len() >= self.cap {
            if let Some(pos) = q.msgs.iter().position(|m| matches!(m, Msg::Line(_))) {
                q.msgs.remove(pos);
                q.dropped_lines += 1;
            } else if matches!(msg, Msg::Line(_)) {
                q.dropped_lines += 1;
                return true;
            }
        }
        q.msgs.push_back(msg);
        true
    }

    fn is_closed(&self) -> bool {
        lock_unpoisoned(&self.inner).closed
    }
}

impl TabRx {
    fn try_recv(&self) -> Option<Msg> {
        lock_unpoisoned(&self.inner).msgs.pop_front()
    }

    fn has_more(&self) -> bool {
        !lock_unpoisoned(&self.inner).msgs.is_empty()
    }

    #[cfg(test)]
    fn dropped_lines(&self) -> u64 {
        lock_unpoisoned(&self.inner).dropped_lines
    }
}

enum Msg {
    Line(String),
    Marker(String),
    Replace(Vec<String>),
    ReplaceDigest {
        lines: Vec<String>,
        alert_sig: String,
    },
    Status(String),
}

#[derive(Debug, PartialEq, Eq)]
enum ReconnectEvent {
    Marker,
    Line(String),
}

struct ReconnectState {
    tail: Vec<String>,
    buf: Vec<String>,
    best_match: usize,
    marker_emitted: bool,
    emit_marker_if_empty: bool,
}

/// Deduplicates the overlapping `-n 20` backlog printed when an SSH stream reconnects.
///
/// Tracks the last `max_overlap` lines shown before a disconnect and matches the longest
/// suffix of that tail against the prefix of the new backlog, dropping only lines already
/// shown without losing lines that arrived during the gap or over-deduping identical runs.
struct ReconnectDeduper {
    max_overlap: usize,
    recent: VecDeque<String>,
    reconnecting: Option<ReconnectState>,
}

impl ReconnectDeduper {
    fn new(max_overlap: usize) -> Self {
        Self {
            max_overlap,
            recent: VecDeque::new(),
            reconnecting: None,
        }
    }

    fn record(&mut self, line: &str) {
        if self.max_overlap == 0 {
            return;
        }
        if self.recent.len() == self.max_overlap {
            self.recent.pop_front();
        }
        self.recent.push_back(line.to_string());
    }

    fn start_reconnect(&mut self) {
        self.reconnecting = Some(ReconnectState {
            tail: self.recent.iter().cloned().collect(),
            buf: Vec::new(),
            best_match: 0,
            marker_emitted: false,
            emit_marker_if_empty: true,
        });
    }

    /// Start a staleness-triggered refresh reconnect: suppresses the `--- reconnected ---`
    /// marker when zero new lines arrived so genuinely quiet tabs are never spammed.
    fn start_quiet_reconnect(&mut self) {
        self.reconnecting = Some(ReconnectState {
            tail: self.recent.iter().cloned().collect(),
            buf: Vec::new(),
            best_match: 0,
            marker_emitted: false,
            emit_marker_if_empty: false,
        });
    }

    fn abort_reconnect(&mut self) {
        self.reconnecting = None;
    }

    fn is_reconnecting(&self) -> bool {
        self.reconnecting.is_some()
    }

    fn push(&mut self, line: String) -> Vec<ReconnectEvent> {
        let Some(mut st) = self.reconnecting.take() else {
            self.record(&line);
            return vec![ReconnectEvent::Line(line)];
        };

        if st.tail.is_empty() {
            let mut out = Vec::new();
            if !st.marker_emitted && st.emit_marker_if_empty {
                out.push(ReconnectEvent::Marker);
            }
            self.record(&line);
            out.push(ReconnectEvent::Line(line));
            return out;
        }

        st.buf.push(line);
        let blen = st.buf.len();
        let tlen = st.tail.len();

        let mut any_match = false;
        let mut can_extend = false;
        if blen <= tlen {
            let max_start = tlen - blen;
            for s in 0..=max_start {
                if st.tail[s..s + blen] == st.buf[..] {
                    any_match = true;
                    if s == max_start {
                        st.best_match = blen;
                    } else {
                        can_extend = true;
                    }
                }
            }
        }

        if any_match && can_extend {
            self.reconnecting = Some(st);
            return Vec::new();
        }

        self.emit_resolved(st)
    }

    fn finish_backlog(&mut self) -> Vec<ReconnectEvent> {
        match self.reconnecting.take() {
            Some(st) => self.emit_resolved(st),
            None => Vec::new(),
        }
    }

    fn emit_resolved(&mut self, st: ReconnectState) -> Vec<ReconnectEvent> {
        let mut out = Vec::new();
        let has_new = st.buf.len() > st.best_match;
        if !st.marker_emitted && (st.emit_marker_if_empty || has_new) {
            out.push(ReconnectEvent::Marker);
        }
        for l in st.buf.into_iter().skip(st.best_match) {
            self.record(&l);
            out.push(ReconnectEvent::Line(l));
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stream,
    Every(u64),
    File,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDigest {
    date: String,
    defcon: u8,
    style: String,
    alert_sig: String,
    lines: Vec<String>,
}

/// Parse the atomic file written by `vh-digest` (`latest_file`).
///
/// Format:
///   VH-DIGEST date=YYYY-MM-DD defcon=N style=...
///   <styled text>
///   --- facts ---
///   <plain facts block>
///   <footer line>
///   VH-DIGEST-END
///
/// Returns `None` if the header, facts section, or closing `VH-DIGEST-END` sentinel is missing
/// so a half-written or truncated file is never displayed.
fn parse_digest(raw: &str) -> Option<ParsedDigest> {
    let raw_lines: Vec<&str> = raw.lines().collect();
    if raw_lines.len() < 4 {
        return None;
    }
    let header = raw_lines[0].strip_prefix("VH-DIGEST ")?;
    let last_nonempty = raw_lines.iter().rposition(|l| !l.trim().is_empty())?;
    if raw_lines[last_nonempty].trim() != "VH-DIGEST-END" {
        return None;
    }

    let mut date: Option<String> = None;
    let mut defcon: Option<u8> = None;
    let mut style = String::new();
    let mut rest = header.trim();
    while !rest.is_empty() {
        if let Some(s) = rest.strip_prefix("style=") {
            style = s.trim().to_string();
            break;
        }
        let (tok, tail) = match rest.split_once(' ') {
            Some((t, r)) => (t, r.trim_start()),
            None => (rest, ""),
        };
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "date" if !v.is_empty() => date = Some(v.to_string()),
                "defcon" => {
                    let lvl: u8 = v.parse().ok()?;
                    if (1..=5).contains(&lvl) {
                        defcon = Some(lvl);
                    }
                }
                _ => {}
            }
        }
        rest = tail;
    }

    let date = date?;
    let defcon = defcon?;
    let body = &raw_lines[1..last_nonempty];
    if !body.iter().any(|l| l.trim() == "--- facts ---") {
        return None;
    }

    let mut lines = Vec::with_capacity(body.len() + 2);
    let style_suffix = if style.is_empty() || style == "none" {
        String::new()
    } else {
        format!(" · style: {style}")
    };
    lines.push(format!(
        "=== Digest · {date} · DEFCON {defcon}{style_suffix} ==="
    ));
    for l in body {
        lines.push((*l).to_string());
    }
    // Trim trailing blank lines just before VH-DIGEST-END.
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }

    let alert_sig = if defcon <= 3 {
        let raw_sig = format!("{date}|{defcon}|{style}|{}|{}", raw.len(), body.join("\n"));
        sha256_hex(raw_sig.as_bytes())
    } else {
        String::new()
    };

    Some(ParsedDigest {
        date,
        defcon,
        style,
        alert_sig,
        lines,
    })
}

#[derive(Debug, PartialEq, Eq)]
enum DigestPoll {
    Missing,
    Unchanged,
    Incomplete,
    Error(String),
    Updated(ParsedDigest),
}

struct DigestWatcher {
    path: PathBuf,
    last_stamp: Option<(Option<std::time::SystemTime>, u64)>,
    loaded_once: bool,
}

impl DigestWatcher {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            last_stamp: None,
            loaded_once: false,
        }
    }

    fn poll(&mut self) -> DigestPoll {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.last_stamp = None;
                return DigestPoll::Missing;
            }
            Err(e) => return DigestPoll::Error(format!("cannot stat digest file: {e}")),
        };
        let stamp = (meta.modified().ok(), meta.len());
        if self.loaded_once && self.last_stamp == Some(stamp) {
            return DigestPoll::Unchanged;
        }
        let raw = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.last_stamp = None;
                return DigestPoll::Missing;
            }
            Err(e) => return DigestPoll::Error(format!("cannot read digest file: {e}")),
        };
        match parse_digest(&raw) {
            Some(parsed) => {
                self.last_stamp = Some(stamp);
                self.loaded_once = true;
                DigestPoll::Updated(parsed)
            }
            // Do not update last_stamp so a subsequent poll picks up the finished file.
            None => DigestPoll::Incomplete,
        }
    }
}

/// Cleared lines held temporarily so "Clear view" can be undone without a confirmation dialog.
/// Counts toward `MAX_LINES` alongside `Tab::lines` so per-tab memory stays bounded.
struct PendingClear {
    /// Cleared lines in ascending `seq` order.
    lines: VecDeque<(u64, String)>,
    /// Number of lines originally cleared when "Clear view" was triggered.
    original_count: usize,
    /// Monotonic deadline after which the held copy is dropped.
    expires_at: Instant,
    /// Scroll state before clearing so Undo returns the reader in place.
    was_pinned: bool,
    saved_offset: f32,
}

struct Tab {
    title: String,
    /// (sequence number, raw line). Sequence numbers survive the ring buffer
    /// dropping old lines, so a selection stays on the lines it was made on.
    lines: VecDeque<(u64, String)>,
    next_seq: u64,
    /// Cleared lines kept for `CLEAR_UNDO_WINDOW` after "Clear view" (bounded with `lines`).
    pending_clear: Option<PendingClear>,
    /// Selected lines (by sequence number) and the anchor for shift-click ranges.
    picked: BTreeSet<u64>,
    anchor: Option<u64>,
    unread: usize,
    alert: bool,
    /// The current alert signature (non-zero problem lines or DEFCON <= 3 digest).
    current_sig: String,
    /// The alert signature the user has already looked at. The tab goes red again only
    /// when `current_sig` changes (a new problem, count going up, or a new DEFCON <= 3 digest).
    seen_problems: String,
    status: String,
    rx: TabRx,
    /// Manual reconnect signal for `Kind::Stream` tabs.
    reconnect_req: Arc<AtomicBool>,
    filter: String,
    /// Tracks whether this tab's filter input held focus at the end of the previous frame
    /// (egui's `begin_pass` clears focus on `Escape` before `ui()` runs).
    filter_focused: bool,
    follow: bool,
    kind: Kind,
    /// Scroll state, per tab: `pinned` = sitting at the newest line and staying there.
    pinned: bool,
    offset: f32,
    view_h: f32,
    /// A jump asked for by Home/End/PgUp/PgDn/arrows, applied on the next layout.
    jump: Option<f32>,
}

#[derive(Default, Clone)]
struct Health {
    wg_up: bool,
    level: Option<u8>,
    defcon: String,
    disk: String,
    hb_age: Option<u64>,
    note: String,
}

struct App {
    tabs: Vec<Tab>,
    sel: usize,
    health: Arc<Mutex<Health>>,
    children: Arc<Mutex<Vec<Child>>>,
    stop_flag: Arc<AtomicBool>,
    digest_seen_path: PathBuf,
    dark: bool,
    wg_msg: Arc<Mutex<String>>,
    #[cfg(not(windows))]
    wg_starting: Arc<AtomicBool>,
    /// Kept alive for the whole run: on X11 the process itself serves the
    /// PRIMARY selection, so the handle must outlive the copy. Disabled on Windows
    /// (PRIMARY selection is X11-only; standard clipboard uses egui's built-in handler).
    #[cfg(target_os = "linux")]
    primary: Option<arboard::Clipboard>,
    copy_note: String,
    /// Mouse sweep across lines: the line the button went down on, and whether the sweep
    /// has left that line (then it selects whole lines instead of text).
    drag_from: Option<u64>,
    drag_multi: bool,
    /// X convention: whatever is selected is the PRIMARY selection, no Ctrl+C needed.
    /// A text selection inside one line is fetched by injecting a Copy event next frame.
    #[cfg(target_os = "linux")]
    auto_primary_next: bool,
}

fn home() -> String {
    #[cfg(windows)]
    {
        if let Ok(u) = std::env::var("USERPROFILE") {
            if !u.is_empty() {
                return u;
            }
        }
        if let Ok(h) = std::env::var("HOME") {
            if !h.is_empty() {
                return h;
            }
        }
        if let (Ok(d), Ok(p)) = (std::env::var("HOMEDRIVE"), std::env::var("HOMEPATH")) {
            if !d.is_empty() || !p.is_empty() {
                return format!("{d}{p}");
            }
        }
        ".".into()
    }
    #[cfg(not(windows))]
    {
        std::env::var("HOME").unwrap_or_else(|_| ".".into())
    }
}

/// Hide child console windows on Windows so background `ssh.exe` / `sc.exe` calls never flash
/// black terminal windows while the GUI is open.
#[cfg(windows)]
fn hide_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_cmd: &mut Command) {}

/// Tunnel name sanity check for WireGuard for Windows (`WireGuardTunnel$<name>`).
#[cfg_attr(not(windows), allow(dead_code))]
fn valid_wg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Parse `sc.exe query WireGuardTunnel$<name>` output: true when the STATE line says RUNNING.
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_sc_query_running(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("STATE") && trimmed.contains("RUNNING")
    })
}

fn wg_up() -> bool {
    if cfg().wg_interface.is_empty() {
        return true;
    }
    #[cfg(windows)]
    {
        let name = &cfg().wg_interface;
        if !valid_wg_name(name) {
            return false;
        }
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let sc = format!(r"{}\System32\sc.exe", sysroot.trim_end_matches(['\\', '/']));
        let service = format!("WireGuardTunnel${name}");
        let mut cmd = Command::new(&sc);
        cmd.args(["query", &service]).stdin(Stdio::null());
        hide_console(&mut cmd);
        cmd.output()
            .map(|o| {
                o.status.success() && parse_sc_query_running(&String::from_utf8_lossy(&o.stdout))
            })
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        Command::new("ip")
            .args(["link", "show", &cfg().wg_interface])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Uses polkit on Linux: no prompt with a local polkit rule, else the desktop asks for a
/// password. On Windows, never attempts to start or elevate a WireGuard tunnel.
#[cfg(not(windows))]
fn start_wg() -> String {
    if cfg().wg_unit.is_empty() {
        return String::new();
    }
    match Command::new("systemctl")
        .args(["start", &cfg().wg_unit])
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) if o.status.success() => "WireGuard started".into(),
        Ok(o) => format!(
            "WireGuard start failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => format!("WireGuard start failed: {e}"),
    }
}

/// Run WireGuard start (or startup check + start) off the UI thread so the UI never blocks
/// on `ip` or `systemctl`/polkit.
#[cfg(not(windows))]
fn start_wg_async(
    only_if_down: bool,
    wg_msg: Arc<Mutex<String>>,
    wg_starting: Arc<AtomicBool>,
    ctx: egui::Context,
) {
    if cfg().wg_unit.is_empty() {
        return;
    }
    if wg_starting.swap(true, Ordering::AcqRel) {
        return;
    }
    if !only_if_down {
        *lock_unpoisoned(&wg_msg) = "starting WireGuard…".into();
        ctx.request_repaint();
    }
    thread::spawn(move || {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let should_start = !only_if_down || !wg_up();
            if should_start {
                if only_if_down {
                    *lock_unpoisoned(&wg_msg) = "starting WireGuard…".into();
                    ctx.request_repaint();
                }
                debug_log::log_event("wireguard", "start_begin", &cfg().wg_unit);
                let msg = start_wg();
                debug_log::log_event("wireguard", "start_done", &msg);
                *lock_unpoisoned(&wg_msg) = msg;
                ctx.request_repaint();
            }
        }));
        wg_starting.store(false, Ordering::Release);
        ctx.request_repaint();
    });
}

/// Ordered candidate locations for Windows' built-in OpenSSH client (`ssh.exe`), followed by
/// entries on `PATH`. Pure helper so it is unit-tested on Linux.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_ssh_candidates(system_root: Option<&str>, path_env: Option<&str>) -> Vec<PathBuf> {
    let root = system_root
        .filter(|s| !s.is_empty())
        .unwrap_or(r"C:\Windows")
        .trim_end_matches(['\\', '/']);
    let mut out = vec![
        PathBuf::from(format!(r"{root}\System32\OpenSSH\ssh.exe")),
        PathBuf::from(format!(r"{root}\Sysnative\OpenSSH\ssh.exe")),
    ];
    if let Some(path) = path_env {
        for raw in path.split(';') {
            let dir = raw.trim().trim_matches('"').trim_end_matches(['\\', '/']);
            if dir.is_empty() {
                continue;
            }
            let cand = PathBuf::from(format!(r"{dir}\ssh.exe"));
            if !out.iter().any(|p| {
                p.to_string_lossy()
                    .eq_ignore_ascii_case(&cand.to_string_lossy())
            }) {
                out.push(cand);
            }
        }
    }
    out
}

#[cfg_attr(not(windows), allow(dead_code))]
fn locate_windows_ssh<F: Fn(&Path) -> bool>(
    system_root: Option<&str>,
    path_env: Option<&str>,
    exists: F,
) -> Result<PathBuf, String> {
    let candidates = windows_ssh_candidates(system_root, path_env);
    for cand in &candidates {
        if exists(cand) {
            return Ok(cand.clone());
        }
    }
    let primary = &candidates[0];
    Err(format!(
        "Windows OpenSSH client not found (checked {} and PATH). Install 'OpenSSH Client' in Windows Settings -> System -> Optional features.",
        primary.display()
    ))
}

fn ssh_binary() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let sysroot = std::env::var("SystemRoot").ok();
        let path_env = std::env::var("PATH").ok();
        locate_windows_ssh(sysroot.as_deref(), path_env.as_deref(), |p| p.is_file())
    }
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from("ssh"))
    }
}

fn ssh_cmd(remote: &[String]) -> Result<Command, String> {
    ssh_cmd_with(remote, &[])
}

/// One word for the shell rsync -e hands the ssh command line to (SR-24: a key path with a
/// space or a leading '-' can't break or inject). Linux/Unix only: Windows never shells out.
#[cfg(not(windows))]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// ssh to `ssh_host`; `extra` are ssh options placed before the configured ssh_args.
/// Passed directly as OS argv (never through `sh -c` or `cmd /c`).
fn ssh_cmd_with(remote: &[String], extra: &[&str]) -> Result<Command, String> {
    let bin = ssh_binary()?;
    let mut c = Command::new(bin);
    // SR-24: StrictHostKeyChecking=yes on the command line beats an accept-new in ~/.ssh/config
    c.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
    ]);
    c.args(extra);
    c.args(&cfg().ssh_args);
    c.arg(&cfg().ssh_host);
    c.args(remote);
    hide_console(&mut c);
    Ok(c)
}

/// Read one `\n`-terminated line into UTF-8 with lossy replacement (invalid UTF-8 never kills
/// the reader thread) and a hard byte cap (`max_bytes`) so an unbounded line without newlines
/// cannot OOM the process. Excess bytes up to `\n` are drained and discarded.
fn read_line_lossy_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            if buf.is_empty() && !truncated {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..pos];
            let room = max_bytes.saturating_sub(buf.len());
            if chunk.len() <= room {
                buf.extend_from_slice(chunk);
            } else {
                buf.extend_from_slice(&chunk[..room]);
                truncated = true;
            }
            reader.consume(pos + 1);
            break;
        } else {
            let room = max_bytes.saturating_sub(buf.len());
            if avail.len() <= room {
                buf.extend_from_slice(avail);
            } else {
                buf.extend_from_slice(&avail[..room]);
                truncated = true;
            }
            let len = avail.len();
            reader.consume(len);
        }
    }
    if !truncated && buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let mut s = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        s.push_str(" [truncated]");
    }
    Ok(Some(s))
}

/// Continuously drain a child's stderr pipe in a background thread into a bounded ring buffer
/// (`MAX_STDERR_LINES`) so the 64 KiB OS pipe buffer can never fill up and deadlock `ssh`.
fn spawn_stderr_drain(
    err: std::process::ChildStderr,
) -> (Arc<Mutex<VecDeque<String>>>, thread::JoinHandle<()>) {
    let buf = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STDERR_LINES)));
    let dst = buf.clone();
    let handle = thread::spawn(move || {
        let _ = catch_unwind(AssertUnwindSafe(move || {
            let mut reader = BufReader::new(err);
            while let Ok(Some(line)) = read_line_lossy_bounded(&mut reader, MAX_STDERR_LINE_BYTES)
            {
                let mut q = lock_unpoisoned(&dst);
                if q.len() >= MAX_STDERR_LINES {
                    q.pop_front();
                }
                q.push_back(line);
            }
        }));
    });
    (buf, handle)
}

fn last_stderr_line(buf: &Arc<Mutex<VecDeque<String>>>) -> Option<String> {
    lock_unpoisoned(buf)
        .iter()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
}

fn take_tracked_child(children: &Arc<Mutex<Vec<Child>>>, pid: u32) -> Option<Child> {
    let mut ch = lock_unpoisoned(children);
    ch.iter().position(|c| c.id() == pid).map(|i| ch.remove(i))
}

fn kill_and_reap_child(children: &Arc<Mutex<Vec<Child>>>, pid: u32) -> Option<ExitStatus> {
    let mut c = take_tracked_child(children, pid)?;
    match c.try_wait() {
        Ok(Some(st)) => Some(st),
        _ => {
            let _ = c.kill();
            c.wait().ok()
        }
    }
}

/// Wait briefly for a child whose stdout closed to exit cleanly; if it is still running after
/// `grace`, kill and reap it so the worker can never block indefinitely.
fn reap_or_kill_child(
    children: &Arc<Mutex<Vec<Child>>>,
    pid: u32,
    grace: Duration,
) -> Option<ExitStatus> {
    let mut c = take_tracked_child(children, pid)?;
    let deadline = Instant::now() + grace;
    loop {
        match c.try_wait() {
            Ok(Some(st)) => return Some(st),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = c.kill();
                return c.wait().ok();
            }
        }
    }
}

struct TimedCmdResult {
    status: ExitStatus,
    stdout_lines: Vec<String>,
    stderr_tail: Option<String>,
}

enum TimedCmdError {
    Spawn(std::io::Error),
    TimedOut,
}

/// Run a short-lived command with bounded stdout/stderr draining, child tracking, and a hard
/// wall-clock timeout (kills and reaps on timeout or shutdown).
fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    max_stdout_lines: usize,
    children: &Arc<Mutex<Vec<Child>>>,
    stop_flag: &Arc<AtomicBool>,
) -> Result<TimedCmdResult, TimedCmdError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(TimedCmdError::Spawn)?;
    let out = child.stdout.take().expect("stdout was piped");
    let err = child.stderr.take().expect("stderr was piped");
    let pid = child.id();
    lock_unpoisoned(children).push(child);

    let (stderr_buf, stderr_handle) = spawn_stderr_drain(err);
    let (done_tx, done_rx) = mpsc::channel::<Vec<String>>();
    let stdout_handle = thread::spawn(move || {
        let mut lines = Vec::new();
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let mut reader = BufReader::new(out);
            while let Ok(Some(line)) = read_line_lossy_bounded(&mut reader, MAX_LINE_BYTES) {
                if lines.len() < max_stdout_lines {
                    lines.push(line);
                }
            }
        }));
        let _ = done_tx.send(lines);
    });

    let deadline = Instant::now() + timeout;
    let stdout_lines = loop {
        if stop_flag.load(Ordering::Acquire) {
            let _ = kill_and_reap_child(children, pid);
            // Do not block joining reader threads: a grandchild (e.g. ProxyCommand) may still
            // hold a pipe FD briefly after the child is killed.
            drop(stdout_handle);
            drop(stderr_handle);
            return Err(TimedCmdError::TimedOut);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let _ = kill_and_reap_child(children, pid);
            drop(stdout_handle);
            drop(stderr_handle);
            return Err(TimedCmdError::TimedOut);
        }
        match done_rx.recv_timeout(left.min(Duration::from_millis(100))) {
            Ok(lines) => break lines,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break Vec::new(),
        }
    };

    let status = reap_or_kill_child(children, pid, Duration::from_secs(2));
    drop(stdout_handle);
    let _ = stderr_handle.join();
    let stderr_tail = last_stderr_line(&stderr_buf);
    match status {
        Some(status) => Ok(TimedCmdResult {
            status,
            stdout_lines,
            stderr_tail,
        }),
        None => Err(TimedCmdError::TimedOut),
    }
}

fn send_events(events: Vec<ReconnectEvent>, tx: &TabTx, ctx: &egui::Context) -> bool {
    for ev in events {
        let msg = match ev {
            ReconnectEvent::Marker => Msg::Marker(RECONNECTED_MARKER.to_string()),
            ReconnectEvent::Line(l) => Msg::Line(l),
        };
        if !tx.send(msg) {
            return false;
        }
        ctx.request_repaint();
    }
    true
}

#[derive(Clone, Debug)]
struct StreamTuning {
    quiet_warn: Duration,
    stale_timeout: Option<Duration>,
    stale_timeout_max: Option<Duration>,
    backoff_min: Duration,
    backoff_max: Duration,
    healthy_reset: Duration,
    backlog_settle: Duration,
    empty_connect_confirm: Duration,
    poll_tick: Duration,
}

impl StreamTuning {
    fn for_stale(stale_secs: u64, stale_max_secs: u64) -> Self {
        let base = (stale_secs > 0).then(|| Duration::from_secs(stale_secs));
        let max = base.map(|b| Duration::from_secs(stale_max_secs).max(b));
        Self {
            quiet_warn: Duration::from_secs(QUIET_WARN_SECS),
            stale_timeout: base,
            stale_timeout_max: max,
            backoff_min: Duration::from_secs(RECONNECT_BACKOFF_MIN_SECS),
            backoff_max: Duration::from_secs(RECONNECT_BACKOFF_MAX_SECS),
            healthy_reset: Duration::from_secs(30),
            backlog_settle: Duration::from_millis(500),
            empty_connect_confirm: Duration::from_secs(11),
            poll_tick: Duration::from_millis(500),
        }
    }

    #[cfg(test)]
    fn for_stale_secs(stale_secs: u64) -> Self {
        Self::for_stale(stale_secs, DEFAULT_STALE_MAX_SECS)
    }
}

/// Compute the next staleness threshold after a `stale_timeout` disconnect.
///
/// If the session emitted at least one genuinely new line (beyond any deduplicated reconnect
/// backlog), the threshold resets to `base`. Otherwise the quiet tab doubles its threshold up
/// to `max` (never below `base`, saturating to avoid overflow), so genuinely quiet sources stop
/// churning SSH logins every 5 minutes while a hung remote command still recovers within `max`.
fn next_stale_limit(
    base: Option<Duration>,
    max: Option<Duration>,
    current: Option<Duration>,
    emitted_new_line: bool,
) -> Option<Duration> {
    let base = base?;
    if emitted_new_line {
        return Some(base);
    }
    let cur = current.unwrap_or(base);
    let cap = max.unwrap_or(base).max(base);
    Some(cur.saturating_mul(2).min(cap))
}

fn events_have_line(events: &[ReconnectEvent]) -> bool {
    events.iter().any(|e| matches!(e, ReconnectEvent::Line(_)))
}

enum ReaderMsg {
    Line(String),
    IoError(String),
    Panicked(String),
}

enum DisconnectReason {
    Manual,
    Stale(u64),
    ReaderError(String),
    ReaderPanic(String),
    Eof,
}

fn sleep_interruptible(
    dur: Duration,
    stop_flag: &Arc<AtomicBool>,
    tx: &TabTx,
    reconnect_req: Option<&Arc<AtomicBool>>,
) -> bool {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        if stop_flag.load(Ordering::Acquire) || tx.is_closed() {
            return false;
        }
        if let Some(req) = reconnect_req {
            if req.swap(false, Ordering::AcqRel) {
                return true;
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        thread::sleep(left.min(Duration::from_millis(100)));
    }
    !stop_flag.load(Ordering::Acquire) && !tx.is_closed()
}

#[allow(clippy::too_many_arguments)]
fn spawn_stream(
    title: String,
    remote: Vec<String>,
    append_lines_flag: bool,
    tuning: StreamTuning,
    tx: TabTx,
    children: Arc<Mutex<Vec<Child>>>,
    reconnect_req: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    ctx: egui::Context,
) {
    let cmd_builder = move |first: bool| {
        let mut args = remote.clone();
        if append_lines_flag {
            args.extend([
                "-n".to_string(),
                if first { 200 } else { RECONNECT_BACKLOG }.to_string(),
            ]);
        }
        ssh_cmd(&args)
    };
    spawn_stream_with(
        title,
        cmd_builder,
        wg_up,
        tuning,
        tx,
        children,
        reconnect_req,
        stop_flag,
        ctx,
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_stream_with<F, W>(
    title: String,
    cmd_builder: F,
    wg_check: W,
    tuning: StreamTuning,
    tx: TabTx,
    children: Arc<Mutex<Vec<Child>>>,
    reconnect_req: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    ctx: egui::Context,
) where
    F: Fn(bool) -> Result<Command, String> + Send + 'static,
    W: Fn() -> bool + Send + 'static,
{
    thread::spawn(move || {
        let mut supervisor_backoff = tuning.backoff_min;
        loop {
            if stop_flag.load(Ordering::Acquire) || tx.is_closed() {
                return;
            }
            let active_pid: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));
            let res = catch_unwind(AssertUnwindSafe(|| {
                run_stream_loop(
                    &title,
                    &cmd_builder,
                    &wg_check,
                    &tuning,
                    &tx,
                    &children,
                    &reconnect_req,
                    &stop_flag,
                    &ctx,
                    &active_pid,
                );
            }));
            if let Some(pid) = lock_unpoisoned(&active_pid).take() {
                let _ = kill_and_reap_child(&children, pid);
            }
            match res {
                Ok(()) => return,
                Err(payload) => {
                    let msg = panic_payload_message(payload.as_ref());
                    let delay = supervisor_backoff;
                    supervisor_backoff = (supervisor_backoff * 2).min(tuning.backoff_max);
                    debug_log::log_event(
                        &title,
                        "worker_panic",
                        &format!("panic={msg} retry_secs={}", delay.as_secs()),
                    );
                    let _ = tx.send(Msg::Status(format!(
                        "stream worker error ({msg}); restarting in {} s",
                        delay.as_secs()
                    )));
                    ctx.request_repaint();
                    if !sleep_interruptible(delay, &stop_flag, &tx, Some(&reconnect_req)) {
                        return;
                    }
                }
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn run_stream_loop<F, W>(
    title: &str,
    cmd_builder: &F,
    wg_check: &W,
    tuning: &StreamTuning,
    tx: &TabTx,
    children: &Arc<Mutex<Vec<Child>>>,
    reconnect_req: &Arc<AtomicBool>,
    stop_flag: &Arc<AtomicBool>,
    ctx: &egui::Context,
    active_pid: &Arc<Mutex<Option<u32>>>,
) where
    F: Fn(bool) -> Result<Command, String>,
    W: Fn() -> bool,
{
    let mut first = true;
    let mut next_reconnect_quiet = false;
    let mut attempt: u64 = 0;
    let mut backoff = tuning.backoff_min;
    let mut current_stale = tuning.stale_timeout;
    let mut deduper = ReconnectDeduper::new(RECONNECT_BACKLOG);

    loop {
        if stop_flag.load(Ordering::Acquire) || tx.is_closed() {
            return;
        }
        if !wg_check() {
            debug_log::log_event(title, "waiting_wg", "");
            let _ = tx.send(Msg::Status("waiting for WireGuard".into()));
            ctx.request_repaint();
            if !sleep_interruptible(Duration::from_secs(5), stop_flag, tx, Some(reconnect_req)) {
                return;
            }
            continue;
        }

        let mut cmd = match cmd_builder(first) {
            Ok(c) => c,
            Err(e) => {
                debug_log::log_event(title, "cmd_error", &e);
                let _ = tx.send(Msg::Status(e));
                ctx.request_repaint();
                let delay = backoff;
                backoff = (backoff * 2).min(tuning.backoff_max);
                if !sleep_interruptible(delay, stop_flag, tx, Some(reconnect_req)) {
                    return;
                }
                continue;
            }
        };

        let mut child = match cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                debug_log::log_event(title, "spawn_error", &e.to_string());
                let delay = backoff;
                backoff = (backoff * 2).min(tuning.backoff_max);
                let _ = tx.send(Msg::Status(format!(
                    "cannot run ssh: {e}; reconnecting in {} s",
                    delay.as_secs()
                )));
                ctx.request_repaint();
                if !sleep_interruptible(delay, stop_flag, tx, Some(reconnect_req)) {
                    return;
                }
                continue;
            }
        };

        attempt += 1;
        let out = child.stdout.take().expect("stdout was piped");
        let err = child.stderr.take().expect("stderr was piped");
        let pid = child.id();
        lock_unpoisoned(children).push(child);
        *lock_unpoisoned(active_pid) = Some(pid);

        debug_log::log_event(
            title,
            "spawn",
            &format!("pid={pid} attempt={attempt} first={first}"),
        );
        let _ = tx.send(Msg::Status(if first {
            "connecting…".into()
        } else {
            "reconnecting…".into()
        }));
        ctx.request_repaint();

        // Drain stderr concurrently into a bounded ring buffer so the 64 KiB pipe can never deadlock.
        let (stderr_buf, stderr_handle) = spawn_stderr_drain(err);

        if !first {
            if next_reconnect_quiet {
                deduper.start_quiet_reconnect();
            } else {
                deduper.start_reconnect();
            }
        }
        next_reconnect_quiet = false;

        let (ltx, lrx) = mpsc::channel::<ReaderMsg>();
        let stdout_handle = thread::spawn(move || {
            let res = catch_unwind(AssertUnwindSafe(|| {
                let mut reader = BufReader::new(out);
                loop {
                    match read_line_lossy_bounded(&mut reader, MAX_LINE_BYTES) {
                        Ok(Some(line)) => {
                            if ltx.send(ReaderMsg::Line(line)).is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = ltx.send(ReaderMsg::IoError(e.to_string()));
                            break;
                        }
                    }
                }
            }));
            if let Err(payload) = res {
                let _ = ltx.send(ReaderMsg::Panicked(panic_payload_message(
                    payload.as_ref(),
                )));
            }
        });

        let started = Instant::now();
        let mut last_activity = started;
        let mut saw_line = false;
        let mut emitted_new_line = false;
        let mut announced_live = false;
        let mut last_quiet_shown: Option<u64> = None;

        let disconnect_reason = loop {
            if stop_flag.load(Ordering::Acquire) || tx.is_closed() {
                let _ = kill_and_reap_child(children, pid);
                *lock_unpoisoned(active_pid) = None;
                drop(stdout_handle);
                drop(stderr_handle);
                return;
            }
            if reconnect_req.swap(false, Ordering::AcqRel) {
                debug_log::log_event(title, "manual_reconnect", &format!("pid={pid}"));
                let _ = tx.send(Msg::Status("reconnecting…".into()));
                ctx.request_repaint();
                break DisconnectReason::Manual;
            }

            let step = if deduper.is_reconnecting() {
                tuning.poll_tick.min(tuning.backlog_settle).min(Duration::from_millis(200))
            } else {
                tuning.poll_tick.min(Duration::from_millis(500))
            };

            match lrx.recv_timeout(step) {
                Ok(ReaderMsg::Line(line)) => {
                    last_activity = Instant::now();
                    if !saw_line {
                        debug_log::log_event(title, "first_line", &format!("pid={pid}"));
                    }
                    saw_line = true;
                    if !announced_live || last_quiet_shown.is_some() {
                        announced_live = true;
                        last_quiet_shown = None;
                        let _ = tx.send(Msg::Status("live".into()));
                        ctx.request_repaint();
                    }
                    let events = deduper.push(line);
                    if events_have_line(&events) {
                        emitted_new_line = true;
                        current_stale = tuning.stale_timeout;
                    }
                    if !send_events(events, tx, ctx) {
                        let _ = kill_and_reap_child(children, pid);
                        *lock_unpoisoned(active_pid) = None;
                        drop(stdout_handle);
                        drop(stderr_handle);
                        return;
                    }
                }
                Ok(ReaderMsg::IoError(err_msg)) => {
                    if deduper.is_reconnecting() {
                        if saw_line {
                            let events = deduper.finish_backlog();
                            if events_have_line(&events) {
                                emitted_new_line = true;
                                current_stale = tuning.stale_timeout;
                            }
                            let _ = send_events(events, tx, ctx);
                        } else {
                            deduper.abort_reconnect();
                        }
                    }
                    break DisconnectReason::ReaderError(err_msg);
                }
                Ok(ReaderMsg::Panicked(panic_msg)) => {
                    if deduper.is_reconnecting() {
                        if saw_line {
                            let events = deduper.finish_backlog();
                            if events_have_line(&events) {
                                emitted_new_line = true;
                                current_stale = tuning.stale_timeout;
                            }
                            let _ = send_events(events, tx, ctx);
                        } else {
                            deduper.abort_reconnect();
                        }
                    }
                    break DisconnectReason::ReaderPanic(panic_msg);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if deduper.is_reconnecting()
                        && ((saw_line && last_activity.elapsed() >= tuning.backlog_settle)
                            || (!saw_line && started.elapsed() >= tuning.empty_connect_confirm))
                    {
                        let events = deduper.finish_backlog();
                        if events_have_line(&events) {
                            emitted_new_line = true;
                            current_stale = tuning.stale_timeout;
                        }
                        if !send_events(events, tx, ctx) {
                            let _ = kill_and_reap_child(children, pid);
                            *lock_unpoisoned(active_pid) = None;
                            drop(stdout_handle);
                            drop(stderr_handle);
                            return;
                        }
                    }
                    if !announced_live && started.elapsed() >= tuning.empty_connect_confirm {
                        announced_live = true;
                        debug_log::log_event(title, "live_quiet", &format!("pid={pid}"));
                        let _ = tx.send(Msg::Status("live".into()));
                        ctx.request_repaint();
                    }
                    let silent = last_activity.elapsed();
                    if let Some(limit) = current_stale {
                        if silent >= limit {
                            if deduper.is_reconnecting() {
                                if saw_line {
                                    let events = deduper.finish_backlog();
                                    if events_have_line(&events) {
                                        emitted_new_line = true;
                                    }
                                    let _ = send_events(events, tx, ctx);
                                } else {
                                    deduper.abort_reconnect();
                                }
                            }
                            let silent_secs = silent.as_secs();
                            let next_limit = next_stale_limit(
                                tuning.stale_timeout,
                                tuning.stale_timeout_max,
                                current_stale,
                                emitted_new_line,
                            );
                            debug_log::log_event(
                                title,
                                "stale_timeout",
                                &format!(
                                    "pid={pid} silent_secs={silent_secs} new_lines={emitted_new_line} next_stale_secs={}",
                                    next_limit.map_or(0, |d| d.as_secs())
                                ),
                            );
                            let _ = tx.send(Msg::Status(format!(
                                "no data for {silent_secs} s; reconnecting…"
                            )));
                            ctx.request_repaint();
                            break DisconnectReason::Stale(silent_secs);
                        }
                    }
                    if announced_live && silent >= tuning.quiet_warn {
                        let silent_secs = silent.as_secs();
                        if last_quiet_shown != Some(silent_secs) {
                            if last_quiet_shown.is_none() {
                                debug_log::log_event(
                                    title,
                                    "quiet",
                                    &format!("pid={pid} silent_secs={silent_secs}"),
                                );
                            }
                            last_quiet_shown = Some(silent_secs);
                            let _ =
                                tx.send(Msg::Status(format!("live · no data for {silent_secs} s")));
                            ctx.request_repaint();
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if deduper.is_reconnecting() {
                        if saw_line {
                            let events = deduper.finish_backlog();
                            if events_have_line(&events) {
                                emitted_new_line = true;
                                current_stale = tuning.stale_timeout;
                            }
                            if !send_events(events, tx, ctx) {
                                let _ = kill_and_reap_child(children, pid);
                                *lock_unpoisoned(active_pid) = None;
                                drop(stdout_handle);
                                drop(stderr_handle);
                                return;
                            }
                        } else {
                            deduper.abort_reconnect();
                        }
                    }
                    break DisconnectReason::Eof;
                }
            }
        };

        let exit_status = match disconnect_reason {
            DisconnectReason::Eof => reap_or_kill_child(children, pid, Duration::from_secs(1)),
            _ => kill_and_reap_child(children, pid),
        };
        *lock_unpoisoned(active_pid) = None;
        // On clean EOF, wait briefly for stderr to flush; on forced kill/stall/manual reconnect,
        // detach reader handles so a stubborn grandchild (e.g. ssh ProxyCommand) holding a pipe
        // FD can never block recovery.
        drop(stdout_handle);
        if matches!(disconnect_reason, DisconnectReason::Eof) {
            let wait_err = Instant::now() + Duration::from_millis(200);
            while !stderr_handle.is_finished() && Instant::now() < wait_err {
                thread::sleep(Duration::from_millis(10));
            }
        }
        drop(stderr_handle);
        let stderr_reason = last_stderr_line(&stderr_buf);

        if saw_line || started.elapsed() >= tuning.empty_connect_confirm {
            first = false;
        }

        let delay = match &disconnect_reason {
            DisconnectReason::Manual => {
                backoff = tuning.backoff_min;
                current_stale = tuning.stale_timeout;
                Duration::ZERO
            }
            DisconnectReason::Stale(_) => {
                next_reconnect_quiet = true;
                backoff = tuning.backoff_min;
                current_stale = next_stale_limit(
                    tuning.stale_timeout,
                    tuning.stale_timeout_max,
                    current_stale,
                    emitted_new_line,
                );
                tuning.backoff_min
            }
            DisconnectReason::Eof
            | DisconnectReason::ReaderError(_)
            | DisconnectReason::ReaderPanic(_) => {
                if emitted_new_line {
                    current_stale = tuning.stale_timeout;
                }
                if saw_line && started.elapsed() >= tuning.healthy_reset {
                    backoff = tuning.backoff_min;
                }
                let d = backoff;
                backoff = (backoff * 2).min(tuning.backoff_max);
                d
            }
        };

        let delay_secs = delay.as_secs();
        let status_msg = match &disconnect_reason {
            DisconnectReason::Manual => "reconnecting…".to_string(),
            DisconnectReason::Stale(s) => {
                format!("no data for {s} s; reconnecting in {delay_secs} s")
            }
            DisconnectReason::ReaderPanic(m) => {
                debug_log::log_event(
                    title,
                    "reader_panic",
                    &format!("pid={pid} msg={m} retry_secs={delay_secs}"),
                );
                format!("reader failed ({m}); reconnecting in {delay_secs} s")
            }
            DisconnectReason::ReaderError(m) => {
                debug_log::log_event(
                    title,
                    "reader_error",
                    &format!("pid={pid} msg={m} retry_secs={delay_secs}"),
                );
                format!("read error ({m}); reconnecting in {delay_secs} s")
            }
            DisconnectReason::Eof => {
                let reason = stderr_reason
                    .as_deref()
                    .unwrap_or("connection closed");
                let hint = if reason.contains("Permission denied") {
                    if cfg!(windows) {
                        " (ssh key missing or not loaded? check ssh_args / ssh-add)"
                    } else {
                        " (ssh key not loaded? run ssh-add)"
                    }
                } else {
                    ""
                };
                debug_log::log_event(
                    title,
                    "disconnected",
                    &format!(
                        "pid={pid} exit={:?} reason={reason} retry_secs={delay_secs}",
                        exit_status.and_then(|s| s.code())
                    ),
                );
                format!("disconnected: {reason}{hint}; reconnecting in {delay_secs} s")
            }
        };

        let _ = tx.send(Msg::Status(status_msg));
        ctx.request_repaint();

        if !delay.is_zero() && !sleep_interruptible(delay, stop_flag, tx, Some(reconnect_req)) {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_every(
    title: String,
    remote: Vec<String>,
    secs: u64,
    timeout: Duration,
    tx: TabTx,
    children: Arc<Mutex<Vec<Child>>>,
    stop_flag: Arc<AtomicBool>,
    ctx: egui::Context,
) {
    spawn_every_with(
        title,
        move || ssh_cmd(&remote),
        wg_up,
        Duration::from_secs(secs),
        timeout,
        tx,
        children,
        stop_flag,
        ctx,
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_every_with<F, W>(
    title: String,
    cmd_builder: F,
    wg_check: W,
    interval: Duration,
    timeout: Duration,
    tx: TabTx,
    children: Arc<Mutex<Vec<Child>>>,
    stop_flag: Arc<AtomicBool>,
    ctx: egui::Context,
) where
    F: Fn() -> Result<Command, String> + Send + 'static,
    W: Fn() -> bool + Send + 'static,
{
    thread::spawn(move || loop {
        if stop_flag.load(Ordering::Acquire) || tx.is_closed() {
            return;
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            if !wg_check() {
                debug_log::log_event(&title, "waiting_wg", "");
                let _ = tx.send(Msg::Status("waiting for WireGuard".into()));
            } else {
                let _ = tx.send(Msg::Status("running…".into()));
                ctx.request_repaint();
                match cmd_builder() {
                    Ok(cmd) => {
                        match run_command_with_timeout(
                            cmd,
                            timeout,
                            MAX_LINES,
                            &children,
                            &stop_flag,
                        ) {
                            Ok(o) if o.status.success() => {
                                debug_log::log_event(
                                    &title,
                                    "every_ok",
                                    &format!("lines={}", o.stdout_lines.len()),
                                );
                                let _ = tx.send(Msg::Replace(o.stdout_lines));
                                let _ = tx.send(Msg::Status(format!(
                                    "updated, refreshes every {} s",
                                    interval.as_secs()
                                )));
                            }
                            Ok(o) => {
                                let detail = o.stderr_tail.as_deref().unwrap_or("?");
                                debug_log::log_event(
                                    &title,
                                    "every_fail",
                                    &format!("exit={:?} reason={detail}", o.status.code()),
                                );
                                let _ = tx.send(Msg::Status(format!("failed: {detail}")));
                            }
                            Err(TimedCmdError::TimedOut) => {
                                if stop_flag.load(Ordering::Acquire) {
                                    return;
                                }
                                debug_log::log_event(
                                    &title,
                                    "every_timeout",
                                    &format!("timeout_secs={}", timeout.as_secs()),
                                );
                                let _ = tx.send(Msg::Status(format!(
                                    "timed out after {} s; retrying in {} s",
                                    timeout.as_secs(),
                                    interval.as_secs()
                                )));
                            }
                            Err(TimedCmdError::Spawn(e)) => {
                                debug_log::log_event(&title, "every_spawn_error", &e.to_string());
                                let _ = tx.send(Msg::Status(format!("cannot run ssh: {e}")));
                            }
                        }
                    }
                    Err(e) => {
                        debug_log::log_event(&title, "every_cmd_error", &e);
                        let _ = tx.send(Msg::Status(e));
                    }
                }
            }
            ctx.request_repaint();
        }));
        if let Err(payload) = res {
            let msg = panic_payload_message(payload.as_ref());
            debug_log::log_event(&title, "worker_panic", &msg);
            let _ = tx.send(Msg::Status(format!(
                "worker error ({msg}); retrying in {} s",
                interval.as_secs()
            )));
            ctx.request_repaint();
        }
        if !sleep_interruptible(interval, &stop_flag, &tx, None) {
            return;
        }
    });
}

fn spawn_digest(
    path: PathBuf,
    tx: TabTx,
    stop_flag: Arc<AtomicBool>,
    ctx: egui::Context,
) {
    thread::spawn(move || {
        let mut watcher = DigestWatcher::new(path.clone());
        let mut shown_any = false;
        loop {
            if stop_flag.load(Ordering::Acquire) || tx.is_closed() {
                return;
            }
            let res = catch_unwind(AssertUnwindSafe(|| match watcher.poll() {
                DigestPoll::Updated(d) => {
                    shown_any = true;
                    debug_log::log_event(
                        "Digest",
                        "digest_updated",
                        &format!("date={} defcon={}", d.date, d.defcon),
                    );
                    let status = format!(
                        "{} · DEFCON {} · polled every {} s",
                        d.date, d.defcon, DIGEST_POLL_SECS
                    );
                    if !tx.send(Msg::ReplaceDigest {
                        lines: d.lines,
                        alert_sig: d.alert_sig,
                    }) {
                        return;
                    }
                    let _ = tx.send(Msg::Status(status));
                    ctx.request_repaint();
                }
                DigestPoll::Missing => {
                    if !shown_any {
                        let _ = tx.send(Msg::ReplaceDigest {
                            lines: vec![format!("Waiting for digest file: {}", path.display())],
                            alert_sig: String::new(),
                        });
                    }
                    let _ = tx.send(Msg::Status(format!(
                        "no file yet · checks every {DIGEST_POLL_SECS} s"
                    )));
                    ctx.request_repaint();
                }
                DigestPoll::Incomplete => {
                    debug_log::log_event("Digest", "digest_incomplete", "");
                    let _ = tx.send(Msg::Status(
                        "digest file incomplete (waiting for complete write)".into(),
                    ));
                    ctx.request_repaint();
                }
                DigestPoll::Error(e) => {
                    debug_log::log_event("Digest", "digest_error", &e);
                    let _ = tx.send(Msg::Status(e));
                    ctx.request_repaint();
                }
                DigestPoll::Unchanged => {}
            }));
            if let Err(payload) = res {
                let msg = panic_payload_message(payload.as_ref());
                debug_log::log_event("Digest", "worker_panic", &msg);
                let _ = tx.send(Msg::Status(format!("digest worker error: {msg}")));
                ctx.request_repaint();
            }
            if !sleep_interruptible(Duration::from_secs(DIGEST_POLL_SECS), &stop_flag, &tx, None) {
                return;
            }
        }
    });
}

fn spawn_health(
    h: Arc<Mutex<Health>>,
    children: Arc<Mutex<Vec<Child>>>,
    stop_flag: Arc<AtomicBool>,
    ctx: egui::Context,
) {
    thread::spawn(move || loop {
        if stop_flag.load(Ordering::Acquire) {
            return;
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            let up = wg_up();
            let mut new = Health {
                wg_up: up,
                ..Default::default()
            };
            #[cfg(windows)]
            {
                let _ = &children;
                // logmon's spool account uses forced `rrsync -ro` (phases/08-defcon.sh), which only
                // speaks the rsync protocol; native Windows has no rsync and customer installs connect
                // only as the restricted viewer user. Report a clear status line instead of shelling out.
                if !cfg().heartbeat_remote.is_empty() {
                    new.note = "heartbeat unavailable on Windows (requires rsync)".into();
                }
            }
            #[cfg(not(windows))]
            {
                if cfg().heartbeat_remote.is_empty() {
                    new.note = "no heartbeat_remote configured".into();
                } else if up {
                    let dst = std::env::temp_dir().join(format!("yalt-hb-{}", std::process::id()));
                    let key = &cfg().heartbeat_key;
                    let ssh_e = format!(
                        "ssh -i {} -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3",
                        sh_quote(key)
                    );
                    let mut cmd = Command::new("rsync");
                    cmd.args(["--timeout=20", "-e", &ssh_e, &cfg().heartbeat_remote])
                        .arg(&dst);
                    match run_command_with_timeout(
                        cmd,
                        Duration::from_secs(HEALTH_CMD_TIMEOUT_SECS),
                        64,
                        &children,
                        &stop_flag,
                    ) {
                        Ok(o) if o.status.success() => {
                            if let Ok(t) = std::fs::read_to_string(&dst) {
                                for l in t.lines() {
                                    match l.split_once('=') {
                                        Some(("level", v)) => new.level = v.trim().parse().ok(),
                                        Some(("defcon", v)) => new.defcon = v.trim().into(),
                                        Some(("disk_pct", v)) => {
                                            new.disk = format!("{}%", v.trim())
                                        }
                                        Some(("ts", v)) => {
                                            let now = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|d| d.as_secs())
                                                .unwrap_or(0);
                                            new.hb_age = v
                                                .trim()
                                                .parse::<u64>()
                                                .ok()
                                                .map(|t| now.saturating_sub(t));
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        Ok(_) => {
                            debug_log::log_event("health", "heartbeat_unreachable", "");
                            new.note = "heartbeat unreachable".into();
                        }
                        Err(TimedCmdError::TimedOut) => {
                            debug_log::log_event("health", "heartbeat_timeout", "");
                            new.note = "heartbeat timed out".into();
                        }
                        Err(TimedCmdError::Spawn(e)) => {
                            debug_log::log_event("health", "heartbeat_spawn_error", &e.to_string());
                            new.note = "heartbeat unreachable".into();
                        }
                    }
                }
            }
            *lock_unpoisoned(&h) = new;
            ctx.request_repaint();
        }));
        if let Err(payload) = res {
            let msg = panic_payload_message(payload.as_ref());
            debug_log::log_event("health", "worker_panic", &msg);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if stop_flag.load(Ordering::Acquire) {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            thread::sleep(left.min(Duration::from_millis(200)));
        }
    });
}

// ---------- colouring ----------

fn ansi_color(code: &str) -> Option<Color32> {
    Some(match code {
        "2" | "90" => Color32::from_gray(125),
        "31" => Color32::from_rgb(255, 110, 110),
        "32" => Color32::from_rgb(120, 220, 120),
        "33" => Color32::from_rgb(240, 200, 80),
        "35" => Color32::from_rgb(220, 130, 220),
        "36" => Color32::from_rgb(110, 200, 235),
        "97" => Color32::WHITE,
        _ => return None,
    })
}

/// Lines without ANSI colour get keyword colouring (defcon's journal, attackcheck).
fn should_be_zero(line: &str) -> Option<bool> {
    if !line.contains("(should be 0)") {
        return None;
    }
    Some(
        line.split(':')
            .nth(1)
            .and_then(|v| v.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0)
            == 0,
    )
}

fn keyword_color(line: &str, base: Color32) -> Color32 {
    if let Some(ok) = should_be_zero(line) {
        return if ok {
            Color32::from_rgb(120, 220, 120)
        } else {
            Color32::from_rgb(255, 90, 90)
        };
    }
    if line.contains("DEFCON 1") || line.contains("HONEY-OUT") {
        Color32::from_rgb(255, 90, 90)
    } else if line.contains("DEFCON 2") || line.contains("silent") || line.contains("failed") {
        Color32::from_rgb(255, 165, 60)
    } else if line.contains("DEFCON 3") {
        Color32::from_rgb(240, 200, 80)
    } else if line.contains("acknowledged") || line.contains("logging again") {
        Color32::from_rgb(120, 220, 120)
    } else if line.starts_with("---") || line.starts_with("===") {
        Color32::from_rgb(110, 200, 235)
    } else {
        base
    }
}

fn layout(line: &str, base: Color32) -> LayoutJob {
    let font = FontId::monospace(13.0);
    let mut job = LayoutJob::default();
    if !line.contains('\u{1b}') {
        job.append(
            line,
            0.0,
            TextFormat {
                font_id: font,
                color: keyword_color(line, base),
                ..Default::default()
            },
        );
        return job;
    }
    let (mut fg, mut bg) = (base, Color32::TRANSPARENT);
    let mut rest = line;
    while !rest.is_empty() {
        match rest.find("\u{1b}[") {
            Some(0) => {
                let end = rest.find('m').unwrap_or(rest.len() - 1);
                for code in rest[2..end].split(';') {
                    match code {
                        "" | "0" => (fg, bg) = (base, Color32::TRANSPARENT),
                        "41" => bg = Color32::from_rgb(150, 30, 30),
                        c => fg = ansi_color(c).unwrap_or(fg),
                    }
                }
                rest = &rest[end + 1..];
            }
            Some(i) => {
                job.append(
                    &rest[..i],
                    0.0,
                    TextFormat {
                        font_id: font.clone(),
                        color: fg,
                        background: bg,
                        ..Default::default()
                    },
                );
                rest = &rest[i..];
            }
            None => {
                job.append(
                    rest,
                    0.0,
                    TextFormat {
                        font_id: font.clone(),
                        color: fg,
                        background: bg,
                        ..Default::default()
                    },
                );
                break;
            }
        }
    }
    job
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            for d in it.by_ref() {
                if d == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// IPv4/IPv6 addresses in a log line, in order, without duplicates. Handles
/// `SRC=1.2.3.4`, `1.2.3.4:443`, `[2001:db8::1]:443` and plain tokens.
/// http(s) URLs in a log line (byte ranges in the ANSI-stripped text). A URL ends at
/// whitespace, a quote or a closing bracket; trailing punctuation is not part of it.
fn url_ranges(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = text[i..].find("http") {
        let start = i + off;
        let rest = &text[start..];
        if !(rest.starts_with("http://") || rest.starts_with("https://")) {
            i = start + 4;
            continue;
        }
        let len = rest
            .find(|c: char| c.is_whitespace() || "\"'<>()[]{}`".contains(c))
            .unwrap_or(rest.len());
        let url = rest[..len].trim_end_matches(|c: char| ".,;:!?".contains(c));
        if url.len() > "https://".len() {
            out.push(start..start + url.len());
        }
        i = start + len.max(1);
    }
    out
}

fn find_urls(line: &str) -> Vec<String> {
    let t = strip_ansi(line);
    let mut v: Vec<String> = Vec::new();
    for r in url_ranges(&t) {
        let u = t[r].to_string();
        if !v.contains(&u) {
            v.push(u);
        }
    }
    v
}

/// Underline URLs in a laid-out line (works on the visible text, so ANSI colours stay).
fn mark_urls(job: &mut LayoutJob, link: Color32) {
    let urls = url_ranges(&job.text);
    if urls.is_empty() {
        return;
    }
    let mut out = Vec::new();
    for sec in job.sections.drain(..) {
        let sec_start = usize::from(sec.byte_range.start);
        let sec_end = usize::from(sec.byte_range.end);
        let mut cuts = vec![sec_start, sec_end];
        for u in &urls {
            for b in [u.start, u.end] {
                if b > sec_start && b < sec_end {
                    cuts.push(b);
                }
            }
        }
        cuts.sort_unstable();
        cuts.dedup();
        for w in cuts.windows(2) {
            let mut f = sec.format.clone();
            if urls.iter().any(|u| u.start <= w[0] && w[1] <= u.end) {
                f.color = link;
                f.underline = egui::Stroke::new(1.0_f32, link);
            }
            out.push(egui::text::LayoutSection {
                leading_space: 0.0_f32,
                wrap_indent: 0.0_f32,
                byte_range: egui::text::ByteIndex(w[0])..egui::text::ByteIndex(w[1]),
                format: f,
            });
        }
    }
    job.sections = out;
}

fn find_ips(line: &str) -> Vec<String> {
    let clean = strip_ansi(line);
    let mut out: Vec<String> = Vec::new();
    for tok in clean.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':')) {
        let tok = tok.trim_matches('.').trim_end_matches(':');
        let cand = if tok.parse::<std::net::IpAddr>().is_ok() {
            Some(tok)
        } else {
            // a.b.c.d:port
            tok.rsplit_once(':')
                .map(|(a, _)| a)
                .filter(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
        };
        if let Some(ip) = cand {
            // Bare numbers, times (12:34:56) and MACs don't parse as addresses, so a
            // successful parse is an address; "::" alone is not interesting.
            if ip != "::" && !out.iter().any(|o| o == ip) {
                out.push(ip.to_string());
            }
        }
    }
    out
}

/// The non-zero "(should be 0)" lines, ANSI stripped: identifies the current problem set.
fn problem_signature(lines: &[String]) -> String {
    lines
        .iter()
        .filter(|l| should_be_zero(l) == Some(false))
        .map(|l| strip_ansi(l))
        .collect::<Vec<_>>()
        .join("\n")
}

fn status_color(status: &str) -> Option<Color32> {
    if status.starts_with("disconnected")
        || status.starts_with("failed")
        || status.starts_with("timed out")
        || status.starts_with("cannot ")
        || status.starts_with("reader failed")
        || status.starts_with("read error")
        || status.starts_with("stream worker error")
        || status.starts_with("worker error")
    {
        Some(Color32::from_rgb(255, 110, 110))
    } else if status.contains("no data for ")
        || status.starts_with("reconnecting")
        || status.starts_with("waiting for ")
    {
        Some(Color32::from_rgb(240, 200, 80))
    } else {
        None
    }
}

fn status_is_degraded(status: &str) -> bool {
    status.starts_with("disconnected")
        || status.starts_with("failed")
        || status.starts_with("timed out")
        || status.starts_with("cannot ")
        || status.starts_with("reader failed")
        || status.starts_with("read error")
        || status.starts_with("stream worker error")
        || status.starts_with("worker error")
        || status.starts_with("reconnecting")
        || status.contains("reconnecting")
}

impl App {
    fn new(cc: &eframe::CreationContext) -> Self {
        let ctx = cc.egui_ctx.clone();
        ctx.set_theme(egui::Theme::Dark);
        let children = Arc::new(Mutex::new(Vec::new()));
        let health = Arc::new(Mutex::new(Health::default()));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let wg_msg = Arc::new(Mutex::new(String::new()));
        #[cfg(not(windows))]
        let wg_starting = Arc::new(AtomicBool::new(false));
        #[cfg(not(windows))]
        start_wg_async(true, wg_msg.clone(), wg_starting.clone(), ctx.clone());
        let mut tabs: Vec<Tab> = cfg()
            .tabs
            .iter()
            .map(|tc| {
                let (tx, rx) = tab_channel();
                let kind = tc.kind().expect("validated in load_config");
                let remote = tc.remote_args().expect("validated in load_config");
                let reconnect_req = Arc::new(AtomicBool::new(false));
                match kind {
                    Kind::Stream => {
                        let tuning = StreamTuning::for_stale(
                            tc.effective_stale_secs(cfg().stale_secs),
                            tc.effective_stale_max_secs(cfg().stale_max_secs),
                        );
                        spawn_stream(
                            tc.title.clone(),
                            remote,
                            tc.append_lines_flag,
                            tuning,
                            tx,
                            children.clone(),
                            reconnect_req.clone(),
                            stop_flag.clone(),
                            ctx.clone(),
                        );
                    }
                    Kind::Every(s) => spawn_every(
                        tc.title.clone(),
                        remote,
                        s,
                        tc.every_timeout(),
                        tx,
                        children.clone(),
                        stop_flag.clone(),
                        ctx.clone(),
                    ),
                    Kind::File => unreachable!("configured tabs only hold Stream and Every"),
                }
                Tab {
                    title: tc.title.clone(),
                    lines: VecDeque::new(),
                    next_seq: 0,
                    pending_clear: None,
                    picked: BTreeSet::new(),
                    anchor: None,
                    unread: 0,
                    alert: false,
                    current_sig: String::new(),
                    seen_problems: String::new(),
                    status: "starting".into(),
                    rx,
                    reconnect_req,
                    filter: String::new(),
                    filter_focused: false,
                    follow: true,
                    kind,
                    pinned: true,
                    offset: 0.0,
                    view_h: 0.0,
                    jump: None,
                }
            })
            .collect();
        let digest_seen_path = default_digest_seen_path();
        if !cfg().digest_file.is_empty() {
            let (tx, rx) = tab_channel();
            spawn_digest(
                PathBuf::from(&cfg().digest_file),
                tx,
                stop_flag.clone(),
                ctx.clone(),
            );
            let legacy_seen = legacy_digest_seen_path();
            let (seen_opt, used_legacy) =
                load_digest_seen_with_fallback(&digest_seen_path, &legacy_seen);
            if used_legacy {
                eprintln!(
                    "yalt: {} not found; read legacy digest state from {}",
                    digest_seen_path.display(),
                    legacy_seen.display()
                );
            }
            let initial_seen = seen_opt.unwrap_or_default();
            tabs.push(Tab {
                title: "Digest".into(),
                lines: VecDeque::new(),
                next_seq: 0,
                pending_clear: None,
                picked: BTreeSet::new(),
                anchor: None,
                unread: 0,
                alert: false,
                current_sig: String::new(),
                seen_problems: initial_seen,
                status: "loading".into(),
                rx,
                reconnect_req: Arc::new(AtomicBool::new(false)),
                filter: String::new(),
                filter_focused: false,
                follow: false,
                kind: Kind::File,
                pinned: false,
                offset: 0.0,
                view_h: 0.0,
                jump: None,
            });
        }
        spawn_health(health.clone(), children.clone(), stop_flag.clone(), ctx);
        let max_tab = tabs.len().saturating_sub(1);
        let sel = std::env::args()
            .skip_while(|a| a != "--tab")
            .nth(1)
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0)
            .min(max_tab);
        App {
            tabs,
            sel,
            health,
            children,
            stop_flag,
            digest_seen_path,
            dark: true,
            wg_msg,
            #[cfg(not(windows))]
            wg_starting,
            #[cfg(target_os = "linux")]
            primary: arboard::Clipboard::new().ok(),
            copy_note: String::new(),
            drag_from: None,
            drag_multi: false,
            #[cfg(target_os = "linux")]
            auto_primary_next: false,
        }
    }

    /// Copy to CLIPBOARD (Ctrl+V) through egui and, on Linux/X11 only, mirror to PRIMARY
    /// (middle-click) through arboard. On Windows PRIMARY does not exist and is disabled.
    /// `auto`: on X11, this frame's copy came from a mouse selection (goes to PRIMARY only).
    fn mirror_to_primary(&mut self, ctx: &egui::Context, auto: bool) {
        let copied = ctx.output(|o| {
            o.commands.iter().rev().find_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
        });
        let Some(text) = copied else { return };
        #[cfg(target_os = "linux")]
        {
            if auto {
                ctx.output_mut(|o| {
                    o.commands
                        .retain(|c| !matches!(c, egui::OutputCommand::CopyText(_)))
                });
            }
            let ok = self.set_primary(&text);
            self.note(
                &text,
                if auto {
                    "selected (middle-click pastes)"
                } else {
                    "copied"
                },
                Some(ok),
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = auto;
            self.note(&text, "copied", None);
        }
    }

    #[cfg(target_os = "linux")]
    fn set_primary(&mut self, text: &str) -> bool {
        use arboard::{LinuxClipboardKind, SetExtLinux};
        self.primary
            .as_mut()
            .map(|c| {
                c.set()
                    .clipboard(LinuxClipboardKind::Primary)
                    .text(text.to_string())
                    .is_ok()
            })
            .unwrap_or(false)
    }

    fn note(&mut self, text: &str, what: &str, primary_status: Option<bool>) {
        self.copy_note = format_copy_note(text, what, primary_status);
    }

    fn drain(&mut self, ctx: &egui::Context) {
        let mut more_pending = false;
        for (i, t) in self.tabs.iter_mut().enumerate() {
            let mut count = 0;
            while count < MAX_DRAIN_PER_FRAME {
                let Some(m) = t.rx.try_recv() else {
                    break;
                };
                count += 1;
                match m {
                    Msg::Line(l) => {
                        t.push_line(l, i != self.sel);
                    }
                    Msg::Marker(l) => {
                        t.push_line(l, false);
                    }
                    Msg::Replace(v) => {
                        let sig = problem_signature(&v);
                        let _ = apply_replace(t, v, sig, i == self.sel);
                    }
                    Msg::ReplaceDigest { lines, alert_sig } => {
                        if let Some(hash) = apply_replace(t, lines, alert_sig, i == self.sel) {
                            persist_digest_seen_async(self.digest_seen_path.clone(), hash);
                        }
                    }
                    Msg::Status(s) => t.status = s,
                }
            }
            if t.rx.has_more() {
                more_pending = true;
            }
        }
        if more_pending {
            ctx.request_repaint();
        }
    }
}

/// Apply a full-tab replacement (`Kind::Every` or `Kind::File`).
/// Returns `Some(hash)` when the Digest tab (`Kind::File`) just acknowledged a new DEFCON <= 3
/// digest while already selected, so the caller can persist the seen hash off the UI thread.
fn apply_replace(t: &mut Tab, v: Vec<String>, sig: String, is_selected: bool) -> Option<String> {
    if sig.is_empty() {
        // For Kind::File, keep persisted seen_problems intact if the file was momentarily missing;
        // a real DEFCON 4/5 digest simply sets alert = false.
        if t.kind != Kind::File {
            t.seen_problems.clear();
        }
    }
    let mut newly_seen = None;
    // Viewing the tab right now counts as seeing it.
    if is_selected && !sig.is_empty() && sig != t.seen_problems {
        t.seen_problems = sig.clone();
        if t.kind == Kind::File {
            newly_seen = Some(sig.clone());
        }
    }
    t.alert = !sig.is_empty() && sig != t.seen_problems;
    t.current_sig = sig;
    // Keep the selection across a refresh only if nothing is selected;
    // otherwise hold the old content so a copy in progress isn't lost.
    if t.picked.is_empty() {
        t.pending_clear = None;
        t.lines = v
            .into_iter()
            .enumerate()
            .map(|(i, l)| (i as u64, l))
            .collect();
        t.next_seq = t.lines.len() as u64;
    }
    newly_seen
}

impl Tab {
    /// Total lines held in memory for this tab (live buffer + any pending clear undo copy).
    #[cfg_attr(not(test), allow(dead_code))]
    fn total_buffered_lines(&self) -> usize {
        self.lines.len()
            + self
                .pending_clear
                .as_ref()
                .map_or(0, |p| p.lines.len())
    }

    /// Enforce the per-tab `MAX_LINES` cap across both live `lines` and any held `pending_clear`.
    /// Drops chronologically oldest lines first: from `pending_clear` before touching live `lines`.
    fn enforce_buffer_cap(&mut self) {
        let pending_len = self.pending_clear.as_ref().map_or(0, |p| p.lines.len());
        let total = self.lines.len().saturating_add(pending_len);
        if total <= MAX_LINES {
            return;
        }
        let mut excess = total - MAX_LINES;
        if let Some(p) = self.pending_clear.as_mut() {
            while excess > 0 && !p.lines.is_empty() {
                p.lines.pop_front();
                excess -= 1;
            }
            if p.lines.is_empty() {
                self.pending_clear = None;
            }
        }
        while excess > 0 {
            if let Some((old, _)) = self.lines.pop_front() {
                self.picked.remove(&old);
            } else {
                break;
            }
            excess -= 1;
        }
    }

    /// Append a line (or marker) with a monotonically increasing sequence number under `MAX_LINES`.
    fn push_line(&mut self, line: String, count_unread: bool) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.lines.push_back((seq, line));
        self.enforce_buffer_cap();
        if count_unread {
            self.unread += 1;
        }
    }

    /// Drop any expired (or cap-evicted) pending undo buffer.
    fn expire_pending_clear(&mut self, now: Instant) {
        if self
            .pending_clear
            .as_ref()
            .is_some_and(|p| now >= p.expires_at || p.lines.is_empty())
        {
            self.pending_clear = None;
        }
    }

    /// Clear all buffered lines in this tab's view and retain them for `CLEAR_UNDO_WINDOW`.
    /// A second clear replaces any prior pending undo immediately (no unbounded growth).
    /// Returns `false` if the view was already empty (preserving any pending undo).
    fn clear_view(&mut self, now: Instant) -> bool {
        if self.lines.is_empty() {
            return false;
        }
        let cleared = std::mem::take(&mut self.lines);
        let original_count = cleared.len();
        self.pending_clear = Some(PendingClear {
            lines: cleared,
            original_count,
            expires_at: now + CLEAR_UNDO_WINDOW,
            was_pinned: self.pinned,
            saved_offset: self.offset,
        });
        self.picked.clear();
        self.anchor = None;
        self.pinned = true;
        self.offset = 0.0;
        self.jump = None;
        self.enforce_buffer_cap();
        true
    }

    /// Restore lines from a non-expired `pending_clear`, interleaving with any lines that arrived
    /// meanwhile in ascending `seq` order while obeying `MAX_LINES`.
    fn undo_clear(&mut self, now: Instant) -> bool {
        self.expire_pending_clear(now);
        let Some(pending) = self.pending_clear.take() else {
            return false;
        };
        let current = std::mem::take(&mut self.lines);
        self.lines = merge_lines_by_seq(pending.lines, current, MAX_LINES);
        if !self.picked.is_empty() {
            let valid: BTreeSet<u64> = self.lines.iter().map(|(seq, _)| *seq).collect();
            self.picked.retain(|q| valid.contains(q));
            if self.anchor.is_some_and(|a| !valid.contains(&a)) {
                self.anchor = None;
            }
        }
        if pending.was_pinned {
            self.pinned = true;
            self.jump = None;
        } else {
            self.pinned = false;
            self.jump = Some(pending.saved_offset);
        }
        true
    }
}

/// Merge two ascending-`seq` buffers in chronological order, keeping at most the newest `cap` lines.
fn merge_lines_by_seq(
    mut a: VecDeque<(u64, String)>,
    mut b: VecDeque<(u64, String)>,
    cap: usize,
) -> VecDeque<(u64, String)> {
    let total = a.len().saturating_add(b.len());
    let mut merged = VecDeque::with_capacity(total.min(cap));
    let mut drop_count = total.saturating_sub(cap);

    let mut push = |item: (u64, String)| {
        if drop_count > 0 {
            drop_count -= 1;
        } else {
            merged.push_back(item);
        }
    };

    while let (Some(fa), Some(fb)) = (a.front(), b.front()) {
        if fa.0 <= fb.0 {
            if let Some(item) = a.pop_front() {
                push(item);
            }
        } else if let Some(item) = b.pop_front() {
            push(item);
        }
    }
    while let Some(item) = a.pop_front() {
        push(item);
    }
    while let Some(item) = b.pop_front() {
        push(item);
    }
    merged
}

/// Format an integer with comma thousands separators (e.g. `1240` -> `"1,240"`).
fn format_count(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    let len = s.len();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn format_undo_status(pending: &PendingClear) -> String {
    let noun = if pending.original_count == 1 {
        "line"
    } else {
        "lines"
    };
    let cleared = format_count(pending.original_count);
    if pending.lines.len() == pending.original_count {
        format!("Cleared {cleared} {noun}")
    } else {
        format!(
            "Cleared {cleared} {noun} ({} restorable)",
            format_count(pending.lines.len())
        )
    }
}

fn undo_remaining_secs(pending: &PendingClear, now: Instant) -> u64 {
    let rem = pending.expires_at.saturating_duration_since(now);
    (rem.as_millis().div_ceil(1000) as u64).max(1)
}

struct FilterInputOutcome {
    /// True when the filter input consumed an Escape keypress this frame.
    esc_consumed: bool,
    /// True when the filter text was cleared via `×` or Escape.
    cleared: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    input_id: egui::Id,
    #[cfg_attr(not(test), allow(dead_code))]
    field_rect: egui::Rect,
    #[cfg_attr(not(test), allow(dead_code))]
    clear_btn_rect: Option<egui::Rect>,
}

/// Render the filter text input with an inline `×` clear button inside its right edge (visible
/// only when non-empty) and Escape-to-clear when focused. Clears only the filter text.
fn show_filter_input(
    ui: &mut egui::Ui,
    id_salt: &str,
    filter: &mut String,
    filter_focused: &mut bool,
) -> FilterInputOutcome {
    let input_id = ui.make_persistent_id(("filter_input", id_salt));
    let was_focused = *filter_focused;
    let has_focus_now = ui.ctx().memory(|m| m.has_focus(input_id));
    let esc_pressed = ui.input(|i| i.key_pressed(egui::Key::Escape));

    let stroke = if has_focus_now {
        ui.visuals().selection.stroke
    } else {
        ui.visuals().widgets.inactive.bg_stroke
    };
    let frame = egui::Frame::new()
        .fill(ui.visuals().extreme_bg_color)
        .stroke(stroke)
        .corner_radius(ui.visuals().widgets.inactive.corner_radius)
        .inner_margin(egui::Margin::symmetric(6, 2));

    let mut cleared = false;
    let mut clear_btn_rect = None;
    let mut is_focused_after = false;
    let mut lost_focus = false;

    let frame_resp = frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            let show_clear = !filter.is_empty();
            let spacing = ui.spacing().item_spacing.x;
            let edit_w = if show_clear {
                (FILTER_INPUT_WIDTH - FILTER_CLEAR_BTN_WIDTH - spacing).max(40.0)
            } else {
                FILTER_INPUT_WIDTH
            };
            let edit_resp = ui
                .add(
                    egui::TextEdit::singleline(filter)
                        .id(input_id)
                        .frame(egui::Frame::NONE)
                        .margin(egui::Margin::ZERO)
                        .desired_width(edit_w)
                        .hint_text("text to match"),
                )
                .on_hover_text(
                    "Filter visible lines by substring (case-insensitive). Press Esc while focused to clear the filter.",
                );
            is_focused_after = edit_resp.has_focus();
            lost_focus = edit_resp.lost_focus();

            if show_clear {
                let btn_resp = ui
                    .add(
                        egui::Button::new(RichText::new("×").strong())
                            .small()
                            .frame_when_inactive(false)
                            .min_size(egui::vec2(FILTER_CLEAR_BTN_WIDTH, 0.0)),
                    )
                    .on_hover_text("Clear filter text (does not clear the log view)");
                btn_resp.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::Role::Button,
                        ui.is_enabled(),
                        "Clear filter",
                    )
                });
                clear_btn_rect = Some(btn_resp.rect);
                if btn_resp.clicked() {
                    filter.clear();
                    cleared = true;
                }
            }
        });
    });

    // egui's Memory::begin_pass drops keyboard focus on Escape before ui() runs, so check both
    // current focus and the exact 1-frame transition (was_focused && lost_focus).
    let had_focus_for_esc = is_focused_after || (was_focused && lost_focus);
    let mut esc_consumed = false;
    if had_focus_for_esc && esc_pressed {
        esc_consumed = true;
        if !filter.is_empty() {
            filter.clear();
            cleared = true;
        }
        ui.ctx().memory_mut(|m| m.surrender_focus(input_id));
        is_focused_after = false;
    }
    *filter_focused = is_focused_after;

    FilterInputOutcome {
        esc_consumed,
        cleared,
        input_id,
        field_rect: frame_resp.response.rect,
        clear_btn_rect,
    }
}

struct ToolbarActions {
    clear_view: bool,
    undo_clear: bool,
    filter_esc_consumed: bool,
    filter_cleared: bool,
    copy_text: Option<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    filter_input_id: egui::Id,
    #[cfg_attr(not(test), allow(dead_code))]
    filter_field_rect: egui::Rect,
    #[cfg_attr(not(test), allow(dead_code))]
    filter_clear_btn_rect: Option<egui::Rect>,
    #[cfg_attr(not(test), allow(dead_code))]
    clear_view_btn_rect: Option<egui::Rect>,
    #[cfg_attr(not(test), allow(dead_code))]
    undo_btn_rect: Option<egui::Rect>,
}

/// Render the per-tab toolbar and (while active) the temporary undo banner.
/// Destructive "Clear view" is separated at the far right end of the toolbar and deferred until
/// after the frame (along with Undo) so `idx` remains valid while rendering rows.
fn show_tab_toolbar(
    ui: &mut egui::Ui,
    t: &mut Tab,
    idx: &[usize],
    text_sel: bool,
    now: Instant,
) -> ToolbarActions {
    let mut actions = ToolbarActions {
        clear_view: false,
        undo_clear: false,
        filter_esc_consumed: false,
        filter_cleared: false,
        copy_text: None,
        filter_input_id: egui::Id::NULL,
        filter_field_rect: egui::Rect::NOTHING,
        filter_clear_btn_rect: None,
        clear_view_btn_rect: None,
        undo_btn_rect: None,
    };

    ui.horizontal_top(|ui| {
        // Keep the right-hand corner free for "Clear view": a long status message, a selection or
        // a narrow window wraps the other controls instead of pushing it off-screen. The button is
        // still added last so it stays far from the filter in keyboard (Tab) order too.
        let reserved = if t.kind == Kind::Stream { CLEAR_VIEW_RESERVED_WIDTH } else { 0.0 };
        let rest = egui::vec2(
            (ui.available_width() - reserved).max(0.0),
            ui.spacing().interact_size.y,
        );
        ui.allocate_ui_with_layout(
            rest,
            egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true),
            |ui| {
                ui.label("filter:")
                    .on_hover_text("Filter visible lines by case-insensitive substring");
                let filter_out = show_filter_input(ui, &t.title, &mut t.filter, &mut t.filter_focused);
                actions.filter_esc_consumed = filter_out.esc_consumed;
                actions.filter_cleared = filter_out.cleared;
                actions.filter_input_id = filter_out.input_id;
                actions.filter_field_rect = filter_out.field_rect;
                actions.filter_clear_btn_rect = filter_out.clear_btn_rect;

                ui.separator();
                if t.kind == Kind::Stream {
                    ui.checkbox(&mut t.follow, "follow")
                        .on_hover_text("Automatically scroll to new incoming log lines when at the bottom");
                    if ui
                        .button("reconnect")
                        .on_hover_text("Close and reopen the SSH stream for this tab")
                        .clicked()
                    {
                        t.reconnect_req.store(true, Ordering::Release);
                        t.status = "reconnecting…".into();
                    }
                    ui.separator();
                }
                if ui
                    .add_enabled(
                        !t.picked.is_empty(),
                        egui::Button::new(format!("copy selected ({})", t.picked.len())),
                    )
                    .on_hover_text("Copy the selected log lines to the clipboard")
                    .on_disabled_hover_text("Select one or more lines first to copy them")
                    .clicked()
                {
                    actions.copy_text = Some(
                        t.lines
                            .iter()
                            .filter(|(q, _)| t.picked.contains(q))
                            .map(|(_, l)| strip_ansi(l))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                }
                if ui
                    .button("copy visible")
                    .on_hover_text("Copy all currently visible (filtered) lines to the clipboard")
                    .clicked()
                {
                    actions.copy_text = Some(
                        idx.iter()
                            .map(|&i| strip_ansi(&t.lines[i].1))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                }
                if !t.picked.is_empty()
                    && ui
                        .button("deselect")
                        .on_hover_text("Clear the current line selection (Esc)")
                        .clicked()
                {
                    t.picked.clear();
                    t.anchor = None;
                }
                ui.separator();
                let mut status_rt = RichText::new(&t.status).italics();
                if let Some(c) = status_color(&t.status) {
                    status_rt = status_rt.color(c);
                }
                ui.label(status_rt);
                ui.label(format!("· {} lines", format_count(t.lines.len())));
                if !t.picked.is_empty() || text_sel {
                    ui.label(
                        RichText::new("· paused while selected (Esc deselects)")
                            .color(Color32::from_rgb(240, 200, 80)),
                    );
                }
            },
        );

        if t.kind == Kind::Stream {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                let clear_resp = ui
                    .add_enabled(!t.lines.is_empty(), egui::Button::new("Clear view"))
                    .on_hover_text(
                        "Clear all buffered lines from this tab's view (can be undone for 10 s; does not affect remote logs)",
                    )
                    .on_disabled_hover_text("View is already empty");
                actions.clear_view_btn_rect = Some(clear_resp.rect);
                if clear_resp.clicked() {
                    actions.clear_view = true;
                }
            });
        }
    });

    if let Some(pending) = t.pending_clear.as_ref() {
        if now < pending.expires_at && !pending.lines.is_empty() {
            ui.add_space(2.0);
            let banner_frame = egui::Frame::new()
                .fill(ui.visuals().faint_bg_color)
                .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                .corner_radius(ui.visuals().widgets.noninteractive.corner_radius)
                .inner_margin(egui::Margin::symmetric(8, 3));
            banner_frame.show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format_undo_status(pending))
                            .color(Color32::from_rgb(240, 200, 80)),
                    );
                    ui.label("—");
                    let undo_resp = ui
                        .button(RichText::new("Undo").strong())
                        .on_hover_text(
                            "Restore the cleared lines in chronological order, including any lines that arrived meanwhile",
                        );
                    actions.undo_btn_rect = Some(undo_resp.rect);
                    if undo_resp.clicked() {
                        actions.undo_clear = true;
                    }
                    ui.label(
                        RichText::new(format!("({} s)", undo_remaining_secs(pending, now))).weak(),
                    );
                });
            });
        }
    }

    actions
}

/// Clear an active alert when the tab is viewed; returns `Some(hash)` for the Digest tab so
/// the seen SHA-256 hash can be persisted asynchronously.
fn acknowledge_alert(t: &mut Tab) -> Option<String> {
    if !t.alert {
        return None;
    }
    t.seen_problems = t.current_sig.clone();
    t.alert = false;
    if t.kind == Kind::File && !t.seen_problems.is_empty() {
        Some(t.seen_problems.clone())
    } else {
        None
    }
}

fn format_copy_note(text: &str, what: &str, primary_status: Option<bool>) -> String {
    let n = text.lines().count();
    let shown: String = text
        .chars()
        .take(60)
        .collect::<String>()
        .replace('\n', " ⏎ ");
    let more = if text.chars().count() > 60 { "…" } else { "" };
    let lines = if n > 1 {
        format!(" ({n} lines)")
    } else {
        String::new()
    };
    let suffix = match primary_status {
        Some(false) => " (PRIMARY unavailable)",
        _ => "",
    };
    format!("{what}{lines}: {shown}{more}{suffix}")
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let now = Instant::now();
        self.drain(&ctx);
        // Expire pending undo buffers on every tab (including unselected tabs) so memory is
        // reclaimed promptly after CLEAR_UNDO_WINDOW.
        for t in &mut self.tabs {
            t.expire_pending_clear(now);
        }
        // Fetch last frame's in-line text selection for PRIMARY on Linux/X11.
        #[cfg(target_os = "linux")]
        let auto = {
            let a = std::mem::take(&mut self.auto_primary_next);
            if a {
                ctx.input_mut(|i| i.events.push(egui::Event::Copy));
            }
            a
        };
        #[cfg(not(target_os = "linux"))]
        let auto = false;
        ctx.request_repaint_after(Duration::from_millis(500));
        let base = if self.dark {
            Color32::from_gray(215)
        } else {
            Color32::from_gray(30)
        };

        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for i in 0..self.tabs.len() {
                    let t = &self.tabs[i];
                    let sel = i == self.sel;
                    let degraded = status_is_degraded(&t.status);
                    let mut label = if t.unread > 0 && !sel {
                        format!("{}  ({})", t.title, t.unread)
                    } else {
                        t.title.to_string()
                    };
                    if degraded {
                        label.push_str("  [!]");
                    }
                    let mut btn = egui::Button::new(RichText::new(label).size(15.0).strong())
                        .selected(sel)
                        .min_size(egui::vec2(150.0, 30.0));
                    if t.alert {
                        btn = btn.fill(Color32::from_rgb(150, 30, 30));
                    } else if t.unread > 0 && !sel {
                        btn = btn.fill(Color32::from_rgb(170, 100, 20));
                    }
                    if ui.add(btn).on_hover_text(&t.status).clicked() {
                        self.sel = i;
                        self.tabs[i].unread = 0;
                    }
                }
            });
        });

        egui::Panel::bottom("status").show(ui, |ui| {
            let h = lock_unpoisoned(&self.health).clone();
            let wg_msg = lock_unpoisoned(&self.wg_msg).clone();
            ui.horizontal(|ui| {
                #[cfg(windows)]
                {
                    if cfg().wg_interface.is_empty() {
                        ui.label("WireGuard: not checked");
                    } else if h.wg_up {
                        ui.label(
                            RichText::new("WireGuard: up").color(Color32::from_rgb(120, 220, 120)),
                        );
                    } else {
                        ui.label(
                            RichText::new(format!(
                                "WireGuard: DOWN (activate '{}' in WireGuard app)",
                                cfg().wg_interface
                            ))
                            .color(Color32::from_rgb(255, 110, 110)),
                        );
                    }
                }
                #[cfg(not(windows))]
                {
                    if cfg().wg_interface.is_empty() {
                        ui.label("WireGuard: not checked");
                    } else if h.wg_up {
                        ui.label(
                            RichText::new("WireGuard: up").color(Color32::from_rgb(120, 220, 120)),
                        );
                    } else {
                        ui.label(
                            RichText::new("WireGuard: DOWN")
                                .color(Color32::from_rgb(255, 110, 110)),
                        );
                        let starting = self.wg_starting.load(Ordering::Acquire);
                        if ui
                            .add_enabled(!starting, egui::Button::new("Start WireGuard"))
                            .on_hover_text("Start the configured WireGuard systemd unit")
                            .on_disabled_hover_text("WireGuard startup already in progress")
                            .clicked()
                        {
                            start_wg_async(
                                false,
                                self.wg_msg.clone(),
                                self.wg_starting.clone(),
                                ctx.clone(),
                            );
                        }
                    }
                }
                if !cfg().heartbeat_remote.is_empty() {
                    ui.separator();
                    match h.level {
                        Some(l) => {
                            let c = match l {
                                1 => Color32::from_rgb(255, 80, 80),
                                2 => Color32::from_rgb(255, 150, 50),
                                3 => Color32::from_rgb(240, 200, 80),
                                _ => Color32::from_rgb(120, 220, 120),
                            };
                            ui.label(RichText::new(format!("DEFCON {l}")).strong().color(c));
                        }
                        None => {
                            ui.label("DEFCON ?");
                        }
                    }
                    if !h.defcon.is_empty() && h.defcon != "active" {
                        ui.label(
                            RichText::new(format!("defcon {}", h.defcon))
                                .color(Color32::from_rgb(255, 110, 110)),
                        );
                    }
                    ui.separator();
                    ui.label(format!(
                        "disk {}",
                        if h.disk.is_empty() { "?" } else { &h.disk }
                    ));
                    if let Some(a) = h.hb_age {
                        ui.separator();
                        let txt = format!("heartbeat {a} s ago");
                        ui.label(if a > 900 {
                            RichText::new(txt).color(Color32::from_rgb(255, 150, 50))
                        } else {
                            RichText::new(txt)
                        });
                    }
                } else {
                    ui.separator();
                    ui.label("heartbeat: off");
                }
                if !h.note.is_empty() {
                    ui.separator();
                    ui.label(RichText::new(&h.note).color(Color32::from_rgb(255, 150, 50)));
                }
                if !wg_msg.is_empty() {
                    ui.separator();
                    ui.label(&wg_msg);
                }
                if !self.copy_note.is_empty() {
                    ui.separator();
                    ui.label(
                        RichText::new(&self.copy_note).color(Color32::from_rgb(120, 220, 120)),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(if self.dark { "Light mode" } else { "Dark mode" })
                        .on_hover_text("Switch between dark and light color themes")
                        .clicked()
                    {
                        self.dark = !self.dark;
                        ctx.set_theme(if self.dark {
                            egui::Theme::Dark
                        } else {
                            egui::Theme::Light
                        });
                    }
                });
            });
        });

        let mut to_copy: Option<String> = None;
        let mut pick_changed = false;
        let (pressed, down, released, ppos) = ctx.input(|i| {
            (
                i.pointer.primary_pressed(),
                i.pointer.primary_down(),
                i.pointer.primary_released(),
                i.pointer.interact_pos(),
            )
        });
        let mut clear_now = false;
        let mut undo_clear_now = false;
        let mut filter_cleared = false;
        let drag_from = &mut self.drag_from;
        let drag_multi = &mut self.drag_multi;
        let mut new_filter: Option<String> = None;
        let mut persist_seen: Option<String> = None;
        let text_sel = ctx
            .plugin::<egui::text_selection::LabelSelectionState>()
            .lock()
            .has_selection();
        egui::CentralPanel::default().show(ui, |ui| {
            let t = &mut self.tabs[self.sel];
            t.unread = 0;
            if let Some(hash) = acknowledge_alert(t) {
                persist_seen = Some(hash);
            }
            let f = t.filter.to_lowercase();
            let idx: Vec<usize> = if f.is_empty() {
                (0..t.lines.len()).collect()
            } else {
                (0..t.lines.len())
                    .filter(|&i| strip_ansi(&t.lines[i].1).to_lowercase().contains(&f))
                    .collect()
            };
            let picked_text = |t: &Tab| -> String {
                t.lines
                    .iter()
                    .filter(|(q, _)| t.picked.contains(q))
                    .map(|(_, l)| strip_ansi(l))
                    .collect::<Vec<_>>()
                    .join("\n")
            };

            // Mutating `t.lines` mid-frame would leave `idx` pointing at lines that no longer
            // exist (the 0.1.6 crash): defer Clear view and Undo until after the frame.
            let toolbar = show_tab_toolbar(ui, t, &idx, text_sel, now);
            clear_now = toolbar.clear_view;
            undo_clear_now = toolbar.undo_clear;
            filter_cleared = toolbar.filter_cleared;
            if let Some(copy) = toolbar.copy_text {
                to_copy = Some(copy);
            }
            ui.separator();

            // Keyboard: Ctrl+C copies the selection (egui turns Ctrl+C into Event::Copy),
            // unless a text field has focus; Esc deselects lines (when filter is focused,
            // show_filter_input consumes Esc to clear the filter instead); Ctrl+A selects visible.
            // Intentionally no single-key shortcut for "Clear view".
            let typing = ui.ctx().memory(|m| m.focused().is_some()) || toolbar.filter_esc_consumed;
            if !typing {
                let (copy, esc, all) = ui.input(|i| {
                    (
                        i.events.iter().any(|e| matches!(e, egui::Event::Copy)),
                        i.key_pressed(egui::Key::Escape),
                        i.modifiers.command && i.key_pressed(egui::Key::A),
                    )
                });
                if all {
                    t.picked = idx.iter().map(|&i| t.lines[i].0).collect();
                    pick_changed = true;
                }
                // Home/End/PageUp/PageDown/arrows scroll the log. End re-pins to the newest line.
                let (home, end, pgup, pgdn, up, dn) = ui.input(|i| {
                    (
                        i.key_pressed(egui::Key::Home),
                        i.key_pressed(egui::Key::End),
                        i.key_pressed(egui::Key::PageUp),
                        i.key_pressed(egui::Key::PageDown),
                        i.key_pressed(egui::Key::ArrowUp),
                        i.key_pressed(egui::Key::ArrowDown),
                    )
                });
                let page =
                    (t.view_h - 2.0 * ui.text_style_height(&egui::TextStyle::Monospace)).max(20.0);
                let line = ui.text_style_height(&egui::TextStyle::Monospace).max(16.0)
                    + ui.spacing().item_spacing.y;
                if home {
                    t.jump = Some(0.0);
                    t.pinned = false;
                }
                if end {
                    t.jump = None;
                    t.pinned = true;
                    t.follow = true;
                }
                for (hit, d) in [(pgup, -page), (pgdn, page), (up, -line), (dn, line)] {
                    if hit {
                        t.jump = Some((t.offset + d).max(0.0));
                        if d < 0.0 {
                            t.pinned = false;
                        }
                    }
                }
                if esc {
                    t.picked.clear();
                    t.anchor = None;
                    ui.ctx()
                        .plugin::<egui::text_selection::LabelSelectionState>()
                        .lock()
                        .clear_selection();
                }
                // A text selection inside a line wins: egui copies it itself.
                if copy && !auto && !text_sel && !t.picked.is_empty() {
                    to_copy = Some(picked_text(t));
                }
            }

            let row_h = ui.text_style_height(&egui::TextStyle::Monospace).max(16.0);
            let link = if self.dark {
                Color32::from_rgb(110, 170, 255)
            } else {
                Color32::from_rgb(20, 80, 200)
            };
            let hl = if self.dark {
                Color32::from_rgb(40, 70, 120)
            } else {
                Color32::from_rgb(180, 205, 245)
            };
            // Following: a tab that sits at its newest line stays there, across new lines and
            // tab switches. Scrolling up (wheel, scrollbar, keys) un-pins it; scrolling back to
            // the bottom or pressing End pins it again. A selection freezes the view so lines
            // don't move under the mouse; pinning resumes when it's cleared.
            let frozen = !t.picked.is_empty() || text_sel;
            // A wheel or touchpad scroll upwards over the log un-pins at once (smooth scrolling
            // would otherwise deliver it in pieces too small to escape the pin).
            if ui.ui_contains_pointer()
                && ui.input(|i| {
                    i.smooth_scroll_delta.y > 0.0
                        || i.events.iter().any(
                            |e| matches!(e, egui::Event::MouseWheel { delta, .. } if delta.y > 0.0),
                        )
                })
            {
                t.pinned = false;
            }
            let row_step = row_h + ui.spacing().item_spacing.y;
            let content_h = (idx.len() as f32 * row_step - ui.spacing().item_spacing.y).max(0.0);
            let bottom = (content_h - t.view_h).max(0.0);
            let follow = t.follow && t.kind == Kind::Stream && t.pinned && !frozen;
            let mut area = egui::ScrollArea::both()
                .id_salt(t.title.as_str())
                .auto_shrink([false, false]);
            if let Some(y) = t.jump.take() {
                area = area.vertical_scroll_offset(y.min(bottom));
            } else if follow {
                area = area.vertical_scroll_offset(bottom);
            }
            let out = area.show_rows(ui, row_h, idx.len(), |ui, range| {
                let mut under: Option<u64> = None;
                for row in range {
                    let i = idx[row];
                    let (seq, ref line) = t.lines[i];
                    let on = t.picked.contains(&seq);
                    // Reserve a slot behind the text so the highlight is drawn under it.
                    let bg = ui.painter().add(egui::Shape::Noop);
                    let mut job = layout(line, base);
                    mark_urls(&mut job, link);
                    let resp = ui.add(egui::Label::new(job).selectable(true).extend());
                    if on {
                        let r = egui::Rect::from_min_max(
                            egui::pos2(ui.max_rect().left(), resp.rect.top()),
                            egui::pos2(ui.max_rect().right(), resp.rect.bottom()),
                        );
                        ui.painter().set(bg, egui::Shape::rect_filled(r, 0.0, hl));
                    }
                    // Which line is the pointer on (by height only, so a sweep past the
                    // end of a short line still counts)?
                    if let Some(p) = ppos {
                        if p.y >= resp.rect.top() && p.y < resp.rect.bottom() {
                            under = Some(seq);
                            // Start a sweep only on the text, never on the scrollbars (which
                            // float over the right and bottom edges of the view).
                            let clip = ui.clip_rect();
                            let sc = &ui.spacing().scroll;
                            let bar =
                                sc.bar_width + sc.bar_inner_margin + sc.bar_outer_margin + 4.0;
                            let on_text = clip.contains(p)
                                && p.x < clip.right() - bar
                                && p.y < clip.bottom() - bar;
                            if pressed && on_text {
                                *drag_from = Some(seq);
                                *drag_multi = false;
                            }
                        }
                    }
                    if resp.clicked() {
                        let m = ui.input(|i| i.modifiers);
                        if m.shift {
                            if let Some(a) = t.anchor {
                                let (lo, hi) = if a <= seq { (a, seq) } else { (seq, a) };
                                if !m.command {
                                    t.picked.clear();
                                }
                                for &j in &idx {
                                    let q = t.lines[j].0;
                                    if q >= lo && q <= hi {
                                        t.picked.insert(q);
                                    }
                                }
                                pick_changed = true;
                            } else {
                                t.picked.insert(seq);
                                t.anchor = Some(seq);
                            }
                        } else if m.command {
                            if !t.picked.remove(&seq) {
                                t.picked.insert(seq);
                            }
                            t.anchor = Some(seq);
                            pick_changed = true;
                        } else {
                            t.picked.clear();
                            t.picked.insert(seq);
                            t.anchor = Some(seq);
                        }
                    }
                    resp.context_menu(|ui| {
                        for url in find_urls(line) {
                            let shown: String = if url.chars().count() > 70 {
                                format!("{}…", url.chars().take(70).collect::<String>())
                            } else {
                                url.clone()
                            };
                            if ui
                                .button(format!("Open {shown}"))
                                .on_hover_text(&url)
                                .clicked()
                            {
                                ui.ctx().open_url(egui::OpenUrl::new_tab(url.clone()));
                                ui.close();
                            }
                            if ui.button("Copy link").clicked() {
                                to_copy = Some(url.clone());
                                ui.close();
                            }
                        }
                        let ips = find_ips(line);
                        for ip in &ips {
                            if ui.button(format!("Copy {ip}")).clicked() {
                                to_copy = Some(ip.clone());
                                ui.close();
                            }
                            if ui.button(format!("Filter on {ip}")).clicked() {
                                new_filter = Some(ip.clone());
                                ui.close();
                            }
                        }
                        if !ips.is_empty() {
                            ui.separator();
                        }
                        if ui.button("Copy line").clicked() {
                            to_copy = Some(strip_ansi(line));
                            ui.close();
                        }
                        if t.picked.len() > 1
                            && ui
                                .button(format!("Copy {} selected lines", t.picked.len()))
                                .clicked()
                        {
                            to_copy = Some(picked_text(t));
                            ui.close();
                        }
                    });
                }
                // Sweep: once the button is held and the pointer has left the starting
                // line, select whole lines from there to here (text selection can't span
                // separately laid-out lines reliably).
                if down {
                    if let (Some(a), Some(b)) = (*drag_from, under) {
                        if a != b || *drag_multi {
                            *drag_multi = true;
                            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                            let sel: BTreeSet<u64> = idx
                                .iter()
                                .map(|&j| t.lines[j].0)
                                .filter(|q| *q >= lo && *q <= hi)
                                .collect();
                            if sel != t.picked {
                                t.picked = sel;
                                t.anchor = Some(a);
                                pick_changed = true;
                            }
                        }
                    }
                }
            });
            t.offset = out.state.clamped_offset().y;
            t.view_h = out.inner_rect.height();
            if !frozen {
                // At (or within a line of) the bottom = pinned; anywhere else = reading history.
                let content = out.content_size.y;
                t.pinned = t.offset + t.view_h >= content - row_step * 1.5 || content <= t.view_h;
            }
            if let Some(f) = new_filter {
                t.filter = f;
                t.picked.clear();
                t.anchor = None;
            }
        });
        if let Some(hash) = persist_seen {
            persist_digest_seen_async(self.digest_seen_path.clone(), hash);
        }
        if clear_now {
            if self.tabs[self.sel].clear_view(now) {
                ctx.request_repaint();
            }
        } else if undo_clear_now && self.tabs[self.sel].undo_clear(now) {
            ctx.request_repaint();
        }
        if filter_cleared {
            ctx.request_repaint();
        }
        if let Some(text) = to_copy {
            ctx.copy_text(text);
        }
        self.mirror_to_primary(&ctx, auto);

        // Line sweep in progress: drop egui's partial text highlight so only whole lines show.
        if self.drag_multi {
            let plugin = ctx.plugin::<egui::text_selection::LabelSelectionState>();
            let mut st = plugin.lock();
            if st.has_selection() {
                st.clear_selection();
            }
        }
        // Whatever was just selected becomes PRIMARY (middle-click) on X11/Linux only.
        #[cfg(target_os = "linux")]
        if pick_changed && !self.drag_multi {
            let t = &self.tabs[self.sel];
            let text = t
                .lines
                .iter()
                .filter(|(q, _)| t.picked.contains(q))
                .map(|(_, l)| strip_ansi(l))
                .collect::<Vec<_>>()
                .join("\n");
            if !text.is_empty() {
                let ok = self.set_primary(&text);
                self.note(&text, "selected (middle-click pastes)", Some(ok));
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pick_changed;
        if released {
            #[cfg(target_os = "linux")]
            if self.drag_multi {
                let t = &self.tabs[self.sel];
                let text = t
                    .lines
                    .iter()
                    .filter(|(q, _)| t.picked.contains(q))
                    .map(|(_, l)| strip_ansi(l))
                    .collect::<Vec<_>>()
                    .join("\n");
                if !text.is_empty() {
                    let ok = self.set_primary(&text);
                    self.note(&text, "selected (middle-click pastes)", Some(ok));
                }
            } else if text_sel
                || ctx
                    .plugin::<egui::text_selection::LabelSelectionState>()
                    .lock()
                    .has_selection()
            {
                // Text selected inside one line: have egui hand it over next frame.
                self.auto_primary_next = true;
                ctx.request_repaint();
            }
            self.drag_from = None;
            self.drag_multi = false;
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        debug_log::log_event("app", "shutdown", "");
        let mut drained: Vec<Child> = lock_unpoisoned(&self.children).drain(..).collect();
        for c in &mut drained {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// `--check SECONDS`: no window. Runs every tab's command once, as the app does (streams
/// with -n 200, read for SECONDS; the others once), prints each line as "<tab>\t<line>",
/// then "SUMMARY\t<tab>\t<lines>\t<OK|QUIET|FAIL>\t<detail>" per tab:
///   OK     lines arrived
///   QUIET  connected, no lines (a stream still running at the end, or a command that
///          exited 0 with no output): fine, the source is just quiet
///   FAIL   ssh couldn't connect (exit 255), or the viewer failed (non-zero exit: vh-view
///          refused it, sudo or the script errored)
/// "Connected" means ssh logged in: in this mode ssh runs with LogLevel=VERBOSE, and a tab
/// with no output is QUIET only if ssh printed "Authenticated to"; still waiting for that
/// at the end (a stalled tunnel, a slow key exchange) is FAIL. A tab with no lines is
/// never stopped before 12 s. Exit 0 when no tab FAILed.
fn run_check(secs: u64) -> i32 {
    if !wg_up() {
        #[cfg(windows)]
        eprintln!(
            "yalt --check: WireGuard tunnel '{}' is not running (activate WireGuardTunnel${} in the WireGuard app, or set wg_interface = \"\" to skip)",
            cfg().wg_interface,
            cfg().wg_interface
        );
        #[cfg(not(windows))]
        eprintln!(
            "yalt --check: WireGuard interface {} is down",
            cfg().wg_interface
        );
        return 2;
    }
    let start = std::time::Instant::now();
    let deadline = start + Duration::from_secs(secs);
    let quiet_floor = start + Duration::from_secs(12);
    let mut handles = Vec::new();
    for tc in cfg().tabs.clone() {
        let title = tc.title.clone();
        let kind = tc.kind().expect("validated in load_config");
        let mut remote = tc.remote_args().expect("validated in load_config");
        let append_lines_flag = tc.append_lines_flag;
        handles.push(thread::spawn(move || -> (String, Vec<String>, &'static str, String) {
            if kind == Kind::Stream && append_lines_flag {
                remote.extend(["-n".to_string(), "200".to_string()]);
            }
            let mut ssh = match ssh_cmd_with(&remote, &["-o", "LogLevel=VERBOSE"]) {
                Ok(c) => c,
                Err(e) => return (title, Vec::new(), "FAIL", e),
            };
            let mut child = match ssh.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
                Ok(c) => c,
                Err(e) => return (title, Vec::new(), "FAIL", format!("cannot run ssh: {e}")),
            };
            // ssh's stderr, read as it comes: "Authenticated to" = logged in; the rest is the error
            let errlog = Arc::new(Mutex::new(VecDeque::<String>::with_capacity(256)));
            let err = child.stderr.take().expect("stderr was piped");
            let el = errlog.clone();
            thread::spawn(move || {
                let _ = catch_unwind(AssertUnwindSafe(move || {
                    let mut reader = BufReader::new(err);
                    while let Ok(Some(l)) =
                        read_line_lossy_bounded(&mut reader, MAX_STDERR_LINE_BYTES)
                    {
                        let mut q = lock_unpoisoned(&el);
                        if q.len() >= 256 {
                            q.pop_front();
                        }
                        q.push_back(l);
                    }
                }));
            });
            let (tx, rx) = mpsc::channel();
            let out = child.stdout.take().expect("stdout was piped");
            thread::spawn(move || {
                let _ = catch_unwind(AssertUnwindSafe(move || {
                    let mut reader = BufReader::new(out);
                    while let Ok(Some(l)) = read_line_lossy_bounded(&mut reader, MAX_LINE_BYTES) {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                }));
            });
            let mut lines = Vec::new();
            let mut closed = false;
            loop {
                let until = if lines.is_empty() { deadline.max(quiet_floor) } else { deadline };
                let left = until.saturating_duration_since(Instant::now());
                match rx.recv_timeout(left.min(Duration::from_millis(500))) {
                    Ok(l) => lines.push(l),
                    Err(mpsc::RecvTimeoutError::Timeout) if left.is_zero() => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        closed = true;
                        break;
                    }
                }
            }
            let authed = || {
                lock_unpoisoned(&errlog)
                    .iter()
                    .any(|l| l.starts_with("Authenticated to "))
            };
            // the error, without ssh's verbose chatter
            let err_tail = || {
                thread::sleep(Duration::from_millis(200)); // let the reader catch up
                let log = lock_unpoisoned(&errlog);
                log.iter()
                    .rev()
                    .find(|l| !(l.starts_with("Authenticated to ") || l.starts_with("Transferred: ") || l.starts_with("Bytes per second")))
                    .map(|l| l.trim().to_string())
                    .unwrap_or_default()
            };
            // stdout closed = the command ended: wait briefly for its exit status, then kill if stuck
            let status = if closed {
                let grace = Instant::now() + Duration::from_secs(2);
                loop {
                    match child.try_wait() {
                        Ok(Some(st)) => break Ok(Some(st)),
                        Ok(None) if Instant::now() < grace => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Ok(None) => break Ok(None),
                        Err(e) => break Err(e),
                    }
                }
            } else {
                child.try_wait()
            };
            let (state, detail) = match status {
                // still running: streaming or computing, if ssh logged in
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if lines.is_empty() && !authed() {
                        ("FAIL", "no connection: ssh hadn't logged in by the end (tunnel down or stalled?)".to_string())
                    } else if lines.is_empty() {
                        ("QUIET", "connected, no lines".to_string())
                    } else if kind == Kind::Stream {
                        ("OK", "streaming (stopped at the deadline)".to_string())
                    } else {
                        ("OK", "still running at the deadline (output so far)".to_string())
                    }
                }
                Ok(Some(st)) if st.success() => {
                    if lines.is_empty() { ("QUIET", "exited ok, no output".to_string()) } else { ("OK", "exited ok".to_string()) }
                }
                Ok(Some(st)) if st.code() == Some(255) => ("FAIL", format!("ssh failed: {}", err_tail())),
                Ok(Some(st)) => ("FAIL", format!("viewer error ({st}): {}", err_tail())),
                Err(e) => ("FAIL", format!("wait failed: {e}")),
            };
            (title, lines, state, detail)
        }));
    }
    let mut failed = false;
    let mut summary = Vec::new();
    for h in handles {
        let (title, lines, state, detail) = h
            .join()
            .unwrap_or_else(|_| ("?".into(), Vec::new(), "FAIL", "panicked".into()));
        for l in &lines {
            println!("{title}\t{l}");
        }
        failed |= state == "FAIL";
        summary.push(format!(
            "SUMMARY\t{title}\t{}\t{state}\t{detail}",
            lines.len()
        ));
    }
    for s in summary {
        println!("{s}");
    }
    if failed {
        1
    } else {
        0
    }
}

fn version_suffix() -> String {
    version::format_version_suffix(env!("CARGO_PKG_VERSION"), option_env!("YALT_GIT_DESCRIBE"))
}

fn version_line() -> String {
    version::format_version_line(env!("CARGO_PKG_VERSION"), option_env!("YALT_GIT_DESCRIBE"))
}

fn default_debug_log_path() -> PathBuf {
    let localappdata = std::env::var("LOCALAPPDATA").ok();
    let xdg_state = std::env::var("XDG_STATE_HOME").ok();
    debug_log::default_debug_log_path_for(
        cfg!(windows),
        localappdata.as_deref(),
        xdg_state.as_deref(),
        &home(),
    )
}

fn print_help() {
    println!(
        "YaLt {} — Yet another Log tool (tail remote logs over SSH in tabs)\n\n\
         USAGE:\n  \
           yalt [--config FILE] [--tab N] [--debug | --debug-log FILE] [--check [SECONDS]]\n  \
           yalt --help | --version\n\n\
         OPTIONS:\n  \
           --config FILE      TOML config file (default: {})\n  \
           --tab N            initial tab index (0-based; last tab is Digest when digest_file is set)\n  \
           --debug            log timestamped connection state changes to {}\n  \
           --debug-log FILE   log timestamped connection state changes to FILE (env: YALT_DEBUG_LOG)\n  \
           --check [SECONDS]  headless connection check for all tabs (default 20 s), no window\n  \
           -h, --help         print this help and exit\n  \
           -V, --version      print version and exit",
        version_suffix(),
        default_config_path(),
        default_debug_log_path().display()
    );
}

#[cfg(windows)]
fn native_options(title: &str) -> eframe::NativeOptions {
    use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
    use eframe::wgpu;

    let mut setup = WgpuSetupCreateNew::without_display_handle();
    // Prefer Direct3D 12 on Windows: works on hardware GPUs and automatically falls back to
    // Microsoft's built-in WARP software rasteriser on VMs, RDP, and basic display drivers
    // (where Windows' GDI OpenGL is only 1.1 and glow cannot start).
    setup.instance_descriptor.backends = wgpu::Backends::from_env().unwrap_or(wgpu::Backends::DX12);
    setup.native_adapter_selector = Some(Arc::new(|adapters, surface| {
        let mut compatible: Vec<&wgpu::Adapter> = adapters
            .iter()
            .filter(|a| surface.is_none_or(|s| a.is_surface_supported(s)))
            .collect();
        compatible.sort_by_key(|a| match a.get_info().device_type {
            wgpu::DeviceType::DiscreteGpu => 0,
            wgpu::DeviceType::IntegratedGpu => 1,
            wgpu::DeviceType::VirtualGpu => 2,
            wgpu::DeviceType::Cpu => 3, // Microsoft Basic Render Driver (WARP)
            wgpu::DeviceType::Other => 4,
        });
        compatible.first().map(|a| (*a).clone()).ok_or_else(|| {
            if adapters.is_empty() {
                "no Direct3D 12 graphics adapters found (including Microsoft WARP)".to_string()
            } else {
                let names: Vec<String> = adapters
                    .iter()
                    .map(|a| {
                        let i = a.get_info();
                        format!("{} ({:?}, {:?})", i.name, i.device_type, i.backend)
                    })
                    .collect();
                format!(
                    "none of the available graphics adapters support this window: {}",
                    names.join("; ")
                )
            }
        })
    }));
    setup.device_descriptor = Arc::new(|adapter| wgpu::DeviceDescriptor {
        label: Some("yalt wgpu device"),
        required_features: wgpu::Features::default(),
        required_limits: wgpu::Limits::downlevel_webgl2_defaults()
            .using_resolution(adapter.limits()),
        memory_hints: wgpu::MemoryHints::MemoryUsage,
        ..Default::default()
    });

    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1250.0, 780.0])
            .with_title(title)
            .with_app_id("yalt"),
        renderer: eframe::Renderer::Wgpu,
        wgpu_options: WgpuConfiguration {
            wgpu_setup: WgpuSetup::CreateNew(setup),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[cfg(not(windows))]
fn native_options(title: &str) -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1250.0, 780.0])
            .with_title(title)
            .with_app_id("yalt"),
        ..Default::default()
    }
}

fn format_gui_error(detail: &str, is_windows: bool) -> String {
    if is_windows {
        format!(
            "yalt: could not initialise the graphics window (Direct3D 12 / WARP):\n  \
             {detail}\n\n\
             What to try:\n  \
               - Update your Windows display drivers (or install Windows Updates).\n  \
               - In a virtual machine, enable 3D acceleration or make sure Direct3D 12 / Microsoft Basic Render Driver (WARP) is available.\n  \
               - To test your SSH connection without opening a window, run: yalt.exe --check 10"
        )
    } else {
        format!("yalt: {detail}")
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if args.iter().skip(1).any(|a| a == "-V" || a == "--version") {
        println!("{}", version_line());
        return;
    }
    let (config, path) = match load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("yalt: {e}");
            std::process::exit(2);
        }
    };
    let env_debug = std::env::var("YALT_DEBUG_LOG").ok();
    match debug_log::parse_debug_log_target(
        &args,
        env_debug.as_deref(),
        default_debug_log_path(),
        expand,
    ) {
        Ok(Some(log_path)) => match debug_log::init_global(log_path.clone()) {
            Ok(p) => {
                debug_log::log_event(
                    "app",
                    "start",
                    &format!(
                        "version={} tabs={} stale_secs={} stale_max_secs={}",
                        version_suffix(),
                        config.tabs.len(),
                        config.stale_secs,
                        config.stale_max_secs
                    ),
                );
                eprintln!("yalt: debug log: {}", p.display());
            }
            Err(e) => {
                eprintln!("yalt: warning: cannot open debug log {}: {e}", log_path.display());
            }
        },
        Ok(None) => {}
        Err(e) => {
            eprintln!("yalt: {e}");
            std::process::exit(2);
        }
    }
    let title = config.title.clone();
    let _ = CFG.set(config);
    if let Some(i) = args.iter().position(|a| a == "--check") {
        let secs = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(20);
        eprintln!("yalt --check: config {path}, {secs} s");
        std::process::exit(run_check(secs));
    }
    let opts = native_options(&title);
    if let Err(e) = eframe::run_native("YaLt", opts, Box::new(|cc| Ok(Box::new(App::new(cc))))) {
        eprintln!("{}", format_gui_error(&e.to_string(), cfg!(windows)));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        acknowledge_alert, ansi_color, apply_replace, default_config_path_for,
        default_digest_seen_path_for, expand_path_for, find_ips, find_urls, format_copy_note,
        format_gui_error, is_sha256_hex, legacy_config_path_for, legacy_digest_seen_path_for,
        load_config_from_paths, load_digest_seen, load_digest_seen_with_fallback,
        locate_windows_ssh, parse_digest, parse_sc_query_running, save_digest_seen, sha256_hex,
        strip_ansi, valid_wg_name, windows_ssh_candidates, Config, DigestPoll, DigestWatcher, Kind,
        ReconnectDeduper, ReconnectEvent, Tab, RECONNECTED_MARKER,
    };
    use eframe::egui;
    use std::collections::{BTreeSet, VecDeque};
    use std::path::{Path, PathBuf};

    #[test]
    fn sr36_rsync_e_paths() {
        assert!(super::rsync_e_safe("/home/a/.ssh/logmon ed25519"));
        for bad in ["/home/a/it's", "/a/\"b", "/a\\b", "/a\nb", "/a\u{7f}"] {
            assert!(!super::rsync_e_safe(bad), "{bad:?} accepted");
        }
    }
    #[test]
    fn ips() {
        assert_eq!(find_ips("TELESCOPE: IN=enp5s0f0 SRC=203.0.113.9 DST=198.51.100.219 PROTO=TCP SPT=443 DPT=23"), vec!["203.0.113.9", "198.51.100.219"]);
        assert_eq!(
            find_ips("12:34:56 conn from 192.0.2.7:51544 mac aa:bb:cc:dd:ee:ff"),
            vec!["192.0.2.7"]
        );
        assert_eq!(
            find_ips("v6 [2001:db8::1]:443 and ::1 and \u{1b}[31m10.0.0.1\u{1b}[0m."),
            vec!["2001:db8::1", "::1", "10.0.0.1"]
        );
        assert!(find_ips("status 404 1234 bytes 2026-11-30").is_empty());
    }

    #[test]
    fn urls() {
        assert_eq!(
            find_urls("Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"),
            vec!["https://openai.com/searchbot"]
        );
        assert_eq!(
            find_urls("see http://a.example/x?y=1, and \"https://b.example/\"."),
            vec!["http://a.example/x?y=1", "https://b.example/"]
        );
        assert!(find_urls("GET /http-check httpd https:// plain").is_empty());
    }

    #[test]
    fn config_paths_linux_and_windows() {
        assert_eq!(
            default_config_path_for(
                true,
                Some(r"C:\Users\Alice\AppData\Roaming"),
                None,
                r"C:\Users\Alice"
            ),
            r"C:\Users\Alice\AppData\Roaming\yalt\yalt.toml"
        );
        assert_eq!(
            default_config_path_for(
                true,
                Some(r"C:\Users\Alice\AppData\Roaming\"),
                None,
                r"C:\Users\Alice"
            ),
            r"C:\Users\Alice\AppData\Roaming\yalt\yalt.toml"
        );
        assert_eq!(
            default_config_path_for(true, None, None, r"C:\Users\Alice"),
            r"C:\Users\Alice\AppData\Roaming\yalt\yalt.toml"
        );
        assert_eq!(
            default_config_path_for(false, None, None, "/home/alice"),
            "/home/alice/.config/yalt/yalt.toml"
        );
        assert_eq!(
            default_config_path_for(false, None, Some("/tmp/xdg"), "/home/alice"),
            "/tmp/xdg/yalt/yalt.toml"
        );
        assert_eq!(
            legacy_config_path_for(false, None, None, "/home/alice"),
            "/home/alice/.config/clusterwatch/config.toml"
        );
        assert_eq!(
            legacy_config_path_for(
                true,
                Some(r"C:\Users\Alice\AppData\Roaming"),
                None,
                r"C:\Users\Alice"
            ),
            r"C:\Users\Alice\AppData\Roaming\clusterwatch\config.toml"
        );
    }

    #[test]
    fn config_fallback_reads_legacy_once_and_warns() {
        let dir = std::env::temp_dir().join(format!("yalt-cfg-fallback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let primary = dir.join("yalt").join("yalt.toml");
        let legacy = dir.join("clusterwatch").join("config.toml");
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(
            &legacy,
            "title = \"Legacy Window\"\nssh_host = \"ops@198.51.100.20\"\n",
        )
        .unwrap();

        // Primary missing, legacy present -> falls back to legacy and emits a notice
        let (cfg_leg, loaded, notice) =
            load_config_from_paths(None, primary.to_str().unwrap(), legacy.to_str().unwrap())
                .unwrap();
        assert_eq!(cfg_leg.title, "Legacy Window");
        assert_eq!(cfg_leg.ssh_host, "ops@198.51.100.20");
        assert_eq!(loaded, legacy.to_str().unwrap());
        let msg = notice.expect("expected fallback notice when reading legacy config");
        assert!(msg.contains("reading legacy config"), "got: {msg}");

        // Explicit --config missing -> errors without silently falling back to legacy
        let missing = dir.join("explicit.toml");
        let err = load_config_from_paths(
            Some(missing.to_str().unwrap()),
            primary.to_str().unwrap(),
            legacy.to_str().unwrap(),
        )
        .err()
        .expect("explicit missing --config must fail");
        assert!(err.contains("yalt.example.toml"), "got: {err}");

        // Primary present -> reads primary with no fallback notice even when legacy exists
        std::fs::create_dir_all(primary.parent().unwrap()).unwrap();
        std::fs::write(
            &primary,
            "title = \"Primary Window\"\nssh_host = \"ops@198.51.100.21\"\n",
        )
        .unwrap();
        let (cfg_pri, loaded_pri, notice_pri) =
            load_config_from_paths(None, primary.to_str().unwrap(), legacy.to_str().unwrap())
                .unwrap();
        assert_eq!(cfg_pri.title, "Primary Window");
        assert_eq!(cfg_pri.ssh_host, "ops@198.51.100.21");
        assert_eq!(loaded_pri, primary.to_str().unwrap());
        assert!(notice_pri.is_none());

        // Neither exists -> fails with yalt.example.toml hint
        std::fs::remove_file(&primary).unwrap();
        std::fs::remove_file(&legacy).unwrap();
        let err2 =
            load_config_from_paths(None, primary.to_str().unwrap(), legacy.to_str().unwrap())
                .err()
                .expect("missing both primary and legacy must fail");
        assert!(err2.contains("yalt.example.toml"), "got: {err2}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn defaults_are_generic_and_custom_tabs_parse() {
        let d = Config::default();
        assert_eq!(d.title, "YaLt · example.com");
        assert_eq!(d.ssh_host, "user@198.51.100.10");
        assert!(d.wg_interface.is_empty());
        assert!(d.heartbeat_remote.is_empty());
        assert!(d
            .tabs
            .iter()
            .all(|t| !t.command.contains("weblog") && !t.command.contains("defconlog")));

        let custom: Config = toml::from_str(
            r#"
            title = "YaLt · custom"
            [[tabs]]
            title = "App"
            command = "tail -F /var/log/app.log"
            mode = "stream"
            append_lines_flag = false
            [[tabs]]
            title = "Disk"
            command = "df -h"
            mode = "every"
            interval_secs = 120
            "#,
        )
        .unwrap();
        assert_eq!(custom.tabs.len(), 2);
        assert_eq!(custom.tabs[0].kind().unwrap(), Kind::Stream);
        assert!(!custom.tabs[0].append_lines_flag);
        assert_eq!(custom.tabs[1].kind().unwrap(), Kind::Every(120));
    }

    #[test]
    fn path_expansion_windows_and_linux() {
        let win_home = r"C:\Users\Alice Smith";
        let win_appdata = Some(r"C:\Users\Alice Smith\AppData\Roaming");
        assert_eq!(
            expand_path_for("~/.ssh/viewer_ed25519", win_home, win_appdata, true),
            r"C:\Users\Alice Smith\.ssh\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for(r"~\.ssh\viewer_ed25519", win_home, win_appdata, true),
            r"C:\Users\Alice Smith\.ssh\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for(
                r"%USERPROFILE%\.ssh\viewer_ed25519",
                win_home,
                win_appdata,
                true
            ),
            r"C:\Users\Alice Smith\.ssh\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for(r"%APPDATA%\yalt\id_ed25519", win_home, win_appdata, true),
            r"C:\Users\Alice Smith\AppData\Roaming\yalt\id_ed25519"
        );
        assert_eq!(
            expand_path_for(
                "IdentityFile=~/.ssh/viewer_ed25519",
                win_home,
                win_appdata,
                true
            ),
            r"IdentityFile=C:\Users\Alice Smith\.ssh\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for(
                r"C:\Keys\my key\viewer_ed25519",
                win_home,
                win_appdata,
                true
            ),
            r"C:\Keys\my key\viewer_ed25519"
        );
        assert_eq!(
            expand_path_for("~/.ssh/viewer_ed25519", "/home/alice", None, false),
            "/home/alice/.ssh/viewer_ed25519"
        );
    }

    #[test]
    fn windows_ssh_locator_order_and_errors() {
        let cands = windows_ssh_candidates(
            Some(r"C:\Windows"),
            Some(r#""C:\Program Files\Git\usr\bin";C:\Windows\System32\OpenSSH\;C:\Tools"#),
        );
        assert_eq!(
            cands[0],
            PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe")
        );
        assert_eq!(
            cands[1],
            PathBuf::from(r"C:\Windows\Sysnative\OpenSSH\ssh.exe")
        );
        assert_eq!(
            cands[2],
            PathBuf::from(r"C:\Program Files\Git\usr\bin\ssh.exe")
        );
        assert_eq!(cands[3], PathBuf::from(r"C:\Tools\ssh.exe"));
        assert_eq!(cands.len(), 4); // duplicate System32\OpenSSH entry deduplicated

        // Prefers built-in System32 OpenSSH over PATH
        let found = locate_windows_ssh(Some(r"C:\Windows"), Some(r"C:\Tools"), |p| {
            p == Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe")
                || p == Path::new(r"C:\Tools\ssh.exe")
        });
        assert_eq!(
            found.unwrap(),
            PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe")
        );

        // Falls back to PATH when System32 OpenSSH is absent
        let fallback = locate_windows_ssh(Some(r"C:\Windows"), Some(r"C:\Tools"), |p| {
            p == Path::new(r"C:\Tools\ssh.exe")
        });
        assert_eq!(fallback.unwrap(), PathBuf::from(r"C:\Tools\ssh.exe"));

        // Clear actionable error when missing everywhere
        let err = locate_windows_ssh(Some(r"D:\Win"), Some(r"C:\Tools"), |_| false).unwrap_err();
        assert!(
            err.contains(r"D:\Win\System32\OpenSSH\ssh.exe"),
            "got: {err}"
        );
        assert!(err.contains("OpenSSH Client"), "got: {err}");
    }

    #[test]
    fn windows_wireguard_sc_query_parsing() {
        let running = "\
SERVICE_NAME: WireGuardTunnel$office
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)
";
        let stopped = "\
SERVICE_NAME: WireGuardTunnel$office
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 1  STOPPED
";
        let missing = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\nThe specified service does not exist as an installed service.";
        assert!(parse_sc_query_running(running));
        assert!(!parse_sc_query_running(stopped));
        assert!(!parse_sc_query_running(missing));

        assert!(valid_wg_name("wg0"));
        assert!(valid_wg_name("office-prod_1"));
        assert!(!valid_wg_name(""));
        assert!(!valid_wg_name("wg0 & calc"));
        assert!(!valid_wg_name("bad name"));
    }

    #[test]
    fn copy_note_hides_primary_on_windows() {
        assert_eq!(format_copy_note("hello", "copied", None), "copied: hello");
        assert_eq!(
            format_copy_note("hello", "copied", Some(true)),
            "copied: hello"
        );
        assert_eq!(
            format_copy_note("hello", "copied", Some(false)),
            "copied: hello (PRIMARY unavailable)"
        );
    }

    #[test]
    fn gui_error_message_is_actionable_on_windows() {
        let msg = format_gui_error("NoSuitableAdapterFound", true);
        assert!(msg.contains("Direct3D 12 / WARP"));
        assert!(msg.contains("display drivers"));
        assert!(msg.contains("3D acceleration"));
        assert!(msg.contains("--check 10"));
        assert_eq!(format_gui_error("boom", false), "yalt: boom");
    }

    fn feed(d: &mut ReconnectDeduper, lines: &[&str]) -> Vec<ReconnectEvent> {
        let mut out = Vec::new();
        for l in lines {
            out.extend(d.push((*l).to_string()));
        }
        out.extend(d.finish_backlog());
        out
    }

    #[test]
    fn reconnect_overlapping_backlog_drops_duplicates_keeps_new() {
        let mut d = ReconnectDeduper::new(20);
        for l in ["l1", "l2", "l3", "l4", "l5"] {
            assert_eq!(d.push(l.into()), vec![ReconnectEvent::Line(l.into())]);
        }

        // Partial overlap: l3..l5 already shown, l6..l7 arrived during the gap
        d.start_reconnect();
        let evs = feed(&mut d, &["l3", "l4", "l5", "l6", "l7"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("l6".into()),
                ReconnectEvent::Line("l7".into()),
            ]
        );

        // Full overlap (nothing arrived during the gap): only the marker is shown,
        // and the next live line passes straight through
        d.start_reconnect();
        let evs = feed(&mut d, &["l4", "l5", "l6", "l7"]);
        assert_eq!(evs, vec![ReconnectEvent::Marker]);
        assert_eq!(d.push("l8".into()), vec![ReconnectEvent::Line("l8".into())]);
    }

    #[test]
    fn reconnect_no_overlap_gap_longer_than_backlog_keeps_all() {
        let mut d = ReconnectDeduper::new(5);
        for i in 1..=10 {
            d.push(format!("old-{i}"));
        }

        // Gap longer than the 5-line backlog: none of the new lines overlap
        d.start_reconnect();
        let evs = feed(&mut d, &["new-1", "new-2", "new-3", "new-4", "new-5"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("new-1".into()),
                ReconnectEvent::Line("new-2".into()),
                ReconnectEvent::Line("new-3".into()),
                ReconnectEvent::Line("new-4".into()),
                ReconnectEvent::Line("new-5".into()),
            ]
        );

        // False-start prefix: first line happens to match an older tail line, then diverges.
        // Must not drop the matching first line.
        let mut d2 = ReconnectDeduper::new(5);
        for l in ["a", "b", "c"] {
            d2.push(l.into());
        }
        d2.start_reconnect();
        let evs = feed(&mut d2, &["a", "x", "y"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("a".into()),
                ReconnectEvent::Line("x".into()),
                ReconnectEvent::Line("y".into()),
            ]
        );
    }

    #[test]
    fn reconnect_identical_repeated_lines_does_not_over_dedupe() {
        // Anchored run: 3 identical "dup" lines before disconnect, 2 more arrived in gap
        let mut d = ReconnectDeduper::new(20);
        for l in ["anchor", "dup", "dup", "dup"] {
            d.push(l.into());
        }
        d.start_reconnect();
        let evs = feed(&mut d, &["anchor", "dup", "dup", "dup", "dup", "dup"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("dup".into()),
                ReconnectEvent::Line("dup".into()),
            ]
        );

        // Unanchored run: only 3 identical lines ever seen, 2 more arrived in gap
        let mut d2 = ReconnectDeduper::new(20);
        for l in ["dup", "dup", "dup"] {
            d2.push(l.into());
        }
        d2.start_reconnect();
        let evs = feed(&mut d2, &["dup", "dup", "dup", "dup", "dup"]);
        assert_eq!(
            evs,
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("dup".into()),
                ReconnectEvent::Line("dup".into()),
            ]
        );

        // Repeating pattern [a, b, a, b]: only the trailing [a, b] overlapped before "c"
        let mut d3 = ReconnectDeduper::new(20);
        for l in ["a", "b", "a", "b"] {
            d3.push(l.into());
        }
        d3.start_reconnect();
        let evs = feed(&mut d3, &["a", "b", "c"]);
        assert_eq!(
            evs,
            vec![ReconnectEvent::Marker, ReconnectEvent::Line("c".into())]
        );
    }

    #[test]
    fn reconnect_with_empty_backlog_preserves_history_and_emits_marker() {
        // Empty history + empty backlog -> marker only, then live line works
        let mut d = ReconnectDeduper::new(20);
        d.start_reconnect();
        assert_eq!(d.finish_backlog(), vec![ReconnectEvent::Marker]);
        assert_eq!(
            d.push("first".into()),
            vec![ReconnectEvent::Line("first".into())]
        );

        // Non-empty history + empty backlog -> marker only, history kept for next reconnect
        let mut d2 = ReconnectDeduper::new(20);
        for l in ["l1", "l2", "l3"] {
            d2.push(l.into());
        }
        d2.start_reconnect();
        assert_eq!(d2.finish_backlog(), vec![ReconnectEvent::Marker]);
        assert!(!d2.is_reconnecting());

        // Subsequent reconnect still knows l1..l3 were shown
        d2.start_reconnect();
        let evs = feed(&mut d2, &["l2", "l3", "l4"]);
        assert_eq!(
            evs,
            vec![ReconnectEvent::Marker, ReconnectEvent::Line("l4".into())]
        );

        // Failed reconnect (abort) leaves history intact and emits nothing
        d2.start_reconnect();
        d2.abort_reconnect();
        assert!(!d2.is_reconnecting());
        d2.start_reconnect();
        let evs = feed(&mut d2, &["l3", "l4", "l5"]);
        assert_eq!(
            evs,
            vec![ReconnectEvent::Marker, ReconnectEvent::Line("l5".into())]
        );
    }

    #[test]
    fn reconnected_marker_is_dim_and_strips_cleanly() {
        assert!(ansi_color("90").is_some());
        assert!(ansi_color("2").is_some());
        assert_eq!(strip_ansi(RECONNECTED_MARKER), "--- reconnected ---");
    }

    fn sample_digest(date: &str, defcon: u8, style: &str, prose: &str, facts: &str) -> String {
        format!(
            "VH-DIGEST date={date} defcon={defcon} style={style}\n\n\
             {prose}\n\n\
             --- facts ---\n\
             {facts}\n\n\
             prose: ollama m1 · style: {style} · numbers: computed · vh-digest 0.2.0\n\
             VH-DIGEST-END\n"
        )
    }

    fn dummy_digest_tab() -> Tab {
        let (_tx, rx) = super::tab_channel();
        Tab {
            title: "Digest".into(),
            lines: VecDeque::new(),
            next_seq: 0,
            pending_clear: None,
            picked: BTreeSet::new(),
            anchor: None,
            unread: 0,
            alert: false,
            current_sig: String::new(),
            seen_problems: String::new(),
            status: String::new(),
            rx,
            reconnect_req: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            filter: String::new(),
            filter_focused: false,
            follow: false,
            kind: Kind::File,
            pinned: false,
            offset: 0.0,
            view_h: 0.0,
            jump: None,
        }
    }

    fn temp_digest_path(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("yalt-digest-test-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("latest.txt")
    }

    #[test]
    fn digest_tab_hidden_by_default() {
        assert!(Config::default().digest_file.is_empty());
    }

    #[test]
    fn digest_file_missing_then_appears_then_updates() {
        let path = temp_digest_path("lifecycle");
        let mut w = DigestWatcher::new(path.clone());

        // 1. Missing file
        assert_eq!(w.poll(), DigestPoll::Missing);

        // 2. File appears with DEFCON 4 (no red alert)
        let d1 = sample_digest(
            "2026-12-08",
            4,
            "shipping forecast",
            "Fair visibility, 300 routine probes.",
            "Day 2026-12-08 UTC, 24/24 hours of data\nDEFCON 4 (hostile-routine): 300",
        );
        std::fs::write(&path, &d1).unwrap();
        let p1 = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated, got {other:?}"),
        };
        assert_eq!(p1.date, "2026-12-08");
        assert_eq!(p1.defcon, 4);
        assert_eq!(p1.style, "shipping forecast");
        assert!(p1.alert_sig.is_empty());
        assert!(p1.lines.iter().any(|l| l.contains("Fair visibility")));
        assert!(p1.lines.iter().any(|l| l == "--- facts ---"));
        assert!(p1
            .lines
            .iter()
            .any(|l| l.contains("DEFCON 4 (hostile-routine): 300")));
        assert!(!p1.lines.iter().any(|l| l.contains("VH-DIGEST-END")));

        // Unchanged poll does not re-emit
        assert_eq!(w.poll(), DigestPoll::Unchanged);

        // Apply to a background Digest tab -> not red for DEFCON 4
        let mut tab = dummy_digest_tab();
        apply_replace(&mut tab, p1.lines, p1.alert_sig, false);
        assert!(!tab.alert);

        // 3. File updates to DEFCON 3 (turns red when not viewed, clears once viewed)
        let d2 = sample_digest(
            "2026-12-09",
            3,
            "noir detective",
            "Rain on the glass, 2 notable hits and 410 routine probes.",
            "Day 2026-12-09 UTC, 24/24 hours of data\nDEFCON 3 (notable): 2\nDEFCON 4 (hostile-routine): 410",
        );
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &d2).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let p2 = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated on new digest, got {other:?}"),
        };
        assert_eq!(p2.date, "2026-12-09");
        assert_eq!(p2.defcon, 3);
        assert!(!p2.alert_sig.is_empty());

        apply_replace(&mut tab, p2.lines.clone(), p2.alert_sig.clone(), false);
        assert!(tab.alert, "DEFCON 3 digest must turn tab red");

        // Viewing the tab clears the red alert, and re-applying the same digest stays cleared
        tab.seen_problems = tab.current_sig.clone();
        tab.alert = false;
        apply_replace(&mut tab, p2.lines, p2.alert_sig, false);
        assert!(
            !tab.alert,
            "already-viewed DEFCON 3 digest must stay cleared"
        );

        // 4. Another new DEFCON 2 digest turns red again
        let d3 = sample_digest(
            "2026-12-10",
            2,
            "captain's log",
            "Captain's log: 1 serious alert overnight.",
            "Day 2026-12-10 UTC, 24/24 hours of data\nDEFCON 2 (serious): 1",
        );
        std::fs::write(&tmp, &d3).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let p3 = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated on DEFCON 2 digest, got {other:?}"),
        };
        apply_replace(&mut tab, p3.lines, p3.alert_sig, false);
        assert!(tab.alert, "new DEFCON 2 digest must turn tab red again");

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn digest_file_half_written_is_never_shown() {
        let path = temp_digest_path("halfwritten");
        let mut w = DigestWatcher::new(path.clone());

        // Half-written file on initial start (missing VH-DIGEST-END and truncated mid-facts)
        let partial = "VH-DIGEST date=2026-12-09 defcon=2 style=noir detective\n\nHalf of a sentence...\n\n--- facts ---\nDEFCON 2";
        std::fs::write(&path, partial).unwrap();
        assert_eq!(w.poll(), DigestPoll::Incomplete);
        // Must still refuse if polled again while incomplete
        assert_eq!(w.poll(), DigestPoll::Incomplete);

        // Once the complete file lands, the next poll loads it cleanly
        let full = sample_digest(
            "2026-12-09",
            2,
            "noir detective",
            "Complete prose with 1 DEFCON 2 event.",
            "Day 2026-12-09 UTC, 24/24 hours of data\nDEFCON 2 (serious): 1",
        );
        std::fs::write(&path, &full).unwrap();
        let loaded = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated after complete write, got {other:?}"),
        };
        assert_eq!(loaded.date, "2026-12-09");

        // Overwriting an existing good file with a half-written file must return Incomplete
        // (never replace with partial content) and recover when the complete write finishes
        std::fs::write(
            &path,
            "VH-DIGEST date=2026-12-10 defcon=1 style=haiku\n\ntruncated",
        )
        .unwrap();
        assert_eq!(w.poll(), DigestPoll::Incomplete);

        let full2 = sample_digest(
            "2026-12-10",
            1,
            "haiku",
            "Red sirens at dawn / one critical alarm sounds / check the logs at once\n\n1 DEFCON 1 event.",
            "Day 2026-12-10 UTC, 24/24 hours of data\nDEFCON 1 (critical): 1",
        );
        std::fs::write(&path, &full2).unwrap();
        let loaded2 = match w.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated after recovery, got {other:?}"),
        };
        assert_eq!(loaded2.date, "2026-12-10");
        assert_eq!(loaded2.defcon, 1);

        // Direct parser rejects malformed headers and missing sections
        assert!(parse_digest("").is_none());
        assert!(parse_digest(
            "VH-DIGEST date=2026-12-10 defcon=0 style=noir\n\n--- facts ---\nVH-DIGEST-END\n"
        )
        .is_none());
        assert!(parse_digest(
            "VH-DIGEST date=2026-12-10 defcon=6 style=noir\n\n--- facts ---\nVH-DIGEST-END\n"
        )
        .is_none());
        assert!(parse_digest(
            "VH-DIGEST date=2026-12-10 defcon=3 style=noir\n\nno facts block\nVH-DIGEST-END\n"
        )
        .is_none());

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn digest_seen_paths_linux_and_windows() {
        assert_eq!(
            default_digest_seen_path_for(false, None, Some("/tmp/state"), "/home/alice"),
            PathBuf::from("/tmp/state/yalt/digest-seen")
        );
        assert_eq!(
            default_digest_seen_path_for(false, None, None, "/home/alice"),
            PathBuf::from("/home/alice/.local/state/yalt/digest-seen")
        );
        assert_eq!(
            default_digest_seen_path_for(
                true,
                Some(r"C:\Users\Alice\AppData\Local"),
                None,
                r"C:\Users\Alice"
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Local\yalt\digest-seen")
        );
        assert_eq!(
            default_digest_seen_path_for(true, None, None, r"C:\Users\Alice"),
            PathBuf::from(r"C:\Users\Alice\AppData\Local\yalt\digest-seen")
        );
        assert_eq!(
            legacy_digest_seen_path_for(false, None, None, "/home/alice"),
            PathBuf::from("/home/alice/.local/state/clusterwatch/digest-seen")
        );
        assert_eq!(
            legacy_digest_seen_path_for(
                true,
                Some(r"C:\Users\Alice\AppData\Local"),
                None,
                r"C:\Users\Alice"
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Local\clusterwatch\digest-seen")
        );
    }

    #[test]
    fn digest_seen_fallback_reads_legacy_when_primary_missing() {
        let dir = temp_digest_path("seen-fallback")
            .parent()
            .unwrap()
            .to_path_buf();
        let primary = dir.join("yalt").join("digest-seen");
        let legacy = dir.join("clusterwatch").join("digest-seen");
        let h_old = sha256_hex(b"old-digest");
        let h_new = sha256_hex(b"new-digest");

        save_digest_seen(&legacy, &h_old).unwrap();
        let (got, used_legacy) = load_digest_seen_with_fallback(&primary, &legacy);
        assert_eq!(got.as_deref(), Some(h_old.as_str()));
        assert!(used_legacy);

        save_digest_seen(&primary, &h_new).unwrap();
        let (got2, used_legacy2) = load_digest_seen_with_fallback(&primary, &legacy);
        assert_eq!(got2.as_deref(), Some(h_new.as_str()));
        assert!(!used_legacy2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn digest_seen_hash_round_trip() {
        let dir = temp_digest_path("seen-rt").parent().unwrap().to_path_buf();
        let state_path = dir.join("state").join("digest-seen");

        let d = sample_digest(
            "2026-12-09",
            2,
            "noir detective",
            "Secret body text that must never be persisted verbatim.",
            "Day 2026-12-09 UTC\nDEFCON 2 (serious): 1",
        );
        let parsed = parse_digest(&d).unwrap();
        assert!(is_sha256_hex(&parsed.alert_sig));
        assert!(!parsed.alert_sig.contains("Secret body text"));

        save_digest_seen(&state_path, &parsed.alert_sig).unwrap();
        assert_eq!(
            load_digest_seen(&state_path).as_deref(),
            Some(parsed.alert_sig.as_str())
        );

        // Verify stored file contains only the hash, no temp leftovers, and 0700/0600 modes on Unix
        let stored = std::fs::read_to_string(&state_path).unwrap();
        assert_eq!(stored.trim(), parsed.alert_sig);
        let parent = state_path.parent().unwrap();
        assert!(
            std::fs::read_dir(parent)
                .unwrap()
                .filter_map(Result::ok)
                .all(|e| !e.file_name().to_string_lossy().contains(".tmp.")),
            "temp file left behind after atomic rename"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(parent).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn digest_seen_persists_across_restart_and_alerts_on_change() {
        let digest_path = temp_digest_path("seen-restart");
        let dir = digest_path.parent().unwrap().to_path_buf();
        let state_path = dir.join("state").join("digest-seen");

        let d1 = sample_digest(
            "2026-12-09",
            2,
            "noir detective",
            "First serious digest: 1 DEFCON 2 event.",
            "Day 2026-12-09 UTC\nDEFCON 2 (serious): 1",
        );
        std::fs::write(&digest_path, &d1).unwrap();

        // Run 1: no state file yet -> red alert on DEFCON 2
        let mut w1 = DigestWatcher::new(digest_path.clone());
        let p1 = match w1.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated, got {other:?}"),
        };
        let mut tab1 = dummy_digest_tab();
        tab1.seen_problems = load_digest_seen(&state_path).unwrap_or_default();
        apply_replace(&mut tab1, p1.lines, p1.alert_sig, false);
        assert!(tab1.alert, "unseen DEFCON 2 digest must turn red");

        // User views the tab -> clears red alert and persists hash
        let saved_hash = acknowledge_alert(&mut tab1).expect("expected hash to persist");
        assert!(!tab1.alert);
        save_digest_seen(&state_path, &saved_hash).unwrap();

        // Run 2 (restart with the SAME digest file): must NOT turn red
        let mut w2 = DigestWatcher::new(digest_path.clone());
        let p2 = match w2.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated on restart, got {other:?}"),
        };
        let mut tab2 = dummy_digest_tab();
        tab2.seen_problems = load_digest_seen(&state_path).unwrap_or_default();
        apply_replace(&mut tab2, p2.lines, p2.alert_sig, false);
        assert!(
            !tab2.alert,
            "already-seen digest must stay not red after restart"
        );

        // Digest changes to a new DEFCON 3 digest
        let d2 = sample_digest(
            "2026-12-10",
            3,
            "shipping forecast",
            "Second digest: 2 DEFCON 3 events.",
            "Day 2026-12-10 UTC\nDEFCON 3 (notable): 2",
        );
        std::fs::write(&digest_path, &d2).unwrap();

        // Run 3 (restart after digest changed): MUST turn red again
        let mut w3 = DigestWatcher::new(digest_path.clone());
        let p3 = match w3.poll() {
            DigestPoll::Updated(p) => p,
            other => panic!("expected Updated on changed digest, got {other:?}"),
        };
        let mut tab3 = dummy_digest_tab();
        tab3.seen_problems = load_digest_seen(&state_path).unwrap_or_default();
        apply_replace(&mut tab3, p3.lines, p3.alert_sig, false);
        assert!(
            tab3.alert,
            "changed DEFCON 3 digest must turn red after restart"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn digest_seen_corrupt_state_file_means_unseen_without_panic() {
        let digest_path = temp_digest_path("seen-corrupt");
        let dir = digest_path.parent().unwrap().to_path_buf();
        let state_path = dir.join("digest-seen");

        let d = sample_digest(
            "2026-12-09",
            3,
            "captain's log",
            "Log entry: 2 DEFCON 3 events.",
            "Day 2026-12-09 UTC\nDEFCON 3 (notable): 2",
        );
        std::fs::write(&digest_path, &d).unwrap();

        // Missing, empty, short, non-hex, and oversized state files all load as None
        assert!(load_digest_seen(&state_path).is_none());
        for garbage in [
            "".to_string(),
            "not-a-hash\n".to_string(),
            "z".repeat(64),
            "a".repeat(32),
            "a".repeat(512),
        ] {
            std::fs::write(&state_path, &garbage).unwrap();
            assert!(load_digest_seen(&state_path).is_none());

            let mut w = DigestWatcher::new(digest_path.clone());
            let parsed = match w.poll() {
                DigestPoll::Updated(p) => p,
                other => panic!("expected Updated, got {other:?}"),
            };
            let mut tab = dummy_digest_tab();
            tab.seen_problems = load_digest_seen(&state_path).unwrap_or_default();
            apply_replace(&mut tab, parsed.lines, parsed.alert_sig, false);
            assert!(
                tab.alert,
                "corrupt state file must treat DEFCON 3 digest as unseen (red)"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_formatting_and_validation() {
        use super::version::{format_version_line, format_version_suffix, sanitize_git_describe};

        // Clean exact release tag matches Cargo.toml version -> no git suffix
        assert_eq!(format_version_line("0.3.0", Some("v0.3.0")), "yalt 0.3.0");
        assert_eq!(format_version_suffix("0.3.0", Some("v0.3.0\n")), "0.3.0");

        // Commits after a tag
        assert_eq!(
            format_version_line("0.2.0", Some("v0.2.0-2-gab2aa0c")),
            "yalt 0.2.0 (git v0.2.0-2-gab2aa0c)"
        );

        // Dirty working tree (on tag or after tag)
        assert_eq!(
            format_version_line("0.2.0", Some("v0.2.0-dirty")),
            "yalt 0.2.0 (git v0.2.0-dirty)"
        );
        assert_eq!(
            format_version_line("0.2.0", Some("v0.2.0-2-gab2aa0c-dirty")),
            "yalt 0.2.0 (git v0.2.0-2-gab2aa0c-dirty)"
        );

        // Missing git / None / empty / bare whitespace
        assert_eq!(
            format_version_line("0.2.0", None),
            "yalt 0.2.0 (git unknown)"
        );
        assert_eq!(
            format_version_line("0.2.0", Some("")),
            "yalt 0.2.0 (git unknown)"
        );
        assert_eq!(
            format_version_line("0.2.0", Some("\n")),
            "yalt 0.2.0 (git unknown)"
        );

        // Tag / Cargo.toml version mismatch must show both, never hide it
        assert_eq!(
            format_version_line("0.2.0", Some("v0.3.0")),
            "yalt 0.2.0 (git v0.3.0)"
        );
        assert_eq!(
            format_version_line("0.2.0", Some("0.2.0")),
            "yalt 0.2.0 (git 0.2.0)"
        );

        // Hostile characters must fail closed to "unknown"
        for hostile in [
            "v0.2.0;rm -rf /",
            "v0.2.0\nevil",
            "v0.2.0\x1b[31mred",
            "v0.2.0 $(id)",
            "v0.2.0/../../etc",
            "v0.2.0 space",
            "v0.2.0\0nul",
            "v0.2.0-é",
            "v0.2.0`id`",
            "v0.2.0\"quote\"",
        ] {
            assert_eq!(
                sanitize_git_describe(Some(hostile)),
                "unknown",
                "hostile input {hostile:?} was accepted"
            );
            assert_eq!(
                format_version_line("0.2.0", Some(hostile)),
                "yalt 0.2.0 (git unknown)"
            );
        }

        // Exact 64-byte boundary accepted; 65 bytes rejected
        let exact_64 = "a".repeat(64);
        assert_eq!(sanitize_git_describe(Some(&exact_64)), exact_64);
        assert_eq!(
            format_version_line("0.2.0", Some(&exact_64)),
            format!("yalt 0.2.0 (git {exact_64})")
        );
        let over_64 = "a".repeat(65);
        assert_eq!(sanitize_git_describe(Some(&over_64)), "unknown");
        assert_eq!(
            format_version_line("0.2.0", Some(&over_64)),
            "yalt 0.2.0 (git unknown)"
        );
    }

    #[test]
    fn read_line_lossy_bounded_handles_bad_utf8_and_huge_lines() {
        let raw: &[u8] = b"first\r\nbad-\xff-\xfe-bytes\nafter\n";
        let mut cursor = std::io::BufReader::new(raw);
        assert_eq!(
            super::read_line_lossy_bounded(&mut cursor, 1024).unwrap(),
            Some("first".to_string())
        );
        let second = super::read_line_lossy_bounded(&mut cursor, 1024)
            .unwrap()
            .unwrap();
        assert!(second.starts_with("bad-"));
        assert!(second.contains('\u{fffd}'));
        assert!(second.ends_with("-bytes"));
        assert_eq!(
            super::read_line_lossy_bounded(&mut cursor, 1024).unwrap(),
            Some("after".to_string())
        );
        assert_eq!(
            super::read_line_lossy_bounded(&mut cursor, 1024).unwrap(),
            None
        );

        // Oversized line is capped cleanly and subsequent lines remain intact.
        let huge = format!("{}\nnext-line\n", "x".repeat(500));
        let mut cursor2 = std::io::BufReader::new(huge.as_bytes());
        let capped = super::read_line_lossy_bounded(&mut cursor2, 64)
            .unwrap()
            .unwrap();
        assert_eq!(capped, format!("{} [truncated]", "x".repeat(64)));
        assert_eq!(
            super::read_line_lossy_bounded(&mut cursor2, 64).unwrap(),
            Some("next-line".to_string())
        );
    }

    #[test]
    fn bounded_tab_queue_drops_oldest_lines_and_preserves_status() {
        let (tx, rx) = super::tab_channel_with_cap(3);
        assert!(tx.send(super::Msg::Line("l1".into())));
        assert!(tx.send(super::Msg::Line("l2".into())));
        assert!(tx.send(super::Msg::Line("l3".into())));
        assert!(tx.send(super::Msg::Line("l4".into())));
        assert!(tx.send(super::Msg::Status("live".into())));
        assert_eq!(rx.dropped_lines(), 2);

        let mut got = Vec::new();
        while let Some(m) = rx.try_recv() {
            match m {
                super::Msg::Line(l) => got.push(format!("L:{l}")),
                super::Msg::Status(s) => got.push(format!("S:{s}")),
                _ => {}
            }
        }
        assert_eq!(got, vec!["L:l3", "L:l4", "S:live"]);
    }

    #[test]
    fn reconnect_quiet_refresh_suppresses_empty_marker_but_emits_new_lines() {
        let mut d = ReconnectDeduper::new(20);
        for l in ["l1", "l2"] {
            d.push(l.into());
        }
        // Quiet refresh with 100% overlapping backlog -> no duplicate lines, no marker spam
        d.start_quiet_reconnect();
        assert_eq!(feed(&mut d, &["l1", "l2"]), Vec::<ReconnectEvent>::new());

        // Quiet refresh with empty backlog -> still no marker spam
        d.start_quiet_reconnect();
        assert_eq!(d.finish_backlog(), Vec::<ReconnectEvent>::new());

        // Quiet refresh with seamless overlap + next line -> dedupes l1/l2 and emits l3 seamlessly
        d.start_quiet_reconnect();
        assert_eq!(
            feed(&mut d, &["l1", "l2", "l3"]),
            vec![ReconnectEvent::Line("l3".into())]
        );

        // Quiet refresh where a real gap occurred (no overlap with tail) -> emits marker + new lines
        d.start_quiet_reconnect();
        assert_eq!(
            feed(&mut d, &["after-gap-1", "after-gap-2"]),
            vec![
                ReconnectEvent::Marker,
                ReconnectEvent::Line("after-gap-1".into()),
                ReconnectEvent::Line("after-gap-2".into()),
            ]
        );
        // Quiet refresh on an initially empty tab must not emit a spurious marker before line 1
        let mut empty = ReconnectDeduper::new(20);
        empty.start_quiet_reconnect();
        assert_eq!(
            empty.push("first-ever".into()),
            vec![ReconnectEvent::Line("first-ever".into())]
        );
    }

    #[test]
    fn next_stale_limit_doubles_up_to_cap_and_resets_on_new_line() {
        use std::time::Duration;
        let base = Some(Duration::from_secs(300));
        let cap = Some(Duration::from_secs(3600));

        // Disabled when base is None
        assert_eq!(super::next_stale_limit(None, cap, None, false), None);

        // Quiet cycles double 300 -> 600 -> 1200 -> 2400 -> 3600 -> 3600
        let mut cur = base;
        let mut seq = Vec::new();
        for _ in 0..5 {
            cur = super::next_stale_limit(base, cap, cur, false);
            seq.push(cur.unwrap().as_secs());
        }
        assert_eq!(seq, vec![600, 1200, 2400, 3600, 3600]);

        // Any new line resets immediately back to base
        assert_eq!(super::next_stale_limit(base, cap, cur, true), base);

        // Cap below base never shrinks below explicit base
        assert_eq!(
            super::next_stale_limit(
                Some(Duration::from_secs(7200)),
                Some(Duration::from_secs(3600)),
                Some(Duration::from_secs(7200)),
                false,
            ),
            Some(Duration::from_secs(7200))
        );

        // Huge durations saturate without overflow/panic
        let huge = Some(Duration::from_secs(u64::MAX));
        assert_eq!(super::next_stale_limit(huge, huge, huge, false), huge);
    }

    #[test]
    fn config_stale_secs_and_every_timeout_validation() {
        let parsed: Config = toml::from_str(
            r#"
            stale_secs = 180
            stale_max_secs = 1800
            [[tabs]]
            title = "Quiet"
            command = "tail -F /var/log/quiet.log"
            mode = "stream"
            stale_secs = 0
            [[tabs]]
            title = "BackedOff"
            command = "tail -F /var/log/a.log"
            mode = "stream"
            stale_max_secs = 900
            [[tabs]]
            title = "Check"
            command = "uptime"
            mode = "every"
            interval_secs = 10
            timeout_secs = 15
            "#,
        )
        .unwrap();
        assert_eq!(parsed.stale_secs, 180);
        assert_eq!(parsed.stale_max_secs, 1800);
        assert_eq!(parsed.tabs[0].effective_stale_secs(parsed.stale_secs), 0);
        assert_eq!(
            parsed.tabs[1].effective_stale_max_secs(parsed.stale_max_secs),
            900
        );
        let tuning = super::StreamTuning::for_stale(
            parsed.tabs[1].effective_stale_secs(parsed.stale_secs),
            parsed.tabs[1].effective_stale_max_secs(parsed.stale_max_secs),
        );
        assert_eq!(tuning.stale_timeout, Some(std::time::Duration::from_secs(180)));
        assert_eq!(
            tuning.stale_timeout_max,
            Some(std::time::Duration::from_secs(900))
        );
        assert_eq!(
            parsed.tabs[2].every_timeout(),
            std::time::Duration::from_secs(15)
        );

        let bad_timeout: Config = toml::from_str(
            r#"
            [[tabs]]
            title = "Bad"
            command = "uptime"
            mode = "every"
            interval_secs = 10
            timeout_secs = 0
            "#,
        )
        .unwrap();
        assert!(bad_timeout.tabs[0].kind().is_err());

        let bad_tab_cap: Config = toml::from_str(
            r#"
            [[tabs]]
            title = "BadCap"
            command = "journalctl -f"
            mode = "stream"
            stale_max_secs = 0
            "#,
        )
        .unwrap();
        assert!(bad_tab_cap.tabs[0].kind().is_err());

        // Global stale_max_secs = 0 is rejected fail-closed by load_config_from_paths
        let tmp = std::env::temp_dir().join(format!(
            "yalt-bad-stale-max-{}.toml",
            std::process::id()
        ));
        std::fs::write(
            &tmp,
            "stale_max_secs = 0\n[[tabs]]\ntitle = \"Sys\"\ncommand = \"journalctl -f\"\n",
        )
        .unwrap();
        let err = super::load_config_from_paths(Some(tmp.to_str().unwrap()), "", "").err();
        let _ = std::fs::remove_file(&tmp);
        assert!(
            err.as_deref().is_some_and(|e| e.contains("stale_max_secs")),
            "expected stale_max_secs error, got {err:?}"
        );
    }

    #[cfg(unix)]
    fn sh_cmd(script: &str) -> std::process::Command {
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", script]);
        c
    }

    #[cfg(unix)]
    fn collect_tab_msgs(
        rx: &super::TabRx,
        wait: std::time::Duration,
        stop_when: impl Fn(&[String], &[String], &[String]) -> bool,
    ) -> (Vec<String>, Vec<String>, Vec<String>) {
        let deadline = std::time::Instant::now() + wait;
        let mut lines = Vec::new();
        let mut markers = Vec::new();
        let mut statuses = Vec::new();
        while std::time::Instant::now() < deadline {
            while let Some(m) = rx.try_recv() {
                match m {
                    super::Msg::Line(l) => lines.push(l),
                    super::Msg::Marker(k) => markers.push(k),
                    super::Msg::Status(s) => statuses.push(s),
                    super::Msg::Replace(v) => lines = v,
                    super::Msg::ReplaceDigest { lines: v, .. } => lines = v,
                }
            }
            if stop_when(&lines, &markers, &statuses) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        (lines, markers, statuses)
    }

    #[cfg(unix)]
    #[test]
    fn stream_does_not_deadlock_on_stderr_pipe_fill() {
        let (tx, rx) = super::tab_channel();
        let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reconnect_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctx = eframe::egui::Context::default();

        // Emit >128 KiB to stderr (exceeds 64 KiB Linux pipe buffer) between two stdout lines.
        // On old YaLt this deadlocked permanently because stderr was never read until stdout EOF.
        let script = r#"
            printf 'line-before-stderr\n'
            i=0
            chunk='stderr-warning-0123456789abcdef0123456789abcdef0123456789abcdef0123\n'
            while [ "$i" -lt 2100 ]; do
                printf '%s' "$chunk" >&2
                i=$((i + 1))
            done
            printf 'line-after-stderr-burst\n'
            exec sleep 30
        "#;
        super::spawn_stream_with(
            "stderr-test".into(),
            move |_| Ok(sh_cmd(script)),
            || true,
            super::StreamTuning::for_stale_secs(300),
            tx,
            children.clone(),
            reconnect_req,
            stop_flag.clone(),
            ctx,
        );

        let (lines, _, statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(5), |l, _, _| {
                l.iter().any(|s| s == "line-after-stderr-burst")
            });
        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        for c in super::lock_unpoisoned(&children).drain(..) {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }
        assert_eq!(lines, vec!["line-before-stderr", "line-after-stderr-burst"]);
        assert!(statuses.iter().any(|s| s == "live"), "statuses={statuses:?}");
    }

    #[cfg(unix)]
    #[test]
    fn stream_survives_invalid_utf8_without_hanging() {
        let (tx, rx) = super::tab_channel();
        let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reconnect_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctx = eframe::egui::Context::default();

        // Emit valid UTF-8, raw 0xff byte, then more valid UTF-8 while keeping pipes open.
        // On old YaLt, BufReader::lines().map_while(Result::ok) killed the reader on 0xff and
        // spawn_stream blocked forever in err.read_to_string() while status stayed "live".
        let script = r#"
            printf 'line-1-ok\n'
            printf 'line-2-bad-\377-byte\n'
            printf 'line-3-after-bad-utf8\n'
            exec sleep 30
        "#;
        super::spawn_stream_with(
            "utf8-test".into(),
            move |_| Ok(sh_cmd(script)),
            || true,
            super::StreamTuning::for_stale_secs(300),
            tx,
            children.clone(),
            reconnect_req,
            stop_flag.clone(),
            ctx,
        );

        let (lines, _, statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(4), |l, _, _| {
                l.len() >= 3
            });
        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        for c in super::lock_unpoisoned(&children).drain(..) {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }
        assert_eq!(lines.len(), 3, "lines={lines:?}");
        assert_eq!(lines[0], "line-1-ok");
        assert!(lines[1].contains('\u{fffd}'), "line2={:?}", lines[1]);
        assert_eq!(lines[2], "line-3-after-bad-utf8");
        assert!(statuses.iter().any(|s| s == "live"), "statuses={statuses:?}");
    }

    #[cfg(unix)]
    #[test]
    fn stream_detects_silent_stall_shows_status_and_reconnects_deduped() {
        let (tx, rx) = super::tab_channel();
        let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reconnect_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctx = eframe::egui::Context::default();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cl = calls.clone();

        let tuning = super::StreamTuning {
            quiet_warn: std::time::Duration::from_millis(350),
            stale_timeout: Some(std::time::Duration::from_millis(1200)),
            stale_timeout_max: Some(std::time::Duration::from_secs(4)),
            backoff_min: std::time::Duration::from_millis(200),
            backoff_max: std::time::Duration::from_secs(2),
            healthy_reset: std::time::Duration::from_secs(5),
            backlog_settle: std::time::Duration::from_millis(200),
            empty_connect_confirm: std::time::Duration::from_millis(500),
            poll_tick: std::time::Duration::from_millis(100),
        };

        super::spawn_stream_with(
            "stall-test".into(),
            move |_first| {
                let n = calls_cl.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if n == 1 {
                    // Initial stream prints two lines then stalls silently (like SIGSTOP).
                    Ok(sh_cmd("printf 'initial-1\\ninitial-2\\n'; exec sleep 30"))
                } else {
                    // Reconnected stream replays overlap + missed line.
                    Ok(sh_cmd(
                        "printf 'initial-1\\ninitial-2\\nrecovered-3\\n'; exec sleep 30",
                    ))
                }
            },
            || true,
            tuning,
            tx,
            children.clone(),
            reconnect_req,
            stop_flag.clone(),
            ctx,
        );

        let (lines, _markers, statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(6), |l, _, _| {
                l.iter().any(|s| s == "recovered-3")
            });
        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        for c in super::lock_unpoisoned(&children).drain(..) {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "expected reconnect after stall"
        );
        // Overlap lines initial-1/initial-2 must NOT be duplicated.
        assert_eq!(lines, vec!["initial-1", "initial-2", "recovered-3"]);
        assert!(
            statuses.iter().any(|s| s.contains("no data for ")),
            "expected staleness status, got {statuses:?}"
        );
        assert!(
            statuses.iter().any(|s| s.contains("reconnecting")),
            "expected reconnecting status, got {statuses:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stream_worker_panic_is_visible_and_restarted() {
        let (tx, rx) = super::tab_channel();
        let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reconnect_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctx = eframe::egui::Context::default();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cl = calls.clone();

        let tuning = super::StreamTuning {
            quiet_warn: std::time::Duration::from_secs(30),
            stale_timeout: None,
            stale_timeout_max: None,
            backoff_min: std::time::Duration::from_millis(150),
            backoff_max: std::time::Duration::from_secs(2),
            healthy_reset: std::time::Duration::from_secs(5),
            backlog_settle: std::time::Duration::from_millis(200),
            empty_connect_confirm: std::time::Duration::from_millis(500),
            poll_tick: std::time::Duration::from_millis(100),
        };

        super::spawn_stream_with(
            "panic-test".into(),
            move |_| {
                let n = calls_cl.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if n == 1 {
                    panic!("simulated worker panic");
                }
                Ok(sh_cmd("printf 'recovered-after-panic\\n'; exec sleep 30"))
            },
            || true,
            tuning,
            tx,
            children.clone(),
            reconnect_req,
            stop_flag.clone(),
            ctx,
        );

        let (lines, _, statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(4), |l, _, _| {
                l.iter().any(|s| s == "recovered-after-panic")
            });
        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        for c in super::lock_unpoisoned(&children).drain(..) {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }
        assert_eq!(lines, vec!["recovered-after-panic"]);
        assert!(
            statuses
                .iter()
                .any(|s| s.contains("simulated worker panic")),
            "expected visible panic status, got {statuses:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn every_command_timeout_kills_hung_child_and_recovers() {
        let (tx, rx) = super::tab_channel();
        let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctx = eframe::egui::Context::default();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cl = calls.clone();

        super::spawn_every_with(
            "every-timeout-test".into(),
            move || {
                let n = calls_cl.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if n == 1 {
                    Ok(sh_cmd("exec sleep 30"))
                } else {
                    Ok(sh_cmd("printf 'healthy-output\\n'"))
                }
            },
            || true,
            std::time::Duration::from_millis(200),
            std::time::Duration::from_millis(600),
            tx,
            children.clone(),
            stop_flag.clone(),
            ctx,
        );

        let (lines, _, statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(5), |l, _, _| {
                l.iter().any(|s| s == "healthy-output")
            });
        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        for c in super::lock_unpoisoned(&children).drain(..) {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }
        assert_eq!(lines, vec!["healthy-output"]);
        assert!(
            statuses.iter().any(|s| s.starts_with("timed out after")),
            "expected timeout status, got {statuses:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stream_exponential_backoff_and_manual_reconnect() {
        let (tx, rx) = super::tab_channel();
        let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reconnect_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctx = eframe::egui::Context::default();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cl = calls.clone();

        let tuning = super::StreamTuning {
            quiet_warn: std::time::Duration::from_secs(30),
            stale_timeout: None,
            stale_timeout_max: None,
            backoff_min: std::time::Duration::from_secs(1),
            backoff_max: std::time::Duration::from_secs(4),
            healthy_reset: std::time::Duration::from_secs(30),
            backlog_settle: std::time::Duration::from_millis(200),
            empty_connect_confirm: std::time::Duration::from_secs(11),
            poll_tick: std::time::Duration::from_millis(100),
        };

        super::spawn_stream_with(
            "backoff-test".into(),
            move |_| {
                let n = calls_cl.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if n <= 2 {
                    Ok(sh_cmd("printf 'ssh: refused\\n' >&2; exit 255"))
                } else {
                    Ok(sh_cmd("printf 'back-online\\n'; exec sleep 30"))
                }
            },
            || true,
            tuning,
            tx,
            children.clone(),
            reconnect_req.clone(),
            stop_flag.clone(),
            ctx,
        );

        // Wait until we see both 1 s and 2 s backoff statuses, then trigger manual reconnect
        // to cut the 2 s sleep short immediately.
        let (_, _, mut statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(4), |_, _, st| {
                st.iter().any(|s| s.contains("reconnecting in 2 s"))
            });
        reconnect_req.store(true, std::sync::atomic::Ordering::Release);
        let (lines, _, more_statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(3), |l, _, _| {
                l.iter().any(|s| s == "back-online")
            });
        statuses.extend(more_statuses);

        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        for c in super::lock_unpoisoned(&children).drain(..) {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }
        assert!(
            statuses.iter().any(|s| s.contains("reconnecting in 1 s")),
            "expected initial 1 s backoff, got {statuses:?}"
        );
        assert!(
            statuses.iter().any(|s| s.contains("reconnecting in 2 s")),
            "expected doubled 2 s backoff, got {statuses:?}"
        );
        assert!(
            statuses.iter().any(|s| s.contains("ssh: refused")),
            "expected stderr reason in status, got {statuses:?}"
        );
        assert_eq!(lines, vec!["back-online"]);
    }

    #[cfg(unix)]
    #[test]
    fn stream_quiet_reconnect_backs_off_without_duplicates_or_markers() {
        let (tx, rx) = super::tab_channel();
        let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reconnect_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctx = eframe::egui::Context::default();
        let spawn_times = std::sync::Arc::new(std::sync::Mutex::new(Vec::<std::time::Instant>::new()));
        let spawn_times_cl = spawn_times.clone();

        // Simulate a quiet source that replays the exact same 2-line backlog on every reconnect.
        // Base stale = 350 ms, cap = 1400 ms -> spawn gaps should grow (~400ms, ~400ms, ~750ms, ~1450ms)
        // instead of repeating every 400 ms.
        let tuning = super::StreamTuning {
            quiet_warn: std::time::Duration::from_millis(150),
            stale_timeout: Some(std::time::Duration::from_millis(350)),
            stale_timeout_max: Some(std::time::Duration::from_millis(1400)),
            backoff_min: std::time::Duration::from_millis(50),
            backoff_max: std::time::Duration::from_millis(200),
            healthy_reset: std::time::Duration::from_secs(5),
            backlog_settle: std::time::Duration::from_millis(80),
            empty_connect_confirm: std::time::Duration::from_millis(200),
            poll_tick: std::time::Duration::from_millis(50),
        };

        super::spawn_stream_with(
            "quiet-backoff-test".into(),
            move |_first| {
                super::lock_unpoisoned(&spawn_times_cl).push(std::time::Instant::now());
                Ok(sh_cmd("printf 'quiet-1\\nquiet-2\\n'; exec sleep 30"))
            },
            || true,
            tuning,
            tx,
            children.clone(),
            reconnect_req,
            stop_flag.clone(),
            ctx,
        );

        let (lines, markers, _statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(5), |_, _, _| {
                super::lock_unpoisoned(&spawn_times).len() >= 5
            });
        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        for c in super::lock_unpoisoned(&children).drain(..) {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }

        let times = super::lock_unpoisoned(&spawn_times).clone();
        assert!(times.len() >= 5, "expected at least 5 spawns, got {}", times.len());
        let gap_1_2 = times[1].duration_since(times[0]); // initial session -> reconnect #1 (base ~350ms)
        let gap_2_3 = times[2].duration_since(times[1]); // reconnect #1 (0 new lines) -> #2 (base ~350ms)
        let gap_3_4 = times[3].duration_since(times[2]); // reconnect #2 (0 new lines) -> #3 (doubled ~700ms)
        let gap_4_5 = times[4].duration_since(times[3]); // reconnect #3 (0 new lines) -> #4 (cap ~1400ms)
        assert!(
            gap_3_4 > gap_2_3 + std::time::Duration::from_millis(200),
            "expected quiet backoff doubling: gap_1_2={gap_1_2:?} gap_2_3={gap_2_3:?} gap_3_4={gap_3_4:?} gap_4_5={gap_4_5:?}"
        );
        assert!(
            gap_4_5 > gap_3_4 + std::time::Duration::from_millis(400),
            "expected further quiet backoff up to cap: gap_3_4={gap_3_4:?} gap_4_5={gap_4_5:?}"
        );
        assert_eq!(lines, vec!["quiet-1", "quiet-2"]);
        assert!(markers.is_empty(), "expected zero markers on quiet refresh, got {markers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn stream_quiet_backoff_recovers_hung_command_within_cap_and_resets_on_new_line() {
        let (tx, rx) = super::tab_channel();
        let children = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reconnect_req = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ctx = eframe::egui::Context::default();
        let spawn_times = std::sync::Arc::new(std::sync::Mutex::new(Vec::<std::time::Instant>::new()));
        let spawn_times_cl = spawn_times.clone();

        let tuning = super::StreamTuning {
            quiet_warn: std::time::Duration::from_millis(150),
            stale_timeout: Some(std::time::Duration::from_millis(350)),
            stale_timeout_max: Some(std::time::Duration::from_millis(1000)),
            backoff_min: std::time::Duration::from_millis(50),
            backoff_max: std::time::Duration::from_millis(200),
            healthy_reset: std::time::Duration::from_secs(5),
            backlog_settle: std::time::Duration::from_millis(80),
            empty_connect_confirm: std::time::Duration::from_millis(200),
            poll_tick: std::time::Duration::from_millis(50),
        };

        super::spawn_stream_with(
            "quiet-reset-test".into(),
            move |_first| {
                let n = {
                    let mut st = super::lock_unpoisoned(&spawn_times_cl);
                    st.push(std::time::Instant::now());
                    st.len()
                };
                match n {
                    // 1..=3: quiet backlog only (attempt 2 doubles to 700ms; attempt 3 hits 1000ms cap)
                    1..=3 => Ok(sh_cmd("printf 'b1\\nb2\\n'; exec sleep 30")),
                    // 4: recovers a genuinely new line after bounded cap, then hangs silently ->
                    //    must reset threshold back to 350 ms!
                    4 => Ok(sh_cmd(
                        "printf 'b1\\nb2\\nlive-after-quiet\\n'; exec sleep 30",
                    )),
                    // 5+: recovers the fast post-reset line
                    _ => Ok(sh_cmd(
                        "printf 'b1\\nb2\\nlive-after-quiet\\nrecovered-fast\\n'; exec sleep 30",
                    )),
                }
            },
            || true,
            tuning,
            tx,
            children.clone(),
            reconnect_req,
            stop_flag.clone(),
            ctx,
        );

        let (lines, _markers, _statuses) =
            collect_tab_msgs(&rx, std::time::Duration::from_secs(7), |l, _, _| {
                l.iter().any(|s| s == "recovered-fast")
            });
        stop_flag.store(true, std::sync::atomic::Ordering::Release);
        for c in super::lock_unpoisoned(&children).drain(..) {
            let mut c = c;
            let _ = c.kill();
            let _ = c.wait();
        }

        let times = super::lock_unpoisoned(&spawn_times).clone();
        assert!(times.len() >= 5, "expected 5 spawns, got {}", times.len());
        let backed_off_gap = times[3].duration_since(times[2]); // ~700 ms (backed off)
        let post_reset_gap = times[4].duration_since(times[3]); // ~350 ms (reset after live-after-quiet)
        assert!(
            backed_off_gap >= std::time::Duration::from_millis(650),
            "expected backed-off gap >= 650 ms before recovery, got {backed_off_gap:?}"
        );
        assert!(
            post_reset_gap < std::time::Duration::from_millis(750),
            "expected fast post-reset recovery (<750 ms, base 350 ms), got {post_reset_gap:?}"
        );
        assert_eq!(lines, vec!["b1", "b2", "live-after-quiet", "recovered-fast"]);
    }

    fn dummy_stream_tab() -> Tab {
        let (_tx, rx) = super::tab_channel();
        Tab {
            title: "System".into(),
            lines: VecDeque::new(),
            next_seq: 0,
            pending_clear: None,
            picked: BTreeSet::new(),
            anchor: None,
            unread: 0,
            alert: false,
            current_sig: String::new(),
            seen_problems: String::new(),
            status: "live".into(),
            rx,
            reconnect_req: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            filter: String::new(),
            filter_focused: false,
            follow: true,
            kind: Kind::Stream,
            pinned: true,
            offset: 0.0,
            view_h: 0.0,
            jump: None,
        }
    }

    fn run_toolbar_frame(
        ctx: &egui::Context,
        raw: egui::RawInput,
        tab: &mut Tab,
        now: std::time::Instant,
    ) -> super::ToolbarActions {
        let mut out = None;
        let mut full_output = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let f = tab.filter.to_lowercase();
                let idx: Vec<usize> = if f.is_empty() {
                    (0..tab.lines.len()).collect()
                } else {
                    (0..tab.lines.len())
                        .filter(|&i| super::strip_ansi(&tab.lines[i].1).to_lowercase().contains(&f))
                        .collect()
                };
                out = Some(super::show_tab_toolbar(ui, tab, &idx, false, now));
            });
        });
        full_output.textures_delta.clear();
        out.expect("toolbar frame ran")
    }

    fn viewport_input(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1250.0, 780.0),
            )),
            events,
            ..Default::default()
        }
    }

    fn click_point(
        ctx: &egui::Context,
        pos: egui::Pos2,
        tab: &mut Tab,
        now: std::time::Instant,
    ) -> super::ToolbarActions {
        let _ = run_toolbar_frame(
            ctx,
            viewport_input(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ]),
            tab,
            now,
        );
        run_toolbar_frame(
            ctx,
            viewport_input(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ]),
            tab,
            now,
        )
    }

    #[test]
    fn filter_clear_x_button_only_visible_when_nonempty_and_clears_only_filter() {
        let ctx = egui::Context::default();
        let now = std::time::Instant::now();
        let mut tab = dummy_stream_tab();
        tab.push_line("alpha".into(), false);
        tab.push_line("beta".into(), false);
        tab.push_line("gamma".into(), false);
        tab.picked.insert(1);

        // Empty filter: inline × is hidden.
        let r0 = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, now);
        assert!(
            r0.filter_clear_btn_rect.is_none(),
            "× button must not appear when filter is empty"
        );

        // Non-empty filter: inline × appears inside the right edge of the filter field.
        tab.filter = "beta".into();
        let r1 = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, now);
        let btn_rect = r1
            .filter_clear_btn_rect
            .expect("× button must appear when filter is non-empty");
        assert!(
            btn_rect.left() > r1.filter_field_rect.center().x
                && btn_rect.right() <= r1.filter_field_rect.right() + 1.0,
            "× button ({btn_rect:?}) should sit at right edge of filter field ({:?})",
            r1.filter_field_rect
        );

        // Clicking × clears ONLY the filter; buffer, view state, and selection stay intact.
        let r2 = click_point(&ctx, btn_rect.center(), &mut tab, now);
        assert!(r2.filter_cleared);
        assert!(!r2.clear_view);
        assert!(tab.filter.is_empty());
        assert_eq!(
            tab.lines,
            VecDeque::from([
                (0, "alpha".to_string()),
                (1, "beta".to_string()),
                (2, "gamma".to_string()),
            ])
        );
        assert_eq!(tab.picked, BTreeSet::from([1]));
        assert!(tab.pending_clear.is_none());

        // Next frame: × is hidden again.
        let r3 = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, now);
        assert!(r3.filter_clear_btn_rect.is_none());
    }

    #[test]
    fn filter_escape_clears_only_filter_when_focused_and_leaves_buffer_and_selection() {
        let ctx = egui::Context::default();
        let now = std::time::Instant::now();
        let mut tab = dummy_stream_tab();
        tab.push_line("l0".into(), false);
        tab.push_line("l1".into(), false);
        tab.push_line("l2".into(), false);
        tab.picked.insert(1);
        tab.filter = "error".into();

        // When NOT focused, Esc must NOT clear the filter.
        let r0 = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, now);
        let esc_event = egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let r_unfocused = run_toolbar_frame(
            &ctx,
            viewport_input(vec![esc_event.clone()]),
            &mut tab,
            now,
        );
        assert!(!r_unfocused.filter_esc_consumed);
        assert_eq!(tab.filter, "error");

        // Focus the filter input, then press Esc.
        ctx.memory_mut(|m| m.request_focus(r0.filter_input_id));
        let _ = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, now);
        assert!(ctx.memory(|m| m.has_focus(r0.filter_input_id)));

        let r_focused = run_toolbar_frame(&ctx, viewport_input(vec![esc_event.clone()]), &mut tab, now);
        assert!(r_focused.filter_esc_consumed);
        assert!(r_focused.filter_cleared);
        assert!(!r_focused.clear_view);
        assert!(tab.filter.is_empty());
        assert!(!ctx.memory(|m| m.has_focus(r0.filter_input_id)));
        assert_eq!(tab.lines.len(), 3);
        assert_eq!(tab.picked, BTreeSet::from([1]));
        assert!(tab.pending_clear.is_none());

        // Regression check: on the very next frame after losing focus, Esc must NOT be consumed
        // by the filter (so a second Esc can deselect lines, and any new filter set programmatically
        // while unfocused is untouched).
        tab.filter = "keep".into();
        let r_after = run_toolbar_frame(&ctx, viewport_input(vec![esc_event]), &mut tab, now);
        assert!(!r_after.filter_esc_consumed);
        assert_eq!(tab.filter, "keep");
    }

    #[test]
    fn clear_view_button_is_separated_from_filter_and_round_trips_undo_via_ui() {
        let ctx = egui::Context::default();
        let t0 = std::time::Instant::now();
        let mut tab = dummy_stream_tab();
        tab.push_line("first".into(), false);
        tab.push_line("second".into(), false);

        let r0 = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, t0);
        let clear_rect = r0
            .clear_view_btn_rect
            .expect("Clear view button should exist on Stream tab");
        assert!(
            clear_rect.left() - r0.filter_field_rect.right() > 200.0,
            "Clear view ({clear_rect:?}) must be well separated from filter ({:?})",
            r0.filter_field_rect
        );
        assert!(r0.undo_btn_rect.is_none());

        // Click "Clear view" and apply post-frame clear.
        let r1 = click_point(&ctx, clear_rect.center(), &mut tab, t0);
        assert!(r1.clear_view);
        assert!(tab.clear_view(t0));
        assert!(tab.lines.is_empty());

        // New line arrives during the 10 s undo window.
        tab.push_line("arrived-during-window".into(), false);

        // Next frame shows the Undo banner.
        let t1 = t0 + std::time::Duration::from_secs(2);
        let r2 = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, t1);
        let undo_rect = r2
            .undo_btn_rect
            .expect("Undo button must be shown during the 10 s window");

        // Click Undo and apply post-frame restore.
        let r3 = click_point(&ctx, undo_rect.center(), &mut tab, t1);
        assert!(r3.undo_clear);
        assert!(tab.undo_clear(t1));
        assert_eq!(
            tab.lines,
            VecDeque::from([
                (0, "first".to_string()),
                (1, "second".to_string()),
                (2, "arrived-during-window".to_string()),
            ])
        );
        assert!(tab.pending_clear.is_none());
    }

    #[test]
    fn clear_view_and_undo_restores_exact_lines_and_interleaves_arrivals_in_order() {
        let t0 = std::time::Instant::now();
        let mut tab = dummy_stream_tab();
        for i in 0..10 {
            tab.push_line(format!("line-{i}"), false);
        }
        tab.pinned = false;
        tab.offset = 120.0;

        assert!(tab.clear_view(t0));
        assert!(tab.lines.is_empty());
        assert_eq!(tab.total_buffered_lines(), 10);

        // Lines arriving during the undo window get seq 10, 11, 12.
        for i in 10..13 {
            tab.push_line(format!("line-{i}"), false);
        }
        tab.picked.insert(11);

        assert!(tab.undo_clear(t0 + std::time::Duration::from_secs(5)));
        let expected: VecDeque<(u64, String)> = (0..13).map(|i| (i, format!("line-{i}"))).collect();
        assert_eq!(tab.lines, expected);
        assert_eq!(tab.picked, BTreeSet::from([11]));
        assert!(!tab.pinned);
        assert_eq!(tab.jump, Some(120.0));
        assert!(tab.pending_clear.is_none());

        // Also verify true interleaving when sequence numbers overlap across buffers.
        let merged = super::merge_lines_by_seq(
            VecDeque::from([(1, "a".into()), (4, "d".into()), (7, "g".into())]),
            VecDeque::from([(2, "b".into()), (5, "e".into()), (6, "f".into())]),
            10,
        );
        assert_eq!(
            merged,
            VecDeque::from([
                (1, "a".into()),
                (2, "b".into()),
                (4, "d".into()),
                (5, "e".into()),
                (6, "f".into()),
                (7, "g".into()),
            ])
        );
    }

    #[test]
    fn clear_view_undo_expires_after_window_and_drops_held_lines() {
        let t0 = std::time::Instant::now();
        let mut tab = dummy_stream_tab();
        tab.push_line("old-1".into(), false);
        tab.push_line("old-2".into(), false);

        assert!(tab.clear_view(t0));
        tab.push_line("new-1".into(), false);

        // Still valid before 10 s.
        let t_before = t0 + std::time::Duration::from_secs(9);
        tab.expire_pending_clear(t_before);
        assert!(tab.pending_clear.is_some());
        assert_eq!(
            super::undo_remaining_secs(tab.pending_clear.as_ref().unwrap(), t_before),
            1
        );

        // At 10 s, pending undo expires and is dropped.
        let t_expired = t0 + super::CLEAR_UNDO_WINDOW;
        tab.expire_pending_clear(t_expired);
        assert!(tab.pending_clear.is_none());
        assert!(!tab.undo_clear(t_expired));
        assert_eq!(tab.lines, VecDeque::from([(2, "new-1".to_string())]));
        assert_eq!(tab.total_buffered_lines(), 1);
    }

    #[test]
    fn clear_view_second_clear_replaces_first_undo_and_empty_clear_is_noop() {
        let t0 = std::time::Instant::now();
        let mut tab = dummy_stream_tab();
        tab.push_line("a1".into(), false);
        tab.push_line("a2".into(), false);

        assert!(tab.clear_view(t0));
        // Clicking clear on an empty view must NOT clobber the pending undo.
        assert!(!tab.clear_view(t0 + std::time::Duration::from_secs(1)));
        assert_eq!(tab.total_buffered_lines(), 2);

        // New line arrives, then a second clear replaces the first undo.
        tab.push_line("b1".into(), false);
        assert!(tab.clear_view(t0 + std::time::Duration::from_secs(2)));
        assert_eq!(tab.total_buffered_lines(), 1);

        assert!(tab.undo_clear(t0 + std::time::Duration::from_secs(3)));
        assert_eq!(tab.lines, VecDeque::from([(2, "b1".to_string())]));
    }

    #[test]
    fn clear_view_buffer_cap_holds_with_undo_pending() {
        let t0 = std::time::Instant::now();
        let mut tab = dummy_stream_tab();
        for i in 0..super::MAX_LINES {
            tab.push_line(format!("l{i}"), false);
        }
        assert_eq!(tab.lines.len(), super::MAX_LINES);

        assert!(tab.clear_view(t0));
        assert_eq!(tab.lines.len(), 0);
        assert_eq!(tab.total_buffered_lines(), super::MAX_LINES);

        // Push 300 new lines while undo is pending: total held must never exceed MAX_LINES.
        for i in 0..300 {
            tab.push_line(format!("new-{i}"), false);
            assert!(
                tab.total_buffered_lines() <= super::MAX_LINES,
                "buffered lines ({}) exceeded MAX_LINES ({}) after arrival {i}",
                tab.total_buffered_lines(),
                super::MAX_LINES
            );
        }
        assert_eq!(tab.lines.len(), 300);
        let pending = tab.pending_clear.as_ref().expect("undo still active");
        assert_eq!(pending.lines.len(), super::MAX_LINES - 300);
        assert_eq!(
            super::format_undo_status(pending),
            "Cleared 5,000 lines (4,700 restorable)"
        );

        // Undo restores the exact MAX_LINES newest lines in ascending sequence order.
        assert!(tab.undo_clear(t0 + std::time::Duration::from_secs(3)));
        assert_eq!(tab.lines.len(), super::MAX_LINES);
        assert_eq!(tab.lines.front().unwrap().0, 300);
        assert_eq!(tab.lines.back().unwrap().0, (super::MAX_LINES + 300 - 1) as u64);
        assert!(tab.lines.iter().zip(tab.lines.iter().skip(1)).all(|(a, b)| a.0 < b.0));

        // Second scenario: a full MAX_LINES+50 burst during the undo window drains and drops undo.
        assert!(tab.clear_view(t0 + std::time::Duration::from_secs(4)));
        for i in 0..(super::MAX_LINES + 50) {
            tab.push_line(format!("burst-{i}"), false);
            assert!(tab.total_buffered_lines() <= super::MAX_LINES);
        }
        assert!(tab.pending_clear.is_none());
        assert_eq!(tab.lines.len(), super::MAX_LINES);
        assert_eq!(tab.lines.back().unwrap().1, format!("burst-{}", super::MAX_LINES + 49));
    }

    #[test]
    fn format_count_and_undo_status_formatting() {
        assert_eq!(super::format_count(0), "0");
        assert_eq!(super::format_count(1), "1");
        assert_eq!(super::format_count(999), "999");
        assert_eq!(super::format_count(1000), "1,000");
        assert_eq!(super::format_count(1240), "1,240");
        assert_eq!(super::format_count(5000), "5,000");
        assert_eq!(super::format_count(1_234_567), "1,234,567");

        let now = std::time::Instant::now();
        let single = super::PendingClear {
            lines: VecDeque::from([(0, "only".into())]),
            original_count: 1,
            expires_at: now + super::CLEAR_UNDO_WINDOW,
            was_pinned: true,
            saved_offset: 0.0,
        };
        assert_eq!(super::format_undo_status(&single), "Cleared 1 line");

        let many = super::PendingClear {
            lines: (0..1240).map(|i| (i as u64, String::new())).collect(),
            original_count: 1240,
            expires_at: now + super::CLEAR_UNDO_WINDOW,
            was_pinned: true,
            saved_offset: 0.0,
        };
        assert_eq!(super::format_undo_status(&many), "Cleared 1,240 lines");
    }

    #[test]
    fn clear_view_stays_on_screen_and_away_from_filter_in_narrow_or_busy_toolbars() {
        let long = "ssh: connect to host 198.51.100.10 port 22: Connection timed out; retrying in 30 s";
        for width in [1250.0, 900.0, 700.0, 500.0] {
            for (status, picked) in [("live", false), ("live", true), (long, false), (long, true)] {
                let ctx = egui::Context::default();
                let now = std::time::Instant::now();
                let mut tab = dummy_stream_tab();
                for i in 0..1240 {
                    tab.push_line(format!("l{i}"), false);
                }
                tab.status = status.into();
                tab.filter = "abc".into();
                if picked {
                    tab.picked.insert(3);
                }
                let mut input = viewport_input(vec![]);
                input.screen_rect = Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 780.0),
                ));
                let _ = run_toolbar_frame(&ctx, input.clone(), &mut tab, now);
                let r = run_toolbar_frame(&ctx, input, &mut tab, now);
                let clear = r.clear_view_btn_rect.expect("Clear view on stream tab");
                let case = format!("width={width} status={status:?} picked={picked}");
                assert!(clear.right() <= width, "{case}: off-screen at {clear:?}");
                assert!(
                    clear.left() - r.filter_field_rect.right() > 60.0,
                    "{case}: too close to filter ({clear:?} vs {:?})",
                    r.filter_field_rect
                );
            }
        }
    }

    #[test]
    fn clear_view_is_not_next_to_filter_in_keyboard_focus_order() {
        let ctx = egui::Context::default();
        let now = std::time::Instant::now();
        let mut tab = dummy_stream_tab();
        tab.push_line("line".into(), false);
        let r = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, now);
        ctx.memory_mut(|m| m.request_focus(r.filter_input_id));
        let _ = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, now);
        let key = |key| {
            vec![egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }]
        };
        // One Tab out of the filter, then Space: must not reach "Clear view".
        let _ = run_toolbar_frame(&ctx, viewport_input(key(egui::Key::Tab)), &mut tab, now);
        let _ = run_toolbar_frame(&ctx, viewport_input(vec![]), &mut tab, now);
        let focused = ctx.memory(|m| m.focused());
        assert!(focused.is_some() && focused != Some(r.filter_input_id));
        let r = run_toolbar_frame(&ctx, viewport_input(key(egui::Key::Space)), &mut tab, now);
        assert!(!r.clear_view);
    }
}
