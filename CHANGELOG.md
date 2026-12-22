# Changelog

All notable changes to YaLt are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Connection-lifecycle debug logging via `--debug`, `--debug-log FILE`, or `YALT_DEBUG_LOG`
  (`src/debug_log.rs`, 2026-12-20): writes UTC ISO-8601 timestamped state transitions (without
  log payloads or secrets) to `$XDG_STATE_HOME/yalt/debug.log` (mode `0600`, rotated at 5 MiB).
- Configurable stream staleness timeout (`stale_secs`, default `300`) and quiet-only staleness
  backoff cap (`stale_max_secs`, default `3600`, overridable per `[[tabs]]`, 2026-12-21): quiet
  tabs with zero genuinely new lines beyond the deduplicated reconnect backlog double their
  threshold (`300 s → 600 s → 1200 s → 2400 s → 3600 s`) and reset immediately on any new line,
  cutting quiet-tab SSH reconnects by >91% while keeping hung-command recovery bounded.
- Per-source silence display (`live · no data for N s`), degraded-tab `[!]` indicator and status
  tooltips, and a manual **reconnect** button on stream tabs.
- Configurable command timeout (`timeout_secs`) for `mode = "every"` tabs (default
  `interval_secs` clamped to `30..=300`).
- "If YaLt freezes" diagnostic checklist in `README.md`.

### Changed
- **Toolbar clear-filter vs. Clear view UX (`2026-12-22`, D-003):**
  - Added an inline **`×`** button inside the right edge of the filter field (shown only when
    non-empty) and **`Esc`**-to-clear when the filter field has focus; both clear only the filter
    text without touching the log view, buffer, or selection.
  - Renamed stream **`clear`** to **`Clear view`** and moved it to the far right end of the
    toolbar (disabled when empty, intentionally no keyboard shortcut), adding explicit hover
    tooltips across toolbar and status controls.
  - Replaced immediate irreversible clearing with a **10-second Undo** banner
    (`Cleared 1,240 lines — Undo`) that restores cleared lines in chronological order alongside
    any lines arriving during the window, bounded within the existing per-tab `MAX_LINES` (5,000)
    buffer cap (a second clear replaces the first undo).
  - The toolbar wraps when space is short, so **`Clear view`** stays visible in narrow windows and
    next to long status messages (D-004).
- Bumped `eframe`/`egui` from `0.31` to `0.38` (and Windows `wgpu` from `24` to `30`), which switches font rendering to the fontations stack and removes the unmaintained `ttf-parser` (RUSTSEC-2026-0192) and yanked `owned_ttf_parser` dependencies.
- Raised minimum supported Rust (`rust-version`) from `1.88` to `1.95`, required by eframe/egui 0.38.
- Replaced fixed 10 s reconnect retries with exponential backoff (`2 s → 4 s → 8 s → 16 s → 30 s`,
  reset after a healthy session) and non-blocking bounded per-tab queues (`MAX_DRAIN_PER_FRAME = 500`).

### Fixed
- **Silent-stream stalls and pipe deadlocks (2026-12-20):**
  - Drained `ssh` `stderr` concurrently into a bounded ring buffer so >64 KiB of stderr output
    can no longer fill the OS pipe buffer and deadlock `stdout` while status stays `"live"`.
  - Replaced `BufRead::lines().map_while(Result::ok)` with a bounded lossy UTF-8 line reader
    (`64 KiB` cap) in stream workers, `every` workers, and `--check`, preventing a single invalid
    UTF-8 byte from silently killing the stdout reader thread and blocking `spawn_stream` forever
    on `err.read_to_string()` (or hanging `--check` in `child.wait()`).
  - Added staleness detection (`stale_secs`), child kill/reap on stall/EOF/shutdown, detached
    reader handles on forced kill (so orphaned grandchildren cannot block recovery), and
    panic-catching supervisor loops for all worker threads with visible UI error status.
  - Added bounded timeouts and child tracking to `mode = "every"` and `rsync` heartbeat checks
    (plus `ServerAliveInterval=15` / `ServerAliveCountMax=3` on heartbeat `ssh`).
  - Moved startup and button-triggered WireGuard `systemctl start` calls off the UI thread and
    removed panicking `.lock().unwrap()` calls across worker and UI threads.
- `yalt --version` and `yalt --help` now embed the compile-time `git describe` identity via
  `build.rs` (2026-12-12): clean release builds on exact tag `v<version>` print `yalt <version>`,
  while commits after a tag, dirty working trees, tag/version mismatches, or builds without git
  metadata print `yalt <version> (git <describe>)` or `yalt <version> (git unknown)`. The release
  workflow verifies that the release tag matches `Cargo.toml` and that the built binaries print
  exactly `yalt <version>`.

## [0.2.0] - 2026-12-10

### Changed
- **Project split and rename:** split `clusterwatch` out of vanityhost as a standalone
  project, **YaLt** ("Yet another Log tool"); crate, binary, repository, and app ID are now
  `yalt` (`tymrek/yalt`).
- **Generic defaults and configurable `[[tabs]]`:** removed all vanityhost-specific defaults
  (the old viewer, WireGuard and heartbeat defaults, and hard-coded viewer commands). Default
  tabs now use generic `journalctl` and `uptime` commands over placeholder `user@198.51.100.10`,
  and tabs are configured via `[[tabs]]` in `yalt.toml`. Moved the vanityhost viewer setup to
  `docs/profiles/vanityhost.toml`.
- **Config and state paths with migration fallback:** default config moved to
  `~/.config/yalt/yalt.toml` (`%APPDATA%\yalt\yalt.toml` on Windows) and state moved to
  `~/.local/state/yalt/digest-seen` (`%LOCALAPPDATA%\yalt\digest-seen` on Windows). If the new
  file is missing, YaLt reads the legacy `clusterwatch` config/state path once and logs a
  migration notice.
- Added `yalt.desktop`, standalone `README.md`, `SECURITY.md`, `LICENSE-APACHE`,
  `LICENSE-MIT`, and GitHub Actions CI/release workflows.

## [0.1.11] - 2026-12-10

### Added
- Optional non-scrolling **Digest** tab (`digest_file`), polled every 60 s with partial-file
  guard, turning red on DEFCON 3 or worse and persisting the seen SHA-256 hash (`sha2` crate)
  across restarts.
- Automatic reconnect backlog deduplication (`-n 20`) with a dim `--- reconnected ---` marker.
- Windows x86_64 MSVC target (`wgpu` on Direct3D 12 / WARP, static CRT, built-in OpenSSH
  lookup, `sc.exe` WireGuard status check).

### Changed
- Set `rust-version = "1.88"` (matching dependency MSRV) and re-resolved `Cargo.lock`
  (`serde 1.0.230`, `pin-project-lite 0.2.19`, `toml_edit`).
- Added dual license metadata (`MIT OR Apache-2.0`) and restricted the SR-36 `rsync -e`
  key-path validation to non-Windows builds when `heartbeat_remote` is configured.

## [0.1.10] - 2026-12-04

### Security
- Enforced `StrictHostKeyChecking=yes` directly on the `ssh` command line (SR-24) and
  validated `heartbeat_key` paths against unsafe characters for `rsync -e` (SR-36).

## [0.1.9] - 2026-12-02

### Changed
- Improved `--check` classification (`OK`, `QUIET`, `FAIL`), checking `ssh` `LogLevel=VERBOSE`
  authentication before marking silent streams as `QUIET` and waiting on child exit status.

## [0.1.8] - 2026-12-02

### Added
- Configuration file loading (`--config FILE` or default config path) removing all compiled-in
  host values.
- Headless `--check [SECONDS]` connection test mode.

## [0.1.7] - 2026-12-02

### Fixed
- Sticky follow mode, `Home`/`End`/`PgUp`/`PgDn` keyboard navigation, scrollbar drag handling,
  and a crash when clearing a tab with an active selection.

## [0.1.6] - 2026-12-01

### Added
- Clickable URL detection and right-click open/copy actions on log lines.

## [0.1.5] - 2026-11-30

### Added
- Multi-line selection (click, Ctrl+click, Shift+click, drag) with sequence-stable selection
  across ring-buffer eviction.

## [0.1.4] - 2026-11-30

### Changed
- Wide-line horizontal scrolling support for untruncated log streams.

## [0.1.3] - 2026-11-30

### Added
- Periodic DNS check tab support (`Kind::Every`).

## [0.1.2] - 2026-11-30

### Fixed
- Refined clipboard copy and X11 PRIMARY selection mirroring.

## [0.1.1] - 2026-11-30

### Added
- Copy actions for selected lines, IP addresses, and URLs.

## [0.1.0] - 2026-11-29

### Added
- Initial `eframe`/`egui` tabbed SSH log viewer with ANSI colour rendering, activity/alert
  tab highlights, WireGuard check, and status-bar heartbeat support.
