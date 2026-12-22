# yalt: STATUS

Read this first. Newest entry at the top.

## 2026-12-22T14:39-05:00: "Clear view" stays on screen in busy or narrow toolbars

- **State:** Claude Code checked `3f0fb0e` against the task and found one defect: a long status
  message (such as an SSH error), a selection or a window narrower than about 880 px pushed
  **`Clear view`** off the right edge. Its corner is now reserved and the other controls wrap
  (D-004). Everything else in the entry below stands.
- **Verification:** two new headless UI tests (on-screen at 500 to 1250 px with short and long
  statuses; not next to the filter in Tab order). The layout test fails on `3f0fb0e`. Toolbar
  screenshots taken on Linux/X11 with sample data.
- **Not verified:** hands-on use by the owner; Windows.
- **Work in progress:** branch `fix/clear-ux` in `~/yalt-clear`. **Not merged, not pushed.**
- **Next steps:** owner tries it; neon reviews; owner decides on the merge and on the uncommitted
  edit in `~/Rust/yalt` (superseded by this branch).

## 2026-12-22T07:41-05:00: separate "Clear view" with bounded 10 s Undo and inline filter clear

- **State:** Fixed the toolbar misclick defect where **`clear`** sat adjacent to the filter box
  and wiped the log view (D-003 in `docs/decisions.md`):
  - Added an inline **`×`** clear-filter button inside the right edge of the filter field (visible
    only when non-empty) plus **`Esc`**-to-clear when the filter field has focus; both clear only
    the filter text while leaving the view, buffer, and line selection intact.
  - Renamed **`clear`** to **`Clear view`** and moved it to the far right end of the toolbar on
    stream tabs (disabled when empty, intentionally no keyboard shortcut); added descriptive
    tooltips to all toolbar and status-bar controls and an accessible `"Clear filter"` label on
    `×`.
  - Added a **10-second Undo** banner (`Cleared 1,240 lines — Undo (9 s)`) instead of a confirm
    dialog: restores cleared lines interleaved in chronological `seq` order with any lines
    arriving during the window and restores scroll position. Bounded strictly within the existing
    per-tab `MAX_LINES` (`5,000`) cap (oldest held lines age out first if new lines arrive; a
    second clear replaces the first undo; expired buffers drop across all tabs including
    unselected ones).
  - Updated `README.md`, `docs/decisions.md` (D-003), `CHANGELOG.md`, and `STATUS.md`.
- **Verification:** `cargo clippy --locked --all-targets -- -D warnings` clean; `cargo test --locked`
  **51 passed, 0 failed** (including 8 new unit + headless `egui 0.38` UI tests covering `×`,
  focused/unfocused `Esc`, far-right separation, Undo round-trip + interleaving, expiry, second
  clear replacement, and `MAX_LINES` cap under pending undo); release build (`cargo build --release
  --locked`) and `tests/version.sh` verified.
- **Not verified:** Live interactive GUI rendering / visual screenshot (headless environment with
  no X11/Wayland display server; needs owner hands-on try from `~/yalt-clear`); Windows
  cross-compilation (`x86_64-pc-windows-msvc`) not run.
- **Work in progress:** branch `fix/clear-ux` off `main` (`5fb03e7`) in worktree `~/yalt-clear`
  (owner's `~/Rust/yalt` checkout on `fix/version-git` untouched). **Not merged, not pushed.**
- **Open questions:**
  - Owner hands-on try of the toolbar layout, `×` / `Esc` filter clear, and `Clear view` + `Undo`
    flow from `~/yalt-clear`, plus decision on whether to discard the uncommitted `src/main.rs`
    diff in `~/Rust/yalt` (superseded by `fix/clear-ux`).
  - **D-002 (SSH multiplexing):** still awaiting owner decision (carried from 2026-12-21).
  - `SECURITY.md` still has no "Supported versions" section (carried from 2026-12-17).
- **Next steps:** Owner reviews `.prompts/neon-report.md`, tries `./target/release/yalt` from
  `~/yalt-clear`, decides on the uncommitted diff in `~/Rust/yalt`, and merges `fix/clear-ux`
  into `main` when satisfied.

## 2026-12-21T15:43-05:00: quiet-source staleness backoff and SSH multiplexing proposal

- **State:** Following the ~28 h soak test of `fix/stall` (`aeb7fea`), quiet stream tabs were
  reconnecting every 5 minutes (~225–285 SSH logins/day per quiet tab) even though `ReconnectDeduper`
  cleanly suppressed duplicates and markers. Implemented **quiet-only exponential staleness backoff**
  (D-001 in `docs/decisions.md`): when a staleness reconnect emits zero genuinely new lines beyond
  the deduplicated `-n 20` backlog, the next threshold doubles (`300 s → 600 s → 1200 s → 2400 s →
  3600 s`) up to configurable `stale_max_secs` (default `3600`, global and per-tab, fail-closed on
  `0`), resetting immediately to `stale_secs` on any genuinely new line or manual reconnect. Also
  suppressed a spurious `--- reconnected ---` marker on initially empty tabs during quiet refreshes,
  and logged `new_lines` + `next_stale_secs` in `stale_timeout` debug events. Wrote the SSH
  connection multiplexing (`ControlMaster` / `ControlPersist`) security trade-off proposal as D-002
  (not implemented, awaiting owner decision). Updated `README.md`, `CLAUDE.md`, `yalt.example.toml`,
  `docs/profiles/vanityhost.toml`, `docs/decisions.md`, and `CHANGELOG.md`.
- **Verification:** `cargo clippy --locked --all-targets -- -D warnings` clean; `cargo test --locked`
  **43 passed, 0 failed** (including `stream_detects_silent_stall_shows_status_and_reconnects_deduped`
  plus 3 new quiet-backoff / reset / config-validation tests); `tests/version.sh` **8 passed, 0 failed**.
- **Work in progress:** branch `fix/quiet-reconnect` stacked on `fix/stall` (`aeb7fea`) in worktree
  `~/yalt-quiet` (owner's `~/Rust/yalt` checkout on `fix/version-git` untouched; `~/yalt-stall` on
  `fix/stall` untouched). **Not merged, not pushed.**
- **Merge queue:** `fix/stall` → `fix/quiet-reconnect` (fast-forward chain onto `main`).
- **Open questions:**
  - **D-002 (SSH multiplexing):** Does the owner want an opt-in Linux-only `ssh_multiplex` mode for
    restricted `ForceCommand` viewer accounts (also cutting ~1,566/day `mode = "every"` SSH logins),
    or leave independent per-tab SSH processes as-is?
  - Needs a fresh multi-hour soak run from `~/yalt-quiet` by the owner to confirm quiet reconnect
    rate drops as designed in production.
  - `SECURITY.md` still has no "Supported versions" section (carried from 2026-12-17).
  - Windows cross-compilation (`x86_64-pc-windows-msvc`) was not run in this session.
- **Next steps:** Owner reviews `.prompts/neon-report.md` and `docs/decisions.md` (D-001, D-002),
  optionally soaks the release build from `~/yalt-quiet`, then fast-forward merges `fix/stall` and
  `fix/quiet-reconnect` into `main` when satisfied.

## 2026-12-20T06:54-05:00: fix silent-stream stalls, pipe deadlocks, and add debug logging

- **State:** investigated owner's silent-stream stall report ("window looked fine, data wasn't updating").
  Reproduced and fixed 4 silent-stream causes in `src/main.rs` (unread 64 KiB `stderr` pipe deadlock,
  non-UTF-8 byte killing the stdout reader and hanging `spawn_stream` in `err.read_to_string()` /
  `--check` in `child.wait()`, missing staleness timeout/reconnect on hung remote commands, and
  unbounded blocking in `mode = "every"` and `rsync` heartbeat), plus moved WireGuard `systemctl`
  calls off the UI thread, bounded per-tab queues/drains, and wrapped all worker threads in
  panic-catching supervisors. Added timestamped connection-lifecycle logging (`--debug`,
  `--debug-log FILE`, `YALT_DEBUG_LOG` in `src/debug_log.rs`) and "If YaLt freezes" instructions in
  `README.md`. 40 unit/regression tests and `cargo clippy --all-targets -- -D warnings` pass on Linux.
- **Work in progress:** branch `fix/stall` off `main` (`241ceae`), not merged or pushed.
- **Open questions:**
  - `SECURITY.md` still has no "Supported versions" section (carried from 2026-12-17).
  - Windows cross-compilation (`x86_64-pc-windows-msvc`) was not run in this session (Linux host only).
- **Next steps:** owner reviews `fix/stall` and `.prompts/neon-report.md`, optionally enables
  `YALT_DEBUG_LOG=1` or `--debug` during normal use, then merges and pushes when satisfied.

## 2026-12-17T16:37-05:00: security contact in SECURITY.md

- **State:** `SECURITY.md` now sends reports through GitHub's private vulnerability reporting (enabled by the owner,
  2026-12-17T16:23-05:00), replacing `TODO-security-contact`. One claim corrected: the rsync heartbeat runs on every
  system except Windows, not only Linux.
- **Work in progress:** branch `docs/security-contact`, not merged.
- **Open questions:** `SECURITY.md` has no "Supported versions" section. Add one (latest release only)?
- **Next steps:** owner merges and pushes.

## 2026-12-17T16:11-05:00: first STATUS entry

- **State:** the latest release is v0.2.0 (2026-12-10). `main` is at `7d19da1` (2026-12-13). Unreleased on `main`:
  eframe/egui 0.38 (minimum Rust 1.95), and the git identity in `--version` and `--help`. Details in `CHANGELOG.md`.
- **Work in progress:** `chore/design-and-prompts` adds this file, `CLAUDE.md` and `design/`, and ignores `.prompts/`. Not
  merged.
- **Open questions:** `SECURITY.md` still has the placeholder `TODO-security-contact` as its reporting contact.
- **Next steps:** merge `chore/design-and-prompts` (owner).
