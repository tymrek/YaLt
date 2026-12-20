# yalt: STATUS

Read this first. Newest entry at the top.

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
