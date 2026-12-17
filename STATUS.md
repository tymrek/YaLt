# yalt: STATUS

Read this first. Newest entry at the top.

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
