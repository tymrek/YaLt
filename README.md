# YaLt — Yet another Log tool

Tail remote logs over SSH in tabs, on Linux and Windows (Rust, `eframe`/`egui`).

- **One tab per source:** stream logs (`journalctl -f`, `tail -F`, or custom read-only
  viewers) or poll status commands on an interval (`mode = "every"`).
- **Red tabs for things that need you:** tabs highlight amber on unread output and turn red
  when configured alerts or problems appear; the red state clears once viewed and only
  re-triggers when the problem signature changes.
- **Reconnect without duplicate spam:** streaming tabs automatically reconnect on drop,
  deduplicating overlapping backlog lines and inserting a dim `--- reconnected ---` marker.
- **Selection and copy:** click, Ctrl+click, Shift+click, or drag-select lines; right-click
  to copy lines, extracted IPs, or open URLs (X11 PRIMARY selection mirrored on Linux).
- **Optional Digest tab:** point `digest_file` at a locally written summary file to view it
  in a dedicated non-scrolling tab that turns red on high-severity digests and remembers
  seen digests across restarts.

> *Screenshot placeholder: `docs/screenshot.png` — add a live screenshot of YaLt with
> streaming tabs and an alert highlight.*

---

## Install

### From GitHub Releases

Download the binary for your platform from the [Releases](https://github.com/tymrek/yalt/releases)
page and verify it against `SHA256SUMS`:

- **Linux (`x86_64`):** place `yalt` in `/usr/local/bin/yalt` (or `~/.local/bin/yalt`) and
  optionally copy `yalt.desktop` to `~/.local/share/applications/yalt.desktop`.
- **Windows (`x86_64`):** `yalt.exe` is a standalone static-CRT executable (no Visual C++
  Redistributable needed). Place it anywhere (e.g. `%LOCALAPPDATA%\Programs\yalt\yalt.exe`).

### From source (`cargo install --git`)

Requires Rust **1.95** or newer (`rustup` stable; Debian 13's packaged `rustc` is older).

```sh
cargo install --git https://github.com/tymrek/yalt --locked
```

Or build from a local checkout:

```sh
cargo test --locked
cargo build --release --locked
./target/release/yalt --check 10
```

---

## Usage

```text
yalt [--config FILE] [--tab N] [--debug | --debug-log FILE] [--check [SECONDS]]
yalt --help | --version
```

- `--config FILE` — TOML config file. Default:
  - Linux: `$XDG_CONFIG_HOME/yalt/yalt.toml` (or `~/.config/yalt/yalt.toml`)
  - Windows: `%APPDATA%\yalt\yalt.toml`
  - **Migration note:** if the new path is missing, YaLt reads the legacy
    `clusterwatch/config.toml` path once and logs a notice to stderr. The same one-time read
    fallback applies to `digest-seen` in `$XDG_STATE_HOME/yalt/digest-seen`
    (`~/.local/state/yalt/digest-seen` on Linux, `%LOCALAPPDATA%\yalt\digest-seen` on Windows).
- `--tab N` — initial 0-based tab index.
- `--debug` / `--debug-log FILE` (or environment variable `YALT_DEBUG_LOG=1` / `YALT_DEBUG_LOG=FILE`) —
  append timestamped UTC ISO-8601 connection state transitions (`spawn`, `first_line`, `quiet`,
  `stale_timeout`, `manual_reconnect`, `disconnected`, `every_timeout`, `worker_panic`, `shutdown`)
  to a log file (default `$XDG_STATE_HOME/yalt/debug.log` or `~/.local/state/yalt/debug.log` on
  Linux, `%LOCALAPPDATA%\yalt\debug.log` on Windows; mode `0600` inside `0700` on Unix, rotated
  at 5 MiB). Remote log-line contents, credentials, and SSH keys are never written to the debug log.
- `--check [SECONDS]` — headless connection test (default 20 s, no GUI window); runs every
  configured tab once and prints `SUMMARY` lines (`OK` / `QUIET` / `FAIL`). Exits `0` when
  no tab failed, `1` on failure, `2` if WireGuard is down or config is invalid/missing.

### Toolbar and keyboard shortcuts

Each tab's toolbar groups non-destructive filtering/copying on the left and isolates destructive
view clearing at the far right (every control also carries a descriptive hover tooltip):

- **Filter (`filter:`):** case-insensitive substring match against ANSI-stripped log lines.
  - When non-empty, a small **`×`** button appears inside the right edge of the input field to
    clear **only the filter text** (the log view, buffer, and selection are untouched).
  - Pressing **`Esc`** while the filter field has focus clears the filter text and leaves the
    filter field (without clearing line selections or buffered lines).
- **Stream controls (`mode = "stream"`):**
  - **`follow`** — stay pinned to the newest line when scrolled to the bottom (scrolling up
    un-pins; `End` re-pins).
  - **`reconnect`** — close and reopen the SSH stream for the tab immediately.
- **Copy controls:** **`copy selected (N)`**, **`copy visible`**, and **`deselect`** (shown when
  lines are selected).
- **`Clear view`** (far right of the toolbar, stream tabs only; the other controls wrap onto more
  rows when space is short, so it stays visible):
  - Clears all buffered lines from the tab's local view (does **not** affect remote logs).
  - No confirmation dialog and intentionally **no keyboard shortcut** (so it cannot be triggered
    accidentally while filtering).
  - Keeps the cleared lines for **10 seconds** and shows an inline undo bar
    (`Cleared 1,240 lines — Undo (9 s)`). Clicking **`Undo`** restores the cleared lines in
    place, interleaving them in chronological order with any lines that arrived during the window.
  - **Bounded memory:** the held undo copy shares the tab's 5,000-line buffer cap (`MAX_LINES`);
    if new lines arrive while undo is pending, the oldest held lines age out first, and a second
    clear replaces the first undo. After 10 seconds, the held copy is dropped.

| Shortcut | Context | Action |
|---|---|---|
| `Esc` | Filter input focused | Clear filter text and leave the filter field (buffer and selection untouched) |
| `Esc` | Log view focused | Deselect selected lines / text selection |
| `Ctrl+A` | Log view focused | Select all currently visible lines |
| `Ctrl+C` | Log view focused | Copy selected lines (or in-line text selection) to clipboard |
| `Home` / `End` | Log view focused | Jump to top / jump to bottom and re-pin `follow` |
| `PgUp` / `PgDn` / `↑` / `↓` | Log view focused | Scroll by page or line |

### Which version am I running?

Run `yalt --version` (also shown at the top of `yalt --help`):

- **Clean release build** (built from an exact `v<version>` tag): `yalt 0.3.0`
- **Development or modified build** (commits after a tag, uncommitted changes, or tag mismatch):
  `yalt 0.2.0 (git v0.2.0-2-gab2aa0c)`, with `-dirty` when the working tree was modified
- **Built without git metadata** (e.g. from a source tarball): `yalt 0.2.0 (git unknown)`

The `--version` string is **informational only** — anyone compiling a binary can set an arbitrary
string. To verify a downloaded release binary, check its SHA-256 hash against the release's
`SHA256SUMS` file.

---

## Configuration reference

Copy [yalt.example.toml](yalt.example.toml) to `~/.config/yalt/yalt.toml` (or
`%APPDATA%\yalt\yalt.toml` on Windows) and edit for your server. Unknown keys are rejected.

| Key | Default | Meaning |
|---|---|---|
| `title` | `"YaLt · example.com"` | Window title. |
| `ssh_host` | `"user@198.51.100.10"` | Target passed to `ssh` (`~/.ssh/config` alias or `user@host`). |
| `ssh_args` | `[]` | Extra arguments before `ssh_host` (e.g. `["-i", "~/.ssh/id_ed25519"]`). `~/`, `~\`, `%USERPROFILE%`, and `%APPDATA%` are expanded. |
| `wg_interface` | `""` | Optional WireGuard interface (Linux) or tunnel name (Windows) to check before connecting. `""` disables the check. |
| `wg_unit` | `""` | Optional Linux systemd unit started if `wg_interface` is down at launch (e.g. `"wg-quick@wg0"`). Unused on Windows. |
| `heartbeat_remote` | `""` | Optional Linux `rsync` source for status-bar health metrics (`level=`, `defcon=`, `disk_pct=`). `""` disables it. |
| `heartbeat_key` | `""` | SSH key passed to `rsync -e` when `heartbeat_remote` is set. |
| `digest_file` | `""` | Optional path to a locally updated digest file; enables the **Digest** tab when set. |
| `stale_secs` | `300` | Base silence timeout in seconds before a stream tab recycles its SSH session (`0` disables forced reconnect while still showing `"live · no data for N s"`). |
| `stale_max_secs` | `3600` | Upper bound in seconds for quiet-only staleness backoff (`>= 1`). When a staleness reconnect receives zero genuinely new lines beyond the deduplicated backlog, the next threshold doubles up to this cap (and resets to `stale_secs` as soon as a new line arrives). |
| `[[tabs]]` | `System`, `Auth`, `Status` | Ordered list of tabs to open (fields below). |

Each `[[tabs]]` entry supports:

| Field | Default | Meaning |
|---|---|---|
| `title` | (required) | Tab label in the tab bar. |
| `command` | (required) | Remote command tokens (whitespace-separated) executed over `ssh`. |
| `mode` | `"stream"` | `"stream"` (tail continuously with reconnect deduplication) or `"every"` (re-run periodically). |
| `interval_secs` | `60` | Re-run interval in seconds when `mode = "every"` (`>= 1`). |
| `append_lines_flag` | `true` | When `mode = "stream"`, append `-n 200` on first connect and `-n 20` on reconnect (set `false` if your remote command does not accept a trailing `-n`). |
| `stale_secs` | *(global `stale_secs`)* | Optional per-tab base silence timeout override for `mode = "stream"` (e.g. `0` on a quiet tab or `60` on a busy tab). |
| `stale_max_secs` | *(global `stale_max_secs`)* | Optional per-tab cap in seconds for quiet-only staleness backoff (`>= 1`; set equal to `stale_secs` to disable quiet backoff on that tab). |
| `timeout_secs` | `interval_secs` clamped to `30..=300` | Optional command timeout in seconds for `mode = "every"` (`>= 1`); hung commands are killed and retried on the next tick. |

### Reconnects, staleness detection, and resume guarantees

- **Dead transport detection:** every `ssh` invocation sets `ConnectTimeout=10`,
  `ServerAliveInterval=15`, and `ServerAliveCountMax=3` (~45 s detection for half-open TCP or
  dropped WireGuard tunnels). `rsync` heartbeats use the same SSH keepalives plus a 30 s outer
  timeout.
- **Silent-stream detection and quiet-source backoff:** after 30 s with no output, a stream tab
  displays `live · no data for N s`. Once the active staleness threshold elapses (starting at
  `stale_secs`, default `300 s`), YaLt kills and reaps the `ssh` child and reconnects with
  exponential retry backoff (`2 s → 4 s → 8 s → 16 s → 30 s`, reset after a healthy session).
  - If a staleness-triggered reconnect receives **zero genuinely new lines** beyond the deduplicated
    `-n 20` overlap backlog, YaLt treats the source as genuinely quiet and **doubles** the next
    staleness threshold up to `stale_max_secs` (default `3600 s` = 1 hour:
    `300 s → 600 s → 1200 s → 2400 s → 3600 s`). This reduces steady-state reconnects on quiet
    tabs from ~285/day to **24/day** (~11× fewer SSH logins) while still recovering a truly hung
    remote command within the bounded `stale_max_secs` ceiling.
  - As soon as **any** genuinely new line arrives (live or recovered after a stall), the threshold
    immediately resets to base `stale_secs` (`300 s`) so busy tabs recover quickly if they hang.
  - You can also click **reconnect** in any stream tab at any time (which resets the threshold to
    `stale_secs` immediately).
- **What resume can and cannot guarantee:** when `append_lines_flag = true`, reconnects pass
  `-n 20` and deduplicate overlapping lines against the last 20 lines shown, avoiding duplicates
  and recovering up to 20 lines written during the gap (quiet staleness refreshes suppress the
  `--- reconnected ---` marker when no gap occurred, including on initially empty tabs). Lines
  beyond a 20-line burst during an outage, or gaps on commands with `append_lines_flag = false`,
  cannot be replayed because YaLt runs generic read-only remote commands without remote cursor
  state.

---

## If YaLt freezes

If YaLt appears stuck (either unresponsive UI or streams not updating), **capture diagnostics
before restarting it**:

1. Find the PID:
   ```sh
   pgrep -a yalt
   ```
2. Capture thread backtraces of `yalt` (use whichever tool is installed):
   ```sh
   eu-stack -p <pid>
   # or:
   gdb -p <pid> -batch -ex "thread apply all bt"
   ```
3. Check `yalt`'s child `ssh` processes and TCP sockets:
   ```sh
   pstree -ap <pid>
   ss -tnp | grep -E "pid=<pid>|ssh"
   ```
4. Check the connection debug log (enable permanently with `--debug` or `YALT_DEBUG_LOG=1` in
   your launcher):
   ```sh
   tail -n 100 ~/.local/state/yalt/debug.log
   ```
   Also note whether the window itself was responsive (silent stream) or completely frozen
   (UI thread blocked), and whether clicking **reconnect** in a tab recovered the stream.

### Example profiles

- **vanityhost cluster (6 read-only viewers + WireGuard + heartbeat + Digest):** see
  [docs/profiles/vanityhost.toml](docs/profiles/vanityhost.toml).

---

## Security notes

- **SSH keys stay in your agent (or key file).** YaLt invokes your system `ssh` binary
  directly via OS argv (never through `sh -c` or `cmd /c`) with `-T`, `BatchMode=yes`, and
  `StrictHostKeyChecking=yes`. Add your server's host key to `known_hosts` beforehand.
- **No remote code runs beyond the commands you configure.** Every tab executes only the
  command you list under `[[tabs]]`. For read-only monitoring, pair YaLt with a restricted
  SSH user and `ForceCommand` on the server.
- **No phone-home or telemetry.** YaLt connects only to `ssh_host` (and optional
  `heartbeat_remote`).
- **Reporting vulnerabilities:** see [SECURITY.md](SECURITY.md).

---

## Windows notes and cross-compilation

- **Prerequisites:** Windows 10/11 (64-bit) with built-in OpenSSH Client
  (`C:\Windows\System32\OpenSSH\ssh.exe`), and WireGuard for Windows if using `wg_interface`.
- **Renderer:** Uses `wgpu` on Direct3D 12 (automatically falling back to Microsoft WARP on
  VMs and RDP where GDI OpenGL is 1.1). Linux uses `glow`.
- **Cross-compiling from Linux (no `sudo`):**

```sh
rustup target add x86_64-pc-windows-msvc
cargo install cargo-xwin --locked

SYSROOT=$(rustc --print sysroot)
export PATH="$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin:$PATH"
export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=rust-lld

cargo xwin clippy --target x86_64-pc-windows-msvc --all-targets -- -D warnings
cargo xwin build --release --target x86_64-pc-windows-msvc
```

Output binary: `target/x86_64-pc-windows-msvc/release/yalt.exe`.

---

## License

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT
license ([LICENSE-MIT](LICENSE-MIT)) at your option.
