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

Requires Rust **1.88** or newer (`rustup` stable; Debian 13's packaged `rustc` is older).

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
yalt [--config FILE] [--tab N] [--check [SECONDS]]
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
- `--check [SECONDS]` — headless connection test (default 20 s, no GUI window); runs every
  configured tab once and prints `SUMMARY` lines (`OK` / `QUIET` / `FAIL`). Exits `0` when
  no tab failed, `1` on failure, `2` if WireGuard is down or config is invalid/missing.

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
| `[[tabs]]` | `System`, `Auth`, `Status` | Ordered list of tabs to open (fields below). |

Each `[[tabs]]` entry supports:

| Field | Default | Meaning |
|---|---|---|
| `title` | (required) | Tab label in the tab bar. |
| `command` | (required) | Remote command tokens (whitespace-separated) executed over `ssh`. |
| `mode` | `"stream"` | `"stream"` (tail continuously with reconnect deduplication) or `"every"` (re-run periodically). |
| `interval_secs` | `60` | Re-run interval in seconds when `mode = "every"` (`>= 1`). |
| `append_lines_flag` | `true` | When `mode = "stream"`, append `-n 200` on first connect and `-n 20` on reconnect (set `false` if your remote command does not accept a trailing `-n`). |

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
