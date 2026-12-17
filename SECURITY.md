# Security Policy

## Reporting a vulnerability

**Do not open a public issue or pull request for a security vulnerability.**

Report it privately through GitHub: open this repository's **Security** tab and choose
**Report a vulnerability**, or go straight to
<https://github.com/tymrek/YaLt/security/advisories/new>. Only you and the maintainer can
see the report.

Please include:
- affected file path and version or commit (`yalt --version` or `git rev-parse --short HEAD`);
- reproduction steps or a minimal proof of concept using placeholder addresses (`198.51.100.10`, `example.com`);
- impact assessment (e.g. command injection, host-key verification bypass, clipboard/state file permission issue, arbitrary local file read).

You will receive an acknowledgement and coordination on a fix and disclosure timeline.

---

## Security model & scope

YaLt runs on the operator's workstation and connects to remote servers solely through your
system `ssh` (and, optionally, `rsync` for a status-bar heartbeat; never on Windows):

- **SSH keys stay in your agent or on disk.** YaLt never parses private keys or embeds an
  SSH library; it invokes `ssh` directly via OS argv (never through `sh -c` or `cmd /c`)
  with `-T`, `BatchMode=yes`, and `StrictHostKeyChecking=yes`.
- **No remote code runs beyond what you configure.** Each tab executes only the command
  listed under `[[tabs]]` in `yalt.toml`. On locked-down servers, pair YaLt with a
  forced-command SSH account so the remote key can run only read-only log viewers.
- **No network telemetry.** YaLt never contacts any host other than the configured `ssh_host`
  and optional `heartbeat_remote`.
- **Local state permissions.** The seen-digest SHA-256 hash (`digest-seen`) is written
  atomically with mode `0600` inside a `0700` state directory on Unix; no digest body text
  is stored in state.
- **Release verification.** `yalt --version` is informational only; always verify downloaded
  release binaries by checking their SHA-256 against the release's `SHA256SUMS` file.

Out of scope:
- Compromises of the remote host or local workstation outside YaLt's own invocation of `ssh`,
  `rsync`, WireGuard checks, or local file/clipboard handling.
- Upstream vulnerabilities in OpenSSH, WireGuard, or OS graphics drivers.
