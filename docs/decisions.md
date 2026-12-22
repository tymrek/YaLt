# YaLt — Decisions Log

Append-only log of architecture and security decisions. Supersede earlier decisions rather than
editing them. Timestamps are ISO 8601 with local timezone offset.

---

## D-001 — Exponential backoff on quiet-only staleness reconnects (`stale_max_secs`)

- **Date:** `2026-12-21T15:43-05:00`
- **Status:** Implemented (`fix/quiet-reconnect`, stacked on `fix/stall`)
- **Context:** A ~28-hour soak test of `fix/stall` (`aeb7fea`) confirmed that silent-stream lockups
  are resolved, but quiet streaming tabs (which normally go >5 minutes without new log entries)
  cycled on `stale_secs = 300` forever: `spawn` → `-n 20` backlog replay (`first_line`) →
  `quiet` (30 s) → `stale_timeout` (300 s) → `spawn`. Each quiet tab generated ~225–285 new SSH
  authentications per day (~500–570/day across two quiet tabs), adding thousands of auth/sudo log
  lines per day and drowning out real login activity in downstream log monitors.
- **Decision:** Keep the base `stale_secs` (default `300 s`) for fast recovery of hung remote
  commands on active streams, and add **quiet-only exponential staleness backoff** capped by a new
  `stale_max_secs` setting (default `3600 s`, configurable globally and per-tab; `>= 1`, fail-closed
  on `0`):
  1. Distinguish **genuinely new lines** (at least one `ReconnectEvent::Line` emitted past
     `ReconnectDeduper`) from replayed `-n 20` overlap backlog lines.
  2. When `stale_timeout` fires on a session that emitted **zero genuinely new lines**, double the
     next staleness threshold (`300 s → 600 s → 1200 s → 2400 s → 3600 s`) up to
     `stale_max_secs.max(stale_secs)` (using saturating arithmetic).
  3. The moment **any** genuinely new line is emitted (either live or recovered in the reconnect
     backlog), immediately reset the threshold back to base `stale_secs` (`300 s`). Manual
     reconnect also resets to base `stale_secs`.
  4. Suppress spurious `--- reconnected ---` markers on initially empty tabs undergoing quiet
     staleness refreshes (`ReconnectDeduper` checks `emit_marker_if_empty` when `tail` is empty).
- **Bounds & trade-offs:**
  - Steady-state SSH logins on a quiet streaming tab drop from ~285/day to **24/day** (>91%
    reduction, ~11× fewer logins) with zero config edits required.
  - A hung remote command while SSH keepalives stay alive still recovers within **at most
    `stale_max_secs` (1 hour default)** on an already-quiet tab, and within **`stale_secs`
    (5 minutes default)** on any active tab or right after new activity arrives.
  - **Zero security trade-off:** no new dependencies, no ambient sockets, no weakening of
    `StrictHostKeyChecking=yes`, `BatchMode=yes`, or `ServerAliveInterval`/`ServerAliveCountMax`.
- **Rejected alternatives:**
  1. **Disable staleness detection (`stale_secs = 0` by default) and rely on SSH keepalives alone:**
     Rejected — OpenSSH `ServerAliveInterval`/`ServerAliveCountMax` detects dead TCP/VPN transport
     but **cannot** detect a hung remote command (`tail -F`, `journalctl -f`, or a viewer wedged
     behind a rotated file or `SIGSTOP`) while `sshd` remains healthy.
  2. **Per-tab static `stale_secs` defaults only:** Rejected as the primary fix — leaves existing
     configs unfixed, fails to adapt when a busy web log goes quiet overnight (or a quiet alert
     stream gets busy during an incident), and forces users to choose between slow peak-hour
     recovery and noisy quiet-hour reconnects. Still supported as an explicit per-tab override
     alongside `stale_max_secs`.
  3. **Adaptive threshold from longest healthy inter-line gap (`k × max_gap`):** Rejected — a single
     long overnight quiet gap permanently stretches the threshold for active daytime hours unless
     decay windows are added (more state and harder to predict), and provides no signal on a tab
     that has been quiet since startup.

---

## D-002 — Proposal: Opt-in SSH connection multiplexing (`ControlMaster` / `ControlPersist`)

- **Date:** `2026-12-21T15:43-05:00`
- **Status:** **Proposed — awaiting owner decision (NOT implemented)**
- **Problem:** Even with D-001 reducing quiet stream reconnects from ~570/day to ~48/day across two
  quiet tabs, `mode = "every"` polling tabs (e.g., 60 s and 300 s checks = ~1,728 runs/day) still
  perform a full new SSH authentication on every poll. Reusing an authenticated OpenSSH master
  connection (`ControlMaster=auto`, `ControlPath=...`, `ControlPersist=...`) would drop all
  streaming reconnects and polling commands for `ssh_host` to **one** SSH login per master
  lifetime, cutting auth/sudo log noise dramatically and eliminating per-poll handshake latency.
- **Security trade-offs (explicit):**
  1. **Ambient local privilege (control socket riding):** Any process running under the same local
     OS user UID as YaLt can connect to the OpenSSH control socket and open new sessions to
     `ssh_host` without invoking `ssh-agent`, passphrase prompts, or confirmation (`ssh-add -c`).
     If `ControlPersist` keeps the master alive after YaLt exits, that ambient access persists even
     while YaLt is closed.
     - *Impact depends strongly on the remote account:* on a dedicated read-only `ForceCommand`
       viewer account (`viewer@`), a local attacker riding the socket can only run the allowlisted
       read-only viewers. On a privileged admin account (with shell or `sudo` access), riding the
       socket grants full remote command execution without key confirmation.
  2. **Socket placement, permissions, and path length:**
     - Must **never** live in `/tmp` (multi-user sticky dir, symlink/pre-creation hazards).
     - On Linux, must live inside a user-owned `0700` directory: `$XDG_RUNTIME_DIR/yalt/` (per-user
       tmpfs, cleared on logout), falling back to `$XDG_STATE_HOME/yalt/ctl/` (`0700`), with
       OpenSSH creating the socket `0600`.
     - Must use OpenSSH's `%C` hash token (40-char SHA-1 of `%l%h%p%r`) so the path stays safely
       below Linux's 108-byte `sun_path` (`UNIX_PATH_MAX`) limit regardless of hostname length.
  3. **Forced-command viewers (`ForceCommand`) & lifecycle coupling:**
     - In OpenSSH, `ForceCommand` executes **per session/exec channel**, not once per TCP
       connection, so multiplexing preserves server-side command allowlisting across all tabs.
     - **Critical trap:** with naive `ControlMaster=auto` on tab processes, whichever tab spawns
       first becomes the master process. When YaLt kills that tab on `stale_timeout`, `SIGKILL`
       tears down the master and drops **every other tab simultaneously**.
     - Avoiding that requires either:
       - a dedicated YaLt-managed master (`ssh -MN` — verify `ForceCommand` + `AllowTcpForwarding no`
         accepts `-N` without triggering a `vh-view`-style refusal, since `-N` requests no session
         channel), **or**
       - `ControlPersist=yes` so the master daemonizes separately from the first tab's `ssh` child,
         paired with an explicit `ssh -O exit` on `App::drop` so no live socket lingers after exit.
     - OpenSSH defaults to `MaxSessions 10` per TCP connection (`sshd_config(5)`). Configs with >8
       concurrent tabs + overlapping `every` polls could hit `MaxSessions` and either fail or open
       a second connection.
  4. **Shared fate / single point of failure:** A wedged master (half-open TCP, hung kernel socket,
     or stalled mux loop) stalls **every** tab sharing it at once, unlike independent per-tab SSH
     processes where one hung session cannot affect others. Recovery requires monitoring master
     liveness (`ssh -O check`) and cleanly tearing down/unlinking a dead socket before respawning.
  5. **Platform asymmetry:** Windows built-in OpenSSH (`ssh.exe`) does not reliably support
     `ControlMaster` Unix domain sockets across Windows 10/11 builds, so multiplexing would be
     Unix/Linux-only.
- **Recommendation for owner:**
  - **Do NOT enable by default.** Keep independent SSH processes as the default security posture.
  - If the owner wants multiplexing to eliminate auth-log noise from `mode = "every"` tabs and
    quiet reconnects, implement it behind an explicit **opt-in** config key (`ssh_multiplex = false`
    default, Unix-only, documented as intended **only for dedicated restricted `ForceCommand`
    viewer accounts**, never unrestricted admin accounts):
    - Socket in `$XDG_RUNTIME_DIR/yalt/cm-%C` (dir `0700`, verified owner & mode before use).
    - Use `ControlMaster=auto`, `ControlPersist=60` (short persist so a tab kill does not tear down
      sibling tabs, while `App::drop` sends `ssh -O exit` so no socket outlives YaLt).
    - Respect existing `ServerAliveInterval=15` / `ServerAliveCountMax=3` on the master so a dead
      transport fails fast and cleans up the socket.
    - Explicitly warn in `README.md` and `SECURITY.md` against enabling `ssh_multiplex` on
      unrestricted admin accounts or multi-user hosts.
- **Alternative (zero-code, user-controlled today):** Power users on Linux can already opt in via
  `ssh_args` or `~/.ssh/config` (`ControlMaster auto`, `ControlPath ...`, `ControlPersist 60`)
  without adding socket-management complexity to YaLt — though YaLt would not automatically run
  `ssh -O exit` on shutdown.

---

## D-003 — Separate "Clear view" from filter-clear and replace destruction with bounded 10 s Undo

- **Date:** `2026-12-22T07:41-05:00`
- **Status:** Implemented (`fix/clear-ux` off `main` `5fb03e7`)
- **Context:** In the original toolbar, an ambiguous **`clear`** button sat right next to the
  filter text field (separated only by the `follow` checkbox). Users frequently clicked it
  expecting to clear the filter text and instead wiped the entire tab scrollback buffer, losing
  the logs they were reading. Two adjacent controls with opposite consequences and an ambiguous
  label is a design defect, not user error.
- **Decision:**
  1. **Inline clear-filter inside the filter field:** render the filter input in a fixed-width
     styled frame (`260 px`, zero toolbar jitter) containing a frameless `TextEdit` and a small
     **`×`** button inside the right edge shown **only** when the filter is non-empty. Pressing
     **`Esc`** while the filter field has focus clears only the filter text and surrenders focus
     without touching the buffer or line selection. (Because `egui 0.38`'s `Memory::begin_pass`
     clears focus on `Key::Escape` before `App::ui` runs, `Tab::filter_focused` tracks the exact
     1-frame focus transition paired with `edit_resp.lost_focus()` so `Esc` never leaks into or
     stalls on subsequent frames.)
  2. **Rename and separate the destructive action:** rename **`clear`** to **`Clear view`** and
     move it to the **far right end of the toolbar** (`right_to_left` layout on stream tabs,
     disabled when the view is empty).
     - **Why `"Clear view"` over `"Clear lines"`:** `"Clear view"` cleanly contrasts with clearing
       the filter and makes explicit that only YaLt's local tab display buffer is emptied — remote
       server logs are never modified. `"Clear lines"` could still be misread as clearing selected
       lines or truncating remote log lines.
     - **Keyboard & accessibility:** every toolbar control carries an explicit hover tooltip (and
       `"Clear filter"` accessible label on `×`). **`Clear view` intentionally has no keyboard
       shortcut**, eliminating any risk of accidental invocation from keys adjacent to filter
       editing.
  3. **10-second bounded Undo instead of confirmation:** clicking **`Clear view`** moves `Tab::lines`
     (zero-copy `mem::take`) into `Tab::pending_clear` with a 10 s deadline (`CLEAR_UNDO_WINDOW`),
     saves scroll position (`was_pinned`, `saved_offset`), and displays an inline banner directly
     below the toolbar (`Cleared 1,240 lines — Undo (9 s)`). Clicking **`Undo`** restores the
     lines via O(n) ascending-`seq` merge (`merge_lines_by_seq`), preserving exact chronological
     order with any lines that arrived during the 10 s window, and restores scroll position. Both
     clear and undo execute post-frame so the current frame's filtered `idx` never goes stale
     (preserving the 0.1.6 crash fix).
- **Security & memory bounds:**
  - Remote log streams are treated as hostile input (up to `64 KiB`/line at high rates).
  - `PendingClear::lines` **counts toward the existing per-tab `MAX_LINES` (`5,000`) cap**:
    `Tab::enforce_buffer_cap` guarantees `lines.len() + pending_clear.len() <= MAX_LINES` on every
    insertion, evicting chronologically oldest lines from `pending_clear` first before touching
    live `lines` (and dropping `pending_clear` immediately if emptied, updating the banner
    truthfully as `Cleared 5,000 lines (4,700 restorable)` if trimmed).
  - A second **`Clear view`** replaces the first pending undo immediately (no stacked undo
    history). Clearing an already-empty view is disabled/no-op so it cannot clobber a pending
    undo.
  - `expire_pending_clear` runs across **all tabs** (including unselected tabs) every UI pass so
    expired undo buffers are never retained in background tabs.
  - Zero new dependencies; no secrets or remote state affected.
- **Rejected alternatives:**
  1. **Confirmation dialog ("Are you sure you want to clear?"):** Rejected — adds modal friction
     on every intentional clear, trains users to click through blindly (negating safety), and
     leaves the adjacent-control misclick defect in place.
  2. **Keeping the destructive button next to the filter (or only renaming it to `"clear logs"` next
     to `follow`):** Rejected — placing a destructive buffer wipe adjacent to filter controls
     preserves the exact spatial hazard even with a longer label.
  3. **Unbounded undo copy (separate `MAX_LINES` allocation alongside `Tab::lines`):** Rejected —
     a hostile high-rate remote stream could double worst-case per-tab memory (`10,000` lines)
     during the undo window.
  4. **Hiding "Clear view" inside a tab context menu:** Rejected — hides a legitimate workflow
     behind an extra click when far-right toolbar separation plus 10 s undo already makes
     accidental clears both unlikely and painless to reverse.
  5. **Adding a single-key shortcut for "Clear view":** Rejected — single unmodified keys near
     filter editing invite accidental triggers; deliberate pointer click at the far right is safer.

---

## D-004 — Reserve the toolbar's right corner for "Clear view"; other controls wrap

- **Date:** `2026-12-22T14:39-05:00`
- **Status:** Implemented (`fix/clear-ux`); refines the placement in D-003.
- **Context:** The toolbar was one unwrapped row, so a long status, a selection or a narrow window
  pushed **`Clear view`** past the right edge of the window.
- **Decision:** Keep 100 px free at the right for the button and wrap the remaining controls within
  the rest of the width. The button is still added last, so in keyboard (Tab) order it does not
  sit next to the filter.
- **Rejected alternatives:**
  1. **Laying out `Clear view` first (right to left):** puts it directly before the filter in Tab
     order, recreating the adjacency D-003 removed.
  2. **Truncating the status text:** hides the SSH error the user needs, and does not help narrow
     windows.
  3. **A minimum window width:** does not help with long statuses.
