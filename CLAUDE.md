# CLAUDE.md: yalt

Workflow: `~/Rust/dev-workflow/WORKFLOW.md`. `design/` = plans and parking lot (tracked), `docs/` = what exists, `.prompts/` = never tracked.

## Doc map

| File | Authoritative for |
|---|---|
| `STATUS.md` | current state, open questions, next steps; read it first |
| `docs/decisions.md` | append-only architecture and security decisions (`D-001`…) |
| `README.md` | overview, install, usage, configuration |
| `SECURITY.md` | security model, vulnerability reporting |
| `yalt.example.toml` | example configuration |
| `CHANGELOG.md` | release history |
| `design/parking-lot.md` | ideas and scope creep, timestamped |

## Build and test

`cargo build --release --locked`, `cargo test --locked`, `tests/version.sh` (needs Rust 1.95 or newer).
