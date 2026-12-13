// SPDX-License-Identifier: MIT OR Apache-2.0
// Build script: bake git source identity into YALT_GIT_DESCRIBE at compile time.
//
// Security & staleness notes:
// - Runs `git` only when `git rev-parse --show-toplevel` canonicalizes to CARGO_MANIFEST_DIR,
//   so a source tarball unpacked inside an unrelated git repository reports "unknown".
// - Treats git output as hostile (strict allowlist [0-9A-Za-z._+-], <= 64 bytes -> "unknown").
// - Never fails the build if git is absent or returns an error.
// - Emits `cargo:rerun-if-changed` for HEAD, the active ref, packed-refs, refs/tags, and index.
//   Known staleness edge case: unstaged edits to tracked files do not modify `.git/index`, so an
//   incremental build after an unstaged edit may keep a previously cached clean/dirty string until
//   a file is staged (`git add`), a commit/tag changes, or `cargo clean` is run.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

include!("src/version.rs");

fn git_output(manifest_dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(manifest_dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn resolve_git_path(manifest_dir: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw.trim_end_matches(['\r', '\n']));
    if p.is_absolute() {
        p
    } else {
        manifest_dir.join(p)
    }
}

fn emit_rerun_if_exists(path: &Path) {
    if path.exists() {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn emit_git_rerun_hints(manifest_dir: &Path) {
    let Some(git_dir_raw) = git_output(manifest_dir, &["rev-parse", "--git-dir"]) else {
        return;
    };
    let git_dir = resolve_git_path(manifest_dir, &git_dir_raw);
    let common_dir = git_output(manifest_dir, &["rev-parse", "--git-common-dir"])
        .map(|s| resolve_git_path(manifest_dir, &s))
        .unwrap_or_else(|| git_dir.clone());

    let head = git_dir.join("HEAD");
    emit_rerun_if_exists(&head);
    emit_rerun_if_exists(&git_dir.join("index"));
    emit_rerun_if_exists(&common_dir.join("packed-refs"));
    emit_rerun_if_exists(&common_dir.join("refs").join("heads"));
    emit_rerun_if_exists(&common_dir.join("refs").join("tags"));

    if let Ok(head_contents) = fs::read_to_string(&head) {
        if let Some(ref_rel) = head_contents.trim().strip_prefix("ref:") {
            let ref_rel = ref_rel.trim();
            let rel_path = Path::new(ref_rel);
            let safe_rel = !rel_path.is_absolute()
                && rel_path
                    .components()
                    .all(|c| matches!(c, Component::Normal(_)));
            if safe_rel {
                emit_rerun_if_exists(&common_dir.join(rel_path));
                if git_dir != common_dir {
                    emit_rerun_if_exists(&git_dir.join(rel_path));
                }
            }
        }
    }
}

fn detect_git_describe(manifest_dir: &Path) -> String {
    let Ok(canon_manifest) = fs::canonicalize(manifest_dir) else {
        return "unknown".to_string();
    };
    let Some(toplevel_raw) = git_output(manifest_dir, &["rev-parse", "--show-toplevel"]) else {
        return "unknown".to_string();
    };
    let toplevel = PathBuf::from(toplevel_raw.trim_end_matches(['\r', '\n']));
    let Ok(canon_top) = fs::canonicalize(&toplevel) else {
        return "unknown".to_string();
    };
    if canon_top != canon_manifest {
        return "unknown".to_string();
    }

    emit_git_rerun_hints(manifest_dir);

    let raw = git_output(
        manifest_dir,
        &[
            "describe", "--tags", "--always", "--dirty", "--match", "v[0-9]*",
        ],
    );
    sanitize_git_describe(raw.as_deref())
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/version.rs");

    let describe = match env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) => detect_git_describe(Path::new(&dir)),
        None => "unknown".to_string(),
    };
    println!("cargo:rustc-env=YALT_GIT_DESCRIBE={describe}");
}
