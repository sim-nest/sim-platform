// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Launches one caller-supplied proof through the Ubuntu bubblewrap worker.
//!
//! The worker identity is `platform/sandbox/ubuntu-bwrap`. The launched
//! program is the proof binary the caller names. This path does not use the
//! shell case that classifies a check string.

use sim_lib_exec::{
    ArgAtom, MountAccess, ProcessCancellation, ProgramRef, SandboxAttempt, SandboxControl,
    SandboxLauncher, SandboxLimits, SandboxMount, SandboxPolicy, SandboxRequest,
    SandboxRequirement, SealedBindings,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::BwrapLauncher;

const WORKER: &str = "platform/sandbox/ubuntu-bwrap";

/// One completed launch of a caller-supplied proof binary.
pub struct CatalogLaunch {
    /// Launcher identity copied from the worker receipt.
    pub launcher_id: String,
    /// Exit status of the proof program.
    pub exit_code: i32,
    /// Standard output of the proof program.
    pub stdout: String,
    /// Standard error of the proof program.
    pub stderr: String,
}

struct ProofRun {
    launcher_id: String,
    exit_code: i32,
    stdout: String,
    stderr: String,
}

/// Launches `proof_bin` through `BwrapLauncher`.
///
/// `program` is the text written for the proof to evaluate. `sealed` is the
/// text it compares against. The launcher identity is
/// `platform/sandbox/ubuntu-bwrap`.
///
/// # Errors
///
/// Returns an error when the worker is not the admitted launcher or the
/// launch is refused.
pub fn launch_catalog_proof(
    work: &Path,
    proof_bin: &Path,
    program: &str,
    sealed: &str,
    body: &str,
) -> Result<CatalogLaunch, String> {
    let run = run_proof(work, proof_bin, "run", program, sealed, body)?;
    Ok(CatalogLaunch {
        launcher_id: run.launcher_id,
        exit_code: run.exit_code,
        stdout: run.stdout,
        stderr: run.stderr,
    })
}

fn run_proof(
    work: &Path,
    proof_bin: &Path,
    filter: &str,
    proof: &str,
    sealed: &str,
    body: &str,
) -> Result<ProofRun, String> {
    let input = work.join("input");
    fs::create_dir_all(&input).map_err(|error| error.to_string())?;
    fs::write(input.join("check"), proof).map_err(|error| error.to_string())?;
    fs::write(input.join("sealed"), sealed).map_err(|error| error.to_string())?;
    fs::write(input.join("body"), body).map_err(|error| error.to_string())?;
    fs::write(input.join("lc06-run-proof"), "1").map_err(|error| error.to_string())?;
    let libraries = extra_libraries(proof_bin)?;
    let launcher = launcher(proof_bin, &input, &libraries)?;
    if launcher.id() != WORKER {
        return Err("launcher is not the admitted worker".to_owned());
    }
    let request = request(filter, &libraries)?;
    match launcher.launch(&request, &ProcessCancellation::default()) {
        SandboxAttempt::Completed(result) => Ok(ProofRun {
            launcher_id: result.report.launcher,
            exit_code: result.exit_code,
            stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&result.stderr).into_owned(),
        }),
        SandboxAttempt::Refused(refusal) | SandboxAttempt::Unknown(refusal) => Err(refusal.reason),
        SandboxAttempt::Stopped(report) => Err(report.cleanup),
    }
}

fn launcher(
    proof_bin: &Path,
    input: &Path,
    libraries: &[PathBuf],
) -> Result<BwrapLauncher, String> {
    let program = ProgramRef::new("proof").map_err(|error| error.to_string())?;
    let mut sources = BTreeMap::from([
        ("input".to_owned(), input.to_path_buf()),
        ("usr".to_owned(), PathBuf::from("/usr")),
        ("lib".to_owned(), PathBuf::from("/lib")),
        ("lib64".to_owned(), PathBuf::from("/lib64")),
    ]);
    for (index, directory) in libraries.iter().enumerate() {
        sources.insert(format!("lib{index}"), directory.clone());
    }
    Ok(BwrapLauncher::new(
        "/usr/bin/bwrap".into(),
        "/usr/bin/prlimit".into(),
        BTreeMap::from([(program, proof_bin.to_path_buf())]),
        sources,
    ))
}

fn request(filter: &str, libraries: &[PathBuf]) -> Result<SandboxRequest, String> {
    let program = ProgramRef::new("proof").map_err(|error| error.to_string())?;
    let argv = vec![ArgAtom::new(filter).map_err(|error| error.to_string())?];
    let mut mounts = vec![
        mount("input", "/input", MountAccess::ReadOnly),
        mount("usr", "/usr", MountAccess::ReadOnly),
        mount("lib", "/lib", MountAccess::ReadOnly),
        mount("lib64", "/lib64", MountAccess::ReadOnly),
    ];
    for (index, directory) in libraries.iter().enumerate() {
        let guest = directory.to_string_lossy();
        mounts.push(mount(&format!("lib{index}"), &guest, MountAccess::ReadOnly));
    }
    let policy =
        SandboxPolicy::new(required(), mounts, limits()).map_err(|error| error.to_string())?;
    SandboxRequest::new(program, argv, SealedBindings::empty(), Vec::new(), policy)
        .map_err(|error| error.to_string())
}

fn extra_libraries(binary: &Path) -> Result<Vec<PathBuf>, String> {
    let mut extra = Vec::new();
    for directory in library_dirs(binary)? {
        let text = directory.to_string_lossy();
        let covered = text == "/usr"
            || text.starts_with("/usr/")
            || text == "/lib"
            || text.starts_with("/lib/")
            || text == "/lib64"
            || text.starts_with("/lib64/");
        if !covered {
            extra.push(directory);
        }
    }
    Ok(extra)
}

fn library_dirs(binary: &Path) -> Result<Vec<PathBuf>, String> {
    let output = Command::new("ldd")
        .arg(binary)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "ldd exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut seen = BTreeSet::new();
    let mut dirs = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("linux-vdso") {
            continue;
        }
        if line.contains("not found") {
            return Err(format!("proof binary is missing a library: {line}"));
        }
        let path = if let Some((_, rest)) = line.split_once(" => ") {
            rest.split_whitespace().next().unwrap_or("")
        } else {
            line.split_whitespace().next().unwrap_or("")
        };
        if !path.starts_with('/') {
            continue;
        }
        let parent = Path::new(path)
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .ok_or_else(|| format!("library has no directory: {path}"))?;
        if parent == Path::new("/") {
            return Err(format!("library directory is the host root: {path}"));
        }
        if seen.insert(parent.to_path_buf()) {
            dirs.push(parent.to_path_buf());
        }
    }
    if dirs.is_empty() {
        return Err("proof binary exposes no library directories".to_owned());
    }
    Ok(dirs)
}

fn mount(source: &str, guest: &str, access: MountAccess) -> SandboxMount {
    SandboxMount {
        source: source.to_owned(),
        guest_path: guest.to_owned(),
        access,
    }
}

fn limits() -> SandboxLimits {
    SandboxLimits {
        cpu_seconds: 60,
        memory_bytes: 8 * 1024 * 1024 * 1024,
        wall_time_ms: 120_000,
        process_count: 64,
        file_count: 64,
        file_bytes: 16 * 1024 * 1024,
        output_bytes: 1024 * 1024,
        stdin_bytes: 1,
    }
}

fn required() -> Vec<(SandboxControl, SandboxRequirement)> {
    [
        SandboxControl::Network,
        SandboxControl::Mounts,
        SandboxControl::Root,
        SandboxControl::Environment,
        SandboxControl::Identity,
        SandboxControl::Cpu,
        SandboxControl::Memory,
        SandboxControl::WallTime,
        SandboxControl::ProcessCount,
        SandboxControl::FileCount,
        SandboxControl::FileBytes,
        SandboxControl::Output,
        SandboxControl::Stdin,
        SandboxControl::ProcessTree,
    ]
    .into_iter()
    .map(|control| (control, SandboxRequirement::Required))
    .collect()
}

#[cfg(any(test, feature = "test-support"))]
mod tests {
    use std::fs;
    use std::path::Path;

    #[test]
    #[ignore = "catalog selection record names the proof binary"]
    fn the_ubuntu_worker_runs_the_catalog_proof() {
        let path = std::env::var("LC06_SELECTED_PROOF").expect("LC06_SELECTED_PROOF");
        let text = fs::read_to_string(&path).expect("selection record");
        let selected = line(&text, "SELECTED");
        let deck = line(&text, "DECK");
        let changed_line = line(&text, "CHANGED");
        let filter = line(&text, "FILTER");
        let exe = line(&text, "EXE");
        let proof_bin = Path::new(&exe);
        assert!(proof_bin.is_file(), "proof binary {exe}");
        let work = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/lc06-conclusion-23");
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).expect("work directory");
        let body = "stable line";
        let sealed = super::run_proof(
            work.as_path(),
            proof_bin,
            &filter,
            &selected,
            &selected,
            body,
        )
        .expect("sealed launch");
        assert_eq!(sealed.launcher_id, super::WORKER);
        assert_eq!(
            sealed.exit_code, 0,
            "stdout {} stderr {}",
            sealed.stdout, sealed.stderr
        );
        assert!(sealed.stdout.contains(&deck), "stdout {}", sealed.stdout);
        assert!(sealed.stdout.contains(body), "stdout {}", sealed.stdout);
        let changed = format!("{selected}\nchanged");
        let failed = super::run_proof(
            work.as_path(),
            proof_bin,
            &filter,
            &changed,
            &selected,
            body,
        )
        .expect("changed launch");
        assert_eq!(failed.launcher_id, super::WORKER);
        assert_eq!(
            failed.exit_code, 9,
            "stdout {} stderr {}",
            failed.stdout, failed.stderr
        );
        assert!(
            failed.stdout.contains(&changed_line),
            "stdout {}",
            failed.stdout
        );
        println!("launcher {}", sealed.launcher_id);
        println!("sealed_exit {}", sealed.exit_code);
        println!("sealed_stdout {}", sealed.stdout);
        println!("changed_exit {}", failed.exit_code);
        println!("changed_stdout {}", failed.stdout);
        let _ = fs::remove_dir_all(&work);
    }

    fn line(text: &str, key: &str) -> String {
        let prefix = format!("{key} ");
        text.lines()
            .find_map(|row| row.strip_prefix(&prefix).map(str::to_owned))
            .unwrap_or_else(|| panic!("missing {key}"))
    }
}
