// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runs one sealed proof and one changed proof through the Ubuntu worker.
//!
//! Arguments are the work directory and the proof program. The work directory
//! holds `program`, `changed`, and `body`.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::exit;

use sim_platform_ubuntu_pc::launch_catalog_proof;

fn main() {
    let mut args = env::args().skip(1);
    let Some(first) = args.next() else {
        fail("work directory is missing");
    };
    if first == "--serve" {
        let Some(proof) = args.next() else {
            fail("proof program is missing");
        };
        let Some(root) = args.next() else {
            fail("work directory is missing");
        };
        serve(&PathBuf::from(proof), &PathBuf::from(root));
    }
    let Some(proof) = args.next() else {
        fail("proof program is missing");
    };
    let work = PathBuf::from(first);
    let proof = PathBuf::from(proof);
    let program = read(&work, "program");
    let changed = read(&work, "changed");
    let body = read(&work, "body");
    let sealed = launch(&work.join("sealed-run"), &proof, &program, &program, &body)
        .unwrap_or_else(|error| fail(&error));
    let altered = launch(&work.join("changed-run"), &proof, &changed, &program, &body)
        .unwrap_or_else(|error| fail(&error));
    if sealed.launcher_id != altered.launcher_id {
        fail("launcher identity changed between runs");
    }
    write(&work, "sealed.out", &sealed.stdout);
    write(&work, "changed.out", &altered.stdout);
    println!("LAUNCHER {}", sealed.launcher_id);
    println!("SEALED {}", sealed.exit_code);
    println!("CHANGED {}", altered.exit_code);
}

fn launch(
    work: &std::path::Path,
    proof: &std::path::Path,
    program: &str,
    sealed: &str,
    body: &str,
) -> Result<sim_platform_ubuntu_pc::CatalogLaunch, String> {
    launch_catalog_proof(work, proof, program, sealed, body)
}

fn read(work: &std::path::Path, name: &str) -> String {
    fs::read_to_string(work.join(name)).unwrap_or_else(|error| fail(&format!("{name}: {error}")))
}

fn write(work: &std::path::Path, name: &str, text: &str) {
    if let Err(error) = fs::write(work.join(name), text) {
        fail(&format!("{name}: {error}"));
    }
}

fn serve(proof: &Path, root: &Path) -> ! {
    let mut input = BufReader::new(std::io::stdin());
    let mut stdout = std::io::stdout();
    let mut job = 0u64;
    loop {
        let line = match read_line(&mut input) {
            Ok(line) => line,
            Err(error) => respond_err(&mut stdout, &error),
        };
        if line.is_empty() || line == "END" {
            exit(0);
        }
        if line != "PROOF" {
            respond_err(&mut stdout, "request is not a proof");
        }
        let program = match read_blob(&mut input) {
            Ok(text) => text,
            Err(error) => respond_err(&mut stdout, &error),
        };
        let sealed = match read_blob(&mut input) {
            Ok(text) => text,
            Err(error) => respond_err(&mut stdout, &error),
        };
        let body = match read_blob(&mut input) {
            Ok(text) => text,
            Err(error) => respond_err(&mut stdout, &error),
        };
        job = job.saturating_add(1);
        let work = root.join(format!("job-{job}"));
        match launch(&work, proof, &program, &sealed, &body) {
            Ok(launch) => {
                let _ = fs::remove_dir_all(&work);
                let stdout_len = launch.stdout.len();
                if writeln!(stdout, "OK").is_err()
                    || writeln!(stdout, "{}", launch.launcher_id).is_err()
                    || writeln!(stdout, "{}", launch.exit_code).is_err()
                    || writeln!(stdout, "{stdout_len}").is_err()
                    || stdout.write_all(launch.stdout.as_bytes()).is_err()
                    || stdout.flush().is_err()
                {
                    exit(2);
                }
            }
            Err(error) => {
                let _ = fs::remove_dir_all(&work);
                respond_err(&mut stdout, &error);
            }
        }
    }
}

fn respond_err(stdout: &mut impl Write, detail: &str) -> ! {
    let _ = writeln!(stdout, "ERR");
    let _ = writeln!(stdout, "{}", detail.len());
    let _ = stdout.write_all(detail.as_bytes());
    let _ = stdout.flush();
    exit(2);
}

fn read_line(input: &mut impl BufRead) -> Result<String, String> {
    let mut line = String::new();
    let count = input
        .read_line(&mut line)
        .map_err(|error| format!("request: {error}"))?;
    if count == 0 {
        return Ok(String::new());
    }
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}

fn read_blob(input: &mut impl BufRead) -> Result<String, String> {
    let len: usize = read_line(input)?
        .parse()
        .map_err(|error| format!("length: {error}"))?;
    let mut bytes = vec![0; len];
    input
        .read_exact(&mut bytes)
        .map_err(|error| format!("body: {error}"))?;
    String::from_utf8(bytes).map_err(|error| format!("utf8: {error}"))
}

fn fail(detail: &str) -> ! {
    eprintln!("{detail}");
    exit(2);
}
