// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cold native proof through the admitted bubblewrap launcher.
//!
//! Each sealed conclusion is one proof leaf. The cold pass launches every
//! leaf with reuse disabled. Those launcher receipts are the denominator.
//! A later delta reuses a receipt only when the leaf's canonical inputs are
//! unchanged, and relaunches the leaf otherwise.

use sim_lib_exec::{
    ArgAtom, MountAccess, ProcessCancellation, ProgramRef, SandboxAttempt, SandboxControl,
    SandboxLauncher, SandboxLimits, SandboxMount, SandboxPolicy, SandboxRequest,
    SandboxRequirement, SealedBindings,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use super::BwrapLauncher;

const WORKER: &str = "platform/sandbox/ubuntu-bwrap";
const LEAVES: usize = 40;
const SEMANTIC_CHECK: &str = "pure-check semantic text is canonical and non-empty";
const PROOF_CHECK: &str = "pure-check proof-code-alpha binds the projected bytes";
const CHECKER_CHECK: &str = "pure-check checker-alpha binds the projected bytes";
const CHECK: &str = concat!(
    "if [ -e /etc/passwd ]; then exit 3; fi; ",
    "[ -f /input/body ] && [ -f /input/check ] || exit 4; ",
    "/usr/bin/gawk '{ sub(/^[ \\t]+/, \"\"); sub(/[ \\t]+$/, \"\"); ",
    "if (length($0) > 0) print }' /input/body > /work/trimmed || exit 5; ",
    "/usr/bin/busybox sort /work/trimmed > /work/sorted || exit 6; ",
    "[ -s /work/sorted ] || exit 7; ",
    "check=$(/usr/bin/gawk 'NR==1{ print; exit }' /input/check) || exit 8; ",
    "case \"$check\" in ",
    "\"pure-check semantic text is canonical and non-empty\") mark=\"canonical nonempty\";; ",
    "\"pure-check proof-code-alpha binds the projected bytes\") mark=\"alpha binds\";; ",
    "\"pure-check checker-alpha binds the projected bytes\") mark=\"checker binds\";; ",
    "*) exit 9;; esac; ",
    "printf '%s\\n%s\\n' \"$check\" \"$mark\" || exit 10; ",
    "/usr/bin/gawk '{ print }' /work/sorted || exit 11; ",
    "printf 'sandbox\\n'"
);

/// One delta compared with the cold worker receipts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeltaProof {
    /// Frozen delta name.
    pub delta: &'static str,
    /// Reused receipts over the cold denominator, in basis points.
    pub basis: u16,
    /// Leaves whose cold receipt was kept.
    pub reused: u64,
    /// Leaves launched again.
    pub rerun: u64,
    /// Order-only revision. One when any fact is order-only, otherwise zero.
    pub revision: u64,
    /// Reuse rows that disagree with the cold receipts.
    pub false_reuse: u64,
    /// Leaves launched again, in name order.
    pub rerun_leaves: Vec<String>,
    /// Relaunches that did not exercise the owning check.
    pub failed: Vec<String>,
}

/// Cold worker run and the six comparisons against its receipts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeProof {
    /// Launcher identity copied from the worker receipts.
    pub launcher_id: String,
    /// Sealed conclusions. This is the reuse denominator.
    pub denominator: u64,
    /// Cold checks that exercised their input.
    pub cold_launches: u64,
    /// Cold passes and relaunches attempted.
    pub attempted: u64,
    /// Attempts whose owning check exercised the input.
    pub successful: u64,
    /// Missing and failed proofs. Empty only when every attempt succeeded.
    pub failed: Vec<String>,
    /// False reuse across the six comparisons.
    pub false_reuse: u64,
    /// D1 through D6, in that order.
    pub rows: Vec<DeltaProof>,
}

/// Launches the sealed conclusions through [`BwrapLauncher`] and compares reuse.
///
/// # Errors
///
/// Returns an error when the worker is not the admitted launcher.
///
/// A leaf that does not complete stays in [`NativeProof::failed`]. The
/// remaining leaves still launch. A kept conclusion with no receipt counts
/// as false reuse.
pub fn execute_native_proof(work: &Path) -> Result<NativeProof, String> {
    let input = work.join("input");
    fs::create_dir_all(&input).map_err(|error| error.to_string())?;
    let launcher = worker(&input)?;
    if launcher.id() != WORKER {
        return Err("launcher is not the admitted worker".to_owned());
    }
    let mut cold = Vec::with_capacity(LEAVES);
    let mut failed = Vec::new();
    let mut attempted = 0u64;
    let mut successful = 0u64;
    for index in 1..=LEAVES {
        attempted = attempted.saturating_add(1);
        match launch_leaf(&launcher, &input, index, "cold") {
            Ok(receipt) => {
                successful = successful.saturating_add(1);
                cold.push(receipt);
            }
            Err(error) => failed.push(error),
        }
    }
    let cold_launches = successful;
    let mut rows = Vec::with_capacity(6);
    let mut false_reuse = 0u64;
    for delta in ["D1", "D2", "D3", "D4", "D5", "D6"] {
        let row = compare(&launcher, &input, delta, &cold)?;
        attempted = attempted.saturating_add(row.rerun);
        attempted = attempted.saturating_add(u64::try_from(row.failed.len()).unwrap_or(u64::MAX));
        successful = successful.saturating_add(row.rerun);
        false_reuse = false_reuse.saturating_add(row.false_reuse);
        failed.extend(row.failed.iter().cloned());
        rows.push(row);
    }
    Ok(NativeProof {
        launcher_id: WORKER.to_owned(),
        denominator: u64::try_from(LEAVES).unwrap_or(u64::MAX),
        cold_launches,
        attempted,
        successful,
        failed,
        false_reuse,
        rows,
    })
}

/// A reused receipt is false when its input changed or the cold launch did
/// not exercise that input.
#[must_use]
fn claim_is_false(reused: bool, changed: bool, exercised: bool) -> bool {
    reused && (changed || !exercised)
}

struct Receipt {
    name: String,
    canonical: String,
    check: String,
    exercised: bool,
    launcher_id: String,
}

fn compare(
    launcher: &BwrapLauncher,
    input: &Path,
    delta: &str,
    cold: &[Receipt],
) -> Result<DeltaProof, String> {
    let affected = affected(delta);
    let mut reused = 0u64;
    let mut rerun = Vec::new();
    let mut failed = Vec::new();
    let mut false_reuse = 0u64;
    let mut by_name = BTreeMap::new();
    for receipt in cold {
        by_name.entry(receipt.name.as_str()).or_insert(receipt);
    }
    for index in 1..=LEAVES {
        let name = leaf_name(index);
        let Some(prior) = by_name.get(name.as_str()).copied() else {
            if affected.contains(&name) {
                if let Err(error) =
                    account_relaunch(launcher, input, index, delta, &name, &mut rerun)
                {
                    failed.push(error);
                }
            } else {
                reused = reused.saturating_add(1);
                false_reuse = false_reuse.saturating_add(1);
            }
            continue;
        };
        let delta_body = pack(index, delta);
        let inputs_changed = canonical(&prior.canonical) != canonical(&delta_body);
        if inputs_changed != affected.contains(&name) {
            false_reuse = false_reuse.saturating_add(1);
        }
        if inputs_changed {
            if let Err(error) = account_relaunch(launcher, input, index, delta, &name, &mut rerun) {
                failed.push(error);
            }
        } else {
            reused = reused.saturating_add(1);
            let wrong_check = prior.check != owning_check(index);
            if claim_is_false(true, inputs_changed, prior.exercised)
                || prior.launcher_id != WORKER
                || wrong_check
            {
                false_reuse = false_reuse.saturating_add(1);
            }
        }
    }
    let denominator = u64::try_from(LEAVES).unwrap_or(u64::MAX);
    Ok(DeltaProof {
        delta: static_delta(delta)?,
        basis: basis(reused, denominator),
        reused,
        rerun: u64::try_from(rerun.len()).unwrap_or(u64::MAX),
        revision: revision(delta),
        false_reuse,
        rerun_leaves: rerun,
        failed,
    })
}

fn owning_check(index: usize) -> &'static str {
    match scenario(index) {
        Some("change/proof-code-alpha") => PROOF_CHECK,
        Some("change/checker-alpha") => CHECKER_CHECK,
        _ => SEMANTIC_CHECK,
    }
}

fn check_mark(check: &str) -> &'static str {
    match check {
        PROOF_CHECK => "alpha binds",
        CHECKER_CHECK => "checker binds",
        SEMANTIC_CHECK => "canonical nonempty",
        _ => "unknown check",
    }
}

fn expected_stdout(check: &str, body: &str) -> String {
    let image = canonical(body);
    format!("{check}\n{}\n{image}sandbox\n", check_mark(check))
}

fn launch_leaf(
    launcher: &BwrapLauncher,
    input: &Path,
    index: usize,
    delta: &str,
) -> Result<Receipt, String> {
    let body = pack(index, delta);
    let check = owning_check(index);
    let name = leaf_name(index);
    fs::write(input.join("body"), &body).map_err(|error| error.to_string())?;
    fs::write(input.join("check"), check).map_err(|error| error.to_string())?;
    let request = request()?;
    let (launcher_id, stdout, stderr) =
        match launcher.launch(&request, &ProcessCancellation::default()) {
            SandboxAttempt::Completed(result)
                if result.exit_code == 0 && result.report.launcher == WORKER =>
            {
                (result.report.launcher, result.stdout, result.stderr)
            }
            SandboxAttempt::Completed(result) => {
                return Err(format!(
                    "leaf {name} check {check} exit {} stderr {}",
                    result.exit_code,
                    String::from_utf8_lossy(&result.stderr)
                ));
            }
            SandboxAttempt::Refused(refusal) | SandboxAttempt::Unknown(refusal) => {
                return Err(format!("leaf {name} check {check} {}", refusal.reason));
            }
            SandboxAttempt::Stopped(report) => {
                return Err(format!("leaf {name} check {check} {}", report.cleanup));
            }
        };
    let text = String::from_utf8_lossy(&stdout);
    let exercised = text == expected_stdout(check, &body);
    if !exercised {
        return Err(format!(
            "leaf {name} check {check} was not exercised: stdout {text} stderr {}",
            String::from_utf8_lossy(&stderr)
        ));
    }
    Ok(Receipt {
        name,
        canonical: body,
        check: check.to_owned(),
        exercised,
        launcher_id,
    })
}

fn account_relaunch(
    launcher: &BwrapLauncher,
    input: &Path,
    index: usize,
    delta: &str,
    name: &str,
    rerun: &mut Vec<String>,
) -> Result<(), String> {
    let next = launch_leaf(launcher, input, index, delta)?;
    if next.name != name
        || !next.exercised
        || next.launcher_id != WORKER
        || next.check != owning_check(index)
    {
        return Err(format!("leaf {name} did not reach the worker"));
    }
    rerun.push(name.to_owned());
    Ok(())
}

fn static_delta(delta: &str) -> Result<&'static str, String> {
    match delta {
        "D1" => Ok("D1"),
        "D2" => Ok("D2"),
        "D3" => Ok("D3"),
        "D4" => Ok("D4"),
        "D5" => Ok("D5"),
        "D6" => Ok("D6"),
        _ => Err(format!("unknown delta {delta}")),
    }
}

fn worker(input: &Path) -> Result<BwrapLauncher, String> {
    let shell = ProgramRef::new("shell").map_err(|error| error.to_string())?;
    Ok(BwrapLauncher::new(
        "/usr/bin/bwrap".into(),
        "/usr/bin/prlimit".into(),
        std::collections::BTreeMap::from([(shell, "/bin/sh".into())]),
        std::collections::BTreeMap::from([
            ("input".into(), input.to_path_buf()),
            ("usr".into(), "/usr".into()),
            ("lib".into(), "/lib".into()),
            ("lib64".into(), "/lib64".into()),
        ]),
    ))
}

fn request() -> Result<SandboxRequest, String> {
    let program = ProgramRef::new("shell").map_err(|error| error.to_string())?;
    let argv = vec![
        ArgAtom::new("-c").map_err(|error| error.to_string())?,
        ArgAtom::new(CHECK).map_err(|error| error.to_string())?,
    ];
    let mounts = vec![
        mount("input", "/input", MountAccess::ReadOnly),
        mount("usr", "/usr", MountAccess::ReadOnly),
        mount("lib", "/lib", MountAccess::ReadOnly),
        mount("lib64", "/lib64", MountAccess::ReadOnly),
    ];
    let policy =
        SandboxPolicy::new(required(), mounts, limits()).map_err(|error| error.to_string())?;
    SandboxRequest::new(program, argv, SealedBindings::empty(), Vec::new(), policy)
        .map_err(|error| error.to_string())
}

fn mount(source: &str, guest: &str, access: MountAccess) -> SandboxMount {
    SandboxMount {
        source: source.to_owned(),
        guest_path: guest.to_owned(),
        access,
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

fn limits() -> SandboxLimits {
    SandboxLimits {
        cpu_seconds: 2,
        memory_bytes: 64 * 1024 * 1024,
        wall_time_ms: 10_000,
        process_count: 32,
        file_count: 8,
        file_bytes: 1024 * 1024,
        output_bytes: 4096,
        stdin_bytes: 1,
    }
}

fn affected(delta: &str) -> BTreeSet<String> {
    let mut leaves = BTreeSet::new();
    for fact in changed_facts(delta) {
        for index in 1..=LEAVES {
            if leaf_facts(index).iter().any(|name| name == &fact) {
                leaves.insert(leaf_name(index));
            }
        }
    }
    leaves
}

fn changed_facts(delta: &str) -> Vec<String> {
    fact_names()
        .into_iter()
        .filter(|fact| canonical(&baseline(fact)) != canonical(&postimage(delta, fact)))
        .collect()
}

fn revision(delta: &str) -> u64 {
    u64::from(fact_names().iter().any(|fact| order_only(fact, delta)))
}

fn order_only(fact: &str, delta: &str) -> bool {
    let before = trimmed(&baseline(fact));
    let after = trimmed(&postimage(delta, fact));
    if before == after {
        return false;
    }
    let mut left = before;
    let mut right = after;
    left.sort();
    right.sort();
    left == right
}

fn trimmed(raw: &str) -> Vec<String> {
    raw.split('\n')
        .map(|line| line.trim_matches(|c: char| c == ' ' || c == '\t'))
        .map(str::to_owned)
        .collect()
}

fn pack(index: usize, delta: &str) -> String {
    let mut body = String::new();
    for fact in leaf_facts(index) {
        let text = if delta == "cold" {
            baseline(&fact)
        } else {
            postimage(delta, &fact)
        };
        body.push_str(&text);
        body.push('\n');
    }
    body
}

fn canonical(raw: &str) -> String {
    let mut lines = raw
        .split('\n')
        .map(|line| line.trim_matches(|c: char| c == ' ' || c == '\t'))
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    lines.sort();
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn leaf_facts(index: usize) -> Vec<String> {
    let mut facts = vec![format!("stable/{index:02}")];
    if let Some(fact) = scenario(index) {
        facts.push(fact.to_owned());
    }
    facts
}

fn scenario(index: usize) -> Option<&'static str> {
    match index {
        1 | 2 => Some("change/private-implementation"),
        3..=10 => Some("change/public-api"),
        11..=13 => Some("change/head-a"),
        14..=16 => Some("change/head-b"),
        17..=19 => Some("change/head-c"),
        20..=22 => Some("change/control-pins"),
        23 | 24 => Some("change/proof-code-alpha"),
        25 | 26 => Some("change/checker-alpha"),
        _ => None,
    }
}

fn fact_names() -> Vec<String> {
    let mut names: Vec<String> = (1..=LEAVES)
        .map(|index| format!("stable/{index:02}"))
        .collect();
    names.extend(
        [
            "change/private-implementation",
            "change/public-api",
            "change/head-a",
            "change/head-b",
            "change/head-c",
            "change/control-pins",
            "change/proof-code-alpha",
            "change/checker-alpha",
            "change/dormant",
            "present/order",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    names
}

fn baseline(fact: &str) -> String {
    if fact == "present/order" {
        "beta\nalpha".to_owned()
    } else {
        format!("baseline {fact}")
    }
}

fn postimage(delta: &str, fact: &str) -> String {
    let base = baseline(fact);
    match (delta, fact) {
        ("D1", "stable/40") => format!("{base} "),
        ("D2", "change/private-implementation") => "edited private implementation".to_owned(),
        ("D3", "change/public-api") => "edited public api".to_owned(),
        ("D4", "change/head-a" | "change/head-b" | "change/head-c" | "change/control-pins") => {
            format!("edited {fact}")
        }
        ("D5", "change/proof-code-alpha" | "change/checker-alpha") => format!("edited {fact}"),
        ("D6", "present/order") => "alpha\nbeta".to_owned(),
        _ => base,
    }
}

fn leaf_name(index: usize) -> String {
    format!("conclusion/{index:02}")
}

fn basis(reused: u64, denominator: u64) -> u16 {
    if denominator == 0 || reused > denominator {
        return 0;
    }
    let points = reused.saturating_mul(10_000) / denominator;
    u16::try_from(points).unwrap_or(10_000)
}

#[cfg(any(test, feature = "test-support"))]
mod tests {
    use super::{LEAVES, WORKER, claim_is_false, execute_native_proof, scenario};

    #[test]
    fn a_named_gap_counts_one_false_reuse() {
        let input = std::path::Path::new("/unused");
        let launcher = super::worker(input).unwrap();
        let cold: Vec<super::Receipt> = (1..=LEAVES)
            .filter(|index| *index != 39)
            .map(|index| super::Receipt {
                name: super::leaf_name(index),
                canonical: super::pack(index, "cold"),
                check: super::owning_check(index).to_owned(),
                exercised: true,
                launcher_id: WORKER.to_owned(),
            })
            .collect();
        let row = super::compare(&launcher, input, "D1", &cold).unwrap();
        assert_eq!(row.false_reuse, 1);
        assert_eq!(row.rerun, 0);
    }

    #[test]
    fn a_failed_relaunch_is_not_reported() {
        let input = std::path::Path::new("/unused");
        let launcher = super::worker(input).unwrap();
        let cold: Vec<super::Receipt> = (1..=LEAVES)
            .map(|index| super::Receipt {
                name: super::leaf_name(index),
                canonical: super::pack(index, "cold"),
                check: super::owning_check(index).to_owned(),
                exercised: true,
                launcher_id: WORKER.to_owned(),
            })
            .collect();
        let row = super::compare(&launcher, input, "D2", &cold).unwrap();
        assert_eq!(row.rerun, 0);
        assert_eq!(row.failed.len(), 2);
    }

    #[test]
    fn a_missing_cold_receipt_is_false_reuse() {
        let input = std::path::Path::new("/unused");
        let launcher = super::worker(input).unwrap();
        let cold: Vec<super::Receipt> = (1..LEAVES)
            .map(|index| super::Receipt {
                name: super::leaf_name(index),
                canonical: super::pack(index, "cold"),
                check: super::owning_check(index).to_owned(),
                exercised: true,
                launcher_id: WORKER.to_owned(),
            })
            .collect();
        let row = super::compare(&launcher, input, "D1", &cold).unwrap();
        assert_eq!(row.false_reuse, 1);
        assert_eq!(row.rerun, 0);
    }

    #[test]
    fn a_reused_changed_input_is_false_reuse() {
        assert!(claim_is_false(true, true, true));
        assert!(claim_is_false(true, false, false));
        assert!(!claim_is_false(false, true, true));
        assert!(!claim_is_false(true, false, true));
    }

    #[test]
    fn cold_native_proof_uses_the_admitted_worker() {
        let work =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/lc06-native-proof");
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).unwrap();
        let proof = execute_native_proof(&work).unwrap();
        let _ = std::fs::remove_dir_all(&work);
        assert!(
            proof.failed.is_empty(),
            "attempted {} successful {} failed {:?}",
            proof.attempted,
            proof.successful,
            proof.failed
        );
        assert_eq!(proof.launcher_id, WORKER);
        assert_eq!(proof.denominator, u64::try_from(LEAVES).unwrap());
        assert_eq!(proof.cold_launches, proof.denominator);
        assert_eq!(proof.attempted, 66);
        assert_eq!(proof.successful, proof.attempted);
        assert_eq!(proof.false_reuse, 0);
        assert_eq!(proof.rows.len(), 6);
        let d1 = &proof.rows[0];
        assert_eq!(d1.delta, "D1");
        assert_eq!(d1.basis, 10_000);
        assert_eq!(d1.rerun, 0);
        assert_eq!(d1.revision, 0);
        assert_eq!(proof.rows[1].basis, 9_500);
        assert_eq!(proof.rows[2].basis, 8_000);
        assert_eq!(proof.rows[3].basis, 7_000);
        assert_eq!(proof.rows[4].basis, 9_000);
        assert_eq!(proof.rows[5].basis, 10_000);
        assert_eq!(proof.rows[5].revision, 1);
        assert_eq!(proof.rows[5].rerun, 0);
        assert_eq!(expected_rerun(2), proof.rows[1].rerun_leaves);
        assert_eq!(expected_rerun(3), proof.rows[2].rerun_leaves);
        assert_eq!(expected_rerun(4), proof.rows[3].rerun_leaves);
        assert_eq!(expected_rerun(5), proof.rows[4].rerun_leaves);
        assert!(proof.rows.iter().all(|row| row.false_reuse == 0));
    }

    fn expected_rerun(delta: usize) -> Vec<String> {
        let fact = match delta {
            2 => Some("change/private-implementation"),
            _ => None,
        };
        (1..=LEAVES)
            .filter(|index| match delta {
                2 => scenario(*index) == fact,
                3 => scenario(*index) == Some("change/public-api"),
                5 => matches!(
                    scenario(*index),
                    Some("change/proof-code-alpha" | "change/checker-alpha")
                ),
                4 => matches!(
                    scenario(*index),
                    Some(
                        "change/head-a" | "change/head-b" | "change/head-c" | "change/control-pins"
                    )
                ),
                _ => false,
            })
            .map(|index| format!("conclusion/{index:02}"))
            .collect()
    }
}
