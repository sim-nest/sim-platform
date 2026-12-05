// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use std::os::unix::fs::symlink;

fn read_only(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
}

#[test]
fn only_bounded_single_link_read_only_regular_files_are_evidence() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("terminal.log");
    read_only(&file, b"exact\n");
    assert_eq!(read_stable_evidence_file(&file).unwrap(), b"exact\n");

    let writable = root.path().join("writable");
    std::fs::write(&writable, b"x").unwrap();
    assert!(read_stable_evidence_file(&writable).is_err());

    let linked = root.path().join("linked");
    symlink(&file, &linked).unwrap();
    assert!(read_stable_evidence_file(&linked).is_err());

    let hard = root.path().join("hard");
    std::fs::hard_link(&file, &hard).unwrap();
    assert!(read_stable_evidence_file(&file).is_err());

    let large = root.path().join("large");
    read_only(&large, &vec![0; MAX_EVIDENCE_FILE_BYTES + 1]);
    assert!(read_stable_evidence_file(&large).is_err());

    assert!(read_stable_evidence_file(Path::new("relative/terminal.log")).is_err());
    assert!(read_stable_evidence_file(&root.path().join("..").join("x")).is_err());
}

#[test]
fn identity_files_are_exactly_one_terminated_line() {
    let root = tempfile::tempdir().unwrap();
    for (name, bytes, ok) in [
        ("good", &b"sim-nv12.service\n"[..], true),
        ("unterminated", &b"sim-nv12.service"[..], false),
        ("two", &b"a\nb\n"[..], false),
        ("empty", &b"\n"[..], false),
        ("carriage", &b"a\r\n"[..], false),
    ] {
        let path = root.path().join(name);
        read_only(&path, bytes);
        assert_eq!(line(&path).is_ok(), ok, "{name}");
    }
}

/// The test specimen's declared members.
const TEST_LAYOUT: Layout = Layout {
    files: &["job"],
    journals: &["startup-journal"],
};

/// A specimen directory holding one read-only `job`.
fn specimen_dir(parent: &Path, name: &str, job: &[u8]) -> PathBuf {
    let directory = parent.join(name);
    std::fs::create_dir(&directory).unwrap();
    read_only(&directory.join("job"), job);
    std::fs::create_dir(directory.join("startup-journal")).unwrap();
    directory
}

/// Lets the change time move past the pinned one on coarse clocks.
fn tick() {
    std::thread::sleep(std::time::Duration::from_millis(20));
}

#[test]
fn an_unchanged_pinned_specimen_verifies() {
    let parent = tempfile::tempdir().unwrap();
    let directory = specimen_dir(parent.path(), "specimen", b"original");
    let job = pinned(&directory, &TEST_LAYOUT, |specimen| specimen.bytes("job")).unwrap();
    assert_eq!(job, b"original");
}

#[test]
fn a_directory_swapped_mid_verification_is_never_consumed_and_is_refused() {
    let parent = tempfile::tempdir().unwrap();
    let directory = specimen_dir(parent.path(), "specimen", b"original");
    specimen_dir(parent.path(), "substitute", b"substituted");
    let error = pinned(&directory, &TEST_LAYOUT, |specimen| {
        tick();
        std::fs::rename(&directory, parent.path().join("moved")).unwrap();
        std::fs::rename(parent.path().join("substitute"), &directory).unwrap();
        // Reads stay bound to the pinned directory, never the substitute.
        assert_eq!(specimen.bytes("job").unwrap(), b"original");
        assert_eq!(
            read_stable_evidence_file(&directory.join("job")).unwrap(),
            b"substituted"
        );
        Ok(())
    })
    .unwrap_err();
    assert!(
        error.to_string().contains("substituted or changed"),
        "{error}"
    );
}

#[test]
fn a_parent_swapped_mid_verification_is_refused() {
    let top = tempfile::tempdir().unwrap();
    let parent = top.path().join("parent");
    std::fs::create_dir(&parent).unwrap();
    let directory = specimen_dir(&parent, "specimen", b"original");
    let other = top.path().join("other");
    std::fs::create_dir(&other).unwrap();
    specimen_dir(&other, "specimen", b"substituted");
    let error = pinned(&directory, &TEST_LAYOUT, |specimen| {
        std::fs::rename(&parent, top.path().join("moved")).unwrap();
        std::fs::rename(&other, &parent).unwrap();
        assert_eq!(specimen.bytes("job").unwrap(), b"original");
        Ok(())
    })
    .unwrap_err();
    assert!(
        error.to_string().contains("substituted or changed"),
        "{error}"
    );
}

#[test]
fn a_file_exchanged_after_pinning_is_never_consumed_and_is_refused() {
    let parent = tempfile::tempdir().unwrap();
    let directory = specimen_dir(parent.path(), "specimen", b"original");
    for restore in [false, true] {
        let error = pinned(&directory, &TEST_LAYOUT, |specimen| {
            // A substitute takes the name after pinning, and may even be
            // swapped back: what is consumed is the pinned original.
            std::fs::rename(directory.join("job"), directory.join("job.original")).unwrap();
            read_only(&directory.join("job"), b"substituted");
            assert_eq!(specimen.bytes("job").unwrap(), b"original");
            if restore {
                std::fs::rename(directory.join("job.original"), directory.join("job")).unwrap();
            }
            Ok(())
        })
        .unwrap_err();
        assert!(
            error.to_string().contains("evidence file job changed"),
            "{restore}: {error}"
        );
        if !restore {
            std::fs::remove_file(directory.join("job")).unwrap();
            std::fs::rename(directory.join("job.original"), directory.join("job")).unwrap();
        }
    }
}

#[test]
fn a_journal_is_imported_whole_before_any_verification() {
    use crate::journal_snapshot::tests::fixture::{export_fixture, fixture};
    let parent = tempfile::tempdir().unwrap();
    let directory = specimen_dir(parent.path(), "specimen", b"original");
    let journal = directory.join("startup-journal");
    let (port, _) = fixture();
    export_fixture(&port, &[], &journal);
    let error = pinned(&directory, &TEST_LAYOUT, |specimen| {
        // Every member of the journal is exchanged away after pinning:
        // the snapshot consumed is still the complete one imported then.
        let moved = parent.path().join("moved-journal-members");
        std::fs::create_dir(&moved).unwrap();
        for entry in std::fs::read_dir(&journal).unwrap() {
            let entry = entry.unwrap();
            std::fs::rename(entry.path(), moved.join(entry.file_name())).unwrap();
        }
        let snapshot = specimen.journal("startup-journal").unwrap();
        assert_ne!(snapshot.entries(), []);
        Ok(())
    })
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("journal startup-journal changed"),
        "{error}"
    );
}

#[test]
fn an_undeclared_member_is_never_read() {
    let parent = tempfile::tempdir().unwrap();
    let directory = specimen_dir(parent.path(), "specimen", b"original");
    read_only(&directory.join("terminal.log"), b"log\n");
    let error = pinned(&directory, &TEST_LAYOUT, |specimen| {
        specimen.bytes("terminal.log")
    })
    .unwrap_err();
    assert!(error.to_string().contains("not declared"), "{error}");
}

#[test]
fn a_directory_moved_away_and_back_mid_verification_is_refused() {
    let parent = tempfile::tempdir().unwrap();
    let directory = specimen_dir(parent.path(), "specimen", b"original");
    let error = pinned(&directory, &TEST_LAYOUT, |_| {
        tick();
        std::fs::rename(&directory, parent.path().join("away")).unwrap();
        std::fs::rename(parent.path().join("away"), &directory).unwrap();
        Ok(())
    })
    .unwrap_err();
    assert!(
        error.to_string().contains("substituted or changed"),
        "{error}"
    );
}

#[test]
fn an_entry_or_journal_change_mid_verification_is_refused() {
    let parent = tempfile::tempdir().unwrap();
    let directory = specimen_dir(parent.path(), "specimen", b"original");
    let error = pinned(&directory, &TEST_LAYOUT, |_| {
        tick();
        read_only(&directory.join("extra"), b"x");
        Ok(())
    })
    .unwrap_err();
    assert!(
        error.to_string().contains("substituted or changed"),
        "{error}"
    );

    let journal = directory.join("startup-journal");
    let error = pinned(&directory, &TEST_LAYOUT, |_| {
        tick();
        std::fs::write(journal.join("entry"), b"x").unwrap();
        Ok(())
    })
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("journal startup-journal changed"),
        "{error}"
    );
}

#[test]
fn authoritative_evidence_admits_only_a_content_pinned_installed_job() {
    let (unpinned, _, _) = crate::administrative_installation::test_lifecycle_job(
        evidence_exec::OutputContract::new([0], vec![]).unwrap(),
    );
    let error = require_content_pinned_job(&unpinned).unwrap_err();
    assert!(error.to_string().contains("content-pinned"), "{error}");
    assert!(require_content_pinned_job(b"not a job").is_err());
}

/// Every recorded provider-bound member as an ordinary read-only copy.
fn recorded_specimen(parent: &Path) -> PathBuf {
    let directory = parent.join("before-acknowledgement");
    std::fs::create_dir(&directory).unwrap();
    for name in RECORDED_PROVIDER_BOUND.files {
        read_only(&directory.join(name), name.as_bytes());
    }
    directory
}

#[test]
fn the_recorded_provider_bound_specimen_reads_only_single_link_copies() {
    let parent = tempfile::tempdir().unwrap();
    let directory = recorded_specimen(parent.path());
    // Complete ordinary copies reach the owner verifier, which refuses
    // this job as not content-pinned.
    let error = verify_recorded_provider_bound_specimen_directory(&directory).unwrap_err();
    assert_ne!(error.kind(), io::ErrorKind::NotFound, "{error}");
    assert!(!error.to_string().contains("single-link"), "{error}");
    assert_eq!(
        error.to_string(),
        require_content_pinned_job(b"job").unwrap_err().to_string()
    );

    // A hard-linked member, for example an installation linked out of a
    // live root, is refused before any semantic verification.
    for name in RECORDED_PROVIDER_BOUND.files {
        let alias = parent.path().join("alias");
        std::fs::hard_link(directory.join(name), &alias).unwrap();
        let error = verify_recorded_provider_bound_specimen_directory(&directory).unwrap_err();
        assert!(error.to_string().contains("single-link"), "{name}: {error}");
        std::fs::remove_file(alias).unwrap();
    }

    // A writable copy is refused.
    let plan = directory.join("service-start-plan");
    std::fs::set_permissions(&plan, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = verify_recorded_provider_bound_specimen_directory(&directory).unwrap_err();
    assert!(error.to_string().contains("read-only"), "{error}");
    std::fs::set_permissions(&plan, std::fs::Permissions::from_mode(0o444)).unwrap();

    // Crash before publication: the collector never emitted its record.
    std::fs::remove_file(directory.join("live-observation")).unwrap();
    let error = verify_recorded_provider_bound_specimen_directory(&directory).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
}

#[test]
fn the_provider_bound_class_is_not_a_plain_specimen() {
    let root = tempfile::tempdir().unwrap();
    read_only(&root.path().join("job"), b"job");
    read_only(&root.path().join("terminal.log"), b"log\n");
    let error = verify_native_specimen_directory(
        root.path(),
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement,
    )
    .unwrap_err();
    assert!(error.to_string().contains("provider-bound"));
}
