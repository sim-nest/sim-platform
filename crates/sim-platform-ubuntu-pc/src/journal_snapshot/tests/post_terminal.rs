// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use rustix::fs::{Mode, open};
use sim_kernel::{Datum, Symbol};
use sim_lib_journal::{JournalEntry, JournalObject};
use sim_storage_port::{HostDirPort, NeverCancel};
use std::{fs, os::unix::fs::symlink, path::Path};

#[test]
fn post_terminal_evidence_binds_real_archives_quota_selection_and_complete_log() {
    let roots = [Root::new(), Root::new()];
    for root in &roots {
        let (port, _) = fixture();
        export_fixture(&port, &[], &root.0);
    }
    let archives = roots
        .each_ref()
        .map(|root| archive_journal_snapshot(&File::open(&root.0).unwrap(), OUTPUT_BYTES).unwrap());
    let identities = archives
        .each_ref()
        .map(VerifiedJournalArchive::source_identity);
    assert_ne!(identities[0], identities[1]);
    assert_eq!(identities[0].0, identities[1].0);
    let (startup, final_volume) = observer_values(identities);
    let bytes = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &startup,
        &final_volume,
        &archives,
    )
    .unwrap();
    let verified = crate::verify_post_terminal_payload(&bytes).unwrap();
    assert_eq!(verified.bytes(), bytes);
    assert_eq!(verified.archives()[0].source_identity(), identities[0]);
    assert_eq!(verified.archives()[1].source_identity(), identities[1]);
    assert_eq!(verified.archives()[0].snapshot(), archives[0].snapshot());

    let log = completed_observer_log(&startup, &bytes);
    assert_completed_observer_identity(&log, &bytes);
    assert_post_terminal_substitutions_refuse(&startup, &final_volume, &archives, &log, &bytes);
    assert_wrong_owner_quota_and_scope_refuse(&startup, &final_volume, &archives);
    assert_service_boot_differs_from_the_query(&startup, &final_volume, &archives);
    assert_query_member_is_not_the_main_process(&startup, &final_volume, &archives);
    assert_query_task_count_differs_from_members(&startup, &final_volume, &archives);
    assert_query_populated_differs_from_the_task_count(&startup, &final_volume, &archives);
    assert_query_current_swap_exceeds_its_limit(&startup, &final_volume, &archives);
    assert_query_clock_nanoseconds_are_not_a_remainder(&startup, &final_volume, &archives);
    assert_query_kernel_objects_are_not_distinct(&startup, &final_volume, &archives);
    assert_query_clock_namespace_aliases_a_domain_object(&startup, &final_volume, &archives);
    assert_volume_image_aliases_the_configuration(&startup, &final_volume, &archives);
    assert_system_manager_started_after_the_main_process(&startup, &final_volume, &archives);
    assert_service_main_process_is_the_system_manager(&startup, &final_volume, &archives);
}

fn assert_service_main_process_is_the_system_manager(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut same = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(evidence_field_mut(&mut same, "service"), "main-process"),
        "pid",
    ) = Datum::String("1".into());
    *evidence_field_mut(evidence_field_mut(&mut same, "inputs"), "pid") = Datum::String("1".into());
    *evidence_field_mut(
        evidence_field_mut(evidence_field_mut(&mut same, "query"), "inputs"),
        "pid",
    ) = Datum::String("1".into());
    *evidence_field_mut(evidence_field_mut(&mut same, "query"), "members") =
        Datum::List(vec![Datum::String("1".into())]);
    let Err(error) =
        crate::post_terminal_evidence::encode_post_terminal_evidence(&same, final_volume, archives)
    else {
        panic!("service main process that is the system manager was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("service main process is the system manager"),
        "{error}"
    );
}

fn assert_system_manager_started_after_the_main_process(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut later = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(
            evidence_field_mut(evidence_field_mut(&mut later, "service"), "manager"),
            "process",
        ),
        "start-ticks",
    ) = Datum::String("56".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &later,
        final_volume,
        archives,
    ) else {
        panic!("system manager starting after the service main process was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("system manager started after the service main process"),
        "{error}"
    );
}

fn assert_volume_image_aliases_the_configuration(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut aliased = startup.clone();
    *evidence_field_mut(evidence_field_mut(&mut aliased, "volume"), "image") = object(1, 10);
    let mut aliased_final = final_volume.clone();
    *evidence_field_mut(&mut aliased_final, "image") = object(1, 10);
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &aliased,
        &aliased_final,
        archives,
    ) else {
        panic!("observer volume image aliasing the configuration was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("startup volume kernel objects are not distinct"),
        "{error}"
    );
}

fn assert_service_boot_differs_from_the_query(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut wrong_boot = startup.clone();
    *evidence_field_mut(evidence_field_mut(&mut wrong_boot, "service"), "boot") =
        Datum::String("33333333-3333-3333-3333-333333333333".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_boot,
        final_volume,
        archives,
    ) else {
        panic!("service boot differing from the observer query boot was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("observer query boot differs from the service boot"),
        "{error}"
    );
}

fn assert_query_member_is_not_the_main_process(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut wrong_member = startup.clone();
    *evidence_field_mut(evidence_field_mut(&mut wrong_member, "query"), "members") =
        Datum::List(vec![Datum::String("46".into())]);
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_member,
        final_volume,
        archives,
    ) else {
        panic!("observer query member differing from the service main process was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("service main process is not an observer query member"),
        "{error}"
    );
}

fn assert_query_task_count_differs_from_members(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut wrong_count = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(&mut wrong_count, "query"),
        "current-tasks",
    ) = Datum::String("2".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_count,
        final_volume,
        archives,
    ) else {
        panic!("observer query task count differing from its members was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("observer query task count differs from its members"),
        "{error}"
    );
}

fn assert_query_populated_differs_from_the_task_count(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut wrong_populated = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(&mut wrong_populated, "query"),
        "populated",
    ) = Datum::Bool(false);
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_populated,
        final_volume,
        archives,
    ) else {
        panic!("observer query populated flag differing from its task count was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("observer query populated flag differs from its task count"),
        "{error}"
    );
}

fn assert_query_current_swap_exceeds_its_limit(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut wrong_swap = startup.clone();
    *evidence_field_mut(evidence_field_mut(&mut wrong_swap, "query"), "current-swap") =
        Datum::String("1".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_swap,
        final_volume,
        archives,
    ) else {
        panic!("observer query current swap above its limit was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("startup domain current use exceeds its limit"),
        "{error}"
    );
}

fn assert_query_clock_namespace_aliases_a_domain_object(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut aliased = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(evidence_field_mut(&mut aliased, "query"), "clock"),
        "time-namespace-device",
    ) = Datum::String("1".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &aliased,
        final_volume,
        archives,
    ) else {
        panic!("observer clock namespace aliasing a domain object was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("startup domain kernel objects are not distinct"),
        "{error}"
    );
}

fn assert_query_kernel_objects_are_not_distinct(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut aliased = startup.clone();
    *evidence_field_mut(evidence_field_mut(&mut aliased, "query"), "pid-namespace") = object(1, 5);
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &aliased,
        final_volume,
        archives,
    ) else {
        panic!("observer query kernel objects that alias were admitted");
    };
    assert!(
        error
            .to_string()
            .contains("startup domain kernel objects are not distinct"),
        "{error}"
    );
}

fn assert_query_clock_nanoseconds_are_not_a_remainder(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut wrong_clock = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(evidence_field_mut(&mut wrong_clock, "query"), "clock"),
        "offset-nanoseconds",
    ) = Datum::String("1000000000".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_clock,
        final_volume,
        archives,
    ) else {
        panic!("observer query clock nanoseconds of one second were admitted");
    };
    assert!(
        error
            .to_string()
            .contains("clock offset nanoseconds are not a subsecond remainder"),
        "{error}"
    );
}

fn assert_wrong_owner_quota_and_scope_refuse(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) {
    let mut wrong_owner = startup.clone();
    let mut wrong_volume = final_volume.clone();
    *evidence_field_mut(
        evidence_field_mut(evidence_field_mut(&mut wrong_owner, "volume"), "selection"),
        "project",
    ) = Datum::String("2".into());
    *evidence_field_mut(
        evidence_field_mut(&mut wrong_volume, "selection"),
        "project",
    ) = Datum::String("2".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_owner,
        &wrong_volume,
        archives,
    ) else {
        panic!("wrong-owner quota id was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("startup volume selection differs"),
        "{error}"
    );

    let mut wrong_scope = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(&mut wrong_scope, "service"),
        "control-group",
    ) = Datum::String("/system.slice/foreign.scope".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_scope,
        final_volume,
        archives,
    ) else {
        panic!("wrong control-group scope was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("service control group scope differs from the selected unit"),
        "{error}"
    );

    let mut wrong_quota = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(&mut wrong_quota, "query"),
        "cpu-quota-us",
    ) = Datum::String("50000".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_quota,
        final_volume,
        archives,
    ) else {
        panic!("observer query quota differing from the selected limits was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("observer query quota differs from the selected limits"),
        "{error}"
    );

    let mut wrong_process = startup.clone();
    *evidence_field_mut(
        evidence_field_mut(
            evidence_field_mut(&mut wrong_process, "service"),
            "main-process",
        ),
        "pid",
    ) = Datum::String("45".into());
    let Err(error) = crate::post_terminal_evidence::encode_post_terminal_evidence(
        &wrong_process,
        final_volume,
        archives,
    ) else {
        panic!("service main process differing from the consumed startup was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("consumed startup and service main process differ"),
        "{error}"
    );
}

#[test]
fn absent_empty_and_malformed_snapshots_refuse_without_creating_paths() {
    let root = Root::new();
    let absent = root.0.join("absent");
    assert!(copy_snapshot(&absent).is_err());
    assert!(!absent.exists());
    assert!(copy_snapshot(Path::new("relative")).is_err());
    assert!(copy_snapshot(Path::new("/")).is_err());
    assert!(render(copy_snapshot(&root.0).unwrap(), OUTPUT_BYTES).is_err());
    fs::write(root.0.join("state"), b"malformed journal state").unwrap();
    assert!(render(copy_snapshot(&root.0).unwrap(), OUTPUT_BYTES).is_err());
    assert_eq!(
        fs::read(root.0.join("state")).unwrap(),
        b"malformed journal state"
    );
}

#[test]
fn symlink_fifo_and_hardlinked_source_refuse() {
    let root = Root::new();
    let foreign = Root::new();
    fs::write(foreign.0.join("canary"), b"unchanged").unwrap();
    symlink(&foreign.0, root.0.join("alias")).unwrap();
    assert!(copy_snapshot(&root.0.join("alias")).is_err());
    assert!(copy_snapshot(&root.0).is_err());
    fs::remove_file(root.0.join("alias")).unwrap();
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        root.0.join("fifo"),
        Mode::RUSR | Mode::WUSR,
    )
    .unwrap();
    assert!(copy_snapshot(&root.0).is_err());
    fs::remove_file(root.0.join("fifo")).unwrap();
    fs::hard_link(foreign.0.join("canary"), root.0.join("linked")).unwrap();
    assert!(copy_snapshot(&root.0).is_err());
    assert_eq!(fs::read(foreign.0.join("canary")).unwrap(), b"unchanged");
}

#[test]
fn file_total_entry_depth_and_output_ceilings_refuse() {
    let root = Root::new();
    let file = File::create(root.0.join("large")).unwrap();
    file.set_len(u64::try_from(FILE_BYTES).unwrap() + 1)
        .unwrap();
    assert!(copy_snapshot(&root.0).is_err());
    file.set_len(3).unwrap();
    let directory = File::from(open(&root.0, DIRECTORY, Mode::empty()).unwrap());
    let port = MemoryHostDirPort::new("bounded-test", 64);
    let mut records = Vec::new();
    assert!(import_directory(&directory, &[], &port, &mut 1, &mut 2, &mut records).is_err());
    assert!(import_directory(&directory, &[], &port, &mut 0, &mut 64, &mut records).is_err());
    assert!(
        import_directory(
            &directory,
            &vec!["nested".into(); DEPTH + 1],
            &port,
            &mut 10,
            &mut 64,
            &mut records,
        )
        .is_err()
    );
    assert!(render(fixture().0, 1).is_err());
}

#[test]
fn corrupt_committed_object_refuses_in_existing_journal_verifier() {
    let (port, _) = fixture();
    let meaning = port.list(&["objects-v2".into()]).unwrap().remove(0).name;
    let mut path = vec!["objects-v2".into(), meaning];
    path.push(port.list(&path).unwrap().remove(0).name);
    port.replace(&path, b"corrupt stored frame", &NeverCancel)
        .unwrap();
    assert!(render(port, OUTPUT_BYTES).is_err());
}

#[test]
fn public_descriptor_inspection_retains_root_after_rename_and_never_writes_source() {
    let parent = Root::new();
    let original = parent.0.join("original");
    fs::create_dir(&original).unwrap();
    let (port, _) = fixture();
    export_fixture(&port, &[], &original);
    let directory = File::open(&original).unwrap();
    let before = tree(&original);
    let report = inspect_journal_snapshot(&directory, 224 * 1024).unwrap();
    assert_eq!(tree(&original), before);
    let moved = parent.0.join("moved");
    fs::rename(&original, &moved).unwrap();
    fs::create_dir(&original).unwrap();
    fs::write(original.join("canary"), b"foreign unchanged").unwrap();
    let moved_before = tree(&moved);
    let foreign_before = tree(&original);
    assert_eq!(
        inspect_journal_snapshot(&directory, report.len()).unwrap(),
        report
    );
    assert!(inspect_journal_snapshot(&directory, report.len() - 1).is_err());
    assert!(inspect_journal_snapshot(&directory, 0).is_err());
    assert_eq!(tree(&moved), moved_before);
    assert_eq!(tree(&original), foreign_before);
    assert!(
        inspect_journal_snapshot(&File::open(original.join("canary")).unwrap(), OUTPUT_BYTES)
            .is_err()
    );
}

#[test]
fn same_verified_snapshot_supplies_head_entries_and_payloads_after_backend_changes() {
    let (port, _) = fixture();
    let backend = HostDirJournalBackend::open(
        port.clone(),
        BackendCapabilities {
            linearizable_cas: true,
            durable_publish: true,
        },
        ENTRIES,
    )
    .unwrap();
    let journal = Journal::new(backend);
    let snapshot = journal.verified_snapshot().unwrap();
    let before = super::render::snapshot(&snapshot, OUTPUT_BYTES).unwrap();
    let head = snapshot.head().unwrap();
    let lease = journal.acquire_lease().unwrap();
    let object = JournalObject::from_datum(Datum::Bytes(b"later not mixed".to_vec())).unwrap();
    let entry = JournalEntry::new(
        head.sequence + 1,
        Some(head.entry.clone()),
        Symbol::qualified("fixture", "later"),
        vec![object.id.clone()],
    );
    journal
        .publish(&lease, Some(head), vec![object], vec![entry])
        .unwrap();
    assert_eq!(
        super::render::snapshot(&snapshot, OUTPUT_BYTES).unwrap(),
        before
    );
    let after = render(port, OUTPUT_BYTES).unwrap();
    assert_ne!(after, before);
    assert_eq!(frames(&before, "entry-binary=").len(), 2);
    assert_eq!(frames(&after, "entry-binary=").len(), 3);
    assert!(before.contains("head-sequence=1 entries=2"));
    assert!(after.contains("head-sequence=2 entries=3"));
}

pub(super) fn assert_delivered_service_matches_request(log: &str) {
    let (_request, service) = crate::post_terminal_evidence::request::matching_frames();
    let service_hex = encode_hex(&service);
    assert_eq!(log.matches(&service_hex).count(), 1);
    refuse_delivered_services(log, &service_hex, command_field_cases());
    refuse_delivered_services(log, &service_hex, quota_and_scope_cases());
    let prose = log.replace("status=0", "status=ok");
    let Err(error) = crate::post_terminal_evidence_from_observer_log(&prose) else {
        panic!("prose terminal status was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("observer terminal status is prose"),
        "{error}"
    );
    let stripped = log
        .lines()
        .filter(|line| !line.starts_with("SIM_FINAL_REQUEST_BINARY "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let Err(error) = crate::post_terminal_evidence_from_observer_log(&stripped) else {
        panic!("a log without the serialized request was admitted");
    };
    assert!(
        error
            .to_string()
            .contains("final serialized request absent"),
        "{error}"
    );
}

fn refuse_delivered_services(log: &str, service_hex: &str, cases: Vec<(Vec<u8>, &'static str)>) {
    for (replacement, expected) in cases {
        let forged = log.replace(service_hex, &encode_hex(&replacement));
        let Err(error) = crate::post_terminal_evidence_from_observer_log(&forged) else {
            panic!("coherent bad service was admitted");
        };
        assert!(
            error.to_string().contains(expected),
            "expected {expected}, got {error}"
        );
    }
}

fn command_field_cases() -> Vec<(Vec<u8>, &'static str)> {
    vec![
        (
            crate::post_terminal_evidence::request::service_with_argument("--mismatch"),
            "delivered service argv differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_without_stdin(),
            "delivered service is missing declared stdin",
        ),
        (
            crate::post_terminal_evidence::request::service_with_host_guest_path(),
            "delivered service places a host path in the guest namespace",
        ),
        (
            crate::post_terminal_evidence::request::service_with_status("success"),
            "delivered service status is prose",
        ),
        (
            crate::post_terminal_evidence::request::service_with_idempotent_replay(),
            "delivered service replay differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_different_environment(),
            "delivered service environment differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_different_exit_code(),
            "delivered service output contract differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_delivered_checkout(),
            "delivered service checkout differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_scratch_cleanup(),
            "delivered service cleanup differs from the serialized request",
        ),
    ]
}

fn quota_and_scope_cases() -> Vec<(Vec<u8>, &'static str)> {
    vec![
        (
            crate::post_terminal_evidence::request::service_with_per_process_cpu(),
            "delivered service scope differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_logical_quota(),
            "delivered service quota owner differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_smaller_allocated_quota(),
            "delivered service quota differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_different_charged_memory(),
            "delivered service quota differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_different_process_count(),
            "delivered service quota differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_different_launcher(),
            "delivered service scope differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_larger_stdin_cap(),
            "delivered service quota differs from the serialized request",
        ),
        (
            crate::post_terminal_evidence::request::service_with_best_effort_memory(),
            "delivered service scope differs from the serialized request",
        ),
    ]
}
