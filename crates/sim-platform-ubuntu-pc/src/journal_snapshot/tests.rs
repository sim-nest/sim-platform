// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Real storage and codec tests; no native authority or M5 qualification.

use super::import::import_directory;
use super::*;
use sim_codec_binary::{DecodeLimits, decode_located_tree_frame_with_limits, encode_frame};
use sim_kernel::{CodecId, Datum, Expr, Symbol};
use std::{fmt::Write as _, fs, os::unix::fs::MetadataExt};
pub(crate) mod fixture;
use fixture::*;

#[test]
fn public_import_checks_actual_total_entry_and_depth_limits() {
    let total = Root::new();
    for index in 0..=INPUT_BYTES / FILE_BYTES {
        File::create(total.0.join(format!("file-{index}")))
            .unwrap()
            .set_len(u64::try_from(FILE_BYTES).unwrap())
            .unwrap();
    }
    assert!(
        inspect_journal_snapshot(&File::open(&total.0).unwrap(), OUTPUT_BYTES)
            .unwrap_err()
            .to_string()
            .contains("byte bound")
    );
    assert_eq!(fs::read_dir(&total.0).unwrap().count(), 17);

    let count = Root::new();
    for index in 0..=ENTRIES {
        File::create(count.0.join(format!("file-{index}"))).unwrap();
    }
    assert!(
        inspect_journal_snapshot(&File::open(&count.0).unwrap(), OUTPUT_BYTES)
            .unwrap_err()
            .to_string()
            .contains("entry bound")
    );
    assert_eq!(fs::read_dir(&count.0).unwrap().count(), ENTRIES + 1);

    let depth = Root::new();
    let mut path = depth.0.clone();
    for _ in 0..=DEPTH {
        path.push("child");
        fs::create_dir(&path).unwrap();
    }
    let before = tree(&depth.0);
    assert!(
        inspect_journal_snapshot(&File::open(&depth.0).unwrap(), OUTPUT_BYTES)
            .unwrap_err()
            .to_string()
            .contains("depth bound")
    );
    assert_eq!(tree(&depth.0), before);
}

#[test]
fn public_empty_corrupt_and_missing_closure_refusals_preserve_every_source_file() {
    let root = Root::new();
    let directory = File::open(&root.0).unwrap();
    let before = tree(&root.0);
    assert!(inspect_journal_snapshot(&directory, OUTPUT_BYTES).is_err());
    assert_eq!(tree(&root.0), before);

    let (port, _) = fixture();
    export_fixture(&port, &[], &root.0);
    let meaning = fs::read_dir(root.0.join("objects-v2"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let leaf = fs::read_dir(meaning)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(&leaf, b"corrupt frame").unwrap();
    let before = tree(&root.0);
    assert!(inspect_journal_snapshot(&directory, OUTPUT_BYTES).is_err());
    assert_eq!(tree(&root.0), before);
    fs::remove_file(leaf).unwrap();
    let before = tree(&root.0);
    assert!(inspect_journal_snapshot(&directory, OUTPUT_BYTES).is_err());
    assert_eq!(tree(&root.0), before);
}

#[test]
fn copied_real_storage_retains_exact_bytes_and_uncertain_data_without_writes() {
    let root = Root::new();
    let (port, raw) = fixture();
    export_fixture(&port, &[], &root.0);
    let before = tree(&root.0);
    let copied = copy_snapshot(&root.0).unwrap();
    let report = render(copied, OUTPUT_BYTES).unwrap();
    assert!(report.contains("native-authority=false m5-qualified=false"));
    assert!(!report.contains("Bytes(["), "no Debug byte expansion");
    let payloads = frames(&report, "payload-binary=");
    let raw_decoded = &payloads[0];
    assert_eq!(raw_decoded.content_id().unwrap(), raw.content_id().unwrap());
    let Datum::Node { fields, .. } = raw_decoded else {
        panic!("raw receipt node")
    };
    assert!(
        fields
            .iter()
            .any(|(key, value)| key == &Symbol::new("stdout")
                && value == &Datum::Bytes(vec![0, 255, 195, 10]))
    );
    assert!(
        fields
            .iter()
            .any(|(key, value)| key == &Symbol::new("stderr")
                && value == &Datum::Bytes(vec![128, 0]))
    );
    let Datum::Node { fields, .. } = &payloads[1] else {
        panic!("outcome node")
    };
    assert_eq!(
        fields,
        &vec![(
            Symbol::new("value"),
            Datum::Symbol(Symbol::new("Uncertain"))
        )]
    );
    assert!(report.ends_with("END_HISTORICAL_DATA_DIAGNOSTIC\n"));
    let hex = report
        .lines()
        .find_map(|line| line.strip_prefix("payload-binary="))
        .unwrap();
    let bytes = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let (_, decoded_tree) =
        decode_located_tree_frame_with_limits(CodecId(0), &bytes, DecodeLimits::default()).unwrap();
    let decoded = Datum::try_from(decoded_tree.expr).unwrap();
    assert_eq!(decoded.content_id().unwrap(), raw.content_id().unwrap());
    assert_eq!(encode_frame(&Expr::from(decoded)).unwrap().0, bytes);
    assert_eq!(tree(&root.0), before);
    // A second import sees identical bytes and report; no lease/fence migration.
    assert_eq!(
        render(copy_snapshot(&root.0).unwrap(), OUTPUT_BYTES).unwrap(),
        report
    );
}

#[test]
fn public_typed_import_returns_the_same_single_verified_snapshot_without_writes() {
    let root = Root::new();
    let (port, _) = fixture();
    export_fixture(&port, &[], &root.0);
    let before = tree(&root.0);
    let directory = File::open(&root.0).unwrap();
    let snapshot = verified_journal_snapshot(&directory).unwrap();
    let rendered = super::render::snapshot(&snapshot, OUTPUT_BYTES).unwrap();

    assert_eq!(
        inspect_journal_snapshot(&directory, OUTPUT_BYTES).unwrap(),
        rendered
    );
    assert!(snapshot.head().is_some());
    assert_ne!(snapshot.entries(), []);
    assert_ne!(snapshot.datums().len(), 0);
    assert_eq!(tree(&root.0), before);
}

#[test]
fn canonical_archive_preserves_raw_metadata_and_reenters_real_verifier() {
    let root = Root::new();
    let (port, _) = fixture();
    export_fixture(&port, &[], &root.0);
    let before = tree(&root.0);
    let directory = File::open(&root.0).unwrap();
    let archived = archive_journal_snapshot(&directory, OUTPUT_BYTES).unwrap();
    let decoded = verify_journal_snapshot_archive(archived.bytes(), OUTPUT_BYTES).unwrap();

    assert_eq!(decoded.bytes(), archived.bytes());
    assert_eq!(decoded.source_identity(), archived.source_identity());
    assert_eq!(decoded.object_count(), archived.object_count());
    assert_eq!(decoded.snapshot(), archived.snapshot());
    assert_eq!(tree(&root.0), before);

    let imported = import::copy_snapshot_with_metadata(&directory).unwrap();
    assert_eq!(decoded.records, imported.records);
    for record in &decoded.records {
        let metadata = fs::symlink_metadata(
            record
                .path
                .iter()
                .fold(root.0.clone(), |path, part| path.join(part)),
        )
        .unwrap();
        assert_eq!(record.device, metadata.dev());
        assert_eq!(record.inode, metadata.ino());
        assert_eq!(record.uid, metadata.uid());
        assert_eq!(record.gid, metadata.gid());
        assert_eq!(record.links, metadata.nlink());
        assert_eq!(record.mode, metadata.mode());
    }
}

#[test]
fn canonical_archive_preserves_an_exact_empty_root_as_no_record_evidence() {
    let root = Root::new();
    let before = tree(&root.0);
    let archived = archive_journal_snapshot(&File::open(&root.0).unwrap(), OUTPUT_BYTES).unwrap();
    assert!(archived.is_empty());
    assert!(archived.snapshot().is_none());
    assert_eq!(archived.object_count(), 1);

    let decoded = verify_journal_snapshot_archive(archived.bytes(), OUTPUT_BYTES).unwrap();
    assert!(decoded.is_empty());
    assert!(decoded.snapshot().is_none());
    assert_eq!(decoded.source_identity(), archived.source_identity());
    assert_eq!(decoded.object_count(), 1);
    assert_eq!(tree(&root.0), before);
}

#[test]
fn archive_refuses_truncation_substitution_reordering_and_bounds() {
    let root = Root::new();
    let (port, _) = fixture();
    export_fixture(&port, &[], &root.0);
    let before = tree(&root.0);
    let directory = File::open(&root.0).unwrap();
    let archived = archive_journal_snapshot(&directory, OUTPUT_BYTES).unwrap();
    assert!(
        archive_journal_snapshot(&directory, archived.bytes().len() - 1).is_err(),
        "one-byte-short output bound must refuse"
    );
    assert!(verify_journal_snapshot_archive(archived.bytes(), archived.bytes().len() - 1).is_err());
    let mut truncated = archived.bytes().to_vec();
    truncated.pop();
    assert!(verify_journal_snapshot_archive(&truncated, OUTPUT_BYTES).is_err());

    let imported = import::copy_snapshot_with_metadata(&directory).unwrap();
    let snapshot = super::snapshot(imported.port).unwrap();
    let mut reordered = imported.records.clone();
    reordered.swap(1, 2);
    let bytes = encode_frame(&Expr::from(
        super::archive::archive_datum(&reordered, &snapshot).unwrap(),
    ))
    .unwrap()
    .0;
    assert!(verify_journal_snapshot_archive(&bytes, OUTPUT_BYTES).is_err());

    let mut substituted = imported.records;
    let file = substituted
        .iter_mut()
        .find(|record| record.kind == import::SnapshotObjectKind::File)
        .unwrap();
    file.bytes[0] ^= 1;
    let bytes = encode_frame(&Expr::from(
        super::archive::archive_datum(&substituted, &snapshot).unwrap(),
    ))
    .unwrap()
    .0;
    assert!(verify_journal_snapshot_archive(&bytes, OUTPUT_BYTES).is_err());
    assert_eq!(tree(&root.0), before);
}

pub(crate) fn evidence_node(tag: &str, fields: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", tag),
        fields: fields
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

pub(crate) fn evidence_field_mut<'a>(value: &'a mut Datum, name: &str) -> &'a mut Datum {
    let Datum::Node { fields, .. } = value else {
        panic!("evidence node")
    };
    &mut fields
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new(name))
        .expect("evidence field")
        .1
}

pub(crate) fn object(device: u64, inode: u64) -> Datum {
    evidence_node(
        "native-object-correlation-v1",
        vec![
            ("device", Datum::String(device.to_string())),
            ("inode", Datum::String(inode.to_string())),
        ],
    )
}

pub(crate) fn observer_query(consumed: Datum) -> Datum {
    let clock = Datum::Node {
        tag: Symbol::qualified("platform-clock", "linux-boottime-nanoseconds-v1"),
        fields: [
            (
                "boot",
                Datum::String("11111111111111111111111111111111".into()),
            ),
            ("offset-nanoseconds", Datum::String("10".into())),
            ("offset-seconds", Datum::String("1".into())),
            ("time-namespace-device", Datum::String("4".into())),
            ("time-namespace-inode", Datum::String("5".into())),
        ]
        .into_iter()
        .map(|(name, value)| (Symbol::new(name), value))
        .collect(),
    };
    evidence_node(
        "administrative-query-observed-v1",
        vec![
            ("inputs", consumed),
            ("clock", clock),
            ("group", object(1, 2)),
            ("namespace", object(1, 3)),
            ("pid-namespace", object(1, 4)),
            ("mount-namespace", object(1, 5)),
            ("cpu-quota-us", Datum::String("100000".into())),
            ("cpu-period-us", Datum::String("100000".into())),
            ("cpu-burst-us", Datum::String("0".into())),
            ("memory-limit", Datum::String("536870912".into())),
            ("swap-limit", Datum::String("0".into())),
            ("task-limit", Datum::String("64".into())),
            ("group-oom-kill", Datum::Bool(true)),
            ("members", Datum::List(vec![Datum::String("44".into())])),
            ("populated", Datum::Bool(true)),
            ("frozen", Datum::Bool(false)),
            ("descendants", Datum::String("0".into())),
            ("dying-descendants", Datum::String("0".into())),
            ("current-tasks", Datum::String("1".into())),
            ("current-memory", Datum::String("4096".into())),
            ("current-swap", Datum::String("0".into())),
            ("cpu-usage-us", Datum::String("12".into())),
            ("cpu-throttled-periods", Datum::String("0".into())),
            ("local-oom-kills", Datum::String("0".into())),
        ],
    )
}

pub(crate) fn observer_values(identities: [(u64, u64); 2]) -> (Datum, Datum) {
    let configuration =
        crate::administrative_installation::startup::post_terminal_configuration_fixture(
            identities,
        );
    let (selection, selected) =
        crate::administrative_installation::startup::selected_post_terminal_inputs(&configuration)
            .unwrap();
    assert_eq!(selected, identities);
    let selected_volume = crate::native_volume_contract::decode(&selection).unwrap();
    let selected_workspace = (
        selected_volume.workspace_device,
        selected_volume.workspace_inode,
    );
    let consumed = evidence_node(
        "administrative-consumed-startup-v1",
        vec![
            ("clock", Datum::Nil),
            ("configuration", Datum::Bytes(configuration)),
            ("configuration-file", Datum::Nil),
            ("installation", Datum::Nil),
            ("parent", Datum::Nil),
            ("supervisor", Datum::Nil),
            ("pid", Datum::String("44".into())),
            ("start-ticks", Datum::String("55".into())),
        ],
    );
    let query = observer_query(consumed.clone());
    let volume = evidence_node(
        "administrative-volume-observed-v1",
        vec![
            ("selection", selection),
            ("configuration", object(1, 10)),
            ("image", object(1, 11)),
            (
                "workspace",
                object(selected_workspace.0, selected_workspace.1),
            ),
            ("mount-namespace", object(1, 13)),
            ("allocated-bytes", Datum::String("4096".into())),
            ("allocated-inodes", Datum::String("5".into())),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let service = evidence_node(
        "administrative-service-correlation-v1",
        vec![
            (
                "boot",
                Datum::String("11111111-1111-1111-1111-111111111111".into()),
            ),
            (
                "manager",
                evidence_node(
                    "system-manager-correlation-v1",
                    vec![(
                        "process",
                        evidence_node(
                            "native-process-correlation-v1",
                            vec![
                                ("pid", Datum::String("1".into())),
                                ("start-ticks", Datum::String("10".into())),
                            ],
                        ),
                    )],
                ),
            ),
            (
                "invocation",
                Datum::String("22222222222222222222222222222222".into()),
            ),
            ("unit", Datum::String("observer.service".into())),
            (
                "control-group",
                Datum::String("/system.slice/observer.service".into()),
            ),
            (
                "main-process",
                evidence_node(
                    "native-process-correlation-v1",
                    vec![
                        ("pid", Datum::String("44".into())),
                        ("start-ticks", Datum::String("55".into())),
                    ],
                ),
            ),
        ],
    );
    let startup = evidence_node(
        "administrative-startup-observation-v1",
        vec![
            ("inputs", consumed),
            ("query", query),
            ("service", service),
            ("m5-qualified", Datum::Bool(false)),
            ("volume", volume.clone()),
        ],
    );
    (startup, volume)
}

pub(crate) fn assert_observer_terminal_is_decisive(log: &str) {
    let terminal = "SIM_COMPONENT_TERMINAL unit=observer.service invocation=22222222222222222222222222222222 result=success code=exited status=0\n";
    assert!(crate::post_terminal_evidence_from_observer_log(&log.replace(terminal, "")).is_err());
    for (from, to) in [
        ("unit=observer.service", "unit=foreign.service"),
        (
            "invocation=22222222222222222222222222222222",
            "invocation=33333333333333333333333333333333",
        ),
        ("result=success", "result=exit-code"),
        ("status=0", "status=1"),
    ] {
        assert!(crate::post_terminal_evidence_from_observer_log(&log.replace(from, to)).is_err());
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut output, byte| {
        write!(&mut output, "{byte:02x}").unwrap();
        output
    })
}

pub(crate) fn completed_observer_log(startup: &Datum, evidence: &[u8]) -> String {
    let startup_frame = encode_frame(&Expr::from(startup.clone())).unwrap().0;
    let startup_id = startup.content_id().unwrap();
    let (request, service) = crate::post_terminal_evidence::request::matching_frames();
    format!(
        "SIM_ADMINISTRATIVE_STARTUP_OBSERVED {}:{}; m5-qualified=false\nSIM_ADMINISTRATIVE_STARTUP_BINARY {}\nSIM_FINAL_REQUEST_BINARY {}\nSIM_DELIVERED_SERVICE_BINARY {}\nSIM_POST_TERMINAL_EVIDENCE_BINARY {}\nEND_SIM_ADMINISTRATIVE_INSPECTION\nSIM_COMPONENT_TERMINAL unit={} invocation={} result=success code=exited status=0\n",
        startup_id.algorithm,
        encode_hex(&startup_id.bytes),
        encode_hex(&startup_frame),
        encode_hex(&request),
        encode_hex(&service),
        encode_hex(evidence),
        crate::post_terminal_evidence::request::OBSERVER_UNIT,
        crate::post_terminal_evidence::request::OBSERVER_INVOCATION,
    )
}

pub(crate) fn assert_completed_observer_identity(log: &str, evidence: &[u8]) {
    let completed = crate::post_terminal_evidence_from_observer_log(log).unwrap();
    assert_eq!(completed.bytes(), evidence);
    let expected_completion = Datum::Node {
        tag: Symbol::qualified("local-check", "post-terminal-observer-completion-v1"),
        fields: vec![
            (Symbol::new("payload"), Datum::Bytes(evidence.to_vec())),
            (
                Symbol::new("terminal"),
                Datum::Node {
                    tag: Symbol::qualified("local-check", "administrative-terminal-v1"),
                    fields: vec![
                        (
                            Symbol::new("unit"),
                            Datum::String("observer.service".into()),
                        ),
                        (
                            Symbol::new("invocation"),
                            Datum::String("22222222222222222222222222222222".into()),
                        ),
                        (Symbol::new("result"), Datum::String("success".into())),
                        (Symbol::new("code"), Datum::String("exited".into())),
                        (Symbol::new("status"), Datum::String("0".into())),
                    ],
                },
            ),
        ],
    };
    assert_eq!(
        completed.identity(),
        &expected_completion.content_id().unwrap()
    );
    assert_ne!(
        completed.identity(),
        &Datum::Bytes(evidence.to_vec()).content_id().unwrap()
    );
}

pub(crate) fn assert_post_terminal_substitutions_refuse(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
    log: &str,
    evidence: &[u8],
) {
    let swapped_archives = [
        verify_journal_snapshot_archive(archives[1].bytes(), OUTPUT_BYTES).unwrap(),
        verify_journal_snapshot_archive(archives[0].bytes(), OUTPUT_BYTES).unwrap(),
    ];
    assert!(
        crate::post_terminal_evidence::encode_post_terminal_evidence(
            startup,
            final_volume,
            &swapped_archives,
        )
        .is_err()
    );

    let mut moved_volume = final_volume.clone();
    *evidence_field_mut(&mut moved_volume, "allocated-bytes") = Datum::String("8192".into());
    assert!(
        crate::post_terminal_evidence::encode_post_terminal_evidence(
            startup,
            &moved_volume,
            archives,
        )
        .is_err()
    );

    let mut over_limit = final_volume.clone();
    *evidence_field_mut(&mut over_limit, "allocated-bytes") = Datum::String("536870913".into());
    let mut forged_startup = startup.clone();
    *evidence_field_mut(&mut forged_startup, "volume") = over_limit.clone();
    assert!(
        crate::post_terminal_evidence::encode_post_terminal_evidence(
            &forged_startup,
            &over_limit,
            archives,
        )
        .is_err()
    );

    let duplicate = log.replace(
        "END_SIM_ADMINISTRATIVE_INSPECTION\n",
        &format!(
            "SIM_POST_TERMINAL_EVIDENCE_BINARY {}\nEND_SIM_ADMINISTRATIVE_INSPECTION\n",
            encode_hex(evidence)
        ),
    );
    assert!(crate::post_terminal_evidence_from_observer_log(&duplicate).is_err());
    assert!(
        crate::post_terminal_evidence_from_observer_log(
            &log.replace("END_SIM_ADMINISTRATIVE_INSPECTION\n", "")
        )
        .is_err()
    );
    assert_observer_terminal_is_decisive(log);
    post_terminal::assert_delivered_service_matches_request(log);
}

mod post_terminal;
