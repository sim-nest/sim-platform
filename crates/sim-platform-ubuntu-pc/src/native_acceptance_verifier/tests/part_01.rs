// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

const COMPLETE_KINDS: [&str; 20] = [
    "administrative-controller-enable-intent",
    "administrative-controller-enable-observed",
    "administrative-query-create-intent",
    "administrative-query-create-observed",
    "administrative-self-admission-intent",
    "administrative-volume-prepare-intent",
    "administrative-volume-prepare-observed",
    "administrative-self-admission-observed",
    "administrative-startup-observed",
    "administrative-reservation-intent",
    "administrative-reservation-observed",
    "administrative-entry-intent",
    "administrative-acceptance-canary-intent",
    "administrative-acceptance-canary-created",
    "administrative-entry-observed",
    "administrative-capture-diagnostics",
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
    "administrative-native-acceptance-observed",
];

const INCOMPLETE_KINDS: [&str; 20] = [
    "administrative-controller-enable-intent",
    "administrative-controller-enable-observed",
    "administrative-query-create-intent",
    "administrative-query-create-observed",
    "administrative-self-admission-intent",
    "administrative-volume-prepare-intent",
    "administrative-volume-prepare-observed",
    "administrative-self-admission-observed",
    "administrative-startup-observed",
    "administrative-reservation-intent",
    "administrative-reservation-observed",
    "administrative-entry-intent",
    "administrative-acceptance-canary-intent",
    "administrative-acceptance-canary-created",
    "administrative-entry-observed",
    "administrative-preparation-abandonment-intent",
    "administrative-unreleased-stop-observed",
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
];

const TERMINALIZED_INCOMPLETE_KINDS: [&str; 21] = [
    "administrative-controller-enable-intent",
    "administrative-controller-enable-observed",
    "administrative-query-create-intent",
    "administrative-query-create-observed",
    "administrative-self-admission-intent",
    "administrative-volume-prepare-intent",
    "administrative-volume-prepare-observed",
    "administrative-self-admission-observed",
    "administrative-startup-observed",
    "administrative-reservation-intent",
    "administrative-reservation-observed",
    "administrative-entry-intent",
    "administrative-acceptance-canary-intent",
    "administrative-acceptance-canary-created",
    "administrative-entry-observed",
    "administrative-preparation-abandonment-intent",
    "administrative-unreleased-stop-observed",
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
    "administrative-native-acceptance-observed",
];

pub(super) const TEST_INVOCATION: &str = "22222222222222222222222222222222";

fn local(tag: &str, values: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", tag),
        fields: values
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

fn platform_clock() -> Datum {
    Datum::Node {
        tag: Symbol::qualified("platform-clock", "linux-boottime-nanoseconds-v1"),
        fields: vec![
            (
                Symbol::new("boot"),
                Datum::String("11111111111111111111111111111111".into()),
            ),
            (Symbol::new("offset-nanoseconds"), Datum::String("0".into())),
            (Symbol::new("offset-seconds"), Datum::String("0".into())),
            (
                Symbol::new("time-namespace-device"),
                Datum::String("4".into()),
            ),
            (
                Symbol::new("time-namespace-inode"),
                Datum::String("4026531834".into()),
            ),
        ],
    }
}

fn object(device: u64, inode: u64) -> Datum {
    local(
        "native-object-correlation-v1",
        vec![
            ("device", Datum::String(device.to_string())),
            ("inode", Datum::String(inode.to_string())),
        ],
    )
}

fn domain(tag: &str, inputs: Datum, seed: u64) -> Datum {
    local(
        tag,
        vec![
            ("inputs", inputs),
            ("clock", platform_clock()),
            ("group", object(seed, 10)),
            ("namespace", object(seed, 11)),
            ("pid-namespace", object(seed, 12)),
            ("mount-namespace", object(seed, 13)),
            ("cpu-quota-us", Datum::String("100000".into())),
            ("cpu-period-us", Datum::String("100000".into())),
            ("cpu-burst-us", Datum::String("0".into())),
            ("memory-limit", Datum::String("1073741824".into())),
            ("swap-limit", Datum::String("0".into())),
            ("task-limit", Datum::String("64".into())),
            ("group-oom-kill", Datum::Bool(true)),
            ("members", Datum::List(vec![])),
            ("populated", Datum::Bool(false)),
            ("frozen", Datum::Bool(false)),
            ("descendants", Datum::String("0".into())),
            ("dying-descendants", Datum::String("0".into())),
            ("current-tasks", Datum::String("0".into())),
            ("current-memory", Datum::String("0".into())),
            ("current-swap", Datum::String("0".into())),
            ("cpu-usage-us", Datum::String("1".into())),
            ("cpu-throttled-periods", Datum::String("0".into())),
            ("local-oom-kills", Datum::String("0".into())),
        ],
    )
}

pub(super) fn valid_terminal_domain(lifecycle: &TestLifecycleFixture) -> Datum {
    domain(
        "administrative-cleanup-domain-observed-v1",
        lifecycle.inputs.clone(),
        30,
    )
}

pub(super) fn install_terminal_domain(
    lifecycle: &mut TestLifecycleFixture,
    terminal_domain: Datum,
) {
    let cleanup = &lifecycle.cleanup;
    let mut fields = vec![
        ("destination", field(cleanup, "destination").clone()),
        ("volume", field(cleanup, "volume").clone()),
        ("domain", terminal_domain),
        (
            "scratch-selected",
            field(cleanup, "scratch-selected").clone(),
        ),
        ("workspace-empty", field(cleanup, "workspace-empty").clone()),
    ];
    let tag = match &lifecycle.postimages {
        Some(postimages) => {
            fields.push(("output-postimages", postimages.clone()));
            "native-cleanup-observed-v3"
        }
        None => "native-cleanup-observed-v2",
    };
    fields.push(("m5-qualified", field(cleanup, "m5-qualified").clone()));
    lifecycle.cleanup = local(tag, fields);
}

fn service(unit: &str, invocation: &str) -> Datum {
    local(
        "administrative-service-correlation-v1",
        vec![
            (
                "boot",
                Datum::String("11111111-1111-1111-1111-111111111111".into()),
            ),
            (
                "manager",
                local(
                    "user-manager-correlation-v1",
                    vec![
                        ("unit", Datum::String("user-1000.service".into())),
                        (
                            "invocation",
                            Datum::String("33333333333333333333333333333333".into()),
                        ),
                    ],
                ),
            ),
            ("invocation", Datum::String(invocation.into())),
            ("unit", Datum::String(unit.into())),
            (
                "control-group",
                Datum::String(format!("/test.slice/{unit}")),
            ),
            (
                "main-process",
                local(
                    "native-process-correlation-v1",
                    vec![
                        ("pid", Datum::String("1234".into())),
                        ("start-ticks", Datum::String("5678".into())),
                    ],
                ),
            ),
        ],
    )
}

fn field<'a>(value: &'a Datum, name: &str) -> &'a Datum {
    crate::native_acceptance_diagnostic::diagnostic_field(value, name).unwrap()
}

pub(super) fn replace_field(value: &mut Datum, name: &str, replacement: Datum) {
    let Datum::Node { fields, .. } = value else {
        panic!("node")
    };
    fields
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new(name))
        .expect("field")
        .1 = replacement;
}

fn capture(positive: &Datum, raw_wait_status: i32) -> Datum {
    let (stdout, stderr) = if positive == &Datum::Nil {
        (Datum::Bytes(vec![]), Datum::Bytes(vec![]))
    } else {
        (
            field(positive, "stdout").clone(),
            field(positive, "stderr").clone(),
        )
    };
    local(
        "native-capture-diagnostics-v1",
        vec![
            ("classification", Datum::String("capture-completed".into())),
            (
                "output",
                local(
                    "native-captured-bytes-v1",
                    vec![
                        ("stdout", stdout),
                        ("stderr", stderr),
                        (
                            "raw-wait-status",
                            Datum::String(raw_wait_status.to_string()),
                        ),
                        ("truncated", Datum::Bool(false)),
                        ("capture-elapsed-nanoseconds", Datum::String("1".into())),
                    ],
                ),
            ),
            ("observed-prefixes", Datum::Nil),
            ("completion-qualified", Datum::Bool(false)),
        ],
    )
}

fn stopped_capture(positive: &Datum, outcome: CompletedOutcome) -> Datum {
    let classification = match outcome {
        CompletedOutcome::StoppedAfterTimeout => "capture-stopped-after-timeout",
        CompletedOutcome::StoppedAfterCancellation => "capture-stopped-after-cancellation",
        _ => panic!("stopped capture outcome"),
    };
    let prefixes = local(
        "native-observed-stream-prefixes-v1",
        vec![
            ("stdout", field(positive, "stdout").clone()),
            ("stderr", field(positive, "stderr").clone()),
            ("truncated", Datum::Bool(false)),
            ("stdout-eof", Datum::Bool(false)),
            ("stderr-eof", Datum::Bool(false)),
            ("stdout-error", Datum::Nil),
            ("stderr-error", Datum::Nil),
            ("completion-qualified", Datum::Bool(false)),
        ],
    );
    local(
        "native-capture-diagnostics-v1",
        vec![
            ("classification", Datum::String(classification.into())),
            ("output", Datum::Nil),
            ("observed-prefixes", prefixes),
            ("completion-qualified", Datum::Bool(false)),
        ],
    )
}

#[derive(Clone, Copy)]
pub(super) enum StartupMode {
    Complete,
    Incomplete,
    TerminalizedIncomplete,
    TerminalizedBeforeAcknowledgement,
}

const REFUSED_SUFFIX: [&str; 6] = [
    "administrative-preparation-abandonment-intent",
    "administrative-unreleased-stop-observed",
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
    "administrative-native-acceptance-observed",
];

/// The typed owner refusal of the lifecycle fixture's installed command,
/// read against the pinned owner manifest.
pub(super) fn owner_refusal(lifecycle: &TestLifecycleFixture) -> Datum {
    let job = crate::administrative_installation::JobSelection::decode(&lifecycle.job).unwrap();
    let selection = job.command.manifest().unwrap();
    let manifest = crate::administrative_installation::TEST_OWNER_MANIFEST.as_bytes();
    let field =
        crate::native_acceptance_diagnostic::extract_manifest_field(manifest, selection).unwrap();
    crate::native_acceptance_diagnostic::ManifestRefusal::mismatch(
        selection,
        manifest,
        field.as_bytes(),
        crate::native_acceptance_diagnostic::interpreter_script(&job.command).unwrap(),
    )
    .unwrap()
    .datum()
}

pub(super) struct StartupFixture {
    pub(super) snapshot: VerifiedSnapshot,
    pub(super) observed: Option<AcceptanceObservation>,
}

struct StartupRows {
    values: Vec<Datum>,
    destination: Datum,
    prepared: Datum,
    canary: Datum,
}

fn startup_prefix(lifecycle: &TestLifecycleFixture) -> StartupRows {
    let inputs = lifecycle.inputs.clone();
    let service = service("test.service", TEST_INVOCATION);
    let query = domain("administrative-query-observed-v1", inputs.clone(), 20);
    let volume = test_volume_selection();
    let volume_observed = test_volume_observation(volume.clone());
    let destination = field(&lifecycle.cleanup, "destination").clone();
    let invocation = field(&destination, "invocation").clone();
    let prepared = field(&lifecycle.cut, "native-preparation").clone();
    let canary = field(&lifecycle.canary, "before").clone();
    let startup_observed = local(
        "administrative-startup-observation-v1",
        vec![
            ("inputs", inputs.clone()),
            ("query", query.clone()),
            ("service", service.clone()),
            ("m5-qualified", Datum::Bool(false)),
            ("volume", volume_observed.clone()),
        ],
    );
    let reservation_observed = local(
        "administrative-reservation-observation-v1",
        vec![
            ("destination", destination.clone()),
            (
                "domain",
                domain(
                    "administrative-reservation-domain-observed-v1",
                    inputs.clone(),
                    30,
                ),
            ),
            ("volume", volume_observed.clone()),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    StartupRows {
        values: vec![
            inputs.clone(),
            inputs.clone(),
            inputs.clone(),
            query,
            inputs.clone(),
            volume,
            volume_observed,
            local(
                "administrative-admitted-service-v1",
                vec![
                    ("inputs", inputs.clone()),
                    ("clock", platform_clock()),
                    ("service", service.clone()),
                ],
            ),
            startup_observed,
            destination.clone(),
            reservation_observed,
            local(
                "native-entry-intent-v1",
                vec![
                    ("destination", destination.clone()),
                    ("uid", Datum::String("65534".into())),
                    ("gid", Datum::String("1016".into())),
                ],
            ),
            invocation.clone(),
            canary.clone(),
            prepared.clone(),
        ],
        destination,
        prepared,
        canary,
    }
}

fn refused_suffix(
    lifecycle: &TestLifecycleFixture,
    rows: &StartupRows,
    refusal: Datum,
) -> (Vec<Datum>, Option<AcceptanceObservation>) {
    let observed = AcceptanceObservation::native(
        crate::native_acceptance_diagnostic::owner_refusal_cut(
            rows.prepared.clone(),
            refusal.clone(),
        ),
        lifecycle.cleanup.clone(),
        Datum::Nil,
        lifecycle.canary.clone(),
    )
    .unwrap();
    (
        vec![
            local(
                "native-preparation-abandonment-intent-v1",
                vec![
                    ("destination", rows.destination.clone()),
                    (
                        "failure",
                        local(
                            "native-preparation-abandonment-v2",
                            vec![
                                (
                                    "cause",
                                    Datum::String("manifest command script differs".into()),
                                ),
                                ("owner-refusal", refusal),
                                (
                                    "acknowledgement-owner",
                                    Datum::String("native-owner".into()),
                                ),
                                ("preparation", rows.prepared.clone()),
                                ("payload-release-attempted", Datum::Bool(false)),
                                ("completion-qualified", Datum::Bool(false)),
                            ],
                        ),
                    ),
                ],
            ),
            local(
                "native-unreleased-stopped-v1",
                vec![
                    ("binding", rows.prepared.clone()),
                    ("payload-released", Datum::Bool(false)),
                    ("completion-qualified", Datum::Bool(false)),
                    ("capture", capture(&Datum::Nil, 9)),
                ],
            ),
            rows.destination.clone(),
            rows.canary.clone(),
            lifecycle.cleanup.clone(),
            observed.canonical_datum().clone(),
        ],
        Some(observed),
    )
}

fn startup_suffix(
    lifecycle: &TestLifecycleFixture,
    rows: &StartupRows,
    mode: StartupMode,
) -> (Vec<Datum>, Option<AcceptanceObservation>) {
    match mode {
        StartupMode::Complete => {
            let observed = AcceptanceObservation::lifecycle(
                lifecycle.cut.clone(),
                lifecycle.state.clone(),
                lifecycle.cleanup.clone(),
                lifecycle.positive.clone(),
                lifecycle.canary.clone(),
            )
            .unwrap();
            (
                vec![
                    lifecycle.outcome.raw_wait_status().map_or_else(
                        || stopped_capture(&lifecycle.positive, lifecycle.outcome),
                        |status| capture(&lifecycle.positive, status),
                    ),
                    rows.destination.clone(),
                    rows.canary.clone(),
                    lifecycle.cleanup.clone(),
                    observed.canonical_datum().clone(),
                ],
                Some(observed),
            )
        }
        StartupMode::Incomplete
        | StartupMode::TerminalizedIncomplete
        | StartupMode::TerminalizedBeforeAcknowledgement => {
            let cause = if matches!(mode, StartupMode::TerminalizedBeforeAcknowledgement) {
                "injected crash at before-acknowledgement"
            } else {
                "injected crash at before-cas"
            };
            let mut suffix = vec![
                local(
                    "native-preparation-abandonment-intent-v1",
                    vec![
                        ("destination", rows.destination.clone()),
                        (
                            "failure",
                            local(
                                "native-preparation-abandonment-v1",
                                vec![
                                    (
                                        "acknowledgement-owner",
                                        Datum::String("operation-lifecycle".into()),
                                    ),
                                    ("cause", Datum::String(cause.into())),
                                    ("preparation", rows.prepared.clone()),
                                    ("payload-release-attempted", Datum::Bool(false)),
                                    ("completion-qualified", Datum::Bool(false)),
                                ],
                            ),
                        ),
                    ],
                ),
                local(
                    "native-unreleased-stopped-v1",
                    vec![
                        ("binding", rows.prepared.clone()),
                        ("payload-released", Datum::Bool(false)),
                        ("completion-qualified", Datum::Bool(false)),
                        ("capture", capture(&lifecycle.positive, 9)),
                    ],
                ),
                rows.destination.clone(),
                rows.canary.clone(),
                lifecycle.cleanup.clone(),
            ];
            if matches!(
                mode,
                StartupMode::TerminalizedIncomplete
                    | StartupMode::TerminalizedBeforeAcknowledgement
            ) {
                let observed = AcceptanceObservation::lifecycle(
                    lifecycle.cut.clone(),
                    lifecycle.state.clone(),
                    lifecycle.cleanup.clone(),
                    Datum::Nil,
                    lifecycle.canary.clone(),
                )
                .unwrap();
                suffix.push(observed.canonical_datum().clone());
                (suffix, Some(observed))
            } else {
                (suffix, None)
            }
        }
    }
}

fn snapshot(kinds: &[&str], values: Vec<Datum>) -> VerifiedSnapshot {
    let mut previous = None;
    let mut entries = Vec::new();
    let mut objects = Vec::new();
    for (sequence, (kind, value)) in kinds.iter().copied().zip(values).enumerate() {
        let object = JournalObject::from_datum(value).unwrap();
        let entry = JournalEntry::new(
            sequence as u64,
            previous,
            Symbol::qualified("local-check", kind),
            vec![object.id.clone()],
        );
        previous = Some(entry.id.clone());
        objects.push(object);
        entries.push(entry);
    }
    let journal = Journal::new(MemoryBackend::new());
    let lease = journal.acquire_lease().unwrap();
    journal.publish(&lease, None, objects, entries).unwrap();
    journal.verified_snapshot().unwrap()
}

#[test]
fn startup_preparation_progress_uses_the_semantic_owner_and_refuses_substitution() {
    let lifecycle = test_lifecycle_fixture("before-cas");
    let rows = startup_prefix(&lifecycle);
    let inputs = &rows.values[0];
    let selected_startup = field(inputs, "startup");
    let Datum::Bytes(configuration) = field(selected_startup, "configuration") else {
        panic!("fixture startup configuration")
    };
    let volume = rows.values[5].clone();
    let prefix = snapshot(&COMPLETE_KINDS[..6], rows.values[..6].to_vec());
    assert_eq!(
        crate::native_acceptance_diagnostic::validate_startup_preparation_progress(
            &prefix,
            configuration,
            &volume,
        )
        .unwrap(),
        "administrative-volume-prepare-intent"
    );

    let mut substituted_configuration = configuration.clone();
    *substituted_configuration.last_mut().unwrap() ^= 1;
    assert!(
        crate::native_acceptance_diagnostic::validate_startup_preparation_progress(
            &prefix,
            &substituted_configuration,
            &volume,
        )
        .is_err()
    );
    assert!(
        crate::native_acceptance_diagnostic::validate_startup_preparation_progress(
            &prefix,
            configuration,
            &Datum::Nil,
        )
        .is_err()
    );

    let wrong_order = snapshot(
        &[COMPLETE_KINDS[0], COMPLETE_KINDS[2], COMPLETE_KINDS[1]],
        rows.values[..3].to_vec(),
    );
    assert!(
        crate::native_acceptance_diagnostic::validate_startup_preparation_progress(
            &wrong_order,
            configuration,
            &volume,
        )
        .is_err()
    );
}

pub(super) fn startup_fixture(
    lifecycle: &TestLifecycleFixture,
    mode: StartupMode,
    replacement: Option<(usize, Datum)>,
) -> StartupFixture {
    let controlled = matches!(mode, StartupMode::Complete)
        && lifecycle.outcome == CompletedOutcome::StoppedAfterCancellation;
    startup_fixture_with(lifecycle, mode, replacement, controlled)
}
