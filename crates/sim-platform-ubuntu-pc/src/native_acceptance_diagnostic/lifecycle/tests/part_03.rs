// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn fixture_with_result(phase: &str, result: FixtureResult, argument: Option<&str>) -> Fixture {
    fixture_with_stop_target(phase, result, argument, DEFAULT_OPTIONS)
}

#[expect(
    clippy::too_many_lines,
    reason = "one coherent graph fixture keeps every derived identity in construction order"
)]
fn fixture_with_stop_target(
    phase: &str,
    result: FixtureResult,
    argument: Option<&str>,
    options: FixtureOptions,
) -> Fixture {
    let FixtureOptions {
        stop_target_inode,
        stop_request_attempts,
        checkout,
        manifest_field,
        refused_script,
        released_error,
        cancellation,
        uncontrolled,
        force_controlled,
        provider,
    } = options;
    let output_id = Datum::Bytes(b"observed output".to_vec())
        .content_id()
        .unwrap();
    let output_contract = OutputContract::new(
        [0],
        vec![
            OutputExpectation {
                resource: "work".into(),
                relative_path: "result.bin".into(),
                state: OutputState::FileContent(output_id.clone()),
            },
            OutputExpectation {
                resource: "work".into(),
                relative_path: "absent.bin".into(),
                state: OutputState::Absent,
            },
        ],
    )
    .unwrap();
    let argument = argument.unwrap_or(match result {
        FixtureResult::StoppedTimeout => "timeout_check",
        FixtureResult::StoppedCancellation => "cancellation_check",
        FixtureResult::Satisfied | FixtureResult::Diverged => "--version",
    });
    let (job, command_spec, request) =
        if let (true, Some(field), Some(script)) = (checkout, manifest_field, refused_script) {
            crate::administrative_installation::test_lifecycle_manifest_checkout_job_with_script(
                field,
                script,
                output_contract.clone(),
            )
        } else if checkout {
            crate::administrative_installation::test_lifecycle_checkout_job(output_contract.clone())
        } else if let (Some(field), Some(script)) = (manifest_field, refused_script) {
            crate::administrative_installation::test_lifecycle_manifest_job_with_script(
                field,
                script,
                output_contract.clone(),
            )
        } else if let Some(field) = manifest_field {
            crate::administrative_installation::test_lifecycle_manifest_job(
                field,
                output_contract.clone(),
            )
        } else {
            crate::administrative_installation::test_lifecycle_job_with_argument(
                argument,
                output_contract.clone(),
            )
        };
    let command_id = command_spec.id().content_id().clone();
    let command = command_text(&command_id);
    let output_contract = output_contract.canonical_datum();
    let request = request.canonical_datum();
    // A cancellation is only ever requested by an installed build controller.
    let controlled =
        (matches!(result, FixtureResult::StoppedCancellation) && !uncontrolled) || force_controlled;
    let inputs = local(
        "administrative-consumed-startup-v2",
        vec![
            (
                "startup",
                if controlled {
                    controlled_consumed_inputs()
                } else {
                    consumed_inputs()
                },
            ),
            (
                "job",
                super::super::identity(&Datum::Bytes(job.clone()).content_id().unwrap()),
            ),
        ],
    );
    let intent = operation(
        "intent-v1",
        vec![
            ("operation", Datum::String("local-check/run".into())),
            ("target", request),
            ("intended-result", output_contract.clone()),
            (
                "replay-policy",
                Datum::Symbol(Symbol::qualified("operation", "exactly-once")),
            ),
        ],
    );
    let operation_id = intent.content_id().unwrap();
    let grant = operation(
        "grant-v1",
        vec![
            ("operation", id("operation", &operation_id)),
            ("capability", Datum::String("exec/local-check".into())),
            ("authority", Datum::String("grant/test".into())),
        ],
    );
    let grant_id = grant.content_id().unwrap();
    let mut observer = test_installed_observer_for_job(&command, &inputs, &job);
    substitute_provider(&mut observer, provider);
    let performer = field(&observer, "performer").unwrap().clone();
    let negative = observation(
        &ObservationSpec {
            operation: &operation_id,
            observer: &observer,
            dispatch: None,
            receipt: None,
            preparation: None,
            reservation: None,
            release: None,
            step: "intent-persisted",
            tick: 10,
        },
        operation(
            "observation-not-satisfied-v1",
            vec![
                ("observed", Datum::Nil),
                ("evidence", Datum::String("negative-evidence".into())),
            ],
        ),
    );
    let lease = operation(
        "bounded-clock-lease-v1",
        vec![
            ("operation", id("operation", &operation_id)),
            ("holder", Datum::String("installed-native-worker".into())),
            ("fence", number(1)),
            ("acquired-at", number(10)),
            ("expires-at", number(90_000_000_010)),
            ("clock", Datum::String("test-monotonic-clock".into())),
        ],
    );
    let lease_id = lease.content_id().unwrap();
    let attempt = operation(
        "attempt-v1",
        vec![
            ("operation", id("operation", &operation_id)),
            ("ordinal", number(0)),
        ],
    );
    let attempt_id = attempt.content_id().unwrap();
    let dispatch = operation(
        "fenced-dispatch-v1",
        vec![
            ("operation", id("operation", &operation_id)),
            ("grant", id("operation", &grant_id)),
            ("attempt", id("operation", &attempt_id)),
            ("lease", id("operation", &lease_id)),
            ("performer", performer),
        ],
    );
    let dispatch_id = dispatch.content_id().unwrap();
    let invocation = local(
        "sandbox-invocation-v1",
        vec![
            ("dispatch", id("local-check", &dispatch_id)),
            ("command", id("local-check", &command_id)),
        ],
    );
    let selected_volume = volume_selection();
    let native_destination = local(
        "native-reservation-destination-v1",
        vec![
            ("invocation", invocation.clone()),
            ("installation", inputs.clone()),
            ("volume", selected_volume.clone()),
        ],
    );
    let destination = local(
        "local-check-sandbox-preparation-v1",
        vec![
            ("command", Datum::String(command.clone())),
            (
                "launcher",
                Datum::String("platform/sandbox/ubuntu-bwrap".into()),
            ),
            ("binding", native_destination.clone()),
        ],
    );
    let reservation = operation(
        "lifecycle-reservation-intent-v1",
        vec![
            ("dispatch", id("operation", &dispatch_id)),
            ("destination", destination.clone()),
        ],
    );
    let reservation_id = reservation.content_id().unwrap();
    let native_preparation = local(
        "native-entry-prepared-v2",
        vec![
            ("invocation", invocation.clone()),
            ("gate", Datum::String("test-gate".into())),
            ("entry-pid", Datum::String("1234".into())),
            (
                "entry-image",
                local(
                    "native-prepared-images-v2",
                    vec![
                        (
                            "entry",
                            Datum::Bytes(Sha256::digest(b"test-entry-image").to_vec()),
                        ),
                        (
                            "entry-runtime",
                            Datum::Symbol(Symbol::qualified(
                                "local-check",
                                "entry-runtime-plain-v1",
                            )),
                        ),
                        // Production form, and the same executables the
                        // installed observer's provider measured.
                        (
                            "program",
                            local(
                                "protected-program-content-v1",
                                vec![("sha256", Datum::Bytes(Sha256::digest(b"program").to_vec()))],
                            ),
                        ),
                        ("bwrap", Datum::Bytes(Sha256::digest(b"bwrap").to_vec())),
                        (
                            "dependencies",
                            Datum::Vector(vec![Datum::Vector(vec![
                                Datum::String("/lib/test-runtime.so".into()),
                                Datum::Vector(vec![Datum::Vector(vec![
                                    Datum::String("test-runtime.so".into()),
                                    Datum::Bytes(Sha256::digest(b"test-runtime").to_vec()),
                                ])]),
                            ])]),
                        ),
                    ],
                ),
            ),
            (
                "control-profile",
                Datum::Symbol(Symbol::qualified(
                    "native-control-profile",
                    "projection-admission-v1",
                )),
            ),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let mut owner_records = Vec::new();
    let mut postimages = None;
    // A refused owner never enters the checkout: it records nothing.
    if checkout && refused_script.is_none() {
        let copied = Datum::Bytes(CHECKOUT_INPUT.to_vec()).content_id().unwrap();
        owner_records.push(crate::native_acceptance_diagnostic::checkout_datum(
            &command_spec,
            std::slice::from_ref(&copied),
            // result.bin holds the copied input; absent.bin is not created.
            &[
                evidence_exec::RetainedOutputImage::File(copied.clone()),
                evidence_exec::RetainedOutputImage::Absent,
            ],
        ));
        postimages = Some(crate::native_acceptance_diagnostic::images_datum(
            &command_spec,
            &[
                evidence_exec::RetainedOutputImage::File(output_id.clone()),
                evidence_exec::RetainedOutputImage::Absent,
            ],
        ));
    }
    if let Some(selection) = command_spec.manifest().filter(|_| refused_script.is_none()) {
        let id = |bytes: &[u8]| Datum::Bytes(bytes.to_vec()).content_id().unwrap();
        owner_records.push(crate::native_acceptance_diagnostic::manifest_command_datum(
            selection,
            &id(crate::administrative_installation::TEST_OWNER_MANIFEST.as_bytes()),
            &id(crate::native_acceptance_diagnostic::interpreter_script(&command_spec).unwrap()),
        ));
    }
    let native_preparation = if owner_records.is_empty() {
        native_preparation
    } else {
        let Datum::Node { mut fields, .. } = native_preparation else {
            unreachable!()
        };
        let m5 = fields.pop().unwrap();
        fields.push((Symbol::new("owner-records"), Datum::Vector(owner_records)));
        fields.push(m5);
        Datum::Node {
            tag: Symbol::qualified("local-check", "native-entry-prepared-v3"),
            fields,
        }
    };
    let preparation = operation(
        "lifecycle-reserved-preparation-v1",
        vec![
            ("dispatch", id("operation", &dispatch_id)),
            ("reservation", id("operation", &reservation_id)),
            (
                "binding",
                local(
                    "local-check-sandbox-preparation-v1",
                    vec![
                        ("command", Datum::String(command.clone())),
                        (
                            "launcher",
                            Datum::String("platform/sandbox/ubuntu-bwrap".into()),
                        ),
                        ("binding", native_preparation.clone()),
                    ],
                ),
            ),
        ],
    );
    let preparation_id = preparation.content_id().unwrap();
    let release = operation(
        "lifecycle-release-intent-v1",
        vec![
            ("dispatch", id("operation", &dispatch_id)),
            ("preparation", id("operation", &preparation_id)),
            ("lease", id("operation", &lease_id)),
        ],
    );
    let release_id = release.content_id().unwrap();
    let receipt = operation(
        "lifecycle-release-receipt-v1",
        vec![
            ("dispatch", id("operation", &dispatch_id)),
            (
                "raw",
                released_error.map_or_else(
                    || Datum::String("performer-receipt".into()),
                    |(site, cause)| {
                        use crate::native_acceptance_verifier::preparation_record::{
                            DISPOSED, GATE_WRITE_FAILED, RETENTION_FAILED,
                        };
                        // The production stop's exact terminal.
                        let stopped =
                            crate::native_acceptance_verifier::preparation_record::STOPPED_TERMINAL;
                        let detail = match site {
                            "gate-release" => {
                                format!("{GATE_WRITE_FAILED}: {cause}{DISPOSED}{stopped}")
                            }
                            "diagnostic-publication" => cause.to_owned(),
                            _ => format!("{RETENTION_FAILED}: {cause}{DISPOSED}{stopped}"),
                        };
                        local(
                            "refusal-v1",
                            vec![
                                ("stage", Datum::String("sandbox unknown".into())),
                                ("detail", Datum::String(detail)),
                            ],
                        )
                    },
                ),
            ),
            ("release", id("operation", &release_id)),
        ],
    );
    let receipt_id = receipt.content_id().unwrap();
    assert!(matches!(result, FixtureResult::Satisfied) || phase == "observe");
    let completed_outcome = match result {
        FixtureResult::Satisfied => CompletedOutcome::Satisfied,
        FixtureResult::Diverged => CompletedOutcome::Diverged { exit: 101 },
        FixtureResult::StoppedTimeout => CompletedOutcome::StoppedAfterTimeout,
        FixtureResult::StoppedCancellation => CompletedOutcome::StoppedAfterCancellation,
    };
    let diverged = local(
        "local-check-diverged-v1",
        vec![
            ("exit-matches", Datum::Bool(false)),
            ("outputs-match", Datum::Bool(true)),
        ],
    );
    let stopped = matches!(
        result,
        FixtureResult::StoppedTimeout | FixtureResult::StoppedCancellation
    );
    let cause = match result {
        FixtureResult::StoppedTimeout => Some("wall_time"),
        FixtureResult::StoppedCancellation => Some("cancellation"),
        FixtureResult::Satisfied | FixtureResult::Diverged => None,
    };
    let marker = match result {
        FixtureResult::StoppedTimeout => b"BT1_NATIVE_TIMEOUT_STARTED:fixture".to_vec(),
        FixtureResult::StoppedCancellation => b"BT1_NATIVE_CANCELLATION_STARTED:fixture".to_vec(),
        FixtureResult::Satisfied | FixtureResult::Diverged => Vec::new(),
    };
    let stopped_prefixes = local(
        "native-observed-stream-prefixes-v1",
        vec![
            ("stdout", Datum::Bytes(marker.clone())),
            ("stderr", Datum::Bytes(Vec::new())),
            ("truncated", Datum::Bool(false)),
            ("stdout-eof", Datum::Bool(false)),
            ("stderr-eof", Datum::Bool(false)),
            ("stdout-error", Datum::Nil),
            ("stderr-error", Datum::Nil),
            ("completion-qualified", Datum::Bool(false)),
        ],
    );
    let stopped_execution = cause.map(|cause| {
        local(
            "sandbox-stopped-v3",
            vec![
                (
                    "report",
                    local(
                        "sandbox-report-admission-v1",
                        vec![
                            (
                                "launcher",
                                Datum::String("platform/sandbox/ubuntu-bwrap".into()),
                            ),
                            ("required-controls-proven", Datum::Bool(true)),
                            ("cleanup", Datum::String("native cleanup observed".into())),
                            ("cleanup-proven", Datum::Bool(true)),
                            ("controls", Datum::Vector(Vec::new())),
                            (
                                "limit-hits",
                                Datum::Vector(vec![Datum::String(cause.into())]),
                            ),
                        ],
                    ),
                ),
                (
                    "diagnostics",
                    local(
                        "native-stopped-diagnostics-v2",
                        vec![
                            ("cause", Datum::String(cause.into())),
                            ("observed-prefixes", stopped_prefixes.clone()),
                            (
                                "stop-record",
                                local(
                                    "native-stop-record-v1",
                                    vec![
                                        ("mechanism", Datum::String("cgroup-kill".into())),
                                        (
                                            "request-attempts",
                                            Datum::String(stop_request_attempts.into()),
                                        ),
                                        ("bound-nanoseconds", Datum::String("500000000".into())),
                                        ("elapsed-nanoseconds", Datum::String("3000000".into())),
                                        (
                                            "target-domain",
                                            Datum::String("/sim-fixture.slice/job/payload".into()),
                                        ),
                                        (
                                            "target-group",
                                            local(
                                                "native-object-correlation-v1",
                                                vec![
                                                    ("device", Datum::String("30".into())),
                                                    (
                                                        "inode",
                                                        Datum::String(
                                                            stop_target_inode.to_string(),
                                                        ),
                                                    ),
                                                ],
                                            ),
                                        ),
                                        (
                                            "owner-domain",
                                            Datum::String(
                                                "/system.slice/sim-fixture.service/supervisor"
                                                    .into(),
                                            ),
                                        ),
                                    ],
                                ),
                            ),
                            ("completion-qualified", Datum::Bool(false)),
                        ],
                    ),
                ),
            ],
        )
    });
    let completed = observation(
        &ObservationSpec {
            operation: &operation_id,
            observer: &observer,
            dispatch: Some(&dispatch_id),
            receipt: Some(&receipt_id),
            preparation: Some(&preparation_id),
            reservation: Some(&reservation_id),
            release: Some(&release_id),
            step: "receipt-persisted",
            tick: 20,
        },
        if let Some((_, cause)) = released_error {
            operation(
                "observation-unavailable-v1",
                vec![("reason", Datum::String(cause.into()))],
            )
        } else {
            operation(
                match result {
                    FixtureResult::Satisfied => "observation-satisfied-v1",
                    FixtureResult::Diverged
                    | FixtureResult::StoppedTimeout
                    | FixtureResult::StoppedCancellation => "observation-not-satisfied-v1",
                },
                vec![
                    (
                        "observed",
                        match result {
                            FixtureResult::Satisfied => output_contract.clone(),
                            FixtureResult::Diverged
                            | FixtureResult::StoppedTimeout
                            | FixtureResult::StoppedCancellation => diverged.clone(),
                        },
                    ),
                    (
                        "evidence",
                        local(
                            if stopped {
                                "local-check-observation-v2"
                            } else {
                                "local-check-observation-v1"
                            },
                            {
                                let mut fields = vec![
                                    ("command", Datum::String(command.clone())),
                                    (
                                        "exit",
                                        match result {
                                            FixtureResult::Satisfied => Datum::String("0".into()),
                                            FixtureResult::Diverged => Datum::String("101".into()),
                                            FixtureResult::StoppedTimeout
                                            | FixtureResult::StoppedCancellation => Datum::Nil,
                                        },
                                    ),
                                    (
                                        "outputs",
                                        Datum::Vector(vec![
                                            local(
                                                "output-path-v1",
                                                vec![
                                                    ("resource", Datum::String("work".into())),
                                                    (
                                                        "relative-path",
                                                        Datum::String("result.bin".into()),
                                                    ),
                                                    ("observed", id("local-check", &output_id)),
                                                ],
                                            ),
                                            local(
                                                "output-path-v1",
                                                vec![
                                                    ("resource", Datum::String("work".into())),
                                                    (
                                                        "relative-path",
                                                        Datum::String("absent.bin".into()),
                                                    ),
                                                    (
                                                        "observed",
                                                        Datum::Symbol(Symbol::qualified(
                                                            "output-observation",
                                                            "absent",
                                                        )),
                                                    ),
                                                ],
                                            ),
                                        ]),
                                    ),
                                    ("cleanup", Datum::Bool(true)),
                                ];
                                if let Some(execution) = stopped_execution.clone() {
                                    fields.push(("execution", execution));
                                }
                                fields
                            },
                        ),
                    ),
                ],
            )
        },
    );
    assemble_lifecycle_fixture(LifecycleAssembly {
        completed,
        operation_id: &operation_id,
        dispatch_id: &dispatch_id,
        receipt_id: &receipt_id,
        preparation_id: &preparation_id,
        reservation_id: &reservation_id,
        release_id: &release_id,
        result,
        released_error,
        intent,
        grant,
        negative,
        lease,
        dispatch,
        attempt,
        reservation,
        preparation,
        release,
        receipt,
        cancellation,
        phase,
        native_preparation,
        selected_volume,
        native_destination,
        invocation,
        stopped,
        marker,
        inputs,
        job,
        completed_outcome,
        postimages,
    })
}
