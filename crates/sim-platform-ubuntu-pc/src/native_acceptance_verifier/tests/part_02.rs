// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// The startup fixture with the installed build controller's rows exactly
/// when `controlled`, whatever the lifecycle's outcome.
pub(super) fn startup_fixture_with(
    lifecycle: &TestLifecycleFixture,
    mode: StartupMode,
    replacement: Option<(usize, Datum)>,
    controlled: bool,
) -> StartupFixture {
    let rows = startup_prefix(lifecycle);
    let (suffix, observed) = startup_suffix(lifecycle, &rows, mode);
    let mut values = rows.values;
    values.extend(suffix);
    if let Some((index, replacement)) = replacement {
        values[index] = replacement;
    }
    let mut kinds = match mode {
        StartupMode::Complete => COMPLETE_KINDS.to_vec(),
        StartupMode::Incomplete => INCOMPLETE_KINDS.to_vec(),
        StartupMode::TerminalizedIncomplete | StartupMode::TerminalizedBeforeAcknowledgement => {
            TERMINALIZED_INCOMPLETE_KINDS.to_vec()
        }
    };
    // A controlled startup carries its installed build controller: listen and
    // admission before self-admission is observed (the admin unit is ready only
    // once its controller connected), observation before acceptance.
    if controlled {
        let [listen, admitted, observed_control] = controller_rows(lifecycle);
        let last = values.len() - 1;
        values.insert(last, observed_control);
        kinds.insert(last, "administrative-controller-observed");
        for (offset, (kind, value)) in [
            ("administrative-controller-listen-intent", listen.clone()),
            ("administrative-controller-listen-observed", listen),
            ("administrative-controller-admitted", admitted),
        ]
        .into_iter()
        .enumerate()
        {
            values.insert(7 + offset, value);
            kinds.insert(7 + offset, kind);
        }
    }
    StartupFixture {
        snapshot: snapshot(&kinds, values),
        observed,
    }
}

/// The connector uid of the fixture's installed build controller: neither
/// root nor the fixture workload (65534).
pub(super) const TEST_CONTROLLER_UID: u32 = 1018;

/// The installed build controller's listen, admission and observation rows
/// for a cancelled lifecycle fixture.
pub(super) fn controller_rows(lifecycle: &TestLifecycleFixture) -> [Datum; 3] {
    let (request, cancellation) =
        crate::native_acceptance_diagnostic::test_lifecycle_request_and_cancellation(
            &lifecycle.state,
        );
    let endpoint = crate::administrative_installation::configured_endpoint(
        &crate::administrative_installation::test_configuration_fixture(),
    )
    .unwrap();
    let listen = local(
        "administrative-controller-listen-v1",
        vec![
            (
                "policy",
                Datum::String("/etc/sim/controllers/selected.sxb".into()),
            ),
            (
                "endpoint",
                Datum::String(endpoint.to_string_lossy().into_owned()),
            ),
        ],
    );
    let configuration = crate::administrative_installation::test_policy_configuration(
        &request,
        TEST_CONTROLLER_UID,
    );
    let file = |bytes: &[u8], inode: u64| {
        local(
            "installed-controller-file-v1",
            vec![
                ("device", Datum::String("10".into())),
                ("inode", Datum::String(inode.to_string())),
                ("sha256", Datum::Bytes(Sha256::digest(bytes).to_vec())),
            ],
        )
    };
    let admitted = local(
        "administrative-controller-admission-v1",
        vec![
            (
                "policy",
                local(
                    "installed-controller-policy-v1",
                    vec![
                        ("configuration", Datum::Bytes(configuration.clone())),
                        ("configuration-file", file(&configuration, 40)),
                        ("unit-file", file(b"controller unit", 41)),
                        ("image", file(b"controller image", 42)),
                    ],
                ),
            ),
            ("unit", Datum::String("sim-nv12-controller.service".into())),
            ("invocation", Datum::String("c".repeat(32))),
            (
                "boot",
                Datum::String("11111111-1111-1111-1111-111111111111".into()),
            ),
            ("pid", Datum::String("4321".into())),
            ("start-ticks", Datum::String("8765".into())),
        ],
    );
    let frame = sim_lib_server::encode_transport_frame(
        &crate::administrative_installation::controller_request_frame(&request).unwrap(),
    )
    .unwrap();
    let observed = local(
        "administrative-controller-observation-v1",
        vec![
            ("received", Datum::Bytes(frame)),
            (
                "control",
                cancellation.unwrap_or_else(|| {
                    Datum::String("worker returned before another control poll".into())
                }),
            ),
            ("cleanup-qualified", Datum::Bool(false)),
        ],
    );
    [listen, admitted, observed]
}

/// An owner-refused startup journal whose durable refusal is `refusal` and,
/// when given, whose refused native preparation is `prepared`. The final
/// observation is rebuilt consistently, as the producer would write it.
pub(super) fn refused_startup_fixture(
    lifecycle: &TestLifecycleFixture,
    refusal: Datum,
    prepared: Option<Datum>,
) -> StartupFixture {
    let mut rows = startup_prefix(lifecycle);
    if let Some(prepared) = prepared {
        rows.prepared = prepared;
    }
    let (suffix, observed) = refused_suffix(lifecycle, &rows, refusal);
    let mut values = rows.values;
    values.truncate(14);
    values.extend(suffix);
    let kinds = COMPLETE_KINDS[..14]
        .iter()
        .chain(&REFUSED_SUFFIX)
        .copied()
        .collect::<Vec<_>>();
    StartupFixture {
        snapshot: snapshot(&kinds, values),
        observed,
    }
}

/// One released post-gate failure as its producer journals it.
pub(super) struct ReleasedErrorSpec<'a> {
    pub(super) site: &'a str,
    pub(super) cause: &'a str,
    pub(super) stops: &'a str,
    pub(super) retained: Datum,
    pub(super) fence: &'a str,
}

/// A released post-gate failure startup journal: the fifteen common rows,
/// then cleanup and the native observation of the site's disposition.
pub(super) fn released_error_startup_fixture(
    lifecycle: &TestLifecycleFixture,
    spec: &ReleasedErrorSpec<'_>,
) -> StartupFixture {
    let rows = startup_prefix(lifecycle);
    let operation = test_operation_snapshot(lifecycle);
    let release = operation
        .datum(&operation.entries()[6].payloads[0])
        .unwrap()
        .clone();
    let release_id = release.content_id().unwrap();
    let prefix = snapshot(&COMPLETE_KINDS[..15], rows.values.clone());
    let cut = local(
        "native-preparation-acknowledgement-cut-v1",
        vec![
            ("entry", prefix.entries()[14].canonical_datum()),
            ("fence", Datum::String(spec.fence.into())),
            ("preparation", rows.prepared.clone()),
            ("injected", Datum::Bool(true)),
            ("before-commit", Datum::Bool(false)),
            ("release", release),
            ("release-error", Datum::String(spec.cause.into())),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let control = local(
        "native-post-gate-failure-control-v1",
        vec![
            ("site", Datum::String(spec.site.into())),
            ("expected-cause", Datum::String(spec.cause.into())),
            ("actual-cause", Datum::String(spec.cause.into())),
            (
                "gate-release",
                Datum::Vector(vec![
                    Datum::Symbol(release_id.algorithm.clone()),
                    Datum::Bytes(release_id.bytes.to_vec()),
                ]),
            ),
            ("request-stop-count", Datum::String(spec.stops.into())),
            (
                "pre-cleanup-quiescence",
                local(
                    "native-released-error-pre-cleanup-quiescence-v1",
                    vec![
                        ("populated", Datum::Bool(false)),
                        ("current-tasks", Datum::String("0".into())),
                        ("member-pids", Datum::Vector(vec![])),
                        ("m5-qualified", Datum::Bool(false)),
                    ],
                ),
            ),
            ("retained-diagnostics", spec.retained.clone()),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let observed = AcceptanceObservation::native(
        cut,
        lifecycle.cleanup.clone(),
        control,
        lifecycle.canary.clone(),
    )
    .unwrap();
    let mut values = rows.values;
    values.extend([
        rows.destination.clone(),
        rows.canary.clone(),
        lifecycle.cleanup.clone(),
        observed.canonical_datum().clone(),
    ]);
    let kinds = COMPLETE_KINDS[..15]
        .iter()
        .chain(&COMPLETE_KINDS[16..])
        .copied()
        .collect::<Vec<_>>();
    StartupFixture {
        snapshot: snapshot(&kinds, values),
        observed: Some(observed),
    }
}

/// A completed capture's retained diagnostics, as the producer keeps them.
pub(super) fn retained_capture(lifecycle: &TestLifecycleFixture) -> Datum {
    capture(&lifecycle.positive, 0)
}

/// The startup fixture with its row `index` replaced and the chain rebuilt.
pub(super) fn replace_startup_row(
    startup: &StartupFixture,
    index: usize,
    replacement: Datum,
) -> StartupFixture {
    let kinds = startup
        .snapshot
        .entries()
        .iter()
        .map(|entry| entry.kind.name.to_string())
        .collect::<Vec<_>>();
    let mut values = startup
        .snapshot
        .entries()
        .iter()
        .map(|entry| startup.snapshot.datum(&entry.payloads[0]).unwrap().clone())
        .collect::<Vec<_>>();
    // A replaced final row is also the producer's diagnostic observation.
    let observed = if index + 1 == values.len() {
        AcceptanceObservation::try_from_datum(replacement.clone()).ok()
    } else {
        startup.observed.clone()
    };
    values[index] = replacement;
    StartupFixture {
        snapshot: snapshot(
            &kinds.iter().map(String::as_str).collect::<Vec<_>>(),
            values,
        ),
        observed,
    }
}

pub(super) fn hex(value: Datum) -> String {
    let bytes = encode_frame(&Expr::from(value)).unwrap();
    let mut result = String::with_capacity(bytes.0.len() * 2);
    for byte in bytes.0 {
        write!(&mut result, "{byte:02x}").unwrap();
    }
    result
}

pub(super) fn complete_log(lifecycle: &TestLifecycleFixture, startup: &StartupFixture) -> String {
    try_complete_log(lifecycle, startup).unwrap()
}

/// Builds the native completion log, surfacing a refused diagnostic.
pub(super) fn try_complete_log(
    lifecycle: &TestLifecycleFixture,
    startup: &StartupFixture,
) -> sim_kernel::Result<String> {
    let head = startup.snapshot.head().unwrap();
    let previous_entry = &startup.snapshot.entries()[startup.snapshot.entries().len() - 2];
    let previous = JournalHead {
        sequence: previous_entry.sequence,
        entry: previous_entry.id.clone(),
    };
    let diagnostic = NativeAcceptanceDiagnostic::new(
        startup.observed.clone().unwrap(),
        head,
        Some(&previous),
        lifecycle.inputs.clone(),
        service("test.service", TEST_INVOCATION),
    )?;
    let terminal = if lifecycle.outcome.raw_wait_status() == Some(0) {
        "result=success code=exited status=0"
    } else {
        "result=exit-code code=exited status=2"
    };
    Ok(format!(
        "SIM_NATIVE_ACCEPTANCE_CUT_BINARY {}\nSIM_NATIVE_ACCEPTANCE_BINARY {}\nEND_SIM_NATIVE_ACCEPTANCE\nsim: actual output\nSIM_COMPONENT_TERMINAL unit=test.service invocation={TEST_INVOCATION} {terminal}\n",
        hex(field(diagnostic.observed().canonical_datum(), "cut").clone()),
        hex(diagnostic.canonical_datum()),
    ))
}

pub(super) fn terminalized_incomplete_log(
    lifecycle: &TestLifecycleFixture,
    startup: &StartupFixture,
) -> String {
    complete_log(lifecycle, startup).replace(
        "result=success code=exited status=0",
        "result=exit-code code=exited status=2",
    )
}

#[test]
fn exported_complete_verifier_joins_every_startup_row_and_refuses_rechained_middle() {
    let lifecycle = test_lifecycle_fixture("observe");
    let operation = test_operation_snapshot(&lifecycle);
    let valid = startup_fixture(&lifecycle, StartupMode::Complete, None);
    let log = complete_log(&lifecycle, &valid);
    let complete = verify_complete_native_acceptance(
        &log,
        &valid.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    );
    assert!(complete.is_ok(), "{complete:?}");
    let complete = complete.unwrap();
    assert_eq!(
        complete.installed_job().command().id(),
        complete.installed_job().request().command(),
    );
    assert_eq!(complete.installed_job().workload_uid(), 65534);
    assert_eq!(
        complete
            .installed_job()
            .native_inputs_datum()
            .content_id()
            .unwrap(),
        field(complete.canonical_datum(), "native-inputs")
            .content_id()
            .unwrap(),
    );
    let mut wrong_job_bytes = lifecycle.job.clone();
    wrong_job_bytes[0] ^= 1;
    assert!(
        verify_complete_native_acceptance(
            &log,
            &valid.snapshot,
            &operation,
            &wrong_job_bytes,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err()
    );
    let (foreign_job, foreign_command, _) = crate::administrative_installation::test_lifecycle_job(
        OutputContract::new([0], vec![]).unwrap(),
    );
    let records = project_verified_lifecycle_records(&operation).unwrap();
    assert!(
        validate_installed_job(
            &foreign_job,
            &(
                Datum::Bytes(foreign_job.clone()).content_id().unwrap(),
                foreign_command.id().clone(),
                65534,
            ),
            records.values().next().unwrap(),
            &valid.snapshot,
        )
        .is_err()
    );
    let foreign = startup_fixture(
        &lifecycle,
        StartupMode::Complete,
        Some((10, Datum::String("foreign middle owner".into()))),
    );
    assert!(
        verify_complete_native_acceptance(
            &log,
            &foreign.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err()
    );
}

#[test]
fn final_cleanup_may_only_settle_below_the_cleanup_row() {
    // PN-2 natively: the final observation's read-only cleanup sample is
    // taken after the cleanup row, and the emptied domain's memory fell
    // between the two reads (483328 -> 454656). Only that fall is admitted.
    let with_memory = |memory: &str, usage: &str| {
        let mut domain = valid_terminal_domain(&test_lifecycle_fixture("observe"));
        replace_field(&mut domain, "current-memory", Datum::String(memory.into()));
        replace_field(&mut domain, "cpu-usage-us", Datum::String(usage.into()));
        domain
    };
    let mut lifecycle = test_lifecycle_fixture("observe");
    install_terminal_domain(&mut lifecycle, with_memory("454656", "2"));
    let operation = test_operation_snapshot(&lifecycle);
    let valid = startup_fixture(&lifecycle, StartupMode::Complete, None);
    let verify = |startup: &StartupFixture| {
        // A replaced row rechains the journal; the log names the new head.
        verify_complete_native_acceptance(
            &complete_log(&lifecycle, startup),
            &startup.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
    };
    assert!(verify(&valid).is_ok());
    let row = |memory: &str, usage: &str| {
        let mut row = test_lifecycle_fixture("observe");
        install_terminal_domain(&mut row, with_memory(memory, usage));
        replace_startup_row(&valid, 18, row.cleanup)
    };
    let settled = verify(&row("483328", "2"));
    assert!(settled.is_ok(), "{settled:?}");
    for (memory, usage, label) in [
        ("450000", "2", "memory rose after the row"),
        ("483328", "1", "cpu activity after the row (1 -> 2)"),
    ] {
        let error = verify(&row(memory, usage)).unwrap_err().to_string();
        assert!(
            error.contains("startup cleanup/canary closure differs"),
            "{label}: {error}"
        );
    }
}

#[test]
fn terminalized_before_acknowledgement_imports_committed_owner_prefix_only() {
    let lifecycle = test_lifecycle_fixture("before-acknowledgement");
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(
        &lifecycle,
        StartupMode::TerminalizedBeforeAcknowledgement,
        None,
    );
    let log = terminalized_incomplete_log(&lifecycle, &startup);
    let verified = verify_terminalized_before_acknowledgement_details(
        &log,
        &startup.snapshot,
        &operation,
        &lifecycle.job,
    );
    assert!(verified.is_ok(), "{verified:?}");

    let before_cas = test_lifecycle_fixture("before-cas");
    let before_cas_operation = test_operation_snapshot(&before_cas);
    assert!(
        verify_terminalized_before_acknowledgement_details(
            &log,
            &startup.snapshot,
            &before_cas_operation,
            &lifecycle.job,
        )
        .is_err(),
        "an uncommitted five-row prefix cannot establish terminal-before-ack"
    );

    let completed = test_lifecycle_fixture("observe");
    assert!(
        verify_terminalized_before_acknowledgement_details(
            &log,
            &startup.snapshot,
            &test_operation_snapshot(&completed),
            &lifecycle.job,
        )
        .is_err(),
        "release/receipt/outcome rows cannot establish terminal-before-ack"
    );
    assert!(
        verify_terminalized_before_acknowledgement_details(
            &log.replace("unit=test.service", "unit=substituted.service"),
            &startup.snapshot,
            &operation,
            &lifecycle.job,
        )
        .is_err(),
        "caller text cannot substitute the producer-owned service"
    );
    let mut changed_job = lifecycle.job.clone();
    changed_job[0] ^= 1;
    assert!(
        verify_terminalized_before_acknowledgement_details(
            &log,
            &startup.snapshot,
            &operation,
            &changed_job,
        )
        .is_err(),
        "installed source substitution"
    );
}

#[test]
fn terminalized_before_acknowledgement_refuses_wrong_producer_failure_class() {
    let lifecycle = test_lifecycle_fixture("before-acknowledgement");
    let operation = test_operation_snapshot(&lifecycle);
    let wrong_startup = startup_fixture(&lifecycle, StartupMode::TerminalizedIncomplete, None);
    let wrong_log = terminalized_incomplete_log(&lifecycle, &wrong_startup);
    assert!(
        verify_terminalized_before_acknowledgement_details(
            &wrong_log,
            &wrong_startup.snapshot,
            &operation,
            &lifecycle.job,
        )
        .is_err(),
        "before-CAS abandonment cannot be relabeled terminal-before-ack"
    );
}

#[test]
fn exported_complete_verifier_types_deliberate_divergence_and_refuses_substitution() {
    let lifecycle = test_diverged_lifecycle_fixture();
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    let log = complete_log(&lifecycle, &startup);
    let verified = verify_complete_native_acceptance(
        &log,
        &startup.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap();
    assert_eq!(verified.class(), NativeAcceptanceClass::CompletedDiverged);
    assert_eq!(
        verified.identity(),
        &verified.canonical_datum().content_id().unwrap()
    );
    assert!(
        verified
            .summary()
            .contains("native-authority=false m5-qualified=false")
    );

    let success = test_lifecycle_fixture("observe");
    assert!(
        verify_complete_native_acceptance(
            &log,
            &startup.snapshot,
            &test_operation_snapshot(&success),
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err(),
        "success journal substituted for deliberate divergence"
    );
    assert!(
        verify_complete_native_acceptance(
            &log.replace(
                "result=exit-code code=exited status=2",
                "result=success code=exited status=0",
            ),
            &startup.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err(),
        "divergence relabeled as service success"
    );
    let mut foreign_job = lifecycle.job.clone();
    foreign_job[0] ^= 1;
    assert!(
        verify_complete_native_acceptance(
            &log,
            &startup.snapshot,
            &operation,
            &foreign_job,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err(),
        "foreign installed job substituted"
    );

    let commentary_changed = log.replace("sim: actual output", "sim: changed commentary");
    let rebound = verify_complete_native_acceptance(
        &commentary_changed,
        &startup.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap();
    assert_eq!(rebound.class(), NativeAcceptanceClass::CompletedDiverged);
    assert_ne!(verified.identity(), rebound.identity());
}
