// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#[test]
fn complete_verifier_types_timeout_and_cancellation_from_matching_owner_records() {
    for (mut lifecycle, expected, foreign) in [
        (
            test_stopped_timeout_lifecycle_fixture(),
            NativeAcceptanceClass::StoppedAfterTimeout,
            test_stopped_cancellation_lifecycle_fixture(),
        ),
        (
            test_stopped_cancellation_lifecycle_fixture(),
            NativeAcceptanceClass::StoppedAfterCancellation,
            test_stopped_timeout_lifecycle_fixture(),
        ),
    ] {
        let terminal_domain = valid_terminal_domain(&lifecycle);
        install_terminal_domain(&mut lifecycle, terminal_domain);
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
        assert_eq!(verified.class(), expected);

        let foreign_capture = stopped_capture(&foreign.positive, foreign.outcome);
        let substituted = startup_fixture(
            &lifecycle,
            StartupMode::Complete,
            Some((15, foreign_capture)),
        );
        let substituted_log = complete_log(&lifecycle, &substituted);
        assert!(
            verify_complete_native_acceptance(
                &substituted_log,
                &substituted.snapshot,
                &operation,
                &lifecycle.job,
                "test.service",
                TEST_INVOCATION,
            )
            .is_err(),
            "a stopped startup classification or prefix cannot be substituted",
        );
    }
}

#[test]
fn a_cancellation_verifies_only_with_its_exact_installed_build_controller() {
    let mut lifecycle = test_stopped_cancellation_lifecycle_fixture();
    let terminal_domain = valid_terminal_domain(&lifecycle);
    install_terminal_domain(&mut lifecycle, terminal_domain);
    let operation = test_operation_snapshot(&lifecycle);
    let verify = |startup: &StartupFixture| {
        verify_complete_native_acceptance(
            &complete_log(&lifecycle, startup),
            &startup.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
    };
    let valid = startup_fixture(&lifecycle, StartupMode::Complete, None);
    let verified = verify(&valid).unwrap();
    assert_eq!(
        verified.class(),
        NativeAcceptanceClass::StoppedAfterCancellation
    );
    // The summary names the one admitted controller unit and invocation.
    let (unit, invocation) =
        crate::native_acceptance_diagnostic::admitted_controller(&valid.snapshot)
            .unwrap()
            .unwrap();
    assert!(
        verified
            .summary()
            .contains(&format!(" controller={unit}:{invocation} ")),
        "{}",
        verified.summary()
    );
    let mut defects = cancellation_observation_defects(&valid, &lifecycle);
    defects.extend(controller_admission_defects(&valid));
    defects.push((
        "controlled startup without its controller rows",
        startup_fixture_with(&lifecycle, StartupMode::Complete, None, false),
    ));
    for (label, startup) in defects {
        assert!(verify(&startup).is_err(), "{label}");
    }
    assert_controller_selection_agreement();
}

fn cancellation_observation_defects(
    valid: &StartupFixture,
    lifecycle: &TestLifecycleFixture,
) -> Vec<(&'static str, StartupFixture)> {
    let row = |index| startup_row(valid, index);
    let observed_at = valid.snapshot.entries().len() - 2;
    let (request, _) = crate::native_acceptance_diagnostic::test_lifecycle_request_and_cancellation(
        &lifecycle.state,
    );
    let mut foreign_listen = row(7);
    replace_field(
        &mut foreign_listen,
        "policy",
        Datum::String("/etc/sim/controllers/foreign.sxb".into()),
    );
    let workload_connector = workload_connector_admission(row(9), &request);
    let mut forged_frame = row(observed_at);
    replace_field(
        &mut forged_frame,
        "received",
        Datum::Bytes(b"forged".to_vec()),
    );
    let mut foreign_control = row(observed_at);
    replace_field(
        &mut foreign_control,
        "control",
        Datum::String("worker returned before another control poll".into()),
    );
    let mut observed_listen = row(8);
    replace_field(
        &mut observed_listen,
        "policy",
        Datum::String("/etc/sim/controllers/other.sxb".into()),
    );
    let mut foreign_endpoint = row(7);
    replace_field(
        &mut foreign_endpoint,
        "endpoint",
        Datum::String("/run/sim/foreign/endpoint".into()),
    );
    let mut qualified = row(observed_at);
    replace_field(&mut qualified, "cleanup-qualified", Datum::Bool(true));
    vec![
        (
            "foreign listen policy",
            replace_startup_row(
                &replace_startup_row(valid, 8, foreign_listen.clone()),
                9,
                foreign_listen,
            ),
        ),
        (
            "workload uid as connector",
            replace_startup_row(valid, 9, workload_connector),
        ),
        (
            "forged received frame",
            replace_startup_row(valid, observed_at, forged_frame),
        ),
        (
            "control other than the cancellation row",
            replace_startup_row(valid, observed_at, foreign_control),
        ),
        (
            "listen observed differs from its intent",
            replace_startup_row(valid, 8, observed_listen),
        ),
        (
            "foreign listen endpoint",
            replace_startup_row(
                &replace_startup_row(valid, 7, foreign_endpoint.clone()),
                8,
                foreign_endpoint,
            ),
        ),
        (
            "cleanup-qualified observation",
            replace_startup_row(valid, observed_at, qualified),
        ),
    ]
}

fn workload_connector_admission(
    mut workload_connector: Datum,
    request: &evidence_exec::LocalCheckRequest,
) -> Datum {
    let workload_policy =
        crate::administrative_installation::test_policy_configuration(request, 65534);
    let mut policy = field(&workload_connector, "policy").clone();
    replace_field(
        &mut policy,
        "configuration",
        Datum::Bytes(workload_policy.clone()),
    );
    let mut file = field(&policy, "configuration-file").clone();
    replace_field(
        &mut file,
        "sha256",
        Datum::Bytes(Sha256::digest(&workload_policy).to_vec()),
    );
    replace_field(&mut policy, "configuration-file", file);
    replace_field(&mut workload_connector, "policy", policy);
    workload_connector
}

fn startup_row(startup: &StartupFixture, index: usize) -> Datum {
    startup
        .snapshot
        .datum(&startup.snapshot.entries()[index].payloads[0])
        .unwrap()
        .clone()
}

fn controller_admission_defects(valid: &StartupFixture) -> Vec<(&'static str, StartupFixture)> {
    let row = |index| startup_row(valid, index);
    let with_admission = |name: &str, value: Datum| {
        let mut admission = row(9);
        replace_field(&mut admission, name, value);
        admission
    };
    let digest_mismatch = {
        let mut admission = row(9);
        let mut policy = field(&admission, "policy").clone();
        let mut file = field(&policy, "configuration-file").clone();
        replace_field(&mut file, "sha256", Datum::Bytes(vec![0; 32]));
        replace_field(&mut policy, "configuration-file", file);
        replace_field(&mut admission, "policy", policy);
        admission
    };
    let foreign_unit = with_admission("unit", Datum::String("sim-other.service".into()));
    let foreign_boot = with_admission(
        "boot",
        Datum::String("22222222-2222-2222-2222-222222222222".into()),
    );
    let admin_invocation = with_admission("invocation", Datum::String(TEST_INVOCATION.into()));
    let mut admission_defects = vec![
        ("nil invocation", with_admission("invocation", Datum::Nil)),
        ("zero pid", with_admission("pid", Datum::String("0".into()))),
        (
            "noncanonical pid",
            with_admission("pid", Datum::String("04321".into())),
        ),
        (
            "zero start ticks",
            with_admission("start-ticks", Datum::String("0".into())),
        ),
        (
            "noncanonical start ticks",
            with_admission("start-ticks", Datum::String("08765".into())),
        ),
        (
            "invalid invocation token",
            with_admission("invocation", Datum::String("not a token!".into())),
        ),
        (
            "pid beyond the kernel's range",
            with_admission("pid", Datum::String((u64::from(u32::MAX) + 1).to_string())),
        ),
    ];
    for file in ["configuration-file", "unit-file", "image"] {
        let mut admission = row(9);
        let mut policy = field(&admission, "policy").clone();
        let mut measurement = field(&policy, file).clone();
        replace_field(&mut measurement, "inode", Datum::String("0".into()));
        replace_field(&mut policy, file, measurement);
        replace_field(&mut admission, "policy", policy);
        admission_defects.push((file, admission));
    }
    let mut defects = vec![
        (
            "configuration digest differs",
            replace_startup_row(valid, 9, digest_mismatch),
        ),
        (
            "admission unit other than the policy's",
            replace_startup_row(valid, 9, foreign_unit),
        ),
        (
            "admission on another boot",
            replace_startup_row(valid, 9, foreign_boot),
        ),
        (
            "admission reusing the admin service's invocation",
            replace_startup_row(valid, 9, admin_invocation),
        ),
        (
            "malformed admission field",
            replace_startup_row(valid, 9, Datum::Nil),
        ),
    ];
    defects.extend(
        admission_defects
            .into_iter()
            .map(|(label, admission)| (label, replace_startup_row(valid, 9, admission))),
    );
    defects
}

fn assert_controller_selection_agreement() {
    // A cancellation whose startup selects no build controller is refused
    // for exactly that reason, not for a malformed layout.
    let mut uncontrolled =
        crate::native_acceptance_diagnostic::test_uncontrolled_cancellation_lifecycle_fixture();
    let terminal_domain = valid_terminal_domain(&uncontrolled);
    install_terminal_domain(&mut uncontrolled, terminal_domain);
    let startup = startup_fixture_with(&uncontrolled, StartupMode::Complete, None, false);
    let error = verify_complete_native_acceptance(
        &complete_log(&uncontrolled, &startup),
        &startup.snapshot,
        &test_operation_snapshot(&uncontrolled),
        &uncontrolled.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("installed build controller and stop after cancellation differ"),
        "{error}"
    );
    // A controlled startup whose operation was not cancelled is refused for
    // exactly that reason.
    let mut completion =
        crate::native_acceptance_diagnostic::test_controlled_completion_lifecycle_fixture();
    let terminal_domain = valid_terminal_domain(&completion);
    install_terminal_domain(&mut completion, terminal_domain);
    let startup = startup_fixture_with(&completion, StartupMode::Complete, None, true);
    let error = verify_complete_native_acceptance(
        &complete_log(&completion, &startup),
        &startup.snapshot,
        &test_operation_snapshot(&completion),
        &completion.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("installed build controller and stop after cancellation differ"),
        "{error}"
    );
}

#[test]
fn an_observer_provider_production_could_not_emit_is_refused() {
    use crate::native_acceptance_diagnostic::{
        TestProviderVariant, test_provider_variant_lifecycle_fixture,
    };
    let verify = |variant| {
        let mut lifecycle = test_provider_variant_lifecycle_fixture(variant);
        let terminal_domain = valid_terminal_domain(&lifecycle);
        install_terminal_domain(&mut lifecycle, terminal_domain);
        let operation = test_operation_snapshot(&lifecycle);
        let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
        // A provider the lifecycle validator already refuses cannot even
        // form a log; either refusal counts.
        let log = try_complete_log(&lifecycle, &startup).map_err(|error| error.to_string())?;
        verify_complete_native_acceptance(
            &log,
            &startup.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
    };
    assert_eq!(verify(TestProviderVariant::Exact), Ok(()));
    // Shape-legal substitutions reach the join to the installed job and are
    // refused there, by name.
    for variant in [
        TestProviderVariant::ForeignBwrap,
        TestProviderVariant::ForeignProgram,
        TestProviderVariant::ForgedBwrapDigest,
        TestProviderVariant::ForgedProgramDigest,
        TestProviderVariant::NoResources,
        TestProviderVariant::ResourceField(0),
        TestProviderVariant::ResourceField(1),
        TestProviderVariant::ResourceField(2),
        TestProviderVariant::ResourceField(3),
    ] {
        let error = verify(variant).unwrap_err();
        assert!(
            error.contains("installed observer provider differs from the installed job"),
            "{error}"
        );
    }
    // Forms production never emits are refused by the lifecycle validator
    // before any log exists.
    for variant in [
        TestProviderVariant::RetaggedProgram,
        TestProviderVariant::ProgramRoleSwapped,
        TestProviderVariant::ShortProgramDigest,
        TestProviderVariant::LegacyProvider,
        TestProviderVariant::ExtraResourceColumn,
    ] {
        let error = verify(variant).unwrap_err();
        assert!(
            !error.contains("installed observer provider differs from the installed job"),
            "{error}"
        );
    }
}

#[test]
fn a_before_cas_provider_is_joined_to_the_startup_prepared_images() {
    use crate::native_acceptance_diagnostic::{
        TestProviderVariant, test_provider_variant_before_cas_lifecycle_fixture,
    };
    let verify = |variant| {
        let lifecycle = test_provider_variant_before_cas_lifecycle_fixture(variant);
        let operation = test_operation_snapshot(&lifecycle);
        let startup = startup_fixture(&lifecycle, StartupMode::Incomplete, None);
        let log = format!(
            "SIM_NATIVE_ACCEPTANCE_CUT_BINARY {}\nsim: injected before CAS\nSIM_COMPONENT_TERMINAL unit=test.service invocation={TEST_INVOCATION} result=exit-code code=exited status=2\n",
            hex(lifecycle.cut.clone()),
        );
        verify_incomplete_before_final_native_acceptance(
            &log,
            &startup.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
    };
    assert_eq!(verify(TestProviderVariant::Exact), Ok(()));
    for variant in [
        TestProviderVariant::ForgedBwrapDigest,
        TestProviderVariant::ForgedProgramDigest,
    ] {
        let error = verify(variant).unwrap_err();
        assert!(
            error.contains("installed observer provider differs from the installed job"),
            "{error}"
        );
    }
}

#[test]
fn completed_capture_refuses_forged_classification_output_truncation_and_status() {
    let lifecycle = test_lifecycle_fixture("observe");
    let operation = test_operation_snapshot(&lifecycle);
    let base = capture(&lifecycle.positive, 0);
    let mut specimens = Vec::new();

    let mut classification = base.clone();
    replace_field(
        &mut classification,
        "classification",
        Datum::String("capture-failed".into()),
    );
    specimens.push(classification);
    let mut missing_output = base.clone();
    replace_field(&mut missing_output, "output", Datum::Nil);
    specimens.push(missing_output);
    for (name, replacement) in [
        ("truncated", Datum::Bool(true)),
        ("raw-wait-status", Datum::String("9".into())),
    ] {
        let mut changed = base.clone();
        let output = match &mut changed {
            Datum::Node { fields, .. } => fields
                .iter_mut()
                .find(|(key, _)| key == &Symbol::new("output"))
                .map(|(_, value)| value)
                .unwrap(),
            _ => panic!("capture node"),
        };
        replace_field(output, name, replacement);
        specimens.push(changed);
    }

    for specimen in specimens {
        let startup = startup_fixture(&lifecycle, StartupMode::Complete, Some((15, specimen)));
        let log = complete_log(&lifecycle, &startup);
        assert!(
            verify_complete_native_acceptance(
                &log,
                &startup.snapshot,
                &operation,
                &lifecycle.job,
                "test.service",
                TEST_INVOCATION,
            )
            .is_err()
        );
    }
}

#[test]
fn satisfied_observation_is_bound_to_intent_command_outputs_and_cleanup() {
    let lifecycle = test_lifecycle_fixture("observe");
    let operation = test_operation_snapshot(&lifecycle);
    let records = project_verified_lifecycle_records(&operation).unwrap();
    let record = records.values().next().unwrap();
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    let installed = validate_installed_job(
        &lifecycle.job,
        &native_acceptance_diagnostic::complete_installed_job_claim(&startup.snapshot).unwrap(),
        record,
        &startup.snapshot,
    )
    .unwrap();
    let verified = validate_local_check_observation(record, &installed).unwrap();
    assert_eq!(verified.class, VerifiedObservationClass::Satisfied);
    assert_eq!(verified.exit, Some(0));
    let request = LocalCheckRequest::from_datum(record.intent().target()).unwrap();
    let contract = OutputContract::from_datum(record.intent().intended_result()).unwrap();
    let PostconditionResponse::Satisfied { evidence, .. } =
        record.observations().last().unwrap().response()
    else {
        panic!("satisfied observation")
    };
    assert_eq!(
        observation_matches_contract(evidence, &request, &contract).unwrap(),
        (Some(0), true, true, None)
    );

    let Datum::Vector(outputs) = field(evidence, "outputs") else {
        panic!("output evidence")
    };
    let mut output_specimens = Vec::new();
    for (name, replacement) in [
        (
            "observed",
            local(
                "content-id-v1",
                vec![
                    (
                        "algorithm",
                        Datum::Symbol(Symbol::qualified("core", "sha256-datum-v1")),
                    ),
                    ("digest", Datum::Bytes(vec![9; 32])),
                ],
            ),
        ),
        (
            "observed",
            Datum::Symbol(Symbol::qualified("output-observation", "absent")),
        ),
        ("resource", Datum::String("foreign".into())),
        ("relative-path", Datum::String("../escaped".into())),
    ] {
        let mut changed = outputs.clone();
        replace_field(&mut changed[0], name, replacement);
        output_specimens.push(Datum::Vector(changed));
    }
    let mut reordered = outputs.clone();
    reordered.swap(0, 1);
    output_specimens.push(Datum::Vector(reordered));
    for outputs in output_specimens {
        let mut forged = evidence.clone();
        replace_field(&mut forged, "outputs", outputs);
        assert!(
            !matches!(
                observation_matches_contract(&forged, &request, &contract),
                Ok((Some(0), true, true, None))
            ),
            "forged typed output observation"
        );
    }

    for (name, replacement) in [
        ("command", Datum::String("foreign-command".into())),
        ("exit", Datum::String("1".into())),
        ("cleanup", Datum::Bool(false)),
        (
            "outputs",
            Datum::Vector(vec![local(
                "output-path-v1",
                vec![
                    ("resource", Datum::String("foreign".into())),
                    ("relative-path", Datum::String("foreign".into())),
                    ("matches", Datum::Bool(true)),
                ],
            )]),
        ),
    ] {
        let mut forged = evidence.clone();
        replace_field(&mut forged, name, replacement);
        let accepted = matches!(
            observation_matches_contract(&forged, &request, &contract),
            Ok((Some(0), true, true, None))
        );
        assert!(!accepted, "forged {name}");
    }
}

#[test]
fn post_terminal_volume_must_retain_every_original_cleanup_owner() {
    let original = test_volume_observation(test_volume_selection());
    for owner in ["configuration", "image", "workspace", "mount-namespace"] {
        let mut substituted = original.clone();
        replace_field(&mut substituted, owner, object(99, 100));
        assert!(
            crate::native_acceptance_diagnostic::validate_same_volume_owner(
                &original,
                &substituted,
            )
            .is_err(),
            "substituted {owner} owner"
        );
    }
}
