// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn success() -> VerifiedNativeAcceptance {
    let lifecycle = test_lifecycle_fixture("observe");
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    verify_complete_native_acceptance(
        &complete_log(&lifecycle, &startup),
        &startup.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap()
}

fn diverged() -> VerifiedNativeAcceptance {
    let lifecycle = test_diverged_lifecycle_fixture();
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    verify_complete_native_acceptance(
        &complete_log(&lifecycle, &startup),
        &startup.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap()
}

fn completed_with_terminal_domain(diverged: bool) -> VerifiedNativeAcceptance {
    let mut lifecycle = if diverged {
        test_diverged_lifecycle_fixture()
    } else {
        test_lifecycle_fixture("observe")
    };
    let terminal_domain = valid_terminal_domain(&lifecycle);
    install_terminal_domain(&mut lifecycle, terminal_domain);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    verify_complete_native_acceptance(
        &complete_log(&lifecycle, &startup),
        &startup.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap()
}

fn completed_fixture(
    mut lifecycle: crate::native_acceptance_diagnostic::TestLifecycleFixture,
) -> VerifiedNativeAcceptance {
    let terminal_domain = valid_terminal_domain(&lifecycle);
    install_terminal_domain(&mut lifecycle, terminal_domain);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    verify_complete_native_acceptance(
        &complete_log(&lifecycle, &startup),
        &startup.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap()
}

fn incomplete() -> VerifiedNativeAcceptance {
    let lifecycle = test_lifecycle_fixture("before-cas");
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
    .unwrap()
}

fn before_acknowledgement() -> VerifiedNativeAcceptance {
    let lifecycle = test_lifecycle_fixture("before-acknowledgement");
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(
        &lifecycle,
        StartupMode::TerminalizedBeforeAcknowledgement,
        None,
    );
    let log = terminalized_incomplete_log(&lifecycle, &startup);
    let (installed, terminal, _) = verify_terminalized_before_acknowledgement_details(
        &log,
        &startup.snapshot,
        &operation,
        &lifecycle.job,
    )
    .unwrap();
    verified_acceptance(
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement,
        &AcceptanceInputs {
            record: log.as_bytes(),
            startup: &startup.snapshot,
            operation: &operation,
            installed: &installed,
            terminal: &terminal,
            observation: None,
            quota_currentness: None,
            post_terminal_domain: None,
            output_mutation: None,
            manifest_command: None,
            owner_refusal: None,
            post_gate_site: None,
        },
    )
    .unwrap()
}

pub(crate) fn specimens() -> [VerifiedNativeAcceptance; 4] {
    [
        success(),
        diverged(),
        incomplete(),
        before_acknowledgement(),
    ]
}

fn specimens_with_terminal_domains() -> [VerifiedNativeAcceptance; 4] {
    [
        completed_with_terminal_domain(false),
        completed_with_terminal_domain(true),
        incomplete(),
        before_acknowledgement(),
    ]
}

fn definition(specimens: &[VerifiedNativeAcceptance; 4]) -> OperationLocalCorpusDefinition {
    OperationLocalCorpusDefinition::new(
        specimens
            .iter()
            .map(OperationLocalSpecimenExpectation::from_verified)
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap(),
    )
    .unwrap()
}

#[test]
fn required_upstream_owner_evidence_cannot_be_satisfied_by_target_only_input() {
    let specimens = specimens();
    let mut expectations = specimens
        .iter()
        .map(OperationLocalSpecimenExpectation::from_verified)
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    let before_ack = expectations
        .iter_mut()
        .find(|expectation| {
            expectation.role()
                == OperationLocalSpecimenRole::IncompleteBeforeFinalBeforeAcknowledgement
        })
        .unwrap();
    *before_ack = before_ack
        .clone()
        .with_owner_evidence_for_test(ContentId::from_bytes(
            Symbol::qualified("core", "sha256-datum-v1"),
            [0x55; 32],
        ));
    let definition = OperationLocalCorpusDefinition::new(expectations).unwrap();
    assert!(matches!(
        verify_operation_local_corpus(&definition, specimens),
        Err(OperationLocalCorpusError::OwnerEvidenceMismatch(
            OperationLocalSpecimenRole::IncompleteBeforeFinalBeforeAcknowledgement
        ))
    ));
}

#[test]
fn exact_bounded_corpus_retains_owner_specimens_and_bootstrap_classification() {
    let specimens = specimens();
    let definition = definition(&specimens);
    let definition_identity = definition.identity().clone();
    let corpus = verify_operation_local_corpus(&definition, specimens).unwrap();
    assert_eq!(corpus.definition_identity(), &definition_identity);
    assert_eq!(
        corpus.identity(),
        &corpus.canonical_datum().content_id().unwrap()
    );
    for (role, class) in [
        (
            OperationLocalSpecimenRole::CompletedSuccess,
            NativeAcceptanceClass::CompletedSuccess,
        ),
        (
            OperationLocalSpecimenRole::CompletedDiverged,
            NativeAcceptanceClass::CompletedDiverged,
        ),
        (
            OperationLocalSpecimenRole::IncompleteBeforeFinalBeforeCas,
            NativeAcceptanceClass::IncompleteBeforeFinalBeforeCas,
        ),
        (
            OperationLocalSpecimenRole::IncompleteBeforeFinalBeforeAcknowledgement,
            NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement,
        ),
    ] {
        assert_eq!(corpus.specimen(role).class(), class);
        let binding = corpus.binding(role);
        assert_eq!(
            binding.identity(),
            &binding.canonical_datum().content_id().unwrap()
        );
        assert_ne!(binding.measured_images(), binding.source());
        assert_ne!(binding.source(), binding.preparation());
    }
    let canonical = format!("{:?}", corpus.canonical_datum());
    assert!(canonical.contains("native-authority"));
    assert!(canonical.contains("m5-qualified"));
    assert!(!canonical.contains("Bool(true)"));
}

#[test]
fn baseline_witnesses_bind_both_completed_specimens_and_owner_inputs() {
    let specimens = specimens();
    let definition = definition(&specimens);
    let corpus = verify_operation_local_corpus(&definition, specimens).unwrap();
    for fact in [
        OperationLocalVerifiedFact::PortIsPortable,
        OperationLocalVerifiedFact::CommandIsInstalledAndAllowlisted,
        OperationLocalVerifiedFact::CommandIdBindsCompleteSpec,
        OperationLocalVerifiedFact::EnvironmentSealed,
        OperationLocalVerifiedFact::WritableRootsConfined,
        OperationLocalVerifiedFact::NetworkAbsent,
        OperationLocalVerifiedFact::NetworkGrantSeparate,
        OperationLocalVerifiedFact::ReleaseCredentialsAbsent,
        OperationLocalVerifiedFact::ScratchZero,
        OperationLocalVerifiedFact::IndependentPostcondition,
    ] {
        let witness = corpus.fact_witness(fact).expect("sound j/k baseline");
        assert_eq!(witness.fact(), fact);
        assert_eq!(
            witness.identity(),
            &witness.canonical_datum().content_id().unwrap()
        );
        let witness = format!("{:?}", witness.canonical_datum());
        assert!(witness.contains("native-authority"));
        assert!(witness.contains("m5-qualified"));
        assert!(!witness.contains("Bool(true)"));
        for role in ["completed-success", "completed-diverged"] {
            assert!(witness.contains(role));
        }
    }
    let witness = corpus
        .fact_witness(OperationLocalVerifiedFact::CommandIdBindsCompleteSpec)
        .unwrap();
    assert_eq!(
        field(witness.canonical_datum(), "corpus").unwrap(),
        &id_datum(corpus.identity())
    );
    assert_eq!(
        field(witness.canonical_datum(), "definition").unwrap(),
        &id_datum(corpus.definition_identity())
    );
    let Datum::Vector(contributors) = field(witness.canonical_datum(), "contributors").unwrap()
    else {
        panic!("baseline contributors")
    };
    assert_eq!(contributors.len(), 2);
    for (contributor, role) in contributors.iter().zip([
        OperationLocalSpecimenRole::CompletedSuccess,
        OperationLocalSpecimenRole::CompletedDiverged,
    ]) {
        let specimen = corpus.specimen(role);
        let binding = corpus.binding(role);
        assert_eq!(
            field(contributor, "acceptance").unwrap(),
            &id_datum(specimen.identity())
        );
        assert_eq!(
            field(contributor, "binding").unwrap(),
            &id_datum(binding.identity())
        );
        assert_eq!(
            field(contributor, "measured-images").unwrap(),
            &id_datum(binding.measured_images())
        );
        assert_eq!(
            field(contributor, "source").unwrap(),
            &id_datum(binding.source())
        );
        assert_eq!(
            field(contributor, "preparation").unwrap(),
            &id_datum(binding.preparation())
        );
    }
    assert!(
        corpus
            .fact_witness(OperationLocalVerifiedFact::DescendantsZero)
            .is_none(),
        "pre-run domain rows and launcher booleans are not terminal-zero evidence"
    );
    for role in [
        OperationLocalSpecimenRole::CompletedSuccess,
        OperationLocalSpecimenRole::CompletedDiverged,
    ] {
        assert!(corpus.specimen(role).post_terminal_domain().is_none());
    }
}

#[test]
fn typed_post_terminal_domains_establish_descendants_zero_for_both_completed_roles() {
    let specimens = specimens_with_terminal_domains();
    let definition = definition(&specimens);
    let corpus = verify_operation_local_corpus(&definition, specimens).unwrap();
    let witness = corpus
        .fact_witness(OperationLocalVerifiedFact::DescendantsZero)
        .expect("both completed roles have typed post-terminal observations");
    let Datum::Vector(contributors) = field(witness.canonical_datum(), "contributors").unwrap()
    else {
        panic!("descendants-zero contributors")
    };
    assert_eq!(contributors.len(), 2);
    for (contributor, role) in contributors.iter().zip([
        OperationLocalSpecimenRole::CompletedSuccess,
        OperationLocalSpecimenRole::CompletedDiverged,
    ]) {
        let terminal = corpus
            .specimen(role)
            .post_terminal_domain()
            .expect("typed terminal domain");
        assert_eq!(
            field(contributor, "post-terminal-domain").unwrap(),
            &id_datum(terminal.identity())
        );
        assert_eq!(
            terminal.identity(),
            &terminal.canonical_datum().content_id().unwrap()
        );
    }
}

#[test]
fn terminal_domain_refuses_nonempty_substituted_and_noncanonical_observations() {
    fn replace(value: &mut Datum, name: &str, replacement: Datum) {
        let Datum::Node { fields, .. } = value else {
            panic!("domain node")
        };
        fields
            .iter_mut()
            .find(|(field, _)| field == &Symbol::new(name))
            .expect("domain field")
            .1 = replacement;
    }

    let original = test_lifecycle_fixture("observe");
    let base = valid_terminal_domain(&original);
    let mut hostile = Vec::new();
    for (name, replacement) in [
        ("members", Datum::List(vec![Datum::String("1234".into())])),
        ("populated", Datum::Bool(true)),
        ("frozen", Datum::Bool(true)),
        ("descendants", Datum::String("1".into())),
        ("dying-descendants", Datum::String("1".into())),
        ("current-tasks", Datum::String("1".into())),
        ("current-tasks", Datum::String("00".into())),
        ("group", Datum::Nil),
        ("inputs", Datum::String("foreign inputs".into())),
    ] {
        let mut changed = base.clone();
        replace(&mut changed, name, replacement);
        hostile.push(changed);
    }
    let mut independently_constructed = base.clone();
    replace(
        &mut independently_constructed,
        "group",
        Datum::Node {
            tag: Symbol::qualified("local-check", "native-object-correlation-v1"),
            fields: vec![
                (Symbol::new("device"), Datum::String("31".into())),
                (Symbol::new("inode"), Datum::String("10".into())),
            ],
        },
    );
    hostile.push(independently_constructed);

    for terminal_domain in hostile {
        let mut lifecycle = test_lifecycle_fixture("observe");
        install_terminal_domain(&mut lifecycle, terminal_domain);
        let operation = test_operation_snapshot(&lifecycle);
        let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
        assert!(
            verify_complete_native_acceptance(
                &complete_log(&lifecycle, &startup),
                &startup.snapshot,
                &operation,
                &lifecycle.job,
                "test.service",
                TEST_INVOCATION,
            )
            .is_err(),
            "hostile post-terminal domain was accepted"
        );
    }
}

#[test]
fn private_artifact_in_completed_environment_refuses_release_credential_fact() {
    use evidence_exec::{
        BindingValue, CommandSpec, LocalCheckRequest, PrivateArtifactRef, SealedBindings,
    };

    let mut specimens = specimens();
    let installed = &mut specimens[0].installed;
    let original = installed.command.clone();
    let environment = SealedBindings::try_from_entries([(
        "CARGO_REGISTRY_TOKEN".into(),
        BindingValue::PrivateArtifact(PrivateArtifactRef::new("release-token").unwrap()),
    )])
    .unwrap();
    let command = CommandSpec::new(
        original.program().clone(),
        original.root().clone(),
        original.invocation().clone(),
        environment,
        original.resources().to_vec(),
        original.budget().clone(),
        original.outputs().clone(),
        original.cleanup().clone(),
        original.network().clone(),
        original.route().clone(),
        original.replay(),
    )
    .unwrap();
    let original_request = installed.request.clone();
    let request = LocalCheckRequest::new(
        original_request.packet().clone(),
        command.id().clone(),
        original_request.source().clone(),
        original_request.grant().clone(),
    );
    installed.command = command;
    installed.request = request;
    let definition = definition(&specimens);
    assert!(matches!(
        verify_operation_local_corpus(&definition, specimens),
        Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::ReleaseCredentialsAbsent
        ))
    ));
}

#[test]
fn definition_and_corpus_refuse_missing_duplicate_ambiguous_and_extra_roles() {
    let specimens = specimens();
    assert!(matches!(
        OperationLocalCorpusDefinition::new(
            specimens[..3]
                .iter()
                .map(OperationLocalSpecimenExpectation::from_verified)
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap()
        ),
        Err(OperationLocalCorpusError::MissingRole(
            OperationLocalSpecimenRole::IncompleteBeforeFinalBeforeAcknowledgement
        ))
    ));
    assert!(matches!(
        OperationLocalCorpusDefinition::new(
            specimens
                .iter()
                .chain(std::iter::once(&specimens[0]))
                .map(OperationLocalSpecimenExpectation::from_verified)
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap()
        ),
        Err(OperationLocalCorpusError::MemberBound)
    ));

    let definition = definition(&specimens);
    assert!(matches!(
        verify_operation_local_corpus(&definition, [success(), diverged(), incomplete()]),
        Err(OperationLocalCorpusError::MissingRole(
            OperationLocalSpecimenRole::IncompleteBeforeFinalBeforeAcknowledgement
        ))
    ));
    assert!(matches!(
        verify_operation_local_corpus(
            &definition,
            [success(), success(), incomplete(), before_acknowledgement()]
        ),
        Err(OperationLocalCorpusError::DuplicateRole(
            OperationLocalSpecimenRole::CompletedSuccess
        ))
    ));
    assert!(matches!(
        verify_operation_local_corpus(
            &definition,
            [
                success(),
                diverged(),
                incomplete(),
                before_acknowledgement(),
                before_acknowledgement()
            ]
        ),
        Err(OperationLocalCorpusError::MemberBound)
    ));
}

#[test]
fn exact_acceptance_and_measured_binding_substitution_are_refused() {
    let specimens = specimens();
    let definition = definition(&specimens);
    let lifecycle = test_lifecycle_fixture("observe");
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    let changed_log = complete_log(&lifecycle, &startup).replace(
        "sim: actual output",
        "sim: changed non-authoritative commentary",
    );
    let substituted = verify_complete_native_acceptance(
        &changed_log,
        &startup.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    )
    .unwrap();
    assert_eq!(
        substituted.operation_local_binding().identity(),
        specimens[0].operation_local_binding().identity(),
        "commentary is excluded from the measured/source/preparation binding"
    );
    assert_ne!(substituted.identity(), specimens[0].identity());
    assert!(matches!(
        verify_operation_local_corpus(
            &definition,
            [
                substituted,
                diverged(),
                incomplete(),
                before_acknowledgement()
            ]
        ),
        Err(OperationLocalCorpusError::BindingMismatch(
            OperationLocalSpecimenRole::CompletedSuccess
        ))
    ));
}

fn stop_specimens() -> [VerifiedNativeAcceptance; 2] {
    [
        completed_fixture(test_stopped_timeout_lifecycle_fixture()),
        completed_fixture(test_stopped_cancellation_lifecycle_fixture()),
    ]
}

fn stop_definition() -> OperationLocalStopDefinition {
    OperationLocalStopDefinition::from_verified(&stop_specimens()).unwrap()
}

pub(crate) fn baseline_with_terminal_domains() -> VerifiedOperationLocalCorpus {
    let specimens = specimens_with_terminal_domains();
    let definition = definition(&specimens);
    verify_operation_local_corpus(&definition, specimens).unwrap()
}

#[test]
fn stop_admission_derives_group_termination_bound_to_the_baseline() {
    let baseline = baseline_with_terminal_domains();
    let baseline_identity = baseline.identity().clone();
    let baseline_definition = baseline.definition_identity().clone();
    let descendants = baseline
        .fact_witness(OperationLocalVerifiedFact::DescendantsZero)
        .unwrap()
        .identity()
        .clone();
    assert!(
        baseline
            .fact_witness(OperationLocalVerifiedFact::TimeoutTerminatesGroup)
            .is_none()
    );
    let stop_definition = stop_definition();
    let mut corpus = baseline;
    corpus
        .admit_stop_specimens(&stop_definition, stop_specimens())
        .unwrap();

    assert_eq!(corpus.baseline_identity(), &baseline_identity);
    assert_eq!(corpus.baseline_definition_identity(), &baseline_definition);
    assert_ne!(corpus.identity(), &baseline_identity);
    assert_ne!(corpus.definition_identity(), &baseline_definition);
    assert_eq!(
        corpus.identity(),
        &corpus.canonical_datum().content_id().unwrap()
    );
    assert!(!format!("{:?}", corpus.canonical_datum()).contains("Bool(true)"));
    for (fact, role, class) in [
        (
            OperationLocalVerifiedFact::TimeoutTerminatesGroup,
            OperationLocalStopRole::StoppedAfterTimeout,
            NativeAcceptanceClass::StoppedAfterTimeout,
        ),
        (
            OperationLocalVerifiedFact::CancellationTerminatesGroup,
            OperationLocalStopRole::StoppedAfterCancellation,
            NativeAcceptanceClass::StoppedAfterCancellation,
        ),
    ] {
        let specimen = corpus.stop_specimen(role).expect("admitted stop specimen");
        assert_eq!(specimen.class(), class);
        let witness = corpus.fact_witness(fact).expect("derived stop fact");
        assert_eq!(witness.fact(), fact);
        let canonical = witness.canonical_datum();
        assert_eq!(witness.identity(), &canonical.content_id().unwrap());
        assert_eq!(
            field(canonical, "corpus").unwrap(),
            &id_datum(&baseline_identity)
        );
        assert_eq!(
            field(canonical, "definition").unwrap(),
            &id_datum(&baseline_definition)
        );
        assert_eq!(
            field(canonical, "stop-definition").unwrap(),
            &id_datum(stop_definition.identity())
        );
        assert_eq!(
            field(canonical, "descendants-zero").unwrap(),
            &id_datum(&descendants)
        );
        let contributor = field(canonical, "contributor").unwrap();
        assert_eq!(
            field(contributor, "acceptance").unwrap(),
            &id_datum(specimen.identity())
        );
        assert_eq!(
            field(contributor, "post-terminal-domain").unwrap(),
            &id_datum(specimen.post_terminal_domain().unwrap().identity())
        );
        assert!(!format!("{canonical:?}").contains("Bool(true)"));
    }
}

#[test]
fn stop_admission_requires_the_baseline_descendant_proof() {
    let specimens = specimens();
    let definition = definition(&specimens);
    let mut baseline = verify_operation_local_corpus(&definition, specimens).unwrap();
    assert!(matches!(
        baseline.admit_stop_specimens(&stop_definition(), stop_specimens()),
        Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::DescendantsZero
        ))
    ));
}
