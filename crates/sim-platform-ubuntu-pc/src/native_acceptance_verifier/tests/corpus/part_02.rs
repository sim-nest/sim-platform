// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#[test]
fn stop_admission_refuses_substituted_missing_duplicate_and_foreign_specimens() {
    let fake = ContentId::from_bytes(Symbol::qualified("core", "sha256-datum-v1"), [0x77; 32]);
    for substituted in [
        stop_definition()
            .with_acceptance_for_test(OperationLocalStopRole::StoppedAfterTimeout, fake.clone()),
        stop_definition()
            .with_binding_for_test(OperationLocalStopRole::StoppedAfterTimeout, fake.clone()),
    ] {
        let mut corpus = baseline_with_terminal_domains();
        let before = corpus.identity().clone();
        assert!(matches!(
            corpus.admit_stop_specimens(&substituted, stop_specimens()),
            Err(OperationLocalCorpusError::StopBindingMismatch(
                OperationLocalStopRole::StoppedAfterTimeout
            ))
        ));
        assert_eq!(
            corpus.identity(),
            &before,
            "refusal must leave the corpus unchanged"
        );
        assert!(
            corpus
                .fact_witness(OperationLocalVerifiedFact::TimeoutTerminatesGroup)
                .is_none()
        );
    }
    let [timeout, cancellation] = stop_specimens();
    drop(timeout);
    assert!(matches!(
        baseline_with_terminal_domains().admit_stop_specimens(&stop_definition(), [cancellation]),
        Err(OperationLocalCorpusError::MissingStopRole(
            OperationLocalStopRole::StoppedAfterTimeout
        ))
    ));
    let [_, first] = stop_specimens();
    let [_, second] = stop_specimens();
    assert!(matches!(
        baseline_with_terminal_domains().admit_stop_specimens(&stop_definition(), [first, second]),
        Err(OperationLocalCorpusError::DuplicateStopRole(
            OperationLocalStopRole::StoppedAfterCancellation
        ))
    ));
    let [_, cancellation] = stop_specimens();
    assert!(matches!(
        baseline_with_terminal_domains()
            .admit_stop_specimens(&stop_definition(), [success(), cancellation]),
        Err(OperationLocalCorpusError::UnsupportedRole)
    ));
}

#[test]
fn stop_admission_happens_once() {
    let mut corpus = baseline_with_terminal_domains();
    corpus
        .admit_stop_specimens(&stop_definition(), stop_specimens())
        .unwrap();
    assert!(matches!(
        corpus.admit_stop_specimens(&stop_definition(), stop_specimens()),
        Err(OperationLocalCorpusError::StopsAlreadyAdmitted)
    ));
}

#[test]
fn stop_definition_is_complete_and_stop_only() {
    let [timeout, cancellation] = stop_specimens();
    assert!(matches!(
        OperationLocalStopDefinition::from_verified([&timeout]),
        Err(OperationLocalCorpusError::MissingStopRole(
            OperationLocalStopRole::StoppedAfterCancellation
        ))
    ));
    assert!(matches!(
        OperationLocalStopDefinition::from_verified([&timeout, &timeout]),
        Err(OperationLocalCorpusError::DuplicateStopRole(
            OperationLocalStopRole::StoppedAfterTimeout
        ))
    ));
    assert!(matches!(
        OperationLocalStopDefinition::from_verified([&success(), &cancellation]),
        Err(OperationLocalCorpusError::UnsupportedRole)
    ));
    let definition =
        OperationLocalStopDefinition::from_verified([&cancellation, &timeout]).unwrap();
    assert_eq!(definition.identity(), stop_definition().identity());
    assert_eq!(
        definition.identity(),
        &definition.canonical_datum().content_id().unwrap()
    );
}

#[test]
fn stop_admission_refuses_a_changed_image_closure() {
    let mut baseline = baseline_with_terminal_domains().with_baseline_images_for_test(
        ContentId::from_bytes(Symbol::qualified("core", "sha256-datum-v1"), [0x66; 32]),
    );
    assert!(matches!(
        baseline.admit_stop_specimens(&stop_definition(), stop_specimens()),
        Err(OperationLocalCorpusError::InstalledImagesDiffer(
            "stopped-after-timeout"
        ))
    ));
}

#[test]
fn bounded_stop_witness_binds_both_single_kill_records() {
    let mut corpus = baseline_with_terminal_domains();
    corpus
        .admit_stop_specimens(&stop_definition(), stop_specimens())
        .unwrap();
    let witness = corpus
        .fact_witness(OperationLocalVerifiedFact::SignalEscalationBounded)
        .expect("bounded stop fact");
    let canonical = witness.canonical_datum();
    assert_eq!(witness.identity(), &canonical.content_id().unwrap());
    assert_eq!(
        field(canonical, "max-bound-nanoseconds").unwrap(),
        &Datum::String("5000000000".into())
    );
    let Datum::Vector(contributors) = field(canonical, "contributors").unwrap() else {
        panic!("bounded stop contributors")
    };
    assert_eq!(contributors.len(), 2);
    for (contributor, role) in contributors.iter().zip([
        OperationLocalStopRole::StoppedAfterTimeout,
        OperationLocalStopRole::StoppedAfterCancellation,
    ]) {
        let specimen = corpus.stop_specimen(role).unwrap();
        let stop = specimen.stop_record().unwrap();
        assert_eq!(
            field(contributor, "acceptance").unwrap(),
            &id_datum(specimen.identity())
        );
        assert_eq!(
            field(contributor, "mechanism").unwrap(),
            &Datum::String("cgroup-kill".into())
        );
        assert_eq!(
            field(contributor, "elapsed-nanoseconds").unwrap(),
            &Datum::String(stop.elapsed_nanoseconds.to_string())
        );
        assert!(stop.elapsed_nanoseconds <= stop.bound_nanoseconds);
        assert_ne!(stop.target_domain, stop.owner_domain);
    }
    assert!(!format!("{canonical:?}").contains("Bool(true)"));
}

#[test]
fn stop_whose_kill_target_is_not_the_empty_domain_is_refused() {
    let mut lifecycle = test_stopped_timeout_foreign_target_lifecycle_fixture();
    let terminal_domain = valid_terminal_domain(&lifecycle);
    install_terminal_domain(&mut lifecycle, terminal_domain);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    let error = verify_complete_native_acceptance(
        &complete_log(&lifecycle, &startup),
        &startup.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    )
    .expect_err("a foreign kill target must be refused")
    .to_string();
    assert!(
        error.contains("native stop target is not the domain observed empty"),
        "{error}"
    );
}

#[test]
fn stop_record_claiming_a_second_kill_is_refused_by_the_readers() {
    let mut lifecycle = test_stopped_timeout_repeated_kill_lifecycle_fixture();
    let terminal_domain = valid_terminal_domain(&lifecycle);
    install_terminal_domain(&mut lifecycle, terminal_domain);
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    // The diagnostic contract runs the lifecycle and startup readers before a
    // completion record can even be written.
    let error = try_complete_log(&lifecycle, &startup)
        .expect_err("a repeated kill request must be refused")
        .to_string();
    assert!(
        error.contains("native stop was not exactly one kill request"),
        "{error}"
    );
}

fn formatter_specimen() -> VerifiedNativeAcceptance {
    completed_fixture(test_formatter_checkout_lifecycle_fixture())
}

#[test]
fn checkout_specimen_carries_its_exact_output_mutation() {
    let specimen = formatter_specimen();
    assert_eq!(specimen.class(), NativeAcceptanceClass::CompletedSuccess);
    let mutation = specimen.output_mutation().expect("checkout output changed");
    let copied = Datum::Bytes(crate::native_acceptance_diagnostic::test_checkout_input().to_vec())
        .content_id()
        .unwrap();
    let expected = Datum::Bytes(b"observed output".to_vec())
        .content_id()
        .unwrap();
    assert_eq!(
        mutation.outputs,
        vec![("work".into(), "result.bin".into(), copied, expected)]
    );
    assert!(success().output_mutation().is_none());
}

#[test]
fn formatter_admission_derives_the_mutation_fact_and_rebinds_the_corpus() {
    let specimen = formatter_specimen();
    let definition = OperationLocalFormatterDefinition::from_verified(&specimen).unwrap();
    let mut corpus = baseline_with_terminal_domains();
    let baseline = corpus.identity().clone();
    corpus
        .admit_formatter_specimen(&definition, specimen)
        .unwrap();
    assert_ne!(corpus.identity(), &baseline);
    assert_eq!(
        corpus.identity(),
        &corpus.canonical_datum().content_id().unwrap()
    );
    let witness = corpus
        .fact_witness(OperationLocalVerifiedFact::FormatterMutationObserved)
        .expect("formatter fact");
    let canonical = witness.canonical_datum();
    assert_eq!(witness.identity(), &canonical.content_id().unwrap());
    assert_eq!(
        field(canonical, "formatter-definition").unwrap(),
        &id_datum(definition.identity())
    );
    assert_eq!(field(canonical, "corpus").unwrap(), &id_datum(&baseline));
    assert!(!format!("{canonical:?}").contains("Bool(true)"));
    assert!(corpus.formatter_specimen().is_some());
    let with_formatter = corpus.identity().clone();
    corpus
        .admit_stop_specimens(&stop_definition(), stop_specimens())
        .unwrap();
    assert_ne!(corpus.identity(), &with_formatter);
    assert!(
        corpus
            .fact_witness(OperationLocalVerifiedFact::FormatterMutationObserved)
            .is_some()
    );
    assert!(matches!(
        corpus.admit_formatter_specimen(&definition, formatter_specimen()),
        Err(OperationLocalCorpusError::FormatterAlreadyAdmitted)
    ));
}

#[test]
fn formatter_admission_refuses_non_mutating_substituted_and_foreign_specimens() {
    assert!(matches!(
        OperationLocalFormatterDefinition::from_verified(&success()),
        Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::FormatterMutationObserved
        ))
    ));
    assert!(matches!(
        OperationLocalFormatterDefinition::from_verified(&diverged()),
        Err(OperationLocalCorpusError::UnsupportedRole)
    ));
    let definition =
        OperationLocalFormatterDefinition::from_verified(&formatter_specimen()).unwrap();
    let mut corpus = baseline_with_terminal_domains();
    let before = corpus.identity().clone();
    assert!(matches!(
        corpus.admit_formatter_specimen(&definition, success()),
        Err(OperationLocalCorpusError::FormatterBindingMismatch)
    ));
    assert!(matches!(
        corpus.admit_formatter_specimen(&definition, diverged()),
        Err(OperationLocalCorpusError::UnsupportedRole)
    ));
    assert_eq!(corpus.identity(), &before);
    let mut changed = baseline_with_terminal_domains().with_baseline_images_for_test(
        ContentId::from_bytes(Symbol::qualified("core", "sha256-datum-v1"), [0x44; 32]),
    );
    assert!(matches!(
        changed.admit_formatter_specimen(&definition, formatter_specimen()),
        Err(OperationLocalCorpusError::InstalledImagesDiffer(
            "formatter"
        ))
    ));
}

pub(crate) fn owner_specimen(field: &'static str) -> VerifiedNativeAcceptance {
    completed_fixture(test_owner_command_lifecycle_fixture(field))
}

#[test]
fn owner_command_specimens_carry_owner_proven_manifest_commands() {
    let validation = owner_specimen(VALIDATION_FIELD);
    let command = validation.manifest_command().expect("owner-proven command");
    assert_eq!(command.name, "sim-fixture");
    assert_eq!(command.field, VALIDATION_FIELD);
    assert_eq!(
        command.manifest,
        Datum::Bytes(
            crate::administrative_installation::TEST_OWNER_MANIFEST
                .as_bytes()
                .to_vec()
        )
        .content_id()
        .unwrap()
    );
    assert_eq!(
        command.script,
        Datum::Bytes(b"cargo fmt --check && cargo test --workspace && cargo clippy --workspace -- -D warnings && cargo doc --workspace".to_vec())
            .content_id()
            .unwrap()
    );
    assert!(success().manifest_command().is_none());
}

#[test]
fn owner_command_admission_derives_the_four_manifest_facts() {
    let validation = owner_specimen(VALIDATION_FIELD);
    let docs = owner_specimen(DOCS_FIELD);
    let definition =
        OperationLocalOwnerCommandDefinition::from_verified(&validation, &docs).unwrap();
    let mut corpus = baseline_with_terminal_domains();
    let baseline = corpus.identity().clone();
    corpus
        .admit_owner_command_specimens(&definition, validation, docs)
        .unwrap();
    assert_ne!(corpus.identity(), &baseline);
    for fact in [
        OperationLocalVerifiedFact::ManifestScriptBytesExact,
        OperationLocalVerifiedFact::ValidationCommandExact,
        OperationLocalVerifiedFact::DocsCommandExact,
        OperationLocalVerifiedFact::LaterOwnerGatesReachable,
    ] {
        let witness = corpus.fact_witness(fact).expect("owner-command fact");
        assert_eq!(
            witness.identity(),
            &witness.canonical_datum().content_id().unwrap()
        );
        assert_eq!(
            field(witness.canonical_datum(), "owner-command-definition").unwrap(),
            &id_datum(definition.identity())
        );
        assert!(!format!("{:?}", witness.canonical_datum()).contains("Bool(true)"));
    }
    assert!(matches!(
        corpus.admit_owner_command_specimens(
            &definition,
            owner_specimen(VALIDATION_FIELD),
            owner_specimen(DOCS_FIELD)
        ),
        Err(OperationLocalCorpusError::OwnerCommandsAlreadyAdmitted)
    ));
}

#[test]
fn owner_command_admission_refuses_swapped_plain_substituted_and_foreign_specimens() {
    assert!(matches!(
        OperationLocalOwnerCommandDefinition::from_verified(
            &owner_specimen(DOCS_FIELD),
            &owner_specimen(VALIDATION_FIELD)
        ),
        Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::ValidationCommandExact
        ))
    ));
    assert!(matches!(
        OperationLocalOwnerCommandDefinition::from_verified(
            &owner_specimen(VALIDATION_FIELD),
            &owner_specimen(VALIDATION_FIELD)
        ),
        Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::DocsCommandExact
        ))
    ));
    assert!(matches!(
        OperationLocalOwnerCommandDefinition::from_verified(
            &success(),
            &owner_specimen(DOCS_FIELD)
        ),
        Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::ManifestScriptBytesExact
        ))
    ));
    assert!(matches!(
        OperationLocalOwnerCommandDefinition::from_verified(
            &diverged(),
            &owner_specimen(DOCS_FIELD)
        ),
        Err(OperationLocalCorpusError::UnsupportedRole)
    ));
    let definition = OperationLocalOwnerCommandDefinition::from_verified(
        &owner_specimen(VALIDATION_FIELD),
        &owner_specimen(DOCS_FIELD),
    )
    .unwrap();
    let substituted =
        definition
            .clone()
            .with_validation_acceptance_for_test(ContentId::from_bytes(
                Symbol::qualified("core", "sha256-datum-v1"),
                [0x33; 32],
            ));
    let mut corpus = baseline_with_terminal_domains();
    let before = corpus.identity().clone();
    assert!(matches!(
        corpus.admit_owner_command_specimens(
            &substituted,
            owner_specimen(VALIDATION_FIELD),
            owner_specimen(DOCS_FIELD)
        ),
        Err(OperationLocalCorpusError::OwnerCommandBindingMismatch)
    ));
    assert_eq!(corpus.identity(), &before);
    let mut changed = baseline_with_terminal_domains().with_baseline_images_for_test(
        ContentId::from_bytes(Symbol::qualified("core", "sha256-datum-v1"), [0x22; 32]),
    );
    assert!(matches!(
        changed.admit_owner_command_specimens(
            &definition,
            owner_specimen(VALIDATION_FIELD),
            owner_specimen(DOCS_FIELD)
        ),
        Err(OperationLocalCorpusError::InstalledImagesDiffer(
            "owner-command"
        ))
    ));
}

#[test]
fn owner_records_must_agree_with_the_command() {
    let outputs = evidence_exec::OutputContract::new([0], vec![]).unwrap();
    let plain = crate::administrative_installation::test_lifecycle_job_with_argument(
        "--version",
        outputs.clone(),
    )
    .1;
    let checkout = crate::administrative_installation::test_lifecycle_checkout_job(outputs).1;
    let plain_preparation = field(&test_lifecycle_fixture("observe").cut, "native-preparation")
        .unwrap()
        .clone();
    let checkout_preparation = field(
        &test_formatter_checkout_lifecycle_fixture().cut,
        "native-preparation",
    )
    .unwrap()
    .clone();
    let manifest_preparation = field(
        &test_owner_command_lifecycle_fixture(VALIDATION_FIELD).cut,
        "native-preparation",
    )
    .unwrap()
    .clone();
    assert!(require_owner_records(&plain_preparation, &plain).is_ok());
    assert!(require_owner_records(&checkout_preparation, &checkout).is_ok());
    assert!(require_owner_records(&plain_preparation, &checkout).is_err());
    assert!(require_owner_records(&checkout_preparation, &plain).is_err());
    assert!(require_owner_records(&manifest_preparation, &checkout).is_err());
    assert!(require_owner_records(&manifest_preparation, &plain).is_err());
}

#[test]
fn fixed_journal_positions_are_read_only_by_kind() {
    let lifecycle = test_lifecycle_fixture("observe");
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, None);
    assert!(
        super::corpus::payload_of_kind(&startup.snapshot, 14, "administrative-entry-observed")
            .is_ok()
    );
    assert!(
        super::corpus::payload_of_kind(&startup.snapshot, 14, "administrative-cleanup-observed")
            .is_err()
    );
    assert!(
        super::corpus::payload_of_kind(&startup.snapshot, 999, "administrative-entry-observed")
            .is_err()
    );
}
