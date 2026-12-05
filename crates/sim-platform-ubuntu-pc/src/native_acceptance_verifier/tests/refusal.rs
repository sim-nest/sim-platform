// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// conformance: a native owner refusal of an interpolated command verifies only
// as its exact typed, unreleased, five-row shape, and the corpus derives
// model-interpolation-refused only by joining it to the owner-proven field.

use super::*;
use crate::native_acceptance_diagnostic::{
    TestLifecycleFixture, test_lifecycle_fixture, test_operation_snapshot,
    test_refused_interpolation_checkout_lifecycle_fixture,
    test_refused_interpolation_lifecycle_fixture,
};
use crate::native_acceptance_verifier::corpus_tests::{
    baseline_with_terminal_domains, owner_specimen,
};
use crate::native_acceptance_verifier::tests::{
    StartupFixture, install_terminal_domain, owner_refusal, refused_startup_fixture, replace_field,
    replace_startup_row, terminalized_incomplete_log, valid_terminal_domain,
};

fn id(bytes: &[u8]) -> Datum {
    crate::native_acceptance_diagnostic::test_content_datum(
        &Datum::Bytes(bytes.to_vec()).content_id().unwrap(),
    )
}

fn details(
    lifecycle: &TestLifecycleFixture,
    startup: &StartupFixture,
    operation: &VerifiedSnapshot,
) -> Result<(
    VerifiedNativeJob,
    AdministrativeTerminal,
    VerifiedOwnerRefusal,
    Datum,
)> {
    verify_refused_before_release_details(
        &terminalized_incomplete_log(lifecycle, startup),
        &startup.snapshot,
        operation,
        &lifecycle.job,
    )
}

/// A verified refusal whose durable refusal is `refusal`, and whose log
/// commentary is `commentary`.
fn refused_with(refusal: Datum, commentary: &str) -> VerifiedNativeAcceptance {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = refused_startup_fixture(&lifecycle, refusal, None);
    let log =
        terminalized_incomplete_log(&lifecycle, &startup).replace("sim: actual output", commentary);
    let (installed, terminal, refusal, _) =
        verify_refused_before_release_details(&log, &startup.snapshot, &operation, &lifecycle.job)
            .unwrap();
    verified_acceptance(
        NativeAcceptanceClass::RefusedBeforeRelease,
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
            owner_refusal: Some(refusal),
            post_gate_site: None,
        },
    )
    .unwrap()
}

pub(crate) fn refused() -> VerifiedNativeAcceptance {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    refused_with(owner_refusal(&lifecycle), "sim: actual output")
}

fn tampered(name: &str, replacement: Datum) -> Datum {
    let mut refusal = owner_refusal(&test_refused_interpolation_lifecycle_fixture(
        VALIDATION_FIELD,
    ));
    replace_field(&mut refusal, name, replacement);
    refusal
}

#[test]
fn an_interpolated_command_refusal_verifies_as_refused_before_release() {
    let verified = refused();
    assert_eq!(
        verified.class(),
        NativeAcceptanceClass::RefusedBeforeRelease
    );
    let refusal = verified.owner_refusal().expect("typed owner refusal");
    assert_eq!(refusal.name, "sim-fixture");
    assert_eq!(refusal.field, VALIDATION_FIELD);
    assert_eq!(
        refusal.field_content,
        Datum::Bytes(b"cargo fmt --check && cargo test --workspace && cargo clippy --workspace -- -D warnings && cargo doc --workspace".to_vec())
            .content_id()
            .unwrap()
    );
    assert_eq!(
        refusal.script,
        Datum::Bytes(
            crate::administrative_installation::TEST_INTERPOLATED_SCRIPT
                .as_bytes()
                .to_vec()
        )
        .content_id()
        .unwrap()
    );
    assert!(verified.manifest_command().is_none());
    assert!(verified.summary().contains("class=refused-before-release"));
    assert!(!format!("{:?}", verified.canonical_datum()).contains("Bool(true)"));
    assert!(refused_with_class_mismatch().is_err());
}

#[test]
fn a_refusal_of_a_command_declaring_a_checkout_is_rejected() {
    // The owner proves the manifest before any checkout write, so a refused
    // preparation cannot say what a checkout wrote: exactly the retained
    // refusal shape, with a checkout-declaring command, never verifies.
    let lifecycle = test_refused_interpolation_checkout_lifecycle_fixture(VALIDATION_FIELD);
    assert_ne!(lifecycle.job, [] as [u8; 0]);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), None);
    let error = details(&lifecycle, &startup, &operation).unwrap_err();
    assert_eq!(
        error.to_string(),
        "refused installed command declares a checkout"
    );
}

/// The shared join refuses a refusal presented under another class.
fn refused_with_class_mismatch() -> Result<VerifiedNativeAcceptance> {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), None);
    let log = terminalized_incomplete_log(&lifecycle, &startup);
    let (installed, terminal, refusal, _) =
        verify_refused_before_release_details(&log, &startup.snapshot, &operation, &lifecycle.job)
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
            owner_refusal: Some(refusal),
            post_gate_site: None,
        },
    )
}

#[test]
fn a_refusal_record_is_recomputed_not_trusted() {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    let operation = test_operation_snapshot(&lifecycle);
    let field_bytes = b"cargo fmt --check && cargo test --workspace && cargo clippy --workspace -- -D warnings && cargo doc --workspace";
    for (label, refusal) in [
        (
            "equal field and script",
            tampered("script-content", id(field_bytes)),
        ),
        ("foreign script", tampered("script-content", id(b"true"))),
        (
            "changed kind",
            tampered("kind", Datum::String("other".into())),
        ),
        (
            "other field",
            tampered("field", Datum::String(DOCS_FIELD.into())),
        ),
        (
            "other entry",
            tampered("name", Datum::String("sim-other".into())),
        ),
    ] {
        let startup = refused_startup_fixture(&lifecycle, refusal, None);
        assert!(
            details(&lifecycle, &startup, &operation).is_err(),
            "{label}"
        );
    }
}

#[test]
fn only_the_exact_unreleased_refusal_shape_verifies() {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), None);
    assert!(details(&lifecycle, &startup, &operation).is_ok());

    // A refused preparation that claims the owner proved its command.
    let Datum::Node { mut fields, .. } =
        field(&lifecycle.cut, "native-preparation").unwrap().clone()
    else {
        panic!("native preparation")
    };
    let m5 = fields.pop().unwrap();
    fields.push((
        Symbol::new("owner-records"),
        Datum::Vector(vec![Datum::String("owner record".into())]),
    ));
    fields.push(m5);
    let proven = Datum::Node {
        tag: Symbol::qualified("local-check", "native-entry-prepared-v3"),
        fields,
    };
    let startup_v3 = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), Some(proven));
    assert!(
        details(&lifecycle, &startup_v3, &operation).is_err(),
        "owner records"
    );

    // The operation reached a preparation: not refused before release.
    let prepared = test_operation_snapshot(&test_lifecycle_fixture("before-acknowledgement"));
    assert!(
        details(&lifecycle, &startup, &prepared).is_err(),
        "six-row lifecycle"
    );

    let log = terminalized_incomplete_log(&lifecycle, &startup);
    for (label, log) in [
        (
            "success terminal",
            log.replace(
                "result=exit-code code=exited status=2",
                "result=success code=exited status=0",
            ),
        ),
        (
            "substituted service",
            log.replace("unit=test.service", "unit=other.service"),
        ),
    ] {
        assert!(
            verify_refused_before_release_details(
                &log,
                &startup.snapshot,
                &operation,
                &lifecycle.job
            )
            .is_err(),
            "{label}"
        );
    }
    let mut foreign_job = lifecycle.job.clone();
    foreign_job[0] ^= 1;
    assert!(
        verify_refused_before_release_details(&log, &startup.snapshot, &operation, &foreign_job)
            .is_err(),
        "installed job substituted"
    );
}

#[test]
fn an_untyped_abandonment_is_no_refusal() {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    let operation = test_operation_snapshot(&lifecycle);
    let mut startup_rows = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), None);
    // Rebuild the abandonment as the v1 record of an untyped failure.
    let abandonment = startup_rows
        .snapshot
        .datum(&startup_rows.snapshot.entries()[14].payloads[0])
        .unwrap()
        .clone();
    let failure = field(&abandonment, "failure").unwrap().clone();
    let Datum::Node { fields, .. } = failure else {
        panic!("failure")
    };
    let v1 = Datum::Node {
        tag: Symbol::qualified("local-check", "native-preparation-abandonment-v1"),
        fields: fields
            .into_iter()
            .filter(|(name, _)| name != &Symbol::new("owner-refusal"))
            .collect(),
    };
    let mut untyped = abandonment;
    replace_field(&mut untyped, "failure", v1);
    startup_rows =
        crate::native_acceptance_verifier::tests::replace_startup_row(&startup_rows, 14, untyped);
    assert!(details(&lifecycle, &startup_rows, &operation).is_err());
}

#[test]
fn refusal_admission_derives_model_interpolation_refused_by_join() {
    let refusal = refused();
    let definition = OperationLocalRefusalDefinition::from_verified(&refusal).unwrap();
    let validation = owner_specimen(VALIDATION_FIELD);
    let docs = owner_specimen(DOCS_FIELD);
    let owners = OperationLocalOwnerCommandDefinition::from_verified(&validation, &docs).unwrap();

    let mut without_owners = baseline_with_terminal_domains();
    assert!(matches!(
        without_owners.admit_refusal_specimen(&definition, refused()),
        Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::ModelInterpolationRefused
        ))
    ));

    let mut corpus = baseline_with_terminal_domains();
    corpus
        .admit_owner_command_specimens(&owners, validation, docs)
        .unwrap();
    let before = corpus.identity().clone();
    corpus.admit_refusal_specimen(&definition, refusal).unwrap();
    assert_ne!(corpus.identity(), &before);
    let witness = corpus
        .fact_witness(OperationLocalVerifiedFact::ModelInterpolationRefused)
        .expect("refusal fact");
    assert_eq!(
        witness.identity(),
        &witness.canonical_datum().content_id().unwrap()
    );
    assert_eq!(
        field(witness.canonical_datum(), "refusal-definition").unwrap(),
        &id_datum(definition.identity())
    );
    assert!(!format!("{:?}", witness.canonical_datum()).contains("Bool(true)"));
    assert!(matches!(
        corpus.admit_refusal_specimen(&definition, refused()),
        Err(OperationLocalCorpusError::RefusalAlreadyAdmitted)
    ));
}

fn owner_corpus() -> VerifiedOperationLocalCorpus {
    let validation = owner_specimen(VALIDATION_FIELD);
    let docs = owner_specimen(DOCS_FIELD);
    let owners = OperationLocalOwnerCommandDefinition::from_verified(&validation, &docs).unwrap();
    let mut corpus = baseline_with_terminal_domains();
    corpus
        .admit_owner_command_specimens(&owners, validation, docs)
        .unwrap();
    corpus
}

#[test]
fn refusal_admission_refuses_unjoined_substituted_and_foreign_refusals() {
    assert!(matches!(
        OperationLocalRefusalDefinition::from_verified(&owner_specimen(VALIDATION_FIELD)),
        Err(OperationLocalCorpusError::UnsupportedRole)
    ));
    let definition = OperationLocalRefusalDefinition::from_verified(&refused()).unwrap();

    let mut corpus = owner_corpus();
    let before = corpus.identity().clone();
    assert!(matches!(
        corpus.admit_refusal_specimen(
            &definition,
            refused_with(
                owner_refusal(&test_refused_interpolation_lifecycle_fixture(
                    VALIDATION_FIELD
                )),
                "sim: other commentary",
            )
        ),
        Err(OperationLocalCorpusError::RefusalBindingMismatch)
    ));
    assert_eq!(corpus.identity(), &before);

    // Each refusal verifies on its own; only the join to the owner-proven
    // field and manifest can refuse it.
    for (label, refusal) in [
        (
            "field bytes the owner never proved",
            tampered("field-content", id(b"cargo test --all")),
        ),
        (
            "another manifest",
            tampered("manifest-content", id(b"[[repo]]")),
        ),
    ] {
        let specimen = refused_with(refusal, "sim: actual output");
        let definition = OperationLocalRefusalDefinition::from_verified(&specimen).unwrap();
        let mut corpus = owner_corpus();
        assert!(
            matches!(
                corpus.admit_refusal_specimen(&definition, specimen),
                Err(OperationLocalCorpusError::FactRefused(
                    OperationLocalVerifiedFact::ModelInterpolationRefused
                ))
            ),
            "{label}"
        );
    }

    let mut changed = owner_corpus().with_baseline_images_for_test(ContentId::from_bytes(
        Symbol::qualified("core", "sha256-datum-v1"),
        [0x22; 32],
    ));
    assert!(matches!(
        changed.admit_refusal_specimen(&definition, refused()),
        Err(OperationLocalCorpusError::InstalledImagesDiffer("refusal"))
    ));
}

fn row(startup: &StartupFixture, index: usize) -> Datum {
    startup
        .snapshot
        .datum(&startup.snapshot.entries()[index].payloads[0])
        .unwrap()
        .clone()
}

#[test]
fn tampered_refused_rows_and_observations_are_refused() {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), None);
    let abandonment = row(&startup, 14);
    let failure = field(&abandonment, "failure").unwrap().clone();
    let with_failure = |name: &str, value: Datum| {
        let mut changed_failure = failure.clone();
        replace_field(&mut changed_failure, name, value);
        let mut changed = abandonment.clone();
        replace_field(&mut changed, "failure", changed_failure);
        changed
    };
    let mut foreign_destination = abandonment.clone();
    replace_field(
        &mut foreign_destination,
        "destination",
        Datum::String("foreign destination".into()),
    );
    let observed = row(&startup, 19);
    let with_observed = |name: &str, value: Datum| {
        let mut changed = observed.clone();
        replace_field(&mut changed, name, value);
        changed
    };
    let mut injected_cut = field(&observed, "cut").unwrap().clone();
    replace_field(&mut injected_cut, "injected", Datum::Bool(true));
    for (label, index, replacement) in [
        ("abandonment destination", 14, foreign_destination),
        (
            "lifecycle owner",
            14,
            with_failure(
                "acknowledgement-owner",
                Datum::String("operation-lifecycle".into()),
            ),
        ),
        (
            "release attempted",
            14,
            with_failure("payload-release-attempted", Datum::Bool(true)),
        ),
        (
            "empty cause",
            14,
            with_failure("cause", Datum::String(String::new())),
        ),
        ("injected cut", 19, with_observed("cut", injected_cut)),
        (
            "foreign cleanup",
            19,
            with_observed("cleanup", row(&startup, 17)),
        ),
        (
            "positive result",
            19,
            with_observed("positive", Datum::String("positive".into())),
        ),
        (
            "foreign canary",
            19,
            with_observed("canary", row(&startup, 16)),
        ),
    ] {
        let tampered = crate::native_acceptance_verifier::tests::replace_startup_row(
            &startup,
            index,
            replacement,
        );
        assert!(tampered.observed.is_some(), "{label} is a producible log");
        assert!(
            details(&lifecycle, &tampered, &operation).is_err(),
            "{label}"
        );
    }
}

#[test]
fn a_refusal_observation_cleanup_may_only_settle_below_its_row() {
    // The refusal's observation reads cleanup again after the cleanup row;
    // only the emptied domain's memory may have fallen in between.
    let with_memory = |memory: &str| {
        let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
        let mut domain = valid_terminal_domain(&lifecycle);
        replace_field(&mut domain, "current-memory", Datum::String(memory.into()));
        domain
    };
    let mut lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    install_terminal_domain(&mut lifecycle, with_memory("483328"));
    let operation = test_operation_snapshot(&lifecycle);
    let startup = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), None);
    assert!(details(&lifecycle, &startup, &operation).is_ok());
    let observed_with = |memory: &str| {
        let mut sample = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
        install_terminal_domain(&mut sample, with_memory(memory));
        let mut observed = row(&startup, 19);
        replace_field(&mut observed, "cleanup", sample.cleanup);
        replace_startup_row(&startup, 19, observed)
    };
    let settled = details(&lifecycle, &observed_with("454656"), &operation);
    assert!(settled.is_ok(), "{settled:?}");
    let rose = details(&lifecycle, &observed_with("500000"), &operation).unwrap_err();
    assert!(
        rose.to_string()
            .contains("startup refusal observation differs"),
        "{rose}"
    );
}

#[test]
fn a_legacy_v1_preparation_is_no_refused_preparation() {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(VALIDATION_FIELD);
    let operation = test_operation_snapshot(&lifecycle);
    let Datum::Node { fields, .. } = field(&lifecycle.cut, "native-preparation").unwrap().clone()
    else {
        panic!("native preparation")
    };
    let legacy = Datum::Node {
        tag: Symbol::qualified("local-check", "native-entry-prepared-v1"),
        fields: fields
            .into_iter()
            .filter(|(name, _)| name != &Symbol::new("control-profile"))
            .collect(),
    };
    crate::native_acceptance_diagnostic::native_entry_preparation(&legacy).unwrap();
    let startup = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), Some(legacy));
    assert!(details(&lifecycle, &startup, &operation).is_err());
}

#[test]
fn a_docs_command_refusal_joins_only_the_docs_owner_specimen() {
    let lifecycle = test_refused_interpolation_lifecycle_fixture(DOCS_FIELD);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = refused_startup_fixture(&lifecycle, owner_refusal(&lifecycle), None);
    let log = terminalized_incomplete_log(&lifecycle, &startup);
    let (installed, terminal, refusal, _) =
        verify_refused_before_release_details(&log, &startup.snapshot, &operation, &lifecycle.job)
            .unwrap();
    assert_eq!(refusal.field, DOCS_FIELD);
    assert_eq!(
        refusal.field_content,
        Datum::Bytes(b"cargo doc --no-deps".to_vec())
            .content_id()
            .unwrap()
    );
    let specimen = verified_acceptance(
        NativeAcceptanceClass::RefusedBeforeRelease,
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
            owner_refusal: Some(refusal),
            post_gate_site: None,
        },
    )
    .unwrap();
    let definition = OperationLocalRefusalDefinition::from_verified(&specimen).unwrap();
    let mut corpus = owner_corpus();
    corpus
        .admit_refusal_specimen(&definition, specimen)
        .unwrap();
    let witness = corpus
        .fact_witness(OperationLocalVerifiedFact::ModelInterpolationRefused)
        .unwrap();
    assert!(format!("{:?}", witness.canonical_datum()).contains("docs_command"));
}
