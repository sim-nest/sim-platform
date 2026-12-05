// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// conformance: a released post-gate failure verifies only as its site's real
// disposition over the complete uncertain lifecycle, and the post-gate
// witness exists only with one verified specimen per native site (three),
// naming projection-final-image as a typed never-satisfied pending member.

use super::*;
use crate::native_acceptance_diagnostic::{
    TestLifecycleFixture, test_lifecycle_fixture, test_operation_snapshot,
    test_released_error_lifecycle_fixture,
};
use crate::native_acceptance_verifier::corpus_tests::baseline_with_terminal_domains;
use crate::native_acceptance_verifier::tests::{
    ReleasedErrorSpec, StartupFixture, install_terminal_domain, released_error_startup_fixture,
    replace_field, replace_startup_row, retained_capture, terminalized_incomplete_log,
    valid_terminal_domain,
};

const SITES: [(&str, &str); 4] = [
    ("gate-release", "released-error-after-gate"),
    ("capture-start", "released-error-at-capture-start"),
    (
        "projection-final-image",
        "released-error-at-projection-final-image",
    ),
    (
        "diagnostic-publication",
        "released-error-at-diagnostic-publication",
    ),
];

fn spec<'a>(
    site: &'a str,
    cause: &'a str,
    lifecycle: &TestLifecycleFixture,
) -> ReleasedErrorSpec<'a> {
    let stops = site != "diagnostic-publication";
    ReleasedErrorSpec {
        site,
        cause,
        stops: if stops { "1" } else { "0" },
        retained: if stops {
            Datum::Nil
        } else {
            retained_capture(lifecycle)
        },
        fence: "1",
    }
}

fn details(
    lifecycle: &TestLifecycleFixture,
    startup: &StartupFixture,
    operation: &VerifiedSnapshot,
) -> Result<(
    VerifiedNativeJob,
    AdministrativeTerminal,
    &'static str,
    Datum,
)> {
    verify_released_error_disposed_details(
        &terminalized_incomplete_log(lifecycle, startup),
        &startup.snapshot,
        operation,
        &lifecycle.job,
    )
}

fn disposed(site: &'static str, cause: &'static str, commentary: &str) -> VerifiedNativeAcceptance {
    let lifecycle = test_released_error_lifecycle_fixture(site, cause);
    let operation = test_operation_snapshot(&lifecycle);
    let startup = released_error_startup_fixture(&lifecycle, &spec(site, cause, &lifecycle));
    let log =
        terminalized_incomplete_log(&lifecycle, &startup).replace("sim: actual output", commentary);
    let (installed, terminal, verified_site, _) =
        verify_released_error_disposed_details(&log, &startup.snapshot, &operation, &lifecycle.job)
            .unwrap();
    assert_eq!(verified_site, site);
    verified_acceptance(
        NativeAcceptanceClass::ReleasedErrorDisposed,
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
            post_gate_site: Some(verified_site),
        },
    )
    .unwrap()
}

#[test]
fn every_post_gate_site_verifies_as_its_real_disposition() {
    for (site, cause) in SITES {
        let verified = disposed(site, cause, "sim: actual output");
        assert_eq!(
            verified.class(),
            NativeAcceptanceClass::ReleasedErrorDisposed
        );
        assert_eq!(verified.post_gate_site(), Some(site));
        assert!(verified.summary().contains("class=released-error-disposed"));
        assert!(!format!("{:?}", verified.canonical_datum()).contains("Bool(true)"));
    }
}

#[test]
fn a_disposition_other_than_the_sites_real_branch_is_refused() {
    for (site, cause) in SITES {
        let lifecycle = test_released_error_lifecycle_fixture(site, cause);
        let operation = test_operation_snapshot(&lifecycle);
        let valid = spec(site, cause, &lifecycle);
        let stops = site != "diagnostic-publication";
        let (other_site, other_cause) = *SITES.iter().find(|(other, _)| *other != site).unwrap();
        for (label, changed) in [
            (
                "extra or missing stop",
                ReleasedErrorSpec {
                    stops: if stops { "0" } else { "1" },
                    ..spec(site, cause, &lifecycle)
                },
            ),
            (
                "second stop",
                ReleasedErrorSpec {
                    stops: "2",
                    ..spec(site, cause, &lifecycle)
                },
            ),
            (
                "retained terminal mismatch",
                ReleasedErrorSpec {
                    retained: if stops {
                        retained_capture(&lifecycle)
                    } else {
                        Datum::Nil
                    },
                    ..spec(site, cause, &lifecycle)
                },
            ),
            (
                "another site's cause",
                ReleasedErrorSpec {
                    cause: other_cause,
                    ..spec(site, cause, &lifecycle)
                },
            ),
            (
                "zero fence",
                ReleasedErrorSpec {
                    fence: "0",
                    ..spec(site, cause, &lifecycle)
                },
            ),
            (
                "noncanonical fence",
                ReleasedErrorSpec {
                    fence: "01",
                    ..spec(site, cause, &lifecycle)
                },
            ),
            (
                "unknown site",
                ReleasedErrorSpec {
                    site: "other-site",
                    ..spec(site, cause, &lifecycle)
                },
            ),
        ] {
            let startup = released_error_startup_fixture(&lifecycle, &changed);
            assert!(
                details(&lifecycle, &startup, &operation).is_err(),
                "{site}: {label}"
            );
        }
        let startup = released_error_startup_fixture(&lifecycle, &valid);
        details(&lifecycle, &startup, &operation).unwrap();
        // The lifecycle must be the uncertain release of this site's error.
        let completed = test_operation_snapshot(&test_lifecycle_fixture("observe"));
        assert!(details(&lifecycle, &startup, &completed).is_err(), "{site}");
        let foreign =
            test_operation_snapshot(&test_released_error_lifecycle_fixture(site, other_cause));
        assert!(details(&lifecycle, &startup, &foreign).is_err(), "{site}");
        // The right cause reported by another site's branch is not this
        // site's disposition (unless both sites share a branch).
        let shared = matches!(
            (site, other_site),
            ("capture-start", "projection-final-image")
                | ("projection-final-image", "capture-start")
        );
        if !shared {
            let other_branch =
                test_operation_snapshot(&test_released_error_lifecycle_fixture(other_site, cause));
            assert!(
                details(&lifecycle, &startup, &other_branch).is_err(),
                "{site} receipt"
            );
        }
    }
}

/// The sites NV12.05 admits natively, with their causes.
fn native_sites() -> Vec<(&'static str, &'static str)> {
    SITES
        .into_iter()
        .filter(|(site, _)| crate::NATIVE_POST_GATE_SITES.contains(site))
        .collect()
}

fn assert_post_gate_witness(witness: &VerifiedPostGateWitness) {
    assert_eq!(
        witness.identity(),
        &witness.canonical_datum().content_id().unwrap()
    );
    // The pending projection member is typed, never satisfied, and the
    // witness never claims four sites.
    assert_eq!(
        witness.pending(),
        &[crate::PendingPostGateMember {
            site: "projection-final-image",
            owner: "projection-boundary-packet",
        }]
    );
    assert!(!witness.four_site_complete());
    // The content-addressed witness itself never claims completion or authority.
    let Datum::Node { tag, .. } = witness.canonical_datum() else {
        panic!("witness node")
    };
    assert_eq!(
        tag,
        &Symbol::qualified("local-check", "verified-post-gate-witness-v2")
    );
    for flag in ["four-site-complete", "native-authority", "m5-qualified"] {
        assert_eq!(
            crate::native_acceptance_diagnostic::diagnostic_field(witness.canonical_datum(), flag)
                .unwrap(),
            &Datum::Bool(false),
            "{flag}"
        );
    }
    let Datum::Node { fields, .. } = witness.canonical_datum() else {
        panic!("witness node")
    };
    let pending = &fields
        .iter()
        .find(|(name, _)| name == &Symbol::new("pending"))
        .unwrap()
        .1;
    let Datum::Vector(members) = pending else {
        panic!("pending vector")
    };
    // The complete canonical pending node: its tag, exact field set and site.
    assert_eq!(
        members,
        &vec![Datum::Node {
            tag: Symbol::qualified("local-check", "pending-projection-owner-v1"),
            fields: vec![
                (
                    Symbol::new("site"),
                    Datum::String("projection-final-image".into())
                ),
                (
                    Symbol::new("owner"),
                    Datum::String("projection-boundary-packet".into())
                ),
                (Symbol::new("satisfied"), Datum::Bool(false)),
            ],
        }]
    );
    let contributors = &fields
        .iter()
        .find(|(name, _)| name == &Symbol::new("contributors"))
        .unwrap()
        .1;
    assert!(matches!(contributors, Datum::Vector(values) if values.len() == 3));
}

#[test]
fn the_post_gate_witness_requires_every_native_site_once_and_names_the_pending_one() {
    assert_eq!(native_sites().len(), 3);
    let specimens = || {
        native_sites()
            .iter()
            .map(|(site, cause)| disposed(site, cause, "sim: actual output"))
            .collect::<Vec<_>>()
    };
    let owned = specimens();
    let definition =
        OperationLocalPostGateDefinition::from_verified(&owned.iter().collect::<Vec<_>>()).unwrap();
    let mut corpus = baseline_with_terminal_domains();
    let before = corpus.identity().clone();
    corpus
        .admit_post_gate_specimens(&definition, specimens())
        .unwrap();
    assert_ne!(corpus.identity(), &before);
    let witness = corpus.post_gate_witness().expect("post-gate witness");
    assert_post_gate_witness(witness);

    assert!(matches!(
        corpus.admit_post_gate_specimens(&definition, specimens()),
        Err(OperationLocalCorpusError::PostGateAlreadyAdmitted)
    ));
    // A projection-final-image specimen is the projection-boundary packet's;
    // offered here it is refused, never silently counted.
    let (projection, projection_cause) = SITES
        .into_iter()
        .find(|(site, _)| *site == "projection-final-image")
        .unwrap();
    let mut with_projection = specimens();
    with_projection.push(disposed(projection, projection_cause, "sim: actual output"));
    assert!(matches!(
        OperationLocalPostGateDefinition::from_verified(
            &with_projection.iter().collect::<Vec<_>>()
        ),
        Err(OperationLocalCorpusError::PendingPostGateSite(
            "projection-final-image"
        ))
    ));
    let mut corpus = baseline_with_terminal_domains();
    assert!(matches!(
        corpus.admit_post_gate_specimens(&definition, with_projection),
        Err(OperationLocalCorpusError::PendingPostGateSite(
            "projection-final-image"
        ))
    ));

    let mut three = specimens();
    three.pop();
    assert!(matches!(
        OperationLocalPostGateDefinition::from_verified(&three.iter().collect::<Vec<_>>()),
        Err(OperationLocalCorpusError::MissingPostGateSite(
            "diagnostic-publication"
        ))
    ));
    let mut repeated = specimens();
    repeated[2] = disposed(SITES[0].0, SITES[0].1, "sim: repeated");
    assert!(matches!(
        OperationLocalPostGateDefinition::from_verified(&repeated.iter().collect::<Vec<_>>()),
        Err(OperationLocalCorpusError::DuplicatePostGateSite(
            "gate-release"
        ))
    ));

    let mut substituted = specimens();
    substituted[1] = disposed(SITES[1].0, SITES[1].1, "sim: other commentary");
    let mut corpus = baseline_with_terminal_domains();
    assert!(matches!(
        corpus.admit_post_gate_specimens(&definition, substituted),
        Err(OperationLocalCorpusError::PostGateBindingMismatch(
            "capture-start"
        ))
    ));
    assert!(corpus.post_gate_witness().is_none());
    let mut changed = baseline_with_terminal_domains().with_baseline_images_for_test(
        ContentId::from_bytes(Symbol::qualified("core", "sha256-datum-v1"), [0x22; 32]),
    );
    assert!(matches!(
        changed.admit_post_gate_specimens(&definition, specimens()),
        Err(OperationLocalCorpusError::PostGateImagesDiffer(_))
    ));
}

#[test]
fn receipt_details_are_exactly_each_sites_real_branch() {
    use crate::native_acceptance_verifier::preparation_record::STOPPED_TERMINAL;
    use crate::native_acceptance_verifier::preparation_record::{
        DISPOSED, GATE_WRITE_FAILED, RETENTION_FAILED,
    };
    let cause = "released-error-after-gate";
    let gate = format!("{GATE_WRITE_FAILED}: {cause}{DISPOSED}{STOPPED_TERMINAL}");
    assert!(released_error_receipt_detail("gate-release", cause, &gate));
    for wrong in [
        format!("{GATE_WRITE_FAILED}: {cause}; disposition failed: lost"),
        format!("{RETENTION_FAILED}: {cause}{DISPOSED}{STOPPED_TERMINAL}"),
        format!("native release: other; capture diagnostic publication: {cause}"),
        format!("{GATE_WRITE_FAILED}: prefix {cause}{DISPOSED}{STOPPED_TERMINAL}"),
        format!("{GATE_WRITE_FAILED}: {cause}{DISPOSED}"),
        format!("{GATE_WRITE_FAILED}: {cause}{DISPOSED}fabricated disposition"),
        format!("{GATE_WRITE_FAILED}: {cause}{DISPOSED}{STOPPED_TERMINAL}; extra"),
        cause.to_owned(),
    ] {
        assert!(
            !released_error_receipt_detail("gate-release", cause, &wrong),
            "{wrong}"
        );
    }
    let publication = "released-error-at-diagnostic-publication";
    assert!(released_error_receipt_detail(
        "diagnostic-publication",
        publication,
        publication
    ));
    assert!(!released_error_receipt_detail(
        "diagnostic-publication",
        publication,
        &format!("native release: other; capture diagnostic publication: {publication}")
    ));
}

#[test]
fn the_released_error_refusal_is_exactly_its_two_field_node() {
    use crate::native_acceptance_verifier::preparation_record::STOPPED_TERMINAL;
    use crate::native_acceptance_verifier::preparation_record::{DISPOSED, GATE_WRITE_FAILED};
    let cause = "released-error-after-gate";
    let detail = Datum::String(format!(
        "{GATE_WRITE_FAILED}: {cause}{DISPOSED}{STOPPED_TERMINAL}"
    ));
    let node = |tag: &str, fields: Vec<(&str, Datum)>| Datum::Node {
        tag: Symbol::qualified("local-check", tag),
        fields: fields
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    };
    let stage = || Datum::String("sandbox unknown".into());
    let exact = node(
        "refusal-v1",
        vec![("stage", stage()), ("detail", detail.clone())],
    );
    assert!(released_error_refusal(&exact, "gate-release", cause).unwrap());
    for refused in [
        node(
            "refusal-v1",
            vec![
                ("stage", stage()),
                ("detail", detail.clone()),
                ("extra", Datum::Nil),
            ],
        ),
        node(
            "refusal-v2",
            vec![("stage", stage()), ("detail", detail.clone())],
        ),
        node(
            "refusal-v1",
            vec![
                ("stage", Datum::String("sandbox refused".into())),
                ("detail", detail.clone()),
            ],
        ),
        node(
            "refusal-v1",
            vec![
                ("stage", stage()),
                (
                    "detail",
                    Datum::String(format!("{GATE_WRITE_FAILED}: {cause}")),
                ),
            ],
        ),
    ] {
        assert!(
            !released_error_refusal(&refused, "gate-release", cause).unwrap_or(false),
            "{refused:?}"
        );
    }
}

#[test]
fn diagnostic_site_retains_only_a_completed_capture() {
    let (site, cause) = SITES[3];
    let lifecycle = test_released_error_lifecycle_fixture(site, cause);
    let operation = test_operation_snapshot(&lifecycle);
    let mut stopped = retained_capture(&lifecycle);
    crate::native_acceptance_verifier::tests::replace_field(
        &mut stopped,
        "classification",
        Datum::String("capture-stopped-after-timeout".into()),
    );
    let startup = released_error_startup_fixture(
        &lifecycle,
        &ReleasedErrorSpec {
            retained: stopped,
            ..spec(site, cause, &lifecycle)
        },
    );
    assert!(details(&lifecycle, &startup, &operation).is_err());
}

#[test]
fn diagnostic_site_retains_only_exact_completed_capture_diagnostics() {
    let (site, cause) = SITES[3];
    let lifecycle = test_released_error_lifecycle_fixture(site, cause);
    let operation = test_operation_snapshot(&lifecycle);
    let valid = retained_capture(&lifecycle);
    let with = |name: &str, value: Datum| {
        let mut retained = valid.clone();
        crate::native_acceptance_verifier::tests::replace_field(&mut retained, name, value);
        retained
    };
    let mut malformed_output =
        crate::native_acceptance_diagnostic::diagnostic_field(&valid, "output")
            .unwrap()
            .clone();
    crate::native_acceptance_verifier::tests::replace_field(
        &mut malformed_output,
        "stdout",
        Datum::String("not bytes".into()),
    );
    for (label, retained) in [
        ("absent output", with("output", Datum::Nil)),
        (
            "observed prefixes on a completed capture",
            with("observed-prefixes", Datum::String("prefix".into())),
        ),
        ("malformed captured bytes", with("output", malformed_output)),
    ] {
        let startup = released_error_startup_fixture(
            &lifecycle,
            &ReleasedErrorSpec {
                retained,
                ..spec(site, cause, &lifecycle)
            },
        );
        assert!(
            details(&lifecycle, &startup, &operation).is_err(),
            "{label}"
        );
    }
}

#[test]
fn a_released_error_observation_publishes_its_cleanup_row_exactly() {
    // Released-error publishes the journaled cleanup row itself, so even a
    // settled (lower-memory) later sample is a substitution, not a settle.
    let (site, cause) = SITES[0];
    let with_memory = |memory: &str| {
        let mut lifecycle = test_released_error_lifecycle_fixture(site, cause);
        let mut domain = valid_terminal_domain(&lifecycle);
        replace_field(&mut domain, "current-memory", Datum::String(memory.into()));
        install_terminal_domain(&mut lifecycle, domain);
        lifecycle
    };
    let lifecycle = with_memory("483328");
    let operation = test_operation_snapshot(&lifecycle);
    let startup = released_error_startup_fixture(&lifecycle, &spec(site, cause, &lifecycle));
    assert!(details(&lifecycle, &startup, &operation).is_ok());
    let final_row = startup.snapshot.entries().len() - 1;
    let mut observed = startup
        .snapshot
        .datum(&startup.snapshot.entries()[final_row].payloads[0])
        .unwrap()
        .clone();
    replace_field(&mut observed, "cleanup", with_memory("454656").cleanup);
    let settled = replace_startup_row(&startup, final_row, observed);
    let error = details(&lifecycle, &settled, &operation).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("released-error observation closure differs"),
        "{error}"
    );
}
