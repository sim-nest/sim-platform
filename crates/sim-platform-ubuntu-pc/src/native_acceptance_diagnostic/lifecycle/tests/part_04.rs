// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn set(value: &mut Datum, name: &str, replacement: Datum) {
    let Datum::Node { fields, .. } = value else {
        panic!("node")
    };
    fields
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new(name))
        .unwrap()
        .1 = replacement;
}

fn get_mut<'a>(value: &'a mut Datum, name: &str) -> &'a mut Datum {
    let Datum::Node { fields, .. } = value else {
        panic!("node")
    };
    &mut fields
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new(name))
        .unwrap()
        .1
}

fn accepted(fixture: &Fixture) -> bool {
    super::validate(
        &fixture.cut,
        &fixture.state,
        &fixture.cleanup,
        &fixture.positive,
        &fixture.canary,
        &fixture.inputs,
    )
    .is_ok()
}

pub(crate) fn verified_operation_snapshot(fixture: &Fixture) -> VerifiedSnapshot {
    let Datum::Vector(rows) = field(&fixture.state, "journal").unwrap() else {
        panic!("journal")
    };
    let mut entries = Vec::new();
    let mut objects = Vec::new();
    for row in rows {
        entries.push(entry(field(row, "entry").unwrap()).unwrap());
        let Datum::Vector(values) = field(row, "objects").unwrap() else {
            panic!("objects")
        };
        objects.extend(
            values
                .iter()
                .cloned()
                .map(JournalObject::from_datum)
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap(),
        );
    }
    let journal = Journal::new(MemoryBackend::new());
    let lease = journal.acquire_lease().unwrap();
    journal.publish(&lease, None, objects, entries).unwrap();
    journal.verified_snapshot().unwrap()
}

fn reverse_fields(value: &mut Datum) {
    match value {
        Datum::Node { fields, .. } => {
            for (_, value) in fields.iter_mut() {
                reverse_fields(value);
            }
            fields.reverse();
        }
        Datum::Vector(values) => values.iter_mut().for_each(reverse_fields),
        _ => {}
    }
}

#[test]
fn all_three_complete_lifecycle_graphs_and_named_field_reorderings_pass() {
    for phase in ["observe", "before-cas", "before-acknowledgement"] {
        let mut fixture = fixture(phase);
        assert!(accepted(&fixture), "{phase}");
        reverse_fields(&mut fixture.cut);
        reverse_fields(&mut fixture.state);
        reverse_fields(&mut fixture.cleanup);
        reverse_fields(&mut fixture.positive);
        reverse_fields(&mut fixture.canary);
        assert!(accepted(&fixture), "reordered {phase}");
    }
}

#[test]
fn deliberate_divergence_requires_exact_nonzero_exit_observation_and_outcome() {
    let base = diverged_fixture();
    assert_eq!(
        validate_completed(
            &base.cut,
            &base.state,
            &base.cleanup,
            &base.positive,
            &base.canary,
            &base.inputs,
        )
        .unwrap()
        .outcome(),
        CompletedOutcome::Diverged { exit: 101 }
    );

    let Datum::Vector(rows) = field(&base.state, "journal").unwrap() else {
        panic!("journal")
    };
    let parsed = super::rows(&Datum::Vector(rows.clone())).unwrap();
    let (operation_id, request, contract) = intent(&parsed[0].objects[0]).unwrap();
    let mut observed = super::observation(
        &parsed[8].objects[0],
        &ObservationLinks {
            operation: &operation_id,
            dispatch: Some(&parsed[3].objects[0].content_id().unwrap()),
            receipt: Some(&parsed[7].objects[0].content_id().unwrap()),
            preparation: Some(&parsed[5].objects[0].content_id().unwrap()),
            reservation: Some(&parsed[4].objects[0].content_id().unwrap()),
            release: Some(&parsed[6].objects[0].content_id().unwrap()),
            step: "receipt-persisted",
            response: ExpectedResponse::Completed,
        },
    )
    .unwrap();
    assert_eq!(
        completed_response(&observed, &request, &contract)
            .unwrap()
            .outcome(),
        CompletedOutcome::Diverged { exit: 101 }
    );

    for (name, replacement) in [
        ("exit", Datum::String("0".into())),
        ("cleanup", Datum::Bool(false)),
        ("command", Datum::String("foreign-command".into())),
    ] {
        let original = observed.response_evidence.clone();
        set(&mut observed.response_evidence, name, replacement);
        assert!(
            completed_response(&observed, &request, &contract).is_err(),
            "substituted {name}"
        );
        observed.response_evidence = original;
    }

    observed.observed = local(
        "local-check-diverged-v1",
        vec![
            ("exit-matches", Datum::Bool(false)),
            ("outputs-match", Datum::Bool(false)),
        ],
    );
    assert!(completed_response(&observed, &request, &contract).is_err());

    let mut forged_outcome = base;
    let state_rows = get_mut(&mut forged_outcome.state, "journal");
    let Datum::Vector(rows) = state_rows else {
        panic!("journal")
    };
    let Datum::Vector(objects) = get_mut(&mut rows[9], "objects") else {
        panic!("outcome objects")
    };
    set(
        get_mut(&mut objects[0], "value"),
        "last-durable-step",
        Datum::Symbol(Symbol::qualified("operation-step", "intent-persisted")),
    );
    assert!(!accepted(&forged_outcome));
}

#[test]
fn incomplete_before_final_requires_the_exact_uncommitted_cut_and_five_row_snapshot() {
    let base = fixture("before-cas");
    let snapshot = verified_operation_snapshot(&base);
    assert!(super::validate_incomplete_before_final(&base.cut, &snapshot, &base.inputs).is_ok());

    for (name, replacement) in [
        ("phase", Datum::String("observe".into())),
        ("injected", Datum::Bool(false)),
        ("m5-qualified", Datum::Bool(true)),
        ("preparation", Datum::String("substituted".into())),
        ("native-preparation", Datum::String("substituted".into())),
    ] {
        let mut changed = base.cut.clone();
        set(&mut changed, name, replacement);
        assert!(
            super::validate_incomplete_before_final(&changed, &snapshot, &base.inputs).is_err(),
            "{name}"
        );
    }
    assert!(
        super::validate_incomplete_before_final(
            &base.cut,
            &verified_operation_snapshot(&fixture("observe")),
            &base.inputs,
        )
        .is_err()
    );
    assert!(
        super::validate_incomplete_before_final(
            &base.cut,
            &snapshot,
            &Datum::String("foreign startup input".into()),
        )
        .is_err()
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one matrix preserves the related nested destination falsifiers"
)]
fn cleanup_joins_nested_destination_installation_and_volume_identities() {
    let base = fixture("observe");
    let Datum::Vector(rows) = field(&base.state, "journal").unwrap() else {
        panic!("journal")
    };
    let Datum::Vector(dispatch_objects) = field(&rows[3], "objects").unwrap() else {
        panic!("dispatch objects")
    };
    let dispatch = dispatch_objects[0].content_id().unwrap();
    let Datum::Vector(reservation_objects) = field(&rows[4], "objects").unwrap() else {
        panic!("reservation objects")
    };
    let envelope = field(&reservation_objects[0], "destination")
        .unwrap()
        .clone();
    let command = string(&envelope, "command").unwrap();
    let destination = field(&envelope, "binding").unwrap().clone();
    let inputs = base.inputs.clone();

    assert!(same(field(&base.cleanup, "destination").unwrap(), &destination).unwrap());
    assert!(
        same(
            native_reservation_destination(&envelope, &dispatch, command, &inputs).unwrap(),
            &destination,
        )
        .unwrap()
    );

    let mut wrapped_cleanup = fixture("observe");
    set(
        &mut wrapped_cleanup.cleanup,
        "destination",
        envelope.clone(),
    );
    assert!(!accepted(&wrapped_cleanup));

    let mut substituted_cleanup = fixture("observe");
    let mut substituted_destination = destination.clone();
    set(
        &mut substituted_destination,
        "volume",
        local("foreign-volume-input-v1", vec![]),
    );
    set(
        &mut substituted_cleanup.cleanup,
        "destination",
        substituted_destination,
    );
    assert!(!accepted(&substituted_cleanup));

    let mut foreign_installation = envelope.clone();
    set(
        get_mut(&mut foreign_installation, "binding"),
        "installation",
        local("foreign-consumed-startup-v1", vec![]),
    );
    assert!(
        native_reservation_destination(&foreign_installation, &dispatch, command, &inputs,)
            .is_err()
    );

    let mut foreign_volume = volume_selection();
    set(
        &mut foreign_volume,
        "workspace",
        Datum::String("/srv/sim-volume-fixture/volume/foreign".into()),
    );
    let mut coherently_substituted_destination = destination.clone();
    set(
        &mut coherently_substituted_destination,
        "volume",
        foreign_volume.clone(),
    );
    let mut coherently_substituted_cleanup = base.cleanup.clone();
    set(
        &mut coherently_substituted_cleanup,
        "destination",
        coherently_substituted_destination.clone(),
    );
    assert!(
        cleanup(
            &coherently_substituted_cleanup,
            &coherently_substituted_destination,
        )
        .is_err()
    );

    let mut one_sided_volume_observation = base.cleanup.clone();
    set(
        get_mut(&mut one_sided_volume_observation, "volume"),
        "selection",
        foreign_volume,
    );
    assert!(cleanup(&one_sided_volume_observation, &destination).is_err());

    for (name, replacement) in [
        ("configuration-root", "relative"),
        ("workspace", "/foreign/workspace"),
        ("filesystem-uuid", "00000000-0000-0000-0000-000000000000"),
        ("project", "4294967296"),
        ("workload-group", "4294967295"),
        ("hard-bytes", "2147483648"),
    ] {
        let mut invalid = volume_selection();
        set(&mut invalid, name, Datum::String(replacement.into()));
        assert!(super::volume_selection(&invalid).is_err(), "{name}");
    }

    for (name, replacement) in [
        ("allocated-bytes", "536870913"),
        ("allocated-inodes", "8193"),
    ] {
        let mut over_limit = base.cleanup.clone();
        set(
            get_mut(&mut over_limit, "volume"),
            name,
            Datum::String(replacement.into()),
        );
        assert!(cleanup(&over_limit, &destination).is_err(), "{name}");
    }

    let mut foreign_command = envelope.clone();
    set(
        &mut foreign_command,
        "command",
        Datum::String("core/sha256-datum-v1:foreign".into()),
    );
    let mut foreign_launcher = envelope.clone();
    set(
        &mut foreign_launcher,
        "launcher",
        Datum::String("platform/sandbox/foreign".into()),
    );
    let mut foreign_binding = envelope.clone();
    set(
        &mut foreign_binding,
        "binding",
        Datum::String("foreign-destination".into()),
    );
    let mut foreign_dispatch = envelope.clone();
    set(
        get_mut(get_mut(&mut foreign_dispatch, "binding"), "invocation"),
        "dispatch",
        id(
            "local-check",
            &Datum::String("foreign-dispatch".into())
                .content_id()
                .unwrap(),
        ),
    );
    let mut foreign_invocation_command = envelope.clone();
    set(
        get_mut(
            get_mut(&mut foreign_invocation_command, "binding"),
            "invocation",
        ),
        "command",
        id(
            "local-check",
            &Datum::String("foreign-command".into())
                .content_id()
                .unwrap(),
        ),
    );

    for (name, value) in [
        ("envelope command", foreign_command),
        ("envelope launcher", foreign_launcher),
        ("envelope binding", foreign_binding),
        ("native dispatch", foreign_dispatch),
        ("native command", foreign_invocation_command),
    ] {
        assert!(
            native_reservation_destination(&value, &dispatch, command, &inputs).is_err(),
            "{name}"
        );
    }
}

#[test]
fn durable_grant_is_derived_from_the_exact_intent_request() {
    let command_id = ContentId::from_bytes(Symbol::qualified("core", "sha256-datum-v1"), [9; 32]);
    let request = local(
        "local-check-request-v1",
        vec![
            ("packet", Datum::String("packet/grant-test".into())),
            ("command", id("local-check", &command_id)),
            ("source", Datum::String("source/grant-test".into())),
            ("grant", Datum::String("grant/exact".into())),
            ("network-grant", Datum::Nil),
        ],
    );
    let intent_value = operation(
        "intent-v1",
        vec![
            ("operation", Datum::String("local-check/run".into())),
            ("target", request),
            (
                "intended-result",
                OutputContract::new([0], vec![]).unwrap().canonical_datum(),
            ),
            (
                "replay-policy",
                Datum::Symbol(Symbol::qualified("operation", "exactly-once")),
            ),
        ],
    );
    let (operation_id, request, _) = intent(&intent_value).unwrap();
    let exact = operation(
        "grant-v1",
        vec![
            ("operation", id("operation", &operation_id)),
            ("capability", Datum::String("exec/local-check".into())),
            ("authority", Datum::String("grant/exact".into())),
        ],
    );
    assert!(grant(&exact, &operation_id, &request).is_ok());
    for (name, value) in [
        ("capability", Datum::String("exec/foreign".into())),
        ("authority", Datum::String("grant/foreign".into())),
    ] {
        let mut substituted = exact.clone();
        set(&mut substituted, name, value);
        assert!(
            grant(&substituted, &operation_id, &request).is_err(),
            "{name}"
        );
    }
}

#[test]
fn recomputed_outer_frame_refuses_heads_fence_entry_and_phase_claim_mutations() {
    for (phase, target, name, replacement) in [
        ("before-cas", "cut", "selected-predecessor", Datum::Nil),
        ("before-cas", "state", "before-head", Datum::Nil),
        ("observe", "state", "after-head", Datum::Nil),
        ("observe", "cut", "fence", Datum::String("01".into())),
        ("observe", "cut", "fence", Datum::String("-1".into())),
        ("observe", "cut", "fence", Datum::String("2".into())),
        ("observe", "state", "committed", Datum::Bool(false)),
        ("observe", "state", "release-intent", Datum::Bool(false)),
        ("observe", "state", "verified-outcome", Datum::Bool(false)),
    ] {
        let mut fixture = fixture(phase);
        set(
            if target == "cut" {
                &mut fixture.cut
            } else {
                &mut fixture.state
            },
            name,
            replacement,
        );
        assert!(!accepted(&fixture), "{phase} {target}.{name}");
    }

    let mut predecessor_fixture = fixture("before-cas");
    let mut predecessor_entry = entry(field(&predecessor_fixture.cut, "entry").unwrap()).unwrap();
    predecessor_entry.previous = None;
    predecessor_entry.id = predecessor_entry.canonical_datum().content_id().unwrap();
    set(
        &mut predecessor_fixture.cut,
        "entry",
        predecessor_entry.canonical_datum(),
    );
    set(
        &mut predecessor_fixture.state,
        "cut-entry",
        predecessor_entry.canonical_datum(),
    );
    assert!(!accepted(&predecessor_fixture));

    let mut fixture = fixture("before-cas");
    let mut entry = entry(field(&fixture.cut, "entry").unwrap()).unwrap();
    entry.payloads = vec![
        Datum::String("foreign-preparation".into())
            .content_id()
            .unwrap(),
    ];
    entry.id = entry.canonical_datum().content_id().unwrap();
    set(&mut fixture.cut, "entry", entry.canonical_datum());
    set(&mut fixture.state, "cut-entry", entry.canonical_datum());
    assert!(!accepted(&fixture));
}

#[test]
fn recomputed_outer_frame_refuses_preparation_and_native_binding_substitutions() {
    let base = fixture("before-acknowledgement");
    let original = field(&base.cut, "preparation").unwrap().clone();
    let original_native = field(&base.cut, "native-preparation").unwrap().clone();

    let mut unreserved = original.clone();
    let Datum::Node { tag, fields } = &mut unreserved else {
        panic!("preparation")
    };
    *tag = Symbol::qualified("operation", "lifecycle-preparation-v1");
    fields.retain(|(name, _)| name != &Symbol::new("reservation"));

    let mut foreign_dispatch = original.clone();
    set(
        &mut foreign_dispatch,
        "dispatch",
        id(
            "operation",
            &Datum::String("foreign-dispatch".into())
                .content_id()
                .unwrap(),
        ),
    );
    let mut foreign_reservation = original.clone();
    set(
        &mut foreign_reservation,
        "reservation",
        id(
            "operation",
            &Datum::String("foreign-reservation".into())
                .content_id()
                .unwrap(),
        ),
    );
    let mut foreign_launcher = original.clone();
    set(
        get_mut(&mut foreign_launcher, "binding"),
        "launcher",
        Datum::String("foreign-launcher".into()),
    );
    let mut foreign_native = original_native.clone();
    set(
        get_mut(&mut foreign_native, "invocation"),
        "dispatch",
        id(
            "local-check",
            &Datum::String("foreign-native-dispatch".into())
                .content_id()
                .unwrap(),
        ),
    );
    let mut raw_substituted = original.clone();
    set(
        get_mut(&mut raw_substituted, "binding"),
        "binding",
        foreign_native.clone(),
    );

    for (name, preparation, native) in [
        ("unreserved", unreserved, original_native.clone()),
        ("dispatch", foreign_dispatch, original_native.clone()),
        ("reservation", foreign_reservation, original_native.clone()),
        ("launcher", foreign_launcher, original_native.clone()),
        ("native", raw_substituted, foreign_native),
    ] {
        let mut fixture = fixture("before-acknowledgement");
        replace_cut_preparation(&mut fixture, preparation, native);
        assert!(!accepted(&fixture), "{name}");
    }
}

fn replace_cut_preparation(fixture: &mut Fixture, preparation: Datum, native: Datum) {
    set(&mut fixture.cut, "preparation", preparation.clone());
    set(&mut fixture.cut, "native-preparation", native);
    set(&mut fixture.state, "preparation", preparation.clone());
    let Datum::Vector(rows) = get_mut(&mut fixture.state, "journal") else {
        panic!("journal")
    };
    let previous = journal_entry(&rows[4]).id;
    let entry = JournalEntry::new(
        5,
        Some(previous),
        Symbol::qualified("operation", "lifecycle-preparation-persisted"),
        vec![preparation.content_id().unwrap()],
    );
    rows[5] = row(&entry, vec![preparation]);
    set(&mut fixture.cut, "entry", entry.canonical_datum());
    set(&mut fixture.state, "cut-entry", entry.canonical_datum());
    set(&mut fixture.state, "after-head", report_head(&entry));
}

fn replace_row_object(fixture: &mut Fixture, index: usize, replacement: &Datum) {
    let after = {
        let Datum::Vector(rows) = get_mut(&mut fixture.state, "journal") else {
            panic!("journal")
        };
        let mut previous = journal_entry(&rows[index - 1]).id;
        for (position, row_value) in rows.iter_mut().enumerate().skip(index) {
            let mut objects = match field(row_value, "objects").unwrap() {
                Datum::Vector(objects) => objects.clone(),
                _ => panic!("objects"),
            };
            if position == index {
                objects[0] = replacement.clone();
            }
            let old = journal_entry(row_value);
            let entry = JournalEntry::new(
                position as u64,
                Some(previous),
                old.kind,
                objects
                    .iter()
                    .map(|object| object.content_id().unwrap())
                    .collect(),
            );
            previous = entry.id.clone();
            *row_value = row(&entry, objects);
        }
        report_head(&journal_entry(rows.last().unwrap()))
    };
    set(&mut fixture.state, "after-head", after);
}

#[test]
fn recomputed_outer_frame_refuses_closure_positive_cleanup_and_canary_mutations() {
    for (phase, target) in [
        ("before-cas", "positive"),
        ("before-acknowledgement", "positive"),
        ("observe", "positive"),
        ("observe", "cleanup"),
        ("observe", "canary"),
    ] {
        let mut fixture = fixture(phase);
        match target {
            "positive" if phase == "observe" => fixture.positive = Datum::Nil,
            "positive" => fixture.positive = Datum::String("forged-positive".into()),
            "cleanup" => fixture.cleanup = Datum::String("forged-cleanup".into()),
            "canary" => fixture.canary = Datum::String("forged-canary".into()),
            _ => unreachable!(),
        }
        assert!(!accepted(&fixture), "{phase} {target}");
    }

    for index in 6..10 {
        let mut fixture = fixture("observe");
        replace_row_object(
            &mut fixture,
            index,
            &Datum::String(format!("forged-closure-{index}")),
        );
        assert!(!accepted(&fixture), "closure row {index}");
    }
}
