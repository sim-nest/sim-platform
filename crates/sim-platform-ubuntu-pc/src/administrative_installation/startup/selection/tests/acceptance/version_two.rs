// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Closed v2 owner selection uses the real bounded binary decoder.
use super::*;

fn selected(owner: &str, phase: &str) -> Datum {
    boot_data::node(
        "native-administrative-acceptance-v2",
        vec![
            ("startup", version_three::selected()),
            ("acknowledgement-owner", Datum::String(owner.into())),
            ("phase", Datum::String(phase.into())),
        ],
    )
}

#[test]
fn exact_v2_owners_and_phases_retain_v3_bounds_and_canonical_field_order() {
    for (name, owner) in [
        ("native-owner", Owner::NativeOwner),
        ("operation-lifecycle", Owner::OperationLifecycle),
    ] {
        for (phase, mode) in [
            ("observe", Mode::Observe),
            ("before-cas", Mode::BeforeCommit),
            ("before-acknowledgement", Mode::LostAcknowledgement),
            ("released-error", Mode::ReleasedError),
            (
                "released-error-final-publication",
                Mode::ReleasedErrorFinalPublication,
            ),
            (
                "released-error-capture-start",
                Mode::ReleasedErrorCaptureStart,
            ),
            (
                "released-error-projection-final-image",
                Mode::ReleasedErrorProjectionFinalImage,
            ),
            (
                "released-error-diagnostic-publication",
                Mode::ReleasedErrorDiagnosticPublication,
            ),
            ("owner-refusal", Mode::OwnerRefusal),
        ] {
            if owner == Owner::OperationLifecycle
                && (matches!(
                    mode,
                    Mode::ReleasedError
                        | Mode::ReleasedErrorFinalPublication
                        | Mode::ReleasedErrorCaptureStart
                        | Mode::ReleasedErrorProjectionFinalImage
                        | Mode::ReleasedErrorDiagnosticPublication
                ) || mode == Mode::OwnerRefusal)
            {
                assert!(decode(selected(name, phase)).is_err());
                continue;
            }
            let mut value = selected(name, phase);
            for _ in 0..2 {
                let actual = decode(value.clone()).unwrap();
                let original = decode(version_three::selected()).unwrap();
                assert_eq!(actual.acceptance, Some(Selection { owner, mode }));
                assert_eq!(actual.installation, original.installation);
                assert_eq!(actual.journal, original.journal);
                assert_eq!(actual.job, original.job);
                assert_eq!(actual.timeout_ms, original.timeout_ms);
                assert_eq!(actual.parent_limits, original.parent_limits);
                assert_eq!(actual.query_limits, original.query_limits);
                assert!(actual.controller.is_none());
                assert!(actual.historical.is_none());
                fields_mut(&mut value).reverse();
            }
        }
    }
}

#[test]
fn v2_refuses_unknown_duplicate_missing_aliased_and_mixed_schema_data() {
    for defect in [
        "unknown-owner",
        "owner-type",
        "unknown-phase",
        "phase-type",
        "extra",
        "duplicate",
        "missing",
        "legacy-field",
        "downgrade",
        "alias",
        "version",
    ] {
        let mut value = selected("operation-lifecycle", "observe");
        let Datum::Node { tag, fields } = &mut value else {
            panic!("node")
        };
        match defect {
            "unknown-owner" => {
                *field_mut(fields, "acknowledgement-owner") = Datum::String("native".into());
            }
            "owner-type" => *field_mut(fields, "acknowledgement-owner") = Datum::Bool(true),
            "unknown-phase" => *field_mut(fields, "phase") = Datum::String("after-cas".into()),
            "phase-type" => *field_mut(fields, "phase") = Datum::Symbol(Symbol::new("observe")),
            "extra" => fields.push((Symbol::new("authority"), Datum::Bool(true))),
            "duplicate" => fields[2] = fields[1].clone(),
            "missing" => {
                fields.pop();
            }
            "legacy-field" => fields[2].0 = Symbol::new("native-preparation-acknowledgement"),
            "downgrade" => {
                *tag = Symbol::qualified("local-check", "native-administrative-acceptance-v1");
            }
            "alias" => *tag = Symbol::new(tag.as_qualified_str()),
            _ => *tag = Symbol::qualified("local-check", "native-administrative-acceptance-v3"),
        }
        assert!(decode(value).is_err(), "{defect}");
    }
    for owner in [
        "",
        "operation-lifecycle ",
        "Operation-Lifecycle",
        "operation-lifecycle\0",
    ] {
        assert!(decode(selected(owner, "observe")).is_err(), "{owner:?}");
    }
}

#[test]
fn v2_cannot_nest_downgrade_or_drop_required_job_volume_and_limits() {
    for inner in [
        wrapper("observe"),
        selected("native-owner", "observe"),
        plan(),
    ] {
        let mut value = selected("operation-lifecycle", "before-cas");
        *field_mut(fields_mut(&mut value), "startup") = inner;
        assert!(decode(value).is_err());
    }
    for field in ["job", "volume", "parent-limits", "query-limits"] {
        let mut value = selected("operation-lifecycle", "before-cas");
        fields_mut(field_mut(fields_mut(&mut value), "startup"))
            .retain(|(key, _)| *key != Symbol::new(field));
        assert!(decode(value).is_err(), "{field}");
    }
    for version in ["v1", "v2", "v4", "v5"] {
        let mut value = selected("native-owner", "observe");
        let Datum::Node { tag, .. } = field_mut(fields_mut(&mut value), "startup") else {
            panic!("startup")
        };
        *tag = Symbol::qualified(
            "local-check",
            format!("native-administrative-startup-{version}"),
        );
        assert!(decode(value).is_err(), "{version}");
    }
    let mut value = selected("operation-lifecycle", "observe");
    let Datum::Node { tag, .. } = field_mut(fields_mut(&mut value), "startup") else {
        panic!("startup")
    };
    *tag = Symbol::new(tag.as_qualified_str());
    assert!(decode(value).is_err());
}

#[test]
fn v2_preserves_finite_bounds_and_whole_frame_consumption() {
    for (container, field, value) in [
        ("query-limits", "memory-bytes", "536870913"),
        ("parent-limits", "tasks", "0"),
        ("volume", "reserved-bytes", "0"),
    ] {
        let mut datum = selected("operation-lifecycle", "before-acknowledgement");
        let startup = fields_mut(field_mut(fields_mut(&mut datum), "startup"));
        *field_mut(fields_mut(field_mut(startup, container)), field) = Datum::String(value.into());
        assert!(decode(datum).is_err());
    }
    let bytes = encode_frame(&Expr::from(selected("operation-lifecycle", "observe")))
        .unwrap()
        .0;
    assert!(StartupSelection::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(StartupSelection::decode(&trailing).is_err());
}

#[test]
fn startup_v4_controller_is_admitted_only_for_a_lifecycle_observation() {
    let with_v4 = |owner: &str, phase: &str| {
        let mut value = selected(owner, phase);
        *field_mut(fields_mut(&mut value), "startup") = super::super::version_four::selected();
        value
    };
    let controlled = decode(with_v4("operation-lifecycle", "observe")).unwrap();
    assert_eq!(
        controlled.controller.as_deref(),
        Some(std::path::Path::new("/etc/sim/controllers/selected.sxb"))
    );
    assert_eq!(
        controlled.acceptance,
        Some(Selection {
            owner: Owner::OperationLifecycle,
            mode: Mode::Observe,
        })
    );
    for (owner, phase) in [
        ("native-owner", "observe"),
        ("operation-lifecycle", "before-cas"),
        ("operation-lifecycle", "before-acknowledgement"),
    ] {
        assert!(decode(with_v4(owner, phase)).is_err(), "{owner} {phase}");
    }
}

#[test]
fn a_build_controller_is_evidence_only_under_the_lifecycle_observe_wrapper() {
    let encoded = |value: Datum| encode_frame(&Expr::from(value)).unwrap().0;
    let mut wrapped = selected("operation-lifecycle", "observe");
    *field_mut(fields_mut(&mut wrapped), "startup") = super::super::version_four::selected();
    assert_eq!(
        crate::administrative_installation::startup::configured_build_controller(&encoded(wrapped))
            .unwrap()
            .as_deref(),
        Some(std::path::Path::new("/etc/sim/controllers/selected.sxb"))
    );
    // A bare startup-v4 cannot finalize a native acceptance.
    let bare = encoded(super::super::version_four::selected());
    assert!(
        crate::administrative_installation::startup::configured_build_controller(&bare).is_err()
    );
    // An uncontrolled startup selects no controller.
    let plain = encoded(version_three::selected());
    assert_eq!(
        crate::administrative_installation::startup::configured_build_controller(&plain).unwrap(),
        None
    );
}
