// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Canonical binding/codec specimens, not native preparation or M5 evidence.

use super::{field, node, same_binding};
use evidence_exec::SandboxInvocation;
use sim_kernel::{CodecId, Datum, Expr, Symbol};
use sim_lib_journal::{
    BackendCapabilities, HostDirJournalBackend, Journal, JournalBackend, JournalEntry,
    JournalObject,
};
use sim_storage_port::HostDirPort;
use sim_table_fs::MemoryHostDirPort;
use std::{io::ErrorKind, sync::Arc};

fn invocation(label: &str) -> SandboxInvocation {
    SandboxInvocation {
        dispatch: Datum::String(label.into()).content_id().unwrap(),
        command: crate::administrative_installation::job_fixture::command("--version"),
    }
}

fn preparation(invocation: &SandboxInvocation) -> Datum {
    // These are distinguishable data specimens in the real binding schema,
    // not claims that a process, image, or gate has been installed or admitted.
    let images = node(
        "native-prepared-images-v2",
        vec![
            ("entry", Datum::Bytes(vec![1; 32])),
            (
                "entry-runtime",
                Datum::Symbol(Symbol::qualified("local-check", "entry-runtime-plain-v1")),
            ),
            ("program", Datum::Bytes(vec![2; 32])),
            ("bwrap", Datum::Bytes(vec![3; 32])),
            ("dependencies", Datum::Vector(vec![])),
        ],
    );
    // Preserve the production constructor's order, not storage's normalized
    // field order. This is the decisive old structural-equality falsifier.
    node(
        "native-entry-prepared-v1",
        vec![
            ("invocation", invocation.binding_datum()),
            ("gate", Datum::String("fixture-gate-original".into())),
            ("entry-pid", Datum::String("123".into())),
            ("entry-image", images),
            ("m5-qualified", Datum::Bool(false)),
        ],
    )
}

fn journal_roundtrip(value: Datum) -> Datum {
    let port = Arc::new(MemoryHostDirPort::new("binding-codec-fixture", 1 << 20));
    let backend = HostDirJournalBackend::open(
        port.clone(),
        BackendCapabilities {
            linearizable_cas: true,
            durable_publish: true,
        },
        16,
    )
    .unwrap();
    let journal = Journal::new(backend);
    let lease = journal.acquire_lease().unwrap();
    let object = JournalObject::from_datum(value).unwrap();
    let id = object.id.clone();
    let entry = JournalEntry::new(
        0,
        None,
        Symbol::qualified("fixture", "preparation-persisted"),
        vec![id.clone()],
    );
    journal
        .publish(&lease, None, vec![object], vec![entry])
        .unwrap();
    drop(journal);
    let before = port.read(&["state".into()]).unwrap();
    // Reopen the actual storage/codec backend. A memory JournalBackend alone
    // would retain in-memory field order and fail to exercise the defect.
    let reopened = HostDirJournalBackend::open(
        port.clone(),
        BackendCapabilities {
            linearizable_cas: false,
            durable_publish: false,
        },
        16,
    )
    .unwrap();
    let state = reopened.read_state().unwrap();
    assert_eq!(state.entries.len(), 1);
    assert_eq!(port.read(&["state".into()]).unwrap(), before);
    state.datums.get(&id).unwrap().clone()
}

fn binary_roundtrip(value: Datum) -> Datum {
    let bytes = sim_codec_binary::encode_frame(&Expr::from(value))
        .unwrap()
        .0;
    let (_, expression) = sim_codec_binary::decode_frame(CodecId(0), &bytes).unwrap();
    Datum::try_from(expression).unwrap()
}

fn member_mut<'a>(value: &'a mut Datum, name: &str) -> &'a mut Datum {
    let Datum::Node { fields, .. } = value else {
        panic!("fixture requires a node")
    };
    &mut fields
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new(name))
        .unwrap()
        .1
}

#[test]
fn acknowledged_preparation_survives_real_journal_reopen_and_binary_transport() {
    let invocation = invocation("original-dispatch");
    let original = preparation(&invocation);
    let envelope = node(
        "local-check-sandbox-preparation-v1",
        vec![
            (
                "command",
                Datum::String(invocation.command.id().to_string()),
            ),
            (
                "launcher",
                Datum::String("native-component-specimen".into()),
            ),
            ("binding", original.clone()),
        ],
    );
    let restored_envelope = binary_roundtrip(journal_roundtrip(envelope.clone()));
    let restored = crate::native_acceptance_verifier::preparation_record::binding(
        &invocation.command,
        "native-component-specimen",
        &restored_envelope,
    )
    .unwrap();
    // Calibration: the historical comparison refuses this legitimate value.
    assert_ne!(&original, restored);
    assert_eq!(
        original.content_id().unwrap(),
        restored.content_id().unwrap()
    );
    assert!(same_binding(&original, restored).unwrap());
    assert!(same_binding(restored, &original).unwrap());
    assert!(same_binding(&envelope, &restored_envelope).unwrap());
    assert!(
        crate::native_acceptance_verifier::preparation_record::binding(
            &invocation.command,
            "substituted-launcher",
            &restored_envelope,
        )
        .is_none()
    );
}

#[test]
fn reordered_nested_nodes_maps_and_sets_preserve_binding_identity() {
    let original = node(
        "canonical-specimen",
        vec![
            (
                "z",
                Datum::Map(vec![
                    (Datum::String("b".into()), Datum::Nil),
                    (Datum::String("a".into()), Datum::Bool(true)),
                ]),
            ),
            (
                "a",
                Datum::Set(vec![Datum::String("y".into()), Datum::String("x".into())]),
            ),
        ],
    );
    let reordered = node(
        "canonical-specimen",
        vec![
            (
                "a",
                Datum::Set(vec![Datum::String("x".into()), Datum::String("y".into())]),
            ),
            (
                "z",
                Datum::Map(vec![
                    (Datum::String("a".into()), Datum::Bool(true)),
                    (Datum::String("b".into()), Datum::Nil),
                ]),
            ),
        ],
    );
    assert_ne!(original, reordered);
    assert!(same_binding(&original, &reordered).unwrap());
    assert!(same_binding(&original, &binary_roundtrip(reordered)).unwrap());
}

#[test]
fn changed_gate_invocation_pid_image_and_qualification_remain_distinct() {
    let original = preparation(&invocation("original-dispatch"));
    let replacements = [
        ("gate", Datum::String("fixture-gate-substituted".into())),
        (
            "invocation",
            invocation("different-dispatch").binding_datum(),
        ),
        ("entry-pid", Datum::String("124".into())),
        ("m5-qualified", Datum::Bool(true)),
    ];
    for (name, replacement) in replacements {
        let mut substituted = original.clone();
        *member_mut(&mut substituted, name) = replacement;
        let supplied = journal_roundtrip(substituted);
        assert!(!same_binding(&original, &supplied).unwrap(), "{name}");
        assert!(!same_binding(&supplied, &original).unwrap(), "{name}");
    }
    for name in ["entry", "program", "bwrap", "dependencies"] {
        let mut substituted = original.clone();
        let images = member_mut(&mut substituted, "entry-image");
        *member_mut(images, name) = if name == "dependencies" {
            Datum::Vector(vec![Datum::String("different-dependency".into())])
        } else {
            Datum::Bytes(vec![9; 32])
        };
        assert!(
            !same_binding(&original, &journal_roundtrip(substituted)).unwrap(),
            "{name}"
        );
    }
}

#[test]
fn ordered_collections_and_node_tags_are_not_normalized_away() {
    let first = Datum::String("first".into());
    let second = Datum::String("second".into());
    let list = Datum::List(vec![first.clone(), second.clone()]);
    let vector = Datum::Vector(vec![first.clone(), second.clone()]);
    assert!(!same_binding(&list, &Datum::List(vec![second.clone(), first.clone()])).unwrap());
    assert!(!same_binding(&vector, &Datum::Vector(vec![second, first])).unwrap());
    assert!(!same_binding(&list, &vector).unwrap());
    assert!(!same_binding(&node("original", vec![]), &node("substituted", vec![])).unwrap());
}

fn require_invalid_in_either_position(malformed: &Datum) {
    let valid = preparation(&invocation("valid-comparison"));
    for (left, right) in [
        (malformed, malformed),
        (malformed, &valid),
        (&valid, malformed),
    ] {
        assert_eq!(
            same_binding(left, right).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
    assert!(JournalObject::from_datum(malformed.clone()).is_err());
}

#[test]
fn duplicate_fields_even_identical_are_errors_before_equality() {
    let original = preparation(&invocation("original-dispatch"));
    for conflicting in [false, true] {
        let mut malformed = original.clone();
        let Datum::Node { fields, .. } = &mut malformed else {
            unreachable!()
        };
        let value = if conflicting {
            Datum::String("forged-gate".into())
        } else {
            field(fields, "gate").unwrap().clone()
        };
        fields.push((Symbol::new("gate"), value));
        require_invalid_in_either_position(&malformed);
    }
}

#[test]
fn nested_duplicate_map_keys_and_set_members_refuse_semantic_aliases() {
    let key = node("key", vec![("z", Datum::Nil), ("a", Datum::Bool(true))]);
    let alias = node("key", vec![("a", Datum::Bool(true)), ("z", Datum::Nil)]);
    assert_ne!(key, alias);
    assert!(same_binding(&key, &alias).unwrap());
    let malformed_map = Datum::Map(vec![
        (key.clone(), Datum::Nil),
        (alias.clone(), Datum::Bool(true)),
    ]);
    let malformed_set = Datum::Set(vec![key, alias]);
    for malformed in [&malformed_map, &malformed_set] {
        require_invalid_in_either_position(malformed);
        require_invalid_in_either_position(&node("nested", vec![("value", malformed.clone())]));
    }
    // Two different canonicalization failures must not compare as None == None.
    assert_eq!(
        same_binding(&malformed_map, &malformed_set)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
}
