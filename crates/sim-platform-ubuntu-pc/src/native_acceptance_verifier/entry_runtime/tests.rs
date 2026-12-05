// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

pub(crate) const LINES: [&str; 4] = [
    "bda779ea9e9ad234f60315477d7cfd0bdde861cd8ddd9df8cdaf62f18c4cec14  ld-linux-x86-64.so.2",
    "85e64f97e348786a8fb4d9f3d52fec289e2fb86bba20f0731dfe61990525e0f7  libc.so.6",
    "9d339ecb409578d6a5d587e6c537a8f9589b8a13fefba30d167433a4b5758bee  libgcc_s.so.1",
    "1c488db6f4fe8cecb72456bc018de000b7a9b539c2994864b0416b5e8371b3d8  libm.so.6",
];
pub(crate) const ENTRY: [u8; 32] = [7; 32];

pub(crate) fn plan() -> PinnedRuntimePlan {
    PinnedRuntimePlan::from_sealed_lines(&LINES).unwrap()
}

pub(crate) fn s(value: &str) -> Datum {
    Datum::String(value.to_owned())
}

pub(crate) fn local(tag: &str, fields: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", tag),
        fields: fields
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

pub(crate) fn platform(tag: &str, fields: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("platform", tag),
        fields: fields
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

pub(crate) fn digest(line: &str) -> Vec<u8> {
    (0..32)
        .map(|index| u8::from_str_radix(&line[index * 2..index * 2 + 2], 16).unwrap())
        .collect()
}

pub(crate) fn object(device: &str, inode: &str) -> Datum {
    Datum::Vector(vec![s(device), s(inode)])
}

pub(crate) fn names() -> [&'static str; 4] {
    [
        "ld-linux-x86-64.so.2",
        "libc.so.6",
        "libgcc_s.so.1",
        "libm.so.6",
    ]
}

pub(crate) fn path_bytes(path: &std::path::Path) -> Datum {
    Datum::Bytes(path.as_os_str().as_encoded_bytes().to_vec())
}

/// The canonical closure of the sealed pinned image, from the one shared
/// function the writer and the verifier use.
pub(crate) fn closure() -> Datum {
    plan().canonical_closure_datum()
}

/// The value the layout writes for a pinned image, built field by field.
pub(crate) fn pinned() -> Datum {
    let plan = plan();
    let members = LINES
        .iter()
        .map(|line| {
            let (hex, name) = line.split_once("  ").unwrap();
            Datum::Vector(vec![s(name), Datum::Bytes(digest(hex))])
        })
        .collect();
    let source_members = names()
        .iter()
        .enumerate()
        .map(|(index, name)| {
            Datum::Vector(vec![s(name), object("64769", &(100 + index).to_string())])
        })
        .collect::<Vec<_>>();
    local(
        "entry-runtime-pinned-v1",
        vec![
            ("runtime", plan.canonical_runtime_datum(ENTRY)),
            ("rid", s(plan.rid())),
            ("directory", s(&plan.directory().display().to_string())),
            ("members", Datum::Vector(members)),
            ("source-directory", object("64769", "99")),
            ("source-members", Datum::Vector(source_members.clone())),
            (
                "guest",
                platform(
                    "pinned-guest-runtime-mount-v1",
                    vec![
                        ("point", s(&plan.directory().display().to_string())),
                        ("mount-id", s("1234")),
                        ("namespace-id", s("4026531841")),
                        ("attributes", s("7")),
                        ("propagation", s(&(1u64 << 18).to_string())),
                        ("peer-group", s("0")),
                        ("master", s("0")),
                        ("directory", object("64769", "99")),
                        ("members", Datum::Vector(source_members)),
                    ],
                ),
            ),
        ],
    )
}

pub(crate) fn set(value: &Datum, path: &[&str], replacement: Datum) -> Datum {
    let Datum::Node { tag, fields } = value else {
        panic!("not a node")
    };
    let mut fields = fields.clone();
    let slot = fields
        .iter_mut()
        .find(|(name, _)| name == &Symbol::new(path[0]))
        .unwrap();
    if path.len() == 1 {
        slot.1 = replacement;
    } else {
        slot.1 = set(&slot.1, &path[1..], replacement);
    }
    Datum::Node {
        tag: tag.clone(),
        fields,
    }
}

pub(crate) fn without(value: &Datum, name: &str) -> Datum {
    let Datum::Node { tag, fields } = value else {
        panic!("not a node")
    };
    Datum::Node {
        tag: tag.clone(),
        fields: fields
            .iter()
            .filter(|(key, _)| key != &Symbol::new(name))
            .cloned()
            .collect(),
    }
}

pub(crate) fn entry() -> Datum {
    Datum::Bytes(ENTRY.to_vec())
}

pub(crate) fn plain() -> Datum {
    Datum::Symbol(Symbol::qualified("local-check", "entry-runtime-plain-v1"))
}

#[test]
fn a_pinned_value_is_rederived_and_a_plain_value_is_explicit() {
    let prepared = require_entry_runtime(&pinned(), &entry()).unwrap();
    assert_eq!(
        prepared,
        PreparedEntryRuntime::Pinned {
            rid: "9c967476576e63f1".into(),
            sealed_lines: plan().sealed_lines(),
            image_sha256: ENTRY,
            directory_object: (64769, 99),
        }
    );
    assert_eq!(
        require_entry_runtime(&plain(), &entry()).unwrap(),
        PreparedEntryRuntime::Plain
    );
}

#[test]
fn the_field_is_never_optional_and_only_two_values_exist() {
    for (label, value) in [
        ("nil", Datum::Nil),
        ("bool", Datum::Bool(true)),
        ("string", s("pinned")),
        (
            "another symbol",
            Datum::Symbol(Symbol::qualified("local-check", "entry-runtime-pinned-v1")),
        ),
        ("empty node", local("entry-runtime-pinned-v1", vec![])),
        (
            "wrong tag",
            set(&pinned(), &["rid"], s("x")).clone_with_tag("entry-runtime-pinned-v2"),
        ),
    ] {
        assert!(require_entry_runtime(&value, &entry()).is_err(), "{label}");
    }
    for name in [
        "runtime",
        "rid",
        "directory",
        "members",
        "source-directory",
        "source-members",
        "guest",
    ] {
        assert!(
            require_entry_runtime(&without(&pinned(), name), &entry()).is_err(),
            "without {name}"
        );
    }
    let extra = {
        let Datum::Node { tag, mut fields } = pinned() else {
            unreachable!()
        };
        fields.push((Symbol::new("extra"), Datum::Nil));
        Datum::Node { tag, fields }
    };
    assert!(require_entry_runtime(&extra, &entry()).is_err());
}

trait WithTag {
    fn clone_with_tag(&self, tag: &str) -> Datum;
}

impl WithTag for Datum {
    fn clone_with_tag(&self, tag: &str) -> Datum {
        let Datum::Node { fields, .. } = self else {
            panic!("not a node")
        };
        Datum::Node {
            tag: Symbol::qualified("local-check", tag),
            fields: fields.clone(),
        }
    }
}

#[test]
fn rid_directory_and_members_must_be_the_content_address_of_each_other() {
    let wrong_rid = set(&pinned(), &["rid"], s("0000000000000000"));
    let wrong_directory = set(
        &pinned(),
        &["directory"],
        s("/opt/sim-nv12/runtime-0000000000000000"),
    );
    let relocated = set(&pinned(), &["directory"], s("/usr/lib"));
    let mut members = Vec::new();
    for line in LINES {
        let (hex, name) = line.split_once("  ").unwrap();
        let mut bytes = digest(hex);
        if name == "libm.so.6" {
            bytes[0] ^= 1;
        }
        members.push(Datum::Vector(vec![s(name), Datum::Bytes(bytes)]));
    }
    let wrong_digest = set(&pinned(), &["members"], Datum::Vector(members));
    let missing = set(
        &pinned(),
        &["members"],
        Datum::Vector(match &pinned() {
            Datum::Node { fields, .. } => match &fields
                .iter()
                .find(|(k, _)| k == &Symbol::new("members"))
                .unwrap()
                .1
            {
                Datum::Vector(rows) => rows[..3].to_vec(),
                _ => unreachable!(),
            },
            _ => unreachable!(),
        }),
    );
    let extra_member = set(
        &pinned(),
        &["members"],
        Datum::Vector(vec![Datum::Vector(vec![
            s("libextra.so"),
            Datum::Bytes(vec![1; 32]),
        ])]),
    );
    for (label, value) in [
        ("wrong rid", wrong_rid),
        ("wrong directory", wrong_directory),
        ("relocated directory", relocated),
        ("wrong member digest", wrong_digest),
        ("missing member", missing),
        ("extra member", extra_member),
    ] {
        assert!(require_entry_runtime(&value, &entry()).is_err(), "{label}");
    }
}

#[test]
fn the_canonical_runtime_must_be_this_runtime_and_this_image() {
    for (label, path, value) in [
        ("rid", vec!["runtime", "rid"], s("0000000000000000")),
        (
            "directory",
            vec!["runtime", "directory"],
            s("/opt/sim-nv12/runtime-0000000000000000"),
        ),
        ("lines", vec!["runtime", "sealed-lines"], s("")),
        (
            "image",
            vec!["runtime", "image-sha256"],
            Datum::Bytes(vec![8; 32]),
        ),
    ] {
        assert!(
            require_entry_runtime(&set(&pinned(), &path, value), &entry()).is_err(),
            "{label}"
        );
    }
    // The entry image digest of the record must be the runtime's image.
    assert!(require_entry_runtime(&pinned(), &Datum::Bytes(vec![9; 32])).is_err());
    assert!(require_entry_runtime(&pinned(), &Datum::Nil).is_err());
}

#[test]
fn the_observed_guest_mount_must_be_exactly_the_closed_shape() {
    // read-only(1) | nosuid(2) | nodev(4) = 7 is the only accepted attribute set
    // that does not carry noexec(8).
    for (label, attributes) in [
        ("writable", "6"),
        ("suid", "5"),
        ("dev", "3"),
        ("noexec", "15"),
        ("nothing", "0"),
        ("malformed", "ro"),
        ("idmapped", "1048583"),
        ("nosymfollow", "2097159"),
    ] {
        assert!(
            require_entry_runtime(
                &set(&pinned(), &["guest", "attributes"], s(attributes)),
                &entry()
            )
            .is_err(),
            "{label}"
        );
    }
    for (label, name, value) in [
        ("shared", "propagation", s("1048576")),
        ("slave", "propagation", s("524288")),
        ("peer", "peer-group", s("5")),
        ("master", "master", s("3")),
        ("zero id", "mount-id", s("0")),
        ("other point", "point", s("/opt/sim-nv12")),
        (
            "member point",
            "point",
            s("/opt/sim-nv12/runtime-9c967476576e63f1/libc.so.6"),
        ),
        ("other directory", "directory", object("64769", "98")),
        (
            "other members",
            "members",
            Datum::Vector(vec![Datum::Vector(vec![s("libc.so.6"), object("1", "1")])]),
        ),
    ] {
        assert!(
            require_entry_runtime(&set(&pinned(), &["guest", name], value), &entry()).is_err(),
            "{label}"
        );
    }
    assert!(
        require_entry_runtime(
            &without(&set(&pinned(), &["guest"], Datum::Nil), "x"),
            &entry()
        )
        .is_err()
    );
}

#[test]
fn a_plan_claiming_the_pinned_runtime_joins_only_the_same_pinned_runtime() {
    let plan = plan();
    let pinned = require_entry_runtime(&pinned(), &entry()).unwrap();
    join_plan_runtime(&pinned, &plan, &ENTRY).unwrap();
    // A plain image cannot stand for a pinned plan.
    assert!(join_plan_runtime(&PreparedEntryRuntime::Plain, &plan, &ENTRY).is_err());
    // Another image, another RID, another member set.
    assert!(join_plan_runtime(&pinned, &plan, &[9; 32]).is_err());
    let mut changed = LINES;
    changed[3] = "0c488db6f4fe8cecb72456bc018de000b7a9b539c2994864b0416b5e8371b3d8  libm.so.6";
    let other = PinnedRuntimePlan::from_sealed_lines(&changed).unwrap();
    assert!(join_plan_runtime(&pinned, &other, &ENTRY).is_err());
}

#[test]
fn prepared_images_are_found_only_in_the_exact_binding_shape() {
    let images = local(
        "native-prepared-images-v2",
        vec![("entry", entry()), ("entry-runtime", plain())],
    );
    let binding = local(
        "verified-operation-local-binding-v1",
        vec![(
            "measured-images",
            local("verified-native-images-v1", vec![("entry", images.clone())]),
        )],
    );
    assert_eq!(prepared_images_of(&binding).unwrap(), &images);
    assert_eq!(
        prepared_entry_runtime(&images).unwrap(),
        PreparedEntryRuntime::Plain
    );
    // The retired v1 record has no runtime member: it is not accepted.
    let v1 = local("native-prepared-images-v1", vec![("entry", entry())]);
    assert!(prepared_entry_runtime(&v1).is_err());
    assert!(prepared_entry_runtime(&without(&images, "entry-runtime")).is_err());
    assert!(prepared_images_of(&images).is_err());
}

#[test]
fn a_plain_record_still_needs_a_valid_entry_digest_and_a_batch_refuses_it() {
    // The digest is validated before the value is branched on.
    for digest in [
        Datum::Nil,
        Datum::Bytes(vec![1; 31]),
        Datum::Bytes(vec![1; 33]),
    ] {
        assert!(require_entry_runtime(&plain(), &digest).is_err());
    }
    let expected = ExpectedBatchRuntime::parse(&"07".repeat(32), "9c967476576e63f1").unwrap();
    let recorded = |rid: &str, image: [u8; 32]| RecordedEntryRuntime {
        rid: rid.into(),
        image_sha256: image,
        directory_device: 1,
        directory_inode: 2,
    };
    expected
        .require(&recorded("9c967476576e63f1", ENTRY))
        .unwrap();
    assert!(
        expected
            .require(&recorded("0000000000000000", ENTRY))
            .is_err()
    );
    assert!(
        expected
            .require(&recorded("9c967476576e63f1", [8; 32]))
            .is_err()
    );
    for (sim, rid) in [
        ("07", "9c967476576e63f1"),
        (&"07".repeat(32)[..], "9C967476576E63F1"),
        (&"0G".repeat(32)[..], "9c967476576e63f1"),
        (&"07".repeat(32)[..], "9c96"),
    ] {
        assert!(
            ExpectedBatchRuntime::parse(sim, rid).is_err(),
            "{sim} {rid}"
        );
    }
}

/// The composer's binding reads the recorded `RID` and entry image, and the
/// record exposes the mounted identity of `D` (device then inode, decimal) as
/// evidence only; a plain value has none.
#[test]
fn the_recorded_runtime_carries_the_mounted_directory_identity_and_plain_has_none() {
    let recorded =
        recorded_from_prepared(require_entry_runtime(&pinned(), &entry()).unwrap()).unwrap();
    assert_eq!(
        recorded,
        RecordedEntryRuntime {
            rid: "9c967476576e63f1".into(),
            image_sha256: ENTRY,
            directory_device: 64769,
            directory_inode: 99,
        }
    );
    let error =
        recorded_from_prepared(require_entry_runtime(&plain(), &entry()).unwrap()).unwrap_err();
    assert!(error.to_string().contains("plain entry image"), "{error}");
    // A batch bound to this record accepts it and only it.
    let expected = ExpectedBatchRuntime::parse(&"07".repeat(32), "9c967476576e63f1").unwrap();
    expected.require(&recorded).unwrap();
    assert!(
        ExpectedBatchRuntime::parse(&"08".repeat(32), "9c967476576e63f1")
            .unwrap()
            .require(&recorded)
            .is_err()
    );
    // The directory identity must be decimal digits: a non-numeric object is refused.
    for bad in ["x", "-1", "", "+99", "0099", "18446744073709551616"] {
        // Both records agree, so only the numeric parse can refuse.
        let value = set(&pinned(), &["source-directory"], object(bad, "99"));
        let value = set(&value, &["guest", "directory"], object(bad, "99"));
        assert!(require_entry_runtime(&value, &entry()).is_err(), "{bad}");
    }
}

pub(crate) fn with_closure(closure: Datum) -> Datum {
    set(&pinned(), &["runtime", "closure"], closure)
}

pub(crate) fn mutated_edges(mutate: &dyn Fn(&mut Vec<Datum>)) -> Datum {
    let Datum::Node { fields, .. } = closure() else {
        unreachable!()
    };
    let Some((_, Datum::Vector(mut edges))) = fields
        .into_iter()
        .find(|(name, _)| name == &Symbol::new("dependencies"))
    else {
        unreachable!()
    };
    mutate(&mut edges);
    set(&closure(), &["dependencies"], Datum::Vector(edges))
}

pub(crate) fn renamed_edges(elsewhere: &Datum) -> Datum {
    let image = Datum::Bytes(b"/sim-entry".to_vec());

    mutated_edges(&|edges| {
        for edge in edges.iter_mut() {
            *edge = set(edge, &["from"], {
                let Datum::Node { fields, .. } = &*edge else {
                    unreachable!()
                };
                let (_, from) = fields
                    .iter()
                    .find(|(name, _)| name == &Symbol::new("from"))
                    .unwrap();
                if from == &image {
                    elsewhere.clone()
                } else {
                    from.clone()
                }
            });
        }
    })
}

/// The recorded closure must be byte-equal to the canonical one: any reorder,
/// extra, missing or altered edge, another image name (even with matching
/// edges) and any other schema refuses, through the production verifier.
#[test]
fn the_recorded_closure_must_be_exactly_the_canonical_one() {
    require_entry_runtime(&with_closure(closure()), &entry()).unwrap();
    let plan = plan();
    let member = |name: &str| path_bytes(&plan.directory().join(name));
    let edge = |from: Datum, needed: &str| {
        platform(
            "elf-runtime-dependency-v1",
            vec![
                ("from", from),
                ("needed", s(needed)),
                ("resolved", member(needed)),
            ],
        )
    };
    let elsewhere = Datum::Bytes(b"/work/sim".to_vec());
    let renamed = renamed_edges(&elsewhere);
    let refused = [
        ("nil", Datum::Nil),
        ("string", s("closure")),
        ("reversed", mutated_edges(&|edges| edges.reverse())),
        ("rotated", mutated_edges(&|edges| edges.rotate_left(1))),
        ("missing edge", mutated_edges(&|edges| drop(edges.pop()))),
        (
            "first missing",
            mutated_edges(&|edges| drop(edges.remove(0))),
        ),
        ("empty", mutated_edges(&|edges| edges.clear())),
        (
            "duplicate",
            mutated_edges(&|edges| edges.push(edges[0].clone())),
        ),
        (
            "extra reachable edge",
            mutated_edges(&|edges| edges.push(edge(member("libm.so.6"), "libgcc_s.so.1"))),
        ),
        (
            "extra foreign edge",
            mutated_edges(&|edges| edges.push(edge(member("libc.so.6"), "libz.so.1"))),
        ),
        (
            "resolved elsewhere",
            mutated_edges(&|edges| {
                edges[0] = set(
                    &edges[0],
                    &["resolved"],
                    Datum::Bytes(b"/usr/lib/x".to_vec()),
                );
            }),
        ),
        (
            "image renamed with matching edges",
            set(&renamed, &["image"], elsewhere.clone()),
        ),
        (
            "image renamed only",
            set(&closure(), &["image"], elsewhere.clone()),
        ),
        (
            "other interpreter",
            set(
                &closure(),
                &["interpreter"],
                Datum::Bytes(b"/lib64/ld.so".to_vec()),
            ),
        ),
        (
            "other directory",
            set(
                &closure(),
                &["library-directory"],
                Datum::Bytes(b"/usr/lib".to_vec()),
            ),
        ),
        ("string image", set(&closure(), &["image"], s("/sim-entry"))),
        ("extra field", {
            let Datum::Node { tag, mut fields } = closure() else {
                unreachable!()
            };
            fields.push((Symbol::new("extra"), Datum::Nil));
            Datum::Node { tag, fields }
        }),
    ];
    for (label, value) in refused {
        assert!(
            require_entry_runtime(&with_closure(value), &entry()).is_err(),
            "{label}"
        );
    }
    // The same runtime record under another image digest refuses too.
    assert!(require_entry_runtime(&pinned(), &Datum::Bytes(vec![8; 32])).is_err());
}

mod canonical;
