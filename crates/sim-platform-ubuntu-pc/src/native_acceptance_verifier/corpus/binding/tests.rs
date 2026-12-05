// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::boot_data::node;
use crate::native_acceptance_verifier::entry_runtime::tests::pinned;

fn s(text: &str) -> Datum {
    Datum::String(text.into())
}

fn measurement(sha: u8, inode: &str) -> Datum {
    node(
        "installed-file-measurement-v1",
        vec![
            ("device", s("64769")),
            ("inode", s(inode)),
            ("sha256", Datum::Bytes(vec![sha; 32])),
        ],
    )
}

/// The measured images of one specimen, with the run-particular identities
/// (`inode`, the runtime's object ids) and the payload as parameters.
fn images(
    administrative: Datum,
    query: Datum,
    entry: u8,
    bwrap: u8,
    runtime: Datum,
    program: u8,
) -> Datum {
    node(
        "verified-native-images-v1",
        vec![
            ("administrative", administrative),
            ("query", query),
            (
                "entry",
                node(
                    "native-prepared-images-v2",
                    vec![
                        ("entry", Datum::Bytes(vec![entry; 32])),
                        ("entry-runtime", runtime),
                        (
                            "program",
                            node(
                                "protected-program-content-v1",
                                vec![("sha256", Datum::Bytes(vec![program; 32]))],
                            ),
                        ),
                        ("bwrap", Datum::Bytes(vec![bwrap; 32])),
                        (
                            "dependencies",
                            Datum::Vector(vec![Datum::Vector(vec![s(&format!(
                                "/toolchain-{program}"
                            ))])]),
                        ),
                    ],
                ),
            ),
        ],
    )
}

fn set(value: &Datum, path: &[&str], replacement: Datum) -> Datum {
    let Datum::Node { tag, fields } = value else {
        panic!("node")
    };
    let mut fields = fields.clone();
    let slot = fields
        .iter_mut()
        .find(|(name, _)| &*name.name == path[0])
        .unwrap();
    slot.1 = if path.len() == 1 {
        replacement
    } else {
        set(&slot.1, &path[1..], replacement)
    };
    Datum::Node {
        tag: tag.clone(),
        fields,
    }
}

fn id(value: &Datum) -> ContentId {
    installed_image_projection(value)
        .unwrap()
        .content_id()
        .unwrap()
}

/// Roles are separate runs with separate installations: what is particular to
/// one run or role does not change the installed image content, and every fact
/// of the images themselves does.
#[test]
fn installed_images_ignore_the_run_and_the_payload_and_nothing_else() {
    let base = with_runtime(pinned());
    let baseline = id(&base);
    // Another run, another role: other inodes, other mount and namespace ids,
    // other source objects of the runtime, another payload and its trees.
    let mut runtime = pinned();
    for (path, value) in [
        (
            vec!["source-directory"],
            Datum::Vector(vec![s("64769"), s("777")]),
        ),
        (vec!["guest", "mount-id"], s("2147488999")),
        (vec!["guest", "namespace-id"], s("999")),
        (
            vec!["guest", "directory"],
            Datum::Vector(vec![s("64769"), s("778")]),
        ),
    ] {
        runtime = set(&runtime, &path, value);
    }
    let other_run = images(
        measurement(1, "999999"),
        measurement(2, "888888"),
        7,
        8,
        runtime,
        42,
    );
    assert_eq!(id(&other_run), baseline);
    // Every content fact refuses: each digest, the runtime record, its members
    // and its mount shape, and the plain-versus-pinned claim.
    let refuses = |label: &str, other: Datum| {
        assert_ne!(id(&other), baseline, "{label}");
    };
    for (label, admin, query, entry, bwrap) in [
        ("administrative digest", 3, 2, 7, 8),
        ("query digest", 1, 3, 7, 8),
        ("entry", 1, 2, 6, 8),
        ("bwrap", 1, 2, 7, 6),
    ] {
        refuses(
            label,
            images(
                measurement(admin, "31503"),
                measurement(query, "1862"),
                entry,
                bwrap,
                pinned(),
                9,
            ),
        );
    }
    for (label, path, value) in [
        ("rid", vec!["rid"], s("0000000000000000")),
        (
            "directory",
            vec!["directory"],
            s("/opt/sim-nv12/runtime-0000000000000000"),
        ),
        (
            "runtime record",
            vec!["runtime", "rid"],
            s("0000000000000000"),
        ),
        ("member digest", vec!["members"], Datum::Vector(vec![])),
        ("mount attributes", vec!["guest", "attributes"], s("0")),
        ("mount propagation", vec!["guest", "propagation"], s("0")),
        ("mount point", vec!["guest", "point"], s("/elsewhere")),
    ] {
        refuses(
            label,
            images(
                measurement(1, "31503"),
                measurement(2, "1862"),
                7,
                8,
                set(&pinned(), &path, value),
                9,
            ),
        );
    }
    let plain = Datum::Symbol(Symbol::qualified("local-check", "entry-runtime-plain-v1"));
    refuses(
        "plain claim",
        images(
            measurement(1, "31503"),
            measurement(2, "1862"),
            7,
            8,
            plain,
            9,
        ),
    );
    // A record that is not the images schema is refused, not projected.
    assert!(installed_image_projection(&s("images")).is_err());
}

/// A value of the same kind as `value` that is not equal to it.
fn other(value: &Datum) -> Datum {
    match value {
        Datum::Bytes(bytes) => {
            let mut bytes = bytes.clone();
            match bytes.first_mut() {
                Some(first) => *first ^= 1,
                None => bytes.push(1),
            }
            Datum::Bytes(bytes)
        }
        Datum::String(text) => Datum::String(format!("{text}x")),
        Datum::Vector(items) => {
            let mut items = items.clone();
            items.push(s("extra"));
            Datum::Vector(items)
        }
        Datum::Node { tag, fields } => {
            let mut fields = fields.clone();
            fields.push((Symbol::new("extra"), s("extra")));
            Datum::Node {
                tag: tag.clone(),
                fields,
            }
        }
        _ => s("other"),
    }
}

fn get<'a>(value: &'a Datum, name: &str) -> &'a Datum {
    field(value, name).unwrap()
}

fn with_runtime(runtime: Datum) -> Datum {
    images(
        measurement(1, "31503"),
        measurement(2, "1862"),
        7,
        8,
        runtime,
        9,
    )
}

fn check_measured_image_fields(base: &Datum, mut check: impl FnMut(&str, Datum, bool)) {
    // The measured images' own fields.
    for (label, path) in [
        ("administrative device", vec!["administrative", "device"]),
        ("administrative inode", vec!["administrative", "inode"]),
        ("query device", vec!["query", "device"]),
        ("query inode", vec!["query", "inode"]),
        ("program", vec!["entry", "program"]),
        ("dependencies", vec!["entry", "dependencies"]),
    ] {
        let mut node = base;
        for step in &path {
            node = get(node, step);
        }
        check(label, set(base, &path, other(node)), false);
    }
    for (label, path) in [
        ("administrative sha256", vec!["administrative", "sha256"]),
        ("query sha256", vec!["query", "sha256"]),
        ("entry", vec!["entry", "entry"]),
        ("bwrap", vec!["entry", "bwrap"]),
    ] {
        let mut node = base;
        for step in &path {
            node = get(node, step);
        }
        check(label, set(base, &path, other(node)), true);
    }
}

/// Each kept field is changed on its own and the identity must move (so a
/// projection that drops any of them fails here); each left-out field is
/// changed on its own and the identity must not.
#[test]
fn every_kept_field_moves_the_identity_and_every_dropped_field_does_not() {
    let base = with_runtime(pinned());
    let baseline = id(&base);
    let mut moved = 0;
    let mut check = |label: &str, changed: Datum, kept: bool| {
        if kept {
            assert_ne!(id(&changed), baseline, "kept field {label} must move it");
            moved += 1;
        } else {
            assert_eq!(id(&changed), baseline, "dropped field {label} must not");
        }
    };
    check_measured_image_fields(&base, &mut check);
    // The pinned runtime: every field of the record, the fields around it, and
    // every member's name and digest, one at a time.
    let runtime = pinned();
    let Datum::Node { fields, .. } = &runtime else {
        panic!("node")
    };
    for (name, value) in fields {
        if &*name.name == "guest" {
            continue; // its fields are swept one at a time below
        }
        let kept = !matches!(&*name.name, "source-directory" | "source-members" | "guest");
        check(
            &format!("runtime {}", name.name),
            with_runtime(set(&runtime, &[&*name.name], other(value))),
            kept,
        );
    }
    let Datum::Node { fields, .. } = get(&runtime, "runtime") else {
        panic!("the canonical runtime record is a node")
    };
    for (name, value) in fields {
        check(
            &format!("canonical runtime {}", name.name),
            with_runtime(set(&runtime, &["runtime", &*name.name], other(value))),
            true,
        );
    }
    let Datum::Vector(members) = get(&runtime, "members") else {
        panic!("members")
    };
    for index in 0..members.len() {
        let Datum::Vector(parts) = &members[index] else {
            panic!("member")
        };
        for part in 0..parts.len() {
            let mut changed = members.clone();
            let mut row = parts.clone();
            row[part] = other(&row[part]);
            changed[index] = Datum::Vector(row);
            check(
                &format!("member {index} part {part}"),
                with_runtime(set(&runtime, &["members"], Datum::Vector(changed))),
                true,
            );
        }
    }
    let mut fewer = members.clone();
    fewer.pop();
    check(
        "a missing member",
        with_runtime(set(&runtime, &["members"], Datum::Vector(fewer))),
        true,
    );
    // The guest mount: the shape is kept, the objects and ids are not.
    let guest = get(&runtime, "guest");
    let Datum::Node { fields, .. } = guest else {
        panic!("guest")
    };
    for (name, value) in fields {
        let kept = matches!(
            &*name.name,
            "point" | "attributes" | "propagation" | "peer-group" | "master"
        );
        check(
            &format!("guest {}", name.name),
            with_runtime(set(&runtime, &["guest", &*name.name], other(value))),
            kept,
        );
    }
    // Source objects are run-particular: dropped one at a time.
    check(
        "source-directory",
        with_runtime(set(
            &runtime,
            &["source-directory"],
            other(get(&runtime, "source-directory")),
        )),
        false,
    );
    // Plain versus pinned.
    check("plain claim", with_runtime(plain_runtime()), true);
    // Four image digests, four record fields, the canonical record, the members
    // and the five mount shape fields.
    assert!(moved > 4 + 4 + 5, "the sweep must reach the kept fields");
}

fn plain_runtime() -> Datum {
    Datum::Symbol(Symbol::qualified("local-check", "entry-runtime-plain-v1"))
}

/// The projection is a closed reader: an unexpected field on the guest node
/// or a value that is neither the plain symbol nor a pinned node is refused,
/// never projected around.
#[test]
fn the_projection_refuses_an_open_guest_and_a_foreign_plain_value() {
    assert!(installed_image_projection(&with_runtime(pinned())).is_ok());
    assert!(installed_image_projection(&with_runtime(plain_runtime())).is_ok());
    let guest = get(&pinned(), "guest").clone();
    let Datum::Node { tag, fields } = &guest else {
        panic!("guest")
    };
    let mut extra = fields.clone();
    extra.push((Symbol::new("fstype"), s("ext4")));
    let mut fewer = fields.clone();
    fewer.pop();
    for (label, bad) in [
        (
            "an unexpected guest field",
            Datum::Node {
                tag: tag.clone(),
                fields: extra,
            },
        ),
        (
            "a missing guest field",
            Datum::Node {
                tag: tag.clone(),
                fields: fewer,
            },
        ),
        (
            "another guest tag",
            Datum::Node {
                tag: Symbol::qualified("local-check", "pinned-guest-runtime-mount-v1"),
                fields: fields.clone(),
            },
        ),
        ("a guest that is not a node", s("guest")),
    ] {
        let runtime = set(&pinned(), &["guest"], bad);
        assert!(
            installed_image_projection(&with_runtime(runtime)).is_err(),
            "{label}"
        );
    }
    for (label, bad) in [
        (
            "another symbol",
            Datum::Symbol(Symbol::qualified("local-check", "entry-runtime-pinned-v1")),
        ),
        (
            "the plain symbol in another namespace",
            Datum::Symbol(Symbol::qualified("platform", "entry-runtime-plain-v1")),
        ),
        ("a string", s("entry-runtime-plain-v1")),
        ("bytes", Datum::Bytes(vec![0; 32])),
        ("a vector", Datum::Vector(vec![])),
    ] {
        assert!(
            installed_image_projection(&with_runtime(bad)).is_err(),
            "{label}"
        );
    }
}
