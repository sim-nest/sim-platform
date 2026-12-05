// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;

/// Every identity and mount number is canonical decimal.
#[test]
fn every_identity_and_mount_number_is_canonical_decimal() {
    let bad = [
        "+1",
        "-1",
        "01",
        " 1",
        "1 ",
        "",
        "1.0",
        "0x1",
        "18446744073709551616",
    ];
    for value in bad {
        for (device, inode) in [(value, "99"), ("64769", value)] {
            let replaced = set(&pinned(), &["source-directory"], object(device, inode));
            let replaced = set(&replaced, &["guest", "directory"], object(device, inode));
            assert!(
                require_entry_runtime(&replaced, &entry()).is_err(),
                "directory {device} {inode}"
            );
        }
        let rows = |device: &str, inode: &str| {
            Datum::Vector(
                names()
                    .iter()
                    .map(|name| Datum::Vector(vec![s(name), object(device, inode)]))
                    .collect(),
            )
        };
        for (device, inode) in [(value, "1"), ("64769", value)] {
            let replaced = set(&pinned(), &["source-members"], rows(device, inode));
            let replaced = set(&replaced, &["guest", "members"], rows(device, inode));
            assert!(
                require_entry_runtime(&replaced, &entry()).is_err(),
                "member {device} {inode}"
            );
        }
        for field_name in [
            "mount-id",
            "namespace-id",
            "attributes",
            "propagation",
            "peer-group",
            "master",
        ] {
            let replaced = set(&pinned(), &["guest", field_name], s(value));
            assert!(
                require_entry_runtime(&replaced, &entry()).is_err(),
                "{field_name} {value}"
            );
        }
    }
}

/// The verifier reads evidence the guest wrote through the journal, whose
/// storage codec stores a node's fields in sorted order. The record must pass
/// the verifier after that real round trip, not only when built in memory
/// (rehearsal defect D2-P1).
#[test]
fn the_record_passes_after_the_real_journal_codec_round_trip() {
    use crate::journal_round_trip::{reordered, round_trip};
    let built = pinned();
    let decoded = round_trip(&built);
    assert!(
        reordered(&built, &decoded),
        "the codec did not reorder anything"
    );
    assert_ne!(built, decoded, "plain Datum equality sees the reorder");
    // Every content fact is unchanged: the canonical (content-id) form is equal.
    assert_eq!(
        built.canonical_bytes().unwrap(),
        decoded.canonical_bytes().unwrap()
    );
    assert_eq!(
        require_entry_runtime(&decoded, &entry()).unwrap(),
        require_entry_runtime(&built, &entry()).unwrap()
    );
}

/// The whole `native-prepared-images-v2` record, as the layout writes it and the
/// verifier reads it after the journal: the entry runtime inside it survives.
#[test]
fn the_prepared_images_record_passes_after_the_real_journal_codec_round_trip() {
    use crate::journal_round_trip::round_trip;
    let images = local(
        "native-prepared-images-v2",
        vec![
            ("entry", entry()),
            ("entry-runtime", pinned()),
            ("program", Datum::Nil),
            ("bwrap", Datum::Bytes(vec![3; 32])),
            ("dependencies", Datum::Vector(Vec::new())),
        ],
    );
    let decoded = round_trip(&images);
    assert!(
        crate::journal_round_trip::reordered(&images, &decoded),
        "the codec did not reorder anything"
    );
    assert_eq!(
        prepared_entry_runtime(&decoded).unwrap(),
        prepared_entry_runtime(&images).unwrap()
    );
    // The decoded record is still refused when a fact differs: the comparison
    // ignores field order and nothing else.
    let altered = set(&decoded, &["entry-runtime", "rid"], s("0000000000000000"));
    assert!(prepared_entry_runtime(&altered).is_err());
    let reversed = set(
        &decoded,
        &["entry-runtime", "runtime", "closure", "dependencies"],
        {
            let Datum::Node { fields, .. } = pinned() else {
                unreachable!()
            };
            let (_, runtime) = fields
                .iter()
                .find(|(name, _)| name == &Symbol::new("runtime"))
                .unwrap();
            let Datum::Node { fields, .. } = runtime else {
                unreachable!()
            };
            let (_, closure) = fields
                .iter()
                .find(|(name, _)| name == &Symbol::new("closure"))
                .unwrap();
            let Datum::Node { fields, .. } = closure else {
                unreachable!()
            };
            let (_, Datum::Vector(edges)) = fields
                .iter()
                .find(|(name, _)| name == &Symbol::new("dependencies"))
                .unwrap()
            else {
                unreachable!()
            };
            Datum::Vector(edges.iter().rev().cloned().collect())
        },
    );
    assert!(
        prepared_entry_runtime(&reversed).is_err(),
        "edge order is semantic"
    );
}
