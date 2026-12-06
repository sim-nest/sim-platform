// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Typed native-acceptance diagnostic contract shared by writers and readers.

use sim_codec_binary::DecodeLimits;
use sim_kernel::{ContentId, Datum, Error, NumberLiteral, Result, Symbol};
use sim_lib_journal::{JournalEntry, JournalHead, JournalObject, VerifiedSnapshot};

mod checkout;

mod lifecycle;

mod manifest;

mod startup;

mod stop_record;

include!("native_acceptance_diagnostic/part_01.rs");

include!("native_acceptance_diagnostic/part_02.rs");

#[cfg(any(test, feature = "test-support"))]
mod decode_limit_tests {
    #[test]
    fn a_diagnostic_frame_admits_a_maximal_measured_tree_manifest() {
        use sim_kernel::{Datum, Expr, Symbol};
        // A measured tree admits 1024 entries of [name, size, digest, mode].
        let entries = (0..1024)
            .map(|index| {
                Datum::Vector(vec![
                    Datum::String(format!("bin/entry-{index}")),
                    Datum::String("4096".into()),
                    Datum::Bytes(vec![7; 32]),
                    Datum::String("755".into()),
                ])
            })
            .collect();
        let manifest = Datum::Node {
            tag: Symbol::qualified("platform", "measured-immutable-tree-v1"),
            fields: vec![(Symbol::new("entries"), Datum::Vector(entries))],
        };
        let frame = sim_codec_binary::encode_frame(&Expr::from(manifest))
            .unwrap()
            .0;
        assert!(frame.len() <= super::FRAME_BYTES);
        sim_codec_binary::decode_canonical_located_tree_frame_with_limits(
            sim_kernel::CodecId(0),
            &frame,
            sim_codec_binary::BinaryFrameLane::Bare,
            super::decode_limits(),
        )
        .unwrap();
    }
}
