// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::service_start::target::lower_hex;
use sim_codec_binary::encode_frame;
use sim_kernel::Expr;
use std::path::Path;

fn pinned_plan(sim_sha256: [u8; 32], lines: [&str; 4]) -> Selection {
    let runtime = sim_platform_linux::PinnedRuntimePlan::from_sealed_lines(&lines).unwrap();
    let mut value = super::super::selection::tests::fixture_plan();
    let Datum::Node { fields, .. } = &mut value else {
        unreachable!()
    };
    let Datum::Vector(inputs) = &mut fields
        .iter_mut()
        .find(|(name, _)| name == &Symbol::new("inputs"))
        .unwrap()
        .1
    else {
        unreachable!()
    };
    let role = |row: &Datum| match row {
        Datum::Node { fields, .. } => fields
            .iter()
            .find(|(name, _)| name == &Symbol::new("role"))
            .and_then(|(_, value)| match value {
                Datum::String(role) => Some(role.clone()),
                _ => None,
            })
            .unwrap_or_default(),
        _ => String::new(),
    };
    inputs.retain(|row| !role(row).starts_with("runtime-"));
    let row = |role: &str, path: &Path, digest: &[u8]| Datum::Node {
        tag: Symbol::qualified("local-check", "system-service-start-input-v1"),
        fields: vec![
            (Symbol::new("role"), Datum::String(role.into())),
            (
                Symbol::new("path"),
                Datum::String(path.display().to_string()),
            ),
            (Symbol::new("sha256"), Datum::String(lower_hex(digest))),
        ],
    };
    let digest = |line: &str| {
        (0..32)
            .map(|index| u8::from_str_radix(&line[index * 2..index * 2 + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    let mut rows = vec![row(
        "runtime-interpreter",
        &runtime.interpreter(),
        &digest(
            lines
                .iter()
                .find(|line| line.ends_with("ld-linux-x86-64.so.2"))
                .unwrap(),
        ),
    )];
    for (index, path) in runtime.libraries().iter().enumerate() {
        let name = path.file_name().unwrap().to_str().unwrap();
        rows.push(row(
            &format!("runtime-library-{index:04}"),
            path,
            &digest(lines.iter().find(|line| line.ends_with(name)).unwrap()),
        ));
    }
    inputs.extend(rows);
    inputs.sort_by_key(|row| role(row));
    for entry in inputs.iter_mut() {
        if role(entry) == "sim" {
            let Datum::Node { fields, .. } = entry else {
                unreachable!()
            };
            fields
                .iter_mut()
                .find(|(name, _)| name == &Symbol::new("sha256"))
                .unwrap()
                .1 = Datum::String(lower_hex(&sim_sha256));
        }
    }
    let bytes = encode_frame(&Expr::from(value)).unwrap().0;
    Selection::decode(&bytes).unwrap()
}

fn prepared_images(entry: [u8; 32], runtime: Datum) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", "native-prepared-images-v2"),
        fields: vec![
            (Symbol::new("entry"), Datum::Bytes(entry.to_vec())),
            (Symbol::new("entry-runtime"), runtime),
        ],
    }
}

/// The sandbox's recorded entry runtime must be the plan's pinned runtime, or
/// the provider-bound join is fatal: a plain image, another `RID` or member
/// set, another `sim` image, an absent value and a plan without the pinned
/// closure are all refused.
#[test]
fn the_target_entry_runtime_must_be_the_plans_pinned_runtime() {
    use crate::native_acceptance_verifier::entry_runtime::tests as runtime_fixture;
    let lines = runtime_fixture::LINES;
    let entry = runtime_fixture::ENTRY;
    let plan = pinned_plan(entry, lines);
    join_images_to_plan(&prepared_images(entry, runtime_fixture::pinned()), &plan).unwrap();
    // A plain image cannot stand for a plan that claims the pinned closure.
    assert!(join_images_to_plan(&prepared_images(entry, runtime_fixture::plain()), &plan).is_err());
    // The retired v1 record and an absent entry-runtime.
    let v1 = Datum::Node {
        tag: Symbol::qualified("local-check", "native-prepared-images-v1"),
        fields: vec![(Symbol::new("entry"), Datum::Bytes(entry.to_vec()))],
    };
    assert!(join_images_to_plan(&v1, &plan).is_err());
    let absent = Datum::Node {
        tag: Symbol::qualified("local-check", "native-prepared-images-v2"),
        fields: vec![(Symbol::new("entry"), Datum::Bytes(entry.to_vec()))],
    };
    assert!(join_images_to_plan(&absent, &plan).is_err());
    // Another sim image than the one the plan binds.
    assert!(
        join_images_to_plan(
            &prepared_images(entry, runtime_fixture::pinned()),
            &pinned_plan([9; 32], lines)
        )
        .is_err()
    );
    // Another member set: a plan whose libm differs.
    let mut other = lines;
    other[3] = "0c488db6f4fe8cecb72456bc018de000b7a9b539c2994864b0416b5e8371b3d8  libm.so.6";
    assert!(
        join_images_to_plan(
            &prepared_images(entry, runtime_fixture::pinned()),
            &pinned_plan(entry, other)
        )
        .is_err()
    );
    // A plan that does not carry the four-member pinned closure at all.
    let bare = super::super::selection::tests::fixture_plan();
    let fake_runtime_plan = Selection::decode(&encode_frame(&Expr::from(bare)).unwrap().0).unwrap();
    assert!(
        join_images_to_plan(
            &prepared_images(entry, runtime_fixture::pinned()),
            &fake_runtime_plan
        )
        .is_err()
    );
}
