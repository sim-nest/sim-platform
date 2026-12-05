// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Protected projection-boundary corpus selection.

use super::*;

pub(super) fn selected() -> Datum {
    let mut value = version_seven::selected();
    let Datum::Node { tag, fields } = &mut value else {
        panic!("startup node")
    };
    *tag = Symbol::qualified("local-check", "native-administrative-startup-v8");
    fields.push((
        Symbol::new("projection-boundary"),
        Datum::String("/etc/sim/projection/boundary.sxb".into()),
    ));
    value
}

fn decode(value: Datum) -> io::Result<StartupSelection> {
    StartupSelection::decode(&encode_frame(&Expr::from(value)).unwrap().0)
}

#[test]
fn v8_selects_both_continuation_job_and_boundary_manifest() {
    let mut value = selected();
    for _ in 0..2 {
        let decoded = decode(value.clone()).unwrap();
        assert_eq!(
            decoded.projection_job.as_deref(),
            Some(Path::new("/etc/sim/jobs/world.sxb"))
        );
        assert_eq!(
            decoded.projection_boundary.as_deref(),
            Some(Path::new("/etc/sim/projection/boundary.sxb"))
        );
        assert!(decoded.projection_controller.is_none());
        let Datum::Node { fields, .. } = &mut value else {
            panic!("startup node")
        };
        fields.reverse();
    }
}

#[test]
fn v8_refuses_missing_substituted_or_unsafe_manifest_selection() {
    for defect in [
        "v7",
        "future",
        "missing",
        "duplicate",
        "wrong-type",
        "relative",
        "traversal",
        "build-job-alias",
        "world-job-alias",
        "installation-alias",
        "journal-child",
    ] {
        let mut value = selected();
        let Datum::Node { tag, fields } = &mut value else {
            panic!("startup node")
        };
        match defect {
            "v7" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v7"),
            "future" => {
                *tag = Symbol::qualified("local-check", "native-administrative-startup-v9");
            }
            "missing" => fields.retain(|(name, _)| name != &Symbol::new("projection-boundary")),
            "duplicate" => fields[0] = fields.last().unwrap().clone(),
            "wrong-type" => *field_mut(fields, "projection-boundary") = Datum::Nil,
            "relative" => {
                *field_mut(fields, "projection-boundary") = Datum::String("boundary.sxb".into());
            }
            "traversal" => {
                *field_mut(fields, "projection-boundary") =
                    Datum::String("/etc/../boundary.sxb".into());
            }
            "build-job-alias" => {
                *field_mut(fields, "projection-boundary") =
                    Datum::String("/etc/sim/jobs/selected.sxb".into());
            }
            "world-job-alias" => {
                *field_mut(fields, "projection-boundary") =
                    Datum::String("/etc/sim/jobs/world.sxb".into());
            }
            "installation-alias" => {
                *field_mut(fields, "projection-boundary") =
                    Datum::String("/etc/sim/native.sxb".into());
            }
            "journal-child" => {
                *field_mut(fields, "projection-boundary") =
                    Datum::String("/var/lib/sim/native/journal/boundary.sxb".into());
            }
            _ => unreachable!(),
        }
        assert!(decode(value).is_err(), "{defect}");
    }
}
