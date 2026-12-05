// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Distinct protected projection-controller selection.

use super::*;

fn selected() -> Datum {
    let mut value = version_eight::selected();
    let Datum::Node { tag, fields } = &mut value else {
        panic!("startup node")
    };
    *tag = Symbol::qualified("local-check", "native-administrative-startup-v9");
    fields.push((
        Symbol::new("projection-controller"),
        Datum::String("/etc/sim/controllers/projection.sxb".into()),
    ));
    value
}

fn decode(value: Datum) -> io::Result<StartupSelection> {
    StartupSelection::decode(&encode_frame(&Expr::from(value)).unwrap().0)
}

#[test]
fn v9_selects_projection_controller_only_for_the_distinct_continuation() {
    let mut value = selected();
    for _ in 0..2 {
        let decoded = decode(value.clone()).unwrap();
        assert_eq!(
            decoded.projection_controller.as_deref(),
            Some(Path::new("/etc/sim/controllers/projection.sxb"))
        );
        assert!(decoded.controller.is_none());
        assert!(decoded.projection_job.is_some());
        assert!(decoded.projection_boundary.is_some());
        let Datum::Node { fields, .. } = &mut value else {
            panic!("startup node")
        };
        fields.reverse();
    }
}

#[test]
fn v9_refuses_missing_foreign_and_aliased_projection_controller() {
    for defect in [
        "v8",
        "future",
        "missing",
        "duplicate",
        "wrong-type",
        "relative",
        "traversal",
        "build-job-alias",
        "world-job-alias",
        "boundary-alias",
        "installation-alias",
        "journal-child",
    ] {
        let mut value = selected();
        let Datum::Node { tag, fields } = &mut value else {
            panic!("startup node")
        };
        match defect {
            "v8" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v8"),
            "future" => {
                *tag = Symbol::qualified("local-check", "native-administrative-startup-v10");
            }
            "missing" => fields.retain(|(name, _)| name != &Symbol::new("projection-controller")),
            "duplicate" => fields[0] = fields.last().unwrap().clone(),
            "wrong-type" => *field_mut(fields, "projection-controller") = Datum::Nil,
            "relative" => {
                *field_mut(fields, "projection-controller") =
                    Datum::String("projection.sxb".into());
            }
            "traversal" => {
                *field_mut(fields, "projection-controller") =
                    Datum::String("/etc/../projection.sxb".into());
            }
            "build-job-alias" => {
                *field_mut(fields, "projection-controller") =
                    Datum::String("/etc/sim/jobs/selected.sxb".into());
            }
            "world-job-alias" => {
                *field_mut(fields, "projection-controller") =
                    Datum::String("/etc/sim/jobs/world.sxb".into());
            }
            "boundary-alias" => {
                *field_mut(fields, "projection-controller") =
                    Datum::String("/etc/sim/projection/boundary.sxb".into());
            }
            "installation-alias" => {
                *field_mut(fields, "projection-controller") =
                    Datum::String("/etc/sim/native.sxb".into());
            }
            "journal-child" => {
                *field_mut(fields, "projection-controller") =
                    Datum::String("/var/lib/sim/native/journal/projection.sxb".into());
            }
            _ => unreachable!(),
        }
        assert!(decode(value).is_err(), "{defect}");
    }
}
