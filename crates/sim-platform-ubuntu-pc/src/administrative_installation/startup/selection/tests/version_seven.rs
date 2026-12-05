// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Two-stage protected roadmap/build-to-World startup selection.

use super::*;

pub(super) fn selected() -> Datum {
    let mut value = version_three::selected();
    let Datum::Node { tag, fields } = &mut value else {
        panic!("startup node")
    };
    *tag = Symbol::qualified("local-check", "native-administrative-startup-v7");
    fields.push((
        Symbol::new("projection-job"),
        Datum::String("/etc/sim/jobs/world.sxb".into()),
    ));
    value
}

fn decode(value: Datum) -> io::Result<StartupSelection> {
    StartupSelection::decode(&encode_frame(&Expr::from(value)).unwrap().0)
}

#[test]
fn v7_selects_distinct_protected_build_and_world_jobs() {
    let mut value = selected();
    for _ in 0..2 {
        let decoded = decode(value.clone()).unwrap();
        assert_eq!(
            decoded.job.as_deref(),
            Some(Path::new("/etc/sim/jobs/selected.sxb"))
        );
        assert_eq!(
            decoded.projection_job.as_deref(),
            Some(Path::new("/etc/sim/jobs/world.sxb"))
        );
        assert!(decoded.volume.is_some());
        assert!(decoded.controller.is_none());
        assert!(decoded.service_start.is_none());
        assert!(decoded.historical.is_none());
        assert!(decoded.acceptance.is_none());
        assert!(decoded.projection_boundary.is_none());
        let Datum::Node { fields, .. } = &mut value else {
            panic!("startup node")
        };
        fields.reverse();
    }
}

#[test]
fn v7_refuses_missing_replaced_or_unsafe_projection_selection() {
    for defect in [
        "v3",
        "v6",
        "future",
        "missing",
        "duplicate",
        "wrong-type",
        "relative",
        "traversal",
        "same-path",
        "controller",
        "service-start",
        "historical",
    ] {
        let mut value = selected();
        let Datum::Node { tag, fields } = &mut value else {
            panic!("startup node")
        };
        match defect {
            "v3" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v3"),
            "v6" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v6"),
            "future" => {
                *tag = Symbol::qualified("local-check", "native-administrative-startup-v8");
            }
            "missing" => fields.retain(|(name, _)| name != &Symbol::new("projection-job")),
            "duplicate" => fields[0] = fields.last().unwrap().clone(),
            "wrong-type" => *field_mut(fields, "projection-job") = Datum::Nil,
            "relative" => {
                *field_mut(fields, "projection-job") = Datum::String("world.sxb".into());
            }
            "traversal" => {
                *field_mut(fields, "projection-job") = Datum::String("/etc/../world.sxb".into());
            }
            "same-path" => {
                *field_mut(fields, "projection-job") =
                    Datum::String("/etc/sim/jobs/selected.sxb".into());
            }
            name => fields.push((
                Symbol::new(name),
                Datum::String("/etc/sim/foreign.sxb".into()),
            )),
        }
        assert!(decode(value).is_err(), "{defect}");
    }
}
