// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Root service-start provider selection; decoding grants no manager authority.

use super::*;

fn selected() -> Datum {
    let mut value = plan();
    let Datum::Node { tag, fields } = &mut value else {
        panic!("startup node")
    };
    *tag = Symbol::qualified("local-check", "native-administrative-startup-v6");
    fields.push((
        Symbol::new("service-start"),
        Datum::String("/etc/sim/service-start/provider.sxb".into()),
    ));
    value
}

fn decode(value: Datum) -> io::Result<StartupSelection> {
    StartupSelection::decode(&encode_frame(&Expr::from(value)).unwrap().0)
}

#[test]
fn v6_selects_only_one_protected_service_start_provider() {
    let mut value = selected();
    for _ in 0..2 {
        let decoded = decode(value.clone()).unwrap();
        assert_eq!(
            decoded.service_start.as_deref(),
            Some(Path::new("/etc/sim/service-start/provider.sxb"))
        );
        assert!(decoded.job.is_none());
        assert!(decoded.controller.is_none());
        assert!(decoded.volume.is_none());
        assert!(decoded.historical.is_none());
        assert!(decoded.acceptance.is_none());
        let Datum::Node { fields, .. } = &mut value else {
            panic!("startup node")
        };
        fields.reverse();
    }
}

#[test]
fn v6_cannot_mix_provider_with_worker_controller_volume_or_history() {
    for defect in [
        "v1",
        "v3",
        "v4",
        "v5",
        "future",
        "missing",
        "duplicate",
        "wrong-type",
        "relative",
        "traversal",
        "job",
        "controller",
        "volume",
        "historical",
    ] {
        let mut value = selected();
        let Datum::Node { tag, fields } = &mut value else {
            panic!("startup node")
        };
        match defect {
            "v1" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v1"),
            "v3" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v3"),
            "v4" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v4"),
            "v5" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v5"),
            "future" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v8"),
            "missing" => fields.retain(|(name, _)| name != &Symbol::new("service-start")),
            "duplicate" => fields[0] = fields.last().unwrap().clone(),
            "wrong-type" => *field_mut(fields, "service-start") = Datum::Nil,
            "relative" => {
                *field_mut(fields, "service-start") = Datum::String("provider.sxb".into());
            }
            "traversal" => {
                *field_mut(fields, "service-start") = Datum::String("/etc/../provider.sxb".into());
            }
            name => fields.push((
                Symbol::new(name),
                Datum::String("/etc/sim/foreign.sxb".into()),
            )),
        }
        assert!(decode(value).is_err(), "{defect}");
    }
}
