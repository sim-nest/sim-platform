// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Actual v5 codec/selection tests, not native historical directory admission.

use super::*;

const MOUNT: &str = "/srv/sim-volume-fixture/volume";

pub(crate) fn selected() -> Datum {
    let mut value = version_three::selected();
    let fields = fields_mut(&mut value);
    fields.retain(|(key, _)| key != &Symbol::new("job"));
    *field_mut(fields, "journal") = Datum::String(format!("{MOUNT}/fresh"));
    let journal = |name: &str, inode: &str| {
        boot_data::node(
            "native-historical-journal-v1",
            vec![
                ("path", Datum::String(format!("{MOUNT}/{name}"))),
                ("device", Datum::String("1812".into())),
                ("inode", Datum::String(inode.into())),
            ],
        )
    };
    fields.push((
        Symbol::new("historical"),
        boot_data::node(
            "native-historical-journals-v1",
            vec![
                ("startup", journal("old-startup", "133")),
                ("operation", journal("old-operation", "134")),
            ],
        ),
    ));
    let Datum::Node { tag, .. } = &mut value else {
        panic!("startup node")
    };
    *tag = Symbol::qualified("local-check", "native-administrative-startup-v5");
    value
}

fn fields_mut(value: &mut Datum) -> &mut Vec<(Symbol, Datum)> {
    let Datum::Node { fields, .. } = value else {
        panic!("node")
    };
    fields
}

fn journal_mut<'a>(value: &'a mut Datum, name: &str) -> &'a mut Vec<(Symbol, Datum)> {
    let historical = field_mut(fields_mut(value), "historical");
    fields_mut(field_mut(fields_mut(historical), name))
}

fn decode(value: Datum) -> io::Result<StartupSelection> {
    StartupSelection::decode(&encode_frame(&Expr::from(value)).unwrap().0)
}

#[test]
fn v5_common_configuration_and_volume_ancestor_is_valid_without_job_or_controller() {
    let mut value = selected();
    for _ in 0..2 {
        let decoded = decode(value.clone()).unwrap();
        assert!(decoded.historical.is_some());
        assert!(decoded.job.is_none());
        assert!(decoded.controller.is_none());
        assert_eq!(decoded.journal, Path::new(&format!("{MOUNT}/fresh")));
        assert_eq!(decoded.installation, Path::new("/etc/sim/native.sxb"));
        assert_eq!(decoded.timeout_ms, 120_000);
        assert_eq!(decoded.parent_limits.memory_bytes, 536_870_912);
        assert_eq!(decoded.query_limits.swap_bytes, 0);
        let volume = decoded.volume.unwrap();
        assert_eq!(volume.volume.mount, MOUNT);
        assert_eq!(volume.reserved_bytes, 2_147_483_648);
        fields_mut(&mut value).reverse();
        fields_mut(field_mut(fields_mut(&mut value), "historical")).reverse();
        journal_mut(&mut value, "startup").reverse();
        journal_mut(&mut value, "operation").reverse();
    }
}

#[test]
fn v5_rejects_version_downgrade_extra_job_controller_and_duplicate_fields() {
    for version in [1, 2, 3, 4, 6] {
        let mut value = selected();
        let Datum::Node { tag, .. } = &mut value else {
            panic!("node")
        };
        *tag = Symbol::qualified(
            "local-check",
            format!("native-administrative-startup-v{version}"),
        );
        assert!(decode(value).is_err(), "version {version}");
    }
    for name in ["job", "controller", "grant"] {
        let mut value = selected();
        fields_mut(&mut value).push((
            Symbol::new(name),
            Datum::String("/etc/sim/selected.sxb".into()),
        ));
        assert!(decode(value).is_err(), "{name}");
        // Substitution preserving ten fields must refuse too, not just extra count.
        let mut value = selected();
        fields_mut(&mut value).last_mut().unwrap().0 = Symbol::new(name);
        assert!(decode(value).is_err(), "replacement {name}");
    }
    for container in ["startup", "historical", "journal"] {
        let mut value = selected();
        let fields = match container {
            "startup" => fields_mut(&mut value),
            "historical" => fields_mut(field_mut(fields_mut(&mut value), "historical")),
            _ => journal_mut(&mut value, "startup"),
        };
        fields[0] = fields[1].clone();
        assert!(decode(value).is_err(), "{container}");
    }
}

#[test]
fn v5_refuses_inexact_identity_and_cross_backing_selections() {
    for name in ["device", "inode"] {
        for number in ["0", "0133", "-1", "max", "18446744073709551616"] {
            let mut value = selected();
            *field_mut(journal_mut(&mut value, "startup"), name) = Datum::String(number.into());
            assert!(decode(value).is_err(), "{name}={number}");
        }
    }
    for (name, number) in [("device", "1813"), ("inode", "132"), ("inode", "134")] {
        let mut value = selected();
        *field_mut(journal_mut(&mut value, "startup"), name) = Datum::String(number.into());
        assert!(decode(value).is_err(), "{name}={number}");
    }
    // Another syntactically valid inode cannot be disproved by decoding. Actual
    // claimed/held inode substitution remains a native open/revalidation test.
}

#[test]
fn v5_refuses_wrong_mount_paths_and_overlapping_selected_roots() {
    for path in [
        "/",
        "relative",
        "/srv/../old",
        "/old\0journal",
        "/elsewhere/old-startup",
        "/srv/sim-volume-fixture",
        MOUNT,
        "/srv/sim-volume-fixture/volume/workspace",
        "/srv/sim-volume-fixture/volume/workspace/nested",
        "/srv/sim-volume-fixture/volume/old-operation",
        "/srv/sim-volume-fixture/volume/old-operation/nested",
        "/srv/sim-volume-fixture/volume/fresh",
    ] {
        let mut value = selected();
        *field_mut(journal_mut(&mut value, "startup"), "path") = Datum::String(path.into());
        assert!(decode(value).is_err(), "{path:?}");
    }
    let mut value = selected();
    *field_mut(fields_mut(&mut value), "journal") = Datum::String(format!("{MOUNT}/old-startup"));
    assert!(decode(value).is_err());
    let mut value = selected();
    *field_mut(fields_mut(&mut value), "installation") =
        Datum::String(format!("{MOUNT}/old-startup/installation.sxb"));
    assert!(decode(value).is_err());
}

#[test]
fn v5_refuses_missing_or_mistyped_historical_and_volume_inputs() {
    for name in ["historical", "volume"] {
        let mut missing = selected();
        fields_mut(&mut missing).retain(|(key, _)| key != &Symbol::new(name));
        assert!(decode(missing).is_err(), "missing {name}");
        let mut wrong = selected();
        *field_mut(fields_mut(&mut wrong), name) = Datum::Nil;
        assert!(decode(wrong).is_err(), "mistyped {name}");
    }
    let mut value = selected();
    let fields = fields_mut(field_mut(fields_mut(&mut value), "historical"));
    fields[0].0 = Symbol::new("controller");
    assert!(decode(value).is_err());
    let mut value = selected();
    *field_mut(journal_mut(&mut value, "startup"), "path") =
        Datum::String(format!("/{}", "x".repeat(4096)));
    assert!(decode(value).is_err());
}

#[test]
fn v5_refuses_wrong_nested_versions_malformed_and_oversized_frames() {
    for nested in ["historical", "startup", "operation"] {
        let mut value = selected();
        let historical = field_mut(fields_mut(&mut value), "historical");
        let target = if nested == "historical" {
            historical
        } else {
            field_mut(fields_mut(historical), nested)
        };
        let Datum::Node { tag, .. } = target else {
            panic!("node")
        };
        *tag = Symbol::qualified("local-check", "native-historical-journal-v2");
        assert!(decode(value).is_err(), "{nested}");
    }
    let bytes = encode_frame(&Expr::from(selected())).unwrap().0;
    for length in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(StartupSelection::decode(&bytes[..length]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(StartupSelection::decode(&trailing).is_err());
    assert!(StartupSelection::decode(&vec![0; CONFIG_BYTES + 1]).is_err());
}
