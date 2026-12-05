// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Real binary selection specimens, not protected installation admission.
use super::super::super::acceptance::{Mode, Owner, Selection};
use super::*;

mod version_two;

fn wrapper(mode: &str) -> Datum {
    boot_data::node(
        "native-administrative-acceptance-v1",
        vec![
            ("startup", version_three::selected()),
            (
                "native-preparation-acknowledgement",
                Datum::String(mode.into()),
            ),
        ],
    )
}

fn decode(value: Datum) -> io::Result<StartupSelection> {
    StartupSelection::decode(&encode_frame(&Expr::from(value)).unwrap().0)
}

fn fields_mut(value: &mut Datum) -> &mut Vec<(Symbol, Datum)> {
    let Datum::Node { fields, .. } = value else {
        panic!("node")
    };
    fields
}

#[test]
fn each_exact_acceptance_mode_retains_original_v3_selection_after_binary_decode() {
    for (name, mode) in [
        ("observe", Mode::Observe),
        ("before-cas", Mode::BeforeCommit),
        ("before-acknowledgement", Mode::LostAcknowledgement),
    ] {
        let mut value = wrapper(name);
        for _ in 0..2 {
            let selected = decode(value.clone()).unwrap();
            assert_eq!(selected.acceptance, Some(Selection::native(mode)));
            assert!(selected.controller.is_none());
            assert!(selected.historical.is_none());
            assert_eq!(
                selected.job.as_deref(),
                Some(Path::new("/etc/sim/jobs/selected.sxb"))
            );
            assert_eq!(selected.installation, Path::new("/etc/sim/native.sxb"));
            assert_eq!(selected.journal, Path::new("/var/lib/sim/native/journal"));
            assert_eq!(selected.parent, "/system.slice/native.service");
            assert_eq!(
                selected.supervisor,
                "/system.slice/native.service/supervisor"
            );
            assert_eq!(selected.query_name, "query");
            assert_eq!(selected.timeout_ms, 120_000);
            assert_eq!(selected.parent_limits.memory_bytes, 536_870_912);
            assert_eq!(selected.query_limits.memory_bytes, 536_870_912);
            assert_eq!(selected.query_limits.tasks, 64);
            assert_eq!(selected.volume.unwrap().reserved_bytes, 2_147_483_648);
            fields_mut(&mut value).reverse();
            fields_mut(field_mut(fields_mut(&mut value), "startup")).reverse();
        }
    }
    assert!(
        decode(version_three::selected())
            .unwrap()
            .acceptance
            .is_none()
    );
}

#[test]
fn acceptance_wrapper_refuses_unknown_duplicate_missing_and_nonstring_fields() {
    for defect in [
        "version",
        "extra",
        "duplicate",
        "missing-startup",
        "missing-mode",
        "unknown-startup",
        "unknown-mode",
        "mode-type",
        "startup-type",
    ] {
        let mut value = wrapper("observe");
        if defect == "version" {
            let Datum::Node { tag, .. } = &mut value else {
                panic!("node")
            };
            *tag = Symbol::qualified("local-check", "native-administrative-acceptance-v2");
        } else {
            let fields = fields_mut(&mut value);
            match defect {
                "extra" => fields.push((Symbol::new("grant-root"), Datum::Bool(true))),
                "duplicate" => fields[1] = fields[0].clone(),
                "missing-startup" => fields.retain(|(key, _)| *key != Symbol::new("startup")),
                "missing-mode" => fields
                    .retain(|(key, _)| *key != Symbol::new("native-preparation-acknowledgement")),
                "unknown-startup" => fields[0].0 = Symbol::new("configuration"),
                "unknown-mode" => fields[1].0 = Symbol::new("mode"),
                "mode-type" => {
                    *field_mut(fields, "native-preparation-acknowledgement") = Datum::Bool(true);
                }
                _ => *field_mut(fields, "startup") = Datum::Nil,
            }
        }
        assert!(decode(value).is_err(), "{defect}");
    }
    for mode in [
        "",
        "before-CAS",
        "after-cas",
        "before-acknowledgment",
        " observe",
        "observe\0",
    ] {
        assert!(decode(wrapper(mode)).is_err(), "{mode:?}");
    }
}

#[test]
fn acceptance_wrapper_cannot_nest_or_downgrade_or_select_controller_or_history() {
    for version in ["v1", "v2", "v4", "v5", "v6", "v7"] {
        let mut startup = version_three::selected();
        let Datum::Node { tag, .. } = &mut startup else {
            panic!("node")
        };
        *tag = Symbol::qualified(
            "local-check",
            format!("native-administrative-startup-{version}"),
        );
        let mut value = wrapper("observe");
        *field_mut(fields_mut(&mut value), "startup") = startup;
        assert!(decode(value).is_err(), "{version}");
    }
    for inner in [
        plan(),
        wrapper("observe"),
        Datum::String("startup-v3".into()),
    ] {
        let mut value = wrapper("before-cas");
        *field_mut(fields_mut(&mut value), "startup") = inner;
        assert!(decode(value).is_err());
    }
    for field in ["job", "volume", "parent-limits", "query-limits"] {
        let mut value = wrapper("observe");
        fields_mut(field_mut(fields_mut(&mut value), "startup"))
            .retain(|(key, _)| *key != Symbol::new(field));
        assert!(decode(value).is_err(), "{field}");
    }
    for field in ["controller", "historical"] {
        let mut value = wrapper("observe");
        fields_mut(field_mut(fields_mut(&mut value), "startup")).push((
            Symbol::new(field),
            Datum::String("/etc/sim/other.sxb".into()),
        ));
        assert!(decode(value).is_err(), "{field}");
    }
}

#[test]
fn acceptance_wrapper_preserves_finite_bounds_and_whole_frame_consumption() {
    for (container, name, text) in [
        ("query-limits", "memory-bytes", "536870913"),
        ("query-limits", "tasks", "65"),
        ("query-limits", "cpu-quota-us", "100001"),
        ("parent-limits", "memory-bytes", "max"),
        ("parent-limits", "tasks", "0"),
        ("parent-limits", "cpu-period-us", "999"),
        ("query-limits", "cpu-burst-us", "1"),
        ("query-limits", "group-oom-kill", "0"),
        ("volume", "reserved-bytes", "0"),
        ("volume", "hard-inodes", "0"),
    ] {
        let mut value = wrapper("before-acknowledgement");
        let startup = fields_mut(field_mut(fields_mut(&mut value), "startup"));
        *field_mut(fields_mut(field_mut(startup, container)), name) = Datum::String(text.into());
        assert!(decode(value).is_err(), "{container}/{name}={text}");
    }
    for text in ["0", "120001", "0120000", "max"] {
        let mut value = wrapper("observe");
        *field_mut(
            fields_mut(field_mut(fields_mut(&mut value), "startup")),
            "timeout-ms",
        ) = Datum::String(text.into());
        assert!(decode(value).is_err(), "{text}");
    }
    let bytes = encode_frame(&Expr::from(wrapper("observe"))).unwrap().0;
    assert!(StartupSelection::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(StartupSelection::decode(&trailing).is_err());
    assert!(StartupSelection::decode(&vec![0; CONFIG_BYTES + 1]).is_err());
}
