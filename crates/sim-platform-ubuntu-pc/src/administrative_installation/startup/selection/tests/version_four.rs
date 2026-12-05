// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Real startup-v4 schema/codec checks, not native controller admission.

use super::*;

pub(crate) fn selected() -> Datum {
    let mut value = version_three::selected();
    let Datum::Node { tag, fields } = &mut value else {
        panic!("startup node")
    };
    *tag = Symbol::qualified("local-check", "native-administrative-startup-v4");
    fields.push((
        Symbol::new("controller"),
        Datum::String("/etc/sim/controllers/selected.sxb".into()),
    ));
    value
}

fn encoded(value: Datum) -> Vec<u8> {
    encode_frame(&Expr::from(value)).unwrap().0
}

fn decode(value: Datum) -> io::Result<StartupSelection> {
    StartupSelection::decode(&encoded(value))
}

#[test]
fn finite_startup_v4_keeps_exact_controller_job_and_volume_after_field_reordering() {
    let mut value = selected();
    for _ in 0..2 {
        let decoded = decode(value.clone()).unwrap();
        assert_eq!(
            decoded.controller.as_deref(),
            Some(Path::new("/etc/sim/controllers/selected.sxb"))
        );
        assert_eq!(
            decoded.job.as_deref(),
            Some(Path::new("/etc/sim/jobs/selected.sxb"))
        );
        assert_eq!(decoded.installation, Path::new("/etc/sim/native.sxb"));
        assert_eq!(decoded.journal, Path::new("/var/lib/sim/native/journal"));
        assert_eq!(decoded.parent, "/system.slice/native.service");
        assert_eq!(
            decoded.supervisor,
            "/system.slice/native.service/supervisor"
        );
        assert_eq!(decoded.query_name, "query");
        assert_eq!(decoded.timeout_ms, 120_000);
        assert_eq!(decoded.parent_limits.memory_bytes, 536_870_912);
        assert_eq!(decoded.query_limits.memory_bytes, 536_870_912);
        assert_eq!(decoded.parent_limits.tasks, 64);
        assert_eq!(decoded.query_limits.tasks, 64);
        assert_eq!(decoded.query_limits.swap_bytes, 0);
        assert_eq!(decoded.volume.unwrap().reserved_bytes, 2_147_483_648);
        let Datum::Node { fields, .. } = &mut value else {
            panic!("startup node")
        };
        fields.reverse();
        for name in ["parent-limits", "query-limits"] {
            let Datum::Node { fields, .. } = field_mut(fields, name) else {
                panic!("limit node")
            };
            fields.reverse();
        }
    }
}

#[test]
fn v4_cannot_silently_drop_controller_or_downgrade_selected_fields() {
    for defect in [
        "v1",
        "v2",
        "v3",
        "future",
        "missing-controller",
        "missing-job",
        "missing-volume",
        "duplicate-controller",
        "unknown-controller",
        "extra",
        "controller-type",
        "job-type",
        "volume-type",
    ] {
        let mut value = selected();
        let Datum::Node { tag, fields } = &mut value else {
            panic!("startup node")
        };
        match defect {
            "v1" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v1"),
            "v2" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v2"),
            "v3" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v3"),
            "future" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v5"),
            "missing-controller" => fields.retain(|(key, _)| key != &Symbol::new("controller")),
            "missing-job" => fields.retain(|(key, _)| key != &Symbol::new("job")),
            "missing-volume" => fields.retain(|(key, _)| key != &Symbol::new("volume")),
            "duplicate-controller" => fields[0] = fields.last().unwrap().clone(),
            "unknown-controller" => fields.last_mut().unwrap().0 = Symbol::new("controller-policy"),
            "extra" => fields.push((Symbol::new("grant-root"), Datum::Bool(true))),
            "controller-type" => *field_mut(fields, "controller") = Datum::Nil,
            "job-type" => *field_mut(fields, "job") = Datum::Nil,
            _ => *field_mut(fields, "volume") = Datum::Nil,
        }
        assert!(decode(value).is_err(), "{defect}");
    }
    // A v3 value cannot acquire v4 control merely by changing its version tag.
    let mut missing = version_three::selected();
    let Datum::Node { tag, .. } = &mut missing else {
        panic!("startup node")
    };
    *tag = Symbol::qualified("local-check", "native-administrative-startup-v4");
    assert!(decode(missing).is_err());
}

#[test]
fn v4_refuses_relative_traversing_nul_and_oversized_controller_paths() {
    for name in ["controller", "job", "installation", "journal"] {
        for path in ["", "relative", "/etc/../foreign", "/selected\0foreign"] {
            let mut value = selected();
            let Datum::Node { fields, .. } = &mut value else {
                panic!("startup node")
            };
            *field_mut(fields, name) = Datum::String(path.into());
            assert!(decode(value).is_err(), "{name}={path:?}");
        }
    }
    let mut value = selected();
    let Datum::Node { fields, .. } = &mut value else {
        panic!("startup node")
    };
    *field_mut(fields, "controller") = Datum::String(format!("/{}", "x".repeat(4096)));
    assert!(decode(value).is_err());
}

#[test]
fn v4_keeps_original_finite_query_volume_and_deadline_guards() {
    for (container, name, value) in [
        ("query-limits", "memory-bytes", "536870913"),
        ("query-limits", "tasks", "65"),
        ("query-limits", "cpu-quota-us", "100001"),
        ("query-limits", "cpu-burst-us", "1"),
        ("query-limits", "group-oom-kill", "0"),
        ("volume", "reserved-bytes", "0"),
        ("volume", "hard-inodes", "0"),
    ] {
        let mut selected = selected();
        let Datum::Node { fields, .. } = &mut selected else {
            panic!("startup node")
        };
        let Datum::Node { fields, .. } = field_mut(fields, container) else {
            panic!("resource node")
        };
        *field_mut(fields, name) = Datum::String(value.into());
        assert!(decode(selected).is_err(), "{container}/{name}={value}");
    }
    for timeout in ["0", "120001", "0120000", "max"] {
        let mut value = selected();
        let Datum::Node { fields, .. } = &mut value else {
            panic!("startup node")
        };
        *field_mut(fields, "timeout-ms") = Datum::String(timeout.into());
        assert!(decode(value).is_err(), "{timeout}");
    }
}

#[test]
fn v4_refuses_malformed_truncated_and_trailing_binary_frames() {
    let bytes = encoded(selected());
    for length in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(StartupSelection::decode(&bytes[..length]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(StartupSelection::decode(&trailing).is_err());
    assert!(StartupSelection::decode(&vec![0; CONFIG_BYTES + 1]).is_err());
    assert!(decode(Datum::Nil).is_err());
}
