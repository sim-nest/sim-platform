// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Startup-v3 decoding only, not an installed resource/privilege admission.

use super::*;

pub(crate) fn selected() -> Datum {
    let mut value = plan();
    let Datum::Node { tag, fields } = &mut value else {
        panic!("node")
    };
    *tag = Symbol::qualified("local-check", "native-administrative-startup-v3");
    fields.push((
        Symbol::new("volume"),
        super::super::super::volume::volume_selection(),
    ));
    fields.push((
        Symbol::new("job"),
        Datum::String("/etc/sim/jobs/selected.sxb".into()),
    ));
    value
}

fn decode(value: Datum) -> io::Result<StartupSelection> {
    StartupSelection::decode(&encode_frame(&Expr::from(value)).unwrap().0)
}

#[test]
fn finite_startup_v3_retains_volume_and_exact_job_without_opening_paths() {
    let value = selected();
    let decoded = decode(value.clone()).unwrap();
    assert!(decoded.controller.is_none());
    assert_eq!(
        decoded.job.as_deref(),
        Some(Path::new("/etc/sim/jobs/selected.sxb"))
    );
    assert_eq!(decoded.volume.unwrap().reserved_bytes, 2_147_483_648);
    assert_eq!(decoded.timeout_ms, 120_000);
    assert_eq!(decoded.query_limits.memory_bytes, 536_870_912);
    assert_eq!(decoded.parent_limits.tasks, 64);
    let mut reordered = value;
    let Datum::Node { fields, .. } = &mut reordered else {
        panic!("node")
    };
    fields.reverse();
    assert!(decode(reordered).is_ok());
}

#[test]
fn startup_v3_cannot_drop_or_duplicate_job_volume_or_downgrade_its_schema() {
    for defect in [
        "v1",
        "v2",
        "future",
        "missing-job",
        "missing-volume",
        "duplicate-job",
        "extra",
        "job-type",
        "volume-type",
    ] {
        let mut value = selected();
        let Datum::Node { tag, fields } = &mut value else {
            panic!("node")
        };
        match defect {
            "v1" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v1"),
            "v2" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v2"),
            "future" => *tag = Symbol::qualified("local-check", "native-administrative-startup-v4"),
            "missing-job" => fields.retain(|(key, _)| *key != Symbol::new("job")),
            "missing-volume" => fields.retain(|(key, _)| *key != Symbol::new("volume")),
            "duplicate-job" => fields[0] = fields.last().unwrap().clone(),
            "extra" => fields.push((Symbol::new("grant-root"), Datum::Bool(true))),
            "job-type" => *field_mut(fields, "job") = Datum::Nil,
            _ => *field_mut(fields, "volume") = Datum::Nil,
        }
        assert!(decode(value).is_err(), "{defect}");
    }
    let bytes = encode_frame(&Expr::from(selected())).unwrap().0;
    assert!(StartupSelection::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut extra = bytes;
    extra.push(0);
    assert!(StartupSelection::decode(&extra).is_err());
}

#[test]
fn startup_v3_still_refuses_impossible_query_volume_and_timeout_limits() {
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
            panic!("node")
        };
        let Datum::Node { fields, .. } = field_mut(fields, container) else {
            panic!("node")
        };
        *field_mut(fields, name) = Datum::String(value.into());
        assert!(decode(selected).is_err(), "{container}/{name}={value}");
    }
    for value in ["0", "120001", "0120000", "max"] {
        let mut selected = selected();
        let Datum::Node { fields, .. } = &mut selected else {
            panic!("node")
        };
        *field_mut(fields, "timeout-ms") = Datum::String(value.into());
        assert!(decode(selected).is_err(), "{value}");
    }
}

#[test]
fn startup_v3_refuses_relative_traversal_and_nul_selected_paths() {
    // Embedded NUL requires root's path-validation correction; this specimen
    // must not be converted into a positive just because components normalizes it.
    for name in ["job", "installation", "journal"] {
        for path in ["relative", "/etc/../foreign", "/selected\0foreign"] {
            let mut value = selected();
            let Datum::Node { fields, .. } = &mut value else {
                panic!("node")
            };
            *field_mut(fields, name) = Datum::String(path.into());
            assert!(decode(value).is_err(), "{name}={path:?}");
        }
    }
}
