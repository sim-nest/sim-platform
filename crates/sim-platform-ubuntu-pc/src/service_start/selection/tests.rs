// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use sim_codec_binary::encode_frame;
use sim_kernel::Expr;

fn input(role: &str, path: &str) -> Datum {
    boot_data::node(
        "system-service-start-input-v1",
        vec![
            ("role", Datum::String(role.into())),
            ("path", Datum::String(path.into())),
            ("sha256", Datum::String("11".repeat(32))),
        ],
    )
}

fn plan(inputs: Vec<Datum>) -> Datum {
    boot_data::node(
        "system-service-start-v2",
        vec![
            ("unit", Datum::String("sim-exact.service".into())),
            (
                "boot-id",
                Datum::String("11111111-1111-1111-1111-111111111111".into()),
            ),
            (
                "manager-endpoint",
                Datum::String("/run/dbus/system_bus_socket".into()),
            ),
            (
                "provider-endpoint",
                Datum::String("/run/sim/administrative/provider.sock".into()),
            ),
            ("systemctl", Datum::String("/usr/bin/systemctl".into())),
            (
                "unit-file",
                Datum::String("/etc/systemd/system/sim-exact.service".into()),
            ),
            ("journal", Datum::String("/run/sim/service-start".into())),
            ("journal-device", Datum::String("7".into())),
            ("journal-inode", Datum::String("11".into())),
            ("uid", Datum::String("1001".into())),
            ("gid", Datum::String("1001".into())),
            ("timeout-ms", Datum::String("10000".into())),
            ("inputs", Datum::Vector(inputs)),
            (
                "client-unit",
                Datum::String("sim-exact-client.service".into()),
            ),
            (
                "provider-unit",
                Datum::String("sim-exact-provider.service".into()),
            ),
            (
                "client-log",
                Datum::String("/run/sim/service-start-client.log".into()),
            ),
        ],
    )
}

fn with_field(mut value: Datum, name: &str, replacement: &str) -> Datum {
    let Datum::Node { fields, .. } = &mut value else {
        unreachable!()
    };
    fields
        .iter_mut()
        .find(|(field, _)| field == &Symbol::new(name))
        .unwrap()
        .1 = Datum::String(replacement.into());
    value
}

fn required() -> Vec<Datum> {
    [
        ("client-image", "/opt/sim/service-start-sim"),
        ("installation", "/opt/sim/installation.sxb"),
        ("job", "/opt/sim/job.sxb"),
        ("program", "/opt/sim/program"),
        (
            "runtime-interpreter",
            "/opt/sim/runtime/ld-linux-x86-64.so.2",
        ),
        ("runtime-library-0000", "/opt/sim/runtime/libc.so.6"),
        ("sim", "/opt/sim/sim"),
        ("startup", "/opt/sim/startup.sxb"),
        ("systemctl", "/usr/bin/systemctl"),
        ("unit-file", "/etc/systemd/system/sim-exact.service"),
    ]
    .into_iter()
    .map(|(role, path)| input(role, path))
    .collect()
}

pub(in crate::service_start) fn fixture_plan() -> Datum {
    plan(required())
}

fn encoded(value: Datum) -> Vec<u8> {
    encode_frame(&Expr::from(value)).unwrap().0
}

#[test]
fn exact_plan_binds_closed_inputs_and_current_boot_selection() {
    let selection = Selection::decode(&encoded(plan(required()))).unwrap();
    assert_eq!(selection.unit, "sim-exact.service");
    assert_eq!(selection.inputs.len(), 10);
    assert_eq!(selection.timeout_ms, 10_000);
    assert_eq!(selection.journal_identity.device, 7);
    assert_eq!(selection.journal_identity.inode, 11);
    assert_eq!(selection.client_unit, "sim-exact-client.service");
    assert_eq!(selection.provider_unit, "sim-exact-provider.service");
    assert_eq!(
        selection.client_log,
        PathBuf::from("/run/sim/service-start-client.log")
    );
    assert_eq!(
        selection.client_unit_fragment(),
        PathBuf::from("/etc/systemd/system/sim-exact-client.service")
    );
    assert_eq!(
        selection.fence_path(),
        PathBuf::from("/etc/sim/service-start/sim-exact.service.fence")
    );
    let fence = encoded(selection.fence_datum());
    let (_, decoded) = decode_canonical_located_tree_frame_with_limits(
        CodecId(0),
        &fence,
        BinaryFrameLane::Bare,
        DecodeLimits {
            max_frame_bytes: 8 * 1024,
            max_string_bytes: 4096,
            max_blob_bytes: 64,
            max_table_entries: 8,
            max_expr_nodes: 32,
            max_depth: 4,
            max_trivia_items: 0,
        },
    )
    .unwrap();
    assert_eq!(
        Datum::try_from(decoded.expr).unwrap(),
        selection.fence_datum()
    );
    selection.validate_fence(&fence).unwrap();

    let mut alternate_plan = plan(required());
    let Datum::Node { fields, .. } = &mut alternate_plan else {
        unreachable!()
    };
    fields
        .iter_mut()
        .find(|(name, _)| name == &Symbol::new("timeout-ms"))
        .unwrap()
        .1 = Datum::String("9999".into());
    let alternate = Selection::decode(&encoded(alternate_plan)).unwrap();
    assert_eq!(alternate.fence_path(), selection.fence_path());
    assert!(alternate.validate_fence(&fence).is_err());

    let mut foreign = selection.fence_datum();
    let Datum::Node { fields, .. } = &mut foreign else {
        unreachable!()
    };
    fields
        .iter_mut()
        .find(|(name, _)| name == &Symbol::new("unit"))
        .unwrap()
        .1 = Datum::String("sim-other.service".into());
    assert!(selection.validate_fence(&encoded(foreign)).is_err());
}

#[test]
fn missing_duplicate_and_crossed_distinguished_inputs_refuse() {
    let mut missing = required();
    missing.pop();
    assert!(Selection::decode(&encoded(plan(missing))).is_err());

    for role in ["runtime-interpreter", "runtime-library-0000"] {
        let without_runtime = required()
            .into_iter()
            .filter(|row| {
                let Datum::Node { fields, .. } = row else {
                    unreachable!()
                };
                fields
                    .iter()
                    .find(|(name, _)| name == &Symbol::new("role"))
                    .is_none_or(|(_, value)| value != &Datum::String(role.into()))
            })
            .collect();
        assert!(Selection::decode(&encoded(plan(without_runtime))).is_err());
    }

    let mut duplicate = required();
    duplicate[6] = input("program", "/opt/sim/other");
    assert!(Selection::decode(&encoded(plan(duplicate))).is_err());

    let mut crossed = required();
    crossed[9] = input("systemctl", "/usr/lib/systemd/systemctl");
    assert!(Selection::decode(&encoded(plan(crossed))).is_err());
}

#[test]
fn malformed_identity_bounds_and_digest_refuse_without_opening_paths() {
    let mut value = required();
    value[9] = boot_data::node(
        "system-service-start-input-v1",
        vec![
            ("role", Datum::String("unit-file".into())),
            (
                "path",
                Datum::String("/etc/systemd/system/sim-exact.service".into()),
            ),
            ("sha256", Datum::String("not-a-digest".into())),
        ],
    );
    assert!(Selection::decode(&encoded(plan(value))).is_err());

    let mut uppercase = required();
    let Datum::Node { fields, .. } = &mut uppercase[0] else {
        unreachable!()
    };
    fields[2].1 = Datum::String("AA".repeat(32));
    assert!(Selection::decode(&encoded(plan(uppercase))).is_err());

    let mut reordered = required();
    reordered.swap(0, 1);
    assert!(Selection::decode(&encoded(plan(reordered))).is_err());

    let mut aliased = plan(required());
    let Datum::Node { fields, .. } = &mut aliased else {
        unreachable!()
    };
    fields[2].1 = Datum::String("/run/dbus//system_bus_socket".into());
    assert!(Selection::decode(&encoded(aliased)).is_err());
}

#[test]
fn client_binding_is_required_and_cannot_alias_provider_or_target() {
    let exact = plan(required());
    Selection::decode(&encoded(exact.clone())).unwrap();

    // The previous schema carried no client binding and is refused outright.
    let mut previous = exact.clone();
    let Datum::Node { tag, fields } = &mut previous else {
        unreachable!()
    };
    *tag = Symbol::qualified("local-check", "system-service-start-v1");
    fields.retain(|(name, _)| {
        ![
            Symbol::new("client-unit"),
            Symbol::new("provider-unit"),
            Symbol::new("client-log"),
        ]
        .contains(name)
    });
    assert!(Selection::decode(&encoded(previous)).is_err());

    for (name, value) in [
        ("client-unit", "sim-exact-provider.service"),
        ("client-unit", "sim-exact.service"),
        ("provider-unit", "sim-exact.service"),
        ("client-unit", "sim-exact-client"),
        ("client-unit", "sim-exact-client@1_0.service"),
        ("provider-unit", "../sim-exact-provider.service"),
        ("client-log", "/run/sim//client.log"),
        ("client-log", "relative/client.log"),
        ("client-log", "/opt/sim/job.sxb"),
        ("client-log", "/run/sim/administrative/provider.sock"),
        ("client-log", "/run/sim/service-start"),
    ] {
        assert!(
            Selection::decode(&encoded(with_field(exact.clone(), name, value))).is_err(),
            "{name}={value} must be refused"
        );
    }
}

#[test]
fn root_workload_plans_are_refused() {
    for (name, value) in [("uid", "0"), ("gid", "0")] {
        assert!(
            Selection::decode(&encoded(with_field(plan(required()), name, value))).is_err(),
            "{name}={value} must be refused"
        );
    }
}
