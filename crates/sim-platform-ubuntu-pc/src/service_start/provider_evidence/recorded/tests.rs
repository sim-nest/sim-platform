// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Parser fixtures are recorded data and make no claim about live observers.

use super::*;
use sim_codec_binary::encode_frame;
use sim_kernel::Expr;
use std::fmt::Write;

fn record_line(value: &Datum) -> Vec<u8> {
    let bytes = encode_frame(&Expr::from(value.clone())).unwrap().0;
    let mut line = String::from(PROVIDER_BOUND_LIVE_OBSERVATION_PREFIX);
    for byte in bytes {
        write!(line, "{byte:02x}").unwrap();
    }
    line.push('\n');
    line.into_bytes()
}

fn installation(unit: &str, inode: u64) -> (Vec<u8>, Datum) {
    let value = crate::boot_data::node(
        "native-administrative-installation-v1",
        vec![
            ("unit", Datum::String(unit.into())),
            ("image", Datum::String("/opt/sim-observer/sim".into())),
            ("systemctl", Datum::String("/usr/bin/systemctl".into())),
            (
                "manager-endpoint",
                Datum::String("/run/systemd/private".into()),
            ),
            ("endpoint", Datum::String("/run/sim/observer.sock".into())),
        ],
    );
    let configuration = encode_frame(&Expr::from(value)).unwrap().0;
    let file = |digest: Vec<u8>, inode: u64| {
        crate::boot_data::node(
            "installed-file-measurement-v1",
            vec![
                ("sha256", Datum::Bytes(digest)),
                ("device", Datum::String("7".into())),
                ("inode", Datum::String(inode.to_string())),
            ],
        )
    };
    let datum = crate::boot_data::node(
        "administrative-consumed-installation-v1",
        vec![
            ("configuration", Datum::Bytes(configuration.clone())),
            (
                "configuration-file",
                file(Sha256::digest(&configuration).to_vec(), inode),
            ),
            ("image", file(vec![7; 32], inode + 1)),
            ("query-image", file(vec![8; 32], inode + 2)),
        ],
    );
    (configuration, datum)
}

fn terminal_datum(terminal: &ObserverTerminal) -> Datum {
    node(
        TERMINAL_TAG,
        vec![
            ("unit", Datum::String(terminal.unit.clone())),
            ("invocation", Datum::String(terminal.invocation.clone())),
            ("result", Datum::String(terminal.result.clone())),
            ("code", Datum::String(terminal.code.clone())),
            ("status", Datum::String(terminal.status.clone())),
        ],
    )
}

fn observer(unit: &str, invocation: char, inode: u64) -> Datum {
    let (_, measurement) = installation(unit, inode);
    let terminal = ObserverTerminal {
        unit: unit.into(),
        invocation: invocation.to_string().repeat(32),
        result: "success".into(),
        code: "exited".into(),
        status: "0".into(),
    };
    node(
        OBSERVER_TAG,
        vec![
            ("terminal", terminal_datum(&terminal)),
            (
                "fragment-path",
                Datum::String(format!("{FRAGMENT_DIRECTORY}/{unit}")),
            ),
            ("installation", measurement),
            ("payload-sha256", Datum::Bytes(vec![3; 32])),
            (
                "completion",
                id_datum(&Datum::String(unit.into()).content_id().unwrap()),
            ),
        ],
    )
}

fn record() -> Datum {
    node(
        RECORD_TAG,
        vec![
            (
                "class",
                Datum::String(
                    NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement
                        .as_str()
                        .into(),
                ),
            ),
            (
                "boot",
                Datum::String("11111111-1111-1111-1111-111111111111".into()),
            ),
            (
                "plan-sha256",
                Datum::Bytes(Sha256::digest(b"plan").to_vec()),
            ),
            ("job-sha256", Datum::Bytes(Sha256::digest(b"job").to_vec())),
            ("target", observer("sim-target-observer.service", 'a', 20)),
            (
                "provider",
                observer("sim-provider-observer.service", 'b', 30),
            ),
            (
                "provider-bound",
                id_datum(&Datum::String("fixture".into()).content_id().unwrap()),
            ),
            ("native-authority", Datum::Bool(false)),
            ("m5-qualified", Datum::Bool(false)),
        ],
    )
}

#[test]
fn record_identity_and_both_configuration_measurements_are_preserved() {
    let value = record();
    let parsed = parse_record(&record_line(&value)).unwrap();
    assert_eq!(parsed.identity, value.content_id().unwrap());
    for (read, unit, inode) in [
        (parsed.target, "sim-target-observer.service", 20),
        (parsed.provider, "sim-provider-observer.service", 30),
    ] {
        let (configuration, measured) = installation(unit, inode);
        assert_eq!(read.configuration, configuration);
        assert_eq!(
            read.installation.canonical_bytes().unwrap(),
            measured.canonical_bytes().unwrap()
        );
    }
}

fn refusal(bytes: &[u8]) -> String {
    match parse_record(bytes) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("malformed record admitted"),
    }
}
fn node_field<'a>(value: &'a mut Datum, name: &str) -> &'a mut Datum {
    let Datum::Node { fields, .. } = value else {
        panic!("record node")
    };
    &mut fields
        .iter_mut()
        .find(|(field, _)| field == &Symbol::new(name))
        .expect("record field")
        .1
}

fn path<'a>(value: &'a mut Datum, names: &[&str]) -> &'a mut Datum {
    names
        .iter()
        .fold(value, |value, name| node_field(value, name))
}

#[test]
fn the_record_is_one_exact_canonical_line() {
    let encoded = record_line(&record());
    let text = std::str::from_utf8(&encoded).unwrap();
    assert!(text.starts_with(PROVIDER_BOUND_LIVE_OBSERVATION_PREFIX));
    assert_eq!(text.matches('\n').count(), 1);
    assert!(text.ends_with('\n'));

    let malformed = [
        (b"".to_vec(), "partial"),
        (b"\n".to_vec(), "prefix differs"),
        (
            text.replace("SIM_PROVIDER_BOUND", "SIM_PROVIDER_BOUNDX")
                .into_bytes(),
            "prefix differs",
        ),
        (
            format!(
                "{PROVIDER_BOUND_LIVE_OBSERVATION_PREFIX}{}",
                text[PROVIDER_BOUND_LIVE_OBSERVATION_PREFIX.len()..].to_uppercase()
            )
            .into_bytes(),
            "lowercase hex",
        ),
        (
            format!("{PROVIDER_BOUND_LIVE_OBSERVATION_PREFIX}00\n").into_bytes(),
            "record frame",
        ),
        (
            text.replace('\n', "\r\n").into_bytes(),
            "exactly one record line",
        ),
        (
            format!("sim: collector note\n{text}").into_bytes(),
            "exactly one record line",
        ),
    ];
    for (record, expected) in &malformed {
        assert!(refusal(record).contains(expected));
    }

    // A partial write: the unit died mid-line.
    let partial = &encoded[..encoded.len() / 2];
    assert!(refusal(partial).contains("partial"));
    let unterminated = &encoded[..encoded.len() - 1];
    assert!(refusal(unterminated).contains("partial"));
    // A duplicate record: the collector's output was appended twice.
    let duplicate = [encoded.clone(), encoded.clone()].concat();
    assert!(refusal(&duplicate).contains("exactly one record line"));
    // Crash before publication: the collector wrote no record, or only its
    // refusal on the inherited standard error.
    let collector_error = b"Error: installed observer terminal changed\n".to_vec();
    assert!(refusal(&collector_error).contains("prefix differs"));
}

#[test]
fn the_record_schema_and_claims_are_exact() {
    type RecordEdit = Box<dyn Fn(&mut Datum)>;
    let cases: Vec<(RecordEdit, &str)> = vec![
        (
            Box::new(|value| *node_field(value, "class") = Datum::String("x".into())),
            "class or authority",
        ),
        (
            Box::new(|value| *node_field(value, "native-authority") = Datum::Bool(true)),
            "class or authority",
        ),
        (
            Box::new(|value| *node_field(value, "m5-qualified") = Datum::Bool(true)),
            "class or authority",
        ),
        (
            Box::new(|value| {
                let Datum::Node { fields, .. } = value else {
                    unreachable!()
                };
                fields.push((Symbol::new("extra"), Datum::Nil));
            }),
            "schema",
        ),
        (
            Box::new(|value| {
                let Datum::Node { fields, .. } = value else {
                    unreachable!()
                };
                fields.retain(|(name, _)| name != &Symbol::new("job-sha256"));
            }),
            "schema",
        ),
        (
            Box::new(|value| *node_field(value, "boot") = Datum::String("not-a-boot".into())),
            "invalid kernel boot identity",
        ),
        (
            Box::new(|value| *node_field(value, "plan-sha256") = Datum::Bytes(vec![1; 31])),
            "SHA-256",
        ),
        (
            Box::new(|value| {
                *path(value, &["target", "terminal", "invocation"]) = Datum::String("A".repeat(32));
            }),
            "invocation is not canonical",
        ),
        (
            Box::new(|value| {
                let target = node_field(value, "target").clone();
                *node_field(value, "provider") = target;
            }),
            "units alias",
        ),
        (
            Box::new(|value| {
                let Datum::Bytes(digest) = path(
                    value,
                    &["target", "installation", "configuration-file", "sha256"],
                ) else {
                    unreachable!()
                };
                digest[0] ^= 1;
            }),
            "configuration digest differs",
        ),
        (
            Box::new(|value| {
                *path(value, &["target", "installation", "image", "inode"]) =
                    Datum::String("0".into());
            }),
            "identity is not canonical",
        ),
    ];
    for (edit, expected) in cases {
        let mut value = record();
        edit(&mut value);
        let error = refusal(&record_line(&value));
        assert!(error.contains(expected), "expected {expected}, got {error}");
    }
}
