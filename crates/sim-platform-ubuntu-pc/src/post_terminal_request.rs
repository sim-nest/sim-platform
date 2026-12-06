// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Join the final serialized request to the delivered service at the real parsers.

use crate::administrative_installation::JobSelection;
use crate::native_acceptance_diagnostic::AdministrativeTerminal;
use evidence_exec::{CommandRoute, CommandSpec, SandboxCpuLimit, SandboxFilesystemLimit};
use sim_codec_binary::{
    BinaryFrameLane, DecodeLimits, decode_canonical_located_tree_frame_with_limits,
};
use sim_kernel::{CodecId, Datum, Symbol};
use std::{ffi::OsStr, io, path::Path};

const SERVICE_FIELDS: [&str; 4] = ["unit", "invocation", "status", "command"];

/// A terminal status is the canonical decimal text of one `u8`.
///
/// Prose such as `ok` or `success`, and a padded form such as `00`, is not a status.
pub(crate) fn canonical_exit_status(status: &str) -> bool {
    match status.parse::<u8>() {
        Ok(value) => value.to_string() == status,
        Err(_) => false,
    }
}

/// Decodes the installed job and the delivered service, then requires the
/// service command's program, decoded argv, replay policy, environment,
/// output contract, checkout, cleanup contract, stdin, guest paths,
/// sandbox launcher, control requirements, CPU accounting scope, and
/// sandbox limits to be the request's, and the service unit route to be
/// the retained terminal.
///
/// # Errors
/// Refuses a command mismatch, a different replay policy, a different
/// environment, a different output contract, a different checkout, a
/// different cleanup contract, a missing or different stdin, a host path
/// in the guest namespace, a different scope or quota owner, a prose
/// status, or a different terminal route.
pub(crate) fn require_delivered_service(
    request: &[u8],
    service: &[u8],
    terminal: &AdministrativeTerminal,
) -> io::Result<()> {
    let selection = JobSelection::decode(request)?;
    let delivered = delivered_command(service, terminal)?;
    if selection.command.program().as_str() != delivered.program().as_str()
        || selection.command.root().as_str() != delivered.root().as_str()
    {
        return Err(invalid(
            "delivered service command differs from the serialized request",
        ));
    }
    let requested = selection
        .command
        .invocation()
        .argv()
        .map_err(|error| invalid(error.to_string()))?;
    let actual = delivered
        .invocation()
        .argv()
        .map_err(|error| invalid(error.to_string()))?;
    if requested != actual {
        return Err(invalid(
            "delivered service argv differs from the serialized request",
        ));
    }
    if selection.command.replay() != delivered.replay() {
        return Err(invalid(
            "delivered service replay differs from the serialized request",
        ));
    }
    if selection.command.environment() != delivered.environment() {
        return Err(invalid(
            "delivered service environment differs from the serialized request",
        ));
    }
    if selection.command.outputs() != delivered.outputs() {
        return Err(invalid(
            "delivered service output contract differs from the serialized request",
        ));
    }
    // A coherent checkout also names its working root as disposable scratch
    // and declares a read-only source. Compare the checkout first so that
    // substitution is refused as a checkout difference.
    if selection.command.checkout() != delivered.checkout() {
        return Err(invalid(
            "delivered service checkout differs from the serialized request",
        ));
    }
    if selection.command.cleanup() != delivered.cleanup() {
        return Err(invalid(
            "delivered service cleanup differs from the serialized request",
        ));
    }
    require_stdin(&selection.command, &delivered)?;
    require_guest_paths(&selection, &delivered)?;
    require_scope_and_quota(&selection.command, &delivered)
}

fn require_scope_and_quota(requested: &CommandSpec, delivered: &CommandSpec) -> io::Result<()> {
    let (
        CommandRoute::Sandbox {
            launcher: requested_launcher,
            policy: requested_policy,
        },
        CommandRoute::Sandbox {
            launcher: delivered_launcher,
            policy: delivered_policy,
        },
    ) = (requested.route(), delivered.route())
    else {
        return Err(invalid(
            "delivered service scope differs from the serialized request",
        ));
    };
    if requested_launcher != delivered_launcher
        || requested_policy.requirements() != delivered_policy.requirements()
    {
        return Err(invalid(
            "delivered service scope differs from the serialized request",
        ));
    }
    let requested_limits = requested_policy.limits();
    let delivered_limits = delivered_policy.limits();
    if cpu_is_rate(&requested_limits.cpu) != cpu_is_rate(&delivered_limits.cpu) {
        return Err(invalid(
            "delivered service scope differs from the serialized request",
        ));
    }
    if quota_is_allocated(&requested_limits.filesystem)
        != quota_is_allocated(&delivered_limits.filesystem)
    {
        return Err(invalid(
            "delivered service quota owner differs from the serialized request",
        ));
    }
    if requested_limits != delivered_limits {
        return Err(invalid(
            "delivered service quota differs from the serialized request",
        ));
    }
    Ok(())
}

fn cpu_is_rate(limit: &SandboxCpuLimit) -> bool {
    matches!(limit, SandboxCpuLimit::Rate { .. })
}

fn quota_is_allocated(limit: &SandboxFilesystemLimit) -> bool {
    matches!(limit, SandboxFilesystemLimit::Allocated { .. })
}

fn require_stdin(requested: &CommandSpec, delivered: &CommandSpec) -> io::Result<()> {
    if requested.budget().stdin == delivered.budget().stdin {
        return Ok(());
    }
    if requested.budget().stdin.is_some() && delivered.budget().stdin.is_none() {
        return Err(invalid("delivered service is missing declared stdin"));
    }
    Err(invalid(
        "delivered service stdin differs from the serialized request",
    ))
}

fn require_guest_paths(selection: &JobSelection, delivered: &CommandSpec) -> io::Result<()> {
    let requested = resource_view(&selection.command);
    let actual = resource_view(delivered);
    if requested == actual {
        return Ok(());
    }
    let host_in_guest = delivered.resources().iter().any(|resource| {
        selection.sources.values().any(|host| {
            host.as_os_str() == OsStr::new(resource.guest_path.as_str())
                && selection
                    .command
                    .resources()
                    .iter()
                    .all(|original| Path::new(&original.guest_path) != host.as_path())
        })
    });
    if host_in_guest {
        return Err(invalid(
            "delivered service places a host path in the guest namespace",
        ));
    }
    Err(invalid(
        "delivered service paths differ from the serialized request",
    ))
}

fn resource_view(command: &CommandSpec) -> Vec<(&str, &str, evidence_exec::ResourceAccess)> {
    command
        .resources()
        .iter()
        .map(|resource| {
            (
                resource.source.as_str(),
                resource.guest_path.as_str(),
                resource.access,
            )
        })
        .collect()
}

fn delivered_command(bytes: &[u8], terminal: &AdministrativeTerminal) -> io::Result<CommandSpec> {
    let value = decode_service(bytes)?;
    let fields = service_fields(&value)?;
    let unit = text(fields, "unit")?;
    let invocation = text(fields, "invocation")?;
    let status = text(fields, "status")?;
    if !canonical_exit_status(status) {
        return Err(invalid("delivered service status is prose"));
    }
    if unit != terminal.unit() || invocation != terminal.invocation() || status != terminal.status()
    {
        return Err(invalid("delivered service terminal route differs"));
    }
    CommandSpec::from_datum(field(fields, "command")?).map_err(|error| invalid(error.to_string()))
}

fn decode_service(bytes: &[u8]) -> io::Result<Datum> {
    let (_, tree) = decode_canonical_located_tree_frame_with_limits(
        CodecId(0),
        bytes,
        BinaryFrameLane::Bare,
        DecodeLimits {
            max_frame_bytes: 128 * 1024,
            max_string_bytes: 4096,
            max_blob_bytes: 16 * 1024,
            max_table_entries: 256,
            max_expr_nodes: 4096,
            max_depth: 32,
            max_trivia_items: 0,
        },
    )
    .map_err(|error| invalid(error.to_string()))?;
    Datum::try_from(tree.expr).map_err(|error| invalid(error.to_string()))
}

fn service_fields(value: &Datum) -> io::Result<&[(Symbol, Datum)]> {
    let Datum::Node { tag, fields } = value else {
        return Err(invalid("delivered service is not a node"));
    };
    if tag != &Symbol::qualified("local-check", "delivered-service-v1")
        || fields.len() != SERVICE_FIELDS.len()
    {
        return Err(invalid("delivered service schema differs"));
    }
    for name in SERVICE_FIELDS {
        field(fields, name)?;
    }
    Ok(fields)
}

fn field<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> io::Result<&'a Datum> {
    let mut matches = fields.iter().filter(|(key, _)| key == &Symbol::new(name));
    let value = &matches
        .next()
        .ok_or_else(|| invalid("delivered service field absent"))?
        .1;
    if matches.next().is_some() {
        return Err(invalid("delivered service field duplicated"));
    }
    Ok(value)
}

fn text<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> io::Result<&'a str> {
    match field(fields, name)? {
        Datum::String(value) if !value.is_empty() && value.len() <= 255 => Ok(value),
        _ => Err(invalid("delivered service field differs")),
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) const OBSERVER_UNIT: &str = "observer.service";
#[cfg(any(test, feature = "test-support"))]
pub(crate) const OBSERVER_INVOCATION: &str = "22222222222222222222222222222222";

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn matching_frames() -> (Vec<u8>, Vec<u8>) {
    let (job, command, _) = crate::administrative_installation::test_lifecycle_job(
        evidence_exec::OutputContract::new([0], vec![]).unwrap(),
    );
    (job, service_frame(&command, "0"))
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_argument(argument: &str) -> Vec<u8> {
    service_frame(&delivery(argument, None, true), "0")
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_without_stdin() -> Vec<u8> {
    service_frame(&delivery("--version", None, false), "0")
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_host_guest_path() -> Vec<u8> {
    service_frame(
        &delivery(
            "--version",
            Some((
                "imported",
                crate::administrative_installation::job_fixture::HOST_SOURCE,
            )),
            true,
        ),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_status(status: &str) -> Vec<u8> {
    service_frame(&delivery("--version", None, true), status)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_per_process_cpu() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["route", "limits", "cpu"]) = Datum::Node {
                tag: Symbol::qualified("local-check", "cpu-per-process-time-v1"),
                fields: vec![(Symbol::new("seconds"), u64_number(1))],
            };
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_logical_quota() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["route", "limits", "filesystem"]) = Datum::Node {
                tag: Symbol::qualified("local-check", "filesystem-logical-tree-v1"),
                fields: vec![
                    (Symbol::new("entries"), u64_number(8192)),
                    (Symbol::new("logical-bytes"), u64_number(536_870_912)),
                ],
            };
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_idempotent_replay() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["replay"]) =
                Datum::Symbol(Symbol::qualified("operation", "idempotent"));
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_different_environment() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["environment", "bindings"]) = Datum::Map(vec![(
                Datum::String("SIM_MARKER".into()),
                crate::boot_data::node(
                    "literal-v1",
                    vec![("value", Datum::String("present".into()))],
                ),
            )]);
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_different_exit_code() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["outputs", "exit-codes"]) =
                Datum::Set(vec![Datum::Number(sim_kernel::NumberLiteral {
                    domain: Symbol::qualified("numbers", "i64"),
                    canonical: "1".into(),
                })]);
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_delivered_checkout() -> Vec<u8> {
    let (_, command, _) = crate::administrative_installation::test_lifecycle_checkout_job(
        evidence_exec::OutputContract::new([0], vec![]).expect("exit code"),
    );
    service_frame(&command, "0")
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_scratch_cleanup() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["cleanup", "scratch-resources"]) =
                Datum::Set(vec![Datum::String("work".into())]);
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_best_effort_memory() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            let requirements = nested_mut(datum, &["route", "requirements"]);
            let Datum::Map(entries) = requirements else {
                panic!("requirements");
            };
            let key = Datum::Symbol(Symbol::qualified("sandbox-control", "memory"));
            let (_, requirement) = entries
                .iter_mut()
                .find(|(entry, _)| entry == &key)
                .expect("memory control");
            *requirement = Datum::Symbol(Symbol::qualified("sandbox-requirement", "best-effort"));
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_larger_stdin_cap() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["route", "limits", "stdin-bytes"]) = u64_number(64);
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_different_launcher() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["route", "launcher"]) =
                Datum::String("platform/sandbox/other".into());
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_different_process_count() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["route", "limits", "process-count"]) = u64_number(8);
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_different_charged_memory() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["route", "limits", "memory", "bytes"]) = u64_number(134_217_728);
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn service_with_smaller_allocated_quota() -> Vec<u8> {
    service_frame(
        &command_with(|datum| {
            *nested_mut(datum, &["route", "limits", "filesystem", "allocated-bytes"]) =
                u64_number(1024);
        }),
        "0",
    )
}

#[cfg(any(test, feature = "test-support"))]
fn command_with(mutate: impl FnOnce(&mut Datum)) -> CommandSpec {
    let mut datum = delivery("--version", None, true).canonical_datum();
    mutate(&mut datum);
    CommandSpec::from_datum(&datum).expect("coherent delivered command")
}

#[cfg(any(test, feature = "test-support"))]
fn nested_mut<'a>(value: &'a mut Datum, path: &[&str]) -> &'a mut Datum {
    let mut current = value;
    for name in path {
        current = field_mut(current, name);
    }
    current
}

#[cfg(any(test, feature = "test-support"))]
fn field_mut<'a>(value: &'a mut Datum, name: &str) -> &'a mut Datum {
    let Datum::Node { fields, .. } = value else {
        panic!("node");
    };
    &mut fields
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new(name))
        .unwrap_or_else(|| panic!("{name}"))
        .1
}

#[cfg(any(test, feature = "test-support"))]
fn u64_number(value: u64) -> Datum {
    Datum::Number(sim_kernel::NumberLiteral {
        domain: Symbol::qualified("numbers", "u64"),
        canonical: value.to_string(),
    })
}

#[cfg(any(test, feature = "test-support"))]
fn delivery(argument: &str, read_only: Option<(&str, &str)>, stdin: bool) -> CommandSpec {
    crate::administrative_installation::job_fixture::delivery_command(argument, read_only, stdin)
}

#[cfg(any(test, feature = "test-support"))]
fn service_frame(command: &CommandSpec, status: &str) -> Vec<u8> {
    let datum = crate::boot_data::node(
        "delivered-service-v1",
        vec![
            ("unit", Datum::String(OBSERVER_UNIT.into())),
            ("invocation", Datum::String(OBSERVER_INVOCATION.into())),
            ("status", Datum::String(status.into())),
            ("command", command.canonical_datum()),
        ],
    );
    sim_codec_binary::encode_frame(&sim_kernel::Expr::from(datum))
        .expect("delivered service frame")
        .0
}
