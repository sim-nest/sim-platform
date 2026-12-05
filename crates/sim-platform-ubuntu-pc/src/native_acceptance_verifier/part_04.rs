// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// A pinned job's approved content must be exactly what the native
/// preparation executed: the prepared program digest equals the job's program
/// pin, and every read-only resource's prepared dependency manifest hashes to
/// the job's manifest pin for that resource (Codex R7 H1). An unpinned job
/// carries no pins and is reported as such by `content-pins`.
fn content_pins_are_the_prepared_images(
    selection: &crate::administrative_installation::JobSelection,
    images: &Datum,
    program: &Datum,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let Some(program_pin) = selection.program_sha256 else {
        return Ok(());
    };
    let differs = || "prepared images differ from the installed content pins";
    if field(program, "sha256")? != &Datum::Bytes(program_pin.to_vec()) {
        return Err(differs().into());
    }
    let Datum::Vector(dependencies) = field(images, "dependencies")? else {
        return Err(differs().into());
    };
    let read_only = selection
        .command
        .resources()
        .iter()
        .filter(|resource| resource.access == evidence_exec::ResourceAccess::ReadOnly)
        .collect::<Vec<_>>();
    if dependencies.len() != read_only.len() {
        return Err(differs().into());
    }
    for resource in read_only {
        let pin = selection
            .source_tree_limits
            .get(&resource.source)
            .and_then(|limits| limits.manifest_sha256())
            .ok_or_else(differs)?;
        let mut matching = dependencies.iter().filter(|dependency| {
            matches!(dependency, Datum::Vector(parts)
                if parts.first() == Some(&Datum::String(resource.guest_path.clone())))
        });
        let (Some(Datum::Vector(parts)), None) = (matching.next(), matching.next()) else {
            return Err(differs().into());
        };
        let [_, manifest] = parts.as_slice() else {
            return Err(differs().into());
        };
        if <[u8; 32]>::from(Sha256::digest(manifest.canonical_bytes()?)) != pin {
            return Err(differs().into());
        }
    }
    Ok(())
}

fn content_pins_datum(selection: &crate::administrative_installation::JobSelection) -> Datum {
    let Some(program) = selection.program_sha256 else {
        return Datum::Nil;
    };
    let inputs = selection
        .source_tree_limits
        .iter()
        .filter_map(|(source, limits)| {
            limits.manifest_sha256().map(|pin| {
                Datum::Vector(vec![
                    Datum::String(source.clone()),
                    Datum::String(
                        match limits.custody() {
                            crate::administrative_installation::ReadOnlyTreeCustody::Retained => {
                                "retained"
                            }
                            crate::administrative_installation::ReadOnlyTreeCustody::Measured => {
                                "measured"
                            }
                        }
                        .into(),
                    ),
                    Datum::Bytes(pin.to_vec()),
                ])
            })
        })
        .collect();
    Datum::Node {
        tag: Symbol::qualified("local-check", "installed-content-pins-v1"),
        fields: vec![
            (
                Symbol::new("program-sha256"),
                Datum::Bytes(program.to_vec()),
            ),
            (Symbol::new("inputs"), Datum::Vector(inputs)),
        ],
    }
}

fn validate_installed_job(
    bytes: &[u8],
    claim: &(sim_kernel::ContentId, evidence_exec::CommandId, u32),
    lifecycle: &OperationLifecycleRecord,
    startup: &VerifiedSnapshot,
) -> Result<VerifiedNativeJob> {
    let identity = Datum::Bytes(bytes.to_vec()).content_id()?;
    let selection = crate::administrative_installation::JobSelection::decode(bytes)?;
    if identity != claim.0 || selection.command.id() != &claim.1 || selection.uid != claim.2 {
        return Err("installed job identity, command or workload uid differs".into());
    }
    let intent = lifecycle.intent();
    let request = LocalCheckRequest::from_datum(intent.target())?;
    let contract = OutputContract::from_datum(intent.intended_result())?;
    if selection.request != request || selection.command.outputs() != &contract {
        return Err("installed job operation selection differs from lifecycle intent".into());
    }
    let [lease] = lifecycle.leases() else {
        return Err("installed job lifecycle must contain exactly one lease".into());
    };
    let expected_span = selection
        .lease_ms
        .checked_mul(1_000_000)
        .ok_or("installed job lease span overflows")?;
    if lease.expires_at().checked_sub(lease.acquired_at()) != Some(expected_span) {
        return Err("installed job lease differs from lifecycle lease".into());
    }
    provider_is_the_installed_job(lifecycle, &selection, startup)?;
    let lease = lease.canonical_datum();
    let native_inputs = verified_native_inputs(&identity, &selection, &lease);
    native_inputs.content_id()?;
    Ok(VerifiedNativeJob {
        identity,
        command: selection.command,
        uid: selection.uid,
        request,
        contract,
        lease,
        native_inputs,
    })
}

fn verify_incomplete_before_final(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
    selected_unit: &str,
    selected_invocation: &str,
) -> Result<VerifiedNativeAcceptance> {
    let (installed, terminal, _) = verify_incomplete_before_final_details(
        text,
        startup,
        operation,
        installed_job,
        selected_unit,
        selected_invocation,
    )?;
    verified_acceptance(
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeCas,
        &AcceptanceInputs {
            record: text.as_bytes(),
            startup,
            operation,
            installed: &installed,
            terminal: &terminal,
            observation: None,
            quota_currentness: None,
            post_terminal_domain: None,
            output_mutation: None,
            manifest_command: None,
            owner_refusal: None,
            post_gate_site: None,
        },
    )
}

fn verify_incomplete_before_final_details(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
    selected_unit: &str,
    selected_invocation: &str,
) -> Result<(VerifiedNativeJob, AdministrativeTerminal, Datum)> {
    let incomplete = incomplete(text, selected_unit, selected_invocation)?;
    if incomplete.terminal.result() != "exit-code"
        || incomplete.terminal.code() != "exited"
        || incomplete.terminal.status() != "2"
    {
        return Err("incomplete before-CAS terminal outcome differs".into());
    }
    let inputs = native_acceptance_diagnostic::incomplete_startup_inputs(startup)?;
    let destination = native_acceptance_diagnostic::validate_incomplete_lifecycle_before_final(
        &incomplete.cut,
        operation,
        &inputs,
    )?;
    let lifecycles = project_verified_lifecycle_records(operation)?;
    let lifecycle = lifecycles
        .values()
        .next()
        .ok_or("incomplete lifecycle record absent")?;
    if lifecycles.len() != 1 {
        return Err("incomplete acceptance must contain exactly one lifecycle".into());
    }
    let (_inputs, service, cleanup_volume) =
        native_acceptance_diagnostic::validate_incomplete_startup_snapshot(
            startup,
            &destination,
            field(&incomplete.cut, "native-preparation")?,
        )?;
    let installed = validate_installed_job(
        installed_job,
        &native_acceptance_diagnostic::incomplete_installed_job_claim(startup)?,
        lifecycle,
        startup,
    )?;
    if service.unit() != selected_unit || service.invocation() != selected_invocation {
        return Err("incomplete startup service and selected terminal differ".into());
    }
    Ok((installed, incomplete.terminal, cleanup_volume))
}

fn require_terminal_observation(
    observation: &VerifiedObservation,
    captured_wait_status: Option<i32>,
    diagnostic_outcome: native_acceptance_diagnostic::CompletedOutcome,
) -> Result<()> {
    let observed_wait_status = match observation.class {
        VerifiedObservationClass::Satisfied if observation.exit == Some(0) => Some(0),
        VerifiedObservationClass::Diverged
            if observation
                .exit
                .is_some_and(|exit| (1..=i32::from(u8::MAX)).contains(&exit)) =>
        {
            Some(
                observation
                    .exit
                    .expect("checked above")
                    .checked_shl(8)
                    .ok_or("observed exit does not fit a Linux wait status")?,
            )
        }
        VerifiedObservationClass::StoppedAfterTimeout
        | VerifiedObservationClass::StoppedAfterCancellation
            if observation.exit.is_none() && captured_wait_status.is_none() =>
        {
            None
        }
        _ => return Err("completed observation has an unsupported terminal exit".into()),
    };
    if captured_wait_status != observed_wait_status
        || diagnostic_outcome.raw_wait_status() != observed_wait_status
    {
        return Err("startup payload status and lifecycle observation exit differ".into());
    }
    match (diagnostic_outcome, observation.class) {
        (
            native_acceptance_diagnostic::CompletedOutcome::Satisfied,
            VerifiedObservationClass::Satisfied,
        )
        | (
            native_acceptance_diagnostic::CompletedOutcome::Diverged { .. },
            VerifiedObservationClass::Diverged,
        )
        | (
            native_acceptance_diagnostic::CompletedOutcome::StoppedAfterTimeout,
            VerifiedObservationClass::StoppedAfterTimeout,
        )
        | (
            native_acceptance_diagnostic::CompletedOutcome::StoppedAfterCancellation,
            VerifiedObservationClass::StoppedAfterCancellation,
        ) => {}
        _ => return Err("startup and lifecycle terminal classes differ".into()),
    }
    Ok(())
}

fn verify_complete(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
    selected_unit: &str,
    selected_invocation: &str,
) -> Result<VerifiedNativeAcceptance> {
    let complete = complete(text)?;
    if complete.terminal.unit() != selected_unit
        || complete.terminal.invocation() != selected_invocation
    {
        return Err("independently selected terminal identity differs".into());
    }
    let lifecycles = project_verified_lifecycle_records(operation)?;
    if lifecycles.len() != 1 {
        return Err("native acceptance must contain exactly one lifecycle".into());
    }
    let lifecycle_record = lifecycles
        .values()
        .next()
        .ok_or("native acceptance lifecycle absent")?;
    let installed = validate_installed_job(
        installed_job,
        &native_acceptance_diagnostic::complete_installed_job_claim(startup)?,
        lifecycle_record,
        startup,
    )?;
    let observation = validate_local_check_observation(lifecycle_record, &installed)?;
    let (captured_wait_status, diagnostic_outcome, post_terminal_domain) =
        native_acceptance_diagnostic::validate_complete_startup_snapshot(
            startup,
            &complete.diagnostic,
        )?;
    require_terminal_observation(&observation, captured_wait_status, diagnostic_outcome)?;
    let AcceptanceObservation::Lifecycle(lifecycle) = complete.diagnostic.observed() else {
        return Err("operation lifecycle observation absent".into());
    };
    let expected = native_acceptance_diagnostic::lifecycle_journal_datum(operation)?;
    if expected.canonical_bytes()? != lifecycle.operation_journal()?.canonical_bytes()? {
        return Err("operation snapshot and diagnostic projection differ".into());
    }
    let phase = match field(lifecycle.lifecycle_state()?, "phase")? {
        Datum::String(value) => value.as_str(),
        _ => return Err("lifecycle phase absent".into()),
    };
    let class = match (
        phase,
        observation.class,
        complete.terminal.result(),
        complete.terminal.code(),
        complete.terminal.status(),
    ) {
        ("observe", VerifiedObservationClass::Satisfied, "success", "exited", "0") => {
            NativeAcceptanceClass::CompletedSuccess
        }
        ("observe", VerifiedObservationClass::Diverged, "exit-code", "exited", "2") => {
            NativeAcceptanceClass::CompletedDiverged
        }
        ("observe", VerifiedObservationClass::StoppedAfterTimeout, "exit-code", "exited", "2")
            if post_terminal_domain.is_some() =>
        {
            NativeAcceptanceClass::StoppedAfterTimeout
        }
        (
            "observe",
            VerifiedObservationClass::StoppedAfterCancellation,
            "exit-code",
            "exited",
            "2",
        ) if post_terminal_domain.is_some() => NativeAcceptanceClass::StoppedAfterCancellation,
        _ => return Err("lifecycle phase and terminal outcome differ".into()),
    };
    verified_acceptance(
        class,
        &AcceptanceInputs {
            record: text.as_bytes(),
            startup,
            operation,
            installed: &installed,
            terminal: &complete.terminal,
            observation: Some(&observation),
            quota_currentness: None,
            post_terminal_domain: post_terminal_domain.as_ref(),
            output_mutation: verified_output_mutation(startup, installed.command())?,
            manifest_command: verified_manifest_command(startup, installed.command())?,
            owner_refusal: None,
            post_gate_site: None,
        },
    )
}
