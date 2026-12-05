// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn binary(line: &str, prefix: &str) -> Result<Datum> {
    let hex = line
        .strip_prefix(prefix)
        .ok_or("native frame label differs")?;
    if hex.len() > native_acceptance_diagnostic::FRAME_BYTES * 2 || !hex.len().is_multiple_of(2) {
        return Err("native frame exceeds bound".into());
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        bytes.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    let (_, tree) = decode_canonical_located_tree_frame_with_limits(
        CodecId(0),
        &bytes,
        BinaryFrameLane::Bare,
        native_acceptance_diagnostic::decode_limits(),
    )?;
    Ok(Datum::try_from(tree.expr)?)
}

fn complete(text: &str) -> Result<Complete> {
    if text.len() > MAX_BYTES || !text.ends_with('\n') || text.contains('\r') {
        return Err("native log is oversized or incomplete".into());
    }
    let mut lines = text.lines();
    let cut_line = lines.next().ok_or("native cut absent")?;
    let cut = binary(cut_line, "SIM_NATIVE_ACCEPTANCE_CUT_BINARY ")?;
    let body = lines.next().ok_or("native observation absent")?;
    let value = binary(body, "SIM_NATIVE_ACCEPTANCE_BINARY ")?;
    if lines.next() != Some("END_SIM_NATIVE_ACCEPTANCE") {
        return Err("native completion absent".into());
    }
    if cut_line
        .len()
        .checked_add(body.len())
        .and_then(|n| n.checked_add("END_SIM_NATIVE_ACCEPTANCE\n".len() + 2))
        .is_none_or(|n| n > AGGREGATE)
    {
        return Err("native aggregate exceeds bound".into());
    }
    let diagnostic = NativeAcceptanceDiagnostic::try_from_datum(&value)?;
    if field(diagnostic.observed().canonical_datum(), "cut")?.canonical_bytes()?
        != cut.canonical_bytes()?
    {
        return Err("cut substitution or qualification claim".into());
    }
    let mut terminal = None;
    for line in lines {
        if terminal.is_some() {
            return Err("trailing data after terminal".into());
        }
        if line.starts_with("SIM_COMPONENT_TERMINAL ") {
            terminal = Some((
                AdministrativeTerminal::parse(line, diagnostic.service())?,
                line.to_owned(),
            ));
        } else if !line.starts_with("sim: ") {
            return Err("unexpected native diagnostic line".into());
        }
    }
    let (terminal, terminal_line) = terminal.ok_or("native terminal absent")?;
    Ok(Complete {
        diagnostic,
        terminal,
        terminal_line,
        body: body.to_owned(),
    })
}

fn incomplete(text: &str, selected_unit: &str, selected_invocation: &str) -> Result<Incomplete> {
    if text.len() > MAX_BYTES
        || text.len() > AGGREGATE
        || !text.ends_with('\n')
        || text.contains('\r')
    {
        return Err("incomplete native log is oversized or truncated".into());
    }
    let mut lines = text.lines();
    let cut = binary(
        lines.next().ok_or("incomplete native cut absent")?,
        "SIM_NATIVE_ACCEPTANCE_CUT_BINARY ",
    )?;
    let mut terminal = None;
    for line in lines {
        if terminal.is_some() {
            return Err("trailing data after incomplete terminal".into());
        }
        if line.starts_with("SIM_COMPONENT_TERMINAL ") {
            terminal = Some(AdministrativeTerminal::parse_selected(
                line,
                selected_unit,
                selected_invocation,
            )?);
        } else if line.starts_with("sim: ") {
            // Human-readable stderr is deliberately excluded from acceptance.
            // The canonical cut, owner journals and terminal tuple carry every
            // classification input; commentary cannot create or alter one.
        } else {
            return Err("unexpected incomplete native diagnostic line".into());
        }
    }
    Ok(Incomplete {
        cut,
        terminal: terminal.ok_or("incomplete native terminal absent")?,
    })
}

fn content_text(id: &sim_kernel::ContentId) -> String {
    format!(
        "{}:{}",
        id.algorithm,
        id.bytes.map(|byte| format!("{byte:02x}")).concat()
    )
}

/// Parses one complete native log as consistency-only data.
///
/// # Errors
/// Refuses malformed, noncanonical, incomplete, unbounded or internally
/// inconsistent diagnostics and terminal correlation.
pub fn read_native_acceptance_consistency(text: &str) -> io::Result<String> {
    let complete = complete(text).map_err(io::Error::other)?;
    Ok(format!(
        "DIAGNOSTIC_CONSISTENCY_ONLY native-authority=false m5-qualified=false checker-join=missing revocation=unknown\n{}\n{}\n",
        complete.terminal_line, complete.body
    ))
}

/// Joins one complete native log to the exact installed job and two independently
/// verified owner snapshots.
///
/// # Errors
/// Refuses any transport, semantic, terminal, startup, operation or independently
/// selected unit/invocation mismatch. Success remains unqualified diagnostic data.
pub fn verify_complete_native_acceptance(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
    selected_unit: &str,
    selected_invocation: &str,
) -> io::Result<VerifiedNativeAcceptance> {
    verify_complete(
        text,
        startup,
        operation,
        installed_job,
        selected_unit,
        selected_invocation,
    )
    .map_err(io::Error::other)
}

/// Joins an injected before-CAS log and installed job to the exact durable
/// pre-final snapshots.
///
/// # Errors
/// Refuses a committed or malformed cut, a startup final-acceptance row, a
/// non-prefix operation journal, and any selected service or terminal mismatch.
pub fn verify_incomplete_before_final_native_acceptance(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
    selected_unit: &str,
    selected_invocation: &str,
) -> io::Result<VerifiedNativeAcceptance> {
    verify_incomplete_before_final(
        text,
        startup,
        operation,
        installed_job,
        selected_unit,
        selected_invocation,
    )
    .map_err(io::Error::other)
}

/// Joins one terminalized before-CAS failure log and installed job to a later
/// observation-only artifact whose raw journal archives are independently
/// reconstructed. The startup archive must include the producer's final
/// diagnostic row even though the operation journal remains at its pre-CAS cut.
///
/// # Errors
/// Refuses an invalid archive, wrong original volume selection, changed quota
/// owner, wrong journal pair, or any existing lifecycle/terminal mismatch.
/// Success remains unqualified evidence for a neutral checker.
pub fn verify_incomplete_before_final_native_acceptance_with_observer(
    text: &str,
    evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
    selected_unit: &str,
    selected_invocation: &str,
) -> io::Result<VerifiedNativeAcceptance> {
    verify_incomplete_with_observer(
        text,
        evidence,
        installed_job,
        selected_unit,
        selected_invocation,
    )
    .map_err(io::Error::other)
}

/// Imports one terminalized before-acknowledgement failure from the exact
/// observer-reconstructed owner journals. The service identity is derived from
/// the producer's verified startup record and joined to its terminal; callers
/// cannot supply a replacement unit or invocation.
///
/// # Errors
/// Refuses a nonterminal, synthetic raw-snapshot-only, before-CAS, released,
/// ambiguous, substituted, wrong-service, or stale-volume record. Success is
/// unqualified evidence for a neutral checker, never execution authority.
pub fn verify_incomplete_before_acknowledgement_native_acceptance_with_observer(
    text: &str,
    evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
) -> io::Result<VerifiedNativeAcceptance> {
    verify_incomplete_before_acknowledgement_with_observer(text, evidence, installed_job)
        .map_err(io::Error::other)
}

fn verify_incomplete_before_acknowledgement_with_observer(
    text: &str,
    evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
) -> Result<VerifiedNativeAcceptance> {
    let [startup, operation] = evidence.archives();
    let startup = startup
        .snapshot()
        .ok_or("before-acknowledgement startup archive is empty")?;
    let operation = operation
        .snapshot()
        .ok_or("before-acknowledgement operation archive is empty")?;
    let original_inputs =
        native_acceptance_diagnostic::terminalized_incomplete_startup_inputs(startup)?;
    let original_configuration = consumed_configuration(&original_inputs)?;
    let original_volume =
        crate::administrative_installation::startup::selected_volume_input(original_configuration)?;
    if original_volume.canonical_bytes()?
        != crate::post_terminal_evidence::volume_selection(evidence.final_volume())?
            .canonical_bytes()?
    {
        return Err("original and post-terminal volume selections differ".into());
    }
    let (installed, terminal, original_cleanup_volume) =
        verify_terminalized_before_acknowledgement_details(
            text,
            startup,
            operation,
            installed_job,
        )?;
    native_acceptance_diagnostic::validate_same_volume(
        &original_cleanup_volume,
        evidence.final_volume(),
    )?;
    verified_acceptance(
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement,
        &AcceptanceInputs {
            record: text.as_bytes(),
            startup,
            operation,
            installed: &installed,
            terminal: &terminal,
            observation: None,
            quota_currentness: Some(evidence.identity()),
            post_terminal_domain: None,
            output_mutation: None,
            manifest_command: None,
            owner_refusal: None,
            post_gate_site: None,
        },
    )
}

/// Imports one native owner refusal from the exact observer-reconstructed
/// owner journals. The owner refused the installed manifest-bound command
/// inside its preparation, before any release: the startup journal carries the
/// typed refusal and the unreleased stop and cleanup, and the operation
/// journal is the five-row control prefix without a preparation.
///
/// # Errors
/// Refuses an untyped or foreign refusal, a refusal whose script is not the
/// installed command's or equals its field, a prepared or released operation,
/// a substituted installed job, service or volume. Success is unqualified
/// evidence for a neutral checker, never execution authority.
pub fn verify_refused_before_release_native_acceptance_with_observer(
    text: &str,
    evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
) -> io::Result<VerifiedNativeAcceptance> {
    verify_refused_before_release_with_observer(text, evidence, installed_job)
        .map_err(io::Error::other)
}

fn verify_refused_before_release_with_observer(
    text: &str,
    evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
) -> Result<VerifiedNativeAcceptance> {
    let [startup, operation] = evidence.archives();
    let startup = startup
        .snapshot()
        .ok_or("refused startup archive is empty")?;
    let operation = operation
        .snapshot()
        .ok_or("refused operation archive is empty")?;
    let original_inputs = native_acceptance_diagnostic::refused_startup_inputs(startup)?;
    let original_volume = crate::administrative_installation::startup::selected_volume_input(
        consumed_configuration(&original_inputs)?,
    )?;
    if original_volume.canonical_bytes()?
        != crate::post_terminal_evidence::volume_selection(evidence.final_volume())?
            .canonical_bytes()?
    {
        return Err("original and post-terminal volume selections differ".into());
    }
    let (installed, terminal, refusal, cleanup_volume) =
        verify_refused_before_release_details(text, startup, operation, installed_job)?;
    native_acceptance_diagnostic::validate_same_volume(&cleanup_volume, evidence.final_volume())?;
    verified_acceptance(
        NativeAcceptanceClass::RefusedBeforeRelease,
        &AcceptanceInputs {
            record: text.as_bytes(),
            startup,
            operation,
            installed: &installed,
            terminal: &terminal,
            observation: None,
            quota_currentness: Some(evidence.identity()),
            post_terminal_domain: None,
            output_mutation: None,
            manifest_command: None,
            owner_refusal: Some(refusal),
            post_gate_site: None,
        },
    )
}

fn verify_refused_before_release_details(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
) -> Result<(
    VerifiedNativeJob,
    AdministrativeTerminal,
    VerifiedOwnerRefusal,
    Datum,
)> {
    let complete = complete(text)?;
    if complete.terminal.result() != "exit-code"
        || complete.terminal.code() != "exited"
        || complete.terminal.status() != "2"
    {
        return Err("refused-before-release terminal outcome differs".into());
    }
    let refused = native_acceptance_diagnostic::validate_refused_startup_snapshot(
        startup,
        &complete.diagnostic,
    )?;
    if complete.terminal.unit() != refused.service.unit()
        || complete.terminal.invocation() != refused.service.invocation()
    {
        return Err("producer service and terminal identity differ".into());
    }
    let destination = native_acceptance_diagnostic::validate_refused_lifecycle(
        operation,
        &refused.inputs,
        &refused.prepared,
    )?;
    if destination.canonical_bytes()? != refused.destination.canonical_bytes()? {
        return Err("refused startup and operation destinations differ".into());
    }
    let lifecycles = project_verified_lifecycle_records(operation)?;
    let [lifecycle] = lifecycles.values().collect::<Vec<_>>()[..] else {
        return Err("refused acceptance must contain exactly one lifecycle".into());
    };
    let installed = validate_installed_job(
        installed_job,
        &native_acceptance_diagnostic::refused_installed_job_claim(startup)?,
        lifecycle,
        startup,
    )?;
    let selection = installed
        .command()
        .manifest()
        .ok_or("refused installed command is not manifest-bound")?;
    if !installed.command().checkout().is_empty() {
        // The owner proves the manifest before any checkout write, so a
        // refused command never entered its checkout; a refusal of a
        // checkout-declaring command has no such proof here and is refused.
        return Err("refused installed command declares a checkout".into());
    }
    let facts = native_acceptance_diagnostic::validate_owner_refusal(
        &refused.refusal,
        installed.command(),
    )?;
    let refusal = VerifiedOwnerRefusal {
        name: selection.name.clone(),
        field: selection.field.clone(),
        manifest: facts.manifest,
        field_content: facts.field,
        script: facts.script,
    };
    Ok((
        installed,
        complete.terminal,
        refusal,
        refused.cleanup_volume,
    ))
}

/// Imports one released post-gate failure from the exact observer-
/// reconstructed owner journals. The startup journal carries the native
/// observation of the site's real disposition; the operation journal is the
/// complete ten-row lifecycle whose one release is the cut's release, whose
/// receipt is the performer's unknown-sandbox refusal naming the site's
/// error, and whose outcome is uncertain after an unavailable observation.
///
/// # Errors
/// Refuses another site's control, a masked or foreign cause, an extra or
/// missing stop, retained or missing diagnostics for the site, a substituted
/// release, preparation, installed job, service or volume, and any other
/// lifecycle shape. Success is unqualified evidence, never authority.
pub fn verify_released_error_disposed_native_acceptance_with_observer(
    text: &str,
    evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
) -> io::Result<VerifiedNativeAcceptance> {
    verify_released_error_disposed_with_observer(text, evidence, installed_job)
        .map_err(io::Error::other)
}

fn verify_released_error_disposed_with_observer(
    text: &str,
    evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
) -> Result<VerifiedNativeAcceptance> {
    let [startup, operation] = evidence.archives();
    let startup = startup
        .snapshot()
        .ok_or("released-error startup archive is empty")?;
    let operation = operation
        .snapshot()
        .ok_or("released-error operation archive is empty")?;
    let original_inputs = native_acceptance_diagnostic::released_error_startup_inputs(startup)?;
    let original_volume = crate::administrative_installation::startup::selected_volume_input(
        consumed_configuration(&original_inputs)?,
    )?;
    if original_volume.canonical_bytes()?
        != crate::post_terminal_evidence::volume_selection(evidence.final_volume())?
            .canonical_bytes()?
    {
        return Err("original and post-terminal volume selections differ".into());
    }
    let (installed, terminal, site, cleanup_volume) =
        verify_released_error_disposed_details(text, startup, operation, installed_job)?;
    native_acceptance_diagnostic::validate_same_volume(&cleanup_volume, evidence.final_volume())?;
    verified_acceptance(
        NativeAcceptanceClass::ReleasedErrorDisposed,
        &AcceptanceInputs {
            record: text.as_bytes(),
            startup,
            operation,
            installed: &installed,
            terminal: &terminal,
            observation: None,
            quota_currentness: Some(evidence.identity()),
            post_terminal_domain: None,
            output_mutation: None,
            manifest_command: None,
            owner_refusal: None,
            post_gate_site: Some(site),
        },
    )
}

fn verify_released_error_disposed_details(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
) -> Result<(
    VerifiedNativeJob,
    AdministrativeTerminal,
    &'static str,
    Datum,
)> {
    let complete = complete(text)?;
    if complete.terminal.result() != "exit-code"
        || complete.terminal.code() != "exited"
        || complete.terminal.status() != "2"
    {
        return Err("released-error terminal outcome differs".into());
    }
    let released = native_acceptance_diagnostic::validate_released_error_startup_snapshot(
        startup,
        &complete.diagnostic,
    )?;
    if complete.terminal.unit() != released.service.unit()
        || complete.terminal.invocation() != released.service.invocation()
    {
        return Err("producer service and terminal identity differ".into());
    }
    if operation.entries().len() != 10 {
        return Err("released-error lifecycle is not the complete ten-row journal".into());
    }
    let lifecycles = project_verified_lifecycle_records(operation)?;
    let [lifecycle] = lifecycles.values().collect::<Vec<_>>()[..] else {
        return Err("released-error acceptance must contain exactly one lifecycle".into());
    };
    let installed = validate_installed_job(
        installed_job,
        &native_acceptance_diagnostic::released_error_installed_job_claim(startup)?,
        lifecycle,
        startup,
    )?;
    let ([reservation], [preparation], [release], [receipt], Some(observation)) = (
        lifecycle.reservations(),
        lifecycle.preparations(),
        lifecycle.releases(),
        lifecycle.receipts(),
        lifecycle.observations().last(),
    ) else {
        return Err("released-error lifecycle shape differs".into());
    };
    let reserved = preparation_record::binding(
        installed.command(),
        "platform/sandbox/ubuntu-bwrap",
        reservation.destination(),
    )
    .ok_or("released-error reservation envelope differs")?;
    let prepared = preparation_record::binding(
        installed.command(),
        "platform/sandbox/ubuntu-bwrap",
        preparation.binding(),
    )
    .ok_or("released-error preparation envelope differs")?;
    if reserved.canonical_bytes()? != released.destination.canonical_bytes()?
        || prepared.canonical_bytes()? != released.prepared.canonical_bytes()?
        || release.canonical_datum().canonical_bytes()? != released.release.canonical_bytes()?
        || release.preparation() != preparation.id()
        || receipt.release() != Some(release.id())
    {
        return Err("released-error lifecycle and startup bindings differ".into());
    }
    if !released_error_refusal(receipt.raw(), released.site, released.cause)? {
        return Err("released-error receipt does not name its site's failure".into());
    }
    if !matches!(
        observation.response(),
        PostconditionResponse::Unavailable { .. }
    ) || lifecycle.outcome_observation() != Some(observation.id())
        || !matches!(
            lifecycle.outcome(),
            Some(OperationOutcome::Uncertain {
                last_durable_step: evidence_operation_gate::OperationStep::ObservationPersisted
            })
        )
    {
        return Err("released-error lifecycle outcome is not uncertain".into());
    }
    Ok((
        installed,
        complete.terminal,
        released.site,
        released.cleanup_volume,
    ))
}

/// Whether `detail` is exactly what the site's real branch reports: the
/// disposed gate write or terminal retention with the site's error first and
/// the one physical stop's exact terminal, or the bare publication error
/// after a verified terminal. Nothing may be missing or appended.
/// Whether `raw` is exactly the performer's two-field canonical refusal node
/// naming `site`'s failure with its exact production detail.
fn released_error_refusal(raw: &Datum, site: &str, cause: &str) -> Result<bool> {
    Ok(matches!(raw, Datum::Node { tag, fields }
        if tag == &Symbol::qualified("local-check", "refusal-v1")
            && fields.len() == 2
            && fields.iter().any(|(name, _)| name == &Symbol::new("stage"))
            && fields.iter().any(|(name, _)| name == &Symbol::new("detail")))
        && field(raw, "stage")? == &Datum::String("sandbox unknown".into())
        && matches!(field(raw, "detail")?, Datum::String(detail)
            if released_error_receipt_detail(site, cause, detail)))
}

fn released_error_receipt_detail(site: &str, cause: &str, detail: &str) -> bool {
    use self::preparation_record::STOPPED_TERMINAL;
    use self::preparation_record::{DISPOSED, GATE_WRITE_FAILED, RETENTION_FAILED};
    let context = match site {
        "gate-release" => GATE_WRITE_FAILED,
        "capture-start" | "projection-final-image" => RETENTION_FAILED,
        "diagnostic-publication" => return detail == cause,
        _ => return false,
    };
    detail == format!("{context}: {cause}{DISPOSED}{STOPPED_TERMINAL}")
}

fn verify_terminalized_before_acknowledgement_details(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
) -> Result<(VerifiedNativeJob, AdministrativeTerminal, Datum)> {
    let complete = complete(text)?;
    if complete.terminal.result() != "exit-code"
        || complete.terminal.code() != "exited"
        || complete.terminal.status() != "2"
    {
        return Err("incomplete before-acknowledgement terminal outcome differs".into());
    }
    let AcceptanceObservation::Lifecycle(diagnostic_lifecycle) = complete.diagnostic.observed()
    else {
        return Err("operation lifecycle observation absent".into());
    };
    let diagnostic_cut = field(diagnostic_lifecycle.canonical_datum(), "cut")?;
    let inputs = native_acceptance_diagnostic::terminalized_incomplete_startup_inputs(startup)?;
    let destination =
        native_acceptance_diagnostic::validate_incomplete_lifecycle_before_acknowledgement(
            diagnostic_cut,
            operation,
            &inputs,
        )?;
    let lifecycles = project_verified_lifecycle_records(operation)?;
    let lifecycle = lifecycles
        .values()
        .next()
        .ok_or("before-acknowledgement lifecycle record absent")?;
    if lifecycles.len() != 1 {
        return Err("before-acknowledgement acceptance must contain exactly one lifecycle".into());
    }
    let (_inputs, service, cleanup_volume) =
        native_acceptance_diagnostic::validate_terminalized_before_acknowledgement_startup_snapshot(
            startup,
            &complete.diagnostic,
            &destination,
            field(diagnostic_cut, "native-preparation")?,
        )?;
    let installed = validate_installed_job(
        installed_job,
        &native_acceptance_diagnostic::terminalized_incomplete_installed_job_claim(startup)?,
        lifecycle,
        startup,
    )?;
    if complete.terminal.unit() != service.unit()
        || complete.terminal.invocation() != service.invocation()
    {
        return Err("producer service and terminal identity differ".into());
    }
    let expected = native_acceptance_diagnostic::lifecycle_journal_datum(operation)?;
    if expected.canonical_bytes()?
        != diagnostic_lifecycle
            .operation_journal()?
            .canonical_bytes()?
    {
        return Err("operation snapshot and diagnostic projection differ".into());
    }
    Ok((installed, complete.terminal, cleanup_volume))
}
