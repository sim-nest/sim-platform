// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

pub(crate) fn validate_complete_startup_snapshot(
    snapshot: &VerifiedSnapshot,
    diagnostic: &NativeAcceptanceDiagnostic,
) -> Result<(Option<i32>, lifecycle::CompletedOutcome, Option<Datum>)> {
    let (payloads, controller) = layout(snapshot, COMPLETE_SUFFIX)?;
    let startup = startup_of(&payloads, payloads[14])?;
    if !same(startup.inputs, diagnostic.inputs())? {
        return Err(super::invalid("startup final input binding differs"));
    }
    if !same(
        startup.service.canonical_datum(),
        diagnostic.service().canonical_datum(),
    )? {
        return Err(super::invalid("startup final service binding differs"));
    }
    if snapshot.entries().last() != Some(diagnostic.entry()) {
        return Err(super::invalid(
            "startup final journal-entry binding differs",
        ));
    }
    if !same(payloads[19], diagnostic.observed().canonical_datum())? {
        return Err(super::invalid("startup final observation binding differs"));
    }
    let AcceptanceObservation::Lifecycle(lifecycle) = diagnostic.observed() else {
        return Err(super::invalid("startup lifecycle observation absent"));
    };
    let final_value = lifecycle.canonical_datum();
    if !same(
        startup.prepared,
        field(field(final_value, "cut")?, "native-preparation")?,
    )? {
        return Err(super::invalid(
            "startup and operation native preparations differ",
        ));
    }
    let completed = lifecycle::validate_completed(
        field(final_value, "cut")?,
        field(final_value, "lifecycle")?,
        field(final_value, "cleanup")?,
        field(final_value, "positive")?,
        field(final_value, "canary")?,
        startup.inputs,
    )
    .map_err(|error| super::invalid(error.to_string()))?;
    // An installed build controller is present exactly when the operation
    // stopped after its cancellation (G2), and it witnesses that cancellation.
    let (request, cancellation) =
        lifecycle::request_and_cancellation(field(final_value, "lifecycle")?)
            .map_err(|error| super::invalid(error.to_string()))?;
    let cancelled = completed.outcome() == lifecycle::CompletedOutcome::StoppedAfterCancellation;
    match &controller {
        Some(controller) if cancelled => {
            validate_controller_rows(
                controller,
                &payloads,
                &startup.service,
                &request,
                cancellation.as_ref(),
            )?;
        }
        None if !cancelled => {}
        _ => {
            return Err(super::invalid(
                "installed build controller and stop after cancellation differ",
            ));
        }
    }
    let capture = capture(
        payloads[15],
        CaptureExpectation::Completed(completed.outcome()),
    )?;
    validate_completed_capture(&capture, final_value, &completed)?;
    if !same(payloads[16], startup.destination)?
        || !same(payloads[17], startup.canary)?
        || !settled(payloads[18], field(final_value, "cleanup")?)?
        || !same(
            field(field(final_value, "canary")?, "before")?,
            payloads[17],
        )?
    {
        return Err(super::invalid("startup cleanup/canary closure differs"));
    }
    let cleanup_domain = lifecycle::cleanup(payloads[18], startup.destination)
        .map_err(|error| super::invalid(error.to_string()))?;
    if let Some(domain) = cleanup_domain {
        terminal_domain(domain, startup.inputs, field(payloads[10], "domain")?)?;
    }
    validate_same_volume_owner(payloads[6], field(payloads[18], "volume")?)?;
    Ok((
        capture.raw_wait_status,
        completed.outcome(),
        cleanup_domain.cloned(),
    ))
}

fn validate_completed_capture(
    capture: &Capture<'_>,
    final_value: &Datum,
    completed: &lifecycle::CompletedResult,
) -> Result<()> {
    let positive = exact_node(
        field(final_value, "positive")?,
        "native-acknowledgement-control-v1",
        &["verified-outcome", "stdout", "stderr"],
    )?;
    if let Some(captured) = capture.output {
        if !same(field(captured, "stdout")?, field(positive, "stdout")?)?
            || !same(field(captured, "stderr")?, field(positive, "stderr")?)?
        {
            return Err(super::invalid("startup capture and accepted output differ"));
        }
    } else {
        let prefixes = capture
            .observed_prefixes
            .ok_or_else(|| super::invalid("stopped startup prefixes absent"))?;
        let execution = completed
            .stopped_execution()
            .ok_or_else(|| super::invalid("stopped lifecycle execution absent"))?;
        let diagnostics = exact_node(
            field(execution, "diagnostics")?,
            "native-stopped-diagnostics-v2",
            &[
                "cause",
                "observed-prefixes",
                "stop-record",
                "completion-qualified",
            ],
        )?;
        super::validate_stop_record(field(diagnostics, "stop-record")?)?;
        if !same(prefixes, field(diagnostics, "observed-prefixes")?)?
            || !same(field(prefixes, "stdout")?, field(positive, "stdout")?)?
            || !same(field(prefixes, "stderr")?, field(positive, "stderr")?)?
        {
            return Err(super::invalid(
                "startup, lifecycle and accepted stopped prefixes differ",
            ));
        }
    }
    Ok(())
}

fn validate_incomplete_startup_rows(
    payloads: &[&Datum],
    startup: &Startup<'_>,
    operation_destination: &Datum,
    operation_preparation: &Datum,
    phase: IncompletePhase,
) -> Result<Datum> {
    if !same(startup.destination, operation_destination)? {
        return Err(super::invalid("startup and operation destinations differ"));
    }
    if !same(startup.prepared, operation_preparation)? {
        return Err(super::invalid(
            "startup and operation native preparations differ",
        ));
    }
    let abandonment = exact_node(
        payloads[15],
        "native-preparation-abandonment-intent-v1",
        &["destination", "failure"],
    )?;
    let failure = exact_node(
        field(abandonment, "failure")?,
        "native-preparation-abandonment-v1",
        &[
            "acknowledgement-owner",
            "cause",
            "preparation",
            "payload-release-attempted",
            "completion-qualified",
        ],
    )?;
    if !same(field(abandonment, "destination")?, startup.destination)?
        || field(failure, "acknowledgement-owner")? != &Datum::String("operation-lifecycle".into())
        || field(failure, "cause")? != &Datum::String(phase.failure_cause().into())
        || !same(field(failure, "preparation")?, startup.prepared)?
        || field(failure, "payload-release-attempted")? != &Datum::Bool(false)
        || field(failure, "completion-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("startup abandonment binding differs"));
    }
    validate_unreleased_disposition(payloads, startup, 15)
}

/// Validates the unreleased stop, cleanup and canary rows that follow the
/// abandonment intent at `abandonment`, and returns the cleanup volume.
fn validate_unreleased_disposition(
    payloads: &[&Datum],
    startup: &Startup<'_>,
    abandonment: usize,
) -> Result<Datum> {
    let stopped = exact_node(
        payloads[abandonment + 1],
        "native-unreleased-stopped-v1",
        &[
            "binding",
            "payload-released",
            "completion-qualified",
            "capture",
        ],
    )?;
    if !same(field(stopped, "binding")?, startup.prepared)?
        || field(stopped, "payload-released")? != &Datum::Bool(false)
        || field(stopped, "completion-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("startup unreleased-stop binding differs"));
    }
    capture(
        field(stopped, "capture")?,
        CaptureExpectation::UnreleasedFailure,
    )?;
    let cleanup = payloads[abandonment + 4];
    if !same(payloads[abandonment + 2], startup.destination)?
        || !same(payloads[abandonment + 3], startup.canary)?
    {
        return Err(super::invalid(
            "startup incomplete cleanup/canary closure differs",
        ));
    }
    let cleanup_domain = lifecycle::cleanup(cleanup, startup.destination)
        .map_err(|error| super::invalid(error.to_string()))?;
    if let Some(domain) = cleanup_domain {
        terminal_domain(domain, startup.inputs, field(payloads[10], "domain")?)?;
    }
    validate_same_volume_owner(payloads[6], field(cleanup, "volume")?)?;
    if startup.invocation.dispatch
        != invocation(field(startup.destination, "invocation")?)?.dispatch
    {
        return Err(super::invalid("startup invocation changed"));
    }
    Ok(field(cleanup, "volume")?.clone())
}

pub(crate) fn validate_incomplete_startup_snapshot(
    snapshot: &VerifiedSnapshot,
    operation_destination: &Datum,
    operation_preparation: &Datum,
) -> Result<(Datum, AdministrativeServiceCorrelation, Datum)> {
    let (payloads, startup) = common(snapshot, INCOMPLETE_SUFFIX)?;
    let cleanup_volume = validate_incomplete_startup_rows(
        &payloads,
        &startup,
        operation_destination,
        operation_preparation,
        IncompletePhase::BeforeCas,
    )?;
    Ok((startup.inputs.clone(), startup.service, cleanup_volume))
}

pub(crate) fn validate_terminalized_incomplete_startup_snapshot(
    snapshot: &VerifiedSnapshot,
    diagnostic: &NativeAcceptanceDiagnostic,
    operation_destination: &Datum,
    operation_preparation: &Datum,
) -> Result<(Datum, AdministrativeServiceCorrelation, Datum)> {
    validate_terminalized_incomplete_startup(
        snapshot,
        diagnostic,
        operation_destination,
        operation_preparation,
        IncompletePhase::BeforeCas,
    )
}

fn validate_terminalized_incomplete_startup(
    snapshot: &VerifiedSnapshot,
    diagnostic: &NativeAcceptanceDiagnostic,
    operation_destination: &Datum,
    operation_preparation: &Datum,
    phase: IncompletePhase,
) -> Result<(Datum, AdministrativeServiceCorrelation, Datum)> {
    let (payloads, startup) = common(snapshot, TERMINALIZED_INCOMPLETE_SUFFIX)?;
    if !same(startup.inputs, diagnostic.inputs())? {
        return Err(super::invalid("startup final input binding differs"));
    }
    if !same(
        startup.service.canonical_datum(),
        diagnostic.service().canonical_datum(),
    )? {
        return Err(super::invalid("startup final service binding differs"));
    }
    if snapshot.entries().last() != Some(diagnostic.entry()) {
        return Err(super::invalid(
            "startup final journal-entry binding differs",
        ));
    }
    if !same(payloads[20], diagnostic.observed().canonical_datum())? {
        return Err(super::invalid("startup final observation binding differs"));
    }
    let cleanup_volume = validate_incomplete_startup_rows(
        &payloads,
        &startup,
        operation_destination,
        operation_preparation,
        phase,
    )?;
    Ok((startup.inputs.clone(), startup.service, cleanup_volume))
}

pub(crate) fn validate_terminalized_before_acknowledgement_startup_snapshot(
    snapshot: &VerifiedSnapshot,
    diagnostic: &NativeAcceptanceDiagnostic,
    operation_destination: &Datum,
    operation_preparation: &Datum,
) -> Result<(Datum, AdministrativeServiceCorrelation, Datum)> {
    validate_terminalized_incomplete_startup(
        snapshot,
        diagnostic,
        operation_destination,
        operation_preparation,
        IncompletePhase::BeforeAcknowledgement,
    )
}

/// The durable facts of an owner-refused startup journal.
pub(crate) struct RefusedStartup {
    /// Consumed startup inputs.
    pub(crate) inputs: Datum,
    /// Producer service identity.
    pub(crate) service: AdministrativeServiceCorrelation,
    /// Native reservation destination.
    pub(crate) destination: Datum,
    /// The native preparation the owner refused, without owner records.
    pub(crate) prepared: Datum,
    /// The typed `native-owner-refusal-v1`.
    pub(crate) refusal: Datum,
    /// The volume observed by cleanup.
    pub(crate) cleanup_volume: Datum,
}

fn refused_rows(snapshot: &VerifiedSnapshot) -> Result<Vec<&Datum>> {
    rows_of(
        snapshot,
        &COMMON_KINDS[..REFUSED_PREFIX_ROWS],
        REFUSED_SUFFIX,
    )
}

/// Validates an owner-refused startup journal and its final diagnostic.
///
/// The abandonment must be the native owner's `v2` record carrying a typed
/// owner refusal; the refused preparation must carry no owner records; the
/// native observation must be the refusal cut of exactly that preparation
/// and refusal, with no positive result, and the journal's own cleanup and
/// canary rows.
pub(crate) fn validate_refused_startup_snapshot(
    snapshot: &VerifiedSnapshot,
    diagnostic: &NativeAcceptanceDiagnostic,
) -> Result<RefusedStartup> {
    let payloads = refused_rows(snapshot)?;
    let abandonment = exact_node(
        payloads[REFUSED_PREFIX_ROWS],
        "native-preparation-abandonment-intent-v1",
        &["destination", "failure"],
    )?;
    let failure = exact_node(
        field(abandonment, "failure")?,
        "native-preparation-abandonment-v2",
        &[
            "cause",
            "owner-refusal",
            "acknowledgement-owner",
            "preparation",
            "payload-release-attempted",
            "completion-qualified",
        ],
    )?;
    let prepared = field(failure, "preparation")?;
    let startup = startup_of(&payloads, prepared)?;
    if !matches!(super::native_entry_preparation(prepared)?, Datum::Node { tag, .. }
        if tag == &Symbol::qualified("local-check", "native-entry-prepared-v2"))
    {
        return Err(super::invalid(
            "refused native preparation is not an unrecorded v2 preparation",
        ));
    }
    if !same(field(abandonment, "destination")?, startup.destination)?
        || field(failure, "acknowledgement-owner")? != &Datum::String("native-owner".into())
        || !matches!(field(failure, "cause")?, Datum::String(cause) if !cause.is_empty())
        || field(failure, "payload-release-attempted")? != &Datum::Bool(false)
        || field(failure, "completion-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("startup refusal binding differs"));
    }
    let refusal = field(failure, "owner-refusal")?;
    let cleanup_volume = validate_unreleased_disposition(&payloads, &startup, REFUSED_PREFIX_ROWS)?;
    if !same(startup.inputs, diagnostic.inputs())?
        || !same(
            startup.service.canonical_datum(),
            diagnostic.service().canonical_datum(),
        )?
        || snapshot.entries().last() != Some(diagnostic.entry())
        || !same(
            payloads[REFUSED_PREFIX_ROWS + 5],
            diagnostic.observed().canonical_datum(),
        )?
    {
        return Err(super::invalid("startup refusal final binding differs"));
    }
    let AcceptanceObservation::Native(observed) = diagnostic.observed() else {
        return Err(super::invalid(
            "refusal observation is not the native owner's",
        ));
    };
    // The cut is rebuilt from the durable refusal, never read as a claim.
    if !same(
        field(observed, "cut")?,
        &super::owner_refusal_cut(prepared.clone(), refusal.clone()),
    )? || field(observed, "positive")? != &Datum::Nil
        || !settled(
            payloads[REFUSED_PREFIX_ROWS + 4],
            field(observed, "cleanup")?,
        )?
        || !same(
            field(field(observed, "canary")?, "before")?,
            payloads[REFUSED_PREFIX_ROWS + 3],
        )?
    {
        return Err(super::invalid("startup refusal observation differs"));
    }
    Ok(RefusedStartup {
        inputs: startup.inputs.clone(),
        service: startup.service,
        destination: startup.destination.clone(),
        prepared: prepared.clone(),
        refusal: refusal.clone(),
        cleanup_volume,
    })
}

/// The durable facts of a released post-gate failure startup journal.
pub(crate) struct ReleasedErrorStartup {
    /// Producer service identity.
    pub(crate) service: AdministrativeServiceCorrelation,
    /// Native reservation destination.
    pub(crate) destination: Datum,
    /// The acknowledged native preparation that was released.
    pub(crate) prepared: Datum,
    /// The exact lifecycle release intent the gate admitted.
    pub(crate) release: Datum,
    /// The failed post-gate site.
    pub(crate) site: &'static str,
    /// The exact injected and handled error.
    pub(crate) cause: &'static str,
    /// The volume observed by cleanup.
    pub(crate) cleanup_volume: Datum,
}

/// Validates a released post-gate failure startup journal and its final
/// diagnostic.
///
/// The native observation must carry the admitted release and the site's
/// exact error in its cut, and a post-gate control whose stop count and
/// retained diagnostics are the real branch of that site: one stop and no
/// retained attempt before a verified terminal, no stop and the exact
/// retained diagnostics after one. No capture diagnostics row exists.
pub(crate) fn validate_released_error_startup_snapshot(
    snapshot: &VerifiedSnapshot,
    diagnostic: &NativeAcceptanceDiagnostic,
) -> Result<ReleasedErrorStartup> {
    let (payloads, startup) = common(snapshot, RELEASED_ERROR_SUFFIX)?;
    let cleanup = payloads[17];
    if !same(payloads[15], startup.destination)? || !same(payloads[16], startup.canary)? {
        return Err(super::invalid(
            "released-error cleanup/canary closure differs",
        ));
    }
    let cleanup_domain = lifecycle::cleanup(cleanup, startup.destination)
        .map_err(|error| super::invalid(error.to_string()))?;
    if let Some(domain) = cleanup_domain {
        terminal_domain(domain, startup.inputs, field(payloads[10], "domain")?)?;
    }
    validate_same_volume_owner(payloads[6], field(cleanup, "volume")?)?;
    if !same(startup.inputs, diagnostic.inputs())?
        || !same(
            startup.service.canonical_datum(),
            diagnostic.service().canonical_datum(),
        )?
        || snapshot.entries().last() != Some(diagnostic.entry())
        || !same(payloads[18], diagnostic.observed().canonical_datum())?
    {
        return Err(super::invalid("released-error final binding differs"));
    }
    let AcceptanceObservation::Native(observed) = diagnostic.observed() else {
        return Err(super::invalid(
            "released-error observation is not the native owner's",
        ));
    };
    // Released-error publishes the journaled cleanup row itself
    // (EnterCleanup returns it; the reobservation is only compared), so the
    // observation's cleanup is that row exactly, never a later sample.
    if !same(field(observed, "cleanup")?, cleanup)?
        || !same(field(field(observed, "canary")?, "before")?, payloads[16])?
    {
        return Err(super::invalid("released-error observation closure differs"));
    }
    let cut = exact_node(
        field(observed, "cut")?,
        "native-preparation-acknowledgement-cut-v1",
        &[
            "entry",
            "fence",
            "preparation",
            "injected",
            "before-commit",
            "release",
            "release-error",
            "m5-qualified",
        ],
    )?;
    let entry = snapshot
        .entries()
        .get(14)
        .ok_or_else(|| super::invalid("released-error entry row absent"))?;
    // The native owner's writer fence is its startup journal lease; writer
    // fences are not journaled, so it can only be required canonical here.
    if canonical_u64(field(cut, "fence")?, "released-error cut fence")? == 0
        || !same(field(cut, "entry")?, &entry.canonical_datum())?
        || !same(field(cut, "preparation")?, startup.prepared)?
        || field(cut, "injected")? != &Datum::Bool(true)
        || field(cut, "before-commit")? != &Datum::Bool(false)
        || field(cut, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("released-error cut differs"));
    }
    let release = field(cut, "release")?;
    let (site, cause) = released_error_control(observed, cut, release)?;
    Ok(ReleasedErrorStartup {
        service: startup.service,
        destination: startup.destination.clone(),
        prepared: startup.prepared.clone(),
        release: release.clone(),
        site,
        cause,
        cleanup_volume: field(cleanup, "volume")?.clone(),
    })
}

fn released_error_control(
    observed: &Datum,
    cut: &Datum,
    release: &Datum,
) -> Result<(&'static str, &'static str)> {
    let control = exact_node(
        field(observed, "positive")?,
        "native-post-gate-failure-control-v1",
        &[
            "site",
            "expected-cause",
            "actual-cause",
            "gate-release",
            "request-stop-count",
            "pre-cleanup-quiescence",
            "retained-diagnostics",
            "m5-qualified",
        ],
    )?;
    let Datum::String(site) = field(control, "site")? else {
        return Err(super::invalid("released-error site is not text"));
    };
    let (site, cause) = POST_GATE_SITE_CAUSES
        .into_iter()
        .find(|(name, _)| name == site)
        .ok_or_else(|| super::invalid("released-error site is unknown"))?;
    let release_id = release.content_id()?;
    let stops = site != "diagnostic-publication";
    for name in ["expected-cause", "actual-cause"] {
        if field(control, name)? != &Datum::String(cause.into()) {
            return Err(super::invalid("released-error cause differs from its site"));
        }
    }
    if field(cut, "release-error")? != &Datum::String(cause.into())
        || field(control, "gate-release")?
            != &Datum::Vector(vec![
                Datum::Symbol(release_id.algorithm.clone()),
                Datum::Bytes(release_id.bytes.to_vec()),
            ])
        || field(control, "request-stop-count")?
            != &Datum::String(if stops { "1" } else { "0" }.into())
        || field(control, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid(
            "released-error control differs from its site",
        ));
    }
    let quiescence = exact_node(
        field(control, "pre-cleanup-quiescence")?,
        "native-released-error-pre-cleanup-quiescence-v1",
        &["populated", "current-tasks", "member-pids", "m5-qualified"],
    )?;
    if field(quiescence, "populated")? != &Datum::Bool(false)
        || field(quiescence, "current-tasks")? != &Datum::String("0".into())
        || field(quiescence, "member-pids")? != &Datum::Vector(vec![])
        || field(quiescence, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("released-error domain was not empty"));
    }
    let retained = field(control, "retained-diagnostics")?;
    if stops {
        if retained != &Datum::Nil {
            return Err(super::invalid(
                "a stopped released-error retained a terminal",
            ));
        }
    } else {
        // Exact completed capture diagnostics, validated semantically.
        capture(retained, CaptureExpectation::AnyCompleted)?;
    }
    Ok((site, cause))
}

pub(crate) fn released_error_startup_inputs(snapshot: &VerifiedSnapshot) -> Result<Datum> {
    let payloads = rows(snapshot, RELEASED_ERROR_SUFFIX)?;
    payloads[0].content_id()?;
    Ok(payloads[0].clone())
}

pub(crate) fn released_error_installed_job_claim(
    snapshot: &VerifiedSnapshot,
) -> Result<(sim_kernel::ContentId, evidence_exec::CommandId, u32)> {
    installed_job_claim(snapshot, RELEASED_ERROR_SUFFIX)
}

pub(crate) fn refused_startup_inputs(snapshot: &VerifiedSnapshot) -> Result<Datum> {
    let payloads = refused_rows(snapshot)?;
    payloads[0].content_id()?;
    Ok(payloads[0].clone())
}

pub(crate) fn refused_installed_job_claim(
    snapshot: &VerifiedSnapshot,
) -> Result<(sim_kernel::ContentId, evidence_exec::CommandId, u32)> {
    let payloads = refused_rows(snapshot)?;
    let abandonment = exact_node(
        payloads[REFUSED_PREFIX_ROWS],
        "native-preparation-abandonment-intent-v1",
        &["destination", "failure"],
    )?;
    let startup = startup_of(
        &payloads,
        field(field(abandonment, "failure")?, "preparation")?,
    )?;
    job_claim(&payloads, &startup)
}

pub(crate) fn incomplete_startup_inputs(snapshot: &VerifiedSnapshot) -> Result<Datum> {
    let payloads = rows(snapshot, INCOMPLETE_SUFFIX)?;
    payloads[0].content_id()?;
    Ok(payloads[0].clone())
}

pub(crate) fn terminalized_incomplete_startup_inputs(snapshot: &VerifiedSnapshot) -> Result<Datum> {
    let payloads = rows(snapshot, TERMINALIZED_INCOMPLETE_SUFFIX)?;
    payloads[0].content_id()?;
    Ok(payloads[0].clone())
}

fn installed_job_claim(
    snapshot: &VerifiedSnapshot,
    suffix: &[&str],
) -> Result<(sim_kernel::ContentId, evidence_exec::CommandId, u32)> {
    let (payloads, startup) = common(snapshot, suffix)?;
    job_claim(&payloads, &startup)
}

fn job_claim(
    payloads: &[&Datum],
    startup: &Startup<'_>,
) -> Result<(sim_kernel::ContentId, evidence_exec::CommandId, u32)> {
    let job = consumed_startup(payloads[0])?
        .job
        .ok_or_else(|| super::invalid("startup has no installed job identity"))?;
    let entry = exact_node(
        payloads[11],
        "native-entry-intent-v1",
        &["destination", "uid", "gid"],
    )?;
    let uid = u32::try_from(canonical_u64(field(entry, "uid")?, "workload uid")?)
        .map_err(|_| super::invalid("workload uid exceeds u32"))?;
    Ok((job, startup.invocation.command.clone(), uid))
}
