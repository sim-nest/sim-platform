// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn verify_incomplete_with_observer(
    text: &str,
    evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
    selected_unit: &str,
    selected_invocation: &str,
) -> Result<VerifiedNativeAcceptance> {
    let [startup, operation] = evidence.archives();
    let startup = startup
        .snapshot()
        .ok_or("before-CAS startup archive is empty")?;
    let operation = operation
        .snapshot()
        .ok_or("before-CAS operation archive is empty")?;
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
        verify_terminalized_incomplete_before_final_details(
            text,
            startup,
            operation,
            installed_job,
            selected_unit,
            selected_invocation,
        )?;
    native_acceptance_diagnostic::validate_same_volume(
        &original_cleanup_volume,
        evidence.final_volume(),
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
            quota_currentness: Some(evidence.identity()),
            post_terminal_domain: None,
            output_mutation: None,
            manifest_command: None,
            owner_refusal: None,
            post_gate_site: None,
        },
    )
}

fn verify_terminalized_incomplete_before_final_details(
    text: &str,
    startup: &VerifiedSnapshot,
    operation: &VerifiedSnapshot,
    installed_job: &[u8],
    selected_unit: &str,
    selected_invocation: &str,
) -> Result<(VerifiedNativeJob, AdministrativeTerminal, Datum)> {
    let complete = complete(text)?;
    if complete.terminal.unit() != selected_unit
        || complete.terminal.invocation() != selected_invocation
    {
        return Err("independently selected terminal identity differs".into());
    }
    if complete.terminal.result() != "exit-code"
        || complete.terminal.code() != "exited"
        || complete.terminal.status() != "2"
    {
        return Err("incomplete before-CAS terminal outcome differs".into());
    }
    let AcceptanceObservation::Lifecycle(diagnostic_lifecycle) = complete.diagnostic.observed()
    else {
        return Err("operation lifecycle observation absent".into());
    };
    let diagnostic_cut = field(diagnostic_lifecycle.canonical_datum(), "cut")?;
    let inputs = native_acceptance_diagnostic::terminalized_incomplete_startup_inputs(startup)?;
    let destination = native_acceptance_diagnostic::validate_incomplete_lifecycle_before_final(
        diagnostic_cut,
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
        native_acceptance_diagnostic::validate_terminalized_incomplete_startup_snapshot(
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
    if service.unit() != selected_unit || service.invocation() != selected_invocation {
        return Err("incomplete startup service and selected terminal differ".into());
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

fn consumed_configuration(value: &Datum) -> Result<&[u8]> {
    let startup = if matches!(value, Datum::Node { tag, .. }
        if tag == &sim_kernel::Symbol::qualified("local-check", "administrative-consumed-startup-v2"))
    {
        exact_fields(
            value,
            "administrative-consumed-startup-v2",
            &["startup", "job"],
        )?;
        field(value, "startup")?
    } else {
        value
    };
    exact_fields(
        startup,
        "administrative-consumed-startup-v1",
        &[
            "clock",
            "configuration",
            "configuration-file",
            "installation",
            "parent",
            "supervisor",
            "pid",
            "start-ticks",
        ],
    )?;
    let Datum::Bytes(bytes) = field(startup, "configuration")? else {
        return Err("original startup configuration bytes absent".into());
    };
    Ok(bytes)
}

fn exact_fields(value: &Datum, tag: &str, names: &[&str]) -> Result<()> {
    let Datum::Node {
        tag: actual,
        fields,
    } = value
    else {
        return Err(format!("{tag} node absent").into());
    };
    if actual != &sim_kernel::Symbol::qualified("local-check", tag) || fields.len() != names.len() {
        return Err(format!("{tag} schema differs").into());
    }
    for name in names {
        field(value, name)?;
    }
    Ok(())
}

fn canonical_i32(value: &Datum, label: &str) -> Result<i32> {
    let Datum::String(text) = value else {
        return Err(format!("{label} is not a decimal string").into());
    };
    let parsed = text.parse::<i32>().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, format!("{label} is not an i32"))
    })?;
    if parsed.to_string() != *text {
        return Err(format!("{label} is noncanonical").into());
    }
    Ok(parsed)
}

fn observed_output_matches(value: &Datum, expected: &OutputState) -> Result<bool> {
    match expected {
        OutputState::Exists => Ok(value
            == &Datum::Symbol(sim_kernel::Symbol::qualified(
                "output-observation",
                "exists",
            ))),
        OutputState::Absent => Ok(value
            == &Datum::Symbol(sim_kernel::Symbol::qualified(
                "output-observation",
                "absent",
            ))),
        OutputState::FileContent(expected) => {
            exact_fields(value, "content-id-v1", &["algorithm", "digest"])?;
            Ok(
                field(value, "algorithm")? == &Datum::Symbol(expected.algorithm.clone())
                    && field(value, "digest")? == &Datum::Bytes(expected.bytes.to_vec()),
            )
        }
    }
}

fn observation_matches_contract<'a>(
    evidence: &'a Datum,
    request: &LocalCheckRequest,
    contract: &OutputContract,
) -> Result<(Option<i32>, bool, bool, Option<&'a Datum>)> {
    let execution = match evidence {
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "local-check-observation-v1") =>
        {
            exact_fields(
                evidence,
                "local-check-observation-v1",
                &["command", "exit", "outputs", "cleanup"],
            )?;
            None
        }
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "local-check-observation-v2") =>
        {
            exact_fields(
                evidence,
                "local-check-observation-v2",
                &["command", "exit", "outputs", "cleanup", "execution"],
            )?;
            Some(field(evidence, "execution")?)
        }
        _ => return Err("unknown local-check observation schema".into()),
    };
    if field(evidence, "command")? != &Datum::String(request.command().to_string()) {
        return Err("observation command identity differs from intent".into());
    }
    if field(evidence, "cleanup")? != &Datum::Bool(true) {
        return Err("observation does not prove cleanup".into());
    }
    let observed_exit = match field(evidence, "exit")? {
        Datum::Nil => None,
        value => Some(canonical_i32(value, "observed exit")?),
    };
    let exit_matches = observed_exit.is_some_and(|exit| contract.exit_codes().contains(&exit));
    let Datum::Vector(outputs) = field(evidence, "outputs")? else {
        return Err("observation outputs are not a vector".into());
    };
    if outputs.len() != contract.outputs().len() {
        return Err("observation output count differs from intent".into());
    }
    let mut outputs_match = true;
    for (observed, expected) in outputs.iter().zip(contract.outputs()) {
        exact_fields(
            observed,
            "output-path-v1",
            &["resource", "relative-path", "observed"],
        )?;
        if field(observed, "resource")? != &Datum::String(expected.resource.clone())
            || field(observed, "relative-path")? != &Datum::String(expected.relative_path.clone())
        {
            return Err("observation output identity differs from intent".into());
        }
        outputs_match &= observed_output_matches(field(observed, "observed")?, &expected.state)?;
    }
    Ok((observed_exit, exit_matches, outputs_match, execution))
}

fn validate_local_check_observation(
    record: &OperationLifecycleRecord,
    installed: &VerifiedNativeJob,
) -> Result<VerifiedObservation> {
    let intent = record.intent();
    if intent.operation() != "local-check/run" {
        return Err("native lifecycle operation is not local-check/run".into());
    }
    if !matches!(intent.target(), Datum::Node { tag, .. }
        if tag == &sim_kernel::Symbol::qualified("local-check", "local-check-request-v1"))
    {
        return Err(format!(
            "native lifecycle target is not a local-check request: {:?}",
            intent.target()
        )
        .into());
    }
    let request = LocalCheckRequest::from_datum(intent.target())?;
    let contract = OutputContract::from_datum(intent.intended_result())?;
    let observation = record
        .observations()
        .last()
        .ok_or("native lifecycle has no independent observation")?;
    match observation.response() {
        PostconditionResponse::Satisfied { observed, evidence } => {
            if observed.canonical_bytes()? != intent.intended_result().canonical_bytes()? {
                return Err("satisfied observation differs from intended result".into());
            }
            let (observed_exit, exit_matches, outputs_match, _) =
                observation_matches_contract(evidence, &request, &contract)?;
            if observed_exit.is_none() || !exit_matches || !outputs_match {
                return Err("satisfied observation evidence contradicts its claim".into());
            }
            if !matches!(record.outcome(), Some(OperationOutcome::Verified { .. })) {
                return Err("satisfied observation lacks its durable Verified outcome".into());
            }
            Ok(VerifiedObservation {
                class: VerifiedObservationClass::Satisfied,
                exit: observed_exit,
                observed: observed.clone(),
                evidence: evidence.clone(),
                stop: None,
                outcome: record
                    .outcome_id()
                    .ok_or("satisfied outcome identity absent")?
                    .content_id()
                    .clone(),
            })
        }
        PostconditionResponse::NotSatisfied { observed, evidence } => {
            let (observed_exit, exit_matches, outputs_match, execution) =
                observation_matches_contract(evidence, &request, &contract)?;
            let derived = Datum::Node {
                tag: Symbol::qualified("local-check", "local-check-diverged-v1"),
                fields: vec![
                    (Symbol::new("exit-matches"), Datum::Bool(exit_matches)),
                    (Symbol::new("outputs-match"), Datum::Bool(outputs_match)),
                ],
            };
            // The operation gate refuses Diverged once a reservation or
            // preparation exists, including after release. A prepared negative
            // local check is therefore Uncertain at the observation, and the
            // domain class below still comes from the observation evidence.
            if !matches!(
                record.outcome(),
                Some(OperationOutcome::Uncertain {
                    last_durable_step: evidence_operation_gate::OperationStep::ObservationPersisted,
                })
            ) {
                return Err(
                    "prepared negative observation lacks its durable Uncertain outcome".into(),
                );
            }
            if observed_exit == Some(0)
                || exit_matches
                || !outputs_match
                || observed.canonical_bytes()? != derived.canonical_bytes()?
            {
                return Err("diverged observation is not the exact nonzero exit refusal".into());
            }
            let (class, stop) = if observed_exit.is_some() {
                (VerifiedObservationClass::Diverged, None)
            } else {
                let (class, stop) = stopped_observation_class(
                    execution.ok_or("stopped observation lacks its raw execution record")?,
                    installed.command(),
                )?;
                (class, Some(stop))
            };
            Ok(VerifiedObservation {
                class,
                exit: observed_exit,
                observed: observed.clone(),
                evidence: evidence.clone(),
                stop,
                outcome: record
                    .outcome_id()
                    .ok_or("diverged outcome identity absent")?
                    .content_id()
                    .clone(),
            })
        }
        _ => Err("complete native acceptance lacks a terminal observation".into()),
    }
}

fn stopped_observation_class(
    execution: &Datum,
    command: &CommandSpec,
) -> Result<(
    VerifiedObservationClass,
    crate::native_acceptance_diagnostic::StopRecordFacts,
)> {
    exact_fields(execution, "sandbox-stopped-v3", &["report", "diagnostics"])?;
    let report = field(execution, "report")?;
    exact_fields(
        report,
        "sandbox-report-admission-v1",
        &[
            "launcher",
            "required-controls-proven",
            "cleanup",
            "cleanup-proven",
            "controls",
            "limit-hits",
        ],
    )?;
    if field(report, "required-controls-proven")? != &Datum::Bool(true)
        || field(report, "cleanup-proven")? != &Datum::Bool(true)
    {
        return Err("stopped execution lacks required controls or cleanup".into());
    }
    let Datum::Vector(hits) = field(report, "limit-hits")? else {
        return Err("stopped execution limit hits are not a vector".into());
    };
    if hits.len() != 1 {
        return Err("stopped execution has an ambiguous stop cause".into());
    }
    let Datum::String(cause) = &hits[0] else {
        return Err("stopped execution cause is not text".into());
    };
    let diagnostics = field(execution, "diagnostics")?;
    exact_fields(
        diagnostics,
        "native-stopped-diagnostics-v2",
        &[
            "cause",
            "observed-prefixes",
            "stop-record",
            "completion-qualified",
        ],
    )?;
    let stop = crate::native_acceptance_diagnostic::validate_stop_record(field(
        diagnostics,
        "stop-record",
    )?)?;
    if field(diagnostics, "cause")? != &Datum::String(cause.clone())
        || field(diagnostics, "completion-qualified")? != &Datum::Bool(false)
    {
        return Err("stopped diagnostic cause or qualification marker differs".into());
    }
    let prefixes = field(diagnostics, "observed-prefixes")?;
    exact_fields(
        prefixes,
        "native-observed-stream-prefixes-v1",
        &[
            "stdout",
            "stderr",
            "truncated",
            "stdout-eof",
            "stderr-eof",
            "stdout-error",
            "stderr-error",
            "completion-qualified",
        ],
    )?;
    if field(prefixes, "truncated")? != &Datum::Bool(false)
        || field(prefixes, "completion-qualified")? != &Datum::Bool(false)
        || field(prefixes, "stdout-error")? != &Datum::Nil
        || field(prefixes, "stderr-error")? != &Datum::Nil
    {
        return Err("stopped diagnostic prefixes are incomplete or ambiguous".into());
    }
    let Datum::Bytes(stdout) = field(prefixes, "stdout")? else {
        return Err("stopped diagnostic stdout is not bytes".into());
    };
    let args = command
        .invocation()
        .argv()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let (expected_case, marker, class) = match cause.as_str() {
        "wall_time" => (
            "timeout_check",
            b"BT1_NATIVE_TIMEOUT_STARTED:".as_slice(),
            VerifiedObservationClass::StoppedAfterTimeout,
        ),
        "cancellation" => (
            "cancellation_check",
            b"BT1_NATIVE_CANCELLATION_STARTED:".as_slice(),
            VerifiedObservationClass::StoppedAfterCancellation,
        ),
        _ => return Err("stopped execution has an unsupported cause".into()),
    };
    if args.first().map(evidence_exec::ArgAtom::as_str) != Some(expected_case)
        || !stdout.windows(marker.len()).any(|window| window == marker)
    {
        return Err("stopped execution command and observed start marker differ".into());
    }
    Ok((class, stop))
}

fn native_path(path: &std::path::Path) -> Datum {
    Datum::String(path.to_string_lossy().into_owned())
}

fn verified_native_inputs(
    identity: &ContentId,
    selection: &crate::administrative_installation::JobSelection,
    lease: &Datum,
) -> Datum {
    let sources = selection
        .sources
        .iter()
        .map(|(name, path)| Datum::Vector(vec![Datum::String(name.clone()), native_path(path)]))
        .collect();
    let (mode, roadmap_profile, roadmap_journal) = match &selection.mode {
        crate::administrative_installation::JobMode::Worker => (
            Datum::Symbol(Symbol::qualified("native-job-mode", "worker")),
            Datum::Nil,
            Datum::Nil,
        ),
        crate::administrative_installation::JobMode::Roadmap { profile, journal } => (
            Datum::Symbol(Symbol::qualified("native-job-mode", "roadmap")),
            profile.clone(),
            native_path(journal),
        ),
    };
    Datum::Node {
        tag: Symbol::qualified("local-check", "verified-installed-native-job-v1"),
        fields: vec![
            (Symbol::new("installed-job"), id_datum(identity)),
            (Symbol::new("command"), selection.command.canonical_datum()),
            (Symbol::new("request"), selection.request.canonical_datum()),
            (
                Symbol::new("intended-result"),
                selection.command.outputs().canonical_datum(),
            ),
            (Symbol::new("bwrap"), native_path(&selection.bwrap)),
            (Symbol::new("prlimit"), native_path(&selection.prlimit)),
            (Symbol::new("program"), native_path(&selection.program)),
            (Symbol::new("sources"), Datum::Vector(sources)),
            (Symbol::new("journal"), native_path(&selection.journal)),
            (
                Symbol::new("workload-uid"),
                Datum::String(selection.uid.to_string()),
            ),
            (
                Symbol::new("lease-ms"),
                Datum::String(selection.lease_ms.to_string()),
            ),
            (Symbol::new("mode"), mode),
            (Symbol::new("roadmap-profile"), roadmap_profile),
            (Symbol::new("roadmap-journal"), roadmap_journal),
            (Symbol::new("durable-lease"), lease.clone()),
            (Symbol::new("content-pins"), content_pins_datum(selection)),
        ],
    }
}

/// The installed observer's witnessed provider names exactly this installed
/// job's bwrap and program and the job command's resources with their host
/// sources, in order (Codex C6 H1): a provider production could never emit is
/// refused. The bwrap and program digests must equal the prepared-image
/// witness (`native-prepared-images-v2`) of the native preparation the
/// startup journal retains for every class, measured from the pinned images
/// the layout executed, so a provider measured from one file cannot stand for
/// another that ran. Every field of the witnessed provider is thereby joined
/// to independent evidence.
fn provider_is_the_installed_job(
    lifecycle: &OperationLifecycleRecord,
    selection: &crate::administrative_installation::JobSelection,
    startup: &VerifiedSnapshot,
) -> Result<()> {
    let differs = || "installed observer provider differs from the installed job";
    let observer = lifecycle
        .observations()
        .first()
        .ok_or("installed observer absent")?
        .observer();
    let provider = field(field(observer, "performer")?, "provider")?;
    // Every class's startup journal retains the native preparation (observed,
    // or inside the owner's abandonment), whose prepared images are what the
    // layout pinned and executed: the provider's content must be exactly
    // theirs, whether or not the lifecycle reached its own preparation.
    let images = field(corpus::native_preparation(startup)?, "entry-image")?;
    let Datum::Node { tag, .. } = images else {
        return Err(differs().into());
    };
    let program = field(images, "program")?;
    let Datum::Node {
        tag: program_tag, ..
    } = program
    else {
        return Err(differs().into());
    };
    if tag != &Symbol::qualified("local-check", "native-prepared-images-v2")
        || program_tag != &Symbol::qualified("local-check", "protected-program-content-v1")
        || field(field(provider, "bwrap")?, "sha256")? != field(images, "bwrap")?
        || field(field(provider, "program")?, "sha256")? != field(program, "sha256")?
    {
        return Err(differs().into());
    }
    for (role, path) in [("bwrap", &selection.bwrap), ("program", &selection.program)] {
        if field(field(provider, role)?, "path")? != &Datum::String(path.display().to_string()) {
            return Err(differs().into());
        }
    }
    // The prepared image record must state its runtime (pinned, or explicitly
    // plain); an absent, malformed or inconsistent value refuses.
    entry_runtime::require_entry_runtime(field(images, "entry-runtime")?, field(images, "entry")?)?;
    content_pins_are_the_prepared_images(selection, images, program)?;
    let Datum::Vector(rows) = field(provider, "resources")? else {
        return Err(differs().into());
    };
    let resources = selection.command.resources();
    if rows.len() != resources.len() {
        return Err(differs().into());
    }
    for (row, resource) in rows.iter().zip(resources) {
        let Datum::Vector(parts) = row else {
            return Err(differs().into());
        };
        let access = match resource.access {
            evidence_exec::ResourceAccess::ReadOnly => "read-only",
            evidence_exec::ResourceAccess::Writable => "writable",
        };
        let source = selection
            .sources
            .get(&resource.source)
            .ok_or_else(differs)?;
        if parts.as_slice()
            != [
                Datum::String(resource.source.clone()),
                Datum::String(resource.guest_path.clone()),
                Datum::String(access.into()),
                Datum::String(source.display().to_string()),
            ]
        {
            return Err(differs().into());
        }
    }
    Ok(())
}
