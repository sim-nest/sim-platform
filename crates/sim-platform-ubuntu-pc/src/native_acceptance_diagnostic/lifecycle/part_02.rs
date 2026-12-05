// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn observation_evidence(
    inner: &Datum,
    clocked: &Datum,
    reservation: Option<Datum>,
    release: bool,
) -> Result<ContentId> {
    let Datum::Node { fields, .. } = inner else {
        unreachable!("inner observation checked")
    };
    let evidence_inner = Datum::Node {
        tag: Symbol::qualified(
            "operation",
            if release {
                "observation-release-evidence-v1"
            } else {
                "observation-evidence-v1"
            },
        ),
        fields: fields
            .iter()
            .filter(|(name, _)| name != &Symbol::new("evidence"))
            .cloned()
            .collect(),
    };
    let clocked_evidence = Datum::Node {
        tag: Symbol::qualified("operation", "clocked-observation-v1"),
        fields: vec![
            (Symbol::new("clock"), field(clocked, "clock")?.clone()),
            (Symbol::new("observation"), evidence_inner),
        ],
    };
    let evidence_input = if let Some(reservation) = reservation {
        Datum::Node {
            tag: Symbol::qualified("operation", "reserved-observation-v1"),
            fields: vec![
                (Symbol::new("reservation"), reservation),
                (Symbol::new("observation"), clocked_evidence),
            ],
        }
    } else {
        clocked_evidence
    };
    let evidence_set = Datum::Node {
        tag: Symbol::qualified("operation", "evidence-set-v1"),
        fields: vec![(Symbol::new("observation"), evidence_input)],
    };
    let evidence = id_field(inner, "evidence")?;
    if evidence_set.content_id()? != evidence {
        return Err("observation evidence identity differs".into());
    }
    Ok(evidence)
}

fn observation(value: &Datum, links: &ObservationLinks<'_>) -> Result<Observation> {
    let (reservation, clocked, inner) = unwrap_observation(value, links)?;
    let response = validate_observation_links(inner, links)?;
    let evidence = observation_evidence(inner, clocked, reservation, links.release.is_some())?;
    let response_value = field(inner, "response")?;
    Ok(Observation {
        id: value.content_id()?,
        observer: field(inner, "observer")?.clone(),
        clock: field(clocked, "clock")?.clone(),
        evidence,
        response,
        observed: field(response_value, "observed")?.clone(),
        response_evidence: field(response_value, "evidence")?.clone(),
    })
}

/// Validates the installed observer the adapter records and returns the
/// performer it names.
///
/// The installed adapter identifies itself as a `ubuntu-local-check-performer-v3`
/// (its content-bound provider and exact command) inside the Bwrap launcher's
/// `local-check-prepared-observer-v3`. The dispatch must name exactly that
/// performer, and the performer exactly the requested command.
fn installed_observer<'a>(value: &'a Datum, command: &str, inputs: &Datum) -> Result<&'a Datum> {
    let observer = qnode(
        value,
        "local-check",
        "local-check-prepared-observer-v3",
        &["performer", "launcher", "observer"],
    )?;
    if string(observer, "launcher")? != "platform/sandbox/ubuntu-bwrap"
        || string(observer, "observer")? != "platform/sandbox/ubuntu-bwrap/native-observer-v1"
    {
        return Err("installed observer launcher differs".into());
    }
    let performer = field(observer, "performer")?;
    let identity = qnode(
        performer,
        "local-check",
        "ubuntu-local-check-performer-v3",
        &["provider", "command"],
    )?;
    if string(identity, "command")? != command {
        return Err("installed performer does not name the requested command".into());
    }
    // The provider is anchored outside the adapter-written rows: its
    // installation, startup configuration and job are the consumed startup
    // inputs of the independently verified startup journal.
    let provider = qnode(
        field(identity, "provider")?,
        "local-check",
        "installed-local-check-provider-v2",
        &[
            "installation",
            "startup-configuration",
            "job",
            "bwrap",
            "program",
            "resources",
            "qualification-capable",
        ],
    )?;
    let consumed = qnode(
        inputs,
        "local-check",
        "administrative-consumed-startup-v2",
        &["startup", "job"],
    )?;
    let startup = field(consumed, "startup")?;
    if !same(
        field(provider, "installation")?,
        field(startup, "installation")?,
    )? || !same(
        field(provider, "startup-configuration")?,
        field(startup, "configuration")?,
    )? || !same(field(provider, "job")?, field(consumed, "job")?)?
        || field(provider, "qualification-capable")? != &Datum::Bool(false)
    {
        return Err("installed performer provider differs from the consumed startup".into());
    }
    // The witnessed provider carries only what the verifier joins: the
    // executables the layout runs (path to the installed job, content to the
    // preparation's prepared images) and the command's resource rows.
    for role in ["bwrap", "program"] {
        let binding = qnode(
            field(provider, role)?,
            "local-check",
            "installed-executable-content-v1",
            &["role", "path", "sha256"],
        )?;
        let path = string(binding, "path")?;
        if string(binding, "role")? != role
            || !path.starts_with('/')
            || !matches!(field(binding, "sha256")?, Datum::Bytes(digest) if digest.len() == 32)
        {
            return Err("installed provider executable binding differs".into());
        }
    }
    let Datum::Vector(resources) = field(provider, "resources")? else {
        return Err("installed provider resources are not a vector".into());
    };
    for resource in resources {
        let Datum::Vector(parts) = resource else {
            return Err("installed provider resource is not a row".into());
        };
        let [
            Datum::String(source),
            Datum::String(guest),
            Datum::String(access),
            Datum::String(path),
        ] = parts.as_slice()
        else {
            return Err("installed provider resource row differs".into());
        };
        if source.is_empty()
            || !guest.starts_with('/')
            || !matches!(access.as_str(), "read-only" | "writable")
            || !path.starts_with('/')
        {
            return Err("installed provider resource row differs".into());
        }
    }
    Ok(performer)
}

fn canonical_i32(value: &Datum, label: &str) -> Result<i32> {
    let Datum::String(text) = value else {
        return Err(format!("{label} is not a decimal string").into());
    };
    let parsed = text.parse::<i32>()?;
    if parsed.to_string() != *text {
        return Err(format!("{label} is noncanonical").into());
    }
    Ok(parsed)
}

fn observed_output_matches(value: &Datum, expected: &OutputState) -> Result<bool> {
    match expected {
        OutputState::Exists => {
            Ok(value == &Datum::Symbol(Symbol::qualified("output-observation", "exists")))
        }
        OutputState::Absent => {
            Ok(value == &Datum::Symbol(Symbol::qualified("output-observation", "absent")))
        }
        OutputState::FileContent(expected) => {
            let value = node(value, "content-id-v1", &["algorithm", "digest"])?;
            Ok(
                field(value, "algorithm")? == &Datum::Symbol(expected.algorithm.clone())
                    && field(value, "digest")? == &Datum::Bytes(expected.bytes.to_vec()),
            )
        }
    }
}

fn completed_response(
    observation: &Observation,
    request: &LocalCheckRequest,
    contract: &OutputContract,
) -> Result<CompletedResult> {
    let evidence = &observation.response_evidence;
    let execution = match evidence {
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "local-check-observation-v1") =>
        {
            node(
                evidence,
                "local-check-observation-v1",
                &["command", "exit", "outputs", "cleanup"],
            )?;
            None
        }
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "local-check-observation-v2") =>
        {
            node(
                evidence,
                "local-check-observation-v2",
                &["command", "exit", "outputs", "cleanup", "execution"],
            )?;
            Some(field(evidence, "execution")?)
        }
        _ => return Err("completed local-check observation schema differs".into()),
    };
    if field(evidence, "command")? != &Datum::String(request.command().to_string())
        || field(evidence, "cleanup")? != &Datum::Bool(true)
    {
        return Err("completed local-check command or cleanup evidence differs".into());
    }
    let exit = match field(evidence, "exit")? {
        Datum::Nil => None,
        value => Some(canonical_i32(value, "observed exit")?),
    };
    let exit_matches = exit.is_some_and(|exit| contract.exit_codes().contains(&exit));
    let Datum::Vector(outputs) = field(evidence, "outputs")? else {
        return Err("completed local-check outputs are not a vector".into());
    };
    if outputs.len() != contract.outputs().len() {
        return Err("completed local-check output count differs".into());
    }
    let mut outputs_match = true;
    for (observed, expected) in outputs.iter().zip(contract.outputs()) {
        let observed = node(
            observed,
            "output-path-v1",
            &["resource", "relative-path", "observed"],
        )?;
        if field(observed, "resource")? != &Datum::String(expected.resource.clone())
            || field(observed, "relative-path")? != &Datum::String(expected.relative_path.clone())
        {
            return Err("completed local-check output identity differs".into());
        }
        outputs_match &= observed_output_matches(field(observed, "observed")?, &expected.state)?;
    }

    match observation.response {
        ResponseKind::Satisfied => {
            if exit != Some(0)
                || !exit_matches
                || !outputs_match
                || !same(&observation.observed, &contract.canonical_datum())?
            {
                return Err("satisfied local-check evidence contradicts its result".into());
            }
            Ok(CompletedResult {
                outcome: CompletedOutcome::Satisfied,
                stopped_execution: None,
            })
        }
        ResponseKind::NotSatisfied => {
            let derived = Datum::Node {
                tag: Symbol::qualified("local-check", "local-check-diverged-v1"),
                fields: vec![
                    (Symbol::new("exit-matches"), Datum::Bool(exit_matches)),
                    (Symbol::new("outputs-match"), Datum::Bool(outputs_match)),
                ],
            };
            if exit == Some(0)
                || exit_matches
                || !outputs_match
                || !same(&observation.observed, &derived)?
            {
                return Err(
                    "diverged local-check evidence is not the exact nonzero exit refusal".into(),
                );
            }
            if let Some(exit) = exit {
                let outcome = CompletedOutcome::Diverged { exit };
                outcome
                    .raw_wait_status()
                    .ok_or("diverged exit does not fit a Linux wait status")?;
                return Ok(CompletedResult {
                    outcome,
                    stopped_execution: None,
                });
            }
            stopped_response(execution)
        }
    }
}

fn stopped_response(execution: Option<&Datum>) -> Result<CompletedResult> {
    let execution = execution.ok_or("stopped observation lacks its raw execution")?;
    let execution = node(execution, "sandbox-stopped-v3", &["report", "diagnostics"])?;
    let report = node(
        field(execution, "report")?,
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
        return Err("stopped local-check lacks controls or cleanup proof".into());
    }
    let Datum::Vector(hits) = field(report, "limit-hits")? else {
        return Err("stopped local-check limit hits differ".into());
    };
    let [Datum::String(cause)] = hits.as_slice() else {
        return Err("stopped local-check has no single exact cause".into());
    };
    let diagnostics = node(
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
    if field(diagnostics, "cause")? != &Datum::String(cause.clone())
        || field(diagnostics, "completion-qualified")? != &Datum::Bool(false)
    {
        return Err("stopped local-check diagnostic cause differs".into());
    }
    let outcome = match cause.as_str() {
        "wall_time" => CompletedOutcome::StoppedAfterTimeout,
        "cancellation" => CompletedOutcome::StoppedAfterCancellation,
        _ => return Err("stopped local-check cause is unsupported".into()),
    };
    Ok(CompletedResult {
        outcome,
        stopped_execution: Some(execution.clone()),
    })
}

fn outcome(
    value: &Datum,
    operation: &ContentId,
    observation: &Observation,
    completed: CompletedOutcome,
) -> Result<ContentId> {
    let value = qnode(
        value,
        "operation",
        "outcome-v2",
        &["operation", "observation", "value", "schema"],
    )?;
    if &id_field(value, "operation")? != operation
        || id_field(value, "observation")? != observation.id
        || field(value, "schema")? != &Datum::String("operation/outcome-v2".into())
    {
        return Err("completed lifecycle outcome binding differs".into());
    }
    match completed {
        CompletedOutcome::Satisfied => {
            let result = qnode(
                field(value, "value")?,
                "operation",
                "verified-v1",
                &["evidence"],
            )?;
            if id_field(result, "evidence")? != observation.evidence {
                return Err("verified lifecycle evidence binding differs".into());
            }
        }
        // A prepared local check has reserved and released custody. The
        // operation gate seals that negative observation as Uncertain: Diverged
        // is legal only when the record never took a reservation or preparation.
        // The domain class stays on the observation evidence.
        CompletedOutcome::Diverged { .. }
        | CompletedOutcome::StoppedAfterTimeout
        | CompletedOutcome::StoppedAfterCancellation => {
            let result = qnode(
                field(value, "value")?,
                "operation",
                "uncertain-v1",
                &["last-durable-step"],
            )?;
            if field(result, "last-durable-step")?
                != &Datum::Symbol(Symbol::qualified("operation-step", "observation-persisted"))
            {
                return Err(
                    "prepared negative lifecycle is not uncertain at the observation".into(),
                );
            }
        }
    }
    Ok(value.content_id()?)
}

/// Validates both historical cleanup records and the current typed terminal
/// record. Version one remains valid evidence of volume/workspace cleanup, but
/// deliberately returns no domain witness.
pub(super) fn cleanup<'a>(value: &'a Datum, destination: &Datum) -> Result<Option<&'a Datum>> {
    let (value, domain) = match value {
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "native-cleanup-observed-v1") =>
        {
            (
                node(
                    value,
                    "native-cleanup-observed-v1",
                    &[
                        "destination",
                        "volume",
                        "scratch-selected",
                        "workspace-empty",
                        "m5-qualified",
                    ],
                )?,
                None,
            )
        }
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "native-cleanup-observed-v2") =>
        {
            let value = node(
                value,
                "native-cleanup-observed-v2",
                &[
                    "destination",
                    "volume",
                    "domain",
                    "scratch-selected",
                    "workspace-empty",
                    "m5-qualified",
                ],
            )?;
            (value, Some(field(value, "domain")?))
        }
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "native-cleanup-observed-v3") =>
        {
            // v2 plus the checkout's output post-images, read before emptying.
            // Their exact agreement with the command is checked by the verifier.
            let value = node(
                value,
                "native-cleanup-observed-v3",
                &[
                    "destination",
                    "volume",
                    "domain",
                    "scratch-selected",
                    "workspace-empty",
                    "output-postimages",
                    "m5-qualified",
                ],
            )?;
            if !matches!(field(value, "output-postimages")?, Datum::Vector(_)) {
                return Err("native cleanup post-images are not a vector".into());
            }
            (value, Some(field(value, "domain")?))
        }
        _ => return Err("native cleanup diagnostic schema differs".into()),
    };
    if !same(field(value, "destination")?, destination)? {
        return Err("native cleanup diagnostic binding differs".into());
    }
    if field(value, "scratch-selected")? != &Datum::Bool(true)
        || field(value, "workspace-empty")? != &Datum::Bool(true)
        || field(value, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("native cleanup diagnostic binding differs".into());
    }
    validate_cleanup_volume(value, destination)?;
    Ok(domain)
}

fn validate_cleanup_volume(value: &Datum, destination: &Datum) -> Result<()> {
    let selection = volume_selection(field(destination, "volume")?)?;
    let volume = qnode(
        field(value, "volume")?,
        "local-check",
        "administrative-volume-observed-v1",
        &[
            "selection",
            "configuration",
            "image",
            "workspace",
            "mount-namespace",
            "allocated-bytes",
            "allocated-inodes",
            "m5-qualified",
        ],
    )?;
    if !same(field(volume, "selection")?, field(destination, "volume")?)?
        || field(volume, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("native cleanup volume selection differs".into());
    }
    for name in ["configuration", "image", "workspace", "mount-namespace"] {
        let object = node(
            field(volume, name)?,
            "native-object-correlation-v1",
            &["device", "inode"],
        )?;
        if u64_string(field(object, "device")?)? == 0 || u64_string(field(object, "inode")?)? == 0 {
            return Err("native cleanup volume object identity is zero".into());
        }
    }
    native_volume_contract::validate_usage(
        selection.hard_bytes,
        selection.hard_inodes,
        u64_string(field(volume, "allocated-bytes")?)?,
        u64_string(field(volume, "allocated-inodes")?)?,
    )?;
    Ok(())
}

fn canary(value: &Datum, dispatch: &ContentId, command: &str) -> Result<()> {
    let value = node(
        value,
        "native-acknowledgement-canary-removed-v1",
        &["before", "absent"],
    )?;
    if field(value, "absent")? != &Datum::Bool(true) {
        return Err("native canary absence differs".into());
    }
    let before = node(
        field(value, "before")?,
        "native-acknowledgement-canary-v1",
        &["path", "bytes", "invocation"],
    )?;
    let invocation = SandboxInvocationBinding::from_datum(field(before, "invocation")?)?;
    if field(before, "path")? != &Datum::String(".sim-native-acknowledgement-canary-v1".into())
        || field(before, "bytes")? != &Datum::Bytes(dispatch.bytes.to_vec())
        || invocation.dispatch != *dispatch
        || invocation.command.to_string() != command
    {
        return Err("native canary invocation binding differs".into());
    }
    Ok(())
}

fn positive(value: &Datum, outcome: Option<&ContentId>) -> Result<()> {
    let Some(outcome) = outcome else {
        return if value == &Datum::Nil {
            Ok(())
        } else {
            Err("failure lifecycle phase has a positive result".into())
        };
    };
    let value = node(
        value,
        "native-acknowledgement-control-v1",
        &["verified-outcome", "stdout", "stderr"],
    )?;
    if &content(field(value, "verified-outcome")?)? != outcome
        || !matches!(field(value, "stdout")?, Datum::Bytes(_))
        || !matches!(field(value, "stderr")?, Datum::Bytes(_))
    {
        return Err("positive lifecycle result differs".into());
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum LifecyclePhase {
    BeforeCas,
    BeforeAcknowledgement,
    Observe,
}

impl LifecyclePhase {
    const fn rows(self) -> usize {
        match self {
            Self::BeforeCas => 5,
            Self::BeforeAcknowledgement => 6,
            Self::Observe => 10,
        }
    }

    const fn committed(self) -> bool {
        !matches!(self, Self::BeforeCas)
    }

    const fn released(self) -> bool {
        matches!(self, Self::Observe)
    }

    const fn verified(self) -> bool {
        matches!(self, Self::Observe)
    }

    const fn injected(self) -> bool {
        !matches!(self, Self::Observe)
    }
}
