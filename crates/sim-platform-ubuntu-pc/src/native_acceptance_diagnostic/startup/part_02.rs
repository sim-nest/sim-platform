// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// The volume owner of ONE process, observed twice: every identity the record
/// carries, the mount namespace of that process included, is unchanged.
pub(crate) fn validate_same_volume_owner(left: &Datum, right: &Datum) -> Result<()> {
    same_fields(
        left,
        right,
        &[
            "selection",
            "configuration",
            "image",
            "workspace",
            "mount-namespace",
        ],
        "startup volume owner",
    )
}

/// Whether two observations, made by DIFFERENT units (the target and a later
/// observer), describe the same volume.
///
/// The property proved is volume identity, not namespace identity: the selection
/// (which binds the filesystem UUID, the configuration root and the limits), and
/// the kernel object identities (device and inode, both kernel-global and equal in
/// every mount namespace) of the configuration root, the image and the
/// workspace. Units that are sandboxed each get their own private mount namespace
/// (`ProtectSystem=`, `PrivateTmp=` and the like), so requiring the observer to
/// share the target's namespace could never hold; a process's own namespace is
/// still required to be constant within its own journal by
/// [`validate_same_volume_owner`]. Usage counters legitimately change and are
/// not compared.
pub(crate) fn validate_same_volume(left: &Datum, right: &Datum) -> Result<()> {
    same_fields(
        left,
        right,
        &["selection", "configuration", "image", "workspace"],
        "volume",
    )
}

fn invocation(value: &Datum) -> Result<SandboxInvocationBinding> {
    SandboxInvocationBinding::from_datum(value)
}

fn canary(value: &Datum, expected: &Datum) -> Result<()> {
    let value = exact_node(
        value,
        "native-acknowledgement-canary-v1",
        &["path", "bytes", "invocation"],
    )?;
    let bound = invocation(field(value, "invocation")?)?;
    if !same(field(value, "invocation")?, expected)?
        || field(value, "path")? != &Datum::String(".sim-native-acknowledgement-canary-v1".into())
        || field(value, "bytes")? != &Datum::Bytes(bound.dispatch.bytes.to_vec())
    {
        return Err(super::invalid("startup canary binding differs"));
    }
    Ok(())
}

fn prepared(value: &Datum, expected: &Datum) -> Result<()> {
    let value = super::native_entry_preparation(value)?;
    if !same(field(value, "invocation")?, expected)?
        || nonempty_string(field(value, "gate")?, "entry gate")?.is_empty()
        || canonical_u64(field(value, "entry-pid")?, "entry pid")? == 0
        || field(value, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("startup prepared-entry binding differs"));
    }
    field(value, "entry-image")?.content_id()?;
    Ok(())
}

#[derive(Clone, Copy)]
enum CaptureExpectation {
    Completed(lifecycle::CompletedOutcome),
    UnreleasedFailure,
    /// A completed capture retained after a verified terminal (the
    /// diagnostic-publication site): exact completed capture diagnostics
    /// with whatever wait status the payload itself ended with.
    AnyCompleted,
}

struct Capture<'a> {
    output: Option<&'a Datum>,
    observed_prefixes: Option<&'a Datum>,
    raw_wait_status: Option<i32>,
}

fn observed_prefixes(value: &Datum) -> Result<()> {
    let value = exact_node(
        value,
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
    if !matches!(field(value, "stdout")?, Datum::Bytes(_))
        || !matches!(field(value, "stderr")?, Datum::Bytes(_))
        || field(value, "truncated")? != &Datum::Bool(false)
        || field(value, "stdout-error")? != &Datum::Nil
        || field(value, "stderr-error")? != &Datum::Nil
        || field(value, "completion-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("stopped capture prefixes differ"));
    }
    Ok(())
}

fn capture(value: &Datum, expectation: CaptureExpectation) -> Result<Capture<'_>> {
    let value = exact_node(
        value,
        "native-capture-diagnostics-v1",
        &[
            "classification",
            "output",
            "observed-prefixes",
            "completion-qualified",
        ],
    )?;
    if field(value, "completion-qualified")? != &Datum::Bool(false) {
        return Err(super::invalid("capture qualification marker differs"));
    }
    let expected_stopped = match expectation {
        CaptureExpectation::Completed(lifecycle::CompletedOutcome::StoppedAfterTimeout) => {
            Some("capture-stopped-after-timeout")
        }
        CaptureExpectation::Completed(lifecycle::CompletedOutcome::StoppedAfterCancellation) => {
            Some("capture-stopped-after-cancellation")
        }
        _ => None,
    };
    if let Some(classification) = expected_stopped {
        if field(value, "classification")? != &Datum::String(classification.into())
            || field(value, "output")? != &Datum::Nil
        {
            return Err(super::invalid("stopped capture contract differs"));
        }
        let prefixes = field(value, "observed-prefixes")?;
        observed_prefixes(prefixes)?;
        return Ok(Capture {
            output: None,
            observed_prefixes: Some(prefixes),
            raw_wait_status: None,
        });
    }
    if field(value, "classification")? != &Datum::String("capture-completed".into())
        || field(value, "observed-prefixes")? != &Datum::Nil
    {
        return Err(super::invalid("capture completion contract differs"));
    }
    let output = field(value, "output")?;
    if output == &Datum::Nil {
        return Err(super::invalid("completed capture output absent"));
    }
    let output = exact_node(
        output,
        "native-captured-bytes-v1",
        &[
            "stdout",
            "stderr",
            "raw-wait-status",
            "truncated",
            "capture-elapsed-nanoseconds",
        ],
    )?;
    if !matches!(field(output, "stdout")?, Datum::Bytes(_))
        || !matches!(field(output, "stderr")?, Datum::Bytes(_))
        || field(output, "truncated")? != &Datum::Bool(false)
    {
        return Err(super::invalid("captured output types differ"));
    }
    canonical_u64(
        field(output, "capture-elapsed-nanoseconds")?,
        "capture elapsed",
    )?;
    let Datum::String(raw_wait_status_text) = field(output, "raw-wait-status")? else {
        return Err(super::invalid("raw wait status absent"));
    };
    let raw_wait_status = raw_wait_status_text
        .parse::<i32>()
        .map_err(|_| super::invalid("raw wait status differs"))?;
    let expected = match expectation {
        CaptureExpectation::Completed(outcome) => Some(
            outcome
                .raw_wait_status()
                .ok_or_else(|| super::invalid("completed wait status is unsupported"))?,
        ),
        CaptureExpectation::UnreleasedFailure | CaptureExpectation::AnyCompleted => None,
    };
    if raw_wait_status.to_string() != *raw_wait_status_text
        || expected.is_some_and(|expected| raw_wait_status != expected)
        || matches!(expectation, CaptureExpectation::UnreleasedFailure) && raw_wait_status == 0
    {
        return Err(super::invalid("captured terminal outcome differs"));
    }
    Ok(Capture {
        output: Some(output),
        observed_prefixes: None,
        raw_wait_status: Some(raw_wait_status),
    })
}

fn rows<'a>(snapshot: &'a VerifiedSnapshot, suffix: &[&str]) -> Result<Vec<&'a Datum>> {
    layout(snapshot, suffix).map(|(payloads, _)| payloads)
}

/// The build controller policy the startup configuration (payload 0)
/// selects: the layout is read from the configuration, never inferred from
/// the rows.
fn configured_controller(snapshot: &VerifiedSnapshot) -> Result<Option<std::path::PathBuf>> {
    let first = snapshot
        .entries()
        .first()
        .ok_or_else(|| super::invalid("startup snapshot entry absent"))?;
    let bytes = consumed_startup_configuration(one_payload(snapshot, first)?)?;
    crate::administrative_installation::startup::configured_build_controller(bytes)
        .map_err(|error| super::invalid(error.to_string()))
}

/// The startup payloads in the uncontrolled index order (controller rows
/// removed), and the controller rows when the configuration selects one. A
/// controlled configuration has only the complete layout.
fn layout<'a>(
    snapshot: &'a VerifiedSnapshot,
    suffix: &[&str],
) -> Result<(Vec<&'a Datum>, Option<ControllerRows<'a>>)> {
    let Some(policy) = configured_controller(snapshot)? else {
        return Ok((rows_of(snapshot, COMMON_KINDS, suffix)?, None));
    };
    if suffix != COMPLETE_SUFFIX {
        return Err(super::invalid(
            "a controlled startup has only the complete controlled layout",
        ));
    }
    let observed_at = COMMON_KINDS.len() + CONTROLLER_START.len() + COMPLETE_SUFFIX.len() - 1;
    let mut kinds = COMMON_KINDS[..CONTROLLER_START_AT].to_vec();
    kinds.extend(CONTROLLER_START);
    kinds.extend(&COMMON_KINDS[CONTROLLER_START_AT..]);
    kinds.extend(&COMPLETE_SUFFIX[..COMPLETE_SUFFIX.len() - 1]);
    kinds.push(CONTROLLER_OBSERVED);
    kinds.extend(&COMPLETE_SUFFIX[COMPLETE_SUFFIX.len() - 1..]);
    let all = rows_of(snapshot, &kinds, &[])?;
    let controller = ControllerRows {
        policy,
        listen_intent: all[CONTROLLER_START_AT],
        listen_observed: all[CONTROLLER_START_AT + 1],
        admitted: all[CONTROLLER_START_AT + 2],
        observed: all[observed_at],
    };
    let payloads = all
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            !(CONTROLLER_START_AT..CONTROLLER_START_AT + CONTROLLER_START.len()).contains(index)
                && *index != observed_at
        })
        .map(|(_, payload)| *payload)
        .collect();
    Ok((payloads, Some(controller)))
}

/// The unit and invocation of the one admitted installed controller, if the
/// startup journal admitted one. Read only after the journal verified, so a
/// runner can bind the accepted cancellation to the controller unit it ran.
///
/// # Errors
/// Refuses more than one admission or an admission without its identity.
pub(crate) fn admitted_controller(snapshot: &VerifiedSnapshot) -> Result<Option<(String, String)>> {
    let admitted = snapshot
        .entries()
        .iter()
        .filter(|entry| {
            entry.kind == Symbol::qualified("local-check", "administrative-controller-admitted")
        })
        .collect::<Vec<_>>();
    let [entry] = admitted.as_slice() else {
        return if admitted.is_empty() {
            Ok(None)
        } else {
            Err(super::invalid(
                "startup journal admits more than one controller",
            ))
        };
    };
    let value = one_payload(snapshot, entry)?;
    let (Datum::String(unit), Datum::String(invocation)) =
        (field(value, "unit")?, field(value, "invocation")?)
    else {
        return Err(super::invalid("controller admission identity is not text"));
    };
    Ok(Some((unit.clone(), invocation.clone())))
}

/// The physical startup journal position of the row at `logical`, the
/// position it has in the uncontrolled layout. Readers that address a
/// verified startup journal by fixed position go through this, so the
/// controller rows (selected by configuration) never shift what they read.
///
/// # Errors
/// Refuses an unreadable startup configuration.
pub(crate) fn physical_index(snapshot: &VerifiedSnapshot, logical: usize) -> Result<usize> {
    if configured_controller(snapshot)?.is_none() {
        return Ok(logical);
    }
    let observed_at = COMMON_KINDS.len() + CONTROLLER_START.len() + COMPLETE_SUFFIX.len() - 1;
    let shifted = if logical < CONTROLLER_START_AT {
        logical
    } else {
        logical + CONTROLLER_START.len()
    };
    Ok(if shifted >= observed_at {
        shifted + 1
    } else {
        shifted
    })
}

/// The installed build controller's rows bind its listen record to the
/// configured policy and installation endpoint; its admission to the policy's
/// unit on the admin service's boot, as a service distinct from the admin
/// service, under a policy whose connector uid is neither root nor the
/// workload (a property of the policy the producer enforces on the peer; the
/// admission does not carry the observed peer uid); and its observation to
/// the exact request frame it received and the lifecycle's own cancellation.
fn validate_controller_rows(
    controller: &ControllerRows<'_>,
    payloads: &[&Datum],
    service: &AdministrativeServiceCorrelation,
    request: &evidence_exec::LocalCheckRequest,
    cancellation: Option<&Datum>,
) -> Result<()> {
    let listen = exact_node(
        controller.listen_intent,
        "administrative-controller-listen-v1",
        &["policy", "endpoint"],
    )?;
    let installation = consumed_startup_installation_configuration(payloads[0])?;
    let endpoint = crate::administrative_installation::configured_endpoint(installation)
        .map_err(|error| super::invalid(error.to_string()))?;
    if !same(controller.listen_intent, controller.listen_observed)?
        || field(listen, "policy")?
            != &Datum::String(controller.policy.to_string_lossy().into_owned())
        || field(listen, "endpoint")? != &Datum::String(endpoint.to_string_lossy().into_owned())
    {
        return Err(super::invalid("controller listen record differs"));
    }
    let admitted = exact_node(
        controller.admitted,
        "administrative-controller-admission-v1",
        &["policy", "unit", "invocation", "boot", "pid", "start-ticks"],
    )?;
    let policy = exact_node(
        field(admitted, "policy")?,
        "installed-controller-policy-v1",
        &["configuration", "configuration-file", "unit-file", "image"],
    )?;
    let Datum::Bytes(configuration) = field(policy, "configuration")? else {
        return Err(super::invalid(
            "controller policy configuration is not bytes",
        ));
    };
    let digest = controller_file_measurement(field(policy, "configuration-file")?)?;
    controller_file_measurement(field(policy, "unit-file")?)?;
    controller_file_measurement(field(policy, "image")?)?;
    // The admitted connector's process incarnation is exact and canonical.
    let Datum::String(invocation) = field(admitted, "invocation")? else {
        return Err(super::invalid("controller invocation is not a token"));
    };
    crate::service_custody::wire::token(invocation)
        .map_err(|error| super::invalid(error.to_string()))?;
    // A kernel pid is a positive 32-bit value; the producer emits nothing else.
    let pid = canonical_u64(field(admitted, "pid")?, "controller pid")?;
    if pid == 0
        || u32::try_from(pid).is_err()
        || canonical_u64(field(admitted, "start-ticks")?, "controller start ticks")? == 0
    {
        return Err(super::invalid("controller process identity differs"));
    }
    let (uid, unit) =
        crate::administrative_installation::configured_identity(configuration, request)
            .map_err(|error| super::invalid(error.to_string()))?;
    let (admin_pid, _) =
        super::process_identity(field(service.canonical_datum(), "main-process")?)?;
    if field(admitted, "unit")? != &Datum::String(unit.clone())
        || field(admitted, "boot")? != field(service.canonical_datum(), "boot")?
        || unit == service.unit()
        || field(admitted, "invocation")? == &Datum::String(service.invocation().into())
        || field(admitted, "pid")? == &Datum::String(admin_pid.to_string())
    {
        return Err(super::invalid(
            "controller admission is not the policy's own service on the admin boot",
        ));
    }
    let entry = exact_node(
        payloads[11],
        "native-entry-intent-v1",
        &["destination", "uid", "gid"],
    )?;
    let workload = canonical_u64(field(entry, "uid")?, "workload uid")?;
    if digest != Sha256::digest(configuration).as_slice() || uid == 0 || u64::from(uid) == workload
    {
        return Err(super::invalid(
            "controller admission is not a distinct non-root connector of its policy",
        ));
    }
    let observed = exact_node(
        controller.observed,
        "administrative-controller-observation-v1",
        &["received", "control", "cleanup-qualified"],
    )?;
    let frame = crate::administrative_installation::controller_request_frame(request)
        .and_then(|frame| {
            sim_lib_server::encode_transport_frame(&frame).map_err(std::io::Error::other)
        })
        .map_err(|error| super::invalid(error.to_string()))?;
    let Some(cancellation) = cancellation else {
        return Err(super::invalid(
            "controlled lifecycle has no cancellation row",
        ));
    };
    if field(observed, "received")? != &Datum::Bytes(frame)
        || !same(field(observed, "control")?, cancellation)?
        || field(cancellation, "reason")?
            != &Datum::String("installed controller requested cancellation".into())
        || field(observed, "cleanup-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("controller observation differs"));
    }
    Ok(())
}

fn rows_of<'a>(
    snapshot: &'a VerifiedSnapshot,
    prefix: &[&str],
    suffix: &[&str],
) -> Result<Vec<&'a Datum>> {
    let expected = prefix.len() + suffix.len();
    if snapshot.entries().len() != expected {
        let observed = snapshot
            .entries()
            .iter()
            .map(|entry| entry.kind.as_qualified_str())
            .collect::<Vec<_>>()
            .join(",");
        return Err(super::invalid(format!(
            "startup journal length differs: observed {} [{observed}], expected {expected}",
            snapshot.entries().len(),
        )));
    }
    let projected = snapshot
        .entries()
        .iter()
        .flat_map(|entry| entry.payloads.iter())
        .collect::<BTreeSet<_>>();
    if projected.len() != snapshot.datums().len()
        || snapshot.datums().keys().any(|id| !projected.contains(id))
    {
        return Err(super::invalid("startup snapshot contains unbound objects"));
    }
    let kinds = prefix.iter().chain(suffix).copied();
    let mut previous = None;
    let mut payloads = Vec::with_capacity(snapshot.entries().len());
    for (index, (entry, kind)) in snapshot.entries().iter().zip(kinds).enumerate() {
        if entry.sequence != index as u64
            || entry.previous != previous
            || entry.kind != Symbol::qualified("local-check", kind)
        {
            return Err(super::invalid("startup journal owner chain differs"));
        }
        payloads.push(one_payload(snapshot, entry)?);
        previous = Some(entry.id.clone());
    }
    let head = snapshot
        .head()
        .ok_or_else(|| super::invalid("startup snapshot head absent"))?;
    let last = snapshot
        .entries()
        .last()
        .ok_or_else(|| super::invalid("startup snapshot entry absent"))?;
    if head.sequence != last.sequence || head.entry != last.id {
        return Err(super::invalid("startup snapshot head differs"));
    }
    Ok(payloads)
}

fn common<'a>(
    snapshot: &'a VerifiedSnapshot,
    suffix: &[&str],
) -> Result<(Vec<&'a Datum>, Startup<'a>)> {
    let payloads = rows(snapshot, suffix)?;
    let startup = startup_of(&payloads, payloads[14])?;
    Ok((payloads, startup))
}

fn startup_of<'a>(payloads: &[&'a Datum], prepared: &'a Datum) -> Result<Startup<'a>> {
    let inputs = payloads[0];
    let consumed = consumed_startup(inputs)?;
    for index in [1, 2, 4] {
        if !same(payloads[index], inputs)? {
            return Err(super::invalid("startup configuration prefix differs"));
        }
    }
    domain(payloads[3], "administrative-query-observed-v1", inputs)?;
    let admitted = exact_node(
        payloads[7],
        "administrative-admitted-service-v1",
        &["inputs", "clock", "service"],
    )?;
    if !same(field(admitted, "inputs")?, inputs)? {
        return Err(super::invalid("startup admitted input differs"));
    }
    clock(field(admitted, "clock")?)?;
    if !same(field(admitted, "clock")?, field(payloads[3], "clock")?)? {
        return Err(super::invalid("startup admitted clock domain differs"));
    }
    let service =
        AdministrativeServiceCorrelation::try_from_datum(field(admitted, "service")?.clone())?;
    if service.main_process() != consumed.process {
        return Err(super::invalid(
            "consumed startup and service main process differ",
        ));
    }
    lifecycle::volume_selection(payloads[5]).map_err(|error| super::invalid(error.to_string()))?;
    volume_observation(payloads[6], payloads[5])?;
    let startup = exact_node(
        payloads[8],
        "administrative-startup-observation-v1",
        &["inputs", "query", "service", "m5-qualified", "volume"],
    )?;
    domain(
        field(startup, "query")?,
        "administrative-query-observed-v1",
        inputs,
    )?;
    same_domain_owner(payloads[3], field(startup, "query")?)?;
    volume_observation(field(startup, "volume")?, payloads[5])?;
    validate_same_volume_owner(payloads[6], field(startup, "volume")?)?;
    if !same(field(startup, "inputs")?, inputs)?
        || !same(field(startup, "service")?, service.canonical_datum())?
        || field(startup, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("startup observation closure differs"));
    }
    let destination = exact_node(
        payloads[9],
        "native-reservation-destination-v1",
        &["invocation", "installation", "volume"],
    )?;
    if !same(field(destination, "installation")?, inputs)?
        || !same(field(destination, "volume")?, payloads[5])?
    {
        return Err(super::invalid("startup reservation selection differs"));
    }
    let invocation = reservation_prefix(payloads, inputs, destination, prepared)?;
    let canary = payloads[13];
    Ok(Startup {
        inputs,
        service,
        destination,
        invocation,
        prepared,
        canary,
    })
}

fn reservation_prefix(
    payloads: &[&Datum],
    inputs: &Datum,
    destination: &Datum,
    native_prepared: &Datum,
) -> Result<SandboxInvocationBinding> {
    let invocation = invocation(field(destination, "invocation")?)?;
    let reservation = exact_node(
        payloads[10],
        "administrative-reservation-observation-v1",
        &["destination", "domain", "volume", "m5-qualified"],
    )?;
    volume_observation(field(reservation, "volume")?, payloads[5])?;
    validate_same_volume_owner(payloads[6], field(reservation, "volume")?)?;
    if !same(field(reservation, "destination")?, destination)?
        || field(reservation, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("startup reservation observation differs"));
    }
    domain(
        field(reservation, "domain")?,
        "administrative-reservation-domain-observed-v1",
        inputs,
    )?;
    if !same(
        field(field(reservation, "domain")?, "clock")?,
        field(payloads[3], "clock")?,
    )? {
        return Err(super::invalid("startup reservation clock domain differs"));
    }
    let entry = exact_node(
        payloads[11],
        "native-entry-intent-v1",
        &["destination", "uid", "gid"],
    )?;
    if !same(field(entry, "destination")?, destination)?
        || canonical_u64(field(entry, "uid")?, "workload uid")? == 0
        || canonical_u64(field(entry, "gid")?, "workload gid")?
            != u64::from(
                lifecycle::volume_selection(payloads[5])
                    .map_err(|error| super::invalid(error.to_string()))?
                    .workload_group,
            )
    {
        return Err(super::invalid("startup entry intent differs"));
    }
    if !same(payloads[12], field(destination, "invocation")?)? {
        return Err(super::invalid("startup canary intent differs"));
    }
    canary(payloads[13], payloads[12])?;
    prepared(native_prepared, payloads[12])?;
    Ok(invocation)
}
