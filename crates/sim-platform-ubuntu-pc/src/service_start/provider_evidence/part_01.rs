// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Opaque owner verification of the provider that admitted one manager start.
///
/// This value carries historical evidence, never manager, replay, M5, or
/// qualification authority. Construction requires a completed independent
/// observer import of the provider's exact startup and operation journals.
pub struct VerifiedServiceStartProviderEvidence {
    canonical: Datum,
    identity: ContentId,
    plan: Selection,
}

impl VerifiedServiceStartProviderEvidence {
    /// Canonical evidence identity for the exact provider operation and plan.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Canonical evidence value. It carries no execution authority.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }
}

impl fmt::Debug for VerifiedServiceStartProviderEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedServiceStartProviderEvidence")
            .field("identity", &content_text(&self.identity))
            .field("unit", &self.plan.unit)
            .finish_non_exhaustive()
    }
}

/// Before-acknowledgement target evidence joined to the exact verified provider.
pub struct VerifiedProviderBoundNativeAcceptance {
    target: VerifiedNativeAcceptance,
    provider: VerifiedServiceStartProviderEvidence,
    canonical: Datum,
    identity: ContentId,
    summary: String,
}

impl VerifiedProviderBoundNativeAcceptance {
    /// The only target class this composite verifier accepts.
    #[must_use]
    pub const fn class(&self) -> NativeAcceptanceClass {
        self.target.class()
    }

    /// Canonical identity binding the target failure cut to its provider operation.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Canonical composite evidence value. It carries no execution authority.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }

    /// Stable operator-facing summary; not the evidence object.
    #[must_use]
    pub const fn summary(&self) -> &str {
        self.summary.as_str()
    }

    /// Exact provider evidence joined into this result.
    #[must_use]
    pub const fn provider(&self) -> &VerifiedServiceStartProviderEvidence {
        &self.provider
    }

    pub(crate) const fn target(&self) -> &VerifiedNativeAcceptance {
        &self.target
    }

    pub(crate) fn into_target(self) -> VerifiedNativeAcceptance {
        self.target
    }
}

impl fmt::Debug for VerifiedProviderBoundNativeAcceptance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedProviderBoundNativeAcceptance")
            .field("identity", &content_text(&self.identity))
            .field("target", self.target.identity())
            .field("provider", self.provider.identity())
            .finish_non_exhaustive()
    }
}

fn join_provider_bound(
    text: &str,
    target_evidence: &VerifiedPostTerminalEvidence,
    installed_job: &[u8],
    provider: VerifiedServiceStartProviderEvidence,
) -> io::Result<VerifiedProviderBoundNativeAcceptance> {
    let target = verify_incomplete_before_acknowledgement_native_acceptance_with_observer(
        text,
        target_evidence,
        installed_job,
    )?;
    bind_provider_bound(target, provider, installed_job)
}

/// Binds one verified before-acknowledgement target to its exact provider,
/// after joining the sandbox's recorded entry runtime to the plan's pinned
/// runtime. This is shared by the live verifier and the retrospective; a
/// mismatch is fatal.
fn bind_provider_bound(
    target: VerifiedNativeAcceptance,
    provider: VerifiedServiceStartProviderEvidence,
    installed_job: &[u8],
) -> io::Result<VerifiedProviderBoundNativeAcceptance> {
    join_target_runtime(&target, &provider.plan)?;
    bind_joined(target, provider, installed_job)
}

/// Binds one verified before-acknowledgement target to its exact provider,
/// whose plan must have selected exactly `installed_job`.
fn bind_joined(
    target: VerifiedNativeAcceptance,
    provider: VerifiedServiceStartProviderEvidence,
    installed_job: &[u8],
) -> io::Result<VerifiedProviderBoundNativeAcceptance> {
    let selected_job = provider.plan.input("job")?;
    if Sha256::digest(installed_job).as_slice() != selected_job.digest {
        return Err(invalid("provider plan selected another installed job"));
    }
    if target.class() != NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement {
        return Err(invalid("provider binding selected another target class"));
    }
    let canonical = node(
        "provider-bound-before-acknowledgement-v1",
        vec![
            ("target", id_datum(target.identity())),
            ("provider", id_datum(provider.identity())),
            ("plan", id_datum(&provider.plan.identity)),
            ("native-authority", Datum::Bool(false)),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let identity = canonical.content_id().map_err(io::Error::other)?;
    let summary = format!(
        "{} provider-evidence={} provider-plan={} native-authority=false m5-qualified=false",
        target.summary(),
        content_text(provider.identity()),
        content_text(&provider.plan.identity),
    );
    Ok(VerifiedProviderBoundNativeAcceptance {
        target,
        provider,
        canonical,
        identity,
        summary,
    })
}

/// Joins the sandbox's recorded entry runtime to the plan's pinned runtime: the
/// target's prepared images must state the same `RID`, member set and `sim`
/// digest the plan's `runtime-tree.sim` binds. A plain image, another runtime
/// or another image is fatal.
fn join_target_runtime(target: &VerifiedNativeAcceptance, plan: &Selection) -> io::Result<()> {
    let images = crate::native_acceptance_verifier::entry_runtime::prepared_images_of(
        target.operation_local_binding().canonical_datum(),
    )
    .map_err(io::Error::other)?;
    join_images_to_plan(images, plan)
}

/// The pure join: the prepared-images record's entry runtime against the
/// plan's pinned runtime.
fn join_images_to_plan(images: &Datum, plan: &Selection) -> io::Result<()> {
    let prepared = crate::native_acceptance_verifier::entry_runtime::prepared_entry_runtime(images)
        .map_err(io::Error::other)?;
    let runtime = super::target::selected_runtime_plan(plan)?;
    let sim = plan.input("sim")?.digest;
    crate::native_acceptance_verifier::entry_runtime::join_plan_runtime(&prepared, &runtime, &sim)
        .map_err(io::Error::other)
}

fn verify_provider(
    evidence: &VerifiedPostTerminalEvidence,
    plan_bytes: &[u8],
) -> Result<VerifiedServiceStartProviderEvidence> {
    let plan = Selection::decode(plan_bytes)?;
    let [startup, operation] = evidence.archives();
    let startup = startup
        .snapshot()
        .ok_or("service-start provider startup archive is empty")?;
    let operation = operation
        .snapshot()
        .ok_or("service-start provider operation archive is empty")?;
    let startup_binding =
        crate::administrative_installation::verified_service_start_history_binding(startup)?;
    let provider = super::service_start_provider_identity(
        &startup_binding.configuration,
        startup_binding.installation.clone(),
    );
    let records = project_verified_lifecycle_records(operation)?;
    let record = records
        .values()
        .next()
        .ok_or("service-start provider lifecycle absent")?;
    if records.len() != 1 {
        return Err("service-start provider contains more than one lifecycle".into());
    }
    validate_record(record, &plan, &provider, &startup_binding.service)?;
    let startup_head = startup
        .head()
        .ok_or("service-start provider startup head absent")?;
    let operation_head = operation
        .head()
        .ok_or("service-start provider operation head absent")?;
    let canonical = node(
        "verified-service-start-provider-v1",
        vec![
            ("observer", id_datum(evidence.identity())),
            ("startup-head", id_datum(&startup_head.entry)),
            ("operation-head", id_datum(&operation_head.entry)),
            ("plan", id_datum(&plan.identity)),
            ("provider", provider),
            ("live-provider", startup_binding.service),
            ("intent", record.intent().canonical_datum()),
            ("dispatch", record.dispatches()[0].canonical_datum()),
            ("preparation", record.preparations()[0].canonical_datum()),
            ("release", record.releases()[0].canonical_datum()),
            ("receipt", record.receipts()[0].canonical_datum()),
            (
                "preflight-observation",
                record.observations()[0].canonical_datum(),
            ),
            (
                "terminal-observation",
                record.observations()[1].canonical_datum(),
            ),
            (
                "outcome",
                id_datum(
                    record
                        .outcome_id()
                        .ok_or("service-start provider outcome identity absent")?
                        .content_id(),
                ),
            ),
            ("native-authority", Datum::Bool(false)),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let identity = canonical.content_id()?;
    Ok(VerifiedServiceStartProviderEvidence {
        canonical,
        identity,
        plan,
    })
}

fn validate_authenticated_request(value: &Datum, plan: &Selection, provider: &Datum) -> Result<()> {
    let request = fields(
        value,
        "authenticated-service-start-request-v1",
        &[
            "frame",
            "plan",
            "uid",
            "gid",
            "client-image-path",
            "client-image-sha256",
            "provider-endpoint",
            "provider",
        ],
    )?;
    let expected_frame = sim_lib_server::encode_transport_frame(&super::request_frame(plan)?)?;
    same(
        field(request, "frame")?,
        &Datum::Bytes(expected_frame),
        "authenticated request frame",
    )?;
    same(
        field(request, "plan")?,
        &id_datum(&plan.identity),
        "authenticated request plan",
    )?;
    expect_string(field(request, "uid")?, &plan.uid.to_string(), "request uid")?;
    expect_string(field(request, "gid")?, &plan.gid.to_string(), "request gid")?;
    let client = plan.input("client-image")?;
    expect_string(
        field(request, "client-image-path")?,
        &client.path.display().to_string(),
        "client image path",
    )?;
    same(
        field(request, "client-image-sha256")?,
        &Datum::Bytes(client.digest.to_vec()),
        "client image digest",
    )?;
    expect_string(
        field(request, "provider-endpoint")?,
        &plan.provider_endpoint.display().to_string(),
        "provider endpoint",
    )?;
    same(field(request, "provider")?, provider, "request provider")
}

fn validate_record_common<'a>(
    record: &'a OperationLifecycleRecord,
    plan: &Selection,
    provider: &Datum,
) -> Result<&'a [(Symbol, Datum)]> {
    if record.intent().operation() != "platform/service-start"
        || record.intent().replay_policy() != ReplayPolicy::ExactlyOnce
        || record.intent().intended_result()
            != &Datum::Symbol(Symbol::qualified("platform", "service-activated"))
    {
        return Err("service-start provider intent differs".into());
    }
    let target = fields(
        record.intent().target(),
        "system-service-start-target-v2",
        &["plan", "authenticated-request", "closure"],
    )?;
    same(field(target, "plan")?, &plan.canonical, "provider plan")?;
    validate_authenticated_request(field(target, "authenticated-request")?, plan, provider)?;

    let closure = fields(
        field(target, "closure")?,
        "system-service-start-effect-custody-v1",
        &[
            "target",
            "plan",
            "fence-path",
            "fence-sha256",
            "journal-path",
            "journal-device",
            "journal-inode",
            "journal-uid",
            "journal-gid",
        ],
    )?;
    same(
        field(closure, "plan")?,
        &id_datum(&plan.identity),
        "effect plan",
    )?;
    expect_string(
        field(closure, "fence-path")?,
        &plan.fence_path().display().to_string(),
        "effect fence path",
    )?;
    if !matches!(field(closure, "fence-sha256")?, Datum::Bytes(digest) if digest.len() == 32) {
        return Err("effect fence digest is not a SHA-256 digest".into());
    }
    expect_string(
        field(closure, "journal-path")?,
        &plan.journal.display().to_string(),
        "effect journal path",
    )?;
    expect_string(
        field(closure, "journal-device")?,
        &plan.journal_identity.device.to_string(),
        "effect journal device",
    )?;
    expect_string(
        field(closure, "journal-inode")?,
        &plan.journal_identity.inode.to_string(),
        "effect journal inode",
    )?;
    expect_string(field(closure, "journal-uid")?, "0", "effect journal uid")?;
    expect_string(field(closure, "journal-gid")?, "0", "effect journal gid")?;

    let grant_authority = fields(
        record.grant().authority(),
        "system-service-start-authority-v1",
        &[
            "plan", "provider", "unit", "uid", "gid", "verb", "restart", "stop", "reload", "enable",
        ],
    )?;
    same(
        field(grant_authority, "plan")?,
        &id_datum(&plan.identity),
        "grant plan",
    )?;
    same(
        field(grant_authority, "provider")?,
        provider,
        "grant provider",
    )?;
    expect_string(field(grant_authority, "unit")?, &plan.unit, "grant unit")?;
    expect_string(
        field(grant_authority, "uid")?,
        &plan.uid.to_string(),
        "grant uid",
    )?;
    expect_string(
        field(grant_authority, "gid")?,
        &plan.gid.to_string(),
        "grant gid",
    )?;
    expect_string(field(grant_authority, "verb")?, "start", "grant verb")?;
    for denied in ["restart", "stop", "reload", "enable"] {
        if field(grant_authority, denied)? != &Datum::Bool(false) {
            return Err(format!("service-start grant permits {denied}").into());
        }
    }
    if record.grant().capability() != &CapabilityName::new("platform/service-start") {
        return Err("service-start provider capability differs".into());
    }
    Ok(target)
}

fn validate_dispatch(
    dispatch: &FencedDispatch,
    plan: &Selection,
    provider: &Datum,
    target: &[(Symbol, Datum)],
) -> Result<()> {
    let performer = fields(
        dispatch.performer(),
        "systemd-start-performer-v1",
        &[
            "plan",
            "effect-custody",
            "authority",
            "unit",
            "program",
            "root",
        ],
    )?;
    same(field(performer, "plan")?, &plan.canonical, "performer plan")?;
    same(
        field(performer, "effect-custody")?,
        field(target, "closure")?,
        "performer custody",
    )?;
    same(
        field(performer, "authority")?,
        provider,
        "performer provider",
    )?;
    expect_string(field(performer, "unit")?, &plan.unit, "performer unit")?;
    expect_string(
        field(performer, "program")?,
        "systemd-manager",
        "performer program",
    )?;
    expect_string(field(performer, "root")?, "host-root", "performer root")?;
    Ok(())
}

fn validate_preparation(
    preparation: &LifecyclePreparation,
    dispatch: &FencedDispatch,
    plan: &Selection,
    live_provider: &Datum,
    target: &[(Symbol, Datum)],
) -> Result<()> {
    if preparation.dispatch() != dispatch.id() {
        return Err("service-start preparation dispatch differs".into());
    }
    let prepared = fields(
        preparation.binding(),
        "systemd-start-preparation-v1",
        &[
            "plan",
            "effect-custody",
            "authority",
            "unit",
            "manager-endpoint",
            "manager-pid",
            "manager-start-time",
        ],
    )?;
    same(
        field(prepared, "plan")?,
        &plan.canonical,
        "preparation plan",
    )?;
    same(
        field(prepared, "effect-custody")?,
        field(target, "closure")?,
        "preparation custody",
    )?;
    same(
        field(prepared, "authority")?,
        live_provider,
        "preparation live provider",
    )?;
    expect_string(field(prepared, "unit")?, &plan.unit, "preparation unit")?;
    expect_string(
        field(prepared, "manager-endpoint")?,
        &plan.manager_endpoint.display().to_string(),
        "preparation manager endpoint",
    )?;
    positive_decimal(field(prepared, "manager-pid")?, "manager pid")?;
    positive_decimal(field(prepared, "manager-start-time")?, "manager start time")?;
    Ok(())
}

fn validate_release(release: &LifecycleRelease, record: &OperationLifecycleRecord) -> Result<()> {
    if !record
        .dispatches()
        .iter()
        .any(|dispatch| dispatch.id() == release.dispatch())
        || !record
            .preparations()
            .iter()
            .any(|preparation| preparation.id() == release.preparation())
        || !record
            .leases()
            .iter()
            .any(|lease| lease.id() == release.lease())
    {
        return Err("service-start release binding differs".into());
    }
    Ok(())
}

fn validate_progress_receipt(
    receipt: &LifecycleReceipt,
    record: &OperationLifecycleRecord,
    unit: &str,
) -> Result<()> {
    if !record
        .dispatches()
        .iter()
        .any(|dispatch| dispatch.id() == receipt.dispatch())
        || receipt.release().is_some_and(|release| {
            !record
                .releases()
                .iter()
                .any(|candidate| candidate.id() == release)
        })
    {
        return Err("service-start receipt binding differs".into());
    }
    let value = fields(
        receipt.raw(),
        "systemd-start-performer-response-v1",
        &["unit", "attempt", "postflight"],
    )?;
    expect_string(field(value, "unit")?, unit, "manager receipt unit")?;
    validate_manager_attempt(field(value, "attempt")?)?;
    validate_manager_postflight(field(value, "postflight")?)?;
    Ok(())
}

fn validate_record(
    record: &OperationLifecycleRecord,
    plan: &Selection,
    provider: &Datum,
    live_provider: &Datum,
) -> Result<()> {
    let target = validate_record_common(record, plan, provider)?;
    if record.cancellation().is_some()
        || record.attempts().len() != 1
        || record.leases().len() != 1
        || record.dispatches().len() != 1
        || !record.reservations().is_empty()
        || record.preparations().len() != 1
        || record.releases().len() != 1
        || record.receipts().len() != 1
        || record.observations().len() != 2
        || record.last_step() != OperationStep::OutcomePersisted
        || !matches!(record.outcome(), Some(OperationOutcome::Verified { .. }))
    {
        return Err(format!(
            "service-start provider lifecycle cardinality or terminal state differs: cancellation={} attempts={} leases={} dispatches={} reservations={} preparations={} releases={} receipts={} observations={} last={:?} outcome={:?}",
            record.cancellation().is_some(),
            record.attempts().len(),
            record.leases().len(),
            record.dispatches().len(),
            record.reservations().len(),
            record.preparations().len(),
            record.releases().len(),
            record.receipts().len(),
            record.observations().len(),
            record.last_step(),
            record.outcome(),
        )
        .into());
    }
    let dispatch = &record.dispatches()[0];
    validate_dispatch(dispatch, plan, provider, target)?;

    let preparation = &record.preparations()[0];
    validate_preparation(preparation, dispatch, plan, live_provider, target)?;

    let release = &record.releases()[0];
    validate_release(release, record)?;
    let receipt = &record.receipts()[0];
    validate_progress_receipt(receipt, record, &plan.unit)?;
    if receipt.release() != Some(release.id()) {
        return Err("service-start receipt binding differs".into());
    }
    validate_manager_receipt(receipt.raw(), &plan.unit)?;
    let preflight = &record.observations()[0];
    if preflight.dispatch().is_some()
        || preflight.receipt().is_some()
        || preflight.preparation().is_some()
        || preflight.release().is_some()
        || !matches!(
            preflight.response(),
            PostconditionResponse::NotSatisfied { observed, .. }
                if observed == &Datum::Symbol(Symbol::qualified("platform", "service-never-started"))
        )
    {
        return Err("service-start preflight observation differs".into());
    }
    let observation = &record.observations()[1];
    same(
        preflight.observer(),
        observation.observer(),
        "service-start observer identity",
    )?;
    let observer = fields(
        observation.observer(),
        "systemd-activation-observer-v1",
        &["anchor", "target", "effect-custody", "expected"],
    )?;
    same(
        field(observer, "target")?,
        record.intent().target(),
        "observer target",
    )?;
    same(
        field(observer, "effect-custody")?,
        field(target, "closure")?,
        "observer custody",
    )?;
    same(
        field(observer, "expected")?,
        record.intent().intended_result(),
        "observer expectation",
    )?;
    if observation.dispatch() != Some(dispatch.id())
        || observation.receipt() != Some(receipt.id())
        || observation.preparation() != Some(preparation.id())
        || observation.release() != Some(release.id())
        || observation.last_durable_step() != OperationStep::ReceiptPersisted
        || record.outcome_observation() != Some(observation.id())
    {
        return Err("service-start terminal observation binding differs".into());
    }
    let PostconditionResponse::Satisfied { observed, evidence } = observation.response() else {
        return Err("service-start terminal observation is not satisfied".into());
    };
    same(
        observed,
        record.intent().intended_result(),
        "observed result",
    )?;
    validate_activation_observation(field(observer, "anchor")?, evidence, plan)?;
    Ok(())
}
