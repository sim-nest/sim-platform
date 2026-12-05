// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const MAX_BYTES: usize = 1024 * 1024;

const AGGREGATE: usize = 512 * 1024;

/// Exact semantic class established by the native owner verifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeAcceptanceClass {
    /// A completed local check independently satisfied its exact contract.
    CompletedSuccess,
    /// A completed local check independently diverged through a nonzero exit.
    CompletedDiverged,
    /// A released local check hit its wall-time bound and cleanup was observed.
    StoppedAfterTimeout,
    /// A released local check accepted authenticated cancellation and cleanup was observed.
    StoppedAfterCancellation,
    /// A terminalized before-CAS operation remained durably incomplete.
    IncompleteBeforeFinalBeforeCas,
    /// A terminalized operation committed preparation but failed before its acknowledgement.
    IncompleteBeforeFinalBeforeAcknowledgement,
    /// The native owner refused the installed command before any release, and
    /// the unreleased entry was stopped and cleaned up.
    RefusedBeforeRelease,
    /// A selected failure after the gate opened was disposed of by that
    /// site's real branch: stopped once before a verified terminal, or left
    /// unstopped with its diagnostics retained after one, then cleaned up.
    ReleasedErrorDisposed,
}

impl NativeAcceptanceClass {
    /// Stable operator-facing class name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CompletedSuccess => "complete-observe-success",
            Self::CompletedDiverged => "complete-observe-diverged",
            Self::StoppedAfterTimeout => "stopped-after-timeout",
            Self::StoppedAfterCancellation => "stopped-after-cancellation",
            Self::IncompleteBeforeFinalBeforeCas => "incomplete-before-final-before-cas",
            Self::IncompleteBeforeFinalBeforeAcknowledgement => {
                "incomplete-before-final-before-acknowledgement"
            }
            Self::RefusedBeforeRelease => "refused-before-release",
            Self::ReleasedErrorDisposed => "released-error-disposed",
        }
    }
}

/// Opaque, content-addressed result of joining native records through their owners.
///
/// Construction is private to this verifier. The canonical value is evidence
/// input for a neutral checker; it never carries platform authority or M5
/// qualification.
pub struct VerifiedNativeAcceptance {
    class: NativeAcceptanceClass,
    canonical: Datum,
    identity: ContentId,
    summary: String,
    installed: VerifiedNativeJob,
    operation_local_binding: VerifiedOperationLocalSpecimenBinding,
    post_terminal_domain: Option<VerifiedPostTerminalDomainObservation>,
    stop_record: Option<crate::native_acceptance_diagnostic::StopRecordFacts>,
    output_mutation: Option<VerifiedOutputMutation>,
    manifest_command: Option<VerifiedManifestCommand>,
    owner_refusal: Option<VerifiedOwnerRefusal>,
    post_gate_site: Option<&'static str>,
}

/// A manifest-bound command the native owner refused before release because
/// its script is not the selected manifest field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct VerifiedOwnerRefusal {
    /// Selected manifest entry name.
    pub(super) name: String,
    /// Selected field.
    pub(super) field: String,
    /// Content identity of the whole owner manifest the owner read.
    pub(super) manifest: ContentId,
    /// Content identity of the field's bytes in that manifest.
    pub(super) field_content: ContentId,
    /// Content identity of the refused script bytes, never `field_content`.
    pub(super) script: ContentId,
}

/// An interpreter command proven by its owner to be one owner-manifest field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct VerifiedManifestCommand {
    /// Selected manifest entry name, for example a repository.
    pub(super) name: String,
    /// Selected field, for example `validation_command`.
    pub(super) field: String,
    /// Content identity of the whole owner manifest.
    pub(super) manifest: ContentId,
    /// Content identity of the exact script bytes.
    pub(super) script: ContentId,
}

/// Every declared output of a checkout command changed from the copied input
/// to the contract's expected content.
///
/// Derived only from the durable entry preparation's checkout record, which
/// holds what the payload found, and the cleanup record's post-images, read
/// before scratch cleanup emptied the workspace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct VerifiedOutputMutation {
    /// `(resource, relative path, pre-image, post-image)` per output.
    pub(super) outputs: Vec<(String, String, ContentId, ContentId)>,
}

/// Opaque typed observation made by the native owner after the original entry
/// reached a terminal state and while the original domain remained in custody.
pub(super) struct VerifiedPostTerminalDomainObservation {
    canonical: Datum,
    identity: ContentId,
}

impl VerifiedNativeAcceptance {
    /// Exact owner-derived classification.
    #[must_use]
    pub const fn class(&self) -> NativeAcceptanceClass {
        self.class
    }

    /// Canonical evidence value binding every accepted input and semantic join.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }

    /// Content identity of [`Self::canonical_datum`].
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Stable human-readable projection. This text is not the evidence object.
    #[must_use]
    pub const fn summary(&self) -> &str {
        self.summary.as_str()
    }

    /// Exact installed command and native input closure accepted by the owner join.
    ///
    /// This projection carries no execution authority. It exists so a neutral
    /// checker can derive support from the inputs the installed owner actually
    /// consumed instead of reconstructing them from logs or caller claims.
    #[must_use]
    pub const fn installed_job(&self) -> &VerifiedNativeJob {
        &self.installed
    }

    /// Exact measured-image, source and durable-preparation closure for this specimen.
    ///
    /// The returned projection carries neither native authority nor M5 qualification.
    #[must_use]
    pub const fn operation_local_binding(&self) -> &VerifiedOperationLocalSpecimenBinding {
        &self.operation_local_binding
    }

    pub(super) const fn post_terminal_domain(
        &self,
    ) -> Option<&VerifiedPostTerminalDomainObservation> {
        self.post_terminal_domain.as_ref()
    }

    /// Owner-proven manifest command of a manifest-bound command.
    pub(super) const fn manifest_command(&self) -> Option<&VerifiedManifestCommand> {
        self.manifest_command.as_ref()
    }

    /// Failed post-gate site of a released-error-disposed specimen.
    pub(super) const fn post_gate_site(&self) -> Option<&'static str> {
        self.post_gate_site
    }

    /// Owner refusal of a refused-before-release specimen.
    pub(super) const fn owner_refusal(&self) -> Option<&VerifiedOwnerRefusal> {
        self.owner_refusal.as_ref()
    }

    /// Output mutation of a checkout command, when every output changed.
    pub(super) const fn output_mutation(&self) -> Option<&VerifiedOutputMutation> {
        self.output_mutation.as_ref()
    }

    /// Validated record of the one native stop, for the two stop classes only.
    pub(super) const fn stop_record(
        &self,
    ) -> Option<&crate::native_acceptance_diagnostic::StopRecordFacts> {
        self.stop_record.as_ref()
    }
}

impl VerifiedPostTerminalDomainObservation {
    pub(super) const fn identity(&self) -> &ContentId {
        &self.identity
    }

    pub(super) const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }
}

impl fmt::Debug for VerifiedNativeAcceptance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedNativeAcceptance")
            .field("class", &self.class)
            .field("identity", &content_text(&self.identity))
            .finish_non_exhaustive()
    }
}

fn id_datum(id: &ContentId) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", "content-id-v1"),
        fields: vec![
            (
                Symbol::new("algorithm"),
                Datum::Symbol(id.algorithm.clone()),
            ),
            (Symbol::new("digest"), Datum::Bytes(id.bytes.to_vec())),
        ],
    }
}

fn terminal_datum(terminal: &AdministrativeTerminal) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", "administrative-terminal-v1"),
        fields: vec![
            (Symbol::new("unit"), Datum::String(terminal.unit().into())),
            (
                Symbol::new("invocation"),
                Datum::String(terminal.invocation().into()),
            ),
            (
                Symbol::new("result"),
                Datum::String(terminal.result().into()),
            ),
            (Symbol::new("code"), Datum::String(terminal.code().into())),
            (
                Symbol::new("status"),
                Datum::String(terminal.status().into()),
            ),
        ],
    }
}

struct Complete {
    diagnostic: NativeAcceptanceDiagnostic,
    terminal: AdministrativeTerminal,
    terminal_line: String,
    body: String,
}

struct Incomplete {
    cut: Datum,
    terminal: AdministrativeTerminal,
}

/// Opaque owner-verified projection of one installed native job.
///
/// Construction remains private to the complete startup/lifecycle join. The
/// public accessors expose checked data, never a launcher or live authority.
#[derive(Clone, Debug)]
pub struct VerifiedNativeJob {
    identity: ContentId,
    command: CommandSpec,
    uid: u32,
    request: LocalCheckRequest,
    contract: OutputContract,
    lease: Datum,
    native_inputs: Datum,
}

impl VerifiedNativeJob {
    /// Identity of the exact protected installed-job bytes.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Complete command selected by the installed boot owner.
    #[must_use]
    pub const fn command(&self) -> &CommandSpec {
        &self.command
    }

    /// Exact local-check request bound to the installed command.
    #[must_use]
    pub const fn request(&self) -> &LocalCheckRequest {
        &self.request
    }

    /// Exact intended result joined to the durable lifecycle.
    #[must_use]
    pub const fn output_contract(&self) -> &OutputContract {
        &self.contract
    }

    /// Non-administrative workload identity selected by protected input.
    #[must_use]
    pub const fn workload_uid(&self) -> u32 {
        self.uid
    }

    /// Canonical closure of the consumed launcher paths, source mappings,
    /// journal paths, mode, command, request, and finite lease.
    #[must_use]
    pub const fn native_inputs_datum(&self) -> &Datum {
        &self.native_inputs
    }

    /// Durable lifecycle lease joined to this installed selection.
    #[must_use]
    pub const fn lease_datum(&self) -> &Datum {
        &self.lease
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VerifiedObservationClass {
    Satisfied,
    Diverged,
    StoppedAfterTimeout,
    StoppedAfterCancellation,
}

struct VerifiedObservation {
    class: VerifiedObservationClass,
    exit: Option<i32>,
    observed: Datum,
    evidence: Datum,
    outcome: ContentId,
    stop: Option<crate::native_acceptance_diagnostic::StopRecordFacts>,
}

struct AcceptanceInputs<'a> {
    record: &'a [u8],
    startup: &'a VerifiedSnapshot,
    operation: &'a VerifiedSnapshot,
    installed: &'a VerifiedNativeJob,
    terminal: &'a AdministrativeTerminal,
    observation: Option<&'a VerifiedObservation>,
    quota_currentness: Option<&'a ContentId>,
    post_terminal_domain: Option<&'a Datum>,
    output_mutation: Option<VerifiedOutputMutation>,
    manifest_command: Option<VerifiedManifestCommand>,
    owner_refusal: Option<VerifiedOwnerRefusal>,
    post_gate_site: Option<&'static str>,
}

fn verified_post_terminal_domain(
    canonical: Option<&Datum>,
) -> Result<Option<VerifiedPostTerminalDomainObservation>> {
    canonical
        .map(|canonical| -> Result<_> {
            Ok(VerifiedPostTerminalDomainObservation {
                identity: canonical.content_id()?,
                canonical: canonical.clone(),
            })
        })
        .transpose()
}

fn acceptance_observation(
    observation: Option<&VerifiedObservation>,
) -> (Datum, Datum, Datum, Datum, Datum) {
    observation.map_or(
        (Datum::Nil, Datum::Nil, Datum::Nil, Datum::Nil, Datum::Nil),
        |observation| {
            (
                Datum::Symbol(Symbol::qualified(
                    "native-acceptance-outcome",
                    match observation.class {
                        VerifiedObservationClass::Satisfied => "satisfied",
                        VerifiedObservationClass::Diverged => "diverged",
                        VerifiedObservationClass::StoppedAfterTimeout => "stopped-after-timeout",
                        VerifiedObservationClass::StoppedAfterCancellation => {
                            "stopped-after-cancellation"
                        }
                    },
                )),
                observation
                    .exit
                    .map_or(Datum::Nil, |exit| Datum::String(exit.to_string())),
                observation.observed.clone(),
                observation.evidence.clone(),
                id_datum(&observation.outcome),
            )
        },
    )
}

fn require_acceptance_owner(
    class: NativeAcceptanceClass,
    inputs: &AcceptanceInputs<'_>,
) -> Result<()> {
    if (class == NativeAcceptanceClass::RefusedBeforeRelease) != inputs.owner_refusal.is_some() {
        return Err("only a refused-before-release specimen carries an owner refusal".into());
    }
    if (class == NativeAcceptanceClass::ReleasedErrorDisposed) != inputs.post_gate_site.is_some() {
        return Err("only a released-error-disposed specimen names a post-gate site".into());
    }
    // A refused preparation never received owner records: the owner refused
    // while producing them, and the startup reader requires their absence.
    if class != NativeAcceptanceClass::RefusedBeforeRelease {
        require_owner_records(
            corpus::payload_of_kind(
                inputs.startup,
                ENTRY_OBSERVED_PAYLOAD,
                "administrative-entry-observed",
            )?,
            inputs.installed.command(),
        )?;
    }
    Ok(())
}

fn verified_stop_record(
    class: NativeAcceptanceClass,
    inputs: &AcceptanceInputs<'_>,
) -> Result<Option<native_acceptance_diagnostic::StopRecordFacts>> {
    Ok(match class {
        NativeAcceptanceClass::StoppedAfterTimeout
        | NativeAcceptanceClass::StoppedAfterCancellation => {
            let stop = inputs
                .observation
                .and_then(|observation| observation.stop.clone())
                .ok_or("stopped acceptance lacks its validated stop record")?;
            let domain = inputs
                .post_terminal_domain
                .ok_or("stopped acceptance lacks its post-terminal domain")?;
            if stop.target_group.canonical_bytes()? != field(domain, "group")?.canonical_bytes()? {
                return Err("native stop target is not the domain observed empty".into());
            }
            Some(stop)
        }
        _ => None,
    })
}

fn verified_acceptance(
    class: NativeAcceptanceClass,
    inputs: &AcceptanceInputs<'_>,
) -> Result<VerifiedNativeAcceptance> {
    let startup_head = inputs.startup.head().ok_or("startup head absent")?;
    let operation_head = inputs.operation.head().ok_or("operation head absent")?;
    let (observation_class, observed_exit, observed, observation_evidence, outcome) =
        acceptance_observation(inputs.observation);
    let post_terminal_domain = verified_post_terminal_domain(inputs.post_terminal_domain)?;
    require_acceptance_owner(class, inputs)?;
    let canonical = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-native-acceptance-v2"),
        fields: vec![
            (
                Symbol::new("class"),
                Datum::Symbol(Symbol::qualified("native-acceptance-class", class.as_str())),
            ),
            (
                Symbol::new("native-record"),
                id_datum(&Datum::Bytes(inputs.record.to_vec()).content_id()?),
            ),
            (Symbol::new("startup-head"), id_datum(&startup_head.entry)),
            (
                Symbol::new("startup-rows"),
                Datum::String(inputs.startup.entries().len().to_string()),
            ),
            (
                Symbol::new("operation-head"),
                id_datum(&operation_head.entry),
            ),
            (
                Symbol::new("operation-rows"),
                Datum::String(inputs.operation.entries().len().to_string()),
            ),
            (
                Symbol::new("installed-job"),
                id_datum(&inputs.installed.identity),
            ),
            (
                Symbol::new("command"),
                id_datum(inputs.installed.command.id().content_id()),
            ),
            (
                Symbol::new("workload-uid"),
                Datum::String(inputs.installed.uid.to_string()),
            ),
            (
                Symbol::new("request"),
                inputs.installed.request.canonical_datum(),
            ),
            (
                Symbol::new("intended-result"),
                inputs.installed.contract.canonical_datum(),
            ),
            (Symbol::new("lease"), inputs.installed.lease.clone()),
            (
                Symbol::new("native-inputs"),
                inputs.installed.native_inputs.clone(),
            ),
            (Symbol::new("observation-class"), observation_class),
            (Symbol::new("observed-exit"), observed_exit),
            (Symbol::new("observed"), observed),
            (Symbol::new("observation-evidence"), observation_evidence),
            (Symbol::new("outcome"), outcome),
            (Symbol::new("terminal"), terminal_datum(inputs.terminal)),
            (
                Symbol::new("quota-currentness"),
                inputs.quota_currentness.map_or(Datum::Nil, id_datum),
            ),
            (
                Symbol::new("post-terminal-domain"),
                post_terminal_domain
                    .as_ref()
                    .map_or(Datum::Nil, |observation| id_datum(observation.identity())),
            ),
            (Symbol::new("native-authority"), Datum::Bool(false)),
            (Symbol::new("m5-qualified"), Datum::Bool(false)),
        ],
    };
    let identity = canonical.content_id()?;
    let summary = acceptance_summary(class, inputs, &identity, startup_head, operation_head);
    let operation_local_binding = corpus::specimen_binding(class, inputs)?;
    let stop_record = verified_stop_record(class, inputs)?;
    Ok(VerifiedNativeAcceptance {
        class,
        canonical,
        identity,
        summary,
        installed: inputs.installed.clone(),
        operation_local_binding,
        post_terminal_domain,
        stop_record,
        output_mutation: inputs.output_mutation.clone(),
        manifest_command: inputs.manifest_command.clone(),
        owner_refusal: inputs.owner_refusal.clone(),
        post_gate_site: inputs.post_gate_site,
    })
}

/// Derives the output mutation of a completed checkout command.
///
/// Returns `None` for a command without a checkout and for a run in which some
/// declared output was left unchanged, absent, or not the expected content.
///
/// # Errors
/// Refuses a checkout command whose durable preparation or cleanup record does
/// not carry an exact checkout and post-image record for that command.
fn verified_output_mutation(
    startup: &VerifiedSnapshot,
    command: &CommandSpec,
) -> Result<Option<VerifiedOutputMutation>> {
    let prepared = corpus::payload_of_kind(
        startup,
        ENTRY_OBSERVED_PAYLOAD,
        "administrative-entry-observed",
    )?;
    require_owner_records(prepared, command)?;
    let Some(record) = crate::native_acceptance_diagnostic::owner_record(
        prepared,
        crate::native_acceptance_diagnostic::CHECKOUT_RECORD,
    )?
    else {
        return Ok(None);
    };
    let checkout =
        crate::native_acceptance_diagnostic::validate_workspace_checkout(record, command)?;
    let cleanup = corpus::payload_of_kind(
        startup,
        CLEANUP_OBSERVED_PAYLOAD,
        "administrative-cleanup-observed",
    )?;
    exact_fields(
        cleanup,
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
    let postimages = crate::native_acceptance_diagnostic::validate_images(
        field(cleanup, "output-postimages")?,
        command,
    )?;
    Ok(
        crate::native_acceptance_diagnostic::output_mutation(command, &checkout, &postimages)
            .map(|outputs| VerifiedOutputMutation { outputs }),
    )
}

/// Derives the verified manifest command of a manifest-bound command.
///
/// # Errors
/// Refuses a manifest-bound command whose durable preparation lacks an exact
/// manifest-command record.
fn verified_manifest_command(
    startup: &VerifiedSnapshot,
    command: &CommandSpec,
) -> Result<Option<VerifiedManifestCommand>> {
    let Some(selection) = command.manifest() else {
        return Ok(None);
    };
    let prepared = corpus::payload_of_kind(
        startup,
        ENTRY_OBSERVED_PAYLOAD,
        "administrative-entry-observed",
    )?;
    let record = crate::native_acceptance_diagnostic::owner_record(
        prepared,
        crate::native_acceptance_diagnostic::MANIFEST_RECORD,
    )?
    .ok_or("manifest-bound command lacks its owner manifest record")?;
    let facts = crate::native_acceptance_diagnostic::validate_manifest_command(record, command)?;
    Ok(Some(VerifiedManifestCommand {
        name: selection.name.clone(),
        field: selection.field.clone(),
        manifest: facts.manifest,
        script: facts.script,
    }))
}

/// Requires the durable preparation to carry exactly the owner records the
/// command declares: a checkout record iff it has a checkout, a manifest
/// record iff it is manifest-bound, and the v3 record iff either.
fn require_owner_records(prepared: &Datum, command: &CommandSpec) -> Result<()> {
    let checkout = crate::native_acceptance_diagnostic::owner_record(
        prepared,
        crate::native_acceptance_diagnostic::CHECKOUT_RECORD,
    )?
    .is_some();
    let manifest = crate::native_acceptance_diagnostic::owner_record(
        prepared,
        crate::native_acceptance_diagnostic::MANIFEST_RECORD,
    )?
    .is_some();
    if checkout == command.checkout().is_empty() || manifest != command.manifest().is_some() {
        return Err("native preparation owner records differ from its command".into());
    }
    Ok(())
}

/// Startup journal position of `administrative-entry-observed` in every
/// startup shape except an owner refusal, whose row 14 is the abandonment
/// (`native_acceptance_diagnostic/startup.rs` prefix kinds).
const ENTRY_OBSERVED_PAYLOAD: usize = 14;

/// Startup journal position of `administrative-cleanup-observed` in a
/// complete acceptance (`COMPLETE_SUFFIX` after the fixed prefix).
const CLEANUP_OBSERVED_PAYLOAD: usize = 18;

fn acceptance_summary(
    class: NativeAcceptanceClass,
    inputs: &AcceptanceInputs<'_>,
    identity: &ContentId,
    startup_head: &sim_lib_journal::JournalHead,
    operation_head: &sim_lib_journal::JournalHead,
) -> String {
    let quota = inputs.quota_currentness.map_or_else(
        || "not-supplied".into(),
        |identity| format!("post-terminal-observed:{}", content_text(identity)),
    );
    // The verified journal's admitted controller, so a runner can require it
    // to be exactly the controller unit invocation it started.
    let controller = crate::native_acceptance_diagnostic::admitted_controller(inputs.startup)
        .ok()
        .flatten()
        .map_or_else(
            || "none".into(),
            |(unit, invocation)| format!("{unit}:{invocation}"),
        );
    format!(
        "class={} evidence={} startup-head={} operation-head={} operation-rows={} unit={} invocation={} terminal={}:{}:{} controller={controller} journal-join=verified diagnostic-commentary=excluded quota-currentness={quota} native-authority=false m5-qualified=false",
        class.as_str(),
        content_text(identity),
        content_text(&startup_head.entry),
        content_text(&operation_head.entry),
        inputs.operation.entries().len(),
        inputs.terminal.unit(),
        inputs.terminal.invocation(),
        inputs.terminal.result(),
        inputs.terminal.code(),
        inputs.terminal.status(),
    )
}
