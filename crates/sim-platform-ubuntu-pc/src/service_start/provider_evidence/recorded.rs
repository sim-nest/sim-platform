// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Recorded attestation of one live provider-bound before-acknowledgement
//! verification (Codex D1 amendment A4).
//!
//! The live collector alone observes PID 1's retained terminals and the
//! currency of both protected installations around its reads. Only after that
//! live verification succeeds does it emit one canonical
//! `provider-bound-live-observation-v1` record through its PID-1-owned
//! standard output. A retrospective cannot repeat those live observations: it
//! re-derives every content fact from ordinary copied evidence and requires it
//! to be consistent with the record, cross-witnessed by the terminal lines
//! systemd's `ExecStopPost` formatter wrote when the observers were stopped.
//! Its result is therefore a distinct [`RecordedProviderBoundAttestation`],
//! never installed post-terminal evidence and never the live
//! [`VerifiedProviderBoundNativeAcceptance`].
//!
//! Threat model: a byte-for-byte replay of one complete valid bundle verifies
//! by design; mixing members of different plans, jobs, runs or boots does not.
//! Root can forge the record exactly as root can forge every copied evidence
//! file; resisting that needs an independent signature, not this owner.

use super::{
    VerifiedProviderBoundNativeAcceptance, VerifiedServiceStartProviderEvidence, content_text,
    id_datum, join_provider_bound, node, verify_provider,
};
use crate::post_terminal_evidence::{ObserverTerminal, startup_installation, startup_service_boot};
use crate::{
    NativeAcceptanceClass, VerifiedNativeAcceptance, VerifiedPostTerminalEvidence,
    post_terminal_evidence_from_observer_log,
};
use sha2::{Digest, Sha256};
use sim_codec_binary::{
    BinaryFrameLane, DecodeLimits, decode_canonical_located_tree_frame_with_limits,
};
use sim_kernel::{CodecId, ContentId, Datum, Symbol};
use std::{fmt, io};

/// Exact prefix of the one line the live collector writes to standard output.
///
/// The complete record is this prefix, the lowercase hex of one canonical
/// binary frame of `platform/provider-bound-live-observation-v1`, and one
/// newline; nothing else.
pub const PROVIDER_BOUND_LIVE_OBSERVATION_PREFIX: &str =
    "SIM_PROVIDER_BOUND_LIVE_OBSERVATION_BINARY ";

const RECORD_TAG: &str = "provider-bound-live-observation-v1";
const OBSERVER_TAG: &str = "provider-bound-live-observer-v1";
const TERMINAL_TAG: &str = "provider-bound-observer-terminal-v1";
const ATTESTATION_TAG: &str = "recorded-provider-bound-attestation-v1";
const RECORD_FIELDS: [&str; 9] = [
    "class",
    "boot",
    "plan-sha256",
    "job-sha256",
    "target",
    "provider",
    "provider-bound",
    "native-authority",
    "m5-qualified",
];
const OBSERVER_FIELDS: [&str; 5] = [
    "terminal",
    "fragment-path",
    "installation",
    "payload-sha256",
    "completion",
];
const TERMINAL_FIELDS: [&str; 5] = ["unit", "invocation", "result", "code", "status"];
const INSTALLATION_FIELDS: [&str; 4] = [
    "configuration",
    "configuration-file",
    "image",
    "query-image",
];
/// Two bounded installation configurations (16 KiB each) plus fixed fields.
const RECORD_BYTES: usize = 64 * 1024;
const CONFIGURATION_BYTES: usize = 16 * 1024;
const FRAGMENT_DIRECTORY: &str = "/etc/systemd/system";

/// Retrospective attestation of a provider-bound before-acknowledgement cut.
///
/// It proves that ordinary copied evidence re-derives, through the same
/// provider and before-acknowledgement joins as the live verifier, exactly the
/// provider-bound identity the live collector recorded, and that every
/// content fact agrees with that record. PID 1's terminal retention and the
/// installations' currency were attested once, live, by the collector; this
/// value does not re-establish them and is deliberately not live evidence.
///
/// ```compile_fail
/// use sim_platform_ubuntu_pc::{
///     RecordedProviderBoundAttestation, VerifiedProviderBoundNativeAcceptance,
/// };
/// fn live(_: VerifiedProviderBoundNativeAcceptance) {}
/// fn recorded_is_not_live(recorded: RecordedProviderBoundAttestation) {
///     live(recorded);
/// }
/// ```
///
/// ```compile_fail
/// use sim_platform_ubuntu_pc::{
///     RecordedProviderBoundAttestation, VerifiedProviderBoundNativeAcceptance,
/// };
/// fn recorded_never_converts(recorded: RecordedProviderBoundAttestation) {
///     let _: VerifiedProviderBoundNativeAcceptance = recorded.into();
/// }
/// ```
///
pub struct RecordedProviderBoundAttestation {
    joined: VerifiedProviderBoundNativeAcceptance,
    record: ContentId,
    canonical: Datum,
    identity: ContentId,
    summary: String,
}

impl RecordedProviderBoundAttestation {
    /// The only target class this attestation carries.
    #[must_use]
    pub const fn class(&self) -> NativeAcceptanceClass {
        self.joined.class()
    }

    /// Identity of this recorded attestation. It differs from every live
    /// provider-bound identity, so a corpus defined from one kind can never
    /// be satisfied by the other.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// The re-derived provider-bound identity; equal to the recorded live one.
    #[must_use]
    pub const fn provider_bound_identity(&self) -> &ContentId {
        self.joined.identity()
    }

    /// Identity of the exact live-observation record this attestation checked.
    #[must_use]
    pub const fn live_observation_identity(&self) -> &ContentId {
        &self.record
    }

    /// Canonical attestation value. It carries no execution authority.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }

    /// Stable operator-facing summary; not the evidence object.
    #[must_use]
    pub const fn summary(&self) -> &str {
        self.summary.as_str()
    }

    /// Exact provider evidence re-derived from the copied provider observer.
    #[must_use]
    pub const fn provider(&self) -> &VerifiedServiceStartProviderEvidence {
        self.joined.provider()
    }

    /// The pinned entry runtime the target's native preparation recorded.
    ///
    /// # Errors
    /// Refuses a plain or malformed record.
    pub fn entry_runtime(&self) -> io::Result<crate::RecordedEntryRuntime> {
        crate::recorded_entry_runtime(self.target())
    }

    pub(crate) const fn target(&self) -> &VerifiedNativeAcceptance {
        self.joined.target()
    }

    pub(crate) fn into_target(self) -> VerifiedNativeAcceptance {
        self.joined.into_target()
    }
}

impl fmt::Debug for RecordedProviderBoundAttestation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordedProviderBoundAttestation")
            .field("identity", &content_text(&self.identity))
            .field("provider-bound", &content_text(self.joined.identity()))
            .field("live-observation", &content_text(&self.record))
            .finish_non_exhaustive()
    }
}

/// The ordinary copied members one recorded retrospective consumes.
pub(crate) struct RecordedProviderBoundInputs<'a> {
    /// The live collector's complete standard output.
    pub(crate) record: &'a [u8],
    /// Target observer output with its stop-time formatter terminal line.
    pub(crate) target_log: &'a str,
    /// Copy of the target observer's installation configuration bytes.
    pub(crate) target_configuration: &'a [u8],
    /// Provider observer output with its stop-time formatter terminal line.
    pub(crate) provider_log: &'a str,
    /// Copy of the provider observer's installation configuration bytes.
    pub(crate) provider_configuration: &'a [u8],
    pub(crate) plan: &'a [u8],
    pub(crate) job: &'a [u8],
    /// The target service's terminal log.
    pub(crate) terminal_log: &'a str,
}

/// Verifies one recorded provider-bound bundle.
///
/// # Errors
/// Refuses a malformed, partial, duplicated or foreign record; any formatter
/// terminal, payload, boot, installation or configuration that differs from
/// it; every provider or before-acknowledgement join refusal; and a
/// re-derived identity other than the recorded live identity.
pub(crate) fn verify_recorded_provider_bound(
    inputs: &RecordedProviderBoundInputs<'_>,
) -> io::Result<RecordedProviderBoundAttestation> {
    verify_recorded_with(inputs, join_provider_bound)
}

/// The recorded retrospective with its target join supplied, so the complete
/// record and consistency checking is testable against a fixture target.
fn verify_recorded_with(
    inputs: &RecordedProviderBoundInputs<'_>,
    join: impl FnOnce(
        &str,
        &VerifiedPostTerminalEvidence,
        &[u8],
        VerifiedServiceStartProviderEvidence,
    ) -> io::Result<VerifiedProviderBoundNativeAcceptance>,
) -> io::Result<RecordedProviderBoundAttestation> {
    let record = parse_record(inputs.record)?;
    if Sha256::digest(inputs.plan).as_slice() != record.plan_sha256 {
        return Err(invalid("live observation record names another plan"));
    }
    if Sha256::digest(inputs.job).as_slice() != record.job_sha256 {
        return Err(invalid("live observation record names another job"));
    }
    let target = recorded_observer(
        inputs.target_log,
        inputs.target_configuration,
        &record.target,
        &record.boot,
    )
    .map_err(|error| role_error("target observer", &error))?;
    let provider_observation = recorded_observer(
        inputs.provider_log,
        inputs.provider_configuration,
        &record.provider,
        &record.boot,
    )
    .map_err(|error| role_error("provider observer", &error))?;
    let provider = verify_provider(&provider_observation, inputs.plan).map_err(io::Error::other)?;
    let joined = join(inputs.terminal_log, &target, inputs.job, provider)?;
    if joined.identity() != &record.provider_bound {
        return Err(invalid(
            "re-derived provider-bound identity differs from the recorded live identity",
        ));
    }
    let canonical = node(
        ATTESTATION_TAG,
        vec![
            ("provider-bound", id_datum(joined.identity())),
            ("live-observation", id_datum(&record.identity)),
            ("native-authority", Datum::Bool(false)),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let identity = canonical.content_id().map_err(io::Error::other)?;
    let summary = format!(
        "recorded-provider-bound-attestation={} live-observation={} {}",
        content_text(&identity),
        content_text(&record.identity),
        joined.summary(),
    );
    Ok(RecordedProviderBoundAttestation {
        joined,
        record: record.identity,
        canonical,
        identity,
        summary,
    })
}

///
/// The log's formatter terminal (written by `ExecStopPost` at the stop by
/// name) is an independent witness of the terminal PID 1 reported live.
fn recorded_observer(
    log: &str,
    configuration: &[u8],
    recorded: &RecordedObserver,
    boot: &str,
) -> io::Result<VerifiedPostTerminalEvidence> {
    let evidence = post_terminal_evidence_from_observer_log(log)?;
    if evidence.terminal() != &recorded.terminal {
        return Err(invalid(
            "formatter terminal line differs from the recorded live terminal",
        ));
    }
    if Sha256::digest(evidence.bytes()).as_slice() != recorded.payload_sha256
        || evidence.identity() != &recorded.completion
    {
        return Err(invalid(
            "observer payload differs from the recorded live payload",
        ));
    }
    if startup_service_boot(evidence.startup())? != boot {
        return Err(invalid("observer started on another boot than the record"));
    }
    if canonical(startup_installation(evidence.startup())?)? != canonical(&recorded.installation)? {
        return Err(invalid(
            "observer startup installation differs from the recorded live measurement",
        ));
    }
    if configuration != recorded.configuration {
        return Err(invalid(
            "copied installation configuration differs from the recorded measurement",
        ));
    }
    Ok(evidence)
}

struct RecordedObserver {
    terminal: ObserverTerminal,
    installation: Datum,
    configuration: Vec<u8>,
    payload_sha256: Vec<u8>,
    completion: ContentId,
}

struct LiveRecord {
    identity: ContentId,
    boot: String,
    plan_sha256: Vec<u8>,
    job_sha256: Vec<u8>,
    target: RecordedObserver,
    provider: RecordedObserver,
    provider_bound: ContentId,
}

/// Strictly parses the complete collector output: exactly one
/// newline-terminated record line with lowercase hex of one canonical frame.
fn parse_record(bytes: &[u8]) -> io::Result<LiveRecord> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| invalid("live observation record is not UTF-8"))?;
    let line = text
        .strip_suffix('\n')
        .ok_or_else(|| invalid("live observation record is partial"))?;
    if line.contains(['\n', '\r']) {
        return Err(invalid(
            "live observation output is not exactly one record line",
        ));
    }
    let hex_frame = line
        .strip_prefix(PROVIDER_BOUND_LIVE_OBSERVATION_PREFIX)
        .ok_or_else(|| invalid("live observation record prefix differs"))?;
    let frame = decode_lower_hex(hex_frame, RECORD_BYTES)?;
    let (_, tree) = decode_canonical_located_tree_frame_with_limits(
        CodecId(0),
        &frame,
        BinaryFrameLane::Bare,
        DecodeLimits {
            max_frame_bytes: RECORD_BYTES,
            max_string_bytes: 4096,
            max_blob_bytes: CONFIGURATION_BYTES,
            max_table_entries: 64,
            max_expr_nodes: 512,
            max_depth: 16,
            max_trivia_items: 0,
        },
    )
    .map_err(|error| invalid(format!("live observation record frame: {error}")))?;
    // The canonical decoder refuses every noncanonical frame, exactly as for
    // the observer payloads this record binds.
    let value = Datum::try_from(tree.expr).map_err(|error| invalid(error.to_string()))?;
    let fields = exact(&value, RECORD_TAG, &RECORD_FIELDS)?;
    if string(fields, "class")?
        != NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement.as_str()
        || field(fields, "native-authority")? != &Datum::Bool(false)
        || field(fields, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err(invalid(
            "live observation record class or authority claim differs",
        ));
    }
    let boot = string(fields, "boot")?.to_owned();
    crate::service_custody::wire::boot_id(&boot)?;
    let target = recorded_observer_entry(field(fields, "target")?)?;
    let provider = recorded_observer_entry(field(fields, "provider")?)?;
    if target.terminal.unit == provider.terminal.unit {
        return Err(invalid("live observation record observer units alias"));
    }
    let identity = value.content_id().map_err(io::Error::other)?;
    Ok(LiveRecord {
        boot,
        plan_sha256: sha256_field(fields, "plan-sha256")?,
        job_sha256: sha256_field(fields, "job-sha256")?,
        target,
        provider,
        provider_bound: content_id(field(fields, "provider-bound")?)?,
        identity,
    })
}

fn recorded_observer_entry(value: &Datum) -> io::Result<RecordedObserver> {
    let fields = exact(value, OBSERVER_TAG, &OBSERVER_FIELDS)?;
    let terminal = exact(field(fields, "terminal")?, TERMINAL_TAG, &TERMINAL_FIELDS)?;
    let terminal = ObserverTerminal {
        unit: string(terminal, "unit")?.to_owned(),
        invocation: string(terminal, "invocation")?.to_owned(),
        result: string(terminal, "result")?.to_owned(),
        code: string(terminal, "code")?.to_owned(),
        status: string(terminal, "status")?.to_owned(),
    };
    if terminal.invocation.len() != 32
        || !terminal
            .invocation
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("recorded observer invocation is not canonical"));
    }
    if terminal.result != "success" || terminal.code != "exited" || terminal.status != "0" {
        return Err(invalid("recorded observer terminal is not successful"));
    }
    if string(fields, "fragment-path")? != format!("{FRAGMENT_DIRECTORY}/{}", terminal.unit) {
        return Err(invalid(
            "recorded observer fragment differs from its installed owner",
        ));
    }
    let installation = field(fields, "installation")?.clone();
    let configuration = installation_configuration(&installation, &terminal.unit)?;
    Ok(RecordedObserver {
        terminal,
        installation,
        configuration,
        payload_sha256: sha256_field(fields, "payload-sha256")?,
        completion: content_id(field(fields, "completion")?)?,
    })
}

/// Requires the complete installation measurement and returns its
/// configuration bytes, which must select `unit` and hash to the measured
/// configuration file.
fn installation_configuration(installation: &Datum, unit: &str) -> io::Result<Vec<u8>> {
    let fields = local_exact(
        installation,
        "administrative-consumed-installation-v1",
        &INSTALLATION_FIELDS,
    )?;
    let Datum::Bytes(configuration) = field(fields, "configuration")? else {
        return Err(invalid("recorded installation configuration is not bytes"));
    };
    let mut configuration_digest = None;
    for role in ["configuration-file", "image", "query-image"] {
        let measurement = local_exact(
            field(fields, role)?,
            "installed-file-measurement-v1",
            &["sha256", "device", "inode"],
        )?;
        let digest = sha256_field(measurement, "sha256")?;
        for identity in ["device", "inode"] {
            let value = string(measurement, identity)?;
            if value
                .parse::<u64>()
                .ok()
                .filter(|number| *number != 0)
                .map(|number| number.to_string())
                .as_deref()
                != Some(value)
            {
                return Err(invalid(
                    "recorded installation file identity is not canonical",
                ));
            }
        }
        if role == "configuration-file" {
            configuration_digest = Some(digest);
        }
    }
    if configuration_digest.as_deref() != Some(Sha256::digest(configuration).as_slice()) {
        return Err(invalid(
            "recorded installation configuration digest differs",
        ));
    }
    if crate::administrative_installation::configured_unit(configuration)? != unit {
        return Err(invalid(
            "recorded installation selects another observer unit",
        ));
    }
    Ok(configuration.clone())
}

fn exact<'a>(value: &'a Datum, tag: &str, names: &[&str]) -> io::Result<&'a [(Symbol, Datum)]> {
    exact_qualified(value, &Symbol::qualified("platform", tag), names)
}

fn local_exact<'a>(
    value: &'a Datum,
    tag: &str,
    names: &[&str],
) -> io::Result<&'a [(Symbol, Datum)]> {
    exact_qualified(value, &Symbol::qualified("local-check", tag), names)
}

fn exact_qualified<'a>(
    value: &'a Datum,
    tag: &Symbol,
    names: &[&str],
) -> io::Result<&'a [(Symbol, Datum)]> {
    let Datum::Node {
        tag: actual,
        fields,
    } = value
    else {
        return Err(invalid("live observation record node absent"));
    };
    if actual != tag
        || fields.len() != names.len()
        || names.iter().any(|name| {
            fields
                .iter()
                .filter(|(field, _)| field == &Symbol::new(*name))
                .count()
                != 1
        })
    {
        return Err(invalid(format!(
            "live observation record schema {tag} differs"
        )));
    }
    Ok(fields)
}

fn field<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> io::Result<&'a Datum> {
    fields
        .iter()
        .find(|(key, _)| key == &Symbol::new(name))
        .map(|(_, value)| value)
        .ok_or_else(|| invalid(format!("live observation record field {name} absent")))
}

fn string<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> io::Result<&'a str> {
    match field(fields, name)? {
        Datum::String(value) if !value.is_empty() && value.len() <= 4096 => Ok(value),
        _ => Err(invalid(format!(
            "live observation record field {name} is not bounded text"
        ))),
    }
}

fn sha256_field(fields: &[(Symbol, Datum)], name: &str) -> io::Result<Vec<u8>> {
    match field(fields, name)? {
        Datum::Bytes(digest) if digest.len() == 32 => Ok(digest.clone()),
        _ => Err(invalid(format!(
            "live observation record field {name} is not a SHA-256"
        ))),
    }
}

fn content_id(value: &Datum) -> io::Result<ContentId> {
    let fields = exact(value, "content-id-v1", &["algorithm", "digest"])?;
    let (Datum::Symbol(algorithm), Datum::Bytes(digest)) =
        (field(fields, "algorithm")?, field(fields, "digest")?)
    else {
        return Err(invalid("live observation record identity is malformed"));
    };
    let bytes = <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|_| invalid("live observation record identity is not 32 bytes"))?;
    Ok(ContentId::from_bytes(algorithm.clone(), bytes))
}

fn canonical(value: &Datum) -> io::Result<Vec<u8>> {
    value
        .canonical_bytes()
        .map_err(|error| invalid(error.to_string()))
}

fn decode_lower_hex(text: &str, maximum_bytes: usize) -> io::Result<Vec<u8>> {
    if text.is_empty()
        || text.len() > maximum_bytes * 2
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(
            "live observation record is not bounded lowercase hex",
        ));
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                _ => byte - b'a' + 10,
            };
            Ok(digit(pair[0]) << 4 | digit(pair[1]))
        })
        .collect()
}

fn role_error(role: &str, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{role}: {error}"))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(any(test, feature = "test-support"))]
mod tests;
