// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Typed post-terminal observer evidence; never execution or qualification authority.

use crate::{VerifiedJournalArchive, verify_journal_snapshot_archive};
use sim_codec_binary::{
    BinaryFrameLane, DecodeLimits, decode_canonical_located_tree_frame_with_limits,
};
use sim_kernel::{CodecId, ContentId, Datum, Symbol};
use std::io;
#[cfg(any(test, feature = "test-support"))]
use {sim_codec_binary::encode_frame, sim_kernel::Expr};

#[path = "post_terminal_request.rs"]
pub(crate) mod request;

// Hex projection doubles the canonical frame. Together with the independently
// bounded 16 KiB startup frame this remains below inspection_output::LIMIT and
// leaves the unit's terminal reserve untouched.
pub(crate) const EVIDENCE_BYTES: usize = 480 * 1024;
pub(crate) const JOURNAL_ARCHIVE_BYTES: usize = 224 * 1024;
const SCHEMA: &str = "native-post-terminal-observer-evidence-v1";
type EvidenceResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct ObserverLogParts {
    startup: Vec<u8>,
    startup_identity: String,
    request: Vec<u8>,
    service: Vec<u8>,
    evidence: Vec<u8>,
    terminal: String,
}

/// Strictly decoded observer payload with both raw journals reverified.
///
/// This is diagnostic data only. It deliberately cannot be supplied where a
/// completed observer run is required because no terminal has been joined yet.
pub struct VerifiedPostTerminalPayload {
    bytes: Vec<u8>,
    startup: Datum,
    final_volume: Datum,
    archives: [VerifiedJournalArchive; 2],
}

impl VerifiedPostTerminalPayload {
    /// Exact canonical evidence bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The observer's durable startup observation.
    #[must_use]
    pub fn startup(&self) -> &Datum {
        &self.startup
    }

    /// The final descriptor-bound quota/volume observation.
    #[must_use]
    pub fn final_volume(&self) -> &Datum {
        &self.final_volume
    }

    /// Startup then operation archive, each reconstructed through the journal owner.
    #[must_use]
    pub fn archives(&self) -> &[VerifiedJournalArchive; 2] {
        &self.archives
    }
}

/// Observer evidence whose exact payload is joined to one successful terminal.
///
/// Only [`post_terminal_evidence_from_observer_log`] constructs this authority
/// boundary. Decoding the embedded payload alone produces
/// [`VerifiedPostTerminalPayload`], which cannot be used to upgrade quota
/// currentness.
///
/// ```compile_fail
/// use sim_platform_ubuntu_pc::{
///     VerifiedPostTerminalEvidence, VerifiedPostTerminalPayload,
/// };
/// fn requires_completed(_: &VerifiedPostTerminalEvidence) {}
/// fn payload_is_not_completion(payload: &VerifiedPostTerminalPayload) {
///     requires_completed(payload);
/// }
/// ```
pub struct VerifiedPostTerminalEvidence {
    payload: VerifiedPostTerminalPayload,
    terminal: ObserverTerminal,
    identity: ContentId,
}

/// The exact five-field terminal one completed observer payload was joined to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ObserverTerminal {
    pub(crate) unit: String,
    pub(crate) invocation: String,
    pub(crate) result: String,
    pub(crate) code: String,
    pub(crate) status: String,
}
impl VerifiedPostTerminalEvidence {
    /// Exact canonical payload bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.payload.bytes()
    }

    /// The observer's durable startup observation.
    #[must_use]
    pub fn startup(&self) -> &Datum {
        self.payload.startup()
    }

    /// The final descriptor-bound quota/volume observation.
    #[must_use]
    pub fn final_volume(&self) -> &Datum {
        self.payload.final_volume()
    }

    /// Startup then operation archive, each reconstructed through the journal owner.
    #[must_use]
    pub fn archives(&self) -> &[VerifiedJournalArchive; 2] {
        self.payload.archives()
    }

    /// Canonical identity of the exact payload joined to its successful terminal.
    #[must_use]
    pub fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// The exact terminal this payload was joined to.
    pub(crate) fn terminal(&self) -> &ObserverTerminal {
        &self.terminal
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_post_terminal_evidence(
    startup: &Datum,
    final_volume: &Datum,
    archives: &[VerifiedJournalArchive; 2],
) -> io::Result<Vec<u8>> {
    validate_volume_pair(startup, final_volume)?;
    let datum = node(vec![
        ("startup", startup.clone()),
        ("final-volume", final_volume.clone()),
        (
            "startup-archive",
            Datum::Bytes(archives[0].bytes().to_vec()),
        ),
        (
            "operation-archive",
            Datum::Bytes(archives[1].bytes().to_vec()),
        ),
        ("cross-journal-atomic", Datum::Bool(false)),
        ("native-authority", Datum::Bool(false)),
        ("m5-qualified", Datum::Bool(false)),
    ]);
    let bytes = encode_frame(&Expr::from(datum))
        .map_err(|error| io::Error::other(error.to_string()))?
        .0;
    if bytes.len() > EVIDENCE_BYTES {
        return Err(io::Error::other(
            "post-terminal evidence exceeds aggregate bound",
        ));
    }
    verify(&bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

/// Strictly decodes an observer payload and re-verifies both raw journal archives.
///
/// # Errors
/// Refuses malformed, noncanonical, unbounded, substituted or unjoined payloads.
pub fn verify_post_terminal_payload(bytes: &[u8]) -> io::Result<VerifiedPostTerminalPayload> {
    verify(bytes).map_err(io::Error::other)
}

/// Extracts and verifies one typed artifact from a complete observer log.
///
/// # Errors
/// Refuses incomplete, duplicate, substituted, noncanonical, oversized, or
/// ambiguously framed observer output.
pub fn post_terminal_evidence_from_observer_log(
    text: &str,
) -> io::Result<VerifiedPostTerminalEvidence> {
    parse_log(text).map_err(io::Error::other)
}
fn parse_log(
    text: &str,
) -> Result<VerifiedPostTerminalEvidence, Box<dyn std::error::Error + Send + Sync>> {
    let parts = parse_observer_log(text)?;
    bind_observer_log(&parts)
}

fn parse_observer_log(text: &str) -> EvidenceResult<ObserverLogParts> {
    if text.is_empty() || text.len() > 1024 * 1024 || !text.ends_with('\n') || text.contains('\r') {
        return Err("post-terminal observer log is incomplete or oversized".into());
    }
    let mut startup = None;
    let mut startup_identity = None;
    let mut request = None;
    let mut service = None;
    let mut evidence = None;
    let mut complete = false;
    let mut terminal = None;
    for line in text.lines() {
        if complete {
            if terminal.is_some() {
                return Err("trailing data after observer terminal".into());
            }
            if line.starts_with("sim: ") {
                // Untrusted operator-facing commentary is never classification
                // input. The typed evidence and terminal tuple remain decisive.
            } else if line.starts_with("SIM_COMPONENT_TERMINAL ") {
                terminal = Some(line.to_owned());
            } else {
                return Err("unexpected data after observer completion".into());
            }
            continue;
        }
        if line == "END_SIM_ADMINISTRATIVE_INSPECTION" {
            complete = true;
        } else if let Some(value) = line.strip_prefix("SIM_ADMINISTRATIVE_STARTUP_OBSERVED ") {
            if startup_identity.replace(value.to_owned()).is_some() {
                return Err("observer startup identity duplicated".into());
            }
        } else if let Some(hex) = line.strip_prefix("SIM_ADMINISTRATIVE_STARTUP_BINARY ") {
            if startup.replace(decode_hex(hex, 16 * 1024)?).is_some() {
                return Err("observer startup frame duplicated".into());
            }
        } else if let Some(hex) = line.strip_prefix("SIM_POST_TERMINAL_EVIDENCE_BINARY ") {
            if evidence.replace(decode_hex(hex, EVIDENCE_BYTES)?).is_some() {
                return Err("post-terminal evidence frame duplicated".into());
            }
        } else if let Some(hex) = line.strip_prefix("SIM_FINAL_REQUEST_BINARY ") {
            if request.replace(decode_hex(hex, 128 * 1024)?).is_some() {
                return Err("final serialized request duplicated".into());
            }
        } else if let Some(hex) = line.strip_prefix("SIM_DELIVERED_SERVICE_BINARY ") {
            if service.replace(decode_hex(hex, 128 * 1024)?).is_some() {
                return Err("delivered service bytes duplicated".into());
            }
        } else if !(line.starts_with("SIM_HISTORICAL_INSPECTION ")
            || line.starts_with("journal=")
            || line.starts_with("SIM_JOURNAL_SNAPSHOT ")
            || line.starts_with("head-binary=")
            || line.starts_with("entry-binary=")
            || line.starts_with("payload-binary=")
            || line == "END_HISTORICAL_DATA_DIAGNOSTIC"
            || line == "END_SIM_HISTORICAL_INSPECTION")
        {
            return Err("unexpected observer evidence line".into());
        }
    }
    if !complete {
        return Err("observer completion marker absent".into());
    }
    Ok(ObserverLogParts {
        startup: startup.ok_or("observer startup frame absent")?,
        startup_identity: startup_identity.ok_or("observer startup identity absent")?,
        request: request.ok_or("final serialized request absent")?,
        service: service.ok_or("delivered service bytes absent")?,
        evidence: evidence.ok_or("post-terminal evidence frame absent")?,
        terminal: terminal.ok_or("observer terminal absent")?,
    })
}

fn bind_observer_log(parts: &ObserverLogParts) -> EvidenceResult<VerifiedPostTerminalEvidence> {
    let evidence = verify(&parts.evidence)?;
    let (_, tree) = decode_canonical_located_tree_frame_with_limits(
        CodecId(0),
        &parts.startup,
        BinaryFrameLane::Bare,
        DecodeLimits {
            max_frame_bytes: 16 * 1024,
            max_string_bytes: 4096,
            max_blob_bytes: 4096,
            max_table_entries: 256,
            max_expr_nodes: 2048,
            max_depth: 32,
            max_trivia_items: 0,
        },
    )?;
    let startup = Datum::try_from(tree.expr)?;
    if startup.canonical_bytes()? != evidence.startup().canonical_bytes()? {
        return Err("observer startup frame and typed evidence differ".into());
    }
    let identity = startup.content_id()?;
    let expected_identity = format!(
        "{}:{}; m5-qualified=false",
        identity.algorithm,
        identity.bytes.map(|byte| format!("{byte:02x}")).concat()
    );
    if parts.startup_identity != expected_identity {
        return Err("observer startup identity and frame differ".into());
    }
    let startup_fields = exact_fields(
        &startup,
        "administrative-startup-observation-v1",
        &["inputs", "query", "service", "m5-qualified", "volume"],
    )?;
    let service =
        crate::native_acceptance_diagnostic::AdministrativeServiceCorrelation::try_from_datum(
            field_io(startup_fields, "service")?.clone(),
        )?;
    let terminal = crate::native_acceptance_diagnostic::AdministrativeTerminal::parse(
        &parts.terminal,
        &service,
    )?;
    if !request::canonical_exit_status(terminal.status()) {
        return Err("observer terminal status is prose".into());
    }
    if terminal.result() != "success" || terminal.code() != "exited" || terminal.status() != "0" {
        return Err("observer terminal outcome is not successful".into());
    }
    request::require_delivered_service(&parts.request, &parts.service, &terminal)?;
    let identity = completion_identity(&evidence, &terminal)?;
    Ok(VerifiedPostTerminalEvidence {
        payload: evidence,
        terminal: ObserverTerminal {
            unit: terminal.unit().into(),
            invocation: terminal.invocation().into(),
            result: terminal.result().into(),
            code: terminal.code().into(),
            status: terminal.status().into(),
        },
        identity,
    })
}

fn completion_identity(
    evidence: &VerifiedPostTerminalPayload,
    terminal: &crate::native_acceptance_diagnostic::AdministrativeTerminal,
) -> EvidenceResult<ContentId> {
    let completed = Datum::Node {
        tag: Symbol::qualified("local-check", "post-terminal-observer-completion-v1"),
        fields: vec![
            (
                Symbol::new("payload"),
                Datum::Bytes(evidence.bytes().to_vec()),
            ),
            (
                Symbol::new("terminal"),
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
                },
            ),
        ],
    };
    Ok(completed.content_id()?)
}

fn decode_hex(
    hex: &str,
    maximum_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if hex.is_empty() || hex.len() > maximum_bytes * 2 || !hex.len().is_multiple_of(2) {
        return Err("observer binary frame is empty or oversized".into());
    }
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

fn verify(
    bytes: &[u8],
) -> Result<VerifiedPostTerminalPayload, Box<dyn std::error::Error + Send + Sync>> {
    if bytes.is_empty() || bytes.len() > EVIDENCE_BYTES {
        return Err("post-terminal evidence is empty or oversized".into());
    }
    let (_, tree) = decode_canonical_located_tree_frame_with_limits(
        CodecId(0),
        bytes,
        BinaryFrameLane::Bare,
        DecodeLimits {
            max_frame_bytes: EVIDENCE_BYTES,
            max_string_bytes: 16 * 1024,
            max_blob_bytes: JOURNAL_ARCHIVE_BYTES,
            max_table_entries: 16 * 1024,
            max_expr_nodes: 32 * 1024,
            max_depth: 32,
            max_trivia_items: 0,
        },
    )?;
    let value = Datum::try_from(tree.expr)?;
    let fields = fields(&value)?;
    if field(fields, "cross-journal-atomic")? != &Datum::Bool(false)
        || field(fields, "native-authority")? != &Datum::Bool(false)
        || field(fields, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("post-terminal evidence carries an authority claim".into());
    }
    let startup = field(fields, "startup")?.clone();
    let final_volume = field(fields, "final-volume")?.clone();
    validate_volume_pair(&startup, &final_volume)?;
    let archive =
        |name| -> Result<VerifiedJournalArchive, Box<dyn std::error::Error + Send + Sync>> {
            let Datum::Bytes(bytes) = field(fields, name)? else {
                return Err("post-terminal journal archive is not bytes".into());
            };
            Ok(verify_journal_snapshot_archive(
                bytes,
                JOURNAL_ARCHIVE_BYTES,
            )?)
        };
    let archives = [archive("startup-archive")?, archive("operation-archive")?];
    let configuration = startup_configuration(&startup)?;
    let (selected_volume, selected_sources) =
        crate::administrative_installation::startup::selected_post_terminal_inputs(configuration)?;
    crate::native_acceptance_diagnostic::validate_post_terminal_observer_startup(
        &startup,
        &selected_volume,
    )
    .map_err(|error| error.to_string())?;
    crate::native_acceptance_diagnostic::validate_post_terminal_volume(
        &final_volume,
        &selected_volume,
    )
    .map_err(|error| error.to_string())?;
    if selected_volume
        .canonical_bytes()
        .map_err(|error| error.to_string())?
        != volume_selection(&final_volume)?
            .canonical_bytes()
            .map_err(|error| error.to_string())?
    {
        return Err("observer volume and protected selection differ".into());
    }
    let first = archives[0].source_identity();
    let second = archives[1].source_identity();
    if first == second || first.0 != second.0 || [first, second] != selected_sources {
        return Err(
            "post-terminal journal source identities alias or differ from selection".into(),
        );
    }
    Ok(VerifiedPostTerminalPayload {
        bytes: bytes.to_vec(),
        startup,
        final_volume,
        archives,
    })
}

fn startup_configuration(startup: &Datum) -> io::Result<&[u8]> {
    let consumed = startup_consumed_inputs(startup)?;
    let Datum::Bytes(bytes) = field_io(consumed, "configuration")? else {
        return Err(io::Error::other("observer configuration bytes absent"));
    };
    Ok(bytes)
}

pub(crate) fn startup_installation(startup: &Datum) -> io::Result<&Datum> {
    field_io(startup_consumed_inputs(startup)?, "installation")
}

/// The kernel boot the observer's startup service correlation recorded.
pub(crate) fn startup_service_boot(startup: &Datum) -> io::Result<&str> {
    let startup_fields = exact_fields(
        startup,
        "administrative-startup-observation-v1",
        &["inputs", "query", "service", "m5-qualified", "volume"],
    )?;
    let Datum::Node { fields, .. } = field_io(startup_fields, "service")? else {
        return Err(io::Error::other("observer service correlation absent"));
    };
    let Datum::String(boot) = field_io(fields, "boot")? else {
        return Err(io::Error::other("observer service boot is not text"));
    };
    Ok(boot)
}

fn startup_consumed_inputs(startup: &Datum) -> io::Result<&[(Symbol, Datum)]> {
    let startup_fields = exact_fields(
        startup,
        "administrative-startup-observation-v1",
        &["inputs", "query", "service", "m5-qualified", "volume"],
    )?;
    exact_fields(
        field_io(startup_fields, "inputs")?,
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
    )
}

fn validate_volume_pair(startup: &Datum, final_volume: &Datum) -> io::Result<()> {
    let startup_fields = exact_fields(
        startup,
        "administrative-startup-observation-v1",
        &["inputs", "query", "service", "m5-qualified", "volume"],
    )?;
    if field_io(startup_fields, "m5-qualified")? != &Datum::Bool(false) {
        return Err(io::Error::other("observer startup claims qualification"));
    }
    let initial = field_io(startup_fields, "volume")?;
    exact_fields(
        initial,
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
    exact_fields(
        final_volume,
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
    if initial
        .canonical_bytes()
        .map_err(|error| io::Error::other(error.to_string()))?
        != final_volume
            .canonical_bytes()
            .map_err(|error| io::Error::other(error.to_string()))?
    {
        return Err(io::Error::other(
            "observer quota/volume moved during historical capture",
        ));
    }
    Ok(())
}

pub(crate) fn volume_selection(value: &Datum) -> io::Result<&Datum> {
    let fields = exact_fields(
        value,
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
    field_io(fields, "selection")
}

#[cfg(any(test, feature = "test-support"))]
fn node(values: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", SCHEMA),
        fields: values
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

fn fields(value: &Datum) -> Result<&[(Symbol, Datum)], Box<dyn std::error::Error + Send + Sync>> {
    Ok(exact_fields(
        value,
        SCHEMA,
        &[
            "startup",
            "final-volume",
            "startup-archive",
            "operation-archive",
            "cross-journal-atomic",
            "native-authority",
            "m5-qualified",
        ],
    )?)
}

fn exact_fields<'a>(
    value: &'a Datum,
    tag: &str,
    names: &[&str],
) -> io::Result<&'a [(Symbol, Datum)]> {
    let Datum::Node {
        tag: actual,
        fields,
    } = value
    else {
        return Err(io::Error::other("post-terminal evidence node absent"));
    };
    if actual != &Symbol::qualified("local-check", tag) || fields.len() != names.len() {
        return Err(io::Error::other("post-terminal evidence schema differs"));
    }
    for name in names {
        field_io(fields, name)?;
    }
    Ok(fields)
}

fn field<'a>(
    fields: &'a [(Symbol, Datum)],
    name: &str,
) -> Result<&'a Datum, Box<dyn std::error::Error + Send + Sync>> {
    Ok(field_io(fields, name)?)
}

fn field_io<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> io::Result<&'a Datum> {
    let mut matches = fields.iter().filter(|(key, _)| key == &Symbol::new(name));
    let value = &matches
        .next()
        .ok_or_else(|| io::Error::other("post-terminal evidence field absent"))?
        .1;
    if matches.next().is_some() {
        return Err(io::Error::other("post-terminal evidence field duplicated"));
    }
    Ok(value)
}
