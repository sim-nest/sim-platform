// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// The bytes the checkout lifecycle fixture copies before its payload runs.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const fn test_checkout_input() -> &'static [u8] {
    lifecycle::tests::CHECKOUT_INPUT
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) use checkout::{checkout_datum, images_datum};
pub(crate) use checkout::{output_mutation, validate_images, validate_workspace_checkout};
pub(crate) use lifecycle::CompletedOutcome;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use manifest::{ManifestRefusal, extract_manifest_field, manifest_command_datum};
pub(crate) use manifest::{
    interpreter_script, owner_refusal_cut, validate_manifest_command, validate_owner_gates_script,
    validate_owner_refusal,
};
#[cfg(any(test, feature = "test-support"))]
pub(crate) use startup::validate_startup_preparation_progress;
pub(crate) use stop_record::{MAX_STOP_BOUND_NANOSECONDS, StopRecordFacts, validate_stop_record};

#[cfg(any(test, feature = "test-support"))]
pub(crate) use lifecycle::tests::{
    Fixture as TestLifecycleFixture, ProviderVariant as TestProviderVariant,
    controlled_completion_fixture as test_controlled_completion_lifecycle_fixture,
    diverged_fixture as test_diverged_lifecycle_fixture, fixture as test_lifecycle_fixture,
    formatter_checkout_fixture as test_formatter_checkout_lifecycle_fixture,
    owner_command_fixture as test_owner_command_lifecycle_fixture,
    provider_variant_before_cas_fixture as test_provider_variant_before_cas_lifecycle_fixture,
    provider_variant_fixture as test_provider_variant_lifecycle_fixture,
    refused_interpolation_checkout_fixture as test_refused_interpolation_checkout_lifecycle_fixture,
    refused_interpolation_fixture as test_refused_interpolation_lifecycle_fixture,
    released_error_fixture as test_released_error_lifecycle_fixture,
    stopped_cancellation_fixture as test_stopped_cancellation_lifecycle_fixture,
    stopped_timeout_fixture as test_stopped_timeout_lifecycle_fixture,
    stopped_timeout_foreign_target_fixture as test_stopped_timeout_foreign_target_lifecycle_fixture,
    stopped_timeout_repeated_kill_fixture as test_stopped_timeout_repeated_kill_lifecycle_fixture,
    uncontrolled_cancellation_fixture as test_uncontrolled_cancellation_lifecycle_fixture,
    verified_operation_snapshot as test_operation_snapshot,
    volume_observation as test_volume_observation, volume_selection as test_volume_selection,
};

/// The content-identity datum shape used by every owner record.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn test_content_datum(id: &ContentId) -> Datum {
    checkout::content_datum(id)
}

/// Maximum encoded size of one native diagnostic frame.
pub const FRAME_BYTES: usize = 128 * 1024;

/// Returns the finite binary-codec limits for every native diagnostic frame.
#[must_use]
pub const fn decode_limits() -> DecodeLimits {
    DecodeLimits {
        max_frame_bytes: FRAME_BYTES,
        max_string_bytes: FRAME_BYTES,
        max_blob_bytes: FRAME_BYTES,
        // A prepared-images record carries every read-only tree's manifest;
        // a measured tree admits up to 1024 entries of about five nodes each.
        max_table_entries: 2048,
        max_expr_nodes: 32768,
        max_depth: 32,
        max_trivia_items: 0,
    }
}

const NATIVE_FIELDS: &[&str] = &[
    "observed",
    "entry",
    "head",
    "entry-sequence",
    "entry-previous",
    "inputs",
    "service",
    "native-authority",
    "m5-qualified",
];

const SERVICE_FIELDS: &[&str] = &[
    "boot",
    "manager",
    "invocation",
    "unit",
    "control-group",
    "main-process",
];

const NATIVE_OBSERVED_FIELDS: &[&str] = &["cut", "cleanup", "positive", "canary", "m5-qualified"];

const LIFECYCLE_OBSERVED_FIELDS: &[&str] = &[
    "cut",
    "lifecycle",
    "cleanup",
    "positive",
    "canary",
    "m5-qualified",
];

const LIFECYCLE_STATE_FIELDS: &[&str] = &[
    "phase",
    "before-head",
    "after-head",
    "cut-entry",
    "preparation",
    "journal",
    "committed",
    "release-intent",
    "verified-outcome",
    "m5-qualified",
];

/// The installed request and cancellation row of a lifecycle state, for
/// evidence fixtures.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn test_lifecycle_request_and_cancellation(
    state: &Datum,
) -> (evidence_exec::LocalCheckRequest, Option<Datum>) {
    lifecycle::request_and_cancellation(state).expect("lifecycle request")
}

/// The physical startup journal position of the row at uncontrolled
/// position `logical` (see [`startup::physical_index`]).
///
/// # Errors
/// Refuses an unreadable startup configuration.
pub(crate) fn startup_physical_index(snapshot: &VerifiedSnapshot, logical: usize) -> Result<usize> {
    startup::physical_index(snapshot, logical)
}

/// Whether a later read-only observation of verified cleanup shows no
/// activity since an earlier one: the producer's settle check and the
/// verifier's row-versus-final closure use this one rule.
///
/// Every field must be identical except the emptied domain's
/// `current-memory`: the kernel releases the last charged pages of an exited
/// payload asynchronously, so it may stay the same or fall, never rise. Any
/// rise, and any other change, is activity after cleanup.
pub(crate) fn cleanup_settled_without_activity(
    first: &Datum,
    second: &Datum,
) -> std::io::Result<bool> {
    let memory = |cleanup: &Datum| -> std::io::Result<Option<u64>> {
        let domain = match cleanup {
            Datum::Node { fields, .. } => fields
                .iter()
                .find(|(name, _)| name == &sim_kernel::Symbol::new("domain"))
                .map(|(_, value)| value),
            _ => None,
        };
        let Some(Datum::Node { fields, .. }) = domain else {
            return Ok(None);
        };
        fields
            .iter()
            .find(|(name, _)| name == &sim_kernel::Symbol::new("current-memory"))
            .map(|(_, value)| match value {
                Datum::String(text) => text
                    .parse::<u64>()
                    .ok()
                    .filter(|parsed| parsed.to_string() == *text)
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "cleanup domain memory is not canonical",
                        )
                    }),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "cleanup domain memory is not a decimal string",
                )),
            })
            .transpose()
    };
    let without_memory = |cleanup: &Datum| -> Datum {
        let mut cleanup = cleanup.clone();
        if let Datum::Node { fields, .. } = &mut cleanup
            && let Some((_, Datum::Node { fields: domain, .. })) = fields
                .iter_mut()
                .find(|(name, _)| name == &sim_kernel::Symbol::new("domain"))
        {
            for (name, value) in domain.iter_mut() {
                if name == &sim_kernel::Symbol::new("current-memory") {
                    *value = Datum::Nil;
                }
            }
        }
        cleanup
    };
    let settled = match (memory(first)?, memory(second)?) {
        (Some(before), Some(after)) => after <= before,
        (None, None) => true,
        _ => false,
    };
    Ok(settled && crate::boot_data::same_binding(&without_memory(first), &without_memory(second))?)
}

fn invalid(message: impl Into<String>) -> Error {
    Error::HostError(message.into())
}

fn node(tag: &str, fields: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", tag),
        fields: fields
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

/// Tag of the owner's workspace-checkout record.
pub(crate) const CHECKOUT_RECORD: &str = "native-workspace-checkout-v1";

/// Tag of the owner's manifest-command record.
pub(crate) const MANIFEST_RECORD: &str = "native-manifest-command-v1";

/// Borrows the owner record of `tag` from a durable entry preparation.
///
/// # Errors
/// Refuses a preparation whose shape [`native_entry_preparation`] refuses.
pub(crate) fn owner_record<'a>(prepared: &'a Datum, tag: &str) -> Result<Option<&'a Datum>> {
    let prepared = native_entry_preparation(prepared)?;
    let Datum::Node { tag: kind, .. } = prepared else {
        return Ok(None);
    };
    if kind != &Symbol::qualified("local-check", "native-entry-prepared-v3") {
        return Ok(None);
    }
    let Datum::Vector(records) = field(prepared, "owner-records")? else {
        return Err(invalid("native preparation owner records are not a vector"));
    };
    Ok(records.iter().find(
        |record| matches!(record, Datum::Node { tag: found, .. } if found == &Symbol::qualified("local-check", tag)),
    ))
}

/// Validates the shape of one durable native entry preparation.
///
/// Admits `native-entry-prepared-v1`, `-v2` (adds `control-profile`) and `-v3`
/// (adds `owner-records`: at most one workspace-checkout record and at most
/// one manifest-command record, never empty). Each record's exact agreement
/// with its command is validated by readers that hold the command. Returns
/// the node.
///
/// # Errors
/// Refuses any other schema, an unknown control profile, and an empty,
/// repeated or unknown owner record.
pub(crate) fn native_entry_preparation(value: &Datum) -> Result<&Datum> {
    let profiled = |value: &Datum| -> Result<()> {
        if !matches!(
            field(value, "control-profile")?,
            Datum::Symbol(profile)
                if profile == &Symbol::qualified("native-control-profile", "closed-v1")
                    || profile
                        == &Symbol::qualified(
                            "native-control-profile",
                            "projection-admission-v1"
                        )
        ) {
            return Err(invalid("native preparation control profile differs"));
        }
        Ok(())
    };
    match value {
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "native-entry-prepared-v1") =>
        {
            exact_node(
                value,
                "native-entry-prepared-v1",
                &[
                    "invocation",
                    "gate",
                    "entry-pid",
                    "entry-image",
                    "m5-qualified",
                ],
            )
        }
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "native-entry-prepared-v2") =>
        {
            let value = exact_node(
                value,
                "native-entry-prepared-v2",
                &[
                    "invocation",
                    "gate",
                    "entry-pid",
                    "entry-image",
                    "control-profile",
                    "m5-qualified",
                ],
            )?;
            profiled(value)?;
            Ok(value)
        }
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "native-entry-prepared-v3") =>
        {
            let value = exact_node(
                value,
                "native-entry-prepared-v3",
                &[
                    "invocation",
                    "gate",
                    "entry-pid",
                    "entry-image",
                    "control-profile",
                    "owner-records",
                    "m5-qualified",
                ],
            )?;
            profiled(value)?;
            let Datum::Vector(records) = field(value, "owner-records")? else {
                return Err(invalid("native preparation owner records are not a vector"));
            };
            let mut seen = Vec::new();
            for record in records {
                let tag = match record {
                    Datum::Node { tag, .. }
                        if tag == &Symbol::qualified("local-check", CHECKOUT_RECORD) =>
                    {
                        exact_node(record, CHECKOUT_RECORD, &["files", "output-preimages"])?;
                        CHECKOUT_RECORD
                    }
                    Datum::Node { tag, .. }
                        if tag == &Symbol::qualified("local-check", MANIFEST_RECORD) =>
                    {
                        MANIFEST_RECORD
                    }
                    _ => return Err(invalid("native preparation owner record is unknown")),
                };
                if seen.contains(&tag) {
                    return Err(invalid("native preparation owner record is repeated"));
                }
                seen.push(tag);
            }
            if seen.is_empty() {
                return Err(invalid("native preparation owner records are empty"));
            }
            Ok(value)
        }
        _ => Err(invalid("native preparation schema differs")),
    }
}

fn exact_node<'a>(value: &'a Datum, tag: &str, names: &[&str]) -> Result<&'a Datum> {
    qualified_node(value, "local-check", tag, names)
}

fn qualified_node<'a>(
    value: &'a Datum,
    namespace: &str,
    tag: &str,
    names: &[&str],
) -> Result<&'a Datum> {
    let Datum::Node {
        tag: actual,
        fields,
    } = value
    else {
        return Err(invalid(format!("{tag} node absent")));
    };
    if actual != &Symbol::qualified(namespace, tag) || fields.len() != names.len() {
        return Err(invalid(format!("{tag} schema differs")));
    }
    for name in names {
        field(value, name)?;
    }
    value.content_id()?;
    Ok(value)
}

/// Returns one uniquely named field from a diagnostic node.
///
/// # Errors
/// Refuses non-node values and absent or duplicate fields.
pub fn diagnostic_field<'a>(value: &'a Datum, name: &str) -> Result<&'a Datum> {
    let Datum::Node { fields, .. } = value else {
        return Err(invalid("diagnostic node absent"));
    };
    let name = Symbol::new(name);
    let mut matches = fields.iter().filter(|(key, _)| key == &name);
    let value = &matches
        .next()
        .ok_or_else(|| invalid("diagnostic field absent"))?
        .1;
    if matches.next().is_some() {
        return Err(invalid("duplicate diagnostic field"));
    }
    Ok(value)
}

fn field<'a>(value: &'a Datum, name: &str) -> Result<&'a Datum> {
    diagnostic_field(value, name)
}

fn same(left: &Datum, right: &Datum) -> Result<bool> {
    Ok(left.canonical_bytes()? == right.canonical_bytes()?)
}

fn identity(id: &ContentId) -> Datum {
    Datum::Vector(vec![
        Datum::Symbol(id.algorithm.clone()),
        Datum::Bytes(id.bytes.to_vec()),
    ])
}

fn content_id(value: &Datum) -> Result<ContentId> {
    let Datum::Vector(parts) = value else {
        return Err(invalid("diagnostic content identity absent"));
    };
    let [Datum::Symbol(algorithm), Datum::Bytes(bytes)] = parts.as_slice() else {
        return Err(invalid("diagnostic content identity differs"));
    };
    let digest = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid("diagnostic content digest width differs"))?;
    Ok(ContentId::from_bytes(algorithm.clone(), digest))
}

fn journal_content_id(value: &Datum) -> Result<ContentId> {
    let value = qualified_node(value, "journal", "content-id-v1", &["algorithm", "digest"])?;
    let Datum::Symbol(algorithm) = field(value, "algorithm")? else {
        return Err(invalid("journal content identity algorithm absent"));
    };
    let Datum::Bytes(bytes) = field(value, "digest")? else {
        return Err(invalid("journal content identity digest absent"));
    };
    let digest = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid("journal content identity digest width differs"))?;
    Ok(ContentId::from_bytes(algorithm.clone(), digest))
}

fn sequence(value: &Datum) -> Result<u64> {
    let Datum::String(value) = value else {
        return Err(invalid("diagnostic entry sequence absent"));
    };
    let parsed = value
        .parse::<u64>()
        .map_err(|_| invalid("diagnostic entry sequence differs"))?;
    if parsed.to_string() != *value {
        return Err(invalid("diagnostic entry sequence is noncanonical"));
    }
    Ok(parsed)
}

fn number(value: &Datum) -> Result<u64> {
    let Datum::Number(NumberLiteral { domain, canonical }) = value else {
        return Err(invalid("journal entry sequence absent"));
    };
    if domain != &Symbol::qualified("numbers", "u64") {
        return Err(invalid("journal entry sequence domain differs"));
    }
    let parsed = canonical
        .parse::<u64>()
        .map_err(|_| invalid("journal entry sequence differs"))?;
    if parsed.to_string() != *canonical {
        return Err(invalid("journal entry sequence is noncanonical"));
    }
    Ok(parsed)
}

fn journal_entry(value: &Datum) -> Result<JournalEntry> {
    let value = qualified_node(
        value,
        "journal",
        "entry-v2",
        &["sequence", "previous", "kind", "payloads"],
    )?;
    let previous = match field(value, "previous")? {
        Datum::Nil => None,
        value => Some(journal_content_id(value)?),
    };
    let Datum::Symbol(kind) = field(value, "kind")? else {
        return Err(invalid("journal entry kind absent"));
    };
    let Datum::Vector(payloads) = field(value, "payloads")? else {
        return Err(invalid("journal entry payloads absent"));
    };
    let rebuilt = JournalEntry::new(
        number(field(value, "sequence")?)?,
        previous,
        kind.clone(),
        payloads
            .iter()
            .map(journal_content_id)
            .collect::<Result<Vec<_>>>()?,
    );
    if !same(&rebuilt.canonical_datum(), value)? {
        return Err(invalid("journal entry reconstruction differs"));
    }
    Ok(rebuilt)
}

fn optional_identity(value: &Datum) -> Result<Option<ContentId>> {
    match value {
        Datum::Nil => Ok(None),
        value => content_id(value).map(Some),
    }
}

fn require_unqualified(value: &Datum) -> Result<()> {
    if field(value, "m5-qualified")? != &Datum::Bool(false) {
        return Err(invalid("diagnostic qualification claim refused"));
    }
    Ok(())
}

/// One exact, unqualified native acknowledgement observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcceptanceObservation {
    /// The basic native acknowledgement profile.
    Native(Datum),
    /// The operation-lifecycle acknowledgement profile.
    Lifecycle(LifecycleAcknowledgementDiagnostic),
}

impl AcceptanceObservation {
    /// Constructs and validates the basic native acknowledgement profile.
    ///
    /// # Errors
    /// Refuses malformed, noncanonical or qualified observation components.
    pub fn native(cut: Datum, cleanup: Datum, positive: Datum, canary: Datum) -> Result<Self> {
        Self::try_from_datum(node(
            "native-acknowledgement-specimen-observed-v1",
            vec![
                ("cut", cut),
                ("cleanup", cleanup),
                ("positive", positive),
                ("canary", canary),
                ("m5-qualified", Datum::Bool(false)),
            ],
        ))
    }

    /// Constructs and validates the lifecycle acknowledgement profile.
    ///
    /// # Errors
    /// Refuses malformed, noncanonical, inconsistent or qualified lifecycle data.
    pub fn lifecycle(
        cut: Datum,
        lifecycle: Datum,
        cleanup: Datum,
        positive: Datum,
        canary: Datum,
    ) -> Result<Self> {
        Self::try_from_datum(node(
            "lifecycle-acknowledgement-specimen-observed-v1",
            vec![
                ("cut", cut),
                ("lifecycle", lifecycle),
                ("cleanup", cleanup),
                ("positive", positive),
                ("canary", canary),
                ("m5-qualified", Datum::Bool(false)),
            ],
        ))
    }

    /// Strictly decodes one exact observation schema without granting authority.
    ///
    /// # Errors
    /// Refuses unknown schemas, duplicate fields and any qualification claim.
    pub fn try_from_datum(value: Datum) -> Result<Self> {
        let Datum::Node { tag, .. } = &value else {
            return Err(invalid("native acknowledgement observation absent"));
        };
        if tag == &Symbol::qualified("local-check", "native-acknowledgement-specimen-observed-v1") {
            exact_node(
                &value,
                "native-acknowledgement-specimen-observed-v1",
                NATIVE_OBSERVED_FIELDS,
            )?;
            require_unqualified(&value)?;
            Ok(Self::Native(value))
        } else if tag
            == &Symbol::qualified(
                "local-check",
                "lifecycle-acknowledgement-specimen-observed-v1",
            )
        {
            exact_node(
                &value,
                "lifecycle-acknowledgement-specimen-observed-v1",
                LIFECYCLE_OBSERVED_FIELDS,
            )?;
            require_unqualified(&value)?;
            Ok(Self::Lifecycle(
                LifecycleAcknowledgementDiagnostic::try_from_datum(value)?,
            ))
        } else {
            Err(invalid("native acknowledgement owner schema differs"))
        }
    }

    /// Returns the exact canonical Datum carried across the diagnostic boundary.
    #[must_use]
    pub fn canonical_datum(&self) -> &Datum {
        match self {
            Self::Native(value) => value,
            Self::Lifecycle(value) => value.canonical_datum(),
        }
    }
}

/// One structurally exact lifecycle acknowledgement observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LifecycleAcknowledgementDiagnostic {
    datum: Datum,
}

impl LifecycleAcknowledgementDiagnostic {
    fn try_from_datum(value: Datum) -> Result<Self> {
        let observation = exact_node(
            &value,
            "lifecycle-acknowledgement-specimen-observed-v1",
            LIFECYCLE_OBSERVED_FIELDS,
        )?;
        require_unqualified(observation)?;
        let state = exact_node(
            field(observation, "lifecycle")?,
            "lifecycle-acknowledgement-state-v2",
            LIFECYCLE_STATE_FIELDS,
        )?;
        require_unqualified(state)?;
        validate_journal_rows(field(state, "journal")?)?;
        Ok(Self { datum: value })
    }

    /// Returns the exact observation Datum.
    #[must_use]
    pub fn canonical_datum(&self) -> &Datum {
        &self.datum
    }

    /// Returns the exact lifecycle-state Datum for semantic owner validation.
    ///
    /// # Errors
    /// Refuses a missing or duplicate lifecycle field.
    pub fn lifecycle_state(&self) -> Result<&Datum> {
        field(&self.datum, "lifecycle")
    }

    /// Returns the exact embedded operation-journal projection.
    ///
    /// # Errors
    /// Refuses a missing lifecycle state or journal field.
    pub fn operation_journal(&self) -> Result<&Datum> {
        field(self.lifecycle_state()?, "journal")
    }
}
