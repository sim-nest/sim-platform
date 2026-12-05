// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The model-interpolation refusal fact from a verified owner refusal.
//!
//! Three premises close the interpolation paths, and each is checked, not
//! assumed:
//!
//! - a local-check request names its command only by `CommandId`: the
//!   specimen's request must round-trip exactly through the typed
//!   `LocalCheckRequest` and name the installed command;
//! - installation refuses an interpreter command that is not bound to an
//!   owner manifest (`JobSelection::decode`, which the verifier's installed-job
//!   join runs), so the only interpreter text is proven owner text;
//! - the owner refuses, before release, an installed manifest-bound command
//!   whose script is not its field: the refused-before-release specimen.
//!
//! The mismatch is recomputed by join, never trusted from the refusal record:
//! the refused manifest and field bytes must be the ones the admitted
//! owner-command specimen of the same entry and field proved and then ran.
//! Manifest and field identities remain owner records, so the witness is
//! sound only over journals the independent observer reconstructed; the
//! witness names that premise.

use super::{
    ContentId, Datum, NativeAcceptanceClass, OperationLocalCorpusError, OperationLocalVerifiedFact,
    Symbol, VerifiedNativeAcceptance, VerifiedOperationLocalFactWitness, id_datum,
};

/// Exact expected refusal specimen, frozen from its verified acceptance.
#[derive(Clone, Debug)]
pub struct OperationLocalRefusalDefinition {
    acceptance: ContentId,
    binding: ContentId,
    identity: ContentId,
}

impl OperationLocalRefusalDefinition {
    /// Freezes the definition from the refusal specimen.
    ///
    /// # Errors
    /// Refuses a specimen that is not a refused-before-release acceptance with
    /// an owner refusal.
    pub fn from_verified(
        refusal: &VerifiedNativeAcceptance,
    ) -> Result<Self, OperationLocalCorpusError> {
        if refusal.class() != NativeAcceptanceClass::RefusedBeforeRelease
            || refusal.owner_refusal().is_none()
        {
            return Err(OperationLocalCorpusError::UnsupportedRole);
        }
        let acceptance = refusal.identity().clone();
        let binding = refusal.operation_local_binding().identity().clone();
        let identity = Datum::Node {
            tag: Symbol::qualified("local-check", "operation-local-refusal-definition-v1"),
            fields: vec![
                (Symbol::new("refusal-acceptance"), id_datum(&acceptance)),
                (Symbol::new("refusal-binding"), id_datum(&binding)),
                (Symbol::new("native-authority"), Datum::Bool(false)),
                (Symbol::new("m5-qualified"), Datum::Bool(false)),
            ],
        }
        .content_id()
        .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
        Ok(Self {
            acceptance,
            binding,
            identity,
        })
    }

    /// Identity of this exact refusal definition.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }
}

/// Baseline identities and admitted owner commands the refusal joins.
pub(super) struct RefusalBaseline<'a> {
    pub(super) corpus: &'a ContentId,
    pub(super) definition: &'a ContentId,
    pub(super) measured_images: &'a ContentId,
    pub(super) owner_commands: &'a [VerifiedNativeAcceptance; 2],
}

/// Admits the refusal and derives its witness and join member.
pub(super) fn admit(
    baseline: &RefusalBaseline<'_>,
    definition: &OperationLocalRefusalDefinition,
    specimen: &VerifiedNativeAcceptance,
) -> Result<(VerifiedOperationLocalFactWitness, Datum), OperationLocalCorpusError> {
    let refused = || {
        OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::ModelInterpolationRefused,
        )
    };
    if specimen.class() != NativeAcceptanceClass::RefusedBeforeRelease {
        return Err(OperationLocalCorpusError::UnsupportedRole);
    }
    let binding = specimen.operation_local_binding();
    if specimen.identity() != &definition.acceptance || binding.identity() != &definition.binding {
        return Err(OperationLocalCorpusError::RefusalBindingMismatch);
    }
    let refusal = specimen.owner_refusal().ok_or_else(refused)?;
    if binding.installed_images() != baseline.measured_images {
        return Err(OperationLocalCorpusError::InstalledImagesDiffer("refusal"));
    }
    let installed = specimen.installed_job();
    let request = installed.request();
    if evidence_exec::LocalCheckRequest::from_datum(&request.canonical_datum())
        .ok()
        .as_ref()
        != Some(request)
        || request.command() != installed.command().id()
        || installed.command().manifest().is_none()
    {
        return Err(refused());
    }
    // The owner specimen that proved and ran this exact entry and field.
    let owner = baseline
        .owner_commands
        .iter()
        .find(|owner| {
            owner.manifest_command().is_some_and(|command| {
                command.name == refusal.name && command.field == refusal.field
            })
        })
        .ok_or_else(refused)?;
    let proven = owner.manifest_command().ok_or_else(refused)?;
    if proven.manifest != refusal.manifest
        || proven.script != refusal.field_content
        || proven.script == refusal.script
        || owner.installed_job().command().id() == specimen.installed_job().command().id()
    {
        return Err(refused());
    }
    let member = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-owner-refusal-contributor-v1"),
        fields: vec![
            (Symbol::new("acceptance"), id_datum(specimen.identity())),
            (Symbol::new("binding"), id_datum(binding.identity())),
            (
                Symbol::new("measured-images"),
                id_datum(binding.measured_images()),
            ),
            (
                Symbol::new("request"),
                specimen.installed_job().request().canonical_datum(),
            ),
            (Symbol::new("entry"), Datum::String(refusal.name.clone())),
            (Symbol::new("field"), Datum::String(refusal.field.clone())),
            (Symbol::new("manifest"), id_datum(&refusal.manifest)),
            (
                Symbol::new("field-content"),
                id_datum(&refusal.field_content),
            ),
            (Symbol::new("refused-script"), id_datum(&refusal.script)),
            (Symbol::new("owner-acceptance"), id_datum(owner.identity())),
        ],
    };
    let witness = refusal_witness(baseline, definition, &member)?;
    Ok((witness, member))
}

fn refusal_witness(
    baseline: &RefusalBaseline<'_>,
    definition: &OperationLocalRefusalDefinition,
    member: &Datum,
) -> Result<VerifiedOperationLocalFactWitness, OperationLocalCorpusError> {
    let fact = OperationLocalVerifiedFact::ModelInterpolationRefused;
    VerifiedOperationLocalFactWitness::from_canonical(
        fact,
        Datum::Node {
            tag: Symbol::qualified("local-check", "verified-operation-local-refusal-fact-v1"),
            fields: vec![
                (
                    Symbol::new("fact"),
                    Datum::Symbol(Symbol::qualified("operation-local-fact", fact.as_str())),
                ),
                (Symbol::new("corpus"), id_datum(baseline.corpus)),
                (Symbol::new("definition"), id_datum(baseline.definition)),
                (
                    Symbol::new("refusal-definition"),
                    id_datum(definition.identity()),
                ),
                (
                    Symbol::new("premises"),
                    Datum::Vector(
                        [
                            "request-names-command-id-only",
                            "installed-interpreter-requires-owner-manifest",
                            "observer-reconstructed-journals",
                        ]
                        .into_iter()
                        .map(|premise| {
                            Datum::Symbol(Symbol::qualified("operation-local-premise", premise))
                        })
                        .collect(),
                    ),
                ),
                (
                    Symbol::new("contributors"),
                    Datum::Vector(vec![member.clone()]),
                ),
                (Symbol::new("native-authority"), Datum::Bool(false)),
                (Symbol::new("m5-qualified"), Datum::Bool(false)),
            ],
        },
    )
}
