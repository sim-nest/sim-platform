// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Owner-derived manifest-command facts from verified owner gate specimens.
//!
//! The owner's validation and docs commands are installed exactly as the
//! scripts of one owner manifest entry. A completed validation specimen and a
//! completed docs specimen, each proven by the administrative owner to run the
//! exact manifest field bytes of the same entry of the same manifest, establish
//! that the checker executes byte-exact manifest scripts, that both owner
//! commands are exact, and that the real command path reaches the later owner
//! gates the validation command runs.

use super::{
    ContentId, Datum, NativeAcceptanceClass, OperationLocalCorpusError, OperationLocalVerifiedFact,
    Symbol, VerifiedNativeAcceptance, VerifiedOperationLocalFactWitness, id_datum,
};
use std::collections::BTreeMap;

/// Manifest field of the owner's validation command.
pub const VALIDATION_FIELD: &str = "validation_command";
/// Manifest field of the owner's docs command.
pub const DOCS_FIELD: &str = "docs_command";

/// Exact expected owner gate specimens, frozen from verified acceptances.
#[derive(Clone, Debug)]
pub struct OperationLocalOwnerCommandDefinition {
    validation: (ContentId, ContentId),
    docs: (ContentId, ContentId),
    identity: ContentId,
}

impl OperationLocalOwnerCommandDefinition {
    /// Freezes the definition from the validation and docs specimens.
    ///
    /// # Errors
    /// Refuses a specimen that is not a completed success, lacks an owner-proven
    /// manifest command, selects another field, or differs from the other in
    /// manifest or entry.
    pub fn from_verified(
        validation: &VerifiedNativeAcceptance,
        docs: &VerifiedNativeAcceptance,
    ) -> Result<Self, OperationLocalCorpusError> {
        check_pair(validation, docs)?;
        // Reachability of the later owner gates is proven only by the exact
        // four-gate validation script (Codex C2 H2), never by a field name.
        if !validation_proves_owner_gates(validation.installed_job().command()) {
            return Err(OperationLocalCorpusError::FactRefused(
                OperationLocalVerifiedFact::LaterOwnerGatesReachable,
            ));
        }
        let ids = |specimen: &VerifiedNativeAcceptance| {
            (
                specimen.identity().clone(),
                specimen.operation_local_binding().identity().clone(),
            )
        };
        let (validation, docs) = (ids(validation), ids(docs));
        let identity = Datum::Node {
            tag: Symbol::qualified("local-check", "operation-local-owner-command-definition-v1"),
            fields: vec![
                (
                    Symbol::new("validation-acceptance"),
                    id_datum(&validation.0),
                ),
                (Symbol::new("validation-binding"), id_datum(&validation.1)),
                (Symbol::new("docs-acceptance"), id_datum(&docs.0)),
                (Symbol::new("docs-binding"), id_datum(&docs.1)),
                (Symbol::new("native-authority"), Datum::Bool(false)),
                (Symbol::new("m5-qualified"), Datum::Bool(false)),
            ],
        }
        .content_id()
        .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
        Ok(Self {
            validation,
            docs,
            identity,
        })
    }

    /// Identity of this exact owner-command definition.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_validation_acceptance_for_test(mut self, acceptance: ContentId) -> Self {
        self.validation.0 = acceptance;
        self
    }
}

fn check_pair(
    validation: &VerifiedNativeAcceptance,
    docs: &VerifiedNativeAcceptance,
) -> Result<(), OperationLocalCorpusError> {
    for specimen in [validation, docs] {
        if specimen.class() != NativeAcceptanceClass::CompletedSuccess {
            return Err(OperationLocalCorpusError::UnsupportedRole);
        }
    }
    let (Some(validation), Some(docs)) = (validation.manifest_command(), docs.manifest_command())
    else {
        return Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::ManifestScriptBytesExact,
        ));
    };
    if validation.field != VALIDATION_FIELD {
        return Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::ValidationCommandExact,
        ));
    }
    if docs.field != DOCS_FIELD {
        return Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::DocsCommandExact,
        ));
    }
    if validation.manifest != docs.manifest || validation.name != docs.name {
        return Err(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::ManifestScriptBytesExact,
        ));
    }
    Ok(())
}

/// Baseline identities the owner-command witnesses are bound to.
pub(super) struct OwnerCommandBaseline<'a> {
    pub(super) corpus: &'a ContentId,
    pub(super) definition: &'a ContentId,
    pub(super) measured_images: &'a ContentId,
}

/// Admits the pair and derives its witnesses and join members.
pub(super) fn admit(
    baseline: &OwnerCommandBaseline<'_>,
    definition: &OperationLocalOwnerCommandDefinition,
    validation: &VerifiedNativeAcceptance,
    docs: &VerifiedNativeAcceptance,
) -> Result<
    (
        BTreeMap<OperationLocalVerifiedFact, VerifiedOperationLocalFactWitness>,
        Datum,
    ),
    OperationLocalCorpusError,
> {
    check_pair(validation, docs)?;
    for (specimen, (acceptance, binding)) in [
        (validation, &definition.validation),
        (docs, &definition.docs),
    ] {
        if specimen.identity() != acceptance
            || specimen.operation_local_binding().identity() != binding
        {
            return Err(OperationLocalCorpusError::OwnerCommandBindingMismatch);
        }
        if specimen.operation_local_binding().installed_images() != baseline.measured_images {
            return Err(OperationLocalCorpusError::InstalledImagesDiffer(
                "owner-command",
            ));
        }
    }
    let contributor = |role: &str,
                       specimen: &VerifiedNativeAcceptance,
                       command: &super::super::VerifiedManifestCommand| {
        let binding = specimen.operation_local_binding();
        Datum::Node {
            tag: Symbol::qualified("local-check", "verified-owner-command-contributor-v1"),
            fields: vec![
                (
                    Symbol::new("role"),
                    Datum::Symbol(Symbol::qualified("operation-local-owner-command", role)),
                ),
                (Symbol::new("acceptance"), id_datum(specimen.identity())),
                (Symbol::new("binding"), id_datum(binding.identity())),
                (
                    Symbol::new("measured-images"),
                    id_datum(binding.measured_images()),
                ),
                (Symbol::new("entry"), Datum::String(command.name.clone())),
                (Symbol::new("field"), Datum::String(command.field.clone())),
                (Symbol::new("manifest"), id_datum(&command.manifest)),
                (Symbol::new("script"), id_datum(&command.script)),
            ],
        }
    };
    let refused = || {
        OperationLocalCorpusError::FactRefused(OperationLocalVerifiedFact::ManifestScriptBytesExact)
    };
    let validation_contributor = contributor(
        "validation",
        validation,
        validation.manifest_command().ok_or_else(refused)?,
    );
    let docs_contributor = contributor("docs", docs, docs.manifest_command().ok_or_else(refused)?);
    let witness = |fact: OperationLocalVerifiedFact, contributors: Vec<Datum>| {
        VerifiedOperationLocalFactWitness::from_canonical(
            fact,
            Datum::Node {
                tag: Symbol::qualified(
                    "local-check",
                    "verified-operation-local-owner-command-fact-v1",
                ),
                fields: vec![
                    (
                        Symbol::new("fact"),
                        Datum::Symbol(Symbol::qualified("operation-local-fact", fact.as_str())),
                    ),
                    (Symbol::new("corpus"), id_datum(baseline.corpus)),
                    (Symbol::new("definition"), id_datum(baseline.definition)),
                    (
                        Symbol::new("owner-command-definition"),
                        id_datum(definition.identity()),
                    ),
                    (Symbol::new("contributors"), Datum::Vector(contributors)),
                    (Symbol::new("native-authority"), Datum::Bool(false)),
                    (Symbol::new("m5-qualified"), Datum::Bool(false)),
                ],
            },
        )
        .map(|witness| (fact, witness))
    };
    let witnesses = [
        witness(
            OperationLocalVerifiedFact::ManifestScriptBytesExact,
            vec![validation_contributor.clone(), docs_contributor.clone()],
        )?,
        witness(
            OperationLocalVerifiedFact::ValidationCommandExact,
            vec![validation_contributor.clone()],
        )?,
        witness(
            OperationLocalVerifiedFact::DocsCommandExact,
            vec![docs_contributor.clone()],
        )?,
        witness(
            OperationLocalVerifiedFact::LaterOwnerGatesReachable,
            vec![validation_contributor.clone()],
        )?,
    ]
    .into_iter()
    .collect();
    Ok((
        witnesses,
        Datum::Vector(vec![validation_contributor, docs_contributor]),
    ))
}

/// Whether a validation command's exact interpreter script is the four owner
/// gates joined by `&&` (see `validate_owner_gates_script`).
fn validation_proves_owner_gates(command: &evidence_exec::CommandSpec) -> bool {
    crate::native_acceptance_diagnostic::interpreter_script(command)
        .and_then(crate::native_acceptance_diagnostic::validate_owner_gates_script)
        .is_ok()
}

#[cfg(any(test, feature = "test-support"))]
mod owner_gates_tests {
    use super::validation_proves_owner_gates;
    use evidence_exec::OutputContract;

    fn command(script: &str) -> evidence_exec::CommandSpec {
        crate::administrative_installation::test_lifecycle_manifest_job_with_script(
            "validation_command",
            script,
            OutputContract::new([0], vec![]).unwrap(),
        )
        .1
    }

    #[test]
    fn only_the_four_gate_validation_script_proves_later_gates_reachable() {
        assert!(validation_proves_owner_gates(&command(
            "cargo fmt --check && cargo test --workspace && cargo clippy --workspace -- -D warnings && cargo doc --workspace"
        )));
        for script in [
            "cargo test --workspace",
            "true",
            "cargo fmt --check && cargo test",
        ] {
            assert!(!validation_proves_owner_gates(&command(script)), "{script}");
        }
    }
}
