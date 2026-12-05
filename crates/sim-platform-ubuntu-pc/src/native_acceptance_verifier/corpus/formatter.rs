// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Owner-derived formatter mutation from one verified checkout specimen.
//!
//! A completed checkout command whose every declared `FileContent` output
//! changed from the copied input to the contract's expected content (`Exists`
//! and `Absent` expectations carry no content and are not mutations) establishes that the local
//! checker observed a formatting change as such. The specimen must share the
//! baseline's measured images; its role is its verified class and mutation,
//! never a caller label.

use super::{
    ContentId, Datum, NativeAcceptanceClass, OperationLocalCorpusError, OperationLocalVerifiedFact,
    Symbol, VerifiedNativeAcceptance, VerifiedOperationLocalFactWitness, id_datum,
};

const FACT: OperationLocalVerifiedFact = OperationLocalVerifiedFact::FormatterMutationObserved;

/// Exact expected formatter specimen, frozen from an owner-verified acceptance.
#[derive(Clone, Debug)]
pub struct OperationLocalFormatterDefinition {
    acceptance: ContentId,
    binding: ContentId,
    identity: ContentId,
}

impl OperationLocalFormatterDefinition {
    /// Freezes the definition from one verified mutating checkout specimen.
    ///
    /// # Errors
    /// Refuses a specimen that is not a completed success, or whose outputs
    /// were not all changed from the copied input to the expected content.
    pub fn from_verified(
        specimen: &VerifiedNativeAcceptance,
    ) -> Result<Self, OperationLocalCorpusError> {
        if specimen.class() != NativeAcceptanceClass::CompletedSuccess {
            return Err(OperationLocalCorpusError::UnsupportedRole);
        }
        if specimen.output_mutation().is_none() {
            return Err(OperationLocalCorpusError::FactRefused(FACT));
        }
        let acceptance = specimen.identity().clone();
        let binding = specimen.operation_local_binding().identity().clone();
        let identity = Datum::Node {
            tag: Symbol::qualified("local-check", "operation-local-formatter-definition-v1"),
            fields: vec![
                (Symbol::new("acceptance"), id_datum(&acceptance)),
                (Symbol::new("binding"), id_datum(&binding)),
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

    /// Identity of this exact formatter definition.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }
}

/// Baseline identities the formatter witness is bound to.
pub(super) struct FormatterBaseline<'a> {
    pub(super) corpus: &'a ContentId,
    pub(super) definition: &'a ContentId,
    pub(super) measured_images: &'a ContentId,
}

/// Admits the formatter specimen and derives its witness and join members.
pub(super) fn admit(
    baseline: &FormatterBaseline<'_>,
    definition: &OperationLocalFormatterDefinition,
    specimen: &VerifiedNativeAcceptance,
) -> Result<(VerifiedOperationLocalFactWitness, Datum), OperationLocalCorpusError> {
    if specimen.class() != NativeAcceptanceClass::CompletedSuccess {
        return Err(OperationLocalCorpusError::UnsupportedRole);
    }
    let binding = specimen.operation_local_binding();
    if specimen.identity() != &definition.acceptance || binding.identity() != &definition.binding {
        return Err(OperationLocalCorpusError::FormatterBindingMismatch);
    }
    if binding.installed_images() != baseline.measured_images {
        return Err(OperationLocalCorpusError::InstalledImagesDiffer(
            "formatter",
        ));
    }
    let mutation = specimen
        .output_mutation()
        .ok_or(OperationLocalCorpusError::FactRefused(FACT))?;
    let outputs = mutation
        .outputs
        .iter()
        .map(|(resource, path, pre, post)| Datum::Node {
            tag: Symbol::qualified("local-check", "verified-output-mutation-v1"),
            fields: vec![
                (Symbol::new("resource"), Datum::String(resource.clone())),
                (Symbol::new("relative-path"), Datum::String(path.clone())),
                (Symbol::new("pre-image"), id_datum(pre)),
                (Symbol::new("post-image"), id_datum(post)),
            ],
        })
        .collect();
    let contributor = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-formatter-contributor-v1"),
        fields: vec![
            (Symbol::new("acceptance"), id_datum(specimen.identity())),
            (Symbol::new("binding"), id_datum(binding.identity())),
            (
                Symbol::new("measured-images"),
                id_datum(binding.measured_images()),
            ),
            (Symbol::new("source"), id_datum(binding.source())),
            (Symbol::new("preparation"), id_datum(binding.preparation())),
            (Symbol::new("outputs"), Datum::Vector(outputs)),
        ],
    };
    let canonical = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-operation-local-formatter-fact-v1"),
        fields: vec![
            (
                Symbol::new("fact"),
                Datum::Symbol(Symbol::qualified("operation-local-fact", FACT.as_str())),
            ),
            (Symbol::new("corpus"), id_datum(baseline.corpus)),
            (Symbol::new("definition"), id_datum(baseline.definition)),
            (
                Symbol::new("formatter-definition"),
                id_datum(definition.identity()),
            ),
            (Symbol::new("contributor"), contributor),
            (Symbol::new("native-authority"), Datum::Bool(false)),
            (Symbol::new("m5-qualified"), Datum::Bool(false)),
        ],
    };
    let members = Datum::Vector(vec![Datum::Node {
        tag: Symbol::qualified("local-check", "verified-operation-local-formatter-v1"),
        fields: vec![
            (Symbol::new("acceptance"), id_datum(specimen.identity())),
            (Symbol::new("binding"), id_datum(binding.identity())),
        ],
    }]);
    Ok((
        VerifiedOperationLocalFactWitness::from_canonical(FACT, canonical)?,
        members,
    ))
}
