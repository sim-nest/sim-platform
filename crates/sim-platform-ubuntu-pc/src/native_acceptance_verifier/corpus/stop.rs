// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Owner-derived stop facts from verified timeout and cancellation specimens.
//!
//! A verified stop acceptance already proves that its installed payload was
//! stopped for exactly one cause and that the original payload domain was then
//! observed empty. This join admits one specimen per stop cause against a
//! frozen definition, requires the same measured images and post-terminal
//! discipline as the completed baseline, and derives only the facts those
//! observations establish.

use super::{
    ContentId, Datum, NativeAcceptanceClass, OperationLocalCorpusError, OperationLocalSpecimenRole,
    OperationLocalVerifiedFact, Symbol, VerifiedNativeAcceptance,
    VerifiedOperationLocalFactWitness, id_datum,
};
use std::collections::BTreeMap;

const STOP_ROLE_COUNT: usize = 2;

/// Platform-owned semantic role of one native stop specimen.
///
/// The platform derives the role from the verified acceptance class; a caller
/// never labels stop evidence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OperationLocalStopRole {
    /// The wall-time deadline won and the payload domain was stopped.
    StoppedAfterTimeout,
    /// Cancellation won and the payload domain was stopped.
    StoppedAfterCancellation,
}

impl OperationLocalStopRole {
    /// Stable role name used in canonical definitions and witnesses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoppedAfterTimeout => "stopped-after-timeout",
            Self::StoppedAfterCancellation => "stopped-after-cancellation",
        }
    }

    const fn from_class(class: NativeAcceptanceClass) -> Option<Self> {
        match class {
            NativeAcceptanceClass::StoppedAfterTimeout => Some(Self::StoppedAfterTimeout),
            NativeAcceptanceClass::StoppedAfterCancellation => Some(Self::StoppedAfterCancellation),
            _ => None,
        }
    }

    const fn fact(self) -> OperationLocalVerifiedFact {
        match self {
            Self::StoppedAfterTimeout => OperationLocalVerifiedFact::TimeoutTerminatesGroup,
            Self::StoppedAfterCancellation => {
                OperationLocalVerifiedFact::CancellationTerminatesGroup
            }
        }
    }

    const fn ordered() -> [Self; STOP_ROLE_COUNT] {
        [Self::StoppedAfterTimeout, Self::StoppedAfterCancellation]
    }
}

/// Exact expected stop specimens, frozen from owner-verified acceptances.
///
/// This value is a definition, not evidence. It records one acceptance and
/// operation/local binding identity per stop role.
#[derive(Clone, Debug)]
pub struct OperationLocalStopDefinition {
    expected: BTreeMap<OperationLocalStopRole, (ContentId, ContentId)>,
    canonical: Datum,
    identity: ContentId,
}

impl OperationLocalStopDefinition {
    /// Freezes the complete stop definition from verified stop specimens.
    ///
    /// # Errors
    /// Refuses a non-stop specimen and a duplicate or missing stop role.
    pub fn from_verified<'a>(
        specimens: impl IntoIterator<Item = &'a VerifiedNativeAcceptance>,
    ) -> Result<Self, OperationLocalCorpusError> {
        let mut expected = BTreeMap::new();
        for specimen in specimens {
            let role = OperationLocalStopRole::from_class(specimen.class())
                .ok_or(OperationLocalCorpusError::UnsupportedRole)?;
            let identities = (
                specimen.identity().clone(),
                specimen.operation_local_binding().identity().clone(),
            );
            if expected.insert(role, identities).is_some() {
                return Err(OperationLocalCorpusError::DuplicateStopRole(role));
            }
        }
        for role in OperationLocalStopRole::ordered() {
            if !expected.contains_key(&role) {
                return Err(OperationLocalCorpusError::MissingStopRole(role));
            }
        }
        let requirements = expected
            .iter()
            .map(|(role, (acceptance, binding))| Datum::Node {
                tag: Symbol::qualified("local-check", "native-stop-requirement-v1"),
                fields: vec![
                    (
                        Symbol::new("role"),
                        Datum::Symbol(Symbol::qualified("operation-local-stop", role.as_str())),
                    ),
                    (Symbol::new("acceptance"), id_datum(acceptance)),
                    (Symbol::new("binding"), id_datum(binding)),
                ],
            })
            .collect();
        let canonical = Datum::Node {
            tag: Symbol::qualified("local-check", "operation-local-stop-definition-v1"),
            fields: vec![
                (Symbol::new("requirements"), Datum::Vector(requirements)),
                (Symbol::new("native-authority"), Datum::Bool(false)),
                (Symbol::new("m5-qualified"), Datum::Bool(false)),
            ],
        };
        let identity = canonical
            .content_id()
            .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
        Ok(Self {
            expected,
            canonical,
            identity,
        })
    }

    /// Identity of this exact stop definition.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Canonical definition data. It never carries evidence authority.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_acceptance_for_test(
        mut self,
        role: OperationLocalStopRole,
        acceptance: ContentId,
    ) -> Self {
        if let Some(expected) = self.expected.get_mut(&role) {
            expected.0 = acceptance;
        }
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_binding_for_test(
        mut self,
        role: OperationLocalStopRole,
        binding: ContentId,
    ) -> Self {
        if let Some(expected) = self.expected.get_mut(&role) {
            expected.1 = binding;
        }
        self
    }
}

/// Stop specimens admitted into a corpus, plus their derived witnesses.
pub(super) struct AdmittedStops {
    pub(super) definition: ContentId,
    pub(super) specimens: BTreeMap<OperationLocalStopRole, VerifiedNativeAcceptance>,
    pub(super) members: Datum,
    pub(super) witnesses: BTreeMap<OperationLocalVerifiedFact, VerifiedOperationLocalFactWitness>,
}

/// Baseline identities every stop witness is bound to.
pub(super) struct StopBaseline<'a> {
    pub(super) corpus: &'a ContentId,
    pub(super) definition: &'a ContentId,
    pub(super) measured_images: &'a ContentId,
    pub(super) descendants: Option<&'a VerifiedOperationLocalFactWitness>,
}

pub(super) fn admit(
    baseline: &StopBaseline<'_>,
    definition: &OperationLocalStopDefinition,
    specimens: impl IntoIterator<Item = VerifiedNativeAcceptance>,
) -> Result<AdmittedStops, OperationLocalCorpusError> {
    let descendants = baseline
        .descendants
        .ok_or(OperationLocalCorpusError::FactRefused(
            OperationLocalVerifiedFact::DescendantsZero,
        ))?;
    let mut accepted = BTreeMap::new();
    for specimen in specimens {
        let role = OperationLocalStopRole::from_class(specimen.class())
            .ok_or(OperationLocalCorpusError::UnsupportedRole)?;
        if accepted.contains_key(&role) {
            return Err(OperationLocalCorpusError::DuplicateStopRole(role));
        }
        let actual = (
            specimen.identity(),
            specimen.operation_local_binding().identity(),
        );
        if definition
            .expected
            .get(&role)
            .is_none_or(|(acceptance, binding)| acceptance != actual.0 || binding != actual.1)
        {
            return Err(OperationLocalCorpusError::StopBindingMismatch(role));
        }
        if specimen.operation_local_binding().installed_images() != baseline.measured_images {
            return Err(OperationLocalCorpusError::InstalledImagesDiffer(
                role.as_str(),
            ));
        }
        // A verified stop class always carries its post-terminal domain
        // observation and its validated stop record; the verifier refuses the
        // class otherwise, so neither is re-checked here.
        accepted.insert(role, specimen);
    }
    for role in OperationLocalStopRole::ordered() {
        if !accepted.contains_key(&role) {
            return Err(OperationLocalCorpusError::MissingStopRole(role));
        }
    }
    let members = Datum::Vector(
        accepted
            .iter()
            .map(|(role, specimen)| Datum::Node {
                tag: Symbol::qualified("local-check", "verified-operation-local-stop-v1"),
                fields: vec![
                    (
                        Symbol::new("role"),
                        Datum::Symbol(Symbol::qualified("operation-local-stop", role.as_str())),
                    ),
                    (Symbol::new("acceptance"), id_datum(specimen.identity())),
                    (
                        Symbol::new("binding"),
                        id_datum(specimen.operation_local_binding().identity()),
                    ),
                ],
            })
            .collect(),
    );
    let mut witnesses = accepted
        .iter()
        .map(|(role, specimen)| {
            witness(*role, specimen, baseline, definition, descendants)
                .map(|value| (role.fact(), value))
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    witnesses.insert(
        OperationLocalVerifiedFact::SignalEscalationBounded,
        bounded_stop_witness(&accepted, baseline, definition, descendants)?,
    );
    Ok(AdmittedStops {
        definition: definition.identity().clone(),
        specimens: accepted,
        members,
        witnesses,
    })
}

fn witness(
    role: OperationLocalStopRole,
    specimen: &VerifiedNativeAcceptance,
    baseline: &StopBaseline<'_>,
    definition: &OperationLocalStopDefinition,
    descendants: &VerifiedOperationLocalFactWitness,
) -> Result<VerifiedOperationLocalFactWitness, OperationLocalCorpusError> {
    let fact = role.fact();
    let binding = specimen.operation_local_binding();
    let terminal = specimen
        .post_terminal_domain()
        .ok_or(OperationLocalCorpusError::FactRefused(fact))?;
    let contributor = Datum::Node {
        tag: Symbol::qualified(
            "local-check",
            "verified-operation-local-stop-contributor-v1",
        ),
        fields: vec![
            (
                Symbol::new("role"),
                Datum::Symbol(Symbol::qualified("operation-local-stop", role.as_str())),
            ),
            (Symbol::new("acceptance"), id_datum(specimen.identity())),
            (Symbol::new("binding"), id_datum(binding.identity())),
            (
                Symbol::new("measured-images"),
                id_datum(binding.measured_images()),
            ),
            (Symbol::new("source"), id_datum(binding.source())),
            (Symbol::new("preparation"), id_datum(binding.preparation())),
            (
                Symbol::new("post-terminal-domain"),
                id_datum(terminal.identity()),
            ),
        ],
    };
    let canonical = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-operation-local-stop-fact-v1"),
        fields: vec![
            (
                Symbol::new("fact"),
                Datum::Symbol(Symbol::qualified("operation-local-fact", fact.as_str())),
            ),
            (Symbol::new("corpus"), id_datum(baseline.corpus)),
            (Symbol::new("definition"), id_datum(baseline.definition)),
            (
                Symbol::new("stop-definition"),
                id_datum(definition.identity()),
            ),
            (
                Symbol::new("baseline-role"),
                Datum::Symbol(Symbol::qualified(
                    "operation-local-role",
                    OperationLocalSpecimenRole::CompletedSuccess.as_str(),
                )),
            ),
            (
                Symbol::new("descendants-zero"),
                id_datum(descendants.identity()),
            ),
            (Symbol::new("contributor"), contributor),
            (Symbol::new("native-authority"), Datum::Bool(false)),
            (Symbol::new("m5-qualified"), Datum::Bool(false)),
        ],
    };
    VerifiedOperationLocalFactWitness::from_canonical(fact, canonical)
}

fn bounded_stop_witness(
    accepted: &BTreeMap<OperationLocalStopRole, VerifiedNativeAcceptance>,
    baseline: &StopBaseline<'_>,
    definition: &OperationLocalStopDefinition,
    descendants: &VerifiedOperationLocalFactWitness,
) -> Result<VerifiedOperationLocalFactWitness, OperationLocalCorpusError> {
    let fact = OperationLocalVerifiedFact::SignalEscalationBounded;
    let contributors = accepted
        .iter()
        .map(|(role, specimen)| {
            let stop = specimen
                .stop_record()
                .ok_or(OperationLocalCorpusError::FactRefused(fact))?;
            Ok(Datum::Node {
                tag: Symbol::qualified("local-check", "verified-operation-local-stop-bound-v1"),
                fields: vec![
                    (
                        Symbol::new("role"),
                        Datum::Symbol(Symbol::qualified("operation-local-stop", role.as_str())),
                    ),
                    (Symbol::new("acceptance"), id_datum(specimen.identity())),
                    (
                        Symbol::new("binding"),
                        id_datum(specimen.operation_local_binding().identity()),
                    ),
                    (
                        Symbol::new("mechanism"),
                        Datum::String("cgroup-kill".into()),
                    ),
                    (Symbol::new("request-attempts"), Datum::String("1".into())),
                    (
                        Symbol::new("bound-nanoseconds"),
                        Datum::String(stop.bound_nanoseconds.to_string()),
                    ),
                    (
                        Symbol::new("elapsed-nanoseconds"),
                        Datum::String(stop.elapsed_nanoseconds.to_string()),
                    ),
                    (
                        Symbol::new("target-domain"),
                        Datum::String(stop.target_domain.clone()),
                    ),
                    (Symbol::new("target-group"), stop.target_group.clone()),
                    (
                        Symbol::new("owner-domain"),
                        Datum::String(stop.owner_domain.clone()),
                    ),
                ],
            })
        })
        .collect::<Result<Vec<_>, OperationLocalCorpusError>>()?;
    let canonical = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-operation-local-stop-bound-fact-v1"),
        fields: vec![
            (
                Symbol::new("fact"),
                Datum::Symbol(Symbol::qualified("operation-local-fact", fact.as_str())),
            ),
            (Symbol::new("corpus"), id_datum(baseline.corpus)),
            (Symbol::new("definition"), id_datum(baseline.definition)),
            (
                Symbol::new("stop-definition"),
                id_datum(definition.identity()),
            ),
            (
                Symbol::new("descendants-zero"),
                id_datum(descendants.identity()),
            ),
            (
                Symbol::new("max-bound-nanoseconds"),
                Datum::String(
                    crate::native_acceptance_diagnostic::MAX_STOP_BOUND_NANOSECONDS.to_string(),
                ),
            ),
            (Symbol::new("contributors"), Datum::Vector(contributors)),
            (Symbol::new("native-authority"), Datum::Bool(false)),
            (Symbol::new("m5-qualified"), Datum::Bool(false)),
        ],
    };
    VerifiedOperationLocalFactWitness::from_canonical(fact, canonical)
}
