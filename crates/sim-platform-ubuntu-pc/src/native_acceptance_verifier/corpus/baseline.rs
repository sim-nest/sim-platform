// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Closed, owner-derived baseline facts shared by completed positive and negative runs.

use super::{
    ContentId, Datum, OperationLocalCorpusError, OperationLocalSpecimenRole, Symbol,
    VerifiedNativeAcceptance, id_datum,
};
use evidence_exec::{BindingValue, CommandRoute, NetworkAccess, ResourceAccess};
use std::collections::{BTreeMap, BTreeSet};

const AVAILABLE: [OperationLocalVerifiedFact; 11] = [
    OperationLocalVerifiedFact::PortIsPortable,
    OperationLocalVerifiedFact::CommandIsInstalledAndAllowlisted,
    OperationLocalVerifiedFact::CommandIdBindsCompleteSpec,
    OperationLocalVerifiedFact::EnvironmentSealed,
    OperationLocalVerifiedFact::WritableRootsConfined,
    OperationLocalVerifiedFact::NetworkAbsent,
    OperationLocalVerifiedFact::NetworkGrantSeparate,
    OperationLocalVerifiedFact::ReleaseCredentialsAbsent,
    OperationLocalVerifiedFact::DescendantsZero,
    OperationLocalVerifiedFact::ScratchZero,
    OperationLocalVerifiedFact::IndependentPostcondition,
];

/// Closed semantic facts the platform can derive from verified native acceptances.
///
/// Callers may select a fact for lookup, but cannot construct its witness. The
/// `DescendantsZero` is emitted only when both completed j/k acceptances carry
/// typed post-terminal observations of their original payload domains. The
/// stop facts are emitted only after
/// [`VerifiedOperationLocalCorpus::admit_stop_specimens`](super::VerifiedOperationLocalCorpus::admit_stop_specimens)
/// admits one verified specimen per stop cause.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OperationLocalVerifiedFact {
    /// The operation is expressed through the portable local-check contract.
    PortIsPortable,
    /// The request names the protected installed allowlist entry.
    CommandIsInstalledAndAllowlisted,
    /// The command identity binds its complete canonical specification.
    CommandIdBindsCompleteSpec,
    /// The child environment is the exact sealed environment.
    EnvironmentSealed,
    /// Every writable root is explicit in the sandbox policy.
    WritableRootsConfined,
    /// The sandbox has no network authority.
    NetworkAbsent,
    /// Any network grant is represented separately from the local-check grant.
    NetworkGrantSeparate,
    /// The completed checks consume no private-artifact binding.
    ReleaseCredentialsAbsent,
    /// The post-terminal domain contains no live or dying descendants.
    DescendantsZero,
    /// Every selected scratch root was independently observed empty.
    ScratchZero,
    /// The exact completed postcondition was independently observed.
    IndependentPostcondition,
    /// A wall-time stop ended the payload with no exit status and left its
    /// original domain observed empty.
    TimeoutTerminatesGroup,
    /// A cancellation stop ended the payload with no exit status and left its
    /// original domain observed empty.
    CancellationTerminatesGroup,
    /// Each stop was recorded as one `cgroup.kill` request against the domain
    /// later observed empty (bound by kernel object identity), excluding the
    /// stopping owner and its ancestors, completed within a finite bound. The
    /// request count and mechanism are the owner's own record of its single
    /// write; there is no TERM phase to escalate from.
    SignalEscalationBounded,
    /// A completed checkout command changed every declared `FileContent`
    /// output from the copied input to the contract's expected content.
    FormatterMutationObserved,
    /// Completed owner commands ran byte-exact owner-manifest scripts.
    ManifestScriptBytesExact,
    /// The owner's validation command ran exactly as its manifest declares.
    ValidationCommandExact,
    /// The owner's docs command ran exactly as its manifest declares.
    DocsCommandExact,
    /// The owner's validation command, which runs its later gates, completed
    /// through the installed adapter with no hidden process port.
    LaterOwnerGatesReachable,
    /// The owner refused, before release, an installed command whose script
    /// is not the owner's proven manifest field. Requests carry only a
    /// command identity and installation admits no interpreter command
    /// without an owner manifest, so this closes the interpolation paths of
    /// installed commands, over observer-reconstructed journals.
    ModelInterpolationRefused,
}

impl OperationLocalVerifiedFact {
    /// Stable suffix of the corresponding `operation.local-*` checker fact.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PortIsPortable => "port-is-portable",
            Self::CommandIsInstalledAndAllowlisted => "command-is-installed-and-allowlisted",
            Self::CommandIdBindsCompleteSpec => "command-id-binds-complete-spec",
            Self::EnvironmentSealed => "environment-sealed",
            Self::WritableRootsConfined => "writable-roots-confined",
            Self::NetworkAbsent => "network-absent",
            Self::NetworkGrantSeparate => "network-grant-separate",
            Self::ReleaseCredentialsAbsent => "release-credentials-absent",
            Self::DescendantsZero => "descendants-zero",
            Self::ScratchZero => "scratch-zero",
            Self::IndependentPostcondition => "independent-postcondition",
            Self::TimeoutTerminatesGroup => "timeout-terminates-group",
            Self::CancellationTerminatesGroup => "cancellation-terminates-group",
            Self::SignalEscalationBounded => "signal-escalation-bounded",
            Self::FormatterMutationObserved => "formatter-mutation-observed",
            Self::ManifestScriptBytesExact => "manifest-script-bytes-exact",
            Self::ValidationCommandExact => "validation-command-exact",
            Self::DocsCommandExact => "docs-command-exact",
            Self::LaterOwnerGatesReachable => "later-owner-gates-reachable",
            Self::ModelInterpolationRefused => "model-interpolation-refused",
        }
    }
}

/// Opaque platform witness for one exact baseline fact.
///
/// Construction is private to corpus verification. Its canonical value binds
/// the corpus, definition, both completed acceptances, and every measured
/// image/source/preparation identity. It is evidence only, never authority or
/// M5 qualification.
#[derive(Debug)]
pub struct VerifiedOperationLocalFactWitness {
    fact: OperationLocalVerifiedFact,
    canonical: Datum,
    identity: ContentId,
}

impl VerifiedOperationLocalFactWitness {
    pub(super) fn from_canonical(
        fact: OperationLocalVerifiedFact,
        canonical: Datum,
    ) -> Result<Self, OperationLocalCorpusError> {
        let identity = canonical
            .content_id()
            .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
        Ok(Self {
            fact,
            canonical,
            identity,
        })
    }

    /// Platform-derived semantic fact.
    #[must_use]
    pub const fn fact(&self) -> OperationLocalVerifiedFact {
        self.fact
    }

    /// Identity of the complete canonical witness.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Complete owner-derived witness data.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }
}

pub(super) fn derive(
    definition: &ContentId,
    corpus: &ContentId,
    specimens: &BTreeMap<OperationLocalSpecimenRole, VerifiedNativeAcceptance>,
) -> Result<
    BTreeMap<OperationLocalVerifiedFact, VerifiedOperationLocalFactWitness>,
    OperationLocalCorpusError,
> {
    let completed = [
        specimen(specimens, OperationLocalSpecimenRole::CompletedSuccess)?,
        specimen(specimens, OperationLocalSpecimenRole::CompletedDiverged)?,
    ];
    validate_completed_inputs(&completed)?;
    AVAILABLE
        .into_iter()
        .filter(|fact| {
            *fact != OperationLocalVerifiedFact::DescendantsZero
                || completed
                    .iter()
                    .all(|specimen| specimen.post_terminal_domain().is_some())
        })
        .map(|fact| witness(fact, definition, corpus, &completed).map(|value| (fact, value)))
        .collect()
}

fn specimen(
    specimens: &BTreeMap<OperationLocalSpecimenRole, VerifiedNativeAcceptance>,
    role: OperationLocalSpecimenRole,
) -> Result<&VerifiedNativeAcceptance, OperationLocalCorpusError> {
    specimens
        .get(&role)
        .ok_or(OperationLocalCorpusError::MissingRole(role))
}

fn validate_completed_inputs(
    completed: &[&VerifiedNativeAcceptance; 2],
) -> Result<(), OperationLocalCorpusError> {
    for specimen in completed {
        let job = specimen.installed_job();
        let command = job.command();
        let request = job.request();
        if request.command() != command.id() {
            return refused(OperationLocalVerifiedFact::CommandIsInstalledAndAllowlisted);
        }
        let reconstructed = evidence_exec::CommandSpec::from_datum(&command.canonical_datum())
            .map_err(|_| {
                OperationLocalCorpusError::FactRefused(
                    OperationLocalVerifiedFact::CommandIdBindsCompleteSpec,
                )
            })?;
        if reconstructed.id() != command.id() {
            return refused(OperationLocalVerifiedFact::CommandIdBindsCompleteSpec);
        }
        if !matches!(command.route(), CommandRoute::Sandbox { .. }) {
            return refused(OperationLocalVerifiedFact::WritableRootsConfined);
        }
        let CommandRoute::Sandbox { policy, .. } = command.route() else {
            unreachable!("sandbox checked above")
        };
        let resources = command
            .resources()
            .iter()
            .map(|resource| {
                (
                    resource.source.as_str(),
                    resource.guest_path.as_str(),
                    resource.access,
                )
            })
            .collect::<BTreeSet<_>>();
        let mounts = policy
            .mounts()
            .iter()
            .map(|mount| {
                (
                    mount.source.as_str(),
                    mount.guest_path.as_str(),
                    match mount.access {
                        evidence_exec::MountAccess::ReadOnly => ResourceAccess::ReadOnly,
                        evidence_exec::MountAccess::Writable => ResourceAccess::Writable,
                    },
                )
            })
            .collect::<BTreeSet<_>>();
        if resources != mounts
            || !command.resources().iter().any(|resource| {
                resource.source == command.root().as_str()
                    && resource.guest_path == "/work"
                    && resource.access == ResourceAccess::Writable
            })
        {
            return refused(OperationLocalVerifiedFact::WritableRootsConfined);
        }
        if !matches!(command.network(), NetworkAccess::Absent) {
            return refused(OperationLocalVerifiedFact::NetworkAbsent);
        }
        if request.network_grant().is_some() {
            return refused(OperationLocalVerifiedFact::NetworkGrantSeparate);
        }
        if command
            .environment()
            .iter()
            .any(|(_, value)| matches!(value, BindingValue::PrivateArtifact(_)))
        {
            return refused(OperationLocalVerifiedFact::ReleaseCredentialsAbsent);
        }
        let acceptance = specimen.canonical_datum();
        for name in [
            "observation-class",
            "observed",
            "observation-evidence",
            "outcome",
        ] {
            if super::super::field(acceptance, name).is_err()
                || super::super::field(acceptance, name).is_ok_and(|value| value == &Datum::Nil)
            {
                return refused(OperationLocalVerifiedFact::IndependentPostcondition);
            }
        }
    }
    Ok(())
}

fn refused<T>(fact: OperationLocalVerifiedFact) -> Result<T, OperationLocalCorpusError> {
    Err(OperationLocalCorpusError::FactRefused(fact))
}

fn witness(
    fact: OperationLocalVerifiedFact,
    definition: &ContentId,
    corpus: &ContentId,
    completed: &[&VerifiedNativeAcceptance; 2],
) -> Result<VerifiedOperationLocalFactWitness, OperationLocalCorpusError> {
    let contributors = completed
        .iter()
        .map(|specimen| {
            let binding = specimen.operation_local_binding();
            let role = OperationLocalSpecimenRole::from_class(specimen.class())
                .ok_or(OperationLocalCorpusError::UnsupportedRole)?;
            let mut fields = vec![
                (
                    Symbol::new("role"),
                    Datum::Symbol(Symbol::qualified("operation-local-role", role.as_str())),
                ),
                (Symbol::new("acceptance"), id_datum(specimen.identity())),
                (Symbol::new("binding"), id_datum(binding.identity())),
                (
                    Symbol::new("measured-images"),
                    id_datum(binding.measured_images()),
                ),
                (Symbol::new("source"), id_datum(binding.source())),
                (Symbol::new("preparation"), id_datum(binding.preparation())),
            ];
            let tag = if fact == OperationLocalVerifiedFact::DescendantsZero {
                let terminal = specimen
                    .post_terminal_domain()
                    .ok_or(OperationLocalCorpusError::FactRefused(fact))?;
                if terminal
                    .canonical_datum()
                    .content_id()
                    .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?
                    != *terminal.identity()
                {
                    return Err(OperationLocalCorpusError::FactRefused(fact));
                }
                fields.push((
                    Symbol::new("post-terminal-domain"),
                    id_datum(terminal.identity()),
                ));
                "verified-operation-local-fact-contributor-v2"
            } else {
                "verified-operation-local-fact-contributor-v1"
            };
            Ok(Datum::Node {
                tag: Symbol::qualified("local-check", tag),
                fields,
            })
        })
        .collect::<Result<Vec<_>, OperationLocalCorpusError>>()?;
    let canonical = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-operation-local-fact-v1"),
        fields: vec![
            (
                Symbol::new("fact"),
                Datum::Symbol(Symbol::qualified("operation-local-fact", fact.as_str())),
            ),
            (Symbol::new("corpus"), id_datum(corpus)),
            (Symbol::new("definition"), id_datum(definition)),
            (Symbol::new("contributors"), Datum::Vector(contributors)),
            (Symbol::new("native-authority"), Datum::Bool(false)),
            (Symbol::new("m5-qualified"), Datum::Bool(false)),
        ],
    };
    VerifiedOperationLocalFactWitness::from_canonical(fact, canonical)
}
