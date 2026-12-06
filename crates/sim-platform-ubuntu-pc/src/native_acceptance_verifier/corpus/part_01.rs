// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

const ROLE_COUNT: usize = 4;

/// Platform-owned semantic role of one native acceptance specimen.
///
/// A caller never assigns this role to evidence. The platform derives it from
/// the opaque acceptance class established by the complete owner join.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum OperationLocalSpecimenRole {
    /// A real local check completed and its exact postcondition was satisfied.
    CompletedSuccess,
    /// A real local check completed with the independently observed divergence.
    CompletedDiverged,
    /// A before-final/before-CAS failure remained durably incomplete after cleanup.
    IncompleteBeforeFinalBeforeCas,
    /// Preparation committed but its acknowledgement was lost before any release.
    IncompleteBeforeFinalBeforeAcknowledgement,
}

impl OperationLocalSpecimenRole {
    /// Stable role name used in canonical definitions and corpus values.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CompletedSuccess => "completed-success",
            Self::CompletedDiverged => "completed-diverged",
            Self::IncompleteBeforeFinalBeforeCas => "incomplete-before-final-before-cas",
            Self::IncompleteBeforeFinalBeforeAcknowledgement => {
                "incomplete-before-final-before-acknowledgement"
            }
        }
    }

    const fn from_class(class: NativeAcceptanceClass) -> Option<Self> {
        match class {
            NativeAcceptanceClass::CompletedSuccess => Some(Self::CompletedSuccess),
            NativeAcceptanceClass::CompletedDiverged => Some(Self::CompletedDiverged),
            NativeAcceptanceClass::IncompleteBeforeFinalBeforeCas => {
                Some(Self::IncompleteBeforeFinalBeforeCas)
            }
            NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement => {
                Some(Self::IncompleteBeforeFinalBeforeAcknowledgement)
            }
            NativeAcceptanceClass::StoppedAfterTimeout
            | NativeAcceptanceClass::StoppedAfterCancellation
            | NativeAcceptanceClass::RefusedBeforeRelease
            | NativeAcceptanceClass::ReleasedErrorDisposed => None,
        }
    }

    const fn ordered() -> [Self; ROLE_COUNT] {
        [
            Self::CompletedSuccess,
            Self::CompletedDiverged,
            Self::IncompleteBeforeFinalBeforeCas,
            Self::IncompleteBeforeFinalBeforeAcknowledgement,
        ]
    }
}

/// Opaque projection of the exact owner inputs consumed by one native specimen.
///
/// This is evidence data only. It contains no launcher, native authority, M5
/// qualification, currentness claim, or revocation decision.
#[derive(Clone, Debug)]
pub struct VerifiedOperationLocalSpecimenBinding {
    canonical: Datum,
    identity: ContentId,
    measured_images: ContentId,
    installed_images: ContentId,
    source: ContentId,
    preparation: ContentId,
}

impl VerifiedOperationLocalSpecimenBinding {
    /// Identity of the complete exact specimen input closure.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Identity of the measured administrative, query, and payload-entry images.
    #[must_use]
    pub const fn measured_images(&self) -> &ContentId {
        &self.measured_images
    }

    /// Identity of the installed image CONTENT of the specimen: the administrative
    /// and query image digests, the payload-entry `sim` and its `bwrap`, and the
    /// pinned runtime's content and mount shape. It leaves out what is particular
    /// to one run or role: the kernel object identities of the installed copies
    /// (device, inode, mount and namespace ids, the source objects of the runtime)
    /// and the payload the role runs (its program and dependency trees). Roles of
    /// one batch are separate runs with separate installations, so their
    /// `measured_images` can never be equal; this is the identity that must be.
    #[must_use]
    pub const fn installed_images(&self) -> &ContentId {
        &self.installed_images
    }

    /// Identity of the request and installed source mapping consumed by the job.
    #[must_use]
    pub const fn source(&self) -> &ContentId {
        &self.source
    }

    /// Identity of the durable lifecycle preparation consumed by the performer.
    #[must_use]
    pub const fn preparation(&self) -> &ContentId {
        &self.preparation
    }

    /// Canonical owner-derived binding. It is not qualification or authority.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }
}

/// Exact expected platform binding for one semantic corpus role.
///
/// This value is a definition, not evidence. It can be frozen only from an
/// opaque verified specimen and cannot affect the role derived by the platform.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationLocalSpecimenExpectation {
    role: OperationLocalSpecimenRole,
    acceptance: ContentId,
    binding: ContentId,
    owner_evidence: Option<ContentId>,
}

impl OperationLocalSpecimenExpectation {
    /// Freezes an expectation from one already owner-verified specimen.
    ///
    /// The semantic role is derived from the specimen; the caller supplies
    /// neither a label nor an identity.
    ///
    /// # Errors
    ///
    /// Returns [`OperationLocalCorpusError::UnsupportedRole`] if the specimen has no operation-local corpus role.
    pub fn from_verified(
        specimen: &VerifiedNativeAcceptance,
    ) -> std::result::Result<Self, OperationLocalCorpusError> {
        let role = OperationLocalSpecimenRole::from_class(specimen.class())
            .ok_or(OperationLocalCorpusError::UnsupportedRole)?;
        Ok(Self {
            role,
            acceptance: specimen.identity().clone(),
            binding: specimen.operation_local_binding().identity().clone(),
            owner_evidence: None,
        })
    }

    /// Freezes the before-acknowledgement requirement from its complete provider join.
    ///
    /// The provider-bound identity is retained in addition to the target's
    /// acceptance and operation/local binding. A target-only reconstruction
    /// therefore cannot satisfy the resulting corpus definition.
    ///
    /// # Errors
    ///
    /// Returns [`OperationLocalCorpusError::UnsupportedRole`] if the target lacks the incomplete-before-acknowledgement role.
    pub fn from_provider_bound(
        specimen: &VerifiedProviderBoundNativeAcceptance,
    ) -> std::result::Result<Self, OperationLocalCorpusError> {
        Self::before_acknowledgement(specimen.target(), specimen.identity())
    }

    /// Freezes the before-acknowledgement requirement from its recorded
    /// attestation.
    ///
    /// The retained owner evidence is the recorded attestation's identity,
    /// which differs from every live provider-bound identity: a definition
    /// frozen here is satisfied only by recorded evidence, and one frozen by
    /// [`Self::from_provider_bound`] only by the live join.
    ///
    /// # Errors
    ///
    /// Returns [`OperationLocalCorpusError::UnsupportedRole`] if the target lacks the incomplete-before-acknowledgement role.
    pub fn from_recorded_provider_bound(
        specimen: &RecordedProviderBoundAttestation,
    ) -> std::result::Result<Self, OperationLocalCorpusError> {
        Self::before_acknowledgement(specimen.target(), specimen.identity())
    }

    fn before_acknowledgement(
        target: &VerifiedNativeAcceptance,
        owner_evidence: &ContentId,
    ) -> std::result::Result<Self, OperationLocalCorpusError> {
        let role = OperationLocalSpecimenRole::from_class(target.class())
            .ok_or(OperationLocalCorpusError::UnsupportedRole)?;
        if role != OperationLocalSpecimenRole::IncompleteBeforeFinalBeforeAcknowledgement {
            return Err(OperationLocalCorpusError::UnsupportedRole);
        }
        Ok(Self {
            role,
            acceptance: target.identity().clone(),
            binding: target.operation_local_binding().identity().clone(),
            owner_evidence: Some(owner_evidence.clone()),
        })
    }

    /// Required semantic role.
    #[must_use]
    pub const fn role(&self) -> OperationLocalSpecimenRole {
        self.role
    }

    /// Required exact platform binding identity.
    #[must_use]
    pub const fn binding(&self) -> &ContentId {
        &self.binding
    }

    /// Required exact owner-verified acceptance identity.
    #[must_use]
    pub const fn acceptance(&self) -> &ContentId {
        &self.acceptance
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_owner_evidence_for_test(mut self, identity: ContentId) -> Self {
        self.owner_evidence = Some(identity);
        self
    }
}

/// Complete bounded definition against which a native corpus is verified.
#[derive(Clone, Debug)]
pub struct OperationLocalCorpusDefinition {
    expected: BTreeMap<OperationLocalSpecimenRole, (ContentId, ContentId, Option<ContentId>)>,
    canonical: Datum,
    identity: ContentId,
}

impl OperationLocalCorpusDefinition {
    /// Builds one complete, bounded and unambiguous definition.
    ///
    /// # Errors
    /// Refuses a missing or duplicate semantic role and any extra member.
    pub fn new(
        expectations: impl IntoIterator<Item = OperationLocalSpecimenExpectation>,
    ) -> std::result::Result<Self, OperationLocalCorpusError> {
        let mut expected = BTreeMap::new();
        for expectation in expectations {
            if expected.len() == ROLE_COUNT {
                return Err(OperationLocalCorpusError::MemberBound);
            }
            if expected
                .insert(
                    expectation.role,
                    (
                        expectation.acceptance,
                        expectation.binding,
                        expectation.owner_evidence,
                    ),
                )
                .is_some()
            {
                return Err(OperationLocalCorpusError::DuplicateRole(expectation.role));
            }
        }
        for role in OperationLocalSpecimenRole::ordered() {
            if !expected.contains_key(&role) {
                return Err(OperationLocalCorpusError::MissingRole(role));
            }
        }
        let requirements = expected
            .iter()
            .map(|(role, (acceptance, binding, owner_evidence))| {
                let mut fields = vec![
                    (
                        Symbol::new("role"),
                        Datum::Symbol(Symbol::qualified("operation-local-role", role.as_str())),
                    ),
                    (Symbol::new("acceptance"), id_datum(acceptance)),
                    (Symbol::new("binding"), id_datum(binding)),
                ];
                if let Some(owner_evidence) = owner_evidence {
                    fields.push((Symbol::new("owner-evidence"), id_datum(owner_evidence)));
                }
                Datum::Node {
                    tag: Symbol::qualified("local-check", "native-corpus-requirement-v1"),
                    fields,
                }
            })
            .collect();
        let canonical = Datum::Node {
            tag: Symbol::qualified("local-check", "operation-local-corpus-definition-v1"),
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

    /// Identity of this exact ordered definition.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Canonical definition data. It never carries evidence authority.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }
}

/// Refusal while defining or verifying the bounded platform corpus.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OperationLocalCorpusError {
    /// More than the closed role count was supplied.
    MemberBound,
    /// One platform semantic role was not supplied.
    MissingRole(OperationLocalSpecimenRole),
    /// One platform semantic role occurred more than once.
    DuplicateRole(OperationLocalSpecimenRole),
    /// A specimen's exact measured/source/preparation binding was substituted.
    BindingMismatch(OperationLocalSpecimenRole),
    /// The specimen omitted or substituted its required upstream owner join.
    OwnerEvidenceMismatch(OperationLocalSpecimenRole),
    /// A completed specimen does not establish one required baseline fact.
    FactRefused(OperationLocalVerifiedFact),
    /// Canonical identity construction failed.
    Canonical(String),
    /// A projection-only stop specimen was supplied to the operation/local baseline.
    UnsupportedRole,
    /// One stop role was not supplied.
    MissingStopRole(OperationLocalStopRole),
    /// One stop role occurred more than once.
    DuplicateStopRole(OperationLocalStopRole),
    /// A stop specimen's acceptance or binding differs from its definition.
    StopBindingMismatch(OperationLocalStopRole),
    /// Stop specimens were already admitted into this corpus.
    StopsAlreadyAdmitted,
    /// The formatter specimen's acceptance or binding differs from its definition.
    FormatterBindingMismatch,
    /// A formatter specimen was already admitted into this corpus.
    FormatterAlreadyAdmitted,
    /// An owner-command specimen's acceptance or binding differs from its definition.
    OwnerCommandBindingMismatch,
    /// Owner-command specimens were already admitted into this corpus.
    OwnerCommandsAlreadyAdmitted,
    /// The refusal specimen's acceptance or binding differs from its definition.
    RefusalBindingMismatch,
    /// A refusal specimen was already admitted into this corpus.
    RefusalAlreadyAdmitted,
    /// A post-gate site occurred more than once.
    DuplicatePostGateSite(&'static str),
    /// A post-gate site is missing.
    MissingPostGateSite(&'static str),
    /// A specimen was offered for a site this witness names as pending; its
    /// owner (the projection-boundary packet) completes it, never NV12.05.
    PendingPostGateSite(&'static str),
    /// A specimen names a post-gate site that is neither native nor pending.
    UnknownPostGateSite(&'static str),
    /// A post-gate specimen's acceptance or binding differs from its definition.
    PostGateBindingMismatch(&'static str),
    /// A post-gate specimen's measured images differ from the baseline's.
    PostGateImagesDiffer(&'static str),
    /// A specimen's installed image content (the administrative, query, `sim`,
    /// `bwrap` and pinned-runtime digests and mount shape, not the per-run object
    /// identities or the payload) differs from the baseline's. Names the check.
    InstalledImagesDiffer(&'static str),
    /// Post-gate specimens were already admitted into this corpus.
    PostGateAlreadyAdmitted,
}

impl fmt::Display for OperationLocalCorpusError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberBound => formatter.write_str("native corpus exceeds its closed-role bound"),
            Self::MissingRole(role) => {
                write!(formatter, "native corpus role {} is missing", role.as_str())
            }
            Self::DuplicateRole(role) => {
                write!(
                    formatter,
                    "native corpus role {} is duplicate or ambiguous",
                    role.as_str()
                )
            }
            Self::BindingMismatch(role) => {
                write!(
                    formatter,
                    "native corpus role {} has a substituted binding",
                    role.as_str()
                )
            }
            Self::OwnerEvidenceMismatch(role) => {
                write!(
                    formatter,
                    "native corpus role {} has substituted owner evidence",
                    role.as_str()
                )
            }
            Self::FactRefused(fact) => {
                write!(
                    formatter,
                    "native corpus does not establish {}",
                    fact.as_str()
                )
            }
            Self::Canonical(detail) => {
                write!(formatter, "native corpus is not canonical: {detail}")
            }
            Self::UnsupportedRole => formatter
                .write_str("projection stop specimen is not an operation/local baseline role"),
            Self::MissingStopRole(role) => {
                write!(formatter, "native stop role {} is missing", role.as_str())
            }
            Self::DuplicateStopRole(role) => {
                write!(formatter, "native stop role {} is duplicate", role.as_str())
            }
            Self::StopBindingMismatch(role) => {
                write!(
                    formatter,
                    "native stop role {} has a substituted acceptance or binding",
                    role.as_str()
                )
            }
            Self::StopsAlreadyAdmitted => {
                formatter.write_str("native stop specimens were already admitted")
            }
            Self::FormatterBindingMismatch => formatter
                .write_str("native formatter specimen has a substituted acceptance or binding"),
            Self::FormatterAlreadyAdmitted => {
                formatter.write_str("native formatter specimen was already admitted")
            }
            Self::OwnerCommandBindingMismatch => formatter
                .write_str("native owner-command specimen has a substituted acceptance or binding"),
            Self::OwnerCommandsAlreadyAdmitted => {
                formatter.write_str("native owner-command specimens were already admitted")
            }
            Self::RefusalBindingMismatch => formatter
                .write_str("native refusal specimen has a substituted acceptance or binding"),
            Self::RefusalAlreadyAdmitted => {
                formatter.write_str("native refusal specimen was already admitted")
            }
            Self::DuplicatePostGateSite(site) => {
                write!(formatter, "native post-gate site {site} is duplicate")
            }
            Self::MissingPostGateSite(site) => {
                write!(formatter, "native post-gate site {site} is missing")
            }
            Self::PendingPostGateSite(site) => write!(
                formatter,
                "native post-gate site {site} is pending its owner and is not admitted here"
            ),
            Self::UnknownPostGateSite(site) => {
                write!(formatter, "native post-gate site {site} is unknown")
            }
            Self::PostGateBindingMismatch(site) => write!(
                formatter,
                "native post-gate site {site} has a substituted acceptance or binding"
            ),
            Self::PostGateImagesDiffer(site) => write!(
                formatter,
                "native post-gate site {site} was measured against other images"
            ),
            Self::InstalledImagesDiffer(check) => write!(
                formatter,
                "{check}: the specimen's installed image content differs from the completed-success baseline's"
            ),
            Self::PostGateAlreadyAdmitted => {
                formatter.write_str("native post-gate specimens were already admitted")
            }
        }
    }
}

impl Error for OperationLocalCorpusError {}

/// Opaque, complete and content-addressed platform corpus.
///
/// This owner retains all non-cloneable acceptances and exposes only
/// borrows. Dropping the corpus drops its evidence custody; no detached raw
/// boolean or caller-authored support identity is produced.
pub struct VerifiedOperationLocalCorpus {
    specimens: BTreeMap<OperationLocalSpecimenRole, VerifiedNativeAcceptance>,
    baseline_definition: ContentId,
    baseline_identity: ContentId,
    definition: ContentId,
    canonical: Datum,
    identity: ContentId,
    witnesses: BTreeMap<OperationLocalVerifiedFact, VerifiedOperationLocalFactWitness>,
    stops: BTreeMap<OperationLocalStopRole, VerifiedNativeAcceptance>,
    formatter: Option<VerifiedNativeAcceptance>,
    owner_commands: Option<[VerifiedNativeAcceptance; 2]>,
    refusal: Option<VerifiedNativeAcceptance>,
    post_gate: Option<(Vec<VerifiedNativeAcceptance>, VerifiedPostGateWitness)>,
    /// Admitted evidence joins: kind -> (definition identity, members).
    joins: BTreeMap<&'static str, (ContentId, Datum)>,
    #[cfg(any(test, feature = "test-support"))]
    baseline_images_override: Option<ContentId>,
}
