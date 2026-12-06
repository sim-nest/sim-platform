// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

impl VerifiedOperationLocalCorpus {
    /// Identity of the complete definition used for admission.
    ///
    /// Before stop admission this is the four-role baseline definition. After
    /// it, the identity also binds the stop definition.
    #[must_use]
    pub const fn definition_identity(&self) -> &ContentId {
        &self.definition
    }

    /// Identity of the complete corpus and every retained specimen.
    #[must_use]
    pub const fn identity(&self) -> &ContentId {
        &self.identity
    }

    /// Identity of the four-role baseline corpus bound by baseline witnesses.
    #[must_use]
    pub const fn baseline_identity(&self) -> &ContentId {
        &self.baseline_identity
    }

    /// Identity of the four-role baseline definition.
    #[must_use]
    pub const fn baseline_definition_identity(&self) -> &ContentId {
        &self.baseline_definition
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_baseline_images_for_test(mut self, images: ContentId) -> Self {
        self.baseline_images_override = Some(images);
        self
    }

    /// Borrows the admitted stop specimen for one stop role, if admitted.
    #[must_use]
    pub fn stop_specimen(&self, role: OperationLocalStopRole) -> Option<&VerifiedNativeAcceptance> {
        self.stops.get(&role)
    }

    /// Verifies and takes custody of one specimen for every stop cause.
    ///
    /// Each specimen's role is derived from its verified class, whose
    /// verification already requires the post-terminal empty-domain
    /// observation and a validated native stop record. Admission requires the
    /// frozen stop definition, the baseline's measured images, and the
    /// baseline `DescendantsZero` witness. Measured images are the only link
    /// to the baseline: a stop specimen may run a different payload under the
    /// same installed images. It then derives `TimeoutTerminatesGroup`,
    /// `CancellationTerminatesGroup` and `SignalEscalationBounded` and rebinds
    /// the corpus and definition identities to cover the admitted stops. On
    /// refusal the corpus is unchanged.
    ///
    /// # Errors
    /// Refuses repeated admission, a non-stop, missing, duplicate or
    /// substituted specimen, and a changed image closure.
    pub fn admit_stop_specimens(
        &mut self,
        definition: &OperationLocalStopDefinition,
        specimens: impl IntoIterator<Item = VerifiedNativeAcceptance>,
    ) -> std::result::Result<(), OperationLocalCorpusError> {
        if !self.stops.is_empty() {
            return Err(OperationLocalCorpusError::StopsAlreadyAdmitted);
        }
        let measured = self
            .specimen(OperationLocalSpecimenRole::CompletedSuccess)
            .operation_local_binding()
            .installed_images()
            .clone();
        #[cfg(any(test, feature = "test-support"))]
        let measured = self.baseline_images_override.clone().unwrap_or(measured);
        let admitted = stop::admit(
            &stop::StopBaseline {
                corpus: &self.baseline_identity,
                definition: &self.baseline_definition,
                measured_images: &measured,
                descendants: self
                    .witnesses
                    .get(&OperationLocalVerifiedFact::DescendantsZero),
            },
            definition,
            specimens,
        )?;
        let mut joins = self.joins.clone();
        joins.insert("stops", (admitted.definition.clone(), admitted.members));
        let (definition, identity, canonical) = self.extended_identities(&joins)?;
        self.definition = definition;
        self.identity = identity;
        self.canonical = canonical;
        self.joins = joins;
        self.witnesses.extend(admitted.witnesses);
        self.stops = admitted.specimens;
        Ok(())
    }

    /// Verifies and takes custody of the one formatter checkout specimen.
    ///
    /// Requires a completed success matching the frozen definition, the
    /// baseline's measured images, and a verified output mutation of every
    /// declared output. Derives `FormatterMutationObserved` and rebinds the
    /// corpus and definition identities. On refusal the corpus is unchanged.
    ///
    /// # Errors
    /// Refuses repeated admission, a wrong class, a substituted specimen, a
    /// changed image closure and a specimen without an output mutation.
    pub fn admit_formatter_specimen(
        &mut self,
        definition: &OperationLocalFormatterDefinition,
        specimen: VerifiedNativeAcceptance,
    ) -> std::result::Result<(), OperationLocalCorpusError> {
        if self.formatter.is_some() {
            return Err(OperationLocalCorpusError::FormatterAlreadyAdmitted);
        }
        let measured = self
            .specimen(OperationLocalSpecimenRole::CompletedSuccess)
            .operation_local_binding()
            .installed_images()
            .clone();
        #[cfg(any(test, feature = "test-support"))]
        let measured = self.baseline_images_override.clone().unwrap_or(measured);
        let (witness, members) = formatter::admit(
            &formatter::FormatterBaseline {
                corpus: &self.baseline_identity,
                definition: &self.baseline_definition,
                measured_images: &measured,
            },
            definition,
            &specimen,
        )?;
        let mut joins = self.joins.clone();
        joins.insert("formatter", (definition.identity().clone(), members));
        let (corpus_definition, identity, canonical) = self.extended_identities(&joins)?;
        self.definition = corpus_definition;
        self.identity = identity;
        self.canonical = canonical;
        self.joins = joins;
        self.witnesses.insert(
            OperationLocalVerifiedFact::FormatterMutationObserved,
            witness,
        );
        self.formatter = Some(specimen);
        Ok(())
    }

    /// Verifies and takes custody of the owner's validation and docs specimens.
    ///
    /// Requires both to match the frozen definition, share the baseline's
    /// measured images, and carry owner-proven manifest commands of the same
    /// entry and manifest (`validation_command` and `docs_command`). Derives
    /// `ManifestScriptBytesExact`, `ValidationCommandExact`, `DocsCommandExact`
    /// and `LaterOwnerGatesReachable`, and rebinds the corpus and definition
    /// identities. On refusal the corpus is unchanged.
    ///
    /// # Errors
    /// Refuses repeated admission, a wrong class, a substituted specimen, a
    /// changed image closure, and a missing or mismatched manifest command.
    pub fn admit_owner_command_specimens(
        &mut self,
        definition: &OperationLocalOwnerCommandDefinition,
        validation: VerifiedNativeAcceptance,
        docs: VerifiedNativeAcceptance,
    ) -> std::result::Result<(), OperationLocalCorpusError> {
        if self.owner_commands.is_some() {
            return Err(OperationLocalCorpusError::OwnerCommandsAlreadyAdmitted);
        }
        let measured = self
            .specimen(OperationLocalSpecimenRole::CompletedSuccess)
            .operation_local_binding()
            .installed_images()
            .clone();
        #[cfg(any(test, feature = "test-support"))]
        let measured = self.baseline_images_override.clone().unwrap_or(measured);
        let (witnesses, members) = owner_command::admit(
            &owner_command::OwnerCommandBaseline {
                corpus: &self.baseline_identity,
                definition: &self.baseline_definition,
                measured_images: &measured,
            },
            definition,
            &validation,
            &docs,
        )?;
        let mut joins = self.joins.clone();
        joins.insert("owner-commands", (definition.identity().clone(), members));
        let (corpus_definition, identity, canonical) = self.extended_identities(&joins)?;
        self.definition = corpus_definition;
        self.identity = identity;
        self.canonical = canonical;
        self.joins = joins;
        self.witnesses.extend(witnesses);
        self.owner_commands = Some([validation, docs]);
        Ok(())
    }

    /// Verifies and takes custody of the one owner-refusal specimen.
    ///
    /// Requires admitted owner commands, a refused-before-release specimen
    /// matching the frozen definition with the baseline's measured images, and
    /// a refusal of the same manifest entry and field whose manifest and field
    /// bytes are exactly those the owner-command specimen proved, while its
    /// script differs. Derives `ModelInterpolationRefused` and rebinds the
    /// corpus and definition identities. On refusal the corpus is unchanged.
    ///
    /// # Errors
    /// Refuses repeated admission, missing owner commands, a wrong class, a
    /// substituted specimen, a changed image closure, and any join mismatch.
    pub fn admit_refusal_specimen(
        &mut self,
        definition: &OperationLocalRefusalDefinition,
        specimen: VerifiedNativeAcceptance,
    ) -> std::result::Result<(), OperationLocalCorpusError> {
        if self.refusal.is_some() {
            return Err(OperationLocalCorpusError::RefusalAlreadyAdmitted);
        }
        let owner_commands =
            self.owner_commands
                .as_ref()
                .ok_or(OperationLocalCorpusError::FactRefused(
                    OperationLocalVerifiedFact::ModelInterpolationRefused,
                ))?;
        let measured = self
            .specimen(OperationLocalSpecimenRole::CompletedSuccess)
            .operation_local_binding()
            .installed_images()
            .clone();
        #[cfg(any(test, feature = "test-support"))]
        let measured = self.baseline_images_override.clone().unwrap_or(measured);
        let (witness, member) = refusal::admit(
            &refusal::RefusalBaseline {
                corpus: &self.baseline_identity,
                definition: &self.baseline_definition,
                measured_images: &measured,
                owner_commands,
            },
            definition,
            &specimen,
        )?;
        let mut joins = self.joins.clone();
        joins.insert("refusal", (definition.identity().clone(), member));
        let (corpus_definition, identity, canonical) = self.extended_identities(&joins)?;
        self.definition = corpus_definition;
        self.identity = identity;
        self.canonical = canonical;
        self.joins = joins;
        self.witnesses.insert(
            OperationLocalVerifiedFact::ModelInterpolationRefused,
            witness,
        );
        self.refusal = Some(specimen);
        Ok(())
    }

    /// Verifies and takes custody of one released-error-disposed specimen per
    /// native post-gate site, and derives the post-gate witness with its
    /// typed pending members (never a four-site claim).
    ///
    /// Requires exactly the native sites, each matching the frozen definition
    /// with the baseline's measured images. Rebinds the corpus and definition
    /// identities. On refusal the corpus is unchanged.
    ///
    /// # Errors
    /// Refuses repeated admission, a wrong class, a repeated or missing native
    /// site, a specimen for the pending projection site or an unknown site, a
    /// substituted specimen and a changed image closure.
    pub fn admit_post_gate_specimens(
        &mut self,
        definition: &OperationLocalPostGateDefinition,
        specimens: Vec<VerifiedNativeAcceptance>,
    ) -> std::result::Result<(), OperationLocalCorpusError> {
        if self.post_gate.is_some() {
            return Err(OperationLocalCorpusError::PostGateAlreadyAdmitted);
        }
        let measured = self
            .specimen(OperationLocalSpecimenRole::CompletedSuccess)
            .operation_local_binding()
            .installed_images()
            .clone();
        #[cfg(any(test, feature = "test-support"))]
        let measured = self.baseline_images_override.clone().unwrap_or(measured);
        let (witness, members) = post_gate::admit(
            &post_gate::PostGateBaseline {
                corpus: &self.baseline_identity,
                definition: &self.baseline_definition,
                measured_images: &measured,
            },
            definition,
            &specimens,
        )?;
        let mut joins = self.joins.clone();
        // The join carries the native contributors; the pending members enter
        // the corpus identity through the v2 definition identity.
        joins.insert("post-gate", (definition.identity().clone(), members));
        let (corpus_definition, identity, canonical) = self.extended_identities(&joins)?;
        self.definition = corpus_definition;
        self.identity = identity;
        self.canonical = canonical;
        self.joins = joins;
        self.post_gate = Some((specimens, witness));
        Ok(())
    }

    /// The post-gate witness, once every native site was admitted.
    #[must_use]
    pub fn post_gate_witness(&self) -> Option<&VerifiedPostGateWitness> {
        self.post_gate.as_ref().map(|(_, witness)| witness)
    }

    /// Borrows the admitted formatter specimen, if admitted.
    #[must_use]
    pub const fn formatter_specimen(&self) -> Option<&VerifiedNativeAcceptance> {
        self.formatter.as_ref()
    }

    /// Computes the definition and corpus identities over the baseline and
    /// every admitted join, without changing this corpus.
    fn extended_identities(
        &self,
        joins: &BTreeMap<&'static str, (ContentId, Datum)>,
    ) -> std::result::Result<(ContentId, ContentId, Datum), OperationLocalCorpusError> {
        let definitions = joins
            .iter()
            .map(|(kind, (definition, _))| Datum::Node {
                tag: Symbol::qualified("local-check", "corpus-join-definition-v1"),
                fields: vec![
                    (
                        Symbol::new("kind"),
                        Datum::Symbol(Symbol::qualified("operation-local-join", *kind)),
                    ),
                    (Symbol::new("definition"), id_datum(definition)),
                ],
            })
            .collect();
        let members = joins
            .iter()
            .map(|(kind, (definition, members))| Datum::Node {
                tag: Symbol::qualified("local-check", "corpus-join-v1"),
                fields: vec![
                    (
                        Symbol::new("kind"),
                        Datum::Symbol(Symbol::qualified("operation-local-join", *kind)),
                    ),
                    (Symbol::new("definition"), id_datum(definition)),
                    (Symbol::new("members"), members.clone()),
                ],
            })
            .collect();
        let definition = Datum::Node {
            tag: Symbol::qualified(
                "local-check",
                "operation-local-corpus-definition-extended-v1",
            ),
            fields: vec![
                (Symbol::new("baseline"), id_datum(&self.baseline_definition)),
                (Symbol::new("joins"), Datum::Vector(definitions)),
            ],
        }
        .content_id()
        .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
        let canonical = Datum::Node {
            tag: Symbol::qualified("local-check", "verified-operation-local-corpus-extended-v1"),
            fields: vec![
                (Symbol::new("baseline"), id_datum(&self.baseline_identity)),
                (Symbol::new("joins"), Datum::Vector(members)),
                (Symbol::new("native-authority"), Datum::Bool(false)),
                (Symbol::new("m5-qualified"), Datum::Bool(false)),
            ],
        };
        let identity = canonical
            .content_id()
            .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
        Ok((definition, identity, canonical))
    }

    /// Canonical evidence projection. Both bootstrap authority flags stay false.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.canonical
    }

    /// Borrows the platform-owned acceptance for one exact semantic role.
    ///
    /// # Panics
    /// Cannot panic for a value returned by [`verify_operation_local_corpus`];
    /// construction establishes all closed roles.
    #[must_use]
    pub fn specimen(&self, role: OperationLocalSpecimenRole) -> &VerifiedNativeAcceptance {
        self.specimens
            .get(&role)
            .expect("complete corpus invariant")
    }

    /// Borrows the exact measured/source/preparation binding for one role.
    #[must_use]
    pub fn binding(
        &self,
        role: OperationLocalSpecimenRole,
    ) -> &VerifiedOperationLocalSpecimenBinding {
        self.specimen(role).operation_local_binding()
    }

    /// Borrows one platform-derived witness when its semantics are complete.
    ///
    /// `DescendantsZero` remains absent until both completed specimens carry a
    /// typed post-terminal domain observation. Stop facts remain absent until
    /// stop specimens are admitted. No detached fact or support identity is
    /// returned.
    #[must_use]
    pub fn fact_witness(
        &self,
        fact: OperationLocalVerifiedFact,
    ) -> Option<&VerifiedOperationLocalFactWitness> {
        self.witnesses.get(&fact)
    }
}

impl fmt::Debug for VerifiedOperationLocalCorpus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedOperationLocalCorpus")
            .field("definition", &self.definition)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// Verifies and takes custody of exactly one specimen for every platform role.
///
/// # Errors
/// Refuses missing, duplicate/ambiguous, extra or substituted specimens.
pub fn verify_operation_local_corpus(
    definition: &OperationLocalCorpusDefinition,
    specimens: impl IntoIterator<Item = VerifiedNativeAcceptance>,
) -> std::result::Result<VerifiedOperationLocalCorpus, OperationLocalCorpusError> {
    verify_operation_local_corpus_inner(
        definition,
        specimens.into_iter().map(|specimen| (specimen, None)),
    )
}

/// Verifies the four-role corpus while retaining the required provider join.
///
/// # Errors
/// Refuses every error documented by [`verify_operation_local_corpus`] and a
/// missing or substituted provider-bound before-acknowledgement identity.
pub fn verify_operation_local_corpus_with_provider_bound(
    definition: &OperationLocalCorpusDefinition,
    ordinary: [VerifiedNativeAcceptance; 3],
    before_acknowledgement: VerifiedProviderBoundNativeAcceptance,
) -> std::result::Result<VerifiedOperationLocalCorpus, OperationLocalCorpusError> {
    let owner = before_acknowledgement.identity().clone();
    let target = before_acknowledgement.into_target();
    verify_operation_local_corpus_inner(
        definition,
        ordinary
            .into_iter()
            .map(|specimen| (specimen, None))
            .chain(std::iter::once((target, Some(owner)))),
    )
}

/// Verifies the four-role corpus while retaining the recorded
/// before-acknowledgement attestation as its owner evidence.
///
/// # Errors
/// Refuses every error documented by [`verify_operation_local_corpus`] and a
/// missing or substituted recorded-attestation identity, including a live
/// provider-bound identity in its place.
pub fn verify_operation_local_corpus_with_recorded_provider_bound(
    definition: &OperationLocalCorpusDefinition,
    ordinary: [VerifiedNativeAcceptance; 3],
    before_acknowledgement: RecordedProviderBoundAttestation,
) -> std::result::Result<VerifiedOperationLocalCorpus, OperationLocalCorpusError> {
    let owner = before_acknowledgement.identity().clone();
    let target = before_acknowledgement.into_target();
    verify_operation_local_corpus_inner(
        definition,
        ordinary
            .into_iter()
            .map(|specimen| (specimen, None))
            .chain(std::iter::once((target, Some(owner)))),
    )
}

fn verify_operation_local_corpus_inner(
    definition: &OperationLocalCorpusDefinition,
    specimens: impl IntoIterator<Item = (VerifiedNativeAcceptance, Option<ContentId>)>,
) -> std::result::Result<VerifiedOperationLocalCorpus, OperationLocalCorpusError> {
    let mut accepted = BTreeMap::new();
    for (specimen, owner_evidence) in specimens {
        if accepted.len() == ROLE_COUNT {
            return Err(OperationLocalCorpusError::MemberBound);
        }
        let role = OperationLocalSpecimenRole::from_class(specimen.class())
            .ok_or(OperationLocalCorpusError::UnsupportedRole)?;
        if accepted.contains_key(&role) {
            return Err(OperationLocalCorpusError::DuplicateRole(role));
        }
        let actual = (
            specimen.identity(),
            specimen.operation_local_binding().identity(),
        );
        if definition
            .expected
            .get(&role)
            .is_none_or(|(acceptance, binding, _)| acceptance != actual.0 || binding != actual.1)
        {
            return Err(OperationLocalCorpusError::BindingMismatch(role));
        }
        if definition
            .expected
            .get(&role)
            .is_none_or(|(_, _, expected)| expected.as_ref() != owner_evidence.as_ref())
        {
            return Err(OperationLocalCorpusError::OwnerEvidenceMismatch(role));
        }
        accepted.insert(role, specimen);
    }
    for role in OperationLocalSpecimenRole::ordered() {
        if !accepted.contains_key(&role) {
            return Err(OperationLocalCorpusError::MissingRole(role));
        }
    }
    let members = accepted
        .iter()
        .map(|(role, specimen)| {
            let mut fields = vec![
                (
                    Symbol::new("role"),
                    Datum::Symbol(Symbol::qualified("operation-local-role", role.as_str())),
                ),
                (Symbol::new("acceptance"), id_datum(specimen.identity())),
                (
                    Symbol::new("binding"),
                    id_datum(specimen.operation_local_binding().identity()),
                ),
            ];
            if let Some(owner_evidence) = &definition.expected[role].2 {
                fields.push((Symbol::new("owner-evidence"), id_datum(owner_evidence)));
            }
            Datum::Node {
                tag: Symbol::qualified("local-check", "verified-operation-local-specimen-v1"),
                fields,
            }
        })
        .collect();
    let canonical = Datum::Node {
        tag: Symbol::qualified("local-check", "verified-operation-local-corpus-v1"),
        fields: vec![
            (Symbol::new("definition"), id_datum(definition.identity())),
            (Symbol::new("specimens"), Datum::Vector(members)),
            (Symbol::new("native-authority"), Datum::Bool(false)),
            (Symbol::new("m5-qualified"), Datum::Bool(false)),
        ],
    };
    let identity = canonical
        .content_id()
        .map_err(|error| OperationLocalCorpusError::Canonical(error.to_string()))?;
    let witnesses = baseline::derive(definition.identity(), &identity, &accepted)?;
    Ok(VerifiedOperationLocalCorpus {
        specimens: accepted,
        baseline_definition: definition.identity().clone(),
        baseline_identity: identity.clone(),
        definition: definition.identity().clone(),
        canonical,
        identity,
        witnesses,
        stops: BTreeMap::new(),
        formatter: None,
        owner_commands: None,
        refusal: None,
        post_gate: None,
        joins: BTreeMap::new(),
        #[cfg(any(test, feature = "test-support"))]
        baseline_images_override: None,
    })
}
