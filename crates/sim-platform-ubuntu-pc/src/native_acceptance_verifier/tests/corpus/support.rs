// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// Four-role baseline before stop, formatter, owner, and refusal admission.
#[must_use]
pub fn operation_local_baseline_corpus() -> VerifiedOperationLocalCorpus {
    baseline_with_terminal_domains()
}

/// Corpus whose admitted native roles account for every operation-local fact.
///
/// # Panics
///
/// Panics when a stop, formatter, owner-command, or refusal specimen fails
/// its verified admission.
#[must_use]
pub fn operation_local_corpus_with_every_role() -> VerifiedOperationLocalCorpus {
    let mut corpus = baseline_with_terminal_domains();
    corpus
        .admit_stop_specimens(&stop_definition(), stop_specimens())
        .expect("stop specimens");
    let formatter = formatter_specimen();
    let formatter_definition =
        OperationLocalFormatterDefinition::from_verified(&formatter).expect("formatter definition");
    corpus
        .admit_formatter_specimen(&formatter_definition, formatter)
        .expect("formatter specimen");
    let validation = owner_specimen(VALIDATION_FIELD);
    let docs = owner_specimen(DOCS_FIELD);
    let owners =
        OperationLocalOwnerCommandDefinition::from_verified(&validation, &docs).expect("owners");
    corpus
        .admit_owner_command_specimens(&owners, validation, docs)
        .expect("owner commands");
    let refusal = super::refusal_tests::refused();
    let refusal_definition =
        OperationLocalRefusalDefinition::from_verified(&refusal).expect("refusal definition");
    corpus
        .admit_refusal_specimen(&refusal_definition, refusal)
        .expect("refusal specimen");
    corpus
}
