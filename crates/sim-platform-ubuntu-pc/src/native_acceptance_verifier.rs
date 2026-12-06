// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Complete bounded native log parsing and journal-to-log owner verification.

use crate::VerifiedPostTerminalEvidence;
use crate::native_acceptance_diagnostic::{
    self, AcceptanceObservation, AdministrativeTerminal, NativeAcceptanceDiagnostic,
    diagnostic_field as field,
};
use evidence_exec::{CommandSpec, LocalCheckRequest, OutputContract, OutputState};
use evidence_operation_gate::{
    OperationLifecycleRecord, OperationOutcome, PostconditionResponse,
    project_verified_lifecycle_records,
};
use sim_codec_binary::{BinaryFrameLane, decode_canonical_located_tree_frame_with_limits};
use sim_kernel::{CodecId, ContentId, Datum, Symbol};
use sim_lib_journal::VerifiedSnapshot;
use std::{fmt, io};

mod corpus;

pub(crate) mod entry_runtime;

pub(crate) mod preparation_record;
pub use corpus::{
    DOCS_FIELD, NATIVE_POST_GATE_SITES, OperationLocalCorpusDefinition, OperationLocalCorpusError,
    OperationLocalFormatterDefinition, OperationLocalOwnerCommandDefinition,
    OperationLocalPostGateDefinition, OperationLocalRefusalDefinition,
    OperationLocalSpecimenExpectation, OperationLocalSpecimenRole, OperationLocalStopDefinition,
    OperationLocalStopRole, OperationLocalVerifiedFact, PENDING_POST_GATE_SITES,
    PendingPostGateMember, VALIDATION_FIELD, VerifiedOperationLocalCorpus,
    VerifiedOperationLocalFactWitness, VerifiedOperationLocalSpecimenBinding,
    VerifiedPostGateWitness, verify_operation_local_corpus,
    verify_operation_local_corpus_with_provider_bound,
    verify_operation_local_corpus_with_recorded_provider_bound,
};
pub use entry_runtime::{
    ExpectedBatchRuntime, RecordedEntryRuntime, recorded_entry_runtime, require_batch_entry_runtime,
};

include!("native_acceptance_verifier/part_01.rs");

include!("native_acceptance_verifier/part_02.rs");

include!("native_acceptance_verifier/part_03.rs");

include!("native_acceptance_verifier/part_04.rs");

#[cfg(any(test, feature = "test-support"))]
#[path = "native_acceptance_verifier/tests.rs"]
mod tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "native_acceptance_verifier/tests/corpus.rs"]
pub(crate) mod corpus_tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "native_acceptance_verifier/tests/post_gate.rs"]
mod post_gate_tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "native_acceptance_verifier/tests/refusal.rs"]
mod refusal_tests;
