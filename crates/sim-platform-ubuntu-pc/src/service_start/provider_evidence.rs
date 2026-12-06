// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Owner-verified evidence for one completed protected service-start operation.

use super::activation_schema::{ANCHOR_FIELDS, OBSERVATION_FIELDS};
use super::selection::Selection;
use crate::{
    NativeAcceptanceClass, VerifiedNativeAcceptance, VerifiedPostTerminalEvidence,
    verify_incomplete_before_acknowledgement_native_acceptance_with_observer,
};
use evidence_operation_gate::{
    FencedDispatch, LifecyclePreparation, LifecycleReceipt, LifecycleRelease,
    OperationLifecycleRecord, OperationOutcome, OperationStep, PostconditionResponse, ReplayPolicy,
    project_verified_lifecycle_records,
};
use sha2::{Digest, Sha256};
use sim_kernel::{CapabilityName, ContentId, Datum, Symbol};
use std::{fmt, io};

include!("provider_evidence/part_01.rs");

include!("provider_evidence/part_02.rs");

mod recorded;
pub use recorded::RecordedProviderBoundAttestation;
pub(crate) use recorded::{RecordedProviderBoundInputs, verify_recorded_provider_bound};

#[cfg(any(test, feature = "test-support"))]
mod tests;
