// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Opaque platform-owned corpus for the bounded native acceptance classes.

use super::{
    AcceptanceInputs, NativeAcceptanceClass, Result, VerifiedNativeAcceptance, VerifiedNativeJob,
    exact_fields, field, id_datum,
};
use crate::{RecordedProviderBoundAttestation, VerifiedProviderBoundNativeAcceptance};
use evidence_operation_gate::project_verified_lifecycle_records;
use sim_kernel::{ContentId, Datum, Symbol};
use sim_lib_journal::VerifiedSnapshot;
use std::{collections::BTreeMap, error::Error, fmt};

mod binding;
pub(super) use binding::{native_preparation, payload_of_kind, specimen_binding};

mod baseline;
pub use baseline::{OperationLocalVerifiedFact, VerifiedOperationLocalFactWitness};

mod formatter;
pub use formatter::OperationLocalFormatterDefinition;

mod owner_command;
pub use owner_command::{DOCS_FIELD, OperationLocalOwnerCommandDefinition, VALIDATION_FIELD};

mod post_gate;
pub use post_gate::{
    NATIVE_POST_GATE_SITES, OperationLocalPostGateDefinition, PENDING_POST_GATE_SITES,
    PendingPostGateMember, VerifiedPostGateWitness,
};

mod refusal;
pub use refusal::OperationLocalRefusalDefinition;

mod stop;
pub use stop::{OperationLocalStopDefinition, OperationLocalStopRole};

include!("corpus/part_01.rs");

include!("corpus/part_02.rs");
