// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Strict consistency projection for the operation-lifecycle diagnostic owner.

use super::{Datum, content_id, diagnostic_field, exact_node};
use crate::native_volume_contract;
use evidence_exec::{LocalCheckRequest, OutputContract, OutputState, SandboxInvocationBinding};
use evidence_operation_gate::{
    LifecyclePreparation, project_verified_lifecycle_extension, project_verified_lifecycle_records,
};
use sim_kernel::{ContentId, NumberLiteral, Symbol};
use sim_lib_journal::{JournalEntry, JournalHead, JournalObject, VerifiedSnapshot};

include!("lifecycle/part_01.rs");

include!("lifecycle/part_02.rs");

include!("lifecycle/part_03.rs");

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod tests;
