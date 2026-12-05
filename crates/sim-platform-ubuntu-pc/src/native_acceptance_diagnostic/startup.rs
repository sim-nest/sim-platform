// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exact semantic projection of the administrative startup owner journal.

use super::{
    AcceptanceObservation, AdministrativeServiceCorrelation, Datum, NativeAcceptanceDiagnostic,
    Result, diagnostic_field as field, exact_node, lifecycle, qualified_node,
};
use evidence_exec::SandboxInvocationBinding;
use sha2::{Digest, Sha256};
use sim_kernel::Symbol;
use sim_lib_journal::{JournalEntry, VerifiedSnapshot};
use std::collections::BTreeSet;

include!("startup/part_01.rs");

include!("startup/part_02.rs");

include!("startup/part_03.rs");

include!("startup/part_04.rs");
