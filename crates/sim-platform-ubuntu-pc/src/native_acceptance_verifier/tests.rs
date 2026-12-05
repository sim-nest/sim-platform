// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::native_acceptance_diagnostic::{
    AcceptanceObservation, CompletedOutcome, NativeAcceptanceDiagnostic, TestLifecycleFixture,
    test_diverged_lifecycle_fixture, test_lifecycle_fixture, test_operation_snapshot,
    test_stopped_cancellation_lifecycle_fixture, test_stopped_timeout_lifecycle_fixture,
    test_volume_observation, test_volume_selection,
};
use sha2::{Digest, Sha256};
use sim_codec_binary::encode_frame;
use sim_kernel::{Expr, Symbol};
use sim_lib_journal::{
    Journal, JournalEntry, JournalHead, JournalObject, MemoryBackend, VerifiedSnapshot,
};
use std::fmt::Write;

include!("tests/part_01.rs");

include!("tests/part_02.rs");

include!("tests/part_03.rs");

include!("tests/part_04.rs");
