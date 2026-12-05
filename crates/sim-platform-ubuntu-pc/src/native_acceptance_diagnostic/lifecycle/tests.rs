// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Complete synthetic lifecycle graphs; no native operation or authority fixture.

use super::*;
use evidence_exec::{OutputContract, OutputExpectation, OutputState};
use sha2::{Digest, Sha256};
use sim_lib_journal::{Journal, MemoryBackend};
use std::fmt::Write;

include!("tests/part_01.rs");

include!("tests/part_02.rs");

include!("tests/part_03.rs");

include!("tests/part_03_tail.rs");

include!("tests/part_04.rs");

include!("tests/part_05.rs");
