// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::*;
use crate::native_acceptance_diagnostic::{
    test_diverged_lifecycle_fixture, test_formatter_checkout_lifecycle_fixture,
    test_lifecycle_fixture, test_operation_snapshot, test_owner_command_lifecycle_fixture,
    test_stopped_cancellation_lifecycle_fixture,
    test_stopped_timeout_foreign_target_lifecycle_fixture, test_stopped_timeout_lifecycle_fixture,
    test_stopped_timeout_repeated_kill_lifecycle_fixture,
};
use crate::native_acceptance_verifier::tests::{
    StartupMode, TEST_INVOCATION, complete_log, hex, install_terminal_domain, startup_fixture,
    terminalized_incomplete_log, try_complete_log, valid_terminal_domain,
};

include!("corpus/part_01.rs");

include!("corpus/part_02.rs");

include!("corpus/support.rs");
