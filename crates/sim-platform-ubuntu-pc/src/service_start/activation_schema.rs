// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The one field list of the systemd activation anchor and of the activation
//! observation.
//!
//! The provider writes both datums from these lists (`service_start`) and the
//! verifier reads both against the same lists (`provider_evidence`), so a
//! field cannot be added on one side only. `remain-after-exit` and `kill-mode`
//! are part of both: they are the readiness policy the start is admitted under
//! (`validate_loaded_selection`: `RemainAfterExit=yes`, `KillMode=control-group`),
//! and a terminal `active/exited` observation is meaningful only under that
//! policy, so the anchor binds them at activation and the verifier requires the
//! terminal observation to carry the same values.

/// The fields of `systemd-activation-anchor-v1`, in canonical order.
pub(super) const ANCHOR_FIELDS: [&str; 11] = [
    "boot",
    "manager-pid",
    "manager-start-time",
    "unit",
    "fragment-path",
    "drop-in-paths",
    "unit-file-state",
    "service-type",
    "notify-access",
    "remain-after-exit",
    "kill-mode",
];

/// The fields of `systemd-activation-observation-v1`, in canonical order.
pub(super) const OBSERVATION_FIELDS: [&str; 20] = [
    "boot",
    "manager-pid",
    "manager-start-time",
    "unit",
    "invocation",
    "control-group",
    "active",
    "sub",
    "result",
    "remain-after-exit",
    "kill-mode",
    "main-pid",
    "main-code",
    "main-status",
    "service-type",
    "notify-access",
    "fragment-path",
    "drop-in-paths",
    "unit-file-state",
    "needs-daemon-reload",
];
