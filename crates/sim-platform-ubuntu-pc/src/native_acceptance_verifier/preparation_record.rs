// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Recorded fields and terminal text of a native preparation.
use evidence_exec::CommandSpec;
use sim_kernel::{Datum, Symbol};

const TAG: &str = "local-check-sandbox-preparation-v1";
pub(crate) const STOPPED_TERMINAL: &str =
    "held native domain stopped and independently empty; child killed and reaped";
pub(crate) const DISPOSED: &str = "; disposition: ";
pub(crate) const GATE_WRITE_FAILED: &str = "native release gate write failed after admission";
pub(crate) const RETENTION_FAILED: &str = "native released terminal retention failed";

pub(crate) fn binding<'a>(
    command: &CommandSpec,
    launcher: &str,
    value: &'a Datum,
) -> Option<&'a Datum> {
    let Datum::Node { tag, fields } = value else {
        return None;
    };
    if tag != &Symbol::qualified("local-check", TAG) || fields.len() != 3 {
        return None;
    }
    let field = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key.as_qualified_str() == name)
            .map(|(_, value)| value)
    };
    if field("command") != Some(&Datum::String(command.id().to_string()))
        || field("launcher") != Some(&Datum::String(launcher.into()))
    {
        return None;
    }
    field("binding")
}
