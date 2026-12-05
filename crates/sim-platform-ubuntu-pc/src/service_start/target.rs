// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Match the plan's recorded paths to the runtime defined by its member digests.

use super::selection::Selection;
use sim_platform_linux::PinnedRuntimePlan;
use std::{collections::BTreeSet, io};

pub(super) fn selected_runtime_plan(selection: &Selection) -> io::Result<PinnedRuntimePlan> {
    let interpreter = selection.input("runtime-interpreter")?;
    let libraries = selection
        .inputs
        .iter()
        .filter(|input| input.role.starts_with("runtime-library-"))
        .collect::<Vec<_>>();
    let lines = std::iter::once(interpreter)
        .chain(libraries.iter().copied())
        .map(|input| {
            let name = input
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| invalid("service-start runtime member name is not UTF-8"))?;
            Ok(format!("{}  {name}", lower_hex(&input.digest)))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let plan = PinnedRuntimePlan::from_sealed_lines(&lines)?;
    let selected = libraries
        .iter()
        .map(|input| input.path.clone())
        .collect::<BTreeSet<_>>();
    if interpreter.path != plan.interpreter()
        || selected != plan.libraries().into_iter().collect::<BTreeSet<_>>()
    {
        return Err(invalid(
            "service-start runtime members are not the content-addressed pinned runtime directory",
        ));
    }
    Ok(plan)
}

pub(super) fn lower_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    encoded
}

fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}
