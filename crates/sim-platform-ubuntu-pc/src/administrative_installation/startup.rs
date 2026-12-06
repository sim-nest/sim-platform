// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Decode the startup configuration captured with the observation.

use super::{CONFIG_BYTES, invalid};
use sim_platform_linux::CgroupV2Limits;
use std::io;

mod acceptance;
mod historical;
mod selection;
mod volume;
use selection::StartupSelection;

pub(crate) fn validate_configuration(bytes: &[u8]) -> io::Result<()> {
    StartupSelection::decode(bytes).map(|_| ())
}

pub(crate) fn configured_build_controller(bytes: &[u8]) -> io::Result<Option<std::path::PathBuf>> {
    let selection = StartupSelection::decode(bytes)?;
    if selection.controller.is_some()
        && selection.acceptance
            != Some(acceptance::Selection {
                owner: acceptance::Owner::OperationLifecycle,
                mode: acceptance::Mode::Observe,
            })
    {
        return Err(invalid(
            "a build controller is evidence only under the lifecycle-observe acceptance",
        ));
    }
    Ok(selection.controller)
}

pub(crate) fn selected_post_terminal_inputs(
    bytes: &[u8],
) -> io::Result<(sim_kernel::Datum, [(u64, u64); 2])> {
    let selection = StartupSelection::decode(bytes)?;
    if selection.job.is_some()
        || selection.projection_job.is_some()
        || selection.controller.is_some()
        || selection.projection_boundary.is_some()
        || selection.projection_controller.is_some()
    {
        return Err(invalid(
            "post-terminal observer selected execution authority",
        ));
    }
    let volume = selection
        .volume
        .ok_or_else(|| invalid("post-terminal observer volume selection absent"))?;
    let historical = selection
        .historical
        .ok_or_else(|| invalid("post-terminal observer journals absent"))?;
    Ok((volume.input, historical.identities()))
}

pub(crate) fn selected_query_limits(bytes: &[u8]) -> io::Result<CgroupV2Limits> {
    Ok(StartupSelection::decode(bytes)?.query_limits)
}

pub(crate) fn selected_volume_input(bytes: &[u8]) -> io::Result<sim_kernel::Datum> {
    StartupSelection::decode(bytes)?
        .volume
        .map(|volume| volume.input)
        .ok_or_else(|| invalid("native volume selection absent"))
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn test_configuration_fixture() -> Vec<u8> {
    sim_codec_binary::encode_frame(&sim_kernel::Expr::from(
        selection::tests::version_five::selected(),
    ))
    .expect("startup fixture")
    .0
}

/// A startup configuration selecting an installed build controller.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn test_controlled_configuration_fixture() -> Vec<u8> {
    sim_codec_binary::encode_frame(&sim_kernel::Expr::from(crate::boot_data::node(
        "native-administrative-acceptance-v2",
        vec![
            ("startup", selection::tests::version_four::selected()),
            (
                "acknowledgement-owner",
                sim_kernel::Datum::String("operation-lifecycle".into()),
            ),
            ("phase", sim_kernel::Datum::String("observe".into())),
        ],
    )))
    .expect("controlled startup fixture")
    .0
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn post_terminal_configuration_fixture(identities: [(u64, u64); 2]) -> Vec<u8> {
    use sim_kernel::Symbol;

    let mut value = selection::tests::version_five::selected();
    let sim_kernel::Datum::Node { fields, .. } = &mut value else {
        unreachable!()
    };
    let volume = &mut fields
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new("volume"))
        .expect("fixture volume")
        .1;
    let sim_kernel::Datum::Node { fields: volume, .. } = volume else {
        unreachable!()
    };
    volume
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new("workspace-device"))
        .expect("fixture workspace device")
        .1 = sim_kernel::Datum::String(identities[0].0.to_string());
    let historical = &mut fields
        .iter_mut()
        .find(|(key, _)| key == &Symbol::new("historical"))
        .expect("fixture historical")
        .1;
    let sim_kernel::Datum::Node { fields, .. } = historical else {
        unreachable!()
    };
    for ((name, journal), (device, inode)) in fields.iter_mut().zip(identities) {
        assert!(name == &Symbol::new("startup") || name == &Symbol::new("operation"));
        let sim_kernel::Datum::Node { fields, .. } = journal else {
            unreachable!()
        };
        for (key, value) in fields {
            if key == &Symbol::new("device") {
                *value = sim_kernel::Datum::String(device.to_string());
            } else if key == &Symbol::new("inode") {
                *value = sim_kernel::Datum::String(inode.to_string());
            }
        }
    }
    sim_codec_binary::encode_frame(&sim_kernel::Expr::from(value))
        .expect("fixture config")
        .0
}
