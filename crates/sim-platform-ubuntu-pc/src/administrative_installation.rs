// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Decode the administrative installation named by a copied observer record.

use crate::boot_data;
use sim_codec_binary::{DecodeLimits, decode_located_tree_frame_with_limits};
use sim_kernel::{CodecId, Datum};
use std::{
    io,
    path::{Component, Path, PathBuf},
};

const CONFIG_BYTES: usize = 16 * 1024;

pub(crate) fn configured_unit(bytes: &[u8]) -> io::Result<String> {
    Ok(Selection::decode(bytes)?.unit)
}

struct Selection {
    unit: String,
    endpoint: PathBuf,
}

impl Selection {
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let (_, located) = decode_located_tree_frame_with_limits(
            CodecId(0),
            bytes,
            DecodeLimits {
                max_frame_bytes: CONFIG_BYTES,
                max_string_bytes: 4096,
                max_blob_bytes: 0,
                max_table_entries: 32,
                max_expr_nodes: 32,
                max_depth: 4,
                max_trivia_items: 0,
            },
        )
        .map_err(data_error)?;
        let value = Datum::try_from(located.expr).map_err(data_error)?;
        let fields = boot_data::fields(&value, "native-administrative-installation-v1", 5)
            .map_err(data_error)?;
        let string = |name| -> io::Result<&str> {
            boot_data::string(boot_data::field(fields, name).map_err(data_error)?)
                .map_err(data_error)
        };
        let path = |name| -> io::Result<PathBuf> {
            let value = string(name)?;
            let path = PathBuf::from(value);
            if canonical_absolute_path(value).is_err() {
                return Err(invalid("installed native path is not bounded and absolute"));
            }
            Ok(path)
        };
        let unit = string("unit")?.to_owned();
        crate::service_custody::wire::unit_name(&unit)?;
        for name in ["image", "systemctl", "manager-endpoint"] {
            path(name)?;
        }
        Ok(Self {
            unit,
            endpoint: path("endpoint")?,
        })
    }
}

fn canonical_absolute_path(value: &str) -> io::Result<()> {
    if !value.starts_with('/')
        || value.len() > 4096
        || value[1..]
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
    {
        return Err(invalid("installed native path is not canonical"));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// The Result::map_err adapter consumes its error; this grants no native authority.
#[allow(clippy::needless_pass_by_value)]
fn data_error(error: sim_kernel::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

mod history;
pub(crate) use history::verified_service_start_history_binding;

pub(crate) fn validate_configuration(bytes: &[u8]) -> io::Result<()> {
    Selection::decode(bytes).map(|_| ())
}

pub(crate) fn configured_endpoint(bytes: &[u8]) -> io::Result<PathBuf> {
    Ok(Selection::decode(bytes)?.endpoint)
}

pub(crate) mod startup;
pub(crate) fn controller_selected_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || path.as_os_str().as_encoded_bytes().len() > 4096
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(invalid(
            "native job path is not absolute and traversal-free",
        ));
    }
    Ok(())
}

mod job;
pub(crate) use job::{JobMode, JobSelection, ReadOnlyTreeCustody};
mod controller;
pub(crate) use controller::{configured_identity, controller_request_frame};

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod job_fixture;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use job_fixture::{
    INTERPOLATED_SCRIPT as TEST_INTERPOLATED_SCRIPT, OWNER_MANIFEST as TEST_OWNER_MANIFEST,
    lifecycle_checkout_job as test_lifecycle_checkout_job, lifecycle_job as test_lifecycle_job,
    lifecycle_job_with_argument as test_lifecycle_job_with_argument,
    lifecycle_manifest_checkout_job_with_script as test_lifecycle_manifest_checkout_job_with_script,
    lifecycle_manifest_job as test_lifecycle_manifest_job,
    lifecycle_manifest_job_with_script as test_lifecycle_manifest_job_with_script,
    pinned_job_selection as test_pinned_job_selection,
};

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn test_configuration_fixture() -> Vec<u8> {
    let value = boot_data::node(
        "native-administrative-installation-v1",
        vec![
            ("unit", Datum::String("sim-native-owner.service".into())),
            ("image", Datum::String("/usr/lib/sim/sim".into())),
            ("systemctl", Datum::String("/usr/bin/systemctl".into())),
            (
                "manager-endpoint",
                Datum::String("/run/dbus/system_bus_socket".into()),
            ),
            (
                "endpoint",
                Datum::String("/run/sim/native-owner.sock".into()),
            ),
        ],
    );
    sim_codec_binary::encode_frame(&sim_kernel::Expr::from(value))
        .unwrap()
        .0
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) use controller::test_policy_configuration;
