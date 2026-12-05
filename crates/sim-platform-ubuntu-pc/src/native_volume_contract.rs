// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Parse the volume selection and validate its recorded policy and usage.

use sim_kernel::{Datum, Symbol};
use std::path::Path;

const TAG: &str = "native-administrative-volume-v1";
const NAMES: &[&str] = &[
    "configuration-root",
    "image",
    "mount",
    "workspace",
    "filesystem-uuid",
    "project",
    "hard-bytes",
    "hard-inodes",
    "executable",
    "reserved-bytes",
    "workload-group",
    "workspace-device",
    "workspace-inode",
];

pub(crate) struct Selection<'a> {
    pub(crate) configuration_root: &'a str,
    pub(crate) image: &'a str,
    pub(crate) mount: &'a str,
    pub(crate) workspace: &'a str,
    pub(crate) filesystem_uuid: &'a str,
    pub(crate) project: u32,
    pub(crate) hard_bytes: u64,
    pub(crate) hard_inodes: u64,
    pub(crate) executable: bool,
    pub(crate) reserved_bytes: u64,
    pub(crate) workload_group: u32,
    pub(crate) workspace_device: u64,
    pub(crate) workspace_inode: u64,
}

pub(crate) struct Policy<'a> {
    pub(crate) configuration_root: &'a str,
    pub(crate) image: &'a str,
    pub(crate) mount: &'a str,
    pub(crate) workspace: &'a str,
    pub(crate) filesystem_uuid: &'a str,
    pub(crate) project: u32,
    pub(crate) hard_bytes: u64,
    pub(crate) hard_inodes: u64,
    pub(crate) reserved_bytes: u64,
}
fn field<'a>(value: &'a Datum, name: &str) -> Result<&'a Datum, &'static str> {
    let Datum::Node { fields, .. } = value else {
        return Err("native volume selection node absent");
    };
    fields
        .iter()
        .find(|(key, _)| key == &Symbol::new(name))
        .map(|(_, value)| value)
        .ok_or("native volume selection field absent")
}

fn text<'a>(value: &'a Datum, name: &str) -> Result<&'a str, &'static str> {
    let Datum::String(value) = field(value, name)? else {
        return Err("native volume selection text absent");
    };
    Ok(value)
}

fn number(value: &Datum, name: &str) -> Result<u64, &'static str> {
    let Datum::String(value) = field(value, name)? else {
        return Err("native volume selection number absent");
    };
    let parsed = value
        .parse::<u64>()
        .map_err(|_| "native volume selection number invalid")?;
    if parsed.to_string() != *value {
        return Err("native volume selection number noncanonical");
    }
    Ok(parsed)
}

fn narrow(value: &Datum, name: &str) -> Result<u32, &'static str> {
    number(value, name)?
        .try_into()
        .map_err(|_| "native volume selection integer overflow")
}

pub(crate) fn decode(value: &Datum) -> Result<Selection<'_>, &'static str> {
    let Datum::Node { tag, fields } = value else {
        return Err("native volume selection node absent");
    };
    if tag != &Symbol::qualified("local-check", TAG) || fields.len() != NAMES.len() {
        return Err("native volume selection schema differs");
    }
    for name in NAMES {
        field(value, name)?;
    }
    value
        .content_id()
        .map_err(|_| "native volume selection is not canonical")?;
    let executable = match field(value, "executable")? {
        Datum::Bool(value) => *value,
        _ => return Err("native volume executable policy is not boolean"),
    };
    let selected = Selection {
        configuration_root: text(value, "configuration-root")?,
        image: text(value, "image")?,
        mount: text(value, "mount")?,
        workspace: text(value, "workspace")?,
        filesystem_uuid: text(value, "filesystem-uuid")?,
        project: narrow(value, "project")?,
        hard_bytes: number(value, "hard-bytes")?,
        hard_inodes: number(value, "hard-inodes")?,
        executable,
        reserved_bytes: number(value, "reserved-bytes")?,
        workload_group: narrow(value, "workload-group")?,
        workspace_device: number(value, "workspace-device")?,
        workspace_inode: number(value, "workspace-inode")?,
    };
    validate_policy(&selected.policy())?;
    if selected.workload_group == 0
        || selected.workload_group == u32::MAX
        || selected.workspace_device == 0
        || selected.workspace_inode == 0
    {
        return Err("native workspace identity/group is not independently selected");
    }
    Ok(selected)
}

impl Selection<'_> {
    pub(crate) fn policy(&self) -> Policy<'_> {
        Policy {
            configuration_root: self.configuration_root,
            image: self.image,
            mount: self.mount,
            workspace: self.workspace,
            filesystem_uuid: self.filesystem_uuid,
            project: self.project,
            hard_bytes: self.hard_bytes,
            hard_inodes: self.hard_inodes,
            reserved_bytes: self.reserved_bytes,
        }
    }

    pub(crate) fn executable(&self) -> bool {
        self.executable
    }
}

pub(crate) fn validate_usage(
    hard_bytes: u64,
    hard_inodes: u64,
    allocated_bytes: u64,
    allocated_inodes: u64,
) -> Result<(), &'static str> {
    if allocated_bytes > hard_bytes || allocated_inodes > hard_inodes {
        return Err("native volume allocation exceeds selected hard limits");
    }
    Ok(())
}

pub(crate) fn validate_policy(value: &Policy<'_>) -> Result<(), &'static str> {
    for path in [
        value.configuration_root,
        value.image,
        value.mount,
        value.workspace,
    ] {
        if !path.starts_with('/')
            || path.len() > 4096
            || !path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
            || path[1..]
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
        {
            return Err("quota path is not a canonical administrative selection");
        }
    }
    if Path::new(value.image).parent() != Some(Path::new(value.configuration_root))
        || Path::new(value.mount).parent() != Some(Path::new(value.configuration_root))
        || Path::new(value.workspace).parent() != Some(Path::new(value.mount))
        || value.image == value.mount
        || value.project == 0
        || value.hard_bytes == 0
        || !value.hard_bytes.is_multiple_of(1024)
        || value.hard_bytes >= value.reserved_bytes
        || value.hard_inodes == 0
    {
        return Err("quota selection has invalid containment or unreserved limits");
    }
    let uuid = value.filesystem_uuid;
    if uuid.len() != 36
        || uuid.bytes().enumerate().any(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte != b'-'
            } else {
                !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte)
            }
        })
        || !uuid
            .bytes()
            .any(|byte| byte.is_ascii_hexdigit() && byte != b'0')
    {
        return Err("invalid selected filesystem UUID");
    }
    Ok(())
}
