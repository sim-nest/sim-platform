// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exact protected service-start plan; data never grants manager authority.

use crate::boot_data;
use sim_codec_binary::{
    BinaryFrameLane, DecodeLimits, decode_canonical_located_tree_frame_with_limits,
};
use sim_kernel::{CodecId, ContentId, Datum, Symbol};
use std::{collections::BTreeSet, io, path::PathBuf};

pub(super) const PLAN_BYTES: usize = 256 * 1024;

#[derive(Clone)]
pub(super) struct SelectedInput {
    pub role: String,
    pub path: PathBuf,
    pub digest: [u8; 32],
}

#[derive(Clone)]
pub(super) struct Selection {
    pub canonical: Datum,
    pub identity: ContentId,
    pub unit: String,
    pub boot_id: String,
    pub manager_endpoint: PathBuf,
    pub provider_endpoint: PathBuf,
    pub journal: PathBuf,
    pub journal_identity: sim_platform_linux::KernelObjectIdentity,
    pub uid: u32,
    pub gid: u32,
    #[cfg(any(test, feature = "test-support"))]
    pub timeout_ms: u64,
    pub inputs: Vec<SelectedInput>,
    /// The one manager-owned unit whose live invocation may connect.
    #[cfg(any(test, feature = "test-support"))]
    pub client_unit: String,
    /// The root-owned provider unit the client is ordered after and requires.
    #[cfg(any(test, feature = "test-support"))]
    pub provider_unit: String,
    /// Create-or-append output of the client's terminal formatter.
    #[cfg(any(test, feature = "test-support"))]
    pub client_log: PathBuf,
}

impl Selection {
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let (_, tree) = decode_canonical_located_tree_frame_with_limits(
            CodecId(0),
            bytes,
            BinaryFrameLane::Bare,
            DecodeLimits {
                max_frame_bytes: PLAN_BYTES,
                max_string_bytes: 4096,
                max_blob_bytes: 0,
                max_table_entries: 512,
                max_expr_nodes: 2048,
                max_depth: 8,
                max_trivia_items: 0,
            },
        )
        .map_err(io::Error::other)?;
        let canonical = Datum::try_from(tree.expr).map_err(io::Error::other)?;
        Self::from_canonical(canonical)
    }

    fn from_canonical(canonical: Datum) -> io::Result<Self> {
        let fields = boot_data::fields(&canonical, "system-service-start-v2", 16)
            .map_err(io::Error::other)?;
        let value = |name| boot_data::field(fields, name).map_err(io::Error::other);
        let string = |name| -> io::Result<String> {
            Ok(boot_data::string(value(name)?)
                .map_err(io::Error::other)?
                .into())
        };
        let path = |name| -> io::Result<PathBuf> {
            let path = PathBuf::from(string(name)?);
            canonical_absolute_path(&path)?;
            Ok(path)
        };
        let number = |name| boot_data::number(value(name)?).map_err(io::Error::other);
        let unit = string("unit")?;
        super::super::service_custody::wire::unit_name(&unit)?;
        let boot_id = string("boot-id")?;
        super::super::service_custody::wire::boot_id(&boot_id)?;
        let uid = u32::try_from(number("uid")?)
            .map_err(|_| invalid("service-start UID exceeds native range"))?;
        let gid = u32::try_from(number("gid")?)
            .map_err(|_| invalid("service-start GID exceeds native range"))?;
        if [uid, gid].iter().any(|id| *id == 0 || *id == u32::MAX) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let timeout_ms = number("timeout-ms")?;
        if !(1..=120_000).contains(&timeout_ms) {
            return Err(invalid("service-start deadline is not finite"));
        }
        let inputs = selected_inputs(value("inputs")?)?;
        let systemctl = path("systemctl")?;
        let unit_file = path("unit-file")?;
        if inputs
            .iter()
            .find(|input| input.role == "systemctl")
            .is_none_or(|input| input.path != systemctl)
            || inputs
                .iter()
                .find(|input| input.role == "unit-file")
                .is_none_or(|input| input.path != unit_file)
        {
            return Err(invalid("service-start distinguished inputs differ"));
        }
        let client_unit = string("client-unit")?;
        super::super::service_custody::wire::unit_name(&client_unit)?;
        let provider_unit = string("provider-unit")?;
        super::super::service_custody::wire::unit_name(&provider_unit)?;
        // The client unit is the manager-owned peer selection. It must never
        // name the provider (which would admit the provider's own process as
        // its peer) or the target the provider starts.
        // A template instance loads another fragment; the client fragment must
        // be exactly `/etc/systemd/system/<client-unit>`.
        if client_unit.contains('@')
            || client_unit == provider_unit
            || client_unit == unit
            || provider_unit == unit
        {
            return Err(invalid(
                "service-start client, provider and target units alias",
            ));
        }
        let client_log = path("client-log")?;
        if inputs.iter().any(|input| input.path == client_log) {
            return Err(invalid("service-start client log aliases a selected input"));
        }
        let identity = canonical.content_id().map_err(io::Error::other)?;
        let manager_endpoint = path("manager-endpoint")?;
        let provider_endpoint = path("provider-endpoint")?;
        let journal = path("journal")?;
        let journal_identity = sim_platform_linux::KernelObjectIdentity {
            device: number("journal-device")?,
            inode: number("journal-inode")?,
        };
        if journal_identity.device == 0 || journal_identity.inode == 0 {
            return Err(invalid("service-start journal identity is absent"));
        }
        if [&manager_endpoint, &provider_endpoint, &journal].contains(&&client_log) {
            return Err(invalid(
                "service-start client log aliases a selected endpoint",
            ));
        }
        Ok(Self {
            canonical,
            identity,
            unit,
            boot_id,
            manager_endpoint,
            provider_endpoint,
            journal,
            journal_identity,
            uid,
            gid,
            #[cfg(any(test, feature = "test-support"))]
            timeout_ms,
            inputs,
            #[cfg(any(test, feature = "test-support"))]
            client_unit,
            #[cfg(any(test, feature = "test-support"))]
            provider_unit,
            #[cfg(any(test, feature = "test-support"))]
            client_log,
        })
    }

    /// The only fragment the manager may load for the selected client unit.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn client_unit_fragment(&self) -> PathBuf {
        PathBuf::from("/etc/systemd/system").join(&self.client_unit)
    }

    pub(super) fn input(&self, role: &str) -> io::Result<&SelectedInput> {
        self.inputs
            .iter()
            .find(|input| input.role == role)
            .ok_or_else(|| invalid("service-start required input is absent"))
    }

    pub(super) fn fence_path(&self) -> PathBuf {
        PathBuf::from(format!("/etc/sim/service-start/{}.fence", self.unit))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn validate_fence(&self, bytes: &[u8]) -> io::Result<()> {
        let (_, tree) = decode_canonical_located_tree_frame_with_limits(
            CodecId(0),
            bytes,
            BinaryFrameLane::Bare,
            DecodeLimits {
                max_frame_bytes: 8 * 1024,
                max_string_bytes: 4096,
                max_blob_bytes: 64,
                max_table_entries: 8,
                max_expr_nodes: 32,
                max_depth: 4,
                max_trivia_items: 0,
            },
        )
        .map_err(io::Error::other)?;
        let actual = Datum::try_from(tree.expr).map_err(io::Error::other)?;
        if actual != self.fence_datum() {
            return Err(invalid("service-start unit fence selects another plan"));
        }
        Ok(())
    }

    pub(super) fn fence_datum(&self) -> Datum {
        boot_data::node(
            "system-service-start-fence-v1",
            vec![
                (
                    "plan",
                    Datum::Node {
                        tag: Symbol::qualified("platform", "content-id-v1"),
                        fields: vec![
                            (
                                Symbol::new("algorithm"),
                                Datum::Symbol(self.identity.algorithm.clone()),
                            ),
                            (
                                Symbol::new("digest"),
                                Datum::Bytes(self.identity.bytes.to_vec()),
                            ),
                        ],
                    },
                ),
                ("unit", Datum::String(self.unit.clone())),
            ],
        )
    }
}

fn selected_inputs(value: &Datum) -> io::Result<Vec<SelectedInput>> {
    let Datum::Vector(rows) = value else {
        return Err(invalid("service-start input closure is not a vector"));
    };
    if !(10..=72).contains(&rows.len()) {
        return Err(invalid("service-start input closure has an invalid bound"));
    }
    let mut roles = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut inputs = Vec::with_capacity(rows.len());
    let mut previous_role: Option<String> = None;
    for row in rows {
        let fields =
            boot_data::fields(row, "system-service-start-input-v1", 3).map_err(io::Error::other)?;
        let role = boot_data::string(boot_data::field(fields, "role").map_err(io::Error::other)?)
            .map_err(io::Error::other)?
            .to_owned();
        if role.is_empty()
            || role.len() > 64
            || !role
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || previous_role
                .as_ref()
                .is_some_and(|previous| previous >= &role)
            || !roles.insert(role.clone())
        {
            return Err(invalid("service-start input role is invalid or duplicate"));
        }
        let input_path = PathBuf::from(
            boot_data::string(boot_data::field(fields, "path").map_err(io::Error::other)?)
                .map_err(io::Error::other)?,
        );
        canonical_absolute_path(&input_path)?;
        if !paths.insert(input_path.clone()) {
            return Err(invalid("service-start input path is invalid or duplicate"));
        }
        let digest = decode_digest(
            boot_data::string(boot_data::field(fields, "sha256").map_err(io::Error::other)?)
                .map_err(io::Error::other)?,
        )?;
        inputs.push(SelectedInput {
            role: role.clone(),
            path: input_path,
            digest,
        });
        previous_role = Some(role);
    }
    for required in [
        "unit-file",
        "systemctl",
        "installation",
        "startup",
        "job",
        "sim",
        "client-image",
        "program",
        "runtime-interpreter",
    ] {
        if !roles.contains(required) {
            return Err(invalid("service-start input closure is incomplete"));
        }
    }
    let runtime_libraries = inputs
        .iter()
        .filter(|input| input.role.starts_with("runtime-library-"))
        .collect::<Vec<_>>();
    if runtime_libraries.is_empty()
        || runtime_libraries
            .iter()
            .enumerate()
            .any(|(index, input)| input.role != format!("runtime-library-{index:04}"))
    {
        return Err(invalid(
            "service-start runtime library closure is absent or noncanonical",
        ));
    }
    Ok(inputs)
}

fn decode_digest(value: &str) -> io::Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("service-start SHA256 is invalid"));
    }
    let mut digest = [0_u8; 32];
    for (output, pair) in digest.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *output = u8::from_str_radix(
            std::str::from_utf8(pair).map_err(|_| invalid("service-start SHA256 is invalid"))?,
            16,
        )
        .map_err(|_| invalid("service-start SHA256 is invalid"))?;
    }
    Ok(digest)
}

fn canonical_absolute_path(path: &std::path::Path) -> io::Result<()> {
    let normalized = path.components().collect::<PathBuf>();
    if !path.is_absolute() || normalized.as_os_str() != path.as_os_str() {
        return Err(invalid(
            "service-start paths must have one canonical absolute spelling",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) mod tests;
