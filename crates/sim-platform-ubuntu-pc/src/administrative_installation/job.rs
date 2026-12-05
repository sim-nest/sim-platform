// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Decode the installed job in a copied operation-local specimen.
//! The content-pinned worker record binds every immutable resource to its manifest.

use super::{controller_selected_path, invalid};
use crate::boot_data;
use evidence_exec::{CommandSpec, LocalCheckRequest, ResourceAccess};
use sim_codec_binary::{
    BinaryFrameLane, DecodeLimits, decode_canonical_located_tree_frame_with_limits,
    decode_located_tree_frame_with_limits,
};
use sim_kernel::{CodecId, Datum};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
};
const JOB_BYTES: usize = 128 * 1024;
const MAXIMUM_MEASURED_TREE_ENTRIES: usize = 1024;
const MAXIMUM_MEASURED_TREE_BYTES: u64 = 1 << 30;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ReadOnlyTreeLimits {
    maximum_entries: usize,
    maximum_bytes: usize,
    custody: ReadOnlyTreeCustody,
    /// Measured custody only: SHA-256 of the exact admitted manifest.
    manifest_sha256: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadOnlyTreeCustody {
    /// Exact bytes retained and recompared by `PinnedBootTree`.
    Retained,
    /// Immutable objects measured once by `MeasuredImmutableTree`.
    Measured,
}

impl ReadOnlyTreeLimits {
    pub(crate) fn new(maximum_entries: usize, maximum_bytes: usize) -> io::Result<Self> {
        if maximum_entries == 0
            || maximum_entries > sim_platform_linux::MAXIMUM_PINNED_BOOT_TREE_ENTRIES
            || maximum_bytes == 0
            || maximum_bytes > sim_platform_linux::MAXIMUM_PINNED_BOOT_TREE_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "read-only tree limits exceed the protected hard maximum",
            ));
        }
        Ok(Self {
            maximum_entries,
            maximum_bytes,
            custody: ReadOnlyTreeCustody::Retained,
            manifest_sha256: None,
        })
    }

    pub(crate) fn measured_input(
        maximum_entries: usize,
        maximum_bytes: usize,
        manifest_sha256: [u8; 32],
    ) -> io::Result<Self> {
        if maximum_entries == 0
            || maximum_entries > MAXIMUM_MEASURED_TREE_ENTRIES
            || maximum_bytes == 0
            || u64::try_from(maximum_bytes)
                .map_or(true, |bytes| bytes > MAXIMUM_MEASURED_TREE_BYTES)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "measured tree limits exceed the measured hard maximum",
            ));
        }
        Ok(Self {
            maximum_entries,
            maximum_bytes,
            custody: ReadOnlyTreeCustody::Measured,
            manifest_sha256: Some(manifest_sha256),
        })
    }

    pub(crate) fn pinned_input(
        maximum_entries: usize,
        maximum_bytes: usize,
        manifest_sha256: [u8; 32],
    ) -> io::Result<Self> {
        let mut limits = Self::new(maximum_entries, maximum_bytes)?;
        limits.manifest_sha256 = Some(manifest_sha256);
        Ok(limits)
    }

    pub(crate) const fn custody(self) -> ReadOnlyTreeCustody {
        self.custody
    }

    pub(crate) const fn manifest_sha256(self) -> Option<[u8; 32]> {
        self.manifest_sha256
    }
}

#[derive(Clone)]
pub(crate) struct JobSelection {
    pub command: CommandSpec,
    pub request: LocalCheckRequest,
    pub bwrap: PathBuf,
    pub prlimit: PathBuf,
    pub program: PathBuf,
    pub sources: BTreeMap<String, PathBuf>,
    /// Exact finite retention ceilings for every immutable command resource.
    pub source_tree_limits: BTreeMap<String, ReadOnlyTreeLimits>,
    pub journal: PathBuf,
    pub uid: u32,
    pub lease_ms: u64,
    pub mode: JobMode,
    /// Pinned worker jobs only: the approved SHA-256 of the program bytes.
    /// Every read-only resource of such a job carries a manifest pin in
    /// `source_tree_limits`.
    pub program_sha256: Option<[u8; 32]>,
}

#[derive(Clone)]
pub(crate) enum JobMode {
    /// Version one retains its original one-shot loaded worker behavior.
    Worker,
    /// Version two carries opaque roadmap semantics and a separate journal.
    Roadmap { profile: Datum, journal: PathBuf },
}

impl JobSelection {
    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        let limits = DecodeLimits {
            max_frame_bytes: JOB_BYTES,
            max_expr_nodes: 4096,
            max_depth: 24,
            max_string_bytes: 4096,
            max_blob_bytes: 16 * 1024,
            max_table_entries: 256,
            max_trivia_items: 0,
        };
        let (_, tree) =
            decode_located_tree_frame_with_limits(CodecId(0), bytes, limits).map_err(data)?;
        let value = Datum::try_from(tree.expr).map_err(data)?;
        if matches!(&value, Datum::Node { tag, .. }
            if tag.as_qualified_str() == "local-check/native-administrative-job-v2"
                || tag.as_qualified_str() == "local-check/native-administrative-pinned-job-v1")
        {
            let (_, canonical) = decode_canonical_located_tree_frame_with_limits(
                CodecId(0),
                bytes,
                BinaryFrameLane::Bare,
                limits,
            )
            .map_err(data)?;
            let canonical = Datum::try_from(canonical.expr).map_err(data)?;
            if canonical.canonical_bytes().map_err(data)?
                != value.canonical_bytes().map_err(data)?
            {
                return Err(invalid("installed roadmap job canonical value differs"));
            }
        }
        Self::value(&value)
    }

    fn value(value: &Datum) -> io::Result<Self> {
        let (version, pinned, fields) = versioned_fields(value)?;
        let field = |name| boot_data::field(fields, name).map_err(data);
        let path = |name| -> io::Result<PathBuf> {
            let path = PathBuf::from(boot_data::string(field(name)?).map_err(data)?);
            controller_selected_path(&path)?;
            Ok(path)
        };
        let command = CommandSpec::from_datum(field("command")?).map_err(data)?;
        let request = LocalCheckRequest::from_datum(field("request")?).map_err(data)?;
        command.sandbox_request().map_err(data)?;
        // An installed interpreter runs owner script bytes only: its script
        // must be proven against a pinned owner manifest before release, so
        // no installed command can carry unproven (interpolated) text.
        if matches!(
            command.invocation(),
            evidence_exec::CommandInvocation::Interpreter { .. }
        ) && command.manifest().is_none()
        {
            return Err(invalid(
                "installed interpreter command is not bound to an owner manifest",
            ));
        }
        if request.command() != command.id() || request.network_grant().is_some() {
            return Err(invalid(
                "installed native request differs from its closed command",
            ));
        }
        loader_environment(&command)?;
        let sources = source_mappings(field("sources")?, &command)?;
        let source_tree_limits = if pinned {
            input_pins(field("input-pins")?, &command)?
        } else {
            BTreeMap::new()
        };
        let uid = u32::try_from(boot_data::number(field("uid")?).map_err(data)?).map_err(data)?;
        let lease_ms = boot_data::number(field("lease-ms")?).map_err(data)?;
        if uid == 0 || uid == u32::MAX || !(1..=90_000).contains(&lease_ms) {
            return Err(invalid("native job identity or lease is not finite"));
        }
        let journal = path("journal")?;
        let mode = if version == 1 {
            JobMode::Worker
        } else {
            let profile = field("roadmap-profile")?.clone();
            if profile == Datum::Nil || profile.canonical_bytes().map_err(data)?.len() > 64 * 1024 {
                return Err(invalid("installed roadmap profile is empty or oversized"));
            }
            profile.content_id().map_err(data)?;
            let roadmap_journal = path("roadmap-journal")?;
            if overlapping(&journal, &roadmap_journal)
                || sources
                    .values()
                    .any(|source| overlapping(source, &roadmap_journal))
            {
                return Err(invalid(
                    "roadmap journal overlaps operation journal or payload resources",
                ));
            }
            JobMode::Roadmap {
                profile,
                journal: roadmap_journal,
            }
        };
        Ok(Self {
            command,
            request,
            sources,
            source_tree_limits,
            uid,
            lease_ms,
            bwrap: path("bwrap")?,
            prlimit: path("prlimit")?,
            program: path("program")?,
            journal,
            mode,
            program_sha256: if pinned {
                Some(sha256_pin(field("program-sha256")?, "program")?)
            } else {
                None
            },
        })
    }
}

fn source_mappings(value: &Datum, command: &CommandSpec) -> io::Result<BTreeMap<String, PathBuf>> {
    let Datum::Vector(mappings) = value else {
        return Err(invalid("native source mappings are not a vector"));
    };
    if mappings.is_empty() || mappings.len() > 16 {
        return Err(invalid("native source mapping count exceeds bounds"));
    }
    let mut sources = BTreeMap::new();
    for mapping in mappings {
        let Datum::Vector(pair) = mapping else {
            return Err(invalid("native mapping is not a pair"));
        };
        let [name, path] = pair.as_slice() else {
            return Err(invalid("native mapping arity differs"));
        };
        let name = boot_data::string(name).map_err(data)?;
        let path = PathBuf::from(boot_data::string(path).map_err(data)?);
        controller_selected_path(&path)?;
        if name.is_empty() || name.contains('\0') || sources.insert(name.to_owned(), path).is_some()
        {
            return Err(invalid("native source mapping is empty or ambiguous"));
        }
    }
    let command_sources = command
        .resources()
        .iter()
        .map(|resource| resource.source.as_str())
        .collect::<BTreeSet<_>>();
    if command_sources != sources.keys().map(String::as_str).collect::<BTreeSet<_>>() {
        return Err(invalid(
            "native source mappings differ from command resources",
        ));
    }
    Ok(sources)
}

fn loader_environment(command: &CommandSpec) -> io::Result<()> {
    let read_only = command
        .resources()
        .iter()
        .filter(|resource| resource.access == ResourceAccess::ReadOnly)
        .map(|resource| Path::new(&resource.guest_path))
        .collect::<Vec<_>>();
    for (name, value) in command.environment().iter() {
        if !name.starts_with("LD_") {
            continue;
        }
        let evidence_exec::BindingValue::Literal(value) = value else {
            return Err(invalid("installed loader binding is not a literal"));
        };
        if name != "LD_LIBRARY_PATH"
            || value.is_empty()
            || value.split(':').any(|entry| {
                let entry = Path::new(entry);
                controller_selected_path(entry).is_err()
                    || !read_only.iter().any(|root| entry.starts_with(root))
            })
        {
            return Err(invalid(
                "installed loader binding is not a read-only resource library path",
            ));
        }
    }
    Ok(())
}

fn sha256_pin(value: &Datum, what: &'static str) -> io::Result<[u8; 32]> {
    let Datum::Bytes(bytes) = value else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("native {what} pin is not bytes"),
        ));
    };
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("native {what} pin is not SHA-256"),
        )
    })
}

fn input_pins(
    value: &Datum,
    command: &CommandSpec,
) -> io::Result<BTreeMap<String, ReadOnlyTreeLimits>> {
    let Datum::Vector(values) = value else {
        return Err(invalid("native input pins are not a vector"));
    };
    if values.len() > 16 {
        return Err(invalid("native input pin count exceeds bounds"));
    }
    let immutable_sources = command
        .resources()
        .iter()
        .filter(|resource| resource.access == ResourceAccess::ReadOnly)
        .map(|resource| resource.source.as_str())
        .collect::<BTreeSet<_>>();
    let mut selected = BTreeMap::new();
    for value in values {
        let Datum::Vector(parts) = value else {
            return Err(invalid("native input pin is not a vector"));
        };
        let [source, custody, maximum_entries, maximum_bytes, manifest] = parts.as_slice() else {
            return Err(invalid("native input pin arity differs"));
        };
        let source = boot_data::string(source).map_err(data)?.to_owned();
        if !immutable_sources.contains(source.as_str()) {
            return Err(invalid(
                "native input pin is not an immutable command resource",
            ));
        }
        let maximum_entries =
            usize::try_from(boot_data::number(maximum_entries).map_err(data)?).map_err(data)?;
        let maximum_bytes =
            usize::try_from(boot_data::number(maximum_bytes).map_err(data)?).map_err(data)?;
        let manifest = sha256_pin(manifest, "input manifest")?;
        let limits = match boot_data::string(custody).map_err(data)? {
            "retained" => {
                ReadOnlyTreeLimits::pinned_input(maximum_entries, maximum_bytes, manifest)?
            }
            "measured" => {
                ReadOnlyTreeLimits::measured_input(maximum_entries, maximum_bytes, manifest)?
            }
            _ => return Err(invalid("native input pin custody is unknown")),
        };
        if selected.insert(source, limits).is_some() {
            return Err(invalid("native input pin is ambiguous"));
        }
    }
    if selected.keys().map(String::as_str).collect::<BTreeSet<_>>() != immutable_sources {
        return Err(invalid(
            "native input pins differ from the immutable command resources",
        ));
    }
    Ok(selected)
}

pub(super) fn overlapping(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::other(error.into())
}

type JobFields<'a> = &'a [(sim_kernel::Symbol, Datum)];
fn versioned_fields(value: &Datum) -> io::Result<(u8, bool, JobFields<'_>)> {
    if let Datum::Node { tag, .. } = value
        && tag.as_qualified_str() == "local-check/native-administrative-pinned-job-v1"
    {
        return boot_data::fields(value, "native-administrative-pinned-job-v1", 11)
            .map(|fields| (1, true, fields))
            .map_err(data);
    }
    let (version, schema, count) = match value {
        Datum::Node { tag, .. }
            if tag.as_qualified_str() == "local-check/native-administrative-job-v1" =>
        {
            (1, "native-administrative-job-v1", 9)
        }
        Datum::Node { tag, .. }
            if tag.as_qualified_str() == "local-check/native-administrative-job-v2" =>
        {
            (2, "native-administrative-job-v2", 11)
        }
        _ => return Err(invalid("installed native job schema differs")),
    };
    boot_data::fields(value, schema, count)
        .map(|fields| (version, false, fields))
        .map_err(data)
}
