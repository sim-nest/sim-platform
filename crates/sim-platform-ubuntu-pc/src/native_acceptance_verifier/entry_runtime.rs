// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `entry-runtime` value of `native-prepared-images-v2`.
//!
//! A prepared entry image is either explicitly plain
//! (`local-check/entry-runtime-plain-v1`) or pinned
//! (`local-check/entry-runtime-pinned-v1`); the field is never absent. A pinned
//! value is re-derived here, not trusted: `RID` and `D` are recomputed from the
//! four member digests through [`PinnedRuntimePlan`], the canonical runtime and
//! the guest mount observation must agree with them and with the entry image
//! digest, and the observed guest mount flags must be exactly read-only,
//! `nosuid`, `nodev`, executable and private. The boundary is written in
//! `docs/sandbox-pinned-runtime-mount.md`.

use sim_kernel::{Datum, Symbol};
use sim_platform_linux::{PINNED_RUNTIME_INTERPRETER, PINNED_RUNTIME_LIBRARIES, PinnedRuntimePlan};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const ATTR_RDONLY: u64 = 0x1;
const ATTR_NOSUID: u64 = 0x2;
const ATTR_NODEV: u64 = 0x4;
const ATTR_NOEXEC: u64 = 0x8;
const ATTR_ATIME: u64 = 0x10 | 0x20 | 0x80;
const PROPAGATION_PRIVATE: u64 = 1 << 18;

/// What a prepared entry image declared about the pinned runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedEntryRuntime {
    /// An explicit non-pinned image.
    Plain,
    /// A pinned image, with its re-derived runtime identity.
    Pinned {
        /// The re-derived `RID`.
        rid: String,
        /// The exact `name-sorted HEX  NAME\n` lines the `RID` hashes.
        sealed_lines: String,
        /// The entry image digest the runtime was bound to.
        image_sha256: [u8; 32],
        /// Device and inode of `D` itself, from the descriptor actually
        /// mounted (never re-read by path). Evidence only: creation of `D` is
        /// proved by the runner's create-new custody under the single-root-actor
        /// model, and nothing here claims it.
        directory_object: (u64, u64),
    },
}

fn differs(role: &str) -> Box<dyn std::error::Error + Send + Sync> {
    format!("prepared entry runtime {role} differs").into()
}

fn node<'a>(
    value: &'a Datum,
    namespace: &str,
    tag: &str,
    names: &[&str],
) -> Result<&'a [(Symbol, Datum)]> {
    let Datum::Node {
        tag: actual,
        fields,
    } = value
    else {
        return Err(differs("node"));
    };
    if actual != &Symbol::qualified(namespace, tag) || fields.len() != names.len() {
        return Err(differs("schema"));
    }
    for name in names {
        if fields
            .iter()
            .filter(|(key, _)| key == &Symbol::new(*name))
            .count()
            != 1
        {
            return Err(differs("schema"));
        }
    }
    Ok(fields)
}

fn field<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> Result<&'a Datum> {
    fields
        .iter()
        .find(|(key, _)| key == &Symbol::new(name))
        .map(|(_, value)| value)
        .ok_or_else(|| differs(name))
}

fn text<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> Result<&'a str> {
    match field(fields, name)? {
        Datum::String(value) => Ok(value),
        _ => Err(differs(name)),
    }
}

/// Canonical decimal: `0`, or digits with no sign, no leading zero and no
/// whitespace, that fit in a `u64`.
fn canonical_decimal(text: &str) -> Result<u64> {
    if text != "0" && (text.is_empty() || text.starts_with('0'))
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(differs("decimal"));
    }
    text.parse().map_err(|_| differs("decimal"))
}

fn number(fields: &[(Symbol, Datum)], name: &str) -> Result<u64> {
    canonical_decimal(text(fields, name)?).map_err(|_| differs(name))
}

/// One kernel object identity, `[st_dev st_ino]`, each in canonical decimal.
fn object_pair(value: &Datum) -> Result<(u64, u64)> {
    let Datum::Vector(parts) = value else {
        return Err(differs("object"));
    };
    match parts.as_slice() {
        [Datum::String(device), Datum::String(inode)] => Ok((
            canonical_decimal(device).map_err(|_| differs("object"))?,
            canonical_decimal(inode).map_err(|_| differs("object"))?,
        )),
        _ => Err(differs("object")),
    }
}

/// Validates the `entry-runtime` field of one prepared-images record whose
/// entry image digest is `entry`, and returns what it declares.
///
/// # Errors
/// Refuses an absent, malformed, inconsistent or non-exact value.
pub(crate) fn require_entry_runtime(value: &Datum, entry: &Datum) -> Result<PreparedEntryRuntime> {
    use std::fmt::Write as _;

    // The entry image digest is a 32-byte SHA-256 in every record, plain or
    // pinned: it is validated before the value is branched on.
    let Datum::Bytes(entry) = entry else {
        return Err(differs("entry image digest"));
    };
    let entry: [u8; 32] = entry
        .as_slice()
        .try_into()
        .map_err(|_| differs("entry image digest"))?;
    if value == &Datum::Symbol(Symbol::qualified("local-check", "entry-runtime-plain-v1")) {
        return Ok(PreparedEntryRuntime::Plain);
    }
    let pinned = node(
        value,
        "local-check",
        "entry-runtime-pinned-v1",
        &[
            "runtime",
            "rid",
            "directory",
            "members",
            "source-directory",
            "source-members",
            "guest",
        ],
    )?;
    // The members re-derive RID and D; nothing else is trusted.
    let Datum::Vector(members) = field(pinned, "members")? else {
        return Err(differs("members"));
    };
    let mut lines = Vec::new();
    let mut names = Vec::new();
    for member in members {
        let Datum::Vector(parts) = member else {
            return Err(differs("members"));
        };
        let [Datum::String(name), Datum::Bytes(digest)] = parts.as_slice() else {
            return Err(differs("members"));
        };
        if digest.len() != 32 {
            return Err(differs("members"));
        }
        let mut line = String::with_capacity(66 + name.len());
        for byte in digest {
            write!(line, "{byte:02x}").expect("writing to a String succeeds");
        }
        line.push_str("  ");
        line.push_str(name);
        lines.push(line);
        names.push(name.as_str());
    }
    let mut expected = std::iter::once(PINNED_RUNTIME_INTERPRETER)
        .chain(PINNED_RUNTIME_LIBRARIES)
        .collect::<Vec<_>>();
    expected.sort_unstable();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    if names != sorted || sorted != expected {
        return Err(differs("members"));
    }
    let plan = PinnedRuntimePlan::from_sealed_lines(&lines).map_err(|_| differs("members"))?;
    if text(pinned, "rid")? != plan.rid()
        || text(pinned, "directory")? != plan.directory().display().to_string()
    {
        return Err(differs("content address"));
    }
    // The canonical runtime record is byte-equal to the one the writer builds
    // from the re-derived plan and the entry image digest, closure included.
    plan.require_runtime_datum(field(pinned, "runtime")?, entry)
        .map_err(|_| differs("canonical runtime"))?;
    require_guest_mount(pinned, &plan)?;
    let Datum::Vector(rows) = field(pinned, "source-members")? else {
        return Err(differs("source members"));
    };
    let source_names = rows
        .iter()
        .map(|row| match row {
            Datum::Vector(parts) => match parts.as_slice() {
                [Datum::String(name), object] => object_pair(object).map(|_| name.as_str()),
                _ => Err(differs("source members")),
            },
            _ => Err(differs("source members")),
        })
        .collect::<Result<Vec<_>>>()?;
    let mut source_sorted = source_names.clone();
    source_sorted.sort_unstable();
    if source_sorted != expected {
        return Err(differs("source members"));
    }
    let directory_object = object_pair(field(pinned, "source-directory")?)?;
    Ok(PreparedEntryRuntime::Pinned {
        rid: plan.rid().to_owned(),
        sealed_lines: plan.sealed_lines(),
        image_sha256: entry,
        directory_object,
    })
}

fn require_guest_mount(pinned: &[(Symbol, Datum)], plan: &PinnedRuntimePlan) -> Result<()> {
    // The observed guest mount is exactly the closed shape.
    let guest = node(
        field(pinned, "guest")?,
        "platform",
        "pinned-guest-runtime-mount-v1",
        &[
            "point",
            "mount-id",
            "namespace-id",
            "attributes",
            "propagation",
            "peer-group",
            "master",
            "directory",
            "members",
        ],
    )?;
    number(guest, "namespace-id")?;
    let attributes = number(guest, "attributes")?;
    if text(guest, "point")? != plan.directory().display().to_string()
        || attributes & ATTR_RDONLY == 0
        || attributes & ATTR_NOSUID == 0
        || attributes & ATTR_NODEV == 0
        || attributes & ATTR_NOEXEC != 0
        || attributes & !ATTR_ATIME != ATTR_RDONLY | ATTR_NOSUID | ATTR_NODEV
        || number(guest, "propagation")? != PROPAGATION_PRIVATE
        || number(guest, "peer-group")? != 0
        || number(guest, "master")? != 0
        || number(guest, "mount-id")? == 0
    {
        return Err(differs("guest mount"));
    }
    // The guest observed exactly the retained source objects.
    if object_pair(field(guest, "directory")?)? != object_pair(field(pinned, "source-directory")?)?
        || field(guest, "members")? != field(pinned, "source-members")?
    {
        return Err(differs("guest objects"));
    }
    Ok(())
}

/// Extracts the prepared-images record of one verified operation-local binding:
/// `measured-images.entry` of `verified-operation-local-binding-v1`.
///
/// # Errors
/// Refuses another shape.
pub(crate) fn prepared_images_of(binding: &Datum) -> Result<&Datum> {
    let binding = node_any(binding, "verified-operation-local-binding-v1")?;
    let measured = node_any(
        field(binding, "measured-images")?,
        "verified-native-images-v1",
    )?;
    field(measured, "entry")
}

/// The declared entry runtime of one prepared-images record.
///
/// # Errors
/// Refuses a record that is not `native-prepared-images-v2` or whose
/// `entry-runtime` is absent or invalid.
pub(crate) fn prepared_entry_runtime(images: &Datum) -> Result<PreparedEntryRuntime> {
    let fields = node_any(images, "native-prepared-images-v2")?;
    require_entry_runtime(field(fields, "entry-runtime")?, field(fields, "entry")?)
}

fn node_any<'a>(value: &'a Datum, tag: &str) -> Result<&'a [(Symbol, Datum)]> {
    match value {
        Datum::Node {
            tag: actual,
            fields,
        } if actual == &Symbol::qualified("local-check", tag) => Ok(fields),
        _ => Err(differs("record")),
    }
}

/// Requires a prepared entry runtime to be exactly the service-start plan's
/// pinned runtime: a plan that claims the pinned closure cannot be joined to a
/// plain image or another runtime, and its `sim` digest must be the image that
/// ran.
///
/// # Errors
/// Refuses a plain image, another `RID` or member set, or another image.
pub(crate) fn join_plan_runtime(
    prepared: &PreparedEntryRuntime,
    plan: &PinnedRuntimePlan,
    sim_sha256: &[u8; 32],
) -> Result<()> {
    match prepared {
        PreparedEntryRuntime::Pinned {
            rid,
            sealed_lines,
            image_sha256,
            ..
        } if rid == plan.rid()
            && *sealed_lines == plan.sealed_lines()
            && image_sha256 == sim_sha256 =>
        {
            Ok(())
        }
        _ => {
            Err("the sandbox entry runtime is not the service-start plan's runtime-tree.sim".into())
        }
    }
}

/// What one batch expects of every role's entry runtime: the sealed
/// MANIFEST's `sim` digest and the runtime identifier derived from the sealed
/// member digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedBatchRuntime {
    sim_sha256: [u8; 32],
    rid: String,
}

impl ExpectedBatchRuntime {
    /// Parses the sealed `sim` SHA-256 (64 lowercase hex digits) and `RID`
    /// (16 lowercase hex digits).
    ///
    /// # Errors
    /// Refuses another shape.
    pub fn parse(sim_sha256: &str, rid: &str) -> std::io::Result<Self> {
        let hex = |text: &str, width: usize| {
            text.len() == width
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        if !hex(sim_sha256, 64) || !hex(rid, 16) {
            return Err(std::io::Error::other(
                "expected batch runtime is not a sha256 and a 16-digit RID in lowercase hex",
            ));
        }
        let mut digest = [0_u8; 32];
        for (index, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&sim_sha256[index * 2..index * 2 + 2], 16)
                .map_err(std::io::Error::other)?;
        }
        Ok(Self {
            sim_sha256: digest,
            rid: rid.to_owned(),
        })
    }
}

/// The recorded pinned entry runtime of one verified specimen. The identities
/// are evidence only: creation of the runtime directory is proved by the
/// runner's create-new custody under the single-root-actor model, and nothing
/// here compares them with a custody record or claims creation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedEntryRuntime {
    /// The runtime identifier.
    pub rid: String,
    /// The entry image digest.
    pub image_sha256: [u8; 32],
    /// Device and inode of `D`, from the descriptor that was mounted (evidence).
    pub directory_device: u64,
    /// Inode of `D`.
    pub directory_inode: u64,
}

/// The pinned entry runtime a verified specimen recorded.
///
/// # Errors
/// Refuses a plain record (the caller asked for a pinned image) or any record
/// that is not exactly `native-prepared-images-v2` with a valid entry runtime.
pub fn recorded_entry_runtime(
    specimen: &crate::VerifiedNativeAcceptance,
) -> std::io::Result<RecordedEntryRuntime> {
    let images = prepared_images_of(specimen.operation_local_binding().canonical_datum())
        .map_err(std::io::Error::other)?;
    recorded_from_prepared(prepared_entry_runtime(images).map_err(std::io::Error::other)?)
}

/// The recorded runtime of one parsed `entry-runtime` value; a plain value is
/// refused.
fn recorded_from_prepared(prepared: PreparedEntryRuntime) -> std::io::Result<RecordedEntryRuntime> {
    match prepared {
        PreparedEntryRuntime::Pinned {
            rid,
            image_sha256,
            directory_object,
            ..
        } => Ok(RecordedEntryRuntime {
            rid,
            image_sha256,
            directory_device: directory_object.0,
            directory_inode: directory_object.1,
        }),
        PreparedEntryRuntime::Plain => Err(std::io::Error::other(
            "the specimen recorded a plain entry image, not the pinned runtime",
        )),
    }
}

impl ExpectedBatchRuntime {
    /// Requires one recorded entry runtime to be exactly the batch's: the same
    /// `RID` and the same `sim` digest.
    ///
    /// # Errors
    /// Refuses another `RID` or image.
    pub fn require(&self, recorded: &RecordedEntryRuntime) -> std::io::Result<()> {
        if recorded.rid != self.rid || recorded.image_sha256 != self.sim_sha256 {
            return Err(std::io::Error::other(
                "the specimen's entry runtime is not the batch's expected runtime and sim image",
            ));
        }
        Ok(())
    }
}

/// Requires one specimen's recorded entry runtime to be exactly the batch's:
/// pinned, the same `RID`, the same `sim` digest. A plain or different record
/// refuses composition.
///
/// # Errors
/// Refuses a plain record, another `RID` or another image.
pub fn require_batch_entry_runtime(
    specimen: &crate::VerifiedNativeAcceptance,
    expected: &ExpectedBatchRuntime,
) -> std::io::Result<()> {
    expected.require(&recorded_entry_runtime(specimen)?)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod tests;
