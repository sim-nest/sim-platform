// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Canonical raw journal archives whose detached bytes re-enter the real verifier.

use super::{ENTRIES, INPUT_BYTES, Result, import, snapshot};
use import::{SnapshotObjectKind, SnapshotRecord};
use sim_codec_binary::{
    BinaryFrameLane, DecodeLimits, decode_canonical_located_tree_frame_with_limits, encode_frame,
};
use sim_kernel::{CodecId, ContentId, Datum, Expr, Symbol};
use sim_lib_journal::VerifiedSnapshot;
use sim_storage_port::{HostDirPort, NeverCancel};
use sim_table_fs::MemoryHostDirPort;
use std::{collections::BTreeSet, fs::File, sync::Arc};

const SCHEMA: &str = "native-journal-snapshot-archive-v1";
const RECORD: &str = "native-journal-snapshot-record-v1";

/// A metadata-faithful raw archive checked through the journal owner's verifier.
pub struct VerifiedJournalArchive {
    bytes: Vec<u8>,
    pub(super) records: Vec<SnapshotRecord>,
    snapshot: Option<VerifiedSnapshot>,
}

impl VerifiedJournalArchive {
    /// Returns the exact canonical archive frame.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the snapshot reconstructed from the archive's raw file bytes.
    ///
    /// `None` is the verified representation of an exact empty source root. It
    /// is distinct from a malformed or partially initialized journal and lets a
    /// reconciliation observer prove that a producer created no journal record.
    #[must_use]
    pub const fn snapshot(&self) -> Option<&VerifiedSnapshot> {
        self.snapshot.as_ref()
    }

    /// Reports whether the archived source was exactly one empty directory.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.snapshot.is_none()
    }

    /// Returns the archived source root device/inode pair.
    #[must_use]
    pub fn source_identity(&self) -> (u64, u64) {
        let root = &self.records[0];
        (root_device(root), root_inode(root))
    }

    /// Returns the number of raw filesystem objects, including the root.
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.records.len()
    }
}

// Root native identity is carried in the otherwise metadata-faithful record's
// path-independent mode fields by explicit archive fields, not inferred here.
fn root_device(record: &SnapshotRecord) -> u64 {
    record.device
}

fn root_inode(record: &SnapshotRecord) -> u64 {
    record.inode
}

/// Copies one selected stable journal into a bounded canonical raw archive.
///
/// The source is never mutated and no writer/lease is acquired. The returned
/// bytes include every raw regular-file byte and the exact observed metadata.
/// They are accepted only after the detached copy passes the existing journal
/// owner's `verified_snapshot` implementation.
///
/// # Errors
/// Refuses unstable, unsafe, corrupt or over-budget source trees. An exact
/// empty directory is retained as typed no-record evidence; a nonempty tree
/// must reconstruct through the journal owner's verifier.
pub fn archive_journal_snapshot(
    directory: &File,
    maximum_archive_bytes: usize,
) -> std::io::Result<VerifiedJournalArchive> {
    build(directory, maximum_archive_bytes).map_err(std::io::Error::other)
}

/// Strictly decodes a canonical raw archive and re-verifies its detached journal.
///
/// # Errors
/// Refuses malformed, noncanonical, unsafe, corrupt or over-budget archives.
pub fn verify_journal_snapshot_archive(
    bytes: &[u8],
    maximum_archive_bytes: usize,
) -> std::io::Result<VerifiedJournalArchive> {
    decode(bytes, maximum_archive_bytes).map_err(std::io::Error::other)
}

fn build(directory: &File, maximum: usize) -> Result<VerifiedJournalArchive> {
    if maximum == 0 {
        return Err("journal archive requires a nonzero output bound".into());
    }
    let imported = import::copy_snapshot_with_metadata(directory)?;
    let snapshot = if imported.records.len() == 1 {
        None
    } else {
        Some(snapshot(Arc::clone(&imported.port))?)
    };
    let datum = match &snapshot {
        Some(snapshot) => archive_datum(&imported.records, snapshot)?,
        None => empty_archive_datum(&imported.records)?,
    };
    let bytes = encode_frame(&Expr::from(datum))?.0;
    if bytes.len() > maximum {
        return Err("journal archive exceeds selected output bound".into());
    }
    Ok(VerifiedJournalArchive {
        bytes,
        records: imported.records,
        snapshot,
    })
}

fn empty_archive_datum(records: &[SnapshotRecord]) -> Result<Datum> {
    if records.len() != 1
        || !records[0].path.is_empty()
        || records[0].kind != SnapshotObjectKind::Directory
    {
        return Err("empty journal archive contains another object".into());
    }
    Ok(node(
        SCHEMA,
        vec![
            ("source-device", number(records[0].device)),
            ("source-inode", number(records[0].inode)),
            (
                "records",
                Datum::List(records.iter().map(record_datum).collect()),
            ),
            ("head", Datum::Nil),
            ("entries", number(0)),
            ("native-authority", Datum::Bool(false)),
            ("m5-qualified", Datum::Bool(false)),
        ],
    ))
}

pub(super) fn archive_datum(
    records: &[SnapshotRecord],
    snapshot: &VerifiedSnapshot,
) -> Result<Datum> {
    let head = snapshot.head().ok_or("archive journal head absent")?;
    Ok(node(
        SCHEMA,
        vec![
            ("source-device", number(records[0].device)),
            ("source-inode", number(records[0].inode)),
            (
                "records",
                Datum::List(records.iter().map(record_datum).collect()),
            ),
            ("head", content_id(&head.entry)),
            ("entries", number(snapshot.entries().len() as u64)),
            ("native-authority", Datum::Bool(false)),
            ("m5-qualified", Datum::Bool(false)),
        ],
    ))
}

fn record_datum(record: &SnapshotRecord) -> Datum {
    node(
        RECORD,
        vec![
            (
                "path",
                Datum::List(record.path.iter().cloned().map(Datum::String).collect()),
            ),
            (
                "kind",
                Datum::Symbol(Symbol::new(match record.kind {
                    SnapshotObjectKind::Directory => "directory",
                    SnapshotObjectKind::File => "file",
                })),
            ),
            ("device", number(record.device)),
            ("inode", number(record.inode)),
            ("mode", number(u64::from(record.mode))),
            ("uid", number(u64::from(record.uid))),
            ("gid", number(u64::from(record.gid))),
            ("links", number(record.links)),
            ("size", number(record.size)),
            ("mtime-seconds", signed(record.modified_seconds)),
            ("mtime-nanoseconds", signed(record.modified_nanoseconds)),
            ("ctime-seconds", signed(record.changed_seconds)),
            ("ctime-nanoseconds", signed(record.changed_nanoseconds)),
            ("bytes", Datum::Bytes(record.bytes.clone())),
        ],
    )
}

fn decode(bytes: &[u8], maximum: usize) -> Result<VerifiedJournalArchive> {
    if maximum == 0 || bytes.is_empty() || bytes.len() > maximum {
        return Err("journal archive is empty or exceeds selected input bound".into());
    }
    let (_, tree) = decode_canonical_located_tree_frame_with_limits(
        CodecId(0),
        bytes,
        BinaryFrameLane::Bare,
        DecodeLimits {
            max_frame_bytes: maximum,
            max_string_bytes: 4096,
            max_blob_bytes: INPUT_BYTES,
            max_table_entries: ENTRIES * 16,
            max_expr_nodes: ENTRIES * 20,
            max_depth: 16,
            max_trivia_items: 0,
        },
    )?;
    let datum = Datum::try_from(tree.expr)?;
    let fields = fields(
        &datum,
        SCHEMA,
        &[
            "source-device",
            "source-inode",
            "records",
            "head",
            "entries",
            "native-authority",
            "m5-qualified",
        ],
    )?;
    if field(fields, "native-authority")? != &Datum::Bool(false)
        || field(fields, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("journal archive carries an authority claim".into());
    }
    let Datum::List(values) = field(fields, "records")? else {
        return Err("journal archive records are not a list".into());
    };
    if values.is_empty() || values.len() > ENTRIES + 1 {
        return Err("journal archive record count differs".into());
    }
    let mut records = values
        .iter()
        .map(parse_record)
        .collect::<Result<Vec<_>>>()?;
    let root = records.first().ok_or("journal archive root absent")?;
    if !root.path.is_empty()
        || root.kind != SnapshotObjectKind::Directory
        || root.device != unsigned(field(fields, "source-device")?)?
        || root.inode != unsigned(field(fields, "source-inode")?)?
    {
        return Err("journal archive root identity differs".into());
    }
    require_order(&records)?;
    let port = Arc::new(MemoryHostDirPort::new(
        "historical-archive:diagnostic-only",
        INPUT_BYTES as u64,
    ));
    for record in records.iter().skip(1) {
        match record.kind {
            SnapshotObjectKind::Directory => port.create_dir(&record.path)?,
            SnapshotObjectKind::File => port.replace(&record.path, &record.bytes, &NeverCancel)?,
        }
    }
    let snapshot = if records.len() == 1 {
        if field(fields, "head")? != &Datum::Nil || unsigned(field(fields, "entries")?)? != 0 {
            return Err("empty archive carries a journal head or entry".into());
        }
        None
    } else {
        let snapshot = snapshot(port)?;
        let head = snapshot.head().ok_or("archive reconstructed head absent")?;
        if content_id(&head.entry) != *field(fields, "head")?
            || snapshot.entries().len() as u64 != unsigned(field(fields, "entries")?)?
        {
            return Err("archive raw bytes and semantic head differ".into());
        }
        Some(snapshot)
    };
    // Keep capacity owned by the returned records rather than any decoder tree.
    records.shrink_to_fit();
    Ok(VerifiedJournalArchive {
        bytes: bytes.to_vec(),
        records,
        snapshot,
    })
}

fn parse_record(value: &Datum) -> Result<SnapshotRecord> {
    let names = [
        "path",
        "kind",
        "device",
        "inode",
        "mode",
        "uid",
        "gid",
        "links",
        "size",
        "mtime-seconds",
        "mtime-nanoseconds",
        "ctime-seconds",
        "ctime-nanoseconds",
        "bytes",
    ];
    let values = fields(value, RECORD, &names)?;
    let Datum::List(parts) = field(values, "path")? else {
        return Err("journal archive path is not a list".into());
    };
    let path = parts
        .iter()
        .map(|part| match part {
            Datum::String(part)
                if !part.is_empty()
                    && part != "."
                    && part != ".."
                    && !part.contains('/')
                    && !part.contains('\0') =>
            {
                Ok(part.clone())
            }
            _ => Err("journal archive path component is unsafe".into()),
        })
        .collect::<Result<Vec<_>>>()?;
    if path.len() > super::DEPTH {
        return Err("journal archive path depth exceeds bound".into());
    }
    let kind = match field(values, "kind")? {
        Datum::Symbol(value) if value == &Symbol::new("directory") => SnapshotObjectKind::Directory,
        Datum::Symbol(value) if value == &Symbol::new("file") => SnapshotObjectKind::File,
        _ => return Err("journal archive object kind differs".into()),
    };
    let Datum::Bytes(bytes) = field(values, "bytes")? else {
        return Err("journal archive object bytes differ".into());
    };
    let size = unsigned(field(values, "size")?)?;
    if (kind == SnapshotObjectKind::Directory && !bytes.is_empty())
        || (kind == SnapshotObjectKind::File
            && (bytes.len() as u64 != size || size > super::FILE_BYTES as u64))
    {
        return Err("journal archive bytes and object metadata differ".into());
    }
    let mode = u32::try_from(unsigned(field(values, "mode")?)?)?;
    let uid = u32::try_from(unsigned(field(values, "uid")?)?)?;
    let gid = u32::try_from(unsigned(field(values, "gid")?)?)?;
    let links = unsigned(field(values, "links")?)?;
    let expected_mode = match kind {
        SnapshotObjectKind::Directory => 0o040_000,
        SnapshotObjectKind::File => 0o100_000,
    };
    if mode & 0o170_000 != expected_mode
        || links == 0
        || (kind == SnapshotObjectKind::File && links != 1)
    {
        return Err("journal archive link count differs".into());
    }
    let modified_nanoseconds = signed_value(field(values, "mtime-nanoseconds")?)?;
    let changed_nanoseconds = signed_value(field(values, "ctime-nanoseconds")?)?;
    if !(0..1_000_000_000).contains(&modified_nanoseconds)
        || !(0..1_000_000_000).contains(&changed_nanoseconds)
    {
        return Err("journal archive timestamp nanoseconds differ".into());
    }
    Ok(SnapshotRecord {
        path,
        kind,
        device: unsigned(field(values, "device")?)?,
        inode: unsigned(field(values, "inode")?)?,
        mode,
        uid,
        gid,
        links,
        size,
        modified_seconds: signed_value(field(values, "mtime-seconds")?)?,
        modified_nanoseconds,
        changed_seconds: signed_value(field(values, "ctime-seconds")?)?,
        changed_nanoseconds,
        bytes: bytes.clone(),
    })
}

fn require_order(records: &[SnapshotRecord]) -> Result<()> {
    let mut paths = BTreeSet::new();
    let mut identities = BTreeSet::new();
    let device = records[0].device;
    for (index, record) in records.iter().enumerate() {
        if (index > 0 && record.path.is_empty())
            || !paths.insert(record.path.clone())
            || record.device == 0
            || record.inode == 0
            || record.device != device
            || !identities.insert((record.device, record.inode))
            || (index > 0 && records[index - 1].path >= record.path)
            || (index > 0 && !paths.contains(&record.path[..record.path.len() - 1]))
        {
            return Err("journal archive paths are duplicate, reordered or orphaned".into());
        }
    }
    Ok(())
}

fn node(tag: &str, values: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", tag),
        fields: values
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

fn fields<'a>(value: &'a Datum, tag: &str, names: &[&str]) -> Result<&'a [(Symbol, Datum)]> {
    let Datum::Node {
        tag: actual,
        fields,
    } = value
    else {
        return Err("journal archive value is not a node".into());
    };
    if actual != &Symbol::qualified("local-check", tag) || fields.len() != names.len() {
        return Err("journal archive schema differs".into());
    }
    for name in names {
        field(fields, name)?;
    }
    Ok(fields)
}

fn field<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> Result<&'a Datum> {
    let mut matches = fields.iter().filter(|(key, _)| key == &Symbol::new(name));
    let value = &matches.next().ok_or("journal archive field absent")?.1;
    if matches.next().is_some() {
        return Err("journal archive field duplicated".into());
    }
    Ok(value)
}

fn number(value: u64) -> Datum {
    Datum::String(value.to_string())
}

fn signed(value: i64) -> Datum {
    Datum::String(value.to_string())
}

fn unsigned(value: &Datum) -> Result<u64> {
    let Datum::String(value) = value else {
        return Err("journal archive number is not text".into());
    };
    let parsed = value.parse::<u64>()?;
    if parsed.to_string() != *value {
        return Err("journal archive number is not canonical".into());
    }
    Ok(parsed)
}

fn signed_value(value: &Datum) -> Result<i64> {
    let Datum::String(value) = value else {
        return Err("journal archive signed number is not text".into());
    };
    let parsed = value.parse::<i64>()?;
    if parsed.to_string() != *value {
        return Err("journal archive signed number is not canonical".into());
    }
    Ok(parsed)
}

fn content_id(value: &ContentId) -> Datum {
    Datum::Vector(vec![
        Datum::Symbol(value.algorithm.clone()),
        Datum::Bytes(value.bytes.to_vec()),
    ])
}
