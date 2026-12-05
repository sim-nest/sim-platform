// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Bounded descriptor-relative copying; this module never mutates the source.

use super::{DEPTH, ENTRIES, FILE_BYTES, INPUT_BYTES, Result};
use rustix::fs::{Dir, FileType, Mode, OFlags, ResolveFlags, openat2};
use sim_storage_port::{HostDirPort, NeverCancel};
use sim_table_fs::MemoryHostDirPort;
use std::{fs::File, io::Read, os::unix::fs::MetadataExt, sync::Arc};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum SnapshotObjectKind {
    Directory,
    File,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SnapshotRecord {
    pub path: Vec<String>,
    pub kind: SnapshotObjectKind,
    pub device: u64,
    pub inode: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u64,
    pub size: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
    pub changed_seconds: i64,
    pub changed_nanoseconds: i64,
    pub bytes: Vec<u8>,
}

pub(super) struct ImportedSnapshot {
    pub port: Arc<MemoryHostDirPort>,
    pub records: Vec<SnapshotRecord>,
}

fn record(
    path: Vec<String>,
    kind: SnapshotObjectKind,
    metadata: &std::fs::Metadata,
    bytes: Vec<u8>,
) -> SnapshotRecord {
    SnapshotRecord {
        path,
        kind,
        device: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        links: metadata.nlink(),
        size: metadata.len(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
        bytes,
    }
}

pub(super) fn copy_snapshot(directory: &File) -> Result<Arc<MemoryHostDirPort>> {
    Ok(copy_snapshot_with_metadata(directory)?.port)
}

pub(super) fn copy_snapshot_with_metadata(directory: &File) -> Result<ImportedSnapshot> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.nlink() == 0 {
        return Err("snapshot descriptor is not a directory".into());
    }
    let port = Arc::new(MemoryHostDirPort::new(
        "historical-copy:diagnostic-only",
        u64::try_from(INPUT_BYTES)?,
    ));
    let root = record(
        Vec::new(),
        SnapshotObjectKind::Directory,
        &metadata,
        Vec::new(),
    );
    let mut records = vec![root.clone()];
    let mut entries = ENTRIES;
    let mut bytes = INPUT_BYTES;
    import_directory(
        directory,
        &[],
        &port,
        &mut entries,
        &mut bytes,
        &mut records,
    )?;
    if record(
        Vec::new(),
        SnapshotObjectKind::Directory,
        &directory.metadata()?,
        Vec::new(),
    ) != root
    {
        return Err("snapshot root changed during import".into());
    }
    Ok(ImportedSnapshot { port, records })
}

pub(super) fn import_directory(
    directory: &File,
    prefix: &[String],
    port: &MemoryHostDirPort,
    remaining_entries: &mut usize,
    remaining_bytes: &mut usize,
    records: &mut Vec<SnapshotRecord>,
) -> Result<()> {
    if prefix.len() > DEPTH {
        return Err("snapshot depth bound exceeded".into());
    }
    let parent_device = directory.metadata()?.dev();
    let mut children = Vec::new();
    for row in Dir::read_from(directory)? {
        let row = row?;
        let name = row.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        children.push((std::str::from_utf8(name)?.to_owned(), row.file_type()));
    }
    children.sort_by(|left, right| left.0.cmp(&right.0));
    for (name, kind) in children {
        *remaining_entries = remaining_entries
            .checked_sub(1)
            .ok_or("snapshot entry bound exceeded")?;
        if !matches!(kind, FileType::RegularFile | FileType::Directory) {
            return Err("snapshot contains a symlink, special or unknown object".into());
        }
        let mut path = prefix.to_vec();
        path.push(name.clone());
        if kind == FileType::Directory {
            let child = File::from(openat2(
                directory,
                name.as_str(),
                DIRECTORY,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )?);
            if child.metadata()?.dev() != parent_device {
                return Err("snapshot child crosses its original filesystem".into());
            }
            let before = child.metadata()?;
            let selected = record(
                path.clone(),
                SnapshotObjectKind::Directory,
                &before,
                Vec::new(),
            );
            records.push(selected.clone());
            port.create_dir(&path)?;
            import_directory(
                &child,
                &path,
                port,
                remaining_entries,
                remaining_bytes,
                records,
            )?;
            if record(
                path.clone(),
                SnapshotObjectKind::Directory,
                &child.metadata()?,
                Vec::new(),
            ) != selected
            {
                return Err("snapshot directory changed during import".into());
            }
        } else {
            import_file(
                directory,
                &name,
                &path,
                parent_device,
                port,
                remaining_bytes,
                records,
            )?;
        }
    }
    Ok(())
}

fn import_file(
    directory: &File,
    name: &str,
    path: &[String],
    parent_device: u64,
    port: &MemoryHostDirPort,
    remaining_bytes: &mut usize,
    records: &mut Vec<SnapshotRecord>,
) -> Result<()> {
    // The caller must retain a stable selected source. This is not an atomic
    // defense against malicious concurrent privileged replacement.
    let file = File::from(openat2(
        directory,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?);
    let before = file.metadata()?;
    if !before.is_file() || before.nlink() != 1 || before.dev() != parent_device {
        return Err("snapshot leaf is not an independent regular copy".into());
    }
    let ceiling = FILE_BYTES.min(*remaining_bytes);
    if before.len() > u64::try_from(ceiling)? {
        return Err("snapshot file/total byte bound exceeded".into());
    }
    let mut bytes = Vec::new();
    (&file)
        .take(u64::try_from(ceiling)? + 1)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    let selected = record(
        path.to_owned(),
        SnapshotObjectKind::File,
        &before,
        bytes.clone(),
    );
    if bytes.len() > ceiling
        || u64::try_from(bytes.len())? != before.len()
        || record(
            path.to_owned(),
            SnapshotObjectKind::File,
            &after,
            bytes.clone(),
        ) != selected
    {
        return Err("snapshot changed or exceeded its byte bound".into());
    }
    *remaining_bytes -= bytes.len();
    records.push(selected);
    // Only the disposable in-memory copy changes, never a source file.
    port.replace(path, &bytes, &NeverCancel)?;
    Ok(())
}
