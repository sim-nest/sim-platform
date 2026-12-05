// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::super::*;
use rustix::fs::{Mode, OFlags, open};
use sim_codec_binary::{DecodeLimits, decode_located_tree_frame_with_limits, encode_frame};
use sim_kernel::{CodecId, Datum, Expr, Symbol};
use sim_lib_journal::{JournalEntry, JournalObject};
use sim_storage_port::{HostDirPort, HostEntryKind};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) fn copy_snapshot(path: &Path) -> Result<Arc<MemoryHostDirPort>> {
    if !path.is_absolute() || path == Path::new("/") {
        return Err("invalid specimen path".into());
    }
    let directory = File::from(open(path, DIRECTORY, Mode::empty())?);
    super::super::import::copy_snapshot(&directory)
}
pub(super) fn render(port: Arc<MemoryHostDirPort>, maximum: usize) -> Result<String> {
    render_snapshot(port, maximum)
}

static NEXT: AtomicU64 = AtomicU64::new(0);

pub(super) struct Root(pub(super) PathBuf);

impl Root {
    pub(super) fn new() -> Self {
        let path = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "sim-journal-snapshot-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

pub(crate) fn fixture() -> (Arc<MemoryHostDirPort>, Datum) {
    let port = Arc::new(MemoryHostDirPort::new("synthetic-journal-copy", 1 << 20));
    let backend = HostDirJournalBackend::open(
        port.clone(),
        BackendCapabilities {
            linearizable_cas: true,
            durable_publish: true,
        },
        ENTRIES,
    )
    .unwrap();
    // Lease and publication belong solely to synthetic fixture construction,
    // never the inspector. The result labels are data, not native assertions.
    let journal = Journal::new(backend);
    let lease = journal.acquire_lease().unwrap();
    let raw = Datum::Node {
        tag: Symbol::qualified("local-check", "sandbox-result-v1"),
        fields: vec![
            (Symbol::new("exit"), Datum::String("7".into())),
            (Symbol::new("stdout"), Datum::Bytes(vec![0, 255, 195, 10])),
            (Symbol::new("stderr"), Datum::Bytes(vec![128, 0])),
            (Symbol::new("truncated"), Datum::Bool(true)),
        ],
    };
    let object = JournalObject::from_datum(raw.clone()).unwrap();
    let entry = JournalEntry::new(
        0,
        None,
        Symbol::qualified("fixture", "raw-receipt"),
        vec![object.id.clone()],
    );
    let head = journal
        .publish(&lease, None, vec![object], vec![entry])
        .unwrap();
    let outcome = JournalObject::from_datum(Datum::Node {
        tag: Symbol::qualified("fixture", "outcome"),
        fields: vec![(
            Symbol::new("value"),
            Datum::Symbol(Symbol::new("Uncertain")),
        )],
    })
    .unwrap();
    let entry = JournalEntry::new(
        1,
        Some(head.entry.clone()),
        Symbol::qualified("fixture", "outcome-persisted"),
        vec![outcome.id.clone()],
    );
    journal
        .publish(&lease, Some(&head), vec![outcome], vec![entry])
        .unwrap();
    (port, raw)
}

pub(crate) fn export_fixture(port: &MemoryHostDirPort, path: &[String], root: &Path) {
    for entry in port.list(path).unwrap() {
        let mut child = path.to_vec();
        child.push(entry.name.clone());
        let native = root.join(&entry.name);
        match entry.kind {
            HostEntryKind::Directory => {
                fs::create_dir(&native).unwrap();
                export_fixture(port, &child, &native);
            }
            HostEntryKind::File => fs::write(native, port.read(&child).unwrap()).unwrap(),
        }
    }
}

pub(super) fn frames(report: &str, prefix: &str) -> Vec<Datum> {
    report
        .lines()
        .filter_map(|line| line.strip_prefix(prefix))
        .map(|hex| {
            assert_eq!(hex.len() % 2, 0);
            let bytes = hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>();
            let (_, tree) =
                decode_located_tree_frame_with_limits(CodecId(0), &bytes, DecodeLimits::default())
                    .unwrap();
            let datum = Datum::try_from(tree.expr).unwrap();
            assert_eq!(encode_frame(&Expr::from(datum.clone())).unwrap().0, bytes);
            datum
        })
        .collect()
}

pub(super) type Tree = std::collections::BTreeMap<PathBuf, (Vec<u8>, u32, i64, i64, i64, i64)>;
pub(super) fn tree(root: &Path) -> Tree {
    fn collect(root: &Path, relative: &Path, result: &mut Tree) {
        let path = root.join(relative);
        let meta = fs::symlink_metadata(&path).unwrap();
        let bytes = if meta.is_file() {
            fs::read(&path).unwrap()
        } else {
            vec![]
        };
        result.insert(
            relative.to_owned(),
            (
                bytes,
                meta.mode(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
            ),
        );
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                collect(root, &relative.join(entry.unwrap().file_name()), result);
            }
        }
    }
    let mut result = Tree::new();
    collect(root, Path::new(""), &mut result);
    result
}
