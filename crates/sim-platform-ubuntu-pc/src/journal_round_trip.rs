// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test support: a `Datum` written through the REAL journal storage codec and
//! read back, as a verifier reads evidence the guest wrote.
//!
//! The journal stores a node's fields in sorted order, so a decoded value is
//! not `==` to the value that was built in declaration order even though every
//! content fact is identical. Tests of every verifier path that consumes decoded
//! evidence go through this helper so a comparison that depends on field order
//! cannot pass a unit test and fail on a real journal.

use sim_kernel::{Datum, Symbol};
use sim_lib_journal::{
    BackendCapabilities, HostDirJournalBackend, Journal, JournalEntry, JournalObject,
};
use sim_table_fs::MemoryHostDirPort;
use std::sync::Arc;

const ENTRIES: usize = 64;

/// Writes `value` as the payload of one journal entry through the real
/// host-directory journal backend (its own storage encoding), reopens the
/// stored bytes with a fresh backend and returns the decoded payload.
///
/// # Panics
/// Panics if the journal refuses the value (a non-canonical datum).
pub(crate) fn round_trip(value: &Datum) -> Datum {
    let port = Arc::new(MemoryHostDirPort::new("round-trip", 1 << 22));
    let capabilities = BackendCapabilities {
        linearizable_cas: true,
        durable_publish: true,
    };
    let journal =
        Journal::new(HostDirJournalBackend::open(port.clone(), capabilities, ENTRIES).unwrap());
    let lease = journal.acquire_lease().unwrap();
    let object = JournalObject::from_datum(value.clone()).unwrap();
    let id = object.id.clone();
    let entry = JournalEntry::new(
        0,
        None,
        Symbol::qualified("test", "round-trip"),
        vec![id.clone()],
    );
    journal
        .publish(&lease, None, vec![object], vec![entry])
        .unwrap();
    let reopened = Journal::new(HostDirJournalBackend::open(port, capabilities, ENTRIES).unwrap());
    let snapshot = reopened.verified_snapshot().unwrap();
    snapshot
        .datum(&id)
        .expect("the payload is in the snapshot")
        .clone()
}

/// Whether the codec reordered any node's fields (true for every record whose
/// builder does not declare fields in sorted order).
pub(crate) fn reordered(built: &Datum, decoded: &Datum) -> bool {
    match (built, decoded) {
        (Datum::Node { fields: a, .. }, Datum::Node { fields: b, .. }) => {
            a.iter()
                .map(|(name, _)| name)
                .ne(b.iter().map(|(name, _)| name))
                || a.iter().any(|(name, value)| {
                    b.iter()
                        .find(|(other, _)| other == name)
                        .is_some_and(|(_, other)| reordered(value, other))
                })
        }
        (Datum::Vector(a) | Datum::List(a), Datum::Vector(b) | Datum::List(b)) => {
            a.iter().zip(b).any(|(x, y)| reordered(x, y))
        }
        _ => false,
    }
}

#[cfg(any(test, feature = "test-support"))]
mod tests {
    use super::*;
    use sim_lib_journal::{JournalError, JournalHead};
    use sim_table_fs::UbuntuHostDirPort;
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn disk_root(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "sim-journal-disk-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&path).expect("disk journal root");
        fs::canonicalize(&path).expect("canonical disk journal root")
    }

    fn capabilities() -> BackendCapabilities {
        BackendCapabilities {
            linearizable_cas: true,
            durable_publish: true,
        }
    }

    fn open(root: &Path) -> Journal<HostDirJournalBackend> {
        let port = Arc::new(UbuntuHostDirPort::open(root.to_path_buf()).expect("ubuntu port"));
        Journal::new(
            HostDirJournalBackend::open(port, capabilities(), ENTRIES).expect("journal open"),
        )
    }

    #[test]
    fn cold_reopen_keeps_one_head_after_a_stale_writer_and_crash_residue() {
        let root = disk_root("cold");
        let journal = open(&root);
        let lease = journal.acquire_lease().expect("lease");
        let object = JournalObject::from_bytes(b"canonical");
        let entry = JournalEntry::new(
            0,
            None,
            Symbol::qualified("journal", "fact"),
            vec![object.id.clone()],
        );
        let head = journal
            .publish(&lease, None, vec![object], vec![entry])
            .expect("first publish");
        drop(journal);

        let stale = open(&root);
        let stale_lease = stale.acquire_lease().expect("stale lease");
        let rival = JournalObject::from_bytes(b"stale-writer");
        let rival_entry = JournalEntry::new(
            0,
            None,
            Symbol::qualified("journal", "fact"),
            vec![rival.id.clone()],
        );
        let refused = stale.publish(&stale_lease, None, vec![rival], vec![rival_entry]);
        assert!(
            matches!(refused, Err(JournalError::ConflictingDelivery)),
            "occupied sequence must refuse the stale writer, got {refused:?}"
        );
        let forged = JournalHead {
            sequence: 0,
            entry: JournalObject::from_bytes(b"forged-head").id,
        };
        let forged_object = JournalObject::from_bytes(b"forged-append");
        let forged_entry = JournalEntry::new(
            1,
            Some(forged.entry.clone()),
            Symbol::qualified("journal", "fact"),
            vec![forged_object.id.clone()],
        );
        let wrong_head = stale.publish(
            &stale_lease,
            Some(&forged),
            vec![forged_object],
            vec![forged_entry],
        );
        assert!(
            matches!(wrong_head, Err(JournalError::WrongHead)),
            "a forged predecessor must lose the head, got {wrong_head:?}"
        );
        drop(stale);

        fs::write(root.join("temporary").join("crash-residue"), b"orphan").expect("crash residue");
        let cold = open(&root);
        let observed = cold.head().expect("head read").expect("one canonical head");
        assert_eq!(observed, head);
        assert_eq!(cold.replay().expect("replay").count(), 1);
        let appended = JournalObject::from_bytes(b"append");
        let next = JournalEntry::new(
            1,
            Some(observed.entry.clone()),
            Symbol::qualified("journal", "fact"),
            vec![appended.id.clone()],
        );
        let lease = cold.acquire_lease().expect("append lease");
        cold.publish(&lease, Some(&observed), vec![appended], vec![next])
            .expect("append");
        drop(cold);

        let again = open(&root);
        assert_eq!(
            again.head().expect("second head").expect("head").sequence,
            1
        );
        assert_eq!(again.replay().expect("second replay").count(), 2);
        fs::remove_dir_all(&root).expect("cleanup");
    }
}
