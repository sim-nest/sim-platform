// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Read-only bounded semantic inspection of an already selected journal directory.

use sim_lib_journal::{BackendCapabilities, HostDirJournalBackend, Journal, VerifiedSnapshot};
use sim_table_fs::MemoryHostDirPort;
use std::{fs::File, io, sync::Arc};

mod archive;
mod import;
mod render;

pub use archive::{
    VerifiedJournalArchive, archive_journal_snapshot, verify_journal_snapshot_archive,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const INPUT_BYTES: usize = 16 * 1024 * 1024;
const FILE_BYTES: usize = 1024 * 1024;
const ENTRIES: usize = 2048;
const DEPTH: usize = 8;
const OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Imports and verifies an explicitly selected stable journal without mutation.
///
/// The caller owns directory selection, source stability, any native exclusions
/// and before/after custody checks. A borrowed descriptor is not itself evidence
/// of original authority. This function imports at most 16 MiB in 2048 entries,
/// with 1 MiB per regular independent file and depth eight, into detached memory.
/// Descriptor-relative no-symlink/no-mount-crossing lookups fail closed, including
/// same-device bind mounts. Unsupported native lookup mechanics are errors.
/// These are data/work bounds, not a deadline for synchronous native I/O; the
/// caller's independently finite execution and storage profile remains required.
/// It acquires no source lease, publishes nothing, and never replays an operation.
///
/// One verified journal snapshot supplies its complete head, ordered entries
/// and payloads. Text contains exact binary-codec hex frames, not expanded Debug
/// data. Rendering completes before a String is returned; the caller owns output
/// writes, aggregate budgets, final checks and acknowledgement. The selected
/// ceiling is capped at 16 MiB. No partial/truncated successful report is returned.
/// Content integrity is not authorship, current native custody, revocation or M5
/// qualification. Historical lease and operation outcomes remain inert data.
///
/// # Errors
/// Refuses a non-directory descriptor, symlink/special/shared leaf, changed or
/// over-budget input, corrupt/missing committed data, empty journal, or output
/// exceeding its selected ceiling. I/O errors propagate without source mutation.
pub fn inspect_journal_snapshot(
    directory: &File,
    maximum_output_bytes: usize,
) -> io::Result<String> {
    inspect(directory, maximum_output_bytes).map_err(io::Error::other)
}

/// Imports one explicitly selected journal into detached memory and returns its
/// verified typed snapshot.
///
/// This is the typed counterpart to [`inspect_journal_snapshot`]. It applies
/// the same descriptor-relative traversal, object/count/size/depth ceilings and
/// single verified read. The result proves the imported journal's internal
/// content integrity only. The caller still owns selection, source stability,
/// native custody, terminal correlation, provenance, current revocation and M5
/// qualification.
///
/// # Errors
///
/// Refuses the same unsafe, changed, over-budget, empty or corrupt inputs as
/// [`inspect_journal_snapshot`]. I/O errors propagate without source mutation.
pub fn verified_journal_snapshot(directory: &File) -> io::Result<VerifiedSnapshot> {
    imported_snapshot(directory).map_err(io::Error::other)
}

fn inspect(directory: &File, maximum: usize) -> Result<String> {
    render::snapshot(&imported_snapshot(directory)?, maximum.min(OUTPUT_BYTES))
}

fn imported_snapshot(directory: &File) -> Result<VerifiedSnapshot> {
    snapshot(import::copy_snapshot(directory)?)
}

fn snapshot(port: Arc<MemoryHostDirPort>) -> Result<VerifiedSnapshot> {
    let backend = HostDirJournalBackend::open(
        port,
        BackendCapabilities {
            linearizable_cas: false,
            durable_publish: false,
        },
        ENTRIES,
    )?;
    // Open checks the detached closure; only this single verified read supplies
    // the reported head, entries and every payload, including v1 prefix data.
    Ok(Journal::new(backend).verified_snapshot()?)
}

#[cfg(any(test, feature = "test-support"))]
fn render_snapshot(port: Arc<MemoryHostDirPort>, maximum: usize) -> Result<String> {
    render::snapshot(&snapshot(port)?, maximum.min(OUTPUT_BYTES))
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod tests;
