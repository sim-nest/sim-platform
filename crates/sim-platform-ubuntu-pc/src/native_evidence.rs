// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Evidence directories of native acceptance specimens.
//!
//! One owner for reading copied native evidence. A specimen directory is
//! opened once, link-free, and every file and journal is read relative to
//! that retained descriptor; each file must be a bounded, single-link,
//! read-only regular file and must not change during its read. There is no
//! exception: every class, including the provider-bound one, is read only as
//! ordinary copies. Each specimen class has one fixed directory layout, and
//! each directory is verified only through that class's public owner
//! verifier. Nothing here executes, grants authority or trusts a
//! caller-supplied class: the verifier derives the class and it must equal
//! the expected one.
//!
//! Layouts (file names inside one specimen directory):
//!
//! - direct journals (`complete-observe-success`, `complete-observe-diverged`,
//!   `stopped-after-timeout`, `stopped-after-cancellation`): `startup-journal/`,
//!   `operation-journal/`, `job`, `terminal.log`, `unit`, `invocation`;
//! - observer with a selected identity (`incomplete-before-final-before-cas`):
//!   `observer.log`, `job`, `terminal.log`, `unit`, `invocation`;
//! - observer with an owner-derived identity (`refused-before-release`,
//!   `released-error-disposed`): `observer.log`, `job`, `terminal.log`;
//! - recorded provider-bound before-acknowledgement: `live-observation` (the
//!   live collector's complete standard output), `observer.log` and
//!   `provider-observer.log` (each observer's output ending in the terminal
//!   line its formatter wrote at the stop by name), `observer-installation`
//!   and `provider-installation` (copies of each observer's installation
//!   configuration bytes), `service-start-plan`, `job`, `terminal.log`.

use crate::service_start::{RecordedProviderBoundInputs, verify_recorded_provider_bound};
use crate::{
    NativeAcceptanceClass, RecordedProviderBoundAttestation, VerifiedNativeAcceptance,
    post_terminal_evidence_from_observer_log, verified_journal_snapshot,
    verify_complete_native_acceptance,
    verify_incomplete_before_final_native_acceptance_with_observer,
    verify_refused_before_release_native_acceptance_with_observer,
    verify_released_error_disposed_native_acceptance_with_observer,
};
use rustix::fs::{Mode, OFlags, open, openat};
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

/// Largest evidence file read.
pub const MAX_EVIDENCE_FILE_BYTES: usize = 1024 * 1024;

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const REGULAR: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn components(path: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    if !path.is_absolute() || path == Path::new("/") {
        return Err(invalid("evidence path must be absolute and non-root"));
    }
    path.components()
        .skip(1)
        .map(|component| match component {
            Component::Normal(value) => Ok(value),
            _ => Err(invalid("evidence path contains a non-normal component")),
        })
        .collect()
}

fn walk(components: &[&std::ffi::OsStr]) -> io::Result<File> {
    let mut directory = File::from(open("/", DIRECTORY, Mode::empty())?);
    for component in components {
        directory = File::from(openat(&directory, *component, DIRECTORY, Mode::empty())?);
    }
    Ok(directory)
}

/// Opens an evidence directory by absolute path without following any link.
///
/// # Errors
/// Refuses a relative, root or non-normal path, a link, and a non-directory.
pub fn open_evidence_directory(path: &Path) -> io::Result<File> {
    walk(&components(path)?)
}

/// Reads one bounded, single-link, read-only regular evidence file by
/// absolute path without following any link, refusing a file that changes
/// during the read.
///
/// # Errors
/// Refuses a relative or non-normal path, a link, a writable, multiply
/// linked, oversized or non-regular file, and a changed file.
pub fn read_stable_evidence_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut parts = components(path)?;
    let name = parts
        .pop()
        .ok_or_else(|| invalid("evidence file name absent"))?;
    read_stable_at(&walk(&parts)?, name).map(|(bytes, _)| bytes)
}

/// The full identity of an evidence object: any rename, relink, content or
/// entry change moves its change time.
type Identity = (u64, u64, u32, u64, u64, i64, i64, i64, i64);

fn identity(metadata: &std::fs::Metadata) -> Identity {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.mode(),
        metadata.nlink(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

/// Reads the evidence file `name` inside the open `directory`, with the
/// identity it had throughout the read.
fn read_stable_at(directory: &File, name: &std::ffi::OsStr) -> io::Result<(Vec<u8>, Identity)> {
    let mut file = File::from(openat(directory, name, REGULAR, Mode::empty())?);
    let before = file.metadata()?;
    if !before.is_file()
        || before.len() > MAX_EVIDENCE_FILE_BYTES as u64
        || before.nlink() != 1
        || before.permissions().mode() & 0o222 != 0
    {
        return Err(invalid(
            "evidence is not a bounded, single-link, read-only regular file",
        ));
    }
    let before = identity(&before);
    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_EVIDENCE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_EVIDENCE_FILE_BYTES || identity(&file.metadata()?) != before {
        return Err(invalid("evidence changed during its bounded read"));
    }
    Ok((bytes, before))
}

#[cfg(test)]
fn text(path: &Path) -> io::Result<String> {
    String::from_utf8(read_stable_evidence_file(path)?)
        .map_err(|_| invalid("evidence text is not UTF-8"))
}

/// A one-line identity file: exactly one nonempty line, newline-terminated.
#[cfg(test)]
fn line(path: &Path) -> io::Result<String> {
    identity_line(&text(path)?)
}

fn identity_line(text: &str) -> io::Result<String> {
    let value = text
        .strip_suffix('\n')
        .ok_or_else(|| invalid("evidence identity line is not newline-terminated"))?;
    if value.is_empty() || value.contains(['\n', '\r']) {
        return Err(invalid(
            "evidence identity is not exactly one nonempty line",
        ));
    }
    Ok(value.to_owned())
}

/// The declared members of one specimen class's evidence directory.
struct Layout {
    files: &'static [&'static str],
    journals: &'static [&'static str],
}

const DIRECT_JOURNALS: Layout = Layout {
    files: &["job", "terminal.log", "unit", "invocation"],
    journals: &["startup-journal", "operation-journal"],
};
const SELECTED_OBSERVER: Layout = Layout {
    files: &["observer.log", "job", "terminal.log", "unit", "invocation"],
    journals: &[],
};
const OWNER_OBSERVER: Layout = Layout {
    files: &["observer.log", "job", "terminal.log"],
    journals: &[],
};
/// The recorded provider-bound specimen: ordinary copies only.
const RECORDED_PROVIDER_BOUND: Layout = Layout {
    files: &[
        "live-observation",
        "observer.log",
        "observer-installation",
        "provider-observer.log",
        "provider-installation",
        "service-start-plan",
        "job",
        "terminal.log",
    ],
    journals: &[],
};

/// One specimen directory pinned for the whole verification.
///
/// Every declared file is read, and every declared journal imported whole
/// into detached memory, relative to the directory descriptor opened first,
/// all before any semantic verification: nothing is read by pathname again, so a name
/// exchanged after pinning is never consumed, and [`Specimen::finish`]
/// refuses it.
struct Specimen {
    directory: PathBuf,
    root: File,
    pinned: Identity,
    files: std::collections::BTreeMap<&'static str, (Vec<u8>, Identity)>,
    /// Each declared journal directory with its identity, and its complete
    /// contents imported into detached verified memory when pinned (or the
    /// import's refusal, reported only if that journal is consumed).
    journals: std::collections::BTreeMap<
        &'static str,
        (
            File,
            Identity,
            Result<sim_lib_journal::VerifiedSnapshot, String>,
        ),
    >,
}

impl Specimen {
    fn new(directory: &Path, layout: &Layout) -> io::Result<Self> {
        let root = open_evidence_directory(directory)?;
        let pinned = identity(&root.metadata()?);
        let mut files = std::collections::BTreeMap::new();
        for name in layout.files {
            files.insert(*name, read_stable_at(&root, std::ffi::OsStr::new(name))?);
        }
        let mut journals = std::collections::BTreeMap::new();
        for name in layout.journals {
            let directory = File::from(openat(&root, *name, DIRECTORY, Mode::empty())?);
            let before = identity(&directory.metadata()?);
            let imported = verified_journal_snapshot(&directory).map_err(|error| error.to_string());
            journals.insert(*name, (directory, before, imported));
        }
        Ok(Self {
            directory: directory.to_owned(),
            root,
            pinned,
            files,
            journals,
        })
    }

    fn bytes(&self, name: &str) -> io::Result<Vec<u8>> {
        self.files
            .get(name)
            .map(|(bytes, _)| bytes.clone())
            .ok_or_else(|| invalid(format!("evidence member {name} is not declared")))
    }

    fn text(&self, name: &str) -> io::Result<String> {
        String::from_utf8(self.bytes(name)?).map_err(|_| invalid("evidence text is not UTF-8"))
    }

    fn line(&self, name: &str) -> io::Result<String> {
        identity_line(&self.text(name)?)
    }

    fn journal(&self, name: &str) -> io::Result<sim_lib_journal::VerifiedSnapshot> {
        let (_, _, imported) = self
            .journals
            .get(name)
            .ok_or_else(|| invalid(format!("evidence journal {name} is not declared")))?;
        imported.clone().map_err(invalid)
    }

    /// Requires every declared file and journal directory, reopened by name,
    /// to still be the object pinned when the specimen was opened, and the
    /// path to still name the pinned, unchanged directory.
    fn finish(self) -> io::Result<()> {
        // Every file consumed is still the object that was read: a file
        // exchanged in the directory and restored is another object.
        for (name, (_, before)) in &self.files {
            let file = File::from(openat(&self.root, *name, REGULAR, Mode::empty())?);
            if identity(&file.metadata()?) != *before {
                return Err(invalid(format!(
                    "evidence file {name} changed during verification"
                )));
            }
        }
        // The path must resolve, link-free, to the pinned directory with its
        // full identity: a substitution anywhere along the path names another
        // directory, and a rename or entry change of the pinned one moves its
        // change time.
        if identity(&open_evidence_directory(&self.directory)?.metadata()?) != self.pinned {
            return Err(invalid(
                "evidence directory was substituted or changed during verification",
            ));
        }
        for (name, (retained, before, _)) in &self.journals {
            let directory = File::from(openat(&self.root, *name, DIRECTORY, Mode::empty())?);
            if identity(&directory.metadata()?) != *before
                || identity(&retained.metadata()?) != *before
            {
                return Err(invalid(format!(
                    "evidence journal {name} changed during verification"
                )));
            }
        }
        Ok(())
    }
}

/// Runs `verify` over the pinned specimen at `directory`, then requires the
/// specimen unchanged and still named by its path.
fn pinned<T>(
    directory: &Path,
    layout: &Layout,
    verify: impl FnOnce(&Specimen) -> io::Result<T>,
) -> io::Result<T> {
    let specimen = Specimen::new(directory, layout)?;
    let value = verify(&specimen)?;
    specimen.finish()?;
    Ok(value)
}

/// Verifies one specimen from its evidence directory and requires the
/// verifier-derived class to be `expected`.
///
/// The before-acknowledgement class is provider-bound; use
/// [`verify_recorded_provider_bound_specimen_directory`].
///
/// # Errors
/// Refuses an unreadable or unstable file, any verifier refusal, a derived
/// class other than `expected`, and the provider-bound class.
pub fn verify_native_specimen_directory(
    directory: &Path,
    expected: NativeAcceptanceClass,
) -> io::Result<VerifiedNativeAcceptance> {
    let layout = match expected {
        NativeAcceptanceClass::CompletedSuccess
        | NativeAcceptanceClass::CompletedDiverged
        | NativeAcceptanceClass::StoppedAfterTimeout
        | NativeAcceptanceClass::StoppedAfterCancellation => &DIRECT_JOURNALS,
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeCas => &SELECTED_OBSERVER,
        NativeAcceptanceClass::RefusedBeforeRelease
        | NativeAcceptanceClass::ReleasedErrorDisposed => &OWNER_OBSERVER,
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement => {
            return Err(invalid("before-acknowledgement evidence is provider-bound"));
        }
    };
    let verified = pinned(directory, layout, |specimen| {
        verify_plain(specimen, expected)
    })?;
    if verified.class() != expected {
        return Err(invalid(format!(
            "derived native class {} differs from expected {}",
            verified.class().as_str(),
            expected.as_str()
        )));
    }
    Ok(verified)
}

/// Refuses an installed job that is not content-pinned: authoritative native
/// evidence is admitted only for a pinned worker job, whose program and every
/// read-only input carry approved digests the verifier joins to the prepared
/// images (Codex R8 H1).
///
/// # Errors
/// Refuses undecodable job bytes or a job without content pins.
pub fn require_content_pinned_job(job: &[u8]) -> io::Result<()> {
    let selection = crate::administrative_installation::JobSelection::decode(job)?;
    if selection.program_sha256.is_none() {
        return Err(invalid(
            "authoritative evidence requires a content-pinned installed job",
        ));
    }
    Ok(())
}

fn verify_plain(
    specimen: &Specimen,
    expected: NativeAcceptanceClass,
) -> io::Result<VerifiedNativeAcceptance> {
    let job = specimen.bytes("job")?;
    require_content_pinned_job(&job)?;
    let log = specimen.text("terminal.log")?;
    Ok(match expected {
        NativeAcceptanceClass::CompletedSuccess
        | NativeAcceptanceClass::CompletedDiverged
        | NativeAcceptanceClass::StoppedAfterTimeout
        | NativeAcceptanceClass::StoppedAfterCancellation => verify_complete_native_acceptance(
            &log,
            &specimen.journal("startup-journal")?,
            &specimen.journal("operation-journal")?,
            &job,
            &specimen.line("unit")?,
            &specimen.line("invocation")?,
        )?,
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeCas => {
            verify_incomplete_before_final_native_acceptance_with_observer(
                &log,
                &post_terminal_evidence_from_observer_log(&specimen.text("observer.log")?)?,
                &job,
                &specimen.line("unit")?,
                &specimen.line("invocation")?,
            )?
        }
        NativeAcceptanceClass::RefusedBeforeRelease => {
            verify_refused_before_release_native_acceptance_with_observer(
                &log,
                &post_terminal_evidence_from_observer_log(&specimen.text("observer.log")?)?,
                &job,
            )?
        }
        NativeAcceptanceClass::ReleasedErrorDisposed => {
            verify_released_error_disposed_native_acceptance_with_observer(
                &log,
                &post_terminal_evidence_from_observer_log(&specimen.text("observer.log")?)?,
                &job,
            )?
        }
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeAcknowledgement => {
            return Err(invalid("before-acknowledgement evidence is provider-bound"));
        }
    })
}

/// Verifies the recorded provider-bound before-acknowledgement specimen from
/// ordinary copies alone, after teardown and on any boot.
///
/// PID 1's retained terminals and the currency of both observer
/// installations were attested once, live, by the product collector, whose
/// standard output is the `live-observation` member. This retrospective
/// re-derives every content fact from the copies (both observer payloads
/// joined to their stop-time formatter terminals, the provider lifecycle, the
/// target cut, the plan and job) and requires each to equal that record. The
/// result is a [`RecordedProviderBoundAttestation`], never live evidence.
///
/// # Errors
/// Refuses an absent, unreadable, unstable, writable or hard-linked member,
/// a job that is not content-pinned, and every recorded-verifier refusal.
pub fn verify_recorded_provider_bound_specimen_directory(
    directory: &Path,
) -> io::Result<RecordedProviderBoundAttestation> {
    pinned(directory, &RECORDED_PROVIDER_BOUND, |specimen| {
        let job = specimen.bytes("job")?;
        require_content_pinned_job(&job)?;
        verify_recorded_provider_bound(&RecordedProviderBoundInputs {
            record: &specimen.bytes("live-observation")?,
            target_log: &specimen.text("observer.log")?,
            target_configuration: &specimen.bytes("observer-installation")?,
            provider_log: &specimen.text("provider-observer.log")?,
            provider_configuration: &specimen.bytes("provider-installation")?,
            plan: &specimen.bytes("service-start-plan")?,
            job: &job,
            terminal_log: &specimen.text("terminal.log")?,
        })
    })
}

#[cfg(test)]
mod tests;
