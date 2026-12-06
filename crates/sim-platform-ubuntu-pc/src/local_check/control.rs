// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Control channel for local checks.
//!
//! Stop, drain, pause, resume, and stall live here. The channel is not the
//! journal and it is not the resource map.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use sim_lib_operation_gate::OperationOutcome;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Open,
    Stop,
    Drain,
    Pause,
}

pub(super) struct NativeControl {
    mode: Mutex<Mode>,
    stalled: AtomicBool,
}

impl NativeControl {
    pub(super) fn new() -> Self {
        Self {
            mode: Mutex::new(Mode::Open),
            stalled: AtomicBool::new(false),
        }
    }

    pub(super) fn request_stop(&self) {
        self.set(Mode::Stop);
    }

    pub(super) fn request_drain(&self) {
        self.set(Mode::Drain);
    }

    pub(super) fn request_pause(&self) {
        self.set(Mode::Pause);
    }

    pub(super) fn request_resume(&self) {
        self.set(Mode::Open);
        self.stalled.store(false, Ordering::Release);
    }

    pub(super) fn observe_stall(&self) {
        self.stalled.store(true, Ordering::Release);
    }

    pub(super) fn mode(&self) -> Mode {
        *self.mode.lock().expect("native control lock")
    }

    /// Stop and pause start no launcher. Drain and open do not use this bit.
    pub(super) fn holds_new_work(&self) -> bool {
        matches!(self.mode(), Mode::Stop | Mode::Pause)
    }

    fn set(&self, mode: Mode) {
        *self.mode.lock().expect("native control lock") = mode;
    }
}

/// Returns the refusal reason when the channel forbids this check.
pub(super) fn held_reason(
    control: &NativeControl,
    admitted_unfinished: bool,
) -> Option<&'static str> {
    match control.mode() {
        Mode::Pause => Some("pause starts no work"),
        Mode::Stop => Some("stop cancelled further dispatch"),
        Mode::Drain if !admitted_unfinished => Some("drain starts no new work"),
        Mode::Open if control.stalled.load(Ordering::Acquire) => {
            Some("stalled observation is not restart permission")
        }
        Mode::Drain | Mode::Open => None,
    }
}

/// Notifier view. It reads the sealed outcome, the worker receipt count, quiet
/// scratch, and this channel. It does not read the check's return value.
pub(super) fn notifier_sees_closure(
    control: &NativeControl,
    outcome: Option<&OperationOutcome>,
    receipts: usize,
    resources_quiet: bool,
) -> bool {
    if control.mode() != Mode::Open || control.stalled.load(Ordering::Acquire) {
        return false;
    }
    let main_closed = matches!(
        outcome,
        Some(OperationOutcome::Verified { .. } | OperationOutcome::AlreadyTrue { .. })
    );
    main_closed && receipts > 0 && resources_quiet
}

pub(super) fn resources_quiet(
    names: &BTreeSet<String>,
    resources: &BTreeMap<String, PathBuf>,
) -> bool {
    names.iter().all(|name| {
        resources
            .get(name)
            .is_some_and(|root| directory_is_empty(root))
    })
}

fn directory_is_empty(root: &Path) -> bool {
    let Ok(mut entries) = fs::read_dir(root) else {
        return false;
    };
    // An error entry is not proof that the directory is empty.
    entries.next().is_none()
}

#[cfg(any(test, feature = "test-support"))]
mod tests {
    use super::{BTreeMap, BTreeSet, fs, resources_quiet};

    #[test]
    fn scratch_inspection_distinguishes_empty_occupied_and_unreadable() {
        let root = std::env::temp_dir().join(format!(
            "sim-local-check-scratch-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let names = BTreeSet::from(["scratch".to_owned()]);
        let resources = BTreeMap::from([("scratch".to_owned(), root.clone())]);
        assert!(resources_quiet(&names, &resources));
        fs::write(root.join("leak"), b"x").unwrap();
        assert!(!resources_quiet(&names, &resources));
        fs::remove_dir_all(&root).unwrap();
        fs::write(&root, b"not-a-directory").unwrap();
        let resources = BTreeMap::from([("scratch".to_owned(), root.clone())]);
        assert!(!resources_quiet(&names, &resources));
        fs::remove_file(root).unwrap();
    }
}
