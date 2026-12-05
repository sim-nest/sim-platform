// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Identities of the two journal inputs retained by the observer.

use super::{StartupSelection, invalid, io};
use crate::{administrative_installation::data_error, boot_data};
use sim_kernel::Datum;
use sim_platform_linux::KernelObjectIdentity;
use std::path::{Path, PathBuf};

pub(super) struct HistoricalSelection {
    journals: [SelectedJournal; 2],
}

struct SelectedJournal {
    path: PathBuf,
    identity: KernelObjectIdentity,
}

impl HistoricalSelection {
    pub(super) fn identities(&self) -> [(u64, u64); 2] {
        self.journals
            .each_ref()
            .map(|journal| (journal.identity.device, journal.identity.inode))
    }

    pub(super) fn decode(value: &Datum) -> io::Result<Self> {
        let fields =
            boot_data::fields(value, "native-historical-journals-v1", 2).map_err(data_error)?;
        let journal = |name| -> io::Result<SelectedJournal> {
            let value = boot_data::field(fields, name).map_err(data_error)?;
            let fields =
                boot_data::fields(value, "native-historical-journal-v1", 3).map_err(data_error)?;
            let field = |name| boot_data::field(fields, name).map_err(data_error);
            let path = PathBuf::from(boot_data::string(field("path")?).map_err(data_error)?);
            super::super::controller_selected_path(&path)?;
            let identity = KernelObjectIdentity {
                device: boot_data::number(field("device")?).map_err(data_error)?,
                inode: boot_data::number(field("inode")?).map_err(data_error)?,
            };
            if path == Path::new("/") || identity.device == 0 || identity.inode == 0 {
                return Err(invalid("historical directory selection is not exact"));
            }
            Ok(SelectedJournal { path, identity })
        };
        Ok(Self {
            journals: [journal("startup")?, journal("operation")?],
        })
    }

    pub(super) fn exclude_input(&self, path: &Path) -> io::Result<()> {
        if self
            .journals
            .iter()
            .any(|journal| path.starts_with(&journal.path))
        {
            return Err(invalid("historical journal contains a current input"));
        }
        Ok(())
    }

    pub(super) fn validate_selection(&self, selection: &StartupSelection) -> io::Result<()> {
        let volume = selection
            .volume
            .as_ref()
            .ok_or_else(|| invalid("historical backing absent"))?;
        if selection.job.is_some() || selection.controller.is_some() {
            return Err(invalid(
                "historical inspection cannot select a worker or controller",
            ));
        }
        let [first, second] = &self.journals;
        let paths = [&first.path, &second.path, &selection.journal];
        if first.identity == second.identity
            || paths
                .iter()
                .enumerate()
                .any(|(i, path)| paths[..i].iter().any(|other| overlaps(path, other)))
            || paths
                .iter()
                .any(|path| path.parent() != Some(Path::new(&volume.volume.mount)))
            || paths
                .iter()
                .any(|path| overlaps(path, Path::new(&volume.volume.workspace)))
            || self.journals.iter().any(|journal| {
                journal.identity.device != volume.workspace.device
                    || journal.identity == volume.workspace
            })
        {
            return Err(invalid(
                "historical journals overlap or differ from selected backing",
            ));
        }
        self.exclude_input(&selection.installation)?;
        if selection.installation.starts_with(&selection.journal)
            || Path::new(&volume.volume.image).starts_with(&selection.journal)
        {
            return Err(invalid("fresh journal contains an inspection input"));
        }
        self.exclude_input(Path::new(&volume.volume.image))
    }
}

fn overlaps(first: &Path, second: &Path) -> bool {
    first.starts_with(second) || second.starts_with(first)
}
