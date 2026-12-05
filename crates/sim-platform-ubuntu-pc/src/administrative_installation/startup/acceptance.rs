// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Accepted modes of the copied startup record.

use super::{invalid, io};
use crate::boot_data;
use sim_kernel::Datum;

mod selection;
pub(super) use selection::{Owner, Selection};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mode {
    Observe,
    BeforeCommit,
    LostAcknowledgement,
    ReleasedError,
    ReleasedErrorFinalPublication,
    /// The released capture fails before reading any stream.
    ReleasedErrorCaptureStart,
    /// The projection final image fails before its acknowledgement.
    ReleasedErrorProjectionFinalImage,
    /// Publication of the verified capture diagnostics fails.
    ReleasedErrorDiagnosticPublication,
    /// The native owner refuses the installed command before release; no
    /// journal cut is injected and the specimen is the typed refusal itself.
    OwnerRefusal,
}

impl Mode {
    pub(super) fn decode(value: &Datum) -> io::Result<Self> {
        match boot_data::string(value).map_err(super::super::data_error)? {
            "observe" => Ok(Self::Observe),
            "before-cas" => Ok(Self::BeforeCommit),
            "before-acknowledgement" => Ok(Self::LostAcknowledgement),
            "released-error" => Ok(Self::ReleasedError),
            "released-error-final-publication" => Ok(Self::ReleasedErrorFinalPublication),
            "released-error-capture-start" => Ok(Self::ReleasedErrorCaptureStart),
            "released-error-projection-final-image" => Ok(Self::ReleasedErrorProjectionFinalImage),
            "released-error-diagnostic-publication" => Ok(Self::ReleasedErrorDiagnosticPublication),
            "owner-refusal" => Ok(Self::OwnerRefusal),
            _ => Err(invalid(
                "unsupported native preparation acknowledgement specimen",
            )),
        }
    }

    fn records_release_error(self) -> bool {
        matches!(
            self,
            Self::ReleasedError
                | Self::ReleasedErrorFinalPublication
                | Self::ReleasedErrorCaptureStart
                | Self::ReleasedErrorProjectionFinalImage
                | Self::ReleasedErrorDiagnosticPublication
        )
    }
}
