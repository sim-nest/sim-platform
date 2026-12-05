// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Closed protected DATA selector; it grants no writer or native authority.

use super::{Mode, boot_data, invalid, io};
use sim_kernel::{Datum, Symbol};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Owner {
    NativeOwner,
    OperationLifecycle,
}

impl Owner {
    pub(super) fn decode(value: &Datum) -> io::Result<Self> {
        match boot_data::string(value).map_err(super::super::super::data_error)? {
            "native-owner" => Ok(Self::NativeOwner),
            "operation-lifecycle" => Ok(Self::OperationLifecycle),
            _ => Err(invalid("unsupported acknowledgement owner")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct Selection {
    pub owner: Owner,
    pub mode: Mode,
}

impl Selection {
    pub(in super::super) fn native(mode: Mode) -> Self {
        Self {
            owner: Owner::NativeOwner,
            mode,
        }
    }

    pub(in super::super) fn decode(value: &Datum) -> io::Result<(Self, &Datum)> {
        let version_two = matches!(value, Datum::Node { tag, .. }
            if tag == &Symbol::qualified("local-check", "native-administrative-acceptance-v2"));
        let fields = boot_data::fields(
            value,
            if version_two {
                "native-administrative-acceptance-v2"
            } else {
                "native-administrative-acceptance-v1"
            },
            if version_two { 3 } else { 2 },
        )
        .map_err(super::super::super::data_error)?;
        let field = |name| boot_data::field(fields, name).map_err(super::super::super::data_error);
        let selection = if version_two {
            let owner = Owner::decode(field("acknowledgement-owner")?)?;
            let mode = Mode::decode(field("phase")?)?;
            if owner == Owner::OperationLifecycle && mode.records_release_error() {
                return Err(invalid(
                    "released-error acknowledgement requires native owner",
                ));
            }
            if owner == Owner::OperationLifecycle && mode == Mode::OwnerRefusal {
                return Err(invalid("owner-refusal specimen requires native owner"));
            }
            Self { owner, mode }
        } else {
            Self::native(Mode::decode(field("native-preparation-acknowledgement")?)?)
        };
        Ok((selection, field("startup")?))
    }
}
