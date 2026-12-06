// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Strict independently installed volume policy, never incoming job authority.

use sim_kernel::Datum;
use sim_platform_linux::KernelObjectIdentity;
use std::io;

#[derive(Clone)]
pub(super) struct VolumeSelection {
    pub volume: QuotaVolumeSelection,
    #[cfg(any(test, feature = "test-support"))]
    pub reserved_bytes: u64,
    pub workspace: KernelObjectIdentity,
    pub input: Datum,
}

impl VolumeSelection {
    pub(in super::super) fn decode(value: &Datum) -> io::Result<Self> {
        let parsed = crate::native_volume_contract::decode(value)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(Self {
            volume: QuotaVolumeSelection {
                image: parsed.image.into(),
                mount: parsed.mount.into(),
                workspace: parsed.workspace.into(),

                #[cfg(any(test, feature = "test-support"))]
                hard_bytes: parsed.hard_bytes,
            },
            #[cfg(any(test, feature = "test-support"))]
            reserved_bytes: parsed.reserved_bytes,

            workspace: KernelObjectIdentity {
                device: parsed.workspace_device,
                inode: parsed.workspace_inode,
            },
            input: value.clone(),
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(in super::super) mod tests {
    use super::*;
    use crate::boot_data;
    use sim_kernel::Symbol;

    pub(in super::super) fn selection() -> Datum {
        boot_data::node(
            "native-administrative-volume-v1",
            vec![
                (
                    "configuration-root",
                    Datum::String("/srv/sim-volume-fixture".into()),
                ),
                (
                    "image",
                    Datum::String("/srv/sim-volume-fixture/backing.xfs".into()),
                ),
                (
                    "mount",
                    Datum::String("/srv/sim-volume-fixture/volume".into()),
                ),
                (
                    "workspace",
                    Datum::String("/srv/sim-volume-fixture/volume/workspace".into()),
                ),
                (
                    "filesystem-uuid",
                    Datum::String("11111111-2222-3333-4444-555555555555".into()),
                ),
                ("project", Datum::String("1".into())),
                ("hard-bytes", Datum::String("536870912".into())),
                ("hard-inodes", Datum::String("8192".into())),
                ("executable", Datum::Bool(true)),
                ("reserved-bytes", Datum::String("2147483648".into())),
                ("workload-group", Datum::String("1016".into())),
                ("workspace-device", Datum::String("1812".into())),
                ("workspace-inode", Datum::String("132".into())),
            ],
        )
    }

    #[test]
    fn exact_volume_selection_is_data_not_resource_admission() {
        let selected = VolumeSelection::decode(&selection()).unwrap();
        assert_eq!(selected.volume.hard_bytes, 536_870_912);
        assert_eq!(selected.reserved_bytes, 2_147_483_648);
        assert_eq!(selected.workspace.inode, 132);
    }

    #[test]
    fn malformed_or_unreserved_volume_selection_refuses_without_native_effects() {
        for (name, replacement) in [
            ("workload-group", "0"),
            ("workload-group", "4294967295"),
            ("workload-group", "4294967296"),
            ("workspace-inode", "0"),
            ("workspace-device", "0"),
            ("hard-bytes", "2147483648"),
            ("hard-inodes", "0"),
            ("project", "0"),
            ("image", "/foreign/backing.xfs"),
            ("workspace", "/foreign/workspace"),
            ("configuration-root", "/srv/../foreign"),
            ("filesystem-uuid", "invalid"),
            ("reserved-bytes", "02147483648"),
        ] {
            let mut value = selection();
            let Datum::Node { fields, .. } = &mut value else {
                panic!("node")
            };
            fields
                .iter_mut()
                .find(|(key, _)| key == &Symbol::new(name))
                .unwrap()
                .1 = Datum::String(replacement.into());
            assert!(
                VolumeSelection::decode(&value).is_err(),
                "{name}={replacement}"
            );
        }
        let mut value = selection();
        let Datum::Node { fields, .. } = &mut value else {
            panic!("node")
        };
        fields.push((Symbol::new("grant"), Datum::Bool(true)));
        assert!(VolumeSelection::decode(&value).is_err());
    }
}

#[derive(Clone)]
pub(super) struct QuotaVolumeSelection {
    /// Root-owned physical backing image beneath that directory.
    pub image: String,
    /// Exact root mountpoint beneath the configuration directory.
    pub mount: String,
    /// Exact project directory immediately beneath the mountpoint.
    pub workspace: String,
    /// Finite hard allocation bound in bytes, divisible by 1024.
    #[cfg(any(test, feature = "test-support"))]
    pub hard_bytes: u64,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) use tests::selection as volume_selection;
