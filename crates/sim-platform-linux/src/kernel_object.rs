// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// Identity of a retained kernel object; not a serialized ownership token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelObjectIdentity {
    /// Filesystem device identity.
    pub device: u64,
    /// Inode identity, pinned by the associated live file handle.
    pub inode: u64,
}
