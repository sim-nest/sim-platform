// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Decode and compare the runtime plan carried by copied Ubuntu evidence.

use sha2::{Digest, Sha256};
use sim_kernel::{Datum, Symbol};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

/// The path the sealed `sim` image has inside the sandbox, the image name of its
/// canonical closure.
pub const PINNED_CLOSURE_IMAGE: &str = "/sim-entry";

/// The direct dependencies of the sealed `sim` image, in name order.
pub const PINNED_IMAGE_NEEDED: [&str; 4] = [
    "ld-linux-x86-64.so.2",
    "libc.so.6",
    "libgcc_s.so.1",
    "libm.so.6",
];

/// The direct dependencies of each pinned member (a name-ordered table).
const PINNED_MEMBER_NEEDED: [(&str, &[&str]); 3] = [
    ("libc.so.6", &["ld-linux-x86-64.so.2"]),
    ("libgcc_s.so.1", &["ld-linux-x86-64.so.2", "libc.so.6"]),
    ("libm.so.6", &["ld-linux-x86-64.so.2", "libc.so.6"]),
];

/// Fixed protected parent of every pinned runtime directory in production.
pub const PINNED_RUNTIME_PARENT: &str = "/opt/sim-nv12";

/// Name of the pinned dynamic loader inside the runtime directory.
pub const PINNED_RUNTIME_INTERPRETER: &str = "ld-linux-x86-64.so.2";

/// Names of the pinned shared libraries inside the runtime directory.
pub const PINNED_RUNTIME_LIBRARIES: [&str; 3] = ["libc.so.6", "libgcc_s.so.1", "libm.so.6"];

const RID_HEX_DIGITS: usize = 16;

/// The runtime directory and identifier implied by the four sealed library digests.
///
/// `RID` is the first 16 lowercase hex digits of SHA-256 over the name-sorted
/// sealed lines `HEX  NAME\n` (exactly `sha256sum` output) of
/// `ld-linux-x86-64.so.2`, `libc.so.6`, `libgcc_s.so.1` and `libm.so.6`.
/// `D` is `/opt/sim-nv12/runtime-<RID>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedRuntimePlan {
    members: BTreeMap<String, [u8; 32]>,
    rid: String,
    directory: PathBuf,
}

impl PinnedRuntimePlan {
    /// Derives the plan from exactly four sealed `HEX  NAME` lines.
    ///
    /// Each line is 64 lowercase hex digits, two spaces and one pinned member
    /// name, with no other bytes; every pinned name occurs exactly once. The
    /// order of `lines` is irrelevant.
    ///
    /// # Errors
    /// Refuses a malformed, unknown, duplicate or missing member line.
    pub fn from_sealed_lines<S: AsRef<str>>(lines: &[S]) -> io::Result<Self> {
        let mut members = BTreeMap::new();
        for line in lines {
            let (hex, name) = line
                .as_ref()
                .split_once("  ")
                .ok_or_else(|| invalid("pinned runtime line is not HEX  NAME"))?;
            if members
                .insert(name.to_owned(), parse_digest(hex)?)
                .is_some()
            {
                return Err(invalid("pinned runtime line names a member twice"));
            }
        }
        Self::from_digests(members)
    }

    fn from_digests(members: BTreeMap<String, [u8; 32]>) -> io::Result<Self> {
        let expected = pinned_names();
        if members.len() != expected.len()
            || expected.iter().any(|name| !members.contains_key(*name))
        {
            return Err(invalid(
                "pinned runtime lines differ from the four pinned members",
            ));
        }
        let mut hasher = Sha256::new();
        for (name, digest) in &members {
            hasher.update(sealed_line(name, digest));
        }
        let rid = hex(&hasher.finalize())[..RID_HEX_DIGITS].to_owned();
        let directory = Path::new(PINNED_RUNTIME_PARENT).join(format!("runtime-{rid}"));
        Ok(Self {
            members,
            rid,
            directory,
        })
    }

    /// Returns the 16-hex-digit runtime identifier.
    #[must_use]
    pub fn rid(&self) -> &str {
        &self.rid
    }

    /// Returns the derived runtime directory `D`.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Returns `D/ld-linux-x86-64.so.2`, the pinned `PT_INTERP`.
    #[must_use]
    pub fn interpreter(&self) -> PathBuf {
        self.directory.join(PINNED_RUNTIME_INTERPRETER)
    }

    /// Returns the pinned library paths in name order.
    #[must_use]
    pub fn libraries(&self) -> Vec<PathBuf> {
        PINNED_RUNTIME_LIBRARIES
            .iter()
            .map(|name| self.directory.join(name))
            .collect()
    }

    /// The one canonical closure a sealed pinned image has: the image named
    /// [`PINNED_CLOSURE_IMAGE`] (the path it runs at inside the sandbox, never
    /// its host path), this plan's interpreter and library directory, and the
    /// exact dependency edges of the sealed `sim` and its four members, in
    /// canonical order (sorted by `from` path, then `needed` name).
    ///
    /// The edge set is named, not searched for: the sealed `sim` needs exactly
    /// [`PINNED_IMAGE_NEEDED`]; `libc.so.6` needs the loader; `libgcc_s.so.1`
    /// and `libm.so.6` each need `libc.so.6` and the loader. The writer
    /// emits this canonical shape. The evidence reader checks it against the recorded closure.
    #[must_use]
    pub fn canonical_closure_datum(&self) -> Datum {
        let image = Path::new(PINNED_CLOSURE_IMAGE);
        let mut edges = Vec::new();
        for name in PINNED_IMAGE_NEEDED {
            edges.push((image.to_path_buf(), name));
        }
        for (name, dependencies) in PINNED_MEMBER_NEEDED {
            let library = self.directory.join(name);
            for dependency in dependencies {
                edges.push((library.clone(), *dependency));
            }
        }
        edges.sort_by(|(a, name_a), (b, name_b)| {
            (a.as_os_str(), name_a).cmp(&(b.as_os_str(), name_b))
        });
        let dependencies = edges
            .into_iter()
            .map(|(from, name)| Datum::Node {
                tag: Symbol::qualified("platform", "elf-runtime-dependency-v1"),
                fields: vec![
                    (Symbol::new("from"), path_datum(&from)),
                    (Symbol::new("needed"), Datum::String(name.to_owned())),
                    (
                        Symbol::new("resolved"),
                        path_datum(&self.directory.join(name)),
                    ),
                ],
            })
            .collect();
        Datum::Node {
            tag: Symbol::qualified("platform", "elf-runtime-closure-sorted-v1"),
            fields: vec![
                (Symbol::new("image"), path_datum(image)),
                (Symbol::new("interpreter"), path_datum(&self.interpreter())),
                (
                    Symbol::new("library-directory"),
                    path_datum(&self.directory),
                ),
                (Symbol::new("dependencies"), Datum::Vector(dependencies)),
            ],
        }
    }

    /// The one canonical `pinned-elf-runtime-v1` record of a sealed pinned image
    /// with entry digest `image_sha256`. The writer and the verifier both use it.
    #[must_use]
    pub fn canonical_runtime_datum(&self, image_sha256: [u8; 32]) -> Datum {
        Datum::Node {
            tag: Symbol::qualified("platform", "pinned-elf-runtime-v1"),
            fields: vec![
                (Symbol::new("rid"), Datum::String(self.rid.clone())),
                (Symbol::new("directory"), path_datum(&self.directory)),
                (
                    Symbol::new("sealed-lines"),
                    Datum::String(self.sealed_lines()),
                ),
                (
                    Symbol::new("image-sha256"),
                    Datum::Bytes(image_sha256.to_vec()),
                ),
                (Symbol::new("closure"), self.canonical_closure_datum()),
            ],
        }
    }

    /// Requires a claimed runtime record to be canonically equal to
    /// [`Self::canonical_runtime_datum`] (the closure is a writer attestation:
    /// this compares it with the plan's value and does not re-parse the image;
    /// the writer refuses any image whose real graph differs). The comparison
    /// is [`crate::canonical_datum_eq`]: a record decoded from a journal, whose
    /// codec stores node fields sorted, equals the freshly built one, while a
    /// reordered, extra, missing or altered edge, any other image digest and
    /// any other schema fail (list order stays significant).
    ///
    /// # Errors
    /// Refuses any record that is not exactly the canonical one.
    pub fn require_runtime_datum(&self, record: &Datum, image_sha256: [u8; 32]) -> io::Result<()> {
        if crate::canonical_datum_eq(record, &self.canonical_runtime_datum(image_sha256)) {
            Ok(())
        } else {
            Err(invalid("pinned runtime record differs from the plan"))
        }
    }

    /// Returns the exact name-sorted `HEX  NAME\n` lines hashed into `RID`.
    #[must_use]
    pub fn sealed_lines(&self) -> String {
        self.members
            .iter()
            .map(|(name, digest)| sealed_line(name, digest))
            .collect()
    }
}

fn pinned_names() -> [&'static str; 4] {
    [
        PINNED_RUNTIME_INTERPRETER,
        PINNED_RUNTIME_LIBRARIES[0],
        PINNED_RUNTIME_LIBRARIES[1],
        PINNED_RUNTIME_LIBRARIES[2],
    ]
}

fn sealed_line(name: &str, digest: &[u8; 32]) -> String {
    format!("{}  {name}\n", hex(digest))
}

fn parse_digest(text: &str) -> io::Result<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("pinned runtime digest is not 64 lowercase hex"));
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("pinned runtime digest is not 64 lowercase hex"))?;
    }
    Ok(digest)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn path_datum(path: &Path) -> Datum {
    Datum::Bytes(path.as_os_str().as_encoded_bytes().to_vec())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
