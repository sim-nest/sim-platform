// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Recorded runtime identity and sealed member grammar.

use super::*;

/// Independent golden vector: `sha256sum` of the guest's Ubuntu glibc 2.43
/// runtime, name-sorted, hashed again with `sha256sum | cut -c1-16`.
const GOLDEN_LINES: [&str; 4] = [
    "bda779ea9e9ad234f60315477d7cfd0bdde861cd8ddd9df8cdaf62f18c4cec14  ld-linux-x86-64.so.2",
    "85e64f97e348786a8fb4d9f3d52fec289e2fb86bba20f0731dfe61990525e0f7  libc.so.6",
    "9d339ecb409578d6a5d587e6c537a8f9589b8a13fefba30d167433a4b5758bee  libgcc_s.so.1",
    "1c488db6f4fe8cecb72456bc018de000b7a9b539c2994864b0416b5e8371b3d8  libm.so.6",
];
const GOLDEN_RID: &str = "9c967476576e63f1";

#[test]
fn sealed_lines_alone_derive_the_content_addressed_directory() {
    let mut shuffled = GOLDEN_LINES;
    shuffled.reverse();
    let plan = PinnedRuntimePlan::from_sealed_lines(&shuffled).unwrap();
    assert_eq!(plan.rid(), GOLDEN_RID);
    assert_eq!(
        plan.directory(),
        Path::new("/opt/sim-nv12/runtime-9c967476576e63f1")
    );
    assert_eq!(
        plan.interpreter(),
        Path::new("/opt/sim-nv12/runtime-9c967476576e63f1/ld-linux-x86-64.so.2")
    );
    assert_eq!(
        plan.libraries(),
        ["libc.so.6", "libgcc_s.so.1", "libm.so.6"]
            .map(|name| Path::new("/opt/sim-nv12/runtime-9c967476576e63f1").join(name))
    );
    assert_eq!(
        plan.sealed_lines(),
        GOLDEN_LINES.map(|line| format!("{line}\n")).concat()
    );
    let mut changed = GOLDEN_LINES;
    changed[3] = "0c488db6f4fe8cecb72456bc018de000b7a9b539c2994864b0416b5e8371b3d8  libm.so.6";
    assert_ne!(
        PinnedRuntimePlan::from_sealed_lines(&changed)
            .unwrap()
            .rid(),
        GOLDEN_RID
    );
}

#[test]
fn sealed_line_grammar_and_member_set_are_exact() {
    let digest = "ab".repeat(32);
    let mut cases = vec![
        GOLDEN_LINES[..3].to_vec(),
        [&GOLDEN_LINES[..], &GOLDEN_LINES[..1]].concat(),
    ];
    let owned = [
        format!("{}  libc.so.6", digest.to_uppercase()),
        format!("{digest} libc.so.6"),
        format!("{digest}   libc.so.6"),
        format!("{digest}  libc.so.6\n"),
        format!("{digest}  libpthread.so.0"),
        format!("{}  libc.so.6", &digest[..62]),
    ];
    let unknown = format!("{digest}  libpthread.so.0");
    cases.push([&GOLDEN_LINES[..], &[unknown.as_str()][..]].concat());
    for line in &owned {
        cases.push(vec![
            GOLDEN_LINES[0],
            line.as_str(),
            GOLDEN_LINES[2],
            GOLDEN_LINES[3],
        ]);
    }
    for lines in cases {
        assert!(
            PinnedRuntimePlan::from_sealed_lines(&lines).is_err(),
            "{lines:?}"
        );
    }
}
