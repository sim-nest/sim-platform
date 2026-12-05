// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// A target and an observer are different units, each in its own private mount
/// namespace: the same volume is the same selection and the same kernel objects
/// (device and inode) whatever the namespace, and any other volume refuses.
#[test]
fn the_same_volume_in_another_mount_namespace_is_the_same_volume() {
    use crate::native_acceptance_diagnostic::validate_same_volume;
    let original = test_volume_observation(test_volume_selection());
    // Another mount namespace, other usage counters: the same volume.
    let mut elsewhere = original.clone();
    replace_field(&mut elsewhere, "mount-namespace", object(5, 4_026_532_421));
    replace_field(
        &mut elsewhere,
        "allocated-bytes",
        Datum::String("4096".into()),
    );
    validate_same_volume(&original, &elsewhere).unwrap();
    // The process's own journal still requires its own namespace to be constant.
    assert!(
        crate::native_acceptance_diagnostic::validate_same_volume_owner(&original, &elsewhere)
            .is_err()
    );
    // A different volume refuses, field by field: the device alone, the inode
    // alone, and each of the three objects.
    let pair = |value: &Datum, owner: &str| -> (u64, u64) {
        let Datum::Node { fields, .. } = value else {
            panic!("node")
        };
        let Some((_, Datum::Node { fields, .. })) =
            fields.iter().find(|(name, _)| name == &Symbol::new(owner))
        else {
            panic!("owner object")
        };
        let number = |name: &str| {
            let Some((_, Datum::String(text))) =
                fields.iter().find(|(key, _)| key == &Symbol::new(name))
            else {
                panic!("number")
            };
            text.parse::<u64>().unwrap()
        };
        (number("device"), number("inode"))
    };
    for owner in ["configuration", "image", "workspace"] {
        let (device, inode) = pair(&original, owner);
        for (label, replacement) in [
            ("device", object(device + 1, inode)),
            ("inode", object(device, inode + 1)),
            ("both", object(99, 100)),
        ] {
            let mut other = original.clone();
            replace_field(&mut other, owner, replacement);
            assert!(
                validate_same_volume(&original, &other).is_err(),
                "{owner} {label}"
            );
        }
    }
    // Any change of the selection refuses: the filesystem UUID, the root, the
    // limits, every field it carries, and a wholly different selection.
    let selection = {
        let Datum::Node { fields, .. } = &original else {
            panic!("node")
        };
        fields
            .iter()
            .find(|(name, _)| name == &Symbol::new("selection"))
            .unwrap()
            .1
            .clone()
    };
    let Datum::Node { fields, .. } = &selection else {
        panic!("the selection is a node")
    };
    for (name, _) in fields {
        let mut changed = selection.clone();
        replace_field(&mut changed, &name.name, Datum::String("another".into()));
        let mut other = original.clone();
        replace_field(&mut other, "selection", changed);
        assert!(
            validate_same_volume(&original, &other).is_err(),
            "selection field {}",
            name.name
        );
    }
    let mut other = original.clone();
    replace_field(
        &mut other,
        "selection",
        Datum::String("another volume".into()),
    );
    assert!(validate_same_volume(&original, &other).is_err());
}

#[test]
fn exported_incomplete_verifier_joins_cleanup_and_refuses_rechained_payload() {
    let lifecycle = test_lifecycle_fixture("before-cas");
    let operation = test_operation_snapshot(&lifecycle);
    let valid = startup_fixture(&lifecycle, StartupMode::Incomplete, None);
    let log = format!(
        "SIM_NATIVE_ACCEPTANCE_CUT_BINARY {}\nsim: injected before CAS\nSIM_COMPONENT_TERMINAL unit=test.service invocation={TEST_INVOCATION} result=exit-code code=exited status=2\n",
        hex(lifecycle.cut.clone()),
    );
    let incomplete = verify_incomplete_before_final_native_acceptance(
        &log,
        &valid.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    );
    assert!(incomplete.is_ok(), "{incomplete:?}");
    let incomplete = incomplete.unwrap();
    assert_eq!(
        incomplete.class(),
        NativeAcceptanceClass::IncompleteBeforeFinalBeforeCas
    );
    assert!(incomplete.summary().contains("m5-qualified=false"));
    let foreign = startup_fixture(
        &lifecycle,
        StartupMode::Incomplete,
        Some((19, Datum::String("foreign cleanup".into()))),
    );
    assert!(
        verify_incomplete_before_final_native_acceptance(
            &log,
            &foreign.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err()
    );
}

#[test]
fn terminalized_incomplete_verifier_binds_final_diagnostic_and_refuses_substitution() {
    let lifecycle = test_lifecycle_fixture("before-cas");
    let operation = test_operation_snapshot(&lifecycle);
    let valid = startup_fixture(&lifecycle, StartupMode::TerminalizedIncomplete, None);
    let log = terminalized_incomplete_log(&lifecycle, &valid);
    let verified = verify_terminalized_incomplete_before_final_details(
        &log,
        &valid.snapshot,
        &operation,
        &lifecycle.job,
        "test.service",
        TEST_INVOCATION,
    );
    assert!(verified.is_ok(), "{verified:?}");

    let substituted = startup_fixture(
        &lifecycle,
        StartupMode::TerminalizedIncomplete,
        Some((20, Datum::Nil)),
    );
    assert!(
        verify_terminalized_incomplete_before_final_details(
            &log,
            &substituted.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err()
    );

    let pre_diagnostic = startup_fixture(&lifecycle, StartupMode::Incomplete, None);
    assert!(
        verify_terminalized_incomplete_before_final_details(
            &log,
            &pre_diagnostic.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err()
    );

    let mut abandonment =
        valid.snapshot.datums()[&valid.snapshot.entries()[15].payloads[0]].clone();
    let mut failure = field(&abandonment, "failure").clone();
    replace_field(
        &mut failure,
        "cause",
        Datum::String("injected crash at before-acknowledgement".into()),
    );
    replace_field(&mut abandonment, "failure", failure);
    let wrong_cause = startup_fixture(
        &lifecycle,
        StartupMode::TerminalizedIncomplete,
        Some((15, abandonment)),
    );
    let wrong_cause_log = terminalized_incomplete_log(&lifecycle, &wrong_cause);
    assert!(
        verify_terminalized_incomplete_before_final_details(
            &wrong_cause_log,
            &wrong_cause.snapshot,
            &operation,
            &lifecycle.job,
            "test.service",
            TEST_INVOCATION,
        )
        .is_err()
    );
}

#[test]
fn the_installed_job_verifier_joins_its_content_pins_to_the_prepared_images() {
    let lifecycle = test_lifecycle_fixture("observe");
    let operation = test_operation_snapshot(&lifecycle);
    let records = project_verified_lifecycle_records(&operation).unwrap();
    let record = records.values().next().unwrap();
    let fixture = startup_fixture(&lifecycle, StartupMode::Complete, None);
    let claim =
        native_acceptance_diagnostic::complete_installed_job_claim(&fixture.snapshot).unwrap();
    // The fixture job has no read-only input; its preparation, with the
    // prepared runtime dependency removed, prepared exactly its content.
    let mut preparation = corpus::native_preparation(&fixture.snapshot)
        .unwrap()
        .clone();
    let Datum::Node { fields, .. } = &mut preparation else {
        panic!("native preparation node")
    };
    let images = &mut fields
        .iter_mut()
        .find(|(name, _)| name == &Symbol::new("entry-image"))
        .unwrap()
        .1;
    replace_field(images, "dependencies", Datum::Vector(vec![]));
    let Datum::Bytes(program) = field(field(images, "program"), "sha256").clone() else {
        panic!("prepared program digest")
    };
    let startup = startup_fixture(&lifecycle, StartupMode::Complete, Some((14, preparation)));
    // The fixture job in its content-pinned form: every other job and
    // provider fact stays the fixture's own, so the join of the content pins
    // to the prepared images alone decides.
    let pinned = |pin: &[u8]| {
        let (_, tree) =
            sim_codec_binary::decode_frame(sim_kernel::CodecId(0), &lifecycle.job).unwrap();
        let mut value = Datum::try_from(tree).unwrap();
        let Datum::Node { tag, fields } = &mut value else {
            panic!("installed job node")
        };
        *tag = Symbol::qualified("local-check", "native-administrative-pinned-job-v1");
        fields.push((Symbol::new("input-pins"), Datum::Vector(vec![])));
        fields.push((Symbol::new("program-sha256"), Datum::Bytes(pin.to_vec())));
        let job = encode_frame(&Expr::from(value)).unwrap().0;
        let identity = Datum::Bytes(job.clone()).content_id().unwrap();
        (job, (identity, claim.1.clone(), claim.2))
    };
    let refused = |job: &[u8],
                   job_claim: &(sim_kernel::ContentId, evidence_exec::CommandId, u32),
                   startup: &VerifiedSnapshot| {
        validate_installed_job(job, job_claim, record, startup)
            .err()
            .unwrap()
            .to_string()
    };
    let (job, pinned_claim) = pinned(program.as_slice());
    let verified = validate_installed_job(&job, &pinned_claim, record, &startup.snapshot).unwrap();
    assert_eq!(verified.command.id(), &claim.1);
    // A prepared dependency the job does not pin.
    assert_eq!(
        refused(&job, &pinned_claim, &fixture.snapshot),
        "prepared images differ from the installed content pins"
    );
    // A program other than the pinned one was prepared.
    let mut other = program.clone();
    other[0] ^= 1;
    let (job, pinned_claim) = pinned(other.as_slice());
    assert_eq!(
        refused(&job, &pinned_claim, &startup.snapshot),
        "prepared images differ from the installed content pins"
    );
}

#[test]
fn prepared_images_must_be_exactly_the_installed_content_pins() {
    use sha2::{Digest, Sha256};
    let manifest = Datum::Node {
        tag: Symbol::qualified("platform", "protected-regular-tree-v1"),
        fields: vec![(Symbol::new("entries"), Datum::Vector(vec![]))],
    };
    let manifest_pin: [u8; 32] = Sha256::digest(manifest.canonical_bytes().unwrap()).into();
    let selection =
        crate::administrative_installation::test_pinned_job_selection(manifest_pin, [9; 32]);
    let program = |digest: Vec<u8>| Datum::Node {
        tag: Symbol::qualified("local-check", "protected-program-content-v1"),
        fields: vec![(Symbol::new("sha256"), Datum::Bytes(digest))],
    };
    let images = |dependencies: Vec<Datum>| Datum::Node {
        tag: Symbol::qualified("local-check", "native-prepared-images-v2"),
        fields: vec![(Symbol::new("dependencies"), Datum::Vector(dependencies))],
    };
    let dependency =
        |guest: &str, manifest: Datum| Datum::Vector(vec![Datum::String(guest.into()), manifest]);
    super::content_pins_are_the_prepared_images(
        &selection,
        &images(vec![dependency("/toolchain", manifest.clone())]),
        &program(vec![9; 32]),
    )
    .unwrap();
    let other = Datum::Node {
        tag: Symbol::qualified("platform", "protected-regular-tree-v1"),
        fields: vec![(
            Symbol::new("entries"),
            Datum::Vector(vec![Datum::String("substituted".into())]),
        )],
    };
    for (images, program) in [
        // A substituted program.
        (
            images(vec![dependency("/toolchain", manifest.clone())]),
            program(vec![8; 32]),
        ),
        // A substituted read-only tree.
        (
            images(vec![dependency("/toolchain", other)]),
            program(vec![9; 32]),
        ),
        // A missing, duplicated or misplaced dependency.
        (images(vec![]), program(vec![9; 32])),
        (
            images(vec![
                dependency("/toolchain", manifest.clone()),
                dependency("/toolchain", manifest.clone()),
            ]),
            program(vec![9; 32]),
        ),
        (
            images(vec![dependency("/usr", manifest.clone())]),
            program(vec![9; 32]),
        ),
    ] {
        assert!(
            super::content_pins_are_the_prepared_images(&selection, &images, &program).is_err()
        );
    }
    // The verified record names the pins; an unpinned job names none.
    let Datum::Node { tag, .. } = super::content_pins_datum(&selection) else {
        panic!("pinned job has content pins")
    };
    assert_eq!(
        tag,
        Symbol::qualified("local-check", "installed-content-pins-v1")
    );
}
