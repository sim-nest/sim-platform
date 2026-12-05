// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Same-adapter recovery after a receipt that never became durable.

use std::{fs, sync::atomic::Ordering};

use sim_kernel::Datum;
use sim_lib_exec::ProcessCancellation;
use sim_lib_operation_gate::OperationOutcome;

use super::super::super::{LocalCheckAdapter, LocalCheckError};
use super::boundaries::{FormatCase, SharedBackend, is_crash, run};

fn launched_without_receipt() -> (FormatCase, SharedBackend, sim_lib_exec::LocalCheckRequest) {
    for admission in 1..=7 {
        for after_commit in [false, true] {
            let case = FormatCase::idempotent_exit(&format!("idem-{admission}-{after_commit}"));
            let backend = SharedBackend::open();
            backend.arm(admission, after_commit);
            let request = super::super::request(&case.command, "idem");
            let result = run(&case, backend.clone(), &request, "holder-a", 10, 20);
            if !is_crash(&result) || case.calls.load(Ordering::SeqCst) != 1 {
                continue;
            }
            backend.clear();
            let reader = case.open(backend.clone());
            let Some(record) = reader.record(&request).unwrap() else {
                continue;
            };
            if !record.dispatches().is_empty()
                && record.receipts().is_empty()
                && record.outcome().is_none()
            {
                return (case, backend, request);
            }
        }
    }
    panic!("no crash left a launch without a receipt");
}

fn same_adapter_receipt_crash(
    script: &[u8],
    label: &str,
) -> (
    FormatCase,
    LocalCheckAdapter<SharedBackend>,
    sim_lib_exec::LocalCheckRequest,
) {
    let case = FormatCase::idempotent_script(label, script);
    let backend = SharedBackend::open();
    let request = super::super::request(&case.command, label);
    let mut adapter = case.open(backend.clone());
    let mut crashed = None;
    for admission in 1..=7 {
        for after_commit in [false, true] {
            let probe = FormatCase::idempotent_script(
                &format!("{label}-probe-{admission}-{after_commit}"),
                script,
            );
            let probe_backend = SharedBackend::open();
            probe_backend.arm(admission, after_commit);
            let probe_request = super::super::request(&probe.command, label);
            let result = run(&probe, probe_backend, &probe_request, "holder-a", 10, 20);
            if is_crash(&result) && probe.calls.load(Ordering::SeqCst) == 1 {
                crashed = Some((admission, after_commit));
                break;
            }
        }
        if crashed.is_some() {
            break;
        }
    }
    let (admission, after_commit) = crashed.expect("receipt admission");
    backend.arm(admission, after_commit);
    let result = adapter.run(
        &request,
        Datum::String("holder-a".into()),
        10,
        20,
        &ProcessCancellation::default(),
    );
    assert!(is_crash(&result), "{label} returned {result:?}");
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
    backend.clear();
    let record = adapter
        .record(&request)
        .unwrap()
        .expect("dispatch survived");
    assert_eq!(record.dispatches().len(), 1);
    assert_eq!(record.receipts().len(), 0);
    assert!(record.outcome().is_none());
    (case, adapter, request)
}

#[test]
fn idempotent_recovery_and_drain_do_not_launch_again() {
    let (case, backend, request) = launched_without_receipt();
    let mut adapter = case.open(backend);
    let recovered = adapter
        .run(
            &request,
            Datum::String("holder-b".into()),
            30,
            40,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(matches!(recovered, OperationOutcome::Uncertain { .. }));
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
    let (case, backend, request) = launched_without_receipt();
    let mut adapter = case.open(backend);
    adapter.request_drain();
    let reduced = adapter
        .run(
            &request,
            Datum::String("holder-b".into()),
            30,
            40,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(matches!(reduced, OperationOutcome::Uncertain { .. }));
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
    let fresh = super::super::request(&case.command, "idem-new");
    let held = adapter
        .run(
            &fresh,
            Datum::String("holder-c".into()),
            50,
            60,
            &ProcessCancellation::default(),
        )
        .unwrap_err();
    assert!(matches!(
        held,
        LocalCheckError::ControlHeld("drain starts no new work")
    ));
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn same_adapter_cached_exit_without_a_receipt_stays_uncertain() {
    let (case, mut adapter, request) = same_adapter_receipt_crash(b"format", "cached-exit");
    let again = adapter
        .run(
            &request,
            Datum::String("holder-b".into()),
            30,
            40,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(
        matches!(again, OperationOutcome::Uncertain { .. }),
        "cached exit sealed {again:?}"
    );
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
    let record = adapter.record(&request).unwrap().unwrap();
    assert_eq!(record.receipts().len(), 0);
    assert!(matches!(
        record.outcome(),
        Some(OperationOutcome::Uncertain { .. })
    ));
}

#[test]
fn same_adapter_drain_does_not_relaunch_a_missed_exit() {
    let (case, mut adapter, request) = same_adapter_receipt_crash(b"fail", "missed-exit");
    adapter.request_drain();
    let reduced = adapter
        .run(
            &request,
            Datum::String("holder-b".into()),
            30,
            40,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(
        matches!(reduced, OperationOutcome::Uncertain { .. }),
        "drain sealed {reduced:?}"
    );
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
    let fresh = super::super::request(&case.command, "missed-exit-new");
    let held = adapter
        .run(
            &fresh,
            Datum::String("holder-c".into()),
            50,
            60,
            &ProcessCancellation::default(),
        )
        .unwrap_err();
    assert!(matches!(
        held,
        LocalCheckError::ControlHeld("drain starts no new work")
    ));
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn cancelled_token_cleans_when_the_journal_cannot_be_read() {
    let case = FormatCase::new("cancel-read");
    fs::write(case.scratch.join("leak"), b"x").unwrap();
    let backend = SharedBackend::open();
    let request = super::super::request(&case.command, "cancel-read");
    let mut adapter = case.open(backend.clone());
    backend.fail_read();
    let cancellation = ProcessCancellation::default();
    cancellation.cancel();
    let error = adapter
        .run(
            &request,
            Datum::String("holder".into()),
            1,
            2,
            &cancellation,
        )
        .unwrap_err();
    assert!(
        matches!(
            error,
            LocalCheckError::ControlHeld("cancelled work was not started")
        ),
        "cancelled read returned {error:?}"
    );
    assert_eq!(fs::read_dir(&case.scratch).unwrap().count(), 0);
    assert_eq!(case.calls.load(Ordering::SeqCst), 0);
}
