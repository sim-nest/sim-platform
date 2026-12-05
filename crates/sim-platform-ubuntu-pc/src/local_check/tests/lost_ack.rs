// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use sim_kernel::{CapabilityName, Datum};
use sim_lib_exec::{
    CapabilityGrantRef, CleanupContract, CommandInvocation, CommandReplayPolicy, CommandResource,
    CommandRoute, CommandSpec, DispatchEvidence, LauncherRegistry, LocalCheckRequest,
    NetworkAccess, OutputContract, ProcessAttempt, ProcessBudget, ProcessCancellation, ProcessPort,
    ProcessRequest, ProgramRef, ProjectRootRef, ResourceAccess, SandboxAttempt, SandboxLauncher,
    SandboxRefusal, SandboxRequest, SealedBindings,
};
use sim_lib_journal::MemoryBackend;
use sim_lib_operation_gate::OperationOutcome;

use super::super::LocalCheckAdapter;

mod boundaries;
mod same_adapter;

fn process_command(resources: Vec<CommandResource>) -> CommandSpec {
    CommandSpec::new(
        ProgramRef::new("tool").unwrap(),
        ProjectRootRef::new("work").unwrap(),
        CommandInvocation::Argv(vec![]),
        SealedBindings::empty(),
        resources,
        ProcessBudget {
            timeout_ms: 1_000,
            max_output_bytes: 100,
            stdin: None,
        },
        OutputContract::new([0], vec![]).unwrap(),
        CleanupContract::process_group(std::collections::BTreeSet::new()).unwrap(),
        NetworkAccess::Scoped(CapabilityName::new("network/test")),
        CommandRoute::Process,
        CommandReplayPolicy::ExactlyOnce,
    )
    .unwrap()
}

fn process_request(command: &CommandSpec) -> LocalCheckRequest {
    super::request(command, "lost-ack").with_network_grant(
        CapabilityName::new("network/test"),
        CapabilityGrantRef::new("grant/network-test").unwrap(),
    )
}

fn assert_later_lease_keeps_uncertainty(
    adapter: &mut LocalCheckAdapter<MemoryBackend>,
    request: &LocalCheckRequest,
    calls: &AtomicUsize,
) {
    let first = adapter
        .run(
            request,
            Datum::String("operator".into()),
            1,
            2,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(
        matches!(first, OperationOutcome::Uncertain { .. }),
        "lost acknowledgement sealed {first:?}"
    );
    let second = adapter
        .run(
            request,
            Datum::String("operator-later".into()),
            3,
            4,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert_eq!(second, first);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let recorded = adapter
        .record(request)
        .unwrap()
        .expect("durable lifecycle record");
    assert!(
        recorded.receipts().is_empty(),
        "lost acknowledgement was stored as a receipt"
    );
    assert_eq!(recorded.dispatches().len(), 1);
    assert!(matches!(
        recorded.outcome(),
        Some(OperationOutcome::Uncertain { .. })
    ));
}

struct UnknownProcess {
    calls: Arc<AtomicUsize>,
}

impl ProcessPort for UnknownProcess {
    fn run(&self, _: &ProcessRequest, _: &ProcessCancellation) -> ProcessAttempt {
        self.calls.fetch_add(1, Ordering::SeqCst);
        ProcessAttempt::UnknownAfterDispatch {
            evidence: DispatchEvidence {
                provider: "fixture/process".into(),
                stage: "wait".into(),
                detail: "acknowledgement was not returned".into(),
            },
        }
    }
}

struct UnknownLauncher {
    calls: Arc<AtomicUsize>,
}

impl SandboxLauncher for UnknownLauncher {
    fn id(&self) -> &'static str {
        "fixture/sandbox"
    }

    fn launch(&self, _: &SandboxRequest, _: &ProcessCancellation) -> SandboxAttempt {
        self.calls.fetch_add(1, Ordering::SeqCst);
        SandboxAttempt::Unknown(SandboxRefusal {
            launcher: self.id().into(),
            reason: "acknowledgement was not returned".into(),
            report: None,
        })
    }
}

#[test]
fn unknown_process_stays_uncertain_and_a_later_lease_does_not_replay() {
    let calls = Arc::new(AtomicUsize::new(0));
    let work = super::root("lost-ack-process");
    let resources = vec![CommandResource {
        source: "work".into(),
        guest_path: "/work".into(),
        access: ResourceAccess::Writable,
    }];
    let command = process_command(resources.clone());
    let mut adapter = LocalCheckAdapter::new(
        MemoryBackend::default(),
        Arc::new(UnknownProcess {
            calls: Arc::clone(&calls),
        }),
        LauncherRegistry::default(),
        [command.clone()],
        std::collections::BTreeMap::from([("work".into(), work.clone())]),
    )
    .unwrap();
    assert_later_lease_keeps_uncertainty(&mut adapter, &process_request(&command), &calls);
    std::fs::remove_dir_all(work).unwrap();
}

#[test]
fn unknown_sandbox_stays_uncertain_and_a_later_lease_does_not_replay() {
    let calls = Arc::new(AtomicUsize::new(0));
    let work = super::root("lost-ack-sandbox-work");
    let scratch = super::root("lost-ack-sandbox-scratch");
    let resources = vec![
        CommandResource {
            source: "work".into(),
            guest_path: "/work".into(),
            access: ResourceAccess::Writable,
        },
        CommandResource {
            source: "scratch".into(),
            guest_path: "/scratch".into(),
            access: ResourceAccess::Writable,
        },
    ];
    let command = super::spec(
        "noop",
        &resources,
        OutputContract::new([0], vec![]).unwrap(),
        "fixture/sandbox",
    );
    let mut registry = LauncherRegistry::default();
    registry
        .register(Arc::new(UnknownLauncher {
            calls: Arc::clone(&calls),
        }))
        .unwrap();
    let mut adapter = LocalCheckAdapter::new(
        MemoryBackend::default(),
        Arc::new(super::RefusingProcess),
        registry,
        [command.clone()],
        std::collections::BTreeMap::from([
            ("work".into(), work.clone()),
            ("scratch".into(), scratch.clone()),
        ]),
    )
    .unwrap();
    assert_later_lease_keeps_uncertainty(
        &mut adapter,
        &super::request(&command, "lost-ack"),
        &calls,
    );
    std::fs::remove_dir_all(work).unwrap();
    std::fs::remove_dir_all(scratch).unwrap();
}
