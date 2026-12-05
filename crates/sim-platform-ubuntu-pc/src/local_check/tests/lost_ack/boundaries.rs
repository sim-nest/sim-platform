// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Crash recovery and control closure for one local check.

use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use sim_kernel::{ContentId, Datum};
use sim_lib_exec::{
    ArgAtom, CleanupContract, CommandInvocation, CommandReplayPolicy, CommandResource,
    CommandRoute, CommandSpec, LauncherRegistry, LocalCheckRequest, NetworkAccess, OutputContract,
    OutputExpectation, OutputState, ProcessBudget, ProcessCancellation, ProgramRef, ProjectRootRef,
    ResourceAccess, SandboxAttempt, SandboxControl, SandboxEvidence, SandboxLauncher,
    SandboxReport, SandboxRequest, SandboxResult, SealedBindings,
};
use sim_lib_journal::{
    Admission, JournalBackend, JournalError, JournalHead, JournalObject, MemoryBackend,
    StoredDatumRef, StoredState,
};
use sim_lib_operation_gate::{OperationError, OperationOutcome};

use super::super::super::{LocalCheckAdapter, LocalCheckError};

#[derive(Clone, Copy)]
struct CrashCut {
    admission: usize,
    after_commit: bool,
}

struct CrashInner {
    inner: MemoryBackend,
    admissions: AtomicUsize,
    cut: Mutex<Option<CrashCut>>,
    fail_read: AtomicBool,
}

#[derive(Clone)]
pub(super) struct SharedBackend(Arc<CrashInner>);

impl SharedBackend {
    pub(super) fn open() -> Self {
        Self(Arc::new(CrashInner {
            inner: MemoryBackend::default(),
            admissions: AtomicUsize::new(0),
            cut: Mutex::new(None),
            fail_read: AtomicBool::new(false),
        }))
    }

    pub(super) fn arm(&self, admission: usize, after_commit: bool) {
        self.0.admissions.store(0, Ordering::SeqCst);
        *self.0.cut.lock().expect("crash cut") = Some(CrashCut {
            admission,
            after_commit,
        });
    }

    pub(super) fn clear(&self) {
        *self.0.cut.lock().expect("crash cut") = None;
    }

    pub(super) fn fail_read(&self) {
        self.0.fail_read.store(true, Ordering::SeqCst);
    }
}

impl JournalBackend for SharedBackend {
    fn acquire_lease(&self) -> Result<sim_lib_journal::Lease, JournalError> {
        self.0.inner.acquire_lease()
    }

    fn read_state(&self) -> Result<StoredState, JournalError> {
        if self.0.fail_read.load(Ordering::SeqCst) {
            return Err(JournalError::InjectedCrash("journal read failed"));
        }
        self.0.inner.read_state()
    }

    fn admit(&self, admission: Admission) -> Result<JournalHead, JournalError> {
        let index = self.0.admissions.fetch_add(1, Ordering::SeqCst) + 1;
        let cut = *self.0.cut.lock().expect("crash cut");
        if cut.is_some_and(|cut| cut.admission == index && !cut.after_commit) {
            return Err(JournalError::InjectedCrash("before lifecycle boundary"));
        }
        let result = self.0.inner.admit(admission);
        if result.is_ok() && cut.is_some_and(|cut| cut.admission == index && cut.after_commit) {
            return Err(JournalError::InjectedCrash("after lifecycle boundary"));
        }
        result
    }

    fn put_datum(&self, object: JournalObject) -> Result<StoredDatumRef, JournalError> {
        self.0.inner.put_datum(object)
    }

    fn get_datum(&self, meaning: &ContentId) -> Result<Datum, JournalError> {
        self.0.inner.get_datum(meaning)
    }

    fn rebuild_datum_index(&self) -> Result<Vec<StoredDatumRef>, JournalError> {
        self.0.inner.rebuild_datum_index()
    }
}

struct CountingLauncher {
    work: PathBuf,
    scratch: PathBuf,
    calls: Arc<AtomicUsize>,
}

impl SandboxLauncher for CountingLauncher {
    fn id(&self) -> &'static str {
        "fixture/sandbox"
    }

    fn launch(&self, request: &SandboxRequest, _: &ProcessCancellation) -> SandboxAttempt {
        self.calls.fetch_add(1, Ordering::SeqCst);
        fs::write(self.scratch.join("temporary"), b"leak").unwrap();
        let (exit_code, stderr) = if request.argv.last().map(ArgAtom::as_str) == Some("format") {
            fs::write(self.work.join("formatted.rs"), b"fn main() {}\n").unwrap();
            (0, Vec::new())
        } else {
            (1, b"deliberate test failure".to_vec())
        };
        SandboxAttempt::Completed(SandboxResult {
            stdout: vec![],
            stderr,
            exit_code,
            report: SandboxReport {
                launcher: self.id().into(),
                controls: sandbox_controls()
                    .map(|control| SandboxEvidence {
                        control,
                        achieved: true,
                        detail: "fixture control proof".into(),
                    })
                    .collect(),
                limit_hits: vec![],
                cleanup: "fixture process group empty".into(),
            },
        })
    }
}

fn sandbox_controls() -> impl Iterator<Item = SandboxControl> {
    [
        SandboxControl::Network,
        SandboxControl::Mounts,
        SandboxControl::Root,
        SandboxControl::Environment,
        SandboxControl::Identity,
        SandboxControl::Cpu,
        SandboxControl::Memory,
        SandboxControl::WallTime,
        SandboxControl::ProcessCount,
        SandboxControl::FileCount,
        SandboxControl::FileBytes,
        SandboxControl::Output,
        SandboxControl::Stdin,
        SandboxControl::ProcessTree,
    ]
    .into_iter()
}

pub(super) struct FormatCase {
    pub(super) work: PathBuf,
    pub(super) scratch: PathBuf,
    pub(super) command: CommandSpec,
    pub(super) calls: Arc<AtomicUsize>,
    launcher: Arc<CountingLauncher>,
}

impl FormatCase {
    pub(super) fn new(label: &str) -> Self {
        Self::build(label, None)
    }

    pub(super) fn idempotent_exit(label: &str) -> Self {
        Self::build(label, Some(b"format"))
    }

    pub(super) fn idempotent_script(label: &str, script: &[u8]) -> Self {
        Self::build(label, Some(script))
    }

    fn build(label: &str, script: Option<&[u8]>) -> Self {
        let work = super::super::root(&format!("{label}-work"));
        let scratch = super::super::root(&format!("{label}-scratch"));
        fs::write(work.join("formatted.rs"), b"fn  main( ){}\n").unwrap();
        let expected = Datum::Bytes(b"fn main() {}\n".to_vec())
            .content_id()
            .unwrap();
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
        let command = if let Some(script) = script {
            idempotent_exit_command(&resources, script)
        } else {
            super::super::spec(
                "format",
                &resources,
                OutputContract::new(
                    [0],
                    vec![OutputExpectation {
                        resource: "work".into(),
                        relative_path: "formatted.rs".into(),
                        state: OutputState::FileContent(expected),
                    }],
                )
                .unwrap(),
                "fixture/sandbox",
            )
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let launcher = Arc::new(CountingLauncher {
            work: work.clone(),
            scratch: scratch.clone(),
            calls: Arc::clone(&calls),
        });
        Self {
            work,
            scratch,
            command,
            calls,
            launcher,
        }
    }

    pub(super) fn open(&self, backend: SharedBackend) -> LocalCheckAdapter<SharedBackend> {
        let mut registry = LauncherRegistry::default();
        registry
            .register(Arc::clone(&self.launcher) as Arc<dyn SandboxLauncher>)
            .unwrap();
        LocalCheckAdapter::new(
            backend,
            Arc::new(super::super::RefusingProcess),
            registry,
            [self.command.clone()],
            BTreeMap::from([
                ("work".into(), self.work.clone()),
                ("scratch".into(), self.scratch.clone()),
            ]),
        )
        .unwrap()
    }
}

impl Drop for FormatCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.work);
        let _ = fs::remove_dir_all(&self.scratch);
    }
}

pub(super) fn run(
    case: &FormatCase,
    backend: SharedBackend,
    request: &LocalCheckRequest,
    holder: &str,
    now: u64,
    expires_at: u64,
) -> Result<OperationOutcome, LocalCheckError> {
    case.open(backend).run(
        request,
        Datum::String(holder.into()),
        now,
        expires_at,
        &ProcessCancellation::default(),
    )
}

pub(super) fn is_crash(result: &Result<OperationOutcome, LocalCheckError>) -> bool {
    matches!(
        result,
        Err(LocalCheckError::Operation(OperationError::Journal(
            JournalError::InjectedCrash(_)
        )))
    )
}

fn recover(admission: usize, after_commit: bool) {
    let case = FormatCase::new(&format!("boundary-{admission}-{after_commit}"));
    let backend = SharedBackend::open();
    backend.arm(admission, after_commit);
    let request = super::super::request(&case.command, "boundary");
    let crashed = run(&case, backend.clone(), &request, "holder-a", 10, 20);
    assert!(
        is_crash(&crashed),
        "admission {admission} after {after_commit} returned {crashed:?}"
    );
    let calls_after = case.calls.load(Ordering::SeqCst);
    backend.clear();
    let recovered = run(&case, backend, &request, "holder-b", 30, 40).unwrap_or_else(|error| {
        panic!("admission {admission} after {after_commit} did not recover: {error}")
    });
    assert!(
        matches!(
            recovered,
            OperationOutcome::Verified { .. } | OperationOutcome::Diverged { .. }
        ),
        "admission {admission} after {after_commit} recovered {recovered:?}"
    );
    assert!(
        case.calls.load(Ordering::SeqCst) <= 1,
        "launch repeated after {admission}/{after_commit}"
    );
    if calls_after == 1 {
        assert_eq!(
            fs::read(case.work.join("formatted.rs")).unwrap(),
            b"fn main() {}\n"
        );
    }
}

#[test]
fn crash_before_and_after_each_durable_admission_reaches_one_outcome() {
    // Seven journal admissions and the launcher call are the eight
    // interruptible boundaries on the successful path.
    for admission in 1..=7 {
        for after_commit in [false, true] {
            recover(admission, after_commit);
        }
    }
}

#[test]
fn sealed_success_rereads_without_a_second_launch() {
    let case = FormatCase::new("closure");
    let backend = SharedBackend::open();
    let request = super::super::request(&case.command, "closure");
    let mut adapter = case.open(backend.clone());
    let outcome = adapter
        .run(
            &request,
            Datum::String("holder-a".into()),
            10,
            20,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(matches!(outcome, OperationOutcome::Verified { .. }));
    let sealed = adapter.record(&request).unwrap().unwrap();
    assert_eq!(sealed.receipts().len(), 1);
    assert_eq!(backend.read_state().unwrap().head.unwrap().sequence, 6);
    assert!(adapter.notifier_closed(&request).unwrap());
    let sealed_outcome = sealed.outcome().cloned();
    drop(adapter);
    drop(sealed);
    let mut reopened = case.open(backend);
    let again = reopened
        .run(
            &request,
            Datum::String("holder-b".into()),
            30,
            40,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert_eq!(again, sealed_outcome.unwrap());
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        reopened.record(&request).unwrap().unwrap().receipts().len(),
        1
    );
    assert!(reopened.notifier_closed(&request).unwrap());
    fs::write(case.scratch.join("orphan"), b"x").unwrap();
    assert!(!reopened.notifier_closed(&request).unwrap());
    assert!(matches!(
        reopened.record(&request).unwrap().unwrap().outcome(),
        Some(OperationOutcome::Verified { .. })
    ));
    fs::remove_file(case.scratch.join("orphan")).unwrap();
    assert!(reopened.notifier_closed(&request).unwrap());
}

#[test]
fn stop_cleans_scratch_without_a_launch() {
    let case = FormatCase::new("stop");
    fs::write(case.scratch.join("leak"), b"x").unwrap();
    let request = super::super::request(&case.command, "stop");
    let mut adapter = case.open(SharedBackend::open());
    adapter.request_stop();
    let error = adapter
        .run(
            &request,
            Datum::String("holder".into()),
            1,
            2,
            &ProcessCancellation::default(),
        )
        .unwrap_err();
    assert!(matches!(
        error,
        LocalCheckError::ControlHeld("stop cancelled further dispatch")
    ));
    assert_eq!(case.calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read_dir(&case.scratch).unwrap().count(), 0);
    assert!(adapter.record(&request).unwrap().is_none());
    assert!(!adapter.notifier_closed(&request).unwrap());
}

#[test]
fn pause_starts_nothing_and_resume_rereads_the_resource() {
    let case = FormatCase::new("pause");
    let request = super::super::request(&case.command, "pause");
    let mut adapter = case.open(SharedBackend::open());
    adapter.request_pause();
    let held = adapter
        .run(
            &request,
            Datum::String("holder".into()),
            1,
            2,
            &ProcessCancellation::default(),
        )
        .unwrap_err();
    assert!(matches!(
        held,
        LocalCheckError::ControlHeld("pause starts no work")
    ));
    assert_eq!(case.calls.load(Ordering::SeqCst), 0);
    fs::write(case.work.join("formatted.rs"), b"fn main() {}\n").unwrap();
    adapter.request_resume();
    let outcome = adapter
        .run(
            &request,
            Datum::String("holder".into()),
            3,
            4,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(matches!(outcome, OperationOutcome::AlreadyTrue { .. }));
    assert_eq!(case.calls.load(Ordering::SeqCst), 0);
    assert!(!adapter.notifier_closed(&request).unwrap());
}

#[test]
fn drain_reduces_only_an_admitted_check() {
    let (case, backend, request) = admitted_without_launch();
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
    assert!(matches!(
        reduced,
        OperationOutcome::Diverged { .. } | OperationOutcome::Verified { .. }
    ));
    assert_eq!(case.calls.load(Ordering::SeqCst), 0);
    let fresh = super::super::request(&case.command, "drain-new");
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
    adapter.request_resume();
    let started = adapter
        .run(
            &fresh,
            Datum::String("holder-d".into()),
            70,
            80,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(matches!(started, OperationOutcome::Verified { .. }));
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
    assert!(adapter.notifier_closed(&fresh).unwrap());
}

fn admitted_without_launch() -> (FormatCase, SharedBackend, LocalCheckRequest) {
    for admission in 1..=7 {
        let case = FormatCase::new(&format!("drain-{admission}"));
        let backend = SharedBackend::open();
        backend.arm(admission, true);
        let request = super::super::request(&case.command, "drain");
        let result = run(&case, backend.clone(), &request, "holder-a", 10, 20);
        if !is_crash(&result) || case.calls.load(Ordering::SeqCst) != 0 {
            continue;
        }
        backend.clear();
        let reader = case.open(backend.clone());
        let Some(record) = reader.record(&request).unwrap() else {
            continue;
        };
        if !record.dispatches().is_empty() && record.outcome().is_none() {
            return (case, backend, request);
        }
    }
    panic!("no crashed admission left a dispatch without a launch");
}

#[test]
fn stall_observation_does_not_restart() {
    let case = FormatCase::new("stall");
    let request = super::super::request(&case.command, "stall");
    let mut adapter = case.open(SharedBackend::open());
    adapter.observe_stall();
    assert!(matches!(
        adapter
            .run(
                &request,
                Datum::String("holder".into()),
                1,
                2,
                &ProcessCancellation::default(),
            )
            .unwrap_err(),
        LocalCheckError::ControlHeld("stalled observation is not restart permission")
    ));
    assert!(matches!(
        adapter
            .run(
                &request,
                Datum::String("holder-again".into()),
                3,
                4,
                &ProcessCancellation::default(),
            )
            .unwrap_err(),
        LocalCheckError::ControlHeld("stalled observation is not restart permission")
    ));
    assert_eq!(case.calls.load(Ordering::SeqCst), 0);
    adapter.request_resume();
    assert!(matches!(
        adapter
            .run(
                &request,
                Datum::String("holder-resume".into()),
                5,
                6,
                &ProcessCancellation::default(),
            )
            .unwrap(),
        OperationOutcome::Verified { .. }
    ));
    assert_eq!(case.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn cancelled_token_does_not_launch_and_still_cleans() {
    let case = FormatCase::new("cancel");
    fs::write(case.work.join("formatted.rs"), b"fn main() {}\n").unwrap();
    fs::write(case.scratch.join("leak"), b"x").unwrap();
    let request = super::super::request(&case.command, "cancel");
    let mut adapter = case.open(SharedBackend::open());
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
    assert!(matches!(
        error,
        LocalCheckError::ControlHeld("cancelled work was not started")
    ));
    assert_eq!(case.calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read_dir(&case.scratch).unwrap().count(), 0);
    assert!(adapter.record(&request).unwrap().is_none());
    let later = adapter
        .run(
            &request,
            Datum::String("holder-later".into()),
            3,
            4,
            &ProcessCancellation::default(),
        )
        .unwrap();
    assert!(matches!(later, OperationOutcome::AlreadyTrue { .. }));
    assert_eq!(case.calls.load(Ordering::SeqCst), 0);
}

fn idempotent_exit_command(resources: &[CommandResource], script: &[u8]) -> CommandSpec {
    CommandSpec::new(
        ProgramRef::new("shell").unwrap(),
        ProjectRootRef::new("work").unwrap(),
        CommandInvocation::Interpreter {
            flags: vec![ArgAtom::new("-c").unwrap()],
            script: script.to_vec(),
        },
        SealedBindings::literals([("PATH".into(), "/usr/bin".into())]).unwrap(),
        resources.to_vec(),
        ProcessBudget {
            timeout_ms: 5_000,
            max_output_bytes: 16 * 1024,
            stdin: None,
        },
        OutputContract::new([0], vec![]).unwrap(),
        CleanupContract::process_group(["scratch".into()]).unwrap(),
        NetworkAccess::Absent,
        CommandRoute::Sandbox {
            launcher: "fixture/sandbox".into(),
            policy: super::super::policy(resources),
        },
        CommandReplayPolicy::Idempotent,
    )
    .unwrap()
}
