// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

struct LifecycleAssembly<'a> {
    completed: Datum,
    operation_id: &'a sim_kernel::ContentId,
    dispatch_id: &'a sim_kernel::ContentId,
    receipt_id: &'a sim_kernel::ContentId,
    preparation_id: &'a sim_kernel::ContentId,
    reservation_id: &'a sim_kernel::ContentId,
    release_id: &'a sim_kernel::ContentId,
    result: FixtureResult,
    released_error: Option<(&'static str, &'static str)>,
    intent: Datum,
    grant: Datum,
    negative: Datum,
    lease: Datum,
    dispatch: Datum,
    attempt: Datum,
    reservation: Datum,
    preparation: Datum,
    release: Datum,
    receipt: Datum,
    cancellation: CancellationRow,
    phase: &'a str,
    native_preparation: Datum,
    selected_volume: Datum,
    native_destination: Datum,
    invocation: Datum,
    stopped: bool,
    marker: Vec<u8>,
    inputs: Datum,
    job: Vec<u8>,
    completed_outcome: CompletedOutcome,
    postimages: Option<Datum>,
}

/// Acknowledgement cut derived from the fixture phase.
///
/// The four recorded flags are one phase, not independent booleans.
#[derive(Clone, Copy)]
enum CutPhase {
    BeforeCas,
    BeforeAcknowledgement,
    Observe,
}

impl CutPhase {
    fn committed(self) -> bool {
        !matches!(self, Self::BeforeCas)
    }

    fn released(self) -> bool {
        matches!(self, Self::Observe)
    }

    fn verified(self) -> bool {
        matches!(self, Self::Observe)
    }

    fn injected(self) -> bool {
        !matches!(self, Self::Observe)
    }

    fn count(self, observed_rows: usize) -> usize {
        match self {
            Self::BeforeCas => 5,
            Self::BeforeAcknowledgement => 6,
            Self::Observe => observed_rows,
        }
    }
}

struct JournalCut {
    selected: Vec<Datum>,
    before: Datum,
    after: Datum,
    cut_entry: Datum,
    phase: CutPhase,
    outcome_id: sim_kernel::ContentId,
}

fn take_datum(slot: &mut Datum) -> Datum {
    std::mem::replace(slot, Datum::Nil)
}

fn assemble_lifecycle_fixture(mut build: LifecycleAssembly<'_>) -> Fixture {
    let (outcome, outcome_id) = sealed_outcome(&build);
    let (grant_id, rows) = lifecycle_rows(&mut build, outcome);
    let cut = journal_cut(&build, rows, &grant_id, outcome_id);
    render_fixture(build, cut)
}

fn sealed_outcome(build: &LifecycleAssembly<'_>) -> (Datum, sim_kernel::ContentId) {
    let completed_info = super::observation(
        &build.completed,
        &ObservationLinks {
            operation: build.operation_id,
            dispatch: Some(build.dispatch_id),
            receipt: Some(build.receipt_id),
            preparation: Some(build.preparation_id),
            reservation: Some(build.reservation_id),
            release: Some(build.release_id),
            step: "receipt-persisted",
            response: ExpectedResponse::Completed,
        },
    );
    let outcome = operation(
        "outcome-v2",
        vec![
            ("operation", id("operation", build.operation_id)),
            (
                "observation",
                id("operation", &build.completed.content_id().unwrap()),
            ),
            (
                "value",
                match build.result {
                    FixtureResult::Satisfied if build.released_error.is_none() => operation(
                        "verified-v1",
                        vec![(
                            "evidence",
                            id("operation", &completed_info.unwrap().evidence),
                        )],
                    ),
                    // Prepared custody makes a negative observation Uncertain.
                    // The domain class is the observation, not this outcome.
                    _ => operation(
                        "uncertain-v1",
                        vec![(
                            "last-durable-step",
                            Datum::Symbol(Symbol::qualified(
                                "operation-step",
                                "observation-persisted",
                            )),
                        )],
                    ),
                },
            ),
            ("schema", Datum::String("operation/outcome-v2".into())),
        ],
    );
    let outcome_id = outcome.content_id().unwrap();
    (outcome, outcome_id)
}

fn lifecycle_rows(
    build: &mut LifecycleAssembly<'_>,
    outcome: Datum,
) -> (sim_kernel::ContentId, Vec<(&'static str, Vec<Datum>)>) {
    let grant_id = build.grant.content_id().unwrap();
    let rows = vec![
        (
            "lifecycle-intent-persisted",
            vec![take_datum(&mut build.intent), take_datum(&mut build.grant)],
        ),
        (
            "lifecycle-observation-persisted",
            vec![take_datum(&mut build.negative)],
        ),
        (
            "lifecycle-lease-acquired",
            vec![take_datum(&mut build.lease)],
        ),
        (
            "lifecycle-dispatch-persisted",
            vec![
                take_datum(&mut build.dispatch),
                take_datum(&mut build.attempt),
            ],
        ),
        (
            "lifecycle-reservation-intent-persisted",
            vec![take_datum(&mut build.reservation)],
        ),
        (
            "lifecycle-preparation-persisted",
            vec![build.preparation.clone()],
        ),
        (
            "lifecycle-release-intent-persisted",
            vec![take_datum(&mut build.release)],
        ),
        (
            "lifecycle-receipt-persisted",
            vec![take_datum(&mut build.receipt)],
        ),
        (
            "lifecycle-observation-persisted",
            vec![take_datum(&mut build.completed)],
        ),
        ("lifecycle-outcome-persisted", vec![outcome]),
    ];
    (grant_id, rows)
}

fn journal_cut(
    build: &LifecycleAssembly<'_>,
    mut rows: Vec<(&'static str, Vec<Datum>)>,
    grant_id: &sim_kernel::ContentId,
    outcome_id: sim_kernel::ContentId,
) -> JournalCut {
    // The installed controller's cancellation lands while the released
    // payload runs: right after the release intent, before its receipt.
    let reason = match build.cancellation {
        CancellationRow::ByResult => {
            matches!(build.result, FixtureResult::StoppedCancellation).then_some(BUILD_CANCELLATION)
        }
        CancellationRow::Absent => None,
        CancellationRow::Present(reason) => Some(reason),
    };
    if let Some(reason) = reason {
        rows.insert(
            7,
            (
                "lifecycle-cancellation-intent-persisted",
                vec![cancellation_intent(build.operation_id, grant_id, reason)],
            ),
        );
    }
    let observed_rows = rows.len();
    let all = journal(rows);
    let before = report_head(&journal_entry(&all[4]));
    let phase = match build.phase {
        "before-cas" => CutPhase::BeforeCas,
        "before-acknowledgement" => CutPhase::BeforeAcknowledgement,
        "observe" => CutPhase::Observe,
        _ => panic!("phase"),
    };
    let selected = all[..phase.count(observed_rows)].to_vec();
    JournalCut {
        after: report_head(&journal_entry(selected.last().unwrap())),
        cut_entry: journal_entry(&all[5]).canonical_datum(),
        selected,
        before,
        phase,
        outcome_id,
    }
}

fn render_fixture(mut build: LifecycleAssembly<'_>, cut: JournalCut) -> Fixture {
    let recorded = local(
        "lifecycle-preparation-acknowledgement-cut-v1",
        vec![
            (
                "acknowledgement-owner",
                Datum::String("operation-lifecycle".into()),
            ),
            ("phase", Datum::String(build.phase.into())),
            ("entry", cut.cut_entry.clone()),
            ("fence", Datum::String("1".into())),
            ("selected-predecessor", cut.before.clone()),
            ("preparation", build.preparation.clone()),
            (
                "native-preparation",
                take_datum(&mut build.native_preparation),
            ),
            ("injected", Datum::Bool(cut.phase.injected())),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let state = local(
        "lifecycle-acknowledgement-state-v2",
        vec![
            ("phase", Datum::String(build.phase.into())),
            ("before-head", cut.before),
            ("after-head", cut.after),
            ("cut-entry", cut.cut_entry),
            ("preparation", take_datum(&mut build.preparation)),
            ("journal", Datum::Vector(cut.selected)),
            ("committed", Datum::Bool(cut.phase.committed())),
            ("release-intent", Datum::Bool(cut.phase.released())),
            ("verified-outcome", Datum::Bool(cut.phase.verified())),
            ("m5-qualified", Datum::Bool(false)),
        ],
    );
    let cleanup = cleanup_observation(&mut build);
    let canary = acknowledgement_canary(&mut build);
    let positive = if cut.phase.verified() {
        local(
            "native-acknowledgement-control-v1",
            vec![
                (
                    "verified-outcome",
                    super::super::identity(&cut.outcome_id),
                ),
                (
                    "stdout",
                    Datum::Bytes(if build.stopped {
                        take_datum_bytes(&mut build.marker)
                    } else {
                        b"passed".to_vec()
                    }),
                ),
                ("stderr", Datum::Bytes(Vec::new())),
            ],
        )
    } else {
        Datum::Nil
    };
    Fixture {
        cut: recorded,
        state,
        cleanup,
        positive,
        canary,
        inputs: take_datum(&mut build.inputs),
        job: std::mem::take(&mut build.job),
        outcome: build.completed_outcome,
        postimages: build.postimages.take(),
    }
}

fn cleanup_observation(build: &mut LifecycleAssembly<'_>) -> Datum {
    local(
        "native-cleanup-observed-v1",
        vec![
            ("destination", take_datum(&mut build.native_destination)),
            (
                "volume",
                volume_observation(take_datum(&mut build.selected_volume)),
            ),
            ("scratch-selected", Datum::Bool(true)),
            ("workspace-empty", Datum::Bool(true)),
            ("m5-qualified", Datum::Bool(false)),
        ],
    )
}

fn acknowledgement_canary(build: &mut LifecycleAssembly<'_>) -> Datum {
    local(
        "native-acknowledgement-canary-removed-v1",
        vec![
            (
                "before",
                local(
                    "native-acknowledgement-canary-v1",
                    vec![
                        (
                            "path",
                            Datum::String(".sim-native-acknowledgement-canary-v1".into()),
                        ),
                        ("bytes", Datum::Bytes(build.dispatch_id.bytes.to_vec())),
                        ("invocation", take_datum(&mut build.invocation)),
                    ],
                ),
            ),
            ("absent", Datum::Bool(true)),
        ],
    )
}

fn take_datum_bytes(slot: &mut Vec<u8>) -> Vec<u8> {
    std::mem::take(slot)
}
