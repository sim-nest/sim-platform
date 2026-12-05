// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#[test]
fn only_the_installed_v3_observer_names_the_dispatch_performer() {
    let command = "core/sha256-datum-v1:00";
    let inputs = local(
        "administrative-consumed-startup-v2",
        vec![
            ("startup", consumed_inputs()),
            ("job", Datum::String("installed job identity".into())),
        ],
    );
    let observer = test_installed_observer(command, &inputs);
    let performer = super::installed_observer(&observer, command, &inputs).unwrap();
    assert_eq!(performer, field(&observer, "performer").unwrap());
    assert!(
        super::installed_observer(&observer, "core/sha256-datum-v1:11", &inputs).is_err(),
        "a performer of another command"
    );
    let other_job = local(
        "administrative-consumed-startup-v2",
        vec![
            ("startup", consumed_inputs()),
            ("job", Datum::String("another installed job".into())),
        ],
    );
    assert!(
        super::installed_observer(&observer, command, &other_job).is_err(),
        "a provider of another installed job"
    );
    let forged = test_installed_observer(command, &other_job);
    assert!(
        super::installed_observer(&forged, command, &inputs).is_err(),
        "a self-consistent observer whose provider is not the consumed startup"
    );
    let retired = local(
        "local-check-prepared-observer-v1",
        vec![
            (
                "launcher",
                Datum::String("platform/sandbox/ubuntu-bwrap".into()),
            ),
            (
                "observer",
                Datum::String("platform/sandbox/ubuntu-bwrap/native-observer-v1".into()),
            ),
        ],
    );
    assert!(super::installed_observer(&retired, command, &inputs).is_err());

    let ids = |seed: &str| Datum::String(seed.into()).content_id().unwrap();
    let (operation_id, grant_id, lease_id, attempt_id) =
        (ids("operation"), ids("grant"), ids("lease"), ids("attempt"));
    let dispatch_with = |performer: Datum| {
        operation(
            "fenced-dispatch-v1",
            vec![
                ("operation", id("operation", &operation_id)),
                ("grant", id("operation", &grant_id)),
                ("attempt", id("operation", &attempt_id)),
                ("lease", id("operation", &lease_id)),
                ("performer", performer),
            ],
        )
    };
    let bind = |value: &Datum| {
        super::dispatch(
            value,
            &operation_id,
            &grant_id,
            &lease_id,
            &attempt_id,
            performer,
        )
    };
    assert!(bind(&dispatch_with(performer.clone())).is_ok());
    assert!(
        bind(&dispatch_with(Datum::String(
            "platform/site/ubuntu-pc/local-check-performer".into()
        )))
        .is_err(),
        "the retired string performer"
    );
}

#[test]
fn a_cancellation_row_occurs_exactly_for_a_stop_after_cancellation() {
    let cancelled = stopped_cancellation_fixture();
    assert_eq!(
        validate_completed(
            &cancelled.cut,
            &cancelled.state,
            &cancelled.cleanup,
            &cancelled.positive,
            &cancelled.canary,
            &cancelled.inputs,
        )
        .unwrap()
        .outcome(),
        CompletedOutcome::StoppedAfterCancellation
    );
    let with = |result, cancellation| {
        fixture_with_stop_target(
            "observe",
            result,
            None,
            FixtureOptions {
                cancellation,
                ..DEFAULT_OPTIONS
            },
        )
    };
    for (label, fixture) in [
        (
            "cancellation without its row",
            with(FixtureResult::StoppedCancellation, CancellationRow::Absent),
        ),
        (
            "timeout with a cancellation row",
            with(
                FixtureResult::StoppedTimeout,
                CancellationRow::Present(BUILD_CANCELLATION),
            ),
        ),
        (
            "completion with a cancellation row",
            with(
                FixtureResult::Satisfied,
                CancellationRow::Present(BUILD_CANCELLATION),
            ),
        ),
        (
            "cancellation with the projection seat's reason",
            with(
                FixtureResult::StoppedCancellation,
                CancellationRow::Present("installed projection controller requested cancellation"),
            ),
        ),
        (
            "cancellation with a foreign reason",
            with(
                FixtureResult::StoppedCancellation,
                CancellationRow::Present("operator asked"),
            ),
        ),
    ] {
        assert!(!accepted(&fixture), "{label}");
    }
}
