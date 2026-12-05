// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// The installed controller's durable cancellation intent for `operation`.
pub(crate) fn cancellation_intent(
    operation_id: &ContentId,
    grant: &ContentId,
    reason: &str,
) -> Datum {
    operation(
        "lifecycle-cancellation-intent-v1",
        vec![
            ("operation", id("operation", operation_id)),
            ("grant", id("operation", grant)),
            ("reason", Datum::String(reason.into())),
        ],
    )
}

pub(crate) fn stopped_cancellation_fixture() -> Fixture {
    fixture_with_result("observe", FixtureResult::StoppedCancellation, None)
}

/// A satisfied completion on startup inputs that select an installed build
/// controller: no producer can make it; verifiers must refuse it.
pub(crate) fn controlled_completion_fixture() -> Fixture {
    fixture_with_stop_target(
        "observe",
        FixtureResult::Satisfied,
        None,
        FixtureOptions {
            force_controlled: true,
            ..DEFAULT_OPTIONS
        },
    )
}

/// A cancellation whose startup inputs select no installed build controller:
/// no producer can make it; verifiers must refuse it.
pub(crate) fn uncontrolled_cancellation_fixture() -> Fixture {
    fixture_with_stop_target(
        "observe",
        FixtureResult::StoppedCancellation,
        None,
        FixtureOptions {
            uncontrolled: true,
            ..DEFAULT_OPTIONS
        },
    )
}

/// A wall-time stop whose recorded kill target is a different kernel object
/// than the domain later observed empty.
pub(crate) fn stopped_timeout_foreign_target_fixture() -> Fixture {
    fixture_with_stop_target(
        "observe",
        FixtureResult::StoppedTimeout,
        None,
        FixtureOptions {
            stop_target_inode: 99,
            ..DEFAULT_OPTIONS
        },
    )
}

/// A wall-time stop whose record claims a second kill request.
pub(crate) fn stopped_timeout_repeated_kill_fixture() -> Fixture {
    fixture_with_stop_target(
        "observe",
        FixtureResult::StoppedTimeout,
        None,
        FixtureOptions {
            stop_request_attempts: "2",
            ..DEFAULT_OPTIONS
        },
    )
}

/// A completed owner-manifest command run of `validation_command` or
/// `docs_command`.
pub(crate) fn owner_command_fixture(field: &'static str) -> Fixture {
    fixture_with_stop_target(
        "observe",
        FixtureResult::Satisfied,
        None,
        FixtureOptions {
            manifest_field: Some(field),
            ..DEFAULT_OPTIONS
        },
    )
}

/// A native owner refusal of a model-interpolated owner command `field`: the
/// lifecycle stops at its five-row control prefix.
pub(crate) fn refused_interpolation_fixture(field: &'static str) -> Fixture {
    fixture_with_stop_target(
        "before-cas",
        FixtureResult::Satisfied,
        None,
        FixtureOptions {
            manifest_field: Some(field),
            refused_script: Some(crate::administrative_installation::TEST_INTERPOLATED_SCRIPT),
            ..DEFAULT_OPTIONS
        },
    )
}

/// An owner refusal of an interpolated command that also declares a
/// checkout, in exactly the shape the owner would retain: the manifest proof
/// refuses before any checkout write, so the preparation has no owner record.
pub(crate) fn refused_interpolation_checkout_fixture(field: &'static str) -> Fixture {
    fixture_with_stop_target(
        "before-cas",
        FixtureResult::Satisfied,
        None,
        FixtureOptions {
            checkout: true,
            manifest_field: Some(field),
            refused_script: Some(crate::administrative_installation::TEST_INTERPOLATED_SCRIPT),
            ..DEFAULT_OPTIONS
        },
    )
}

/// A released post-gate failure at `site` with `cause`: the complete ten-row
/// lifecycle ends uncertain after an unavailable observation, and the receipt
/// carries the exact detail that site's real branch reports.
pub(crate) fn released_error_fixture(site: &'static str, cause: &'static str) -> Fixture {
    fixture_with_stop_target(
        "observe",
        FixtureResult::Satisfied,
        None,
        FixtureOptions {
            released_error: Some((site, cause)),
            ..DEFAULT_OPTIONS
        },
    )
}

/// A completed checkout run whose output changed from the copied input to the
/// contract's expected content.
pub(crate) fn formatter_checkout_fixture() -> Fixture {
    fixture_with_stop_target(
        "observe",
        FixtureResult::Satisfied,
        None,
        FixtureOptions {
            checkout: true,
            ..DEFAULT_OPTIONS
        },
    )
}
