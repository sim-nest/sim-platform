// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Verify the recorded initial provider generation against its two bound inputs.

use super::invalid;
use sim_lib_journal::{JournalEntry, VerifiedSnapshot};
use std::io;

pub(super) const PROVIDER_STAGES: [&str; 6] = [
    "administrative-controller-enable-intent",
    "administrative-controller-enable-observed",
    "administrative-query-create-intent",
    "administrative-query-create-observed",
    "administrative-self-admission-intent",
    "administrative-self-admission-observed",
];

/// Owner-derived immutable and live bindings from one complete provider generation.
pub(crate) struct VerifiedServiceStartHistoryBinding {
    pub(crate) configuration: Vec<u8>,
    pub(crate) installation: sim_kernel::Datum,
    pub(crate) service: sim_kernel::Datum,
}

/// Applies the same history validator used when a service-start provider reopens.
///
/// This is a read-only projection for evidence consumers. It accepts exactly one
/// complete initial provider generation; recovery generations remain the live
/// startup owner's responsibility and cannot be collapsed into first-run proof.
pub(crate) fn verified_service_start_history_binding(
    snapshot: &VerifiedSnapshot,
) -> io::Result<VerifiedServiceStartHistoryBinding> {
    if snapshot.entries().len() != PROVIDER_STAGES.len() {
        return Err(invalid(
            "provider evidence requires one complete initial generation",
        ));
    }
    let first = snapshot
        .entries()
        .first()
        .ok_or_else(|| invalid("administrative service-start history is empty"))?;
    let [first_payload] = first.payloads.as_slice() else {
        return Err(invalid(
            "administrative service-start generation binding differs",
        ));
    };
    let consumed = snapshot
        .datum(first_payload)
        .ok_or_else(|| invalid("administrative service-start generation payload is absent"))?;
    let fields = crate::boot_data::fields(consumed, "administrative-consumed-startup-v1", 8)
        .map_err(|error| invalid_owned(error.to_string()))?;
    let configuration = match crate::boot_data::field(fields, "configuration")
        .map_err(|error| invalid_owned(error.to_string()))?
    {
        sim_kernel::Datum::Bytes(bytes) => bytes.clone(),
        _ => {
            return Err(invalid(
                "administrative provider configuration is not bytes",
            ));
        }
    };
    let installation = crate::boot_data::field(fields, "installation")
        .map_err(|error| invalid_owned(error.to_string()))?
        .clone();
    validate_service_start_history(snapshot, &configuration, &installation)?;

    let last = snapshot
        .entries()
        .last()
        .ok_or_else(|| invalid("administrative service-start history is empty"))?;
    let [last_payload] = last.payloads.as_slice() else {
        return Err(invalid(
            "administrative service-start generation binding differs",
        ));
    };
    let admitted = snapshot
        .datum(last_payload)
        .ok_or_else(|| invalid("administrative service-start admission payload is absent"))?;
    let admitted_fields =
        crate::boot_data::fields(admitted, "administrative-admitted-service-v1", 3)
            .map_err(|error| invalid_owned(error.to_string()))?;
    if !crate::boot_data::same_binding(
        crate::boot_data::field(admitted_fields, "inputs")
            .map_err(|error| invalid_owned(error.to_string()))?,
        consumed,
    )? {
        return Err(invalid(
            "administrative service-start admission input differs",
        ));
    }
    let service = crate::boot_data::field(admitted_fields, "service")
        .map_err(|error| invalid_owned(error.to_string()))?
        .clone();
    crate::native_acceptance_diagnostic::AdministrativeServiceCorrelation::try_from_datum(
        service.clone(),
    )
    .map_err(|error| invalid_owned(error.to_string()))?;
    Ok(VerifiedServiceStartHistoryBinding {
        configuration,
        installation,
        service,
    })
}

fn validate_service_start_history(
    snapshot: &VerifiedSnapshot,
    configuration: &[u8],
    installation: &sim_kernel::Datum,
) -> io::Result<()> {
    let mut stage = 0_usize;
    let mut saw_entry = false;
    let mut generation_authorized = true;
    for entry in snapshot.entries() {
        let kind = entry.kind.as_qualified_str();
        if kind == "local-check/administrative-provider-recovery-observed" {
            if !saw_entry {
                return Err(invalid(
                    "administrative service-start recovery sequence differs",
                ));
            }
            validate_provider_binding(snapshot, entry, configuration, installation)?;
            stage = 0;
            generation_authorized = true;
            saw_entry = true;
            continue;
        }
        if stage == 0 && !generation_authorized {
            return Err(invalid(
                "administrative service-start generation lacks a recovery marker",
            ));
        }
        if kind != format!("local-check/{}", PROVIDER_STAGES[stage]) {
            return Err(invalid(
                "administrative service-start history stage differs",
            ));
        }
        if stage == 0 {
            validate_provider_binding(snapshot, entry, configuration, installation)?;
            generation_authorized = false;
        }
        saw_entry = true;
        stage += 1;
        if stage == PROVIDER_STAGES.len() {
            stage = 0;
        }
    }
    Ok(())
}

fn validate_provider_binding(
    snapshot: &VerifiedSnapshot,
    entry: &JournalEntry,
    configuration: &[u8],
    installation: &sim_kernel::Datum,
) -> io::Result<()> {
    let [payload] = entry.payloads.as_slice() else {
        return Err(invalid(
            "administrative service-start generation binding differs",
        ));
    };
    let value = snapshot
        .datum(payload)
        .ok_or_else(|| invalid("administrative service-start generation payload is absent"))?;
    let fields = crate::boot_data::fields(value, "administrative-consumed-startup-v1", 8)
        .map_err(|error| invalid_owned(error.to_string()))?;
    if crate::boot_data::field(fields, "configuration")
        .map_err(|error| invalid_owned(error.to_string()))?
        != &sim_kernel::Datum::Bytes(configuration.to_vec())
        || !crate::boot_data::same_binding(
            crate::boot_data::field(fields, "installation")
                .map_err(|error| invalid_owned(error.to_string()))?,
            installation,
        )?
    {
        return Err(invalid(
            "administrative service-start generation binding changed",
        ));
    }
    Ok(())
}

fn invalid_owned(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
