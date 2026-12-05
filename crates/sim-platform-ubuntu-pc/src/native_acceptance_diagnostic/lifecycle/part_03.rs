// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn validate_cut_state<'a>(
    cut: &'a Datum,
    state: &'a Datum,
) -> Result<(&'a Datum, &'a Datum, LifecyclePhase)> {
    let cut = node(
        cut,
        "lifecycle-preparation-acknowledgement-cut-v1",
        &[
            "acknowledgement-owner",
            "phase",
            "entry",
            "fence",
            "selected-predecessor",
            "preparation",
            "native-preparation",
            "injected",
            "m5-qualified",
        ],
    )?;
    if field(cut, "acknowledgement-owner")? != &Datum::String("operation-lifecycle".into())
        || field(cut, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("lifecycle cut owner or qualification differs".into());
    }
    let state = node(
        state,
        "lifecycle-acknowledgement-state-v2",
        &[
            "phase",
            "before-head",
            "after-head",
            "cut-entry",
            "preparation",
            "journal",
            "committed",
            "release-intent",
            "verified-outcome",
            "m5-qualified",
        ],
    )?;
    let phase = field(cut, "phase")?;
    let claims = match phase {
        Datum::String(value) if value == "before-cas" => LifecyclePhase::BeforeCas,
        Datum::String(value) if value == "before-acknowledgement" => {
            LifecyclePhase::BeforeAcknowledgement
        }
        Datum::String(value) if value == "observe" => LifecyclePhase::Observe,
        _ => return Err("lifecycle acknowledgement phase differs".into()),
    };
    if field(state, "phase")? != phase
        || !same(field(state, "cut-entry")?, field(cut, "entry")?)?
        || !same(field(state, "preparation")?, field(cut, "preparation")?)?
        || field(state, "m5-qualified")? != &Datum::Bool(false)
        || field(state, "committed")? != &Datum::Bool(claims.committed())
        || field(state, "release-intent")? != &Datum::Bool(claims.released())
        || field(state, "verified-outcome")? != &Datum::Bool(claims.verified())
        || field(cut, "injected")? != &Datum::Bool(claims.injected())
    {
        return Err("lifecycle state does not retain its exact cut and phase".into());
    }
    Ok((cut, state, claims))
}

fn validate_journal_envelope(
    cut: &Datum,
    state: &Datum,
    claims: LifecyclePhase,
) -> Result<(Vec<Row>, JournalEntry, u64)> {
    let fence = u64_string(field(cut, "fence")?)?;
    let before = head(field(state, "before-head")?)?;
    if before.sequence != 4
        || !same(
            field(cut, "selected-predecessor")?,
            field(state, "before-head")?,
        )?
    {
        return Err("lifecycle selected predecessor differs".into());
    }
    let rows = rows(field(state, "journal")?)?;
    let cancelled = matches!(claims, LifecyclePhase::Observe) && rows.len() == claims.rows() + 1;
    if rows.len() != claims.rows() && !cancelled {
        return Err("lifecycle diagnostic journal length differs".into());
    }
    let mut previous = None;
    for (index, (row, (kind, payloads))) in rows.iter().zip(kinds(rows.len())).enumerate() {
        if row.entry.sequence != index as u64
            || row.entry.previous != previous
            || row.entry.kind != Symbol::qualified("operation", kind)
            || row.objects.len() != payloads
        {
            return Err("lifecycle diagnostic journal chain differs".into());
        }
        previous = Some(row.entry.id.clone());
    }
    if rows[4].entry.sequence != before.sequence || rows[4].entry.id != before.entry {
        return Err("lifecycle before-head does not name the exact control prefix".into());
    }
    let cut_entry = entry(field(cut, "entry")?)?;
    if cut_entry.sequence != 5
        || cut_entry.previous.as_ref() != Some(&before.entry)
        || cut_entry.kind != Symbol::qualified("operation", "lifecycle-preparation-persisted")
        || (claims.committed() && rows[5].entry != cut_entry)
    {
        return Err("lifecycle cut entry does not extend the selected predecessor".into());
    }
    let expected_after = if claims.committed() {
        JournalHead {
            sequence: rows
                .last()
                .expect("nonempty lifecycle journal")
                .entry
                .sequence,
            entry: rows
                .last()
                .expect("nonempty lifecycle journal")
                .entry
                .id
                .clone(),
        }
    } else {
        before.clone()
    };
    let after = head(field(state, "after-head")?)?;
    if after != expected_after {
        return Err("lifecycle after-head does not name the exact phase closure".into());
    }
    Ok((rows, cut_entry, fence))
}

fn validate_outcome(
    cut: &Datum,
    state: &Datum,
    cleanup_value: &Datum,
    positive_value: &Datum,
    canary_value: &Datum,
    inputs: &Datum,
) -> Result<Option<CompletedResult>> {
    let (cut, state, claims) = validate_cut_state(cut, state)?;
    let (rows, cut_entry, fence) = validate_journal_envelope(cut, state, claims)?;
    // A cancelled observed lifecycle shifts receipt, observation and outcome
    // by its one cancellation row.
    let cancelled = rows.len() == KINDS.len() + 1;
    let shift = usize::from(cancelled);
    let (operation, request, contract) = intent(&rows[0].objects[0])?;
    let grant = grant(&rows[0].objects[1], &operation, &request)?;
    let initial = observation(
        &rows[1].objects[0],
        &ObservationLinks {
            operation: &operation,
            dispatch: None,
            receipt: None,
            preparation: None,
            reservation: None,
            release: None,
            step: "intent-persisted",
            response: ExpectedResponse::Exact(ResponseKind::NotSatisfied),
        },
    )?;
    let (lease, lease_clock) = lease(&rows[2].objects[0], &operation, fence)?;
    let attempt = attempt(&rows[3].objects[1], &operation)?;
    let performer = installed_observer(&initial.observer, &request.command().to_string(), inputs)?;
    let dispatch = dispatch(
        &rows[3].objects[0],
        &operation,
        &grant,
        &lease,
        &attempt,
        performer,
    )?;
    let (reservation, destination) = reservation(&rows[4].objects[0], &dispatch)?;
    let (preparation, command) = preparation(
        field(cut, "preparation")?,
        &dispatch,
        &reservation,
        field(cut, "native-preparation")?,
    )?;
    let native_destination =
        native_reservation_destination(destination, &dispatch, &command, inputs)?;
    if command != request.command().to_string() || !same(&initial.clock, &lease_clock)? {
        return Err(
            "intent, initial observation, installed observer or lease clock differs".into(),
        );
    }
    if cut_entry.payloads != [preparation.clone()]
        || (claims.committed() && !same(&rows[5].objects[0], field(cut, "preparation")?)?)
    {
        return Err("lifecycle cut payload does not name the exact preparation".into());
    }

    let completed = if claims.verified() {
        let release = release(&rows[6].objects[0], &dispatch, &preparation, &lease)?;
        if cancelled {
            cancellation(&rows[CANCELLATION_ROW].objects[0], &operation, &grant)?;
        }
        let receipt = receipt(&rows[7 + shift].objects[0], &dispatch, &release)?;
        let final_observation = observation(
            &rows[8 + shift].objects[0],
            &ObservationLinks {
                operation: &operation,
                dispatch: Some(&dispatch),
                receipt: Some(&receipt),
                preparation: Some(&preparation),
                reservation: Some(&reservation),
                release: Some(&release),
                step: "receipt-persisted",
                response: ExpectedResponse::Completed,
            },
        )?;
        if !same(&initial.observer, &final_observation.observer)?
            || !same(&final_observation.clock, &lease_clock)?
        {
            return Err("lifecycle observer or clock changed across the exact journal".into());
        }
        let completed = completed_response(&final_observation, &request, &contract)?;
        // Only the installed controller's cancellation stops an operation
        // after cancellation, and it always leaves its row: both directions.
        if cancelled != (completed.outcome() == CompletedOutcome::StoppedAfterCancellation) {
            return Err("lifecycle cancellation row and stopped-after-cancellation differ".into());
        }
        let outcome = outcome(
            &rows[9 + shift].objects[0],
            &operation,
            &final_observation,
            completed.outcome(),
        )?;
        Some((outcome, completed))
    } else {
        None
    };
    positive(
        positive_value,
        completed.as_ref().map(|(outcome, _)| outcome),
    )?;
    cleanup(cleanup_value, native_destination)?;
    canary(canary_value, &dispatch, &command)?;
    Ok(completed.map(|(_, outcome)| outcome))
}

/// The installed request and, for a cancelled observed lifecycle, its exact
/// cancellation row, read from an already validated lifecycle state.
pub(super) fn request_and_cancellation(
    state: &Datum,
) -> Result<(LocalCheckRequest, Option<Datum>)> {
    let rows = rows(field(state, "journal")?)?;
    let first = rows.first().ok_or("lifecycle journal has no intent row")?;
    let (_, request, _) = intent(&first.objects[0])?;
    // Called only on an already validated state; the kind is checked anyway.
    let cancellation = (rows.len() == KINDS.len() + 1
        && rows[CANCELLATION_ROW].entry.kind
            == Symbol::qualified("operation", CANCELLATION_KIND.0))
    .then(|| rows[CANCELLATION_ROW].objects[0].clone());
    Ok((request, cancellation))
}

pub(super) fn validate_completed(
    cut: &Datum,
    state: &Datum,
    cleanup_value: &Datum,
    positive_value: &Datum,
    canary_value: &Datum,
    inputs: &Datum,
) -> Result<CompletedResult> {
    validate_outcome(
        cut,
        state,
        cleanup_value,
        positive_value,
        canary_value,
        inputs,
    )?
    .ok_or_else(|| "injected lifecycle is not a completed operation".into())
}

pub(super) fn validate(
    cut: &Datum,
    state: &Datum,
    cleanup_value: &Datum,
    positive_value: &Datum,
    canary_value: &Datum,
    inputs: &Datum,
) -> Result<()> {
    validate_outcome(
        cut,
        state,
        cleanup_value,
        positive_value,
        canary_value,
        inputs,
    )
    .map(|_| ())
}

fn validate_incomplete_semantic_join(
    cut: &Datum,
    rows: &[Row],
    inputs: &Datum,
) -> Result<(Datum, ContentId)> {
    let fence = u64_string(field(cut, "fence")?)?;
    let (operation, request, _) = intent(&rows[0].objects[0])?;
    let grant = grant(&rows[0].objects[1], &operation, &request)?;
    let initial = observation(
        &rows[1].objects[0],
        &ObservationLinks {
            operation: &operation,
            dispatch: None,
            receipt: None,
            preparation: None,
            reservation: None,
            release: None,
            step: "intent-persisted",
            response: ExpectedResponse::Exact(ResponseKind::NotSatisfied),
        },
    )?;
    let (lease, lease_clock) = lease(&rows[2].objects[0], &operation, fence)?;
    let attempt = attempt(&rows[3].objects[1], &operation)?;
    let performer = installed_observer(&initial.observer, &request.command().to_string(), inputs)?;
    let dispatch = dispatch(
        &rows[3].objects[0],
        &operation,
        &grant,
        &lease,
        &attempt,
        performer,
    )?;
    let (reservation, destination) = reservation(&rows[4].objects[0], &dispatch)?;
    let (preparation, command) = preparation(
        field(cut, "preparation")?,
        &dispatch,
        &reservation,
        field(cut, "native-preparation")?,
    )?;
    let native_destination =
        native_reservation_destination(destination, &dispatch, &command, inputs)?;
    if command != request.command().to_string() || !same(&initial.clock, &lease_clock)? {
        return Err("incomplete lifecycle semantic join differs".into());
    }
    Ok((native_destination.clone(), preparation))
}

/// Validates the durable side of an injected before-CAS cut against the exact
/// independently verified operation snapshot. The uncommitted cut entry must
/// extend, but must not appear in, the five-row durable control prefix.
pub(super) fn validate_incomplete_before_final(
    cut: &Datum,
    snapshot: &VerifiedSnapshot,
    inputs: &Datum,
) -> Result<Datum> {
    let cut = node(
        cut,
        "lifecycle-preparation-acknowledgement-cut-v1",
        &[
            "acknowledgement-owner",
            "phase",
            "entry",
            "fence",
            "selected-predecessor",
            "preparation",
            "native-preparation",
            "injected",
            "m5-qualified",
        ],
    )?;
    if field(cut, "acknowledgement-owner")? != &Datum::String("operation-lifecycle".into())
        || field(cut, "phase")? != &Datum::String("before-cas".into())
        || field(cut, "injected")? != &Datum::Bool(true)
        || field(cut, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("incomplete lifecycle cut claims differ".into());
    }

    let journal = super::lifecycle_journal_datum(snapshot)?;
    let rows = rows(&journal)?;
    if rows.len() != 5 {
        return Err("incomplete lifecycle journal is not the five-row control prefix".into());
    }
    let mut previous = None;
    for (index, (row, (kind, payloads))) in rows.iter().zip(&KINDS[..5]).enumerate() {
        if row.entry.sequence != index as u64
            || row.entry.previous != previous
            || row.entry.kind != Symbol::qualified("operation", *kind)
            || row.objects.len() != *payloads
        {
            return Err("incomplete lifecycle durable control prefix differs".into());
        }
        previous = Some(row.entry.id.clone());
    }
    let before = snapshot.head().ok_or("incomplete lifecycle head absent")?;
    if before.sequence != 4
        || before.entry != rows[4].entry.id
        || head(field(cut, "selected-predecessor")?)? != *before
    {
        return Err("incomplete lifecycle selected predecessor differs".into());
    }

    let cut_entry = entry(field(cut, "entry")?)?;
    if cut_entry.sequence != 5
        || cut_entry.previous.as_ref() != Some(&before.entry)
        || cut_entry.kind != Symbol::qualified("operation", "lifecycle-preparation-persisted")
        || snapshot
            .entries()
            .iter()
            .any(|entry| entry.id == cut_entry.id)
    {
        return Err("incomplete lifecycle cut is not the uncommitted next entry".into());
    }
    let cut_object = JournalObject::from_datum(field(cut, "preparation")?.clone())?;
    let lifecycles = project_verified_lifecycle_extension(snapshot, &cut_entry, &[cut_object])?;
    if lifecycles.len() != 1 {
        return Err("incomplete acceptance must contain exactly one lifecycle".into());
    }

    let (native_destination, preparation) = validate_incomplete_semantic_join(cut, &rows, inputs)?;
    if cut_entry.payloads != [preparation] {
        return Err("incomplete lifecycle semantic join differs".into());
    }
    Ok(native_destination)
}

/// Reconstructs the exact committed before-acknowledgement journal prefix.
fn before_acknowledgement_prefix(
    cut: &Datum,
    snapshot: &VerifiedSnapshot,
) -> Result<(Vec<Row>, JournalEntry)> {
    let journal = super::lifecycle_journal_datum(snapshot)?;
    let rows = rows(&journal)?;
    if rows.len() != 6 {
        return Err("before-acknowledgement journal is not the six-row durable prefix".into());
    }
    let mut previous = None;
    for (index, (row, (kind, payloads))) in rows.iter().zip(&KINDS[..6]).enumerate() {
        if row.entry.sequence != index as u64
            || row.entry.previous != previous
            || row.entry.kind != Symbol::qualified("operation", *kind)
            || row.objects.len() != *payloads
        {
            return Err("before-acknowledgement durable control prefix differs".into());
        }
        previous = Some(row.entry.id.clone());
    }
    let before = JournalHead {
        sequence: rows[4].entry.sequence,
        entry: rows[4].entry.id.clone(),
    };
    let cut_entry = entry(field(cut, "entry")?)?;
    let durable = snapshot
        .head()
        .ok_or("before-acknowledgement lifecycle head absent")?;
    if head(field(cut, "selected-predecessor")?)? != before
        || cut_entry != rows[5].entry
        || durable.sequence != 5
        || durable.entry != cut_entry.id
        || cut_entry.previous.as_ref() != Some(&before.entry)
        || cut_entry.kind != Symbol::qualified("operation", "lifecycle-preparation-persisted")
    {
        return Err("before-acknowledgement cut is not the committed durable head".into());
    }
    if !same(&rows[5].objects[0], field(cut, "preparation")?)? {
        return Err("before-acknowledgement preparation payload differs".into());
    }
    Ok((rows, cut_entry))
}

/// Validates a committed before-acknowledgement cut against the exact
/// independently verified operation snapshot. Unlike the before-CAS case, the
/// preparation entry must be the durable six-row head; no release, receipt,
/// final observation, or outcome may follow it.
pub(super) fn validate_incomplete_before_acknowledgement(
    cut: &Datum,
    snapshot: &VerifiedSnapshot,
    inputs: &Datum,
) -> Result<Datum> {
    let cut = node(
        cut,
        "lifecycle-preparation-acknowledgement-cut-v1",
        &[
            "acknowledgement-owner",
            "phase",
            "entry",
            "fence",
            "selected-predecessor",
            "preparation",
            "native-preparation",
            "injected",
            "m5-qualified",
        ],
    )?;
    if field(cut, "acknowledgement-owner")? != &Datum::String("operation-lifecycle".into())
        || field(cut, "phase")? != &Datum::String("before-acknowledgement".into())
        || field(cut, "injected")? != &Datum::Bool(true)
        || field(cut, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("before-acknowledgement lifecycle cut claims differ".into());
    }

    let (rows, cut_entry) = before_acknowledgement_prefix(cut, snapshot)?;

    let lifecycles = project_verified_lifecycle_records(snapshot)?;
    if lifecycles.len() != 1 {
        return Err("before-acknowledgement acceptance must contain exactly one lifecycle".into());
    }
    let lifecycle = lifecycles
        .values()
        .next()
        .ok_or("before-acknowledgement lifecycle absent")?;
    let [durable_preparation] = lifecycle.preparations() else {
        return Err("before-acknowledgement lifecycle preparation differs".into());
    };

    let (native_destination, preparation) = validate_incomplete_semantic_join(cut, &rows, inputs)?;
    if cut_entry.payloads != [preparation.clone()]
        || durable_preparation.id().content_id() != &preparation
    {
        return Err("before-acknowledgement lifecycle semantic join differs".into());
    }
    Ok(native_destination)
}

/// Validates the durable side of a native owner refusal against the exact
/// independently verified operation snapshot.
///
/// The owner refused inside its preparation, so the lifecycle never received a
/// binding: the journal is exactly the five-row control prefix, its one
/// lifecycle holds no preparation, and the refused native preparation names
/// the prefix's own dispatch and command. Returns the native reservation
/// destination the prefix selected.
pub(super) fn validate_refused_before_release(
    snapshot: &VerifiedSnapshot,
    inputs: &Datum,
    refused: &Datum,
) -> Result<Datum> {
    let journal = super::lifecycle_journal_datum(snapshot)?;
    let rows = rows(&journal)?;
    if rows.len() != 5 {
        return Err("refused lifecycle journal is not the five-row control prefix".into());
    }
    let mut previous = None;
    for (index, (row, (kind, payloads))) in rows.iter().zip(&KINDS[..5]).enumerate() {
        if row.entry.sequence != index as u64
            || row.entry.previous != previous
            || row.entry.kind != Symbol::qualified("operation", *kind)
            || row.objects.len() != *payloads
        {
            return Err("refused lifecycle control prefix differs".into());
        }
        previous = Some(row.entry.id.clone());
    }
    let head = snapshot.head().ok_or("refused lifecycle head absent")?;
    if head.sequence != 4 || head.entry != rows[4].entry.id {
        return Err("refused lifecycle head is not the control prefix".into());
    }
    let lifecycles = project_verified_lifecycle_records(snapshot)?;
    let [lifecycle] = lifecycles.values().collect::<Vec<_>>()[..] else {
        return Err("refused acceptance must contain exactly one lifecycle".into());
    };
    if !lifecycle.preparations().is_empty() {
        return Err("refused lifecycle retains a preparation".into());
    }

    let (operation, request, _) = intent(&rows[0].objects[0])?;
    let grant = grant(&rows[0].objects[1], &operation, &request)?;
    let initial = observation(
        &rows[1].objects[0],
        &ObservationLinks {
            operation: &operation,
            dispatch: None,
            receipt: None,
            preparation: None,
            reservation: None,
            release: None,
            step: "intent-persisted",
            response: ExpectedResponse::Exact(ResponseKind::NotSatisfied),
        },
    )?;
    let fence = u64_number(field(
        qnode(
            &rows[2].objects[0],
            "operation",
            "bounded-clock-lease-v1",
            &[
                "operation",
                "holder",
                "fence",
                "acquired-at",
                "expires-at",
                "clock",
            ],
        )?,
        "fence",
    )?)?;
    let (lease, lease_clock) = lease(&rows[2].objects[0], &operation, fence)?;
    let attempt = attempt(&rows[3].objects[1], &operation)?;
    let performer = installed_observer(&initial.observer, &request.command().to_string(), inputs)?;
    let dispatch = dispatch(
        &rows[3].objects[0],
        &operation,
        &grant,
        &lease,
        &attempt,
        performer,
    )?;
    let (_, destination) = reservation(&rows[4].objects[0], &dispatch)?;
    let command = request.command().to_string();
    let native_destination =
        native_reservation_destination(destination, &dispatch, &command, inputs)?;
    if !same(&initial.clock, &lease_clock)? {
        return Err("refused lifecycle semantic join differs".into());
    }
    let native = super::native_entry_preparation(refused)?;
    if !same(
        field(native, "invocation")?,
        field(native_destination, "invocation")?,
    )? || field(native, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("refused native preparation is not the prefix's invocation".into());
    }
    Ok(native_destination.clone())
}
