// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn node<'a>(value: &'a Datum, tag: &str, names: &[&str]) -> Result<&'a Datum> {
    Ok(exact_node(value, tag, names)?)
}

fn field<'a>(value: &'a Datum, name: &str) -> Result<&'a Datum> {
    Ok(diagnostic_field(value, name)?)
}

fn content(value: &Datum) -> Result<ContentId> {
    Ok(content_id(value)?)
}

const KINDS: &[(&str, usize)] = &[
    ("lifecycle-intent-persisted", 2),
    ("lifecycle-observation-persisted", 1),
    ("lifecycle-lease-acquired", 1),
    ("lifecycle-dispatch-persisted", 2),
    ("lifecycle-reservation-intent-persisted", 1),
    ("lifecycle-preparation-persisted", 1),
    ("lifecycle-release-intent-persisted", 1),
    ("lifecycle-receipt-persisted", 1),
    ("lifecycle-observation-persisted", 1),
    ("lifecycle-outcome-persisted", 1),
];

/// The installed controller's cancellation row, which in an observed
/// lifecycle sits right after the release intent: the request lands while the
/// released payload runs, before its receipt.
const CANCELLATION_KIND: (&str, usize) = ("lifecycle-cancellation-intent-persisted", 1);

const CANCELLATION_ROW: usize = 7;

/// The exact reason the installed build controller records. No acceptance
/// selection admits a projection controller, so its reason never occurs here.
const CANCELLATION_REASON: &str = "installed controller requested cancellation";

/// The exact kinds of a journal of `rows` rows: an observed lifecycle has ten,
/// or eleven when the installed controller cancelled it.
fn kinds(rows: usize) -> Vec<(&'static str, usize)> {
    let mut kinds = KINDS.to_vec();
    if rows == KINDS.len() + 1 {
        kinds.insert(CANCELLATION_ROW, CANCELLATION_KIND);
    }
    kinds
}

struct Row {
    entry: JournalEntry,
    objects: Vec<Datum>,
}

struct Observation {
    id: ContentId,
    observer: Datum,
    clock: Datum,
    evidence: ContentId,
    response: ResponseKind,
    observed: Datum,
    response_evidence: Datum,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponseKind {
    Satisfied,
    NotSatisfied,
}

/// Exact completed local-check result admitted by the native diagnostic owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CompletedOutcome {
    /// Exit zero and every declared output satisfied the intended contract.
    Satisfied,
    /// A nonzero normal exit independently failed the intended exit contract.
    Diverged { exit: i32 },
    /// The exact prepared payload reached its wall-time bound and was stopped.
    StoppedAfterTimeout,
    /// The exact prepared payload accepted cancellation and was stopped.
    StoppedAfterCancellation,
}

impl CompletedOutcome {
    pub(crate) fn raw_wait_status(self) -> Option<i32> {
        match self {
            Self::Satisfied => Some(0),
            Self::Diverged { exit } if (1..=u8::MAX.into()).contains(&exit) => exit.checked_shl(8),
            Self::Diverged { .. } | Self::StoppedAfterTimeout | Self::StoppedAfterCancellation => {
                None
            }
        }
    }
}

pub(crate) struct CompletedResult {
    outcome: CompletedOutcome,
    stopped_execution: Option<Datum>,
}

impl CompletedResult {
    pub(crate) const fn outcome(&self) -> CompletedOutcome {
        self.outcome
    }

    pub(crate) const fn stopped_execution(&self) -> Option<&Datum> {
        self.stopped_execution.as_ref()
    }
}

fn qnode<'a>(value: &'a Datum, namespace: &str, tag: &str, names: &[&str]) -> Result<&'a Datum> {
    let Datum::Node {
        tag: actual,
        fields,
    } = value
    else {
        return Err(format!("{namespace}/{tag} node absent").into());
    };
    if actual != &Symbol::qualified(namespace, tag) || fields.len() != names.len() {
        return Err(format!("{namespace}/{tag} schema differs").into());
    }
    for name in names {
        field(value, name)?;
    }
    value.content_id()?;
    Ok(value)
}

fn same(left: &Datum, right: &Datum) -> Result<bool> {
    Ok(left.canonical_bytes()? == right.canonical_bytes()?)
}

fn operation_id(value: &Datum) -> Result<ContentId> {
    let value = qnode(
        value,
        "operation",
        "content-id-v1",
        &["algorithm", "digest"],
    )?;
    let Datum::Symbol(algorithm) = field(value, "algorithm")? else {
        return Err("operation content-id algorithm absent".into());
    };
    let Datum::Bytes(bytes) = field(value, "digest")? else {
        return Err("operation content-id digest absent".into());
    };
    Ok(ContentId::from_bytes(
        algorithm.clone(),
        bytes.as_slice().try_into()?,
    ))
}

fn journal_id(value: &Datum) -> Result<ContentId> {
    let value = qnode(value, "journal", "content-id-v1", &["algorithm", "digest"])?;
    let Datum::Symbol(algorithm) = field(value, "algorithm")? else {
        return Err("journal content-id algorithm absent".into());
    };
    let Datum::Bytes(bytes) = field(value, "digest")? else {
        return Err("journal content-id digest absent".into());
    };
    Ok(ContentId::from_bytes(
        algorithm.clone(),
        bytes.as_slice().try_into()?,
    ))
}

fn u64_number(value: &Datum) -> Result<u64> {
    let Datum::Number(NumberLiteral { domain, canonical }) = value else {
        return Err("canonical u64 number absent".into());
    };
    if domain != &Symbol::qualified("numbers", "u64") {
        return Err("canonical u64 domain differs".into());
    }
    let parsed: u64 = canonical.parse()?;
    if parsed.to_string() != *canonical {
        return Err("noncanonical u64 number".into());
    }
    Ok(parsed)
}

fn u64_string(value: &Datum) -> Result<u64> {
    let Datum::String(value) = value else {
        return Err("canonical u64 string absent".into());
    };
    let parsed: u64 = value.parse()?;
    if parsed.to_string() != *value {
        return Err("noncanonical u64 string".into());
    }
    Ok(parsed)
}

fn head(value: &Datum) -> Result<JournalHead> {
    let value = node(value, "journal-head-v1", &["sequence", "entry"])?;
    Ok(JournalHead {
        sequence: u64_string(field(value, "sequence")?)?,
        entry: content(field(value, "entry")?)?,
    })
}

fn entry(value: &Datum) -> Result<JournalEntry> {
    let value = qnode(
        value,
        "journal",
        "entry-v2",
        &["sequence", "previous", "kind", "payloads"],
    )?;
    let sequence = u64_number(field(value, "sequence")?)?;
    let previous = match field(value, "previous")? {
        Datum::Nil => None,
        value => Some(journal_id(value)?),
    };
    let Datum::Symbol(kind) = field(value, "kind")? else {
        return Err("journal entry kind absent".into());
    };
    let Datum::Vector(payloads) = field(value, "payloads")? else {
        return Err("journal entry payloads absent".into());
    };
    let rebuilt = JournalEntry::new(
        sequence,
        previous,
        kind.clone(),
        payloads
            .iter()
            .map(journal_id)
            .collect::<Result<Vec<_>>>()?,
    );
    if !same(&rebuilt.canonical_datum(), value)? {
        return Err("journal entry is not its canonical reconstruction".into());
    }
    Ok(rebuilt)
}

fn rows(value: &Datum) -> Result<Vec<Row>> {
    let Datum::Vector(values) = value else {
        return Err("lifecycle journal rows absent".into());
    };
    values
        .iter()
        .map(|value| {
            let value = node(
                value,
                "lifecycle-diagnostic-journal-row-v1",
                &["entry", "objects"],
            )?;
            let entry = entry(field(value, "entry")?)?;
            let Datum::Vector(objects) = field(value, "objects")? else {
                return Err("lifecycle journal row objects absent".into());
            };
            let objects = objects.clone();
            if entry.payloads.len() != objects.len() {
                return Err("lifecycle journal row payload count differs".into());
            }
            for (payload, datum) in entry.payloads.iter().zip(&objects) {
                let object = JournalObject::from_datum(datum.clone())?;
                object.verify()?;
                if &object.id != payload {
                    return Err("lifecycle journal row payload identity differs".into());
                }
            }
            Ok(Row { entry, objects })
        })
        .collect()
}

fn id_field(value: &Datum, name: &str) -> Result<ContentId> {
    operation_id(field(value, name)?)
}

fn string<'a>(value: &'a Datum, name: &str) -> Result<&'a str> {
    let Datum::String(value) = field(value, name)? else {
        return Err(format!("{name} string absent").into());
    };
    if value.is_empty() {
        return Err(format!("{name} string empty").into());
    }
    Ok(value)
}

fn intent(value: &Datum) -> Result<(ContentId, LocalCheckRequest, OutputContract)> {
    let value = qnode(
        value,
        "operation",
        "intent-v1",
        &["operation", "target", "intended-result", "replay-policy"],
    )?;
    let request = LocalCheckRequest::from_datum(field(value, "target")?)?;
    if string(value, "operation")? != "local-check/run"
        || request.network_grant().is_some()
        || field(value, "replay-policy")?
            != &Datum::Symbol(Symbol::qualified("operation", "exactly-once"))
    {
        return Err("lifecycle diagnostic intent contract differs".into());
    }
    let contract = OutputContract::from_datum(field(value, "intended-result")?)?;
    Ok((value.content_id()?, request, contract))
}

fn grant(value: &Datum, operation: &ContentId, request: &LocalCheckRequest) -> Result<ContentId> {
    let value = qnode(
        value,
        "operation",
        "grant-v1",
        &["operation", "capability", "authority"],
    )?;
    if &id_field(value, "operation")? != operation
        || string(value, "capability")? != "exec/local-check"
        || field(value, "authority")? != &Datum::String(request.grant().as_str().into())
    {
        return Err("lifecycle grant binding differs".into());
    }
    Ok(value.content_id()?)
}

fn lease(value: &Datum, operation: &ContentId, fence: u64) -> Result<(ContentId, Datum)> {
    let value = qnode(
        value,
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
    )?;
    let acquired = u64_number(field(value, "acquired-at")?)?;
    let expires = u64_number(field(value, "expires-at")?)?;
    if fence == 0
        || &id_field(value, "operation")? != operation
        || u64_number(field(value, "fence")?)? != fence
        || expires <= acquired
        || field(value, "holder")? != &Datum::String("installed-native-worker".into())
        || field(value, "clock")? == &Datum::Nil
    {
        return Err("lifecycle lease binding differs".into());
    }
    Ok((value.content_id()?, field(value, "clock")?.clone()))
}

fn dispatch(
    value: &Datum,
    operation: &ContentId,
    grant: &ContentId,
    lease: &ContentId,
    attempt: &ContentId,
    performer: &Datum,
) -> Result<ContentId> {
    let value = qnode(
        value,
        "operation",
        "fenced-dispatch-v1",
        &["operation", "grant", "attempt", "lease", "performer"],
    )?;
    if &id_field(value, "operation")? != operation
        || &id_field(value, "grant")? != grant
        || &id_field(value, "attempt")? != attempt
        || &id_field(value, "lease")? != lease
        || !same(field(value, "performer")?, performer)?
    {
        return Err("lifecycle dispatch binding differs".into());
    }
    Ok(value.content_id()?)
}

fn attempt(value: &Datum, operation: &ContentId) -> Result<ContentId> {
    let value = qnode(value, "operation", "attempt-v1", &["operation", "ordinal"])?;
    if &id_field(value, "operation")? != operation || u64_number(field(value, "ordinal")?)? != 0 {
        return Err("lifecycle attempt binding differs".into());
    }
    Ok(value.content_id()?)
}

fn reservation<'a>(value: &'a Datum, dispatch: &ContentId) -> Result<(ContentId, &'a Datum)> {
    let value = qnode(
        value,
        "operation",
        "lifecycle-reservation-intent-v1",
        &["dispatch", "destination"],
    )?;
    if &id_field(value, "dispatch")? != dispatch || field(value, "destination")? == &Datum::Nil {
        return Err("lifecycle reservation binding differs".into());
    }
    Ok((value.content_id()?, field(value, "destination")?))
}

fn native_reservation_destination<'a>(
    value: &'a Datum,
    dispatch: &ContentId,
    command: &str,
    inputs: &Datum,
) -> Result<&'a Datum> {
    let value = qnode(
        value,
        "local-check",
        "local-check-sandbox-preparation-v1",
        &["command", "launcher", "binding"],
    )?;
    if string(value, "command")? != command
        || string(value, "launcher")? != "platform/sandbox/ubuntu-bwrap"
    {
        return Err("lifecycle reservation destination envelope differs".into());
    }
    let destination = qnode(
        field(value, "binding")?,
        "local-check",
        "native-reservation-destination-v1",
        &["invocation", "installation", "volume"],
    )?;
    let invocation = SandboxInvocationBinding::from_datum(field(destination, "invocation")?)?;
    if &invocation.dispatch != dispatch || invocation.command.to_string() != command {
        return Err("native reservation invocation binding differs".into());
    }
    if !same(field(destination, "installation")?, inputs)? {
        return Err("native reservation installation input differs".into());
    }
    volume_selection(field(destination, "volume")?)?;
    Ok(destination)
}

pub(super) fn volume_selection(value: &Datum) -> Result<native_volume_contract::Selection<'_>> {
    let selection = native_volume_contract::decode(value)?;
    selection.executable();
    Ok(selection)
}

fn preparation(
    value: &Datum,
    dispatch: &ContentId,
    reservation: &ContentId,
    native: &Datum,
) -> Result<(ContentId, String)> {
    let preparation = LifecyclePreparation::from_datum(value)?;
    if preparation.dispatch().content_id() != dispatch
        || preparation.reservation() != Some(reservation)
    {
        return Err("lifecycle preparation dispatch or reservation differs".into());
    }
    let binding = qnode(
        preparation.binding(),
        "local-check",
        "local-check-sandbox-preparation-v1",
        &["command", "launcher", "binding"],
    )?;
    let command = string(binding, "command")?;
    if string(binding, "launcher")? != "platform/sandbox/ubuntu-bwrap" {
        return Err("lifecycle preparation launcher differs".into());
    }
    if !same(field(binding, "binding")?, native)? {
        return Err("outer lifecycle preparation does not retain native preparation".into());
    }
    let native = super::native_entry_preparation(native)?;
    let invocation = SandboxInvocationBinding::from_datum(field(native, "invocation")?)?;
    let entry_pid = string(native, "entry-pid")?.parse::<u32>()?;
    if &invocation.dispatch != dispatch
        || invocation.command.to_string() != command
        || string(native, "gate")?.is_empty()
        || entry_pid == 0
        || entry_pid.to_string() != string(native, "entry-pid")?
        || field(native, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err("native preparation invocation binding differs".into());
    }
    field(native, "entry-image")?.content_id()?;
    Ok((
        preparation.id().content_id().clone(),
        invocation.command.to_string(),
    ))
}

fn release(
    value: &Datum,
    dispatch: &ContentId,
    preparation: &ContentId,
    lease: &ContentId,
) -> Result<ContentId> {
    let value = qnode(
        value,
        "operation",
        "lifecycle-release-intent-v1",
        &["dispatch", "preparation", "lease"],
    )?;
    if &id_field(value, "dispatch")? != dispatch
        || &id_field(value, "preparation")? != preparation
        || &id_field(value, "lease")? != lease
    {
        return Err("lifecycle release binding differs".into());
    }
    Ok(value.content_id()?)
}

fn cancellation(value: &Datum, operation: &ContentId, grant: &ContentId) -> Result<()> {
    let value = qnode(
        value,
        "operation",
        "lifecycle-cancellation-intent-v1",
        &["operation", "grant", "reason"],
    )?;
    if &id_field(value, "operation")? != operation
        || &id_field(value, "grant")? != grant
        || field(value, "reason")? != &Datum::String(CANCELLATION_REASON.into())
    {
        return Err("lifecycle cancellation binding differs".into());
    }
    Ok(())
}

fn receipt(value: &Datum, dispatch: &ContentId, release: &ContentId) -> Result<ContentId> {
    let value = qnode(
        value,
        "operation",
        "lifecycle-release-receipt-v1",
        &["dispatch", "raw", "release"],
    )?;
    if &id_field(value, "dispatch")? != dispatch || &id_field(value, "release")? != release {
        return Err("lifecycle receipt binding differs".into());
    }
    Ok(value.content_id()?)
}

struct ObservationLinks<'a> {
    operation: &'a ContentId,
    dispatch: Option<&'a ContentId>,
    receipt: Option<&'a ContentId>,
    preparation: Option<&'a ContentId>,
    reservation: Option<&'a ContentId>,
    release: Option<&'a ContentId>,
    step: &'static str,
    response: ExpectedResponse,
}

#[derive(Clone, Copy)]
enum ExpectedResponse {
    Exact(ResponseKind),
    Completed,
}

impl ResponseKind {
    const fn tag(self) -> &'static str {
        match self {
            Self::Satisfied => "observation-satisfied-v1",
            Self::NotSatisfied => "observation-not-satisfied-v1",
        }
    }
}

fn unwrap_observation<'a>(
    value: &'a Datum,
    links: &ObservationLinks<'_>,
) -> Result<(Option<Datum>, &'a Datum, &'a Datum)> {
    let (reservation, clocked) = if let Some(expected) = links.reservation {
        let wrapped = qnode(
            value,
            "operation",
            "reserved-observation-v1",
            &["reservation", "observation"],
        )?;
        if &id_field(wrapped, "reservation")? != expected {
            return Err("observation reservation differs".into());
        }
        (
            Some(field(wrapped, "reservation")?.clone()),
            field(wrapped, "observation")?,
        )
    } else {
        (None, value)
    };
    let clocked = qnode(
        clocked,
        "operation",
        "clocked-observation-v1",
        &["clock", "observation"],
    )?;
    if field(clocked, "clock")? == &Datum::Nil {
        return Err("observation clock absent".into());
    }
    let inner = field(clocked, "observation")?;
    Ok((reservation, clocked, inner))
}

fn validate_observation_links(inner: &Datum, links: &ObservationLinks<'_>) -> Result<ResponseKind> {
    let (tag, names) = if links.release.is_some() {
        (
            "postcondition-release-observation-v1",
            &[
                "operation",
                "observer",
                "response",
                "dispatch",
                "receipt",
                "last-durable-step",
                "observed-at",
                "evidence",
                "preparation",
                "release",
            ][..],
        )
    } else {
        (
            "postcondition-observation-v1",
            &[
                "operation",
                "observer",
                "response",
                "dispatch",
                "receipt",
                "last-durable-step",
                "observed-at",
                "evidence",
            ][..],
        )
    };
    let inner = qnode(inner, "operation", tag, names)?;
    let optional = |name: &str, expected: Option<&ContentId>| -> Result<()> {
        match (field(inner, name)?, expected) {
            (Datum::Nil, None) => Ok(()),
            (value, Some(expected)) if operation_id(value)? == *expected => Ok(()),
            _ => Err(format!("observation {name} differs").into()),
        }
    };
    if &id_field(inner, "operation")? != links.operation
        || field(inner, "last-durable-step")?
            != &Datum::Symbol(Symbol::qualified("operation-step", links.step))
    {
        return Err("observation operation or durable step differs".into());
    }
    optional("dispatch", links.dispatch)?;
    optional("receipt", links.receipt)?;
    if let Some(expected) = links.preparation
        && &id_field(inner, "preparation")? != expected
    {
        return Err("observation preparation differs".into());
    }
    if let Some(expected) = links.release
        && &id_field(inner, "release")? != expected
    {
        return Err("observation release differs".into());
    }
    u64_number(field(inner, "observed-at")?)?;
    let response = field(inner, "response")?;
    let kind = match response {
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("operation", ResponseKind::Satisfied.tag()) =>
        {
            ResponseKind::Satisfied
        }
        Datum::Node { tag, .. }
            if tag == &Symbol::qualified("operation", ResponseKind::NotSatisfied.tag()) =>
        {
            ResponseKind::NotSatisfied
        }
        _ => return Err("observation response class differs".into()),
    };
    if let ExpectedResponse::Exact(expected) = links.response
        && kind != expected
    {
        return Err("observation response class differs".into());
    }
    qnode(response, "operation", kind.tag(), &["observed", "evidence"])?;
    Ok(kind)
}
