// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

const COMMON_KINDS: &[&str] = &[
    "administrative-controller-enable-intent",
    "administrative-controller-enable-observed",
    "administrative-query-create-intent",
    "administrative-query-create-observed",
    "administrative-self-admission-intent",
    "administrative-volume-prepare-intent",
    "administrative-volume-prepare-observed",
    "administrative-self-admission-observed",
    "administrative-startup-observed",
    "administrative-reservation-intent",
    "administrative-reservation-observed",
    "administrative-entry-intent",
    "administrative-acceptance-canary-intent",
    "administrative-acceptance-canary-created",
    "administrative-entry-observed",
];

const COMPLETE_SUFFIX: &[&str] = &[
    "administrative-capture-diagnostics",
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
    "administrative-native-acceptance-observed",
];

/// An installed build controller's rows (G2). The producer writes rows 0-6 in
/// `prepare_selected`; `with_controller(Build)` then runs `prepare_controller`
/// (listen intent, listen observed, admission) before
/// `announce_selected_ready` publishes self-admission-observed, because the
/// admin unit cannot signal ready until its controller connected. Its
/// observation enters after cleanup is observed, before the native acceptance
/// row. Only a complete startup whose configuration selects a build controller
/// has them. The first native controlled run pins this order (G2 step 7).
const CONTROLLER_START: [&str; 3] = [
    "administrative-controller-listen-intent",
    "administrative-controller-listen-observed",
    "administrative-controller-admitted",
];

const CONTROLLER_START_AT: usize = 7;

const CONTROLLER_OBSERVED: &str = "administrative-controller-observed";

/// The installed build controller's four startup rows.
struct ControllerRows<'a> {
    policy: std::path::PathBuf,
    listen_intent: &'a Datum,
    listen_observed: &'a Datum,
    admitted: &'a Datum,
    observed: &'a Datum,
}

const INCOMPLETE_SUFFIX: &[&str] = &[
    "administrative-preparation-abandonment-intent",
    "administrative-unreleased-stop-observed",
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
];

const TERMINALIZED_INCOMPLETE_SUFFIX: &[&str] = &[
    "administrative-preparation-abandonment-intent",
    "administrative-unreleased-stop-observed",
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
    "administrative-native-acceptance-observed",
];

/// A native owner refusal: the owner refused inside acknowledgement, so no
/// `administrative-entry-observed` row precedes the abandonment.
const REFUSED_SUFFIX: &[&str] = &[
    "administrative-preparation-abandonment-intent",
    "administrative-unreleased-stop-observed",
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
    "administrative-native-acceptance-observed",
];

/// A released post-gate failure: the entry was prepared and released, the
/// failure's real branch disposed of it, and no capture diagnostics were
/// published.
const RELEASED_ERROR_SUFFIX: &[&str] = &[
    "administrative-cleanup-intent",
    "administrative-acceptance-canary-before-cleanup",
    "administrative-cleanup-observed",
    "administrative-native-acceptance-observed",
];

/// Each post-gate site and the exact error its specimen injects.
const POST_GATE_SITE_CAUSES: [(&str, &str); 4] = [
    ("gate-release", "released-error-after-gate"),
    ("capture-start", "released-error-at-capture-start"),
    (
        "projection-final-image",
        "released-error-at-projection-final-image",
    ),
    (
        "diagnostic-publication",
        "released-error-at-diagnostic-publication",
    ),
];

/// Number of common rows before `administrative-entry-observed`.
const REFUSED_PREFIX_ROWS: usize = 14;

#[cfg(any(test, feature = "test-support"))]
const STARTUP_PREPARATION_PREFIX: &[&str] = &[
    "administrative-controller-enable-intent",
    "administrative-controller-enable-observed",
    "administrative-query-create-intent",
    "administrative-query-create-observed",
    "administrative-self-admission-intent",
    "administrative-volume-prepare-intent",
    "administrative-volume-prepare-observed",
];

struct Startup<'a> {
    inputs: &'a Datum,
    service: AdministrativeServiceCorrelation,
    destination: &'a Datum,
    invocation: SandboxInvocationBinding,
    prepared: &'a Datum,
    canary: &'a Datum,
}

struct ConsumedStartup {
    process: (u64, u64),
    job: Option<sim_kernel::ContentId>,
}

#[derive(Clone, Copy)]
enum IncompletePhase {
    BeforeCas,
    BeforeAcknowledgement,
}

impl IncompletePhase {
    const fn failure_cause(self) -> &'static str {
        match self {
            Self::BeforeCas => "injected crash at before-cas",
            Self::BeforeAcknowledgement => "injected crash at before-acknowledgement",
        }
    }
}

/// Where the final observation's cleanup is a later read-only observation of
/// the cleanup row (complete and refused paths): equal, or settled without
/// activity (only the emptied domain's memory may have fallen; PN-2 measured
/// it falling between the two reads).
fn settled(row: &Datum, final_cleanup: &Datum) -> Result<bool> {
    super::cleanup_settled_without_activity(row, final_cleanup)
        .map_err(|error| super::invalid(error.to_string()))
}

fn same(left: &Datum, right: &Datum) -> Result<bool> {
    Ok(left.canonical_bytes()? == right.canonical_bytes()?)
}

fn one_payload<'a>(snapshot: &'a VerifiedSnapshot, entry: &JournalEntry) -> Result<&'a Datum> {
    let [payload] = entry.payloads.as_slice() else {
        return Err(super::invalid(
            "startup owner entry does not have one payload",
        ));
    };
    snapshot
        .datum(payload)
        .ok_or_else(|| super::invalid("startup owner payload is absent"))
}

fn canonical_u64(value: &Datum, label: &str) -> Result<u64> {
    let Datum::String(text) = value else {
        return Err(super::invalid(format!("{label} is not a decimal string")));
    };
    let parsed = text
        .parse::<u64>()
        .map_err(|_| super::invalid(format!("{label} is not a u64")))?;
    if parsed.to_string() != *text {
        return Err(super::invalid(format!("{label} is noncanonical")));
    }
    Ok(parsed)
}

fn nonempty_string<'a>(value: &'a Datum, label: &str) -> Result<&'a str> {
    let Datum::String(text) = value else {
        return Err(super::invalid(format!("{label} is not text")));
    };
    if text.is_empty() || text.len() > 4096 {
        return Err(super::invalid(format!("{label} is empty or oversized")));
    }
    Ok(text)
}

fn object(value: &Datum) -> Result<()> {
    object_identity(value).map(|_| ())
}

fn installed_file_measurement(value: &Datum) -> Result<&[u8]> {
    let value = exact_node(
        value,
        "installed-file-measurement-v1",
        &["sha256", "device", "inode"],
    )?;
    let Datum::Bytes(digest) = field(value, "sha256")? else {
        return Err(super::invalid("installed file digest is not bytes"));
    };
    if digest.len() != 32
        || canonical_u64(field(value, "device")?, "installed file device")? == 0
        || canonical_u64(field(value, "inode")?, "installed file inode")? == 0
    {
        return Err(super::invalid("installed file measurement differs"));
    }
    Ok(digest)
}

/// One exact controller file measurement: canonical nonzero device and
/// inode and a 32-byte SHA-256.
fn controller_file_measurement(value: &Datum) -> Result<&[u8]> {
    let value = exact_node(
        value,
        "installed-controller-file-v1",
        &["device", "inode", "sha256"],
    )?;
    let Datum::Bytes(digest) = field(value, "sha256")? else {
        return Err(super::invalid("controller file digest is not bytes"));
    };
    if digest.len() != 32
        || canonical_u64(field(value, "device")?, "controller file device")? == 0
        || canonical_u64(field(value, "inode")?, "controller file inode")? == 0
    {
        return Err(super::invalid("controller file measurement differs"));
    }
    Ok(digest)
}

fn consumed_installation(value: &Datum) -> Result<()> {
    let value = exact_node(
        value,
        "administrative-consumed-installation-v1",
        &[
            "configuration",
            "configuration-file",
            "image",
            "query-image",
        ],
    )?;
    let Datum::Bytes(configuration) = field(value, "configuration")? else {
        return Err(super::invalid("installation configuration is not bytes"));
    };
    crate::administrative_installation::validate_configuration(configuration)
        .map_err(|error| super::invalid(error.to_string()))?;
    let digest = installed_file_measurement(field(value, "configuration-file")?)?;
    if Sha256::digest(configuration).as_slice() != digest {
        return Err(super::invalid("installation configuration digest differs"));
    }
    installed_file_measurement(field(value, "image")?)?;
    installed_file_measurement(field(value, "query-image")?)?;
    Ok(())
}

fn consumed_startup(value: &Datum) -> Result<ConsumedStartup> {
    let mut selected_job = None;
    let startup = if matches!(value, Datum::Node { tag, .. }
        if tag == &Symbol::qualified("local-check", "administrative-consumed-startup-v2"))
    {
        let value = exact_node(
            value,
            "administrative-consumed-startup-v2",
            &["startup", "job"],
        )?;
        let job = super::content_id(field(value, "job")?)?;
        if job.algorithm != Symbol::qualified("core", "sha256-datum-v1") {
            return Err(super::invalid("installed job identity algorithm differs"));
        }
        selected_job = Some(job);
        field(value, "startup")?
    } else {
        value
    };
    let startup = exact_node(
        startup,
        "administrative-consumed-startup-v1",
        &[
            "clock",
            "configuration",
            "configuration-file",
            "installation",
            "parent",
            "supervisor",
            "pid",
            "start-ticks",
        ],
    )?;
    clock(field(startup, "clock")?)?;
    let Datum::Bytes(configuration) = field(startup, "configuration")? else {
        return Err(super::invalid("startup configuration is not bytes"));
    };
    crate::administrative_installation::startup::validate_configuration(configuration)
        .map_err(|error| super::invalid(error.to_string()))?;
    object(field(startup, "configuration-file")?)?;
    consumed_installation(field(startup, "installation")?)?;
    let parent = object_identity(field(startup, "parent")?)?;
    let supervisor = object_identity(field(startup, "supervisor")?)?;
    if parent == supervisor {
        return Err(super::invalid(
            "startup parent and supervisor identities are not distinct",
        ));
    }
    let pid = canonical_u64(field(startup, "pid")?, "startup process pid")?;
    let start_ticks = canonical_u64(
        field(startup, "start-ticks")?,
        "startup process start ticks",
    )?;
    if pid == 0 || pid > u64::from(u32::MAX) || start_ticks == 0 {
        return Err(super::invalid("startup process identity differs"));
    }
    Ok(ConsumedStartup {
        process: (pid, start_ticks),
        job: selected_job,
    })
}

fn consumed_startup_configuration(value: &Datum) -> Result<&[u8]> {
    let startup = if matches!(value, Datum::Node { tag, .. }
        if tag == &Symbol::qualified("local-check", "administrative-consumed-startup-v2"))
    {
        let value = exact_node(
            value,
            "administrative-consumed-startup-v2",
            &["startup", "job"],
        )?;
        field(value, "startup")?
    } else {
        value
    };
    let startup = exact_node(
        startup,
        "administrative-consumed-startup-v1",
        &[
            "clock",
            "configuration",
            "configuration-file",
            "installation",
            "parent",
            "supervisor",
            "pid",
            "start-ticks",
        ],
    )?;
    match field(startup, "configuration")? {
        Datum::Bytes(bytes) => Ok(bytes),
        _ => Err(super::invalid("startup configuration is not bytes")),
    }
}

/// The consumed installation record's configuration bytes (already
/// validated by `consumed_startup`).
fn consumed_startup_installation_configuration(value: &Datum) -> Result<&[u8]> {
    let startup = if matches!(value, Datum::Node { tag, .. }
        if tag == &Symbol::qualified("local-check", "administrative-consumed-startup-v2"))
    {
        field(value, "startup")?
    } else {
        value
    };
    let installation = field(startup, "installation")?;
    match field(installation, "configuration")? {
        Datum::Bytes(bytes) => Ok(bytes),
        _ => Err(super::invalid("installation configuration is not bytes")),
    }
}

/// Validates an exact, incomplete production startup-preparation prefix.
///
/// This is diagnostic projection only. It neither proves that PID 1 dispatched
/// the selected target nor turns a partial journal into replay, native, or M5
/// authority. The enclosing owner must independently join the installed target
/// terminal and the successful observer terminal.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn validate_startup_preparation_progress(
    snapshot: &VerifiedSnapshot,
    expected_configuration: &[u8],
    expected_volume: &Datum,
) -> Result<&'static str> {
    let count = snapshot.entries().len();
    if count == 0 || count > STARTUP_PREPARATION_PREFIX.len() {
        return Err(super::invalid(
            "startup preparation progress is empty or crossed its diagnostic boundary",
        ));
    }
    let projected = snapshot
        .entries()
        .iter()
        .flat_map(|entry| entry.payloads.iter())
        .collect::<BTreeSet<_>>();
    if projected.len() != snapshot.datums().len()
        || snapshot.datums().keys().any(|id| !projected.contains(id))
    {
        return Err(super::invalid(
            "startup preparation progress contains unbound objects",
        ));
    }
    let mut payloads = Vec::with_capacity(count);
    for (index, (entry, expected_kind)) in snapshot
        .entries()
        .iter()
        .zip(STARTUP_PREPARATION_PREFIX)
        .enumerate()
    {
        if entry.sequence != index as u64
            || entry.kind != Symbol::qualified("local-check", *expected_kind)
        {
            return Err(super::invalid("startup preparation progress stage differs"));
        }
        payloads.push(one_payload(snapshot, entry)?);
    }
    let inputs = payloads[0];
    let consumed = consumed_startup(inputs)?;
    if consumed.job.is_none() || consumed_startup_configuration(inputs)? != expected_configuration {
        return Err(super::invalid(
            "startup preparation progress target binding differs",
        ));
    }
    for index in [1_usize, 2, 4].into_iter().filter(|index| *index < count) {
        if !same(payloads[index], inputs)? {
            return Err(super::invalid(
                "startup preparation progress input binding differs",
            ));
        }
    }
    if count > 3 {
        domain(payloads[3], "administrative-query-observed-v1", inputs)?;
    }
    if count > 5 && !same(payloads[5], expected_volume)? {
        return Err(super::invalid(
            "startup preparation progress volume selection differs",
        ));
    }
    if count > 6 {
        volume_observation(payloads[6], expected_volume)?;
    }
    Ok(STARTUP_PREPARATION_PREFIX[count - 1])
}

fn object_identity(value: &Datum) -> Result<(u64, u64)> {
    let value = exact_node(value, "native-object-correlation-v1", &["device", "inode"])?;
    let device = canonical_u64(field(value, "device")?, "object device")?;
    let inode = canonical_u64(field(value, "inode")?, "object inode")?;
    if device == 0 || inode == 0 {
        return Err(super::invalid("native object identity is zero"));
    }
    Ok((device, inode))
}

fn clock(value: &Datum) -> Result<()> {
    let value = qualified_node(
        value,
        "platform-clock",
        "linux-boottime-nanoseconds-v1",
        &[
            "boot",
            "offset-nanoseconds",
            "offset-seconds",
            "time-namespace-device",
            "time-namespace-inode",
        ],
    )?;
    let boot = nonempty_string(field(value, "boot")?, "boot identity")?;
    crate::service_custody::wire::token(boot).map_err(|error| super::invalid(error.to_string()))?;
    let nanoseconds = canonical_u64(field(value, "offset-nanoseconds")?, "clock nanoseconds")?;
    canonical_u64(field(value, "offset-seconds")?, "clock seconds")?;
    if nanoseconds >= 1_000_000_000 {
        return Err(super::invalid(
            "clock offset nanoseconds are not a subsecond remainder",
        ));
    }
    if canonical_u64(
        field(value, "time-namespace-device")?,
        "clock namespace device",
    )? == 0
        || canonical_u64(
            field(value, "time-namespace-inode")?,
            "clock namespace inode",
        )? == 0
    {
        return Err(super::invalid("clock namespace identity is zero"));
    }
    Ok(())
}

fn distinct_domain_objects(value: &Datum) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in ["group", "namespace", "pid-namespace", "mount-namespace"] {
        if !seen.insert(object_identity(field(value, name)?)?) {
            return Err(super::invalid(
                "startup domain kernel objects are not distinct",
            ));
        }
    }
    let clock = field(value, "clock")?;
    let clock_namespace = (
        canonical_u64(field(clock, "time-namespace-device")?, "clock namespace device")?,
        canonical_u64(field(clock, "time-namespace-inode")?, "clock namespace inode")?,
    );
    if !seen.insert(clock_namespace) {
        return Err(super::invalid(
            "startup domain kernel objects are not distinct",
        ));
    }
    Ok(())
}

fn domain(value: &Datum, tag: &str, inputs: &Datum) -> Result<()> {
    let value = exact_node(
        value,
        tag,
        &[
            "inputs",
            "clock",
            "group",
            "namespace",
            "pid-namespace",
            "mount-namespace",
            "cpu-quota-us",
            "cpu-period-us",
            "cpu-burst-us",
            "memory-limit",
            "swap-limit",
            "task-limit",
            "group-oom-kill",
            "members",
            "populated",
            "frozen",
            "descendants",
            "dying-descendants",
            "current-tasks",
            "current-memory",
            "current-swap",
            "cpu-usage-us",
            "cpu-throttled-periods",
            "local-oom-kills",
        ],
    )?;
    if !same(field(value, "inputs")?, inputs)? {
        return Err(super::invalid("startup domain input binding differs"));
    }
    clock(field(value, "clock")?)?;
    distinct_domain_objects(value)?;
    let cpu_period = canonical_u64(field(value, "cpu-period-us")?, "CPU period")?;
    let memory_limit = canonical_u64(field(value, "memory-limit")?, "memory limit")?;
    let swap_limit = canonical_u64(field(value, "swap-limit")?, "swap limit")?;
    let task_limit = canonical_u64(field(value, "task-limit")?, "task limit")?;
    if cpu_period == 0 || memory_limit == 0 || task_limit == 0 {
        return Err(super::invalid("startup domain has an unbounded zero limit"));
    }
    for name in [
        "cpu-quota-us",
        "cpu-burst-us",
        "descendants",
        "dying-descendants",
        "current-tasks",
        "current-memory",
        "current-swap",
        "cpu-usage-us",
        "cpu-throttled-periods",
        "local-oom-kills",
    ] {
        canonical_u64(field(value, name)?, name)?;
    }
    for name in ["group-oom-kill", "populated", "frozen"] {
        if !matches!(field(value, name)?, Datum::Bool(_)) {
            return Err(super::invalid(format!("{name} is not boolean")));
        }
    }
    let Datum::List(members) = field(value, "members")? else {
        return Err(super::invalid("startup domain member list absent"));
    };
    let mut unique = BTreeSet::new();
    for member in members {
        let pid = canonical_u64(member, "startup domain member")?;
        if pid == 0 || pid > u64::from(u32::MAX) || !unique.insert(pid) {
            return Err(super::invalid("startup domain member differs"));
        }
    }
    if canonical_u64(field(value, "current-tasks")?, "current tasks")? > task_limit
        || canonical_u64(field(value, "current-memory")?, "current memory")? > memory_limit
        || canonical_u64(field(value, "current-swap")?, "current swap")? > swap_limit
    {
        return Err(super::invalid(
            "startup domain current use exceeds its limit",
        ));
    }
    Ok(())
}

fn same_fields(left: &Datum, right: &Datum, names: &[&str], label: &str) -> Result<()> {
    for name in names {
        if !same(field(left, name)?, field(right, name)?)? {
            return Err(super::invalid(format!("{label} {name} differs")));
        }
    }
    Ok(())
}

fn same_domain_owner(left: &Datum, right: &Datum) -> Result<()> {
    same_fields(
        left,
        right,
        &[
            "inputs",
            "clock",
            "group",
            "namespace",
            "pid-namespace",
            "mount-namespace",
            "cpu-quota-us",
            "cpu-period-us",
            "cpu-burst-us",
            "memory-limit",
            "swap-limit",
            "task-limit",
            "group-oom-kill",
        ],
        "startup domain owner",
    )
}

fn terminal_domain(value: &Datum, inputs: &Datum, reservation_domain: &Datum) -> Result<()> {
    domain(value, "administrative-cleanup-domain-observed-v1", inputs)?;
    same_domain_owner(reservation_domain, value)?;
    if field(value, "members")? != &Datum::List(Vec::new())
        || field(value, "populated")? != &Datum::Bool(false)
        || field(value, "frozen")? != &Datum::Bool(false)
        || canonical_u64(field(value, "descendants")?, "terminal descendants")? != 0
        || canonical_u64(
            field(value, "dying-descendants")?,
            "terminal dying descendants",
        )? != 0
        || canonical_u64(field(value, "current-tasks")?, "terminal current tasks")? != 0
    {
        return Err(super::invalid(
            "post-terminal native domain is not independently empty",
        ));
    }
    Ok(())
}
