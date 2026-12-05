// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn local(tag: &str, values: Vec<(&str, Datum)>) -> Datum {
    datum("local-check", tag, values)
}

/// The installed observer the adapter records for `command` under the
/// consumed startup `inputs` (`administrative-consumed-startup-v2`): the Bwrap
/// launcher's `local-check-prepared-observer-v3` naming the adapter's
/// `ubuntu-local-check-performer-v3`, whose provider carries the same
/// installation, startup configuration and job.
pub(crate) fn test_installed_observer(command: &str, inputs: &Datum) -> Datum {
    provider_observer(
        command,
        inputs,
        ["/usr/bin/bwrap", "/opt/sim/program"],
        vec![],
    )
}

/// The installed observer in the production form for the installed `job`:
/// its witnessed provider names the job's bwrap and program with their
/// content, and the job command's resources in order, each with its host
/// source path.
pub(crate) fn test_installed_observer_for_job(command: &str, inputs: &Datum, job: &[u8]) -> Datum {
    let selection = crate::administrative_installation::JobSelection::decode(job).unwrap();
    let resources = selection
        .command
        .resources()
        .iter()
        .map(|resource| {
            Datum::Vector(vec![
                Datum::String(resource.source.clone()),
                Datum::String(resource.guest_path.clone()),
                Datum::String(
                    match resource.access {
                        evidence_exec::ResourceAccess::ReadOnly => "read-only",
                        evidence_exec::ResourceAccess::Writable => "writable",
                    }
                    .into(),
                ),
                Datum::String(selection.sources[&resource.source].display().to_string()),
            ])
        })
        .collect();
    let path = |value: &std::path::Path| value.display().to_string();
    provider_observer(
        command,
        inputs,
        [
            path(&selection.bwrap).as_str(),
            path(&selection.program).as_str(),
        ],
        resources,
    )
}

fn substitute_provider(observer: &mut Datum, variant: ProviderVariant) {
    let mut performer = field(observer, "performer").unwrap().clone();
    let mut provider = field(&performer, "provider").unwrap().clone();
    match variant {
        ProviderVariant::Exact => return,
        ProviderVariant::ForeignBwrap | ProviderVariant::ForeignProgram => {
            let role = match variant {
                ProviderVariant::ForeignBwrap => "bwrap",
                _ => "program",
            };
            let mut binding = field(&provider, role).unwrap().clone();
            set(
                &mut binding,
                "path",
                Datum::String(format!("/tmp/forged-{role}")),
            );
            set(&mut provider, role, binding);
        }
        ProviderVariant::ForgedBwrapDigest | ProviderVariant::ForgedProgramDigest => {
            let role = if matches!(variant, ProviderVariant::ForgedBwrapDigest) {
                "bwrap"
            } else {
                "program"
            };
            let mut binding = field(&provider, role).unwrap().clone();
            set(
                &mut binding,
                "sha256",
                Datum::Bytes(Sha256::digest(b"another executable").to_vec()),
            );
            set(&mut provider, role, binding);
        }
        ProviderVariant::LegacyProvider => {
            let Datum::Node { mut fields, .. } = provider.clone() else {
                panic!("provider")
            };
            fields.push((
                Symbol::new("prlimit"),
                field(&provider, "bwrap").unwrap().clone(),
            ));
            provider = Datum::Node {
                tag: Symbol::qualified("local-check", "installed-local-check-provider-v1"),
                fields,
            };
        }
        ProviderVariant::ExtraResourceColumn => {
            let Datum::Vector(mut rows) = field(&provider, "resources").unwrap().clone() else {
                panic!("resources")
            };
            let Datum::Vector(parts) = &mut rows[0] else {
                panic!("row")
            };
            parts.push(local(
                "administrative-volume-execution-binding-v1",
                vec![("resource", Datum::String("work".into()))],
            ));
            set(&mut provider, "resources", Datum::Vector(rows));
        }
        ProviderVariant::ResourceField(index) => {
            let Datum::Vector(mut rows) = field(&provider, "resources").unwrap().clone() else {
                panic!("resources")
            };
            let Datum::Vector(parts) = &mut rows[0] else {
                panic!("row")
            };
            parts[index] = Datum::String(match (index, &parts[index]) {
                (2, Datum::String(access)) if access == "writable" => "read-only".into(),
                (2, _) => "writable".into(),
                (0, _) => "forged-source".into(),
                _ => "/forged/path".into(),
            });
            set(&mut provider, "resources", Datum::Vector(rows));
        }
        ProviderVariant::NoResources => set(&mut provider, "resources", Datum::Vector(vec![])),
        ProviderVariant::ProgramRoleSwapped | ProviderVariant::ShortProgramDigest => {
            let mut program = field(&provider, "program").unwrap().clone();
            if matches!(variant, ProviderVariant::ProgramRoleSwapped) {
                set(&mut program, "role", Datum::String("bwrap".into()));
            } else {
                set(&mut program, "sha256", Datum::Bytes(vec![1; 16]));
            }
            set(&mut provider, "program", program);
        }
        ProviderVariant::RetaggedProgram => {
            let Datum::Node { fields, .. } = field(&provider, "program").unwrap().clone() else {
                panic!("node")
            };
            set(
                &mut provider,
                "program",
                Datum::Node {
                    tag: Symbol::qualified("local-check", "installed-file-measurement-v1"),
                    fields,
                },
            );
        }
    }
    set(&mut performer, "provider", provider);
    set(observer, "performer", performer);
}

/// A before-CAS incompletion whose observer provider is substituted by
/// `variant`: its lifecycle never reached a preparation.
pub(crate) fn provider_variant_before_cas_fixture(variant: ProviderVariant) -> Fixture {
    fixture_with_stop_target(
        "before-cas",
        FixtureResult::Satisfied,
        None,
        FixtureOptions {
            provider: variant,
            ..DEFAULT_OPTIONS
        },
    )
}

/// A completed success whose observer provider is substituted by `variant`.
pub(crate) fn provider_variant_fixture(variant: ProviderVariant) -> Fixture {
    fixture_with_stop_target(
        "observe",
        FixtureResult::Satisfied,
        None,
        FixtureOptions {
            provider: variant,
            ..DEFAULT_OPTIONS
        },
    )
}

fn provider_observer(
    command: &str,
    inputs: &Datum,
    executables: [&str; 2],
    resources: Vec<Datum>,
) -> Datum {
    let startup = field(inputs, "startup").unwrap();
    let measured = |role: &str, path: &str| {
        local(
            "installed-executable-content-v1",
            vec![
                ("role", Datum::String(role.into())),
                ("path", Datum::String(path.into())),
                (
                    "sha256",
                    Datum::Bytes(Sha256::digest(role.as_bytes()).to_vec()),
                ),
            ],
        )
    };
    local(
        "local-check-prepared-observer-v3",
        vec![
            (
                "performer",
                local(
                    "ubuntu-local-check-performer-v3",
                    vec![
                        (
                            "provider",
                            local(
                                "installed-local-check-provider-v2",
                                vec![
                                    (
                                        "installation",
                                        field(startup, "installation").unwrap().clone(),
                                    ),
                                    (
                                        "startup-configuration",
                                        field(startup, "configuration").unwrap().clone(),
                                    ),
                                    ("job", field(inputs, "job").unwrap().clone()),
                                    ("bwrap", measured("bwrap", executables[0])),
                                    ("program", measured("program", executables[1])),
                                    ("resources", Datum::Vector(resources)),
                                    ("qualification-capable", Datum::Bool(false)),
                                ],
                            ),
                        ),
                        ("command", Datum::String(command.into())),
                    ],
                ),
            ),
            (
                "launcher",
                Datum::String("platform/sandbox/ubuntu-bwrap".into()),
            ),
            (
                "observer",
                Datum::String("platform/sandbox/ubuntu-bwrap/native-observer-v1".into()),
            ),
        ],
    )
}

fn operation(tag: &str, values: Vec<(&str, Datum)>) -> Datum {
    datum("operation", tag, values)
}

fn datum(namespace: &str, tag: &str, values: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified(namespace, tag),
        fields: values
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

fn id(namespace: &str, id: &ContentId) -> Datum {
    datum(
        namespace,
        "content-id-v1",
        vec![
            ("algorithm", Datum::Symbol(id.algorithm.clone())),
            ("digest", Datum::Bytes(id.bytes.to_vec())),
        ],
    )
}

fn number(value: u64) -> Datum {
    Datum::Number(NumberLiteral {
        domain: Symbol::qualified("numbers", "u64"),
        canonical: value.to_string(),
    })
}

fn command_text(id: &ContentId) -> String {
    let mut text = format!("{}:", id.algorithm);
    for byte in id.bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn object(device: u64, inode: u64) -> Datum {
    local(
        "native-object-correlation-v1",
        vec![
            ("device", Datum::String(device.to_string())),
            ("inode", Datum::String(inode.to_string())),
        ],
    )
}

fn platform_clock() -> Datum {
    Datum::Node {
        tag: Symbol::qualified("platform-clock", "linux-boottime-nanoseconds-v1"),
        fields: vec![
            (
                Symbol::new("boot"),
                Datum::String("11111111111111111111111111111111".into()),
            ),
            (
                Symbol::new("time-namespace-device"),
                Datum::String("4".into()),
            ),
            (
                Symbol::new("time-namespace-inode"),
                Datum::String("4026531834".into()),
            ),
            (Symbol::new("offset-seconds"), Datum::String("0".into())),
            (Symbol::new("offset-nanoseconds"), Datum::String("0".into())),
        ],
    }
}

pub(crate) fn consumed_inputs() -> Datum {
    consumed_inputs_with(crate::administrative_installation::startup::test_configuration_fixture())
}

/// Consumed startup inputs whose configuration selects an installed build
/// controller (startup-v4): the only startup a cancelled operation has.
pub(crate) fn controlled_consumed_inputs() -> Datum {
    consumed_inputs_with(
        crate::administrative_installation::startup::test_controlled_configuration_fixture(),
    )
}

fn consumed_inputs_with(startup_configuration: Vec<u8>) -> Datum {
    let installation_configuration =
        crate::administrative_installation::test_configuration_fixture();
    let measured_file = |bytes: &[u8], device: u64, inode: u64| {
        local(
            "installed-file-measurement-v1",
            vec![
                ("sha256", Datum::Bytes(Sha256::digest(bytes).to_vec())),
                ("device", Datum::String(device.to_string())),
                ("inode", Datum::String(inode.to_string())),
            ],
        )
    };
    local(
        "administrative-consumed-startup-v1",
        vec![
            ("clock", platform_clock()),
            ("configuration", Datum::Bytes(startup_configuration)),
            ("configuration-file", object(10, 20)),
            (
                "installation",
                local(
                    "administrative-consumed-installation-v1",
                    vec![
                        (
                            "configuration",
                            Datum::Bytes(installation_configuration.clone()),
                        ),
                        (
                            "configuration-file",
                            measured_file(&installation_configuration, 10, 23),
                        ),
                        ("image", measured_file(b"image", 10, 24)),
                        ("query-image", measured_file(b"query", 10, 25)),
                    ],
                ),
            ),
            ("parent", object(10, 21)),
            ("supervisor", object(10, 22)),
            ("pid", Datum::String("1234".into())),
            ("start-ticks", Datum::String("5678".into())),
        ],
    )
}

pub(crate) fn volume_selection() -> Datum {
    local(
        "native-administrative-volume-v1",
        vec![
            (
                "configuration-root",
                Datum::String("/srv/sim-volume-fixture".into()),
            ),
            (
                "image",
                Datum::String("/srv/sim-volume-fixture/backing.xfs".into()),
            ),
            (
                "mount",
                Datum::String("/srv/sim-volume-fixture/volume".into()),
            ),
            (
                "workspace",
                Datum::String("/srv/sim-volume-fixture/volume/workspace".into()),
            ),
            (
                "filesystem-uuid",
                Datum::String("11111111-2222-3333-4444-555555555555".into()),
            ),
            ("project", Datum::String("1".into())),
            ("hard-bytes", Datum::String("536870912".into())),
            ("hard-inodes", Datum::String("8192".into())),
            ("executable", Datum::Bool(true)),
            ("reserved-bytes", Datum::String("2147483648".into())),
            ("workload-group", Datum::String("1016".into())),
            ("workspace-device", Datum::String("1812".into())),
            ("workspace-inode", Datum::String("132".into())),
        ],
    )
}

pub(crate) fn volume_observation(selection: Datum) -> Datum {
    local(
        "administrative-volume-observed-v1",
        vec![
            ("selection", selection),
            ("configuration", object(20, 30)),
            ("image", object(20, 31)),
            // The observation must identify the workspace selected for custody;
            // a merely well-formed but unrelated object is not producer-valid.
            ("workspace", object(1812, 132)),
            ("mount-namespace", object(20, 33)),
            ("allocated-bytes", Datum::String("0".into())),
            ("allocated-inodes", Datum::String("1".into())),
            ("m5-qualified", Datum::Bool(false)),
        ],
    )
}

struct ObservationSpec<'a> {
    operation: &'a ContentId,
    observer: &'a Datum,
    dispatch: Option<&'a ContentId>,
    receipt: Option<&'a ContentId>,
    preparation: Option<&'a ContentId>,
    reservation: Option<&'a ContentId>,
    release: Option<&'a ContentId>,
    step: &'a str,
    tick: u64,
}

fn optional_id(value: Option<&ContentId>) -> Datum {
    value.map_or(Datum::Nil, |value| id("operation", value))
}

fn observation(spec: &ObservationSpec<'_>, response: Datum) -> Datum {
    let mut evidence_fields = vec![
        ("operation", id("operation", spec.operation)),
        ("observer", spec.observer.clone()),
        ("response", response.clone()),
        ("dispatch", optional_id(spec.dispatch)),
        ("receipt", optional_id(spec.receipt)),
        (
            "last-durable-step",
            Datum::Symbol(Symbol::qualified("operation-step", spec.step)),
        ),
        ("observed-at", number(spec.tick)),
    ];
    if let Some(preparation) = spec.preparation {
        evidence_fields.push(("preparation", id("operation", preparation)));
    }
    if let Some(release) = spec.release {
        evidence_fields.push(("release", id("operation", release)));
    }
    let evidence = operation(
        if spec.release.is_some() {
            "observation-release-evidence-v1"
        } else {
            "observation-evidence-v1"
        },
        evidence_fields,
    );
    let evidence = operation(
        "clocked-observation-v1",
        vec![
            ("clock", Datum::String("test-monotonic-clock".into())),
            ("observation", evidence),
        ],
    );
    let evidence = spec.reservation.map_or(evidence.clone(), |reservation| {
        operation(
            "reserved-observation-v1",
            vec![
                ("reservation", id("operation", reservation)),
                ("observation", evidence),
            ],
        )
    });
    let evidence_id = operation("evidence-set-v1", vec![("observation", evidence)])
        .content_id()
        .unwrap();

    let mut stored_fields = vec![
        ("operation", id("operation", spec.operation)),
        ("observer", spec.observer.clone()),
        ("response", response),
        ("dispatch", optional_id(spec.dispatch)),
        ("receipt", optional_id(spec.receipt)),
        (
            "last-durable-step",
            Datum::Symbol(Symbol::qualified("operation-step", spec.step)),
        ),
        ("observed-at", number(spec.tick)),
        ("evidence", id("operation", &evidence_id)),
    ];
    if let Some(preparation) = spec.preparation {
        stored_fields.push(("preparation", id("operation", preparation)));
    }
    if let Some(release) = spec.release {
        stored_fields.push(("release", id("operation", release)));
    }
    let stored = operation(
        if spec.release.is_some() {
            "postcondition-release-observation-v1"
        } else {
            "postcondition-observation-v1"
        },
        stored_fields,
    );
    let stored = operation(
        "clocked-observation-v1",
        vec![
            ("clock", Datum::String("test-monotonic-clock".into())),
            ("observation", stored),
        ],
    );
    spec.reservation.map_or(stored.clone(), |reservation| {
        operation(
            "reserved-observation-v1",
            vec![
                ("reservation", id("operation", reservation)),
                ("observation", stored),
            ],
        )
    })
}

fn row(entry: &JournalEntry, objects: Vec<Datum>) -> Datum {
    local(
        "lifecycle-diagnostic-journal-row-v1",
        vec![
            ("entry", entry.canonical_datum()),
            ("objects", Datum::Vector(objects)),
        ],
    )
}

fn journal(objects: Vec<(&str, Vec<Datum>)>) -> Vec<Datum> {
    let mut rows = Vec::new();
    let mut previous = None;
    for (sequence, (kind, objects)) in objects.into_iter().enumerate() {
        let payloads = objects
            .iter()
            .map(|object| object.content_id().unwrap())
            .collect();
        let entry = JournalEntry::new(
            sequence as u64,
            previous,
            Symbol::qualified("operation", kind),
            payloads,
        );
        previous = Some(entry.id.clone());
        rows.push(row(&entry, objects));
    }
    rows
}

fn journal_entry(row: &Datum) -> JournalEntry {
    entry(field(row, "entry").unwrap()).unwrap()
}

fn report_head(entry: &JournalEntry) -> Datum {
    local(
        "journal-head-v1",
        vec![
            ("sequence", Datum::String(entry.sequence.to_string())),
            ("entry", super::super::identity(&entry.id)),
        ],
    )
}

pub(crate) struct Fixture {
    pub(crate) cut: Datum,
    pub(crate) state: Datum,
    pub(crate) cleanup: Datum,
    pub(crate) positive: Datum,
    pub(crate) canary: Datum,
    pub(crate) inputs: Datum,
    pub(crate) job: Vec<u8>,
    pub(crate) outcome: CompletedOutcome,
    /// Output post-images a checkout fixture records at cleanup.
    pub(crate) postimages: Option<Datum>,
}

/// Construction knobs for one lifecycle fixture.
#[derive(Clone, Copy)]
struct FixtureOptions {
    stop_target_inode: u64,
    stop_request_attempts: &'static str,
    checkout: bool,
    manifest_field: Option<&'static str>,
    /// The manifest-bound command runs this script instead of its field, and
    /// the owner refuses it: the native preparation carries no owner records.
    refused_script: Option<&'static str>,
    /// The release failed after the gate opened with this exact error: the
    /// receipt is the performer's unknown-sandbox refusal, the final
    /// observation is unavailable and the outcome uncertain.
    released_error: Option<(&'static str, &'static str)>,
    /// Whether the journal carries the installed controller's cancellation
    /// row: by default exactly for a cancelled result.
    cancellation: CancellationRow,
    /// Build a cancellation on uncontrolled startup inputs (never producible).
    uncontrolled: bool,
    /// Build any result on controlled startup inputs (only a cancellation is
    /// producible there).
    force_controlled: bool,
    /// Substitute one member of the installed observer's provider.
    provider: ProviderVariant,
}

/// Which installed provider the fixture's observer carries.
#[derive(Clone, Copy)]
pub(crate) enum ProviderVariant {
    Exact,
    ForeignBwrap,
    NoResources,
    RetaggedProgram,
    ProgramRoleSwapped,
    ShortProgramDigest,
    ForeignProgram,
    /// A well-formed digest of another bwrap or program.
    ForgedBwrapDigest,
    ForgedProgramDigest,
    /// The unwitnessed v1 provider (prlimit, device/inode, observed
    /// bindings): refused by shape.
    LegacyProvider,
    /// A resource row carrying a fifth, unwitnessed column.
    ExtraResourceColumn,
    /// Resource row `index` (source, guest, access, host) replaced.
    ResourceField(usize),
}

#[derive(Clone, Copy)]
enum CancellationRow {
    ByResult,
    Absent,
    Present(&'static str),
}

const BUILD_CANCELLATION: &str = "installed controller requested cancellation";

const DEFAULT_OPTIONS: FixtureOptions = FixtureOptions {
    stop_target_inode: 10,
    stop_request_attempts: "1",
    checkout: false,
    manifest_field: None,
    refused_script: None,
    released_error: None,
    cancellation: CancellationRow::ByResult,
    uncontrolled: false,
    force_controlled: false,
    provider: ProviderVariant::Exact,
};

/// The bytes the checkout copies before the payload runs.
pub(crate) const CHECKOUT_INPUT: &[u8] = b"unformatted input";

#[derive(Clone, Copy)]
enum FixtureResult {
    Satisfied,
    Diverged,
    StoppedTimeout,
    StoppedCancellation,
}

pub(crate) fn fixture(phase: &str) -> Fixture {
    fixture_with_result(phase, FixtureResult::Satisfied, None)
}

pub(crate) fn diverged_fixture() -> Fixture {
    fixture_with_result("observe", FixtureResult::Diverged, None)
}

pub(crate) fn stopped_timeout_fixture() -> Fixture {
    fixture_with_result("observe", FixtureResult::StoppedTimeout, None)
}
