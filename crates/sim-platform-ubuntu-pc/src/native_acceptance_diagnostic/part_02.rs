// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

/// Projects every committed entry and its exact payload objects from one
/// independently verified operation-journal snapshot.
///
/// The projection refuses unreferenced objects. It conveys content integrity,
/// not native custody, provenance, currentness or qualification.
///
/// # Errors
/// Refuses unbound objects and entries whose retained payload is absent.
pub fn lifecycle_journal_datum(snapshot: &VerifiedSnapshot) -> Result<Datum> {
    let projected = snapshot
        .entries()
        .iter()
        .flat_map(|entry| entry.payloads.iter())
        .collect::<std::collections::BTreeSet<_>>();
    if projected.len() != snapshot.datums().len()
        || snapshot.datums().keys().any(|id| !projected.contains(id))
    {
        return Err(invalid(
            "lifecycle diagnostic snapshot contains unbound objects",
        ));
    }
    snapshot
        .entries()
        .iter()
        .map(|entry| {
            let objects = entry
                .payloads
                .iter()
                .map(|id| {
                    snapshot
                        .datum(id)
                        .cloned()
                        .ok_or_else(|| invalid("lifecycle diagnostic payload object is absent"))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(node(
                "lifecycle-diagnostic-journal-row-v1",
                vec![
                    ("entry", entry.canonical_datum()),
                    ("objects", Datum::Vector(objects)),
                ],
            ))
        })
        .collect::<Result<Vec<_>>>()
        .map(Datum::Vector)
}

pub(crate) fn validate_incomplete_lifecycle_before_final(
    cut: &Datum,
    snapshot: &VerifiedSnapshot,
    inputs: &Datum,
) -> Result<Datum> {
    lifecycle::validate_incomplete_before_final(cut, snapshot, inputs)
        .map_err(|error| invalid(error.to_string()))
}

pub(crate) fn validate_incomplete_lifecycle_before_acknowledgement(
    cut: &Datum,
    snapshot: &VerifiedSnapshot,
    inputs: &Datum,
) -> Result<Datum> {
    lifecycle::validate_incomplete_before_acknowledgement(cut, snapshot, inputs)
        .map_err(|error| invalid(error.to_string()))
}

pub(crate) fn validate_refused_lifecycle(
    snapshot: &VerifiedSnapshot,
    inputs: &Datum,
    refused: &Datum,
) -> Result<Datum> {
    lifecycle::validate_refused_before_release(snapshot, inputs, refused)
        .map_err(|error| invalid(error.to_string()))
}

pub(crate) use startup::{
    admitted_controller, complete_installed_job_claim, incomplete_installed_job_claim,
    incomplete_startup_inputs, refused_installed_job_claim, refused_startup_inputs,
    released_error_installed_job_claim, released_error_startup_inputs,
    terminalized_incomplete_installed_job_claim, terminalized_incomplete_startup_inputs,
    validate_complete_startup_snapshot, validate_incomplete_startup_snapshot,
    validate_post_terminal_observer_startup, validate_post_terminal_volume,
    validate_refused_startup_snapshot, validate_released_error_startup_snapshot,
    validate_same_volume, validate_terminalized_before_acknowledgement_startup_snapshot,
    validate_terminalized_incomplete_startup_snapshot,
};
// The one-process relation is used inside `startup`; the verifier tests reach it here.
#[cfg(any(test, feature = "test-support"))]
pub(crate) use startup::validate_same_volume_owner;

fn validate_journal_rows(value: &Datum) -> Result<()> {
    let Datum::Vector(rows) = value else {
        return Err(invalid("lifecycle diagnostic journal rows absent"));
    };
    for row in rows {
        let row = exact_node(
            row,
            "lifecycle-diagnostic-journal-row-v1",
            &["entry", "objects"],
        )?;
        let entry = journal_entry(field(row, "entry")?)?;
        let Datum::Vector(objects) = field(row, "objects")? else {
            return Err(invalid("lifecycle diagnostic row objects absent"));
        };
        if objects.len() != entry.payloads.len() {
            return Err(invalid("lifecycle diagnostic row payload count differs"));
        }
        for (expected, datum) in entry.payloads.iter().zip(objects) {
            let object = JournalObject::from_datum(datum.clone())
                .map_err(|error| invalid(error.to_string()))?;
            object
                .verify()
                .map_err(|error| invalid(error.to_string()))?;
            if &object.id != expected {
                return Err(invalid("lifecycle diagnostic row payload identity differs"));
            }
        }
    }
    Ok(())
}

/// One exact unqualified final diagnostic envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAcceptanceDiagnostic {
    observed: AcceptanceObservation,
    entry: JournalEntry,
    head: ContentId,
    inputs: Datum,
    service: AdministrativeServiceCorrelation,
}

impl NativeAcceptanceDiagnostic {
    /// Constructs the one writer/reader schema from typed inputs.
    ///
    /// # Errors
    /// Refuses malformed inputs, service data or an observation/head mismatch.
    pub fn new(
        observed: AcceptanceObservation,
        head: &JournalHead,
        previous: Option<&JournalHead>,
        inputs: Datum,
        service: Datum,
    ) -> Result<Self> {
        inputs.content_id()?;
        let service = AdministrativeServiceCorrelation::try_from_datum(service)?;
        validate_observation(&observed, &inputs)?;
        let entry = JournalEntry::new(
            head.sequence,
            previous.map(|value| value.entry.clone()),
            Symbol::qualified("local-check", "administrative-native-acceptance-observed"),
            vec![observed.canonical_datum().content_id()?],
        );
        if entry.id != head.entry {
            return Err(invalid("native diagnostic differs from acknowledged entry"));
        }
        Ok(Self {
            observed,
            entry,
            head: head.entry.clone(),
            inputs,
            service,
        })
    }

    /// Strictly parses the shared envelope and reconstructs its acknowledged
    /// journal entry rather than trusting copied identity fields.
    ///
    /// # Errors
    /// Refuses malformed, noncanonical, qualified or semantically inconsistent data.
    pub fn try_from_datum(value: &Datum) -> Result<Self> {
        let value = exact_node(value, "native-acceptance-diagnostic-v1", NATIVE_FIELDS)?;
        if field(value, "native-authority")? != &Datum::Bool(false) {
            return Err(invalid("native diagnostic authority claim refused"));
        }
        require_unqualified(value)?;
        let observed = AcceptanceObservation::try_from_datum(field(value, "observed")?.clone())?;
        let sequence = sequence(field(value, "entry-sequence")?)?;
        let previous = optional_identity(field(value, "entry-previous")?)?;
        let entry = JournalEntry::new(
            sequence,
            previous,
            Symbol::qualified("local-check", "administrative-native-acceptance-observed"),
            vec![observed.canonical_datum().content_id()?],
        );
        if !same(&entry.canonical_datum(), field(value, "entry")?)? {
            return Err(invalid("native diagnostic entry reconstruction differs"));
        }
        let head = content_id(field(value, "head")?)?;
        if head != entry.id {
            return Err(invalid("native diagnostic head differs"));
        }
        let inputs = field(value, "inputs")?.clone();
        inputs.content_id()?;
        let service =
            AdministrativeServiceCorrelation::try_from_datum(field(value, "service")?.clone())?;
        let parsed = Self {
            observed,
            entry,
            head,
            inputs,
            service,
        };
        parsed.validate_semantics()?;
        if !same(&parsed.canonical_datum(), value)? {
            return Err(invalid(
                "native diagnostic is not its canonical reconstruction",
            ));
        }
        Ok(parsed)
    }

    /// Returns the exact canonical envelope Datum.
    pub fn canonical_datum(&self) -> Datum {
        node(
            "native-acceptance-diagnostic-v1",
            vec![
                ("observed", self.observed.canonical_datum().clone()),
                ("entry", self.entry.canonical_datum()),
                ("head", identity(&self.head)),
                (
                    "entry-sequence",
                    Datum::String(self.entry.sequence.to_string()),
                ),
                (
                    "entry-previous",
                    self.entry.previous.as_ref().map_or(Datum::Nil, identity),
                ),
                ("inputs", self.inputs.clone()),
                ("service", self.service.canonical_datum().clone()),
                ("native-authority", Datum::Bool(false)),
                ("m5-qualified", Datum::Bool(false)),
            ],
        )
    }

    /// Returns the typed embedded observation.
    #[must_use]
    pub const fn observed(&self) -> &AcceptanceObservation {
        &self.observed
    }

    /// Returns the exact configuration input Datum.
    #[must_use]
    pub const fn inputs(&self) -> &Datum {
        &self.inputs
    }

    /// Returns the exact service-correlation Datum.
    #[must_use]
    pub const fn service(&self) -> &AdministrativeServiceCorrelation {
        &self.service
    }

    /// Returns the reconstructed outer journal entry.
    #[must_use]
    pub const fn entry(&self) -> &JournalEntry {
        &self.entry
    }

    /// Applies the operation, cleanup, volume, canary and positive-result
    /// semantics shared by the producer and every reader.
    ///
    /// # Errors
    /// Refuses any semantic mismatch across lifecycle and native observations.
    pub fn validate_semantics(&self) -> Result<()> {
        validate_observation(&self.observed, &self.inputs)
    }

    /// Returns the reconstructed exact startup-journal head.
    #[must_use]
    pub fn head(&self) -> JournalHead {
        JournalHead {
            sequence: self.entry.sequence,
            entry: self.head.clone(),
        }
    }
}

fn validate_observation(observed: &AcceptanceObservation, inputs: &Datum) -> Result<()> {
    let AcceptanceObservation::Lifecycle(lifecycle_diagnostic) = observed else {
        return Ok(());
    };
    let observed = lifecycle_diagnostic.canonical_datum();
    lifecycle::validate(
        field(observed, "cut")?,
        lifecycle_diagnostic.lifecycle_state()?,
        field(observed, "cleanup")?,
        field(observed, "positive")?,
        field(observed, "canary")?,
        inputs,
    )
    .map_err(|error| invalid(error.to_string()))
}

/// Exact service identity correlated across startup, output and terminal state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrativeServiceCorrelation {
    datum: Datum,
    unit: String,
    invocation: String,
    main_pid: u64,
    main_start_ticks: u64,
}

impl AdministrativeServiceCorrelation {
    /// Strictly parses the exact service schema.
    ///
    /// # Errors
    /// Refuses malformed service data and empty or oversized identity fields.
    pub fn try_from_datum(datum: Datum) -> Result<Self> {
        exact_node(
            &datum,
            "administrative-service-correlation-v1",
            SERVICE_FIELDS,
        )?;
        let boot = nonempty_string(field(&datum, "boot")?, "service boot")?;
        crate::service_custody::wire::boot_id(&boot).map_err(|error| invalid(error.to_string()))?;
        let unit = nonempty_string(field(&datum, "unit")?, "service unit")?;
        crate::service_custody::wire::unit_name(&unit)
            .map_err(|error| invalid(error.to_string()))?;
        let invocation = nonempty_string(field(&datum, "invocation")?, "service invocation")?;
        crate::service_custody::wire::token(&invocation)
            .map_err(|error| invalid(error.to_string()))?;
        let control_group =
            nonempty_string(field(&datum, "control-group")?, "service control group")?;
        crate::service_custody::wire::control_group(&control_group)
            .map_err(|error| invalid(error.to_string()))?;
        if control_group.rsplit('/').next() != Some(unit.as_str()) {
            return Err(invalid(
                "service control group scope differs from the selected unit",
            ));
        }
        validate_manager(field(&datum, "manager")?)?;
        let (main_pid, main_start_ticks) = process_identity(field(&datum, "main-process")?)?;
        require_system_manager_distinct_from_main(
            field(&datum, "manager")?,
            main_pid,
            main_start_ticks,
        )?;
        Ok(Self {
            datum,
            unit,
            invocation,
            main_pid,
            main_start_ticks,
        })
    }

    /// Returns the exact canonical service Datum.
    #[must_use]
    pub const fn canonical_datum(&self) -> &Datum {
        &self.datum
    }

    /// Returns the selected service unit.
    #[must_use]
    pub fn unit(&self) -> &str {
        &self.unit
    }

    /// Returns the service-manager invocation identity.
    #[must_use]
    pub fn invocation(&self) -> &str {
        &self.invocation
    }

    pub(crate) const fn main_process(&self) -> (u64, u64) {
        (self.main_pid, self.main_start_ticks)
    }
}

fn process_identity(value: &Datum) -> Result<(u64, u64)> {
    let value = exact_node(
        value,
        "native-process-correlation-v1",
        &["pid", "start-ticks"],
    )?;
    let parse = |name: &str| -> Result<u64> {
        let Datum::String(text) = field(value, name)? else {
            return Err(invalid("native process identity is not decimal text"));
        };
        let number = text
            .parse::<u64>()
            .map_err(|_| invalid("native process identity is not a u64"))?;
        if number == 0 || number > u64::from(u32::MAX) || number.to_string() != *text {
            return Err(invalid("native process identity is zero or noncanonical"));
        }
        Ok(number)
    };
    Ok((parse("pid")?, parse("start-ticks")?))
}

fn validate_manager(value: &Datum) -> Result<()> {
    let Datum::Node { tag, .. } = value else {
        return Err(invalid("service manager correlation absent"));
    };
    if tag == &Symbol::qualified("local-check", "system-manager-correlation-v1") {
        let value = exact_node(value, "system-manager-correlation-v1", &["process"])?;
        let (pid, _) = process_identity(field(value, "process")?)?;
        if pid != 1 {
            return Err(invalid("system manager is not host PID 1"));
        }
    } else if tag == &Symbol::qualified("local-check", "user-manager-correlation-v1") {
        let value = exact_node(
            value,
            "user-manager-correlation-v1",
            &["unit", "invocation"],
        )?;
        let unit = nonempty_string(field(value, "unit")?, "user manager unit")?;
        let invocation = nonempty_string(field(value, "invocation")?, "user manager invocation")?;
        crate::service_custody::wire::unit_name(&unit)
            .map_err(|error| invalid(error.to_string()))?;
        crate::service_custody::wire::token(&invocation)
            .map_err(|error| invalid(error.to_string()))?;
    } else {
        return Err(invalid("unsupported service manager correlation"));
    }
    Ok(())
}

fn require_system_manager_distinct_from_main(
    manager: &Datum,
    main_pid: u64,
    main_start_ticks: u64,
) -> Result<()> {
    let Datum::Node { tag, .. } = manager else {
        return Err(invalid("service manager correlation absent"));
    };
    if tag != &Symbol::qualified("local-check", "system-manager-correlation-v1") {
        return Ok(());
    }
    let value = exact_node(manager, "system-manager-correlation-v1", &["process"])?;
    let (manager_pid, manager_ticks) = process_identity(field(value, "process")?)?;
    if main_pid == manager_pid {
        return Err(invalid("service main process is the system manager"));
    }
    // Host PID 1 cannot be created after a process it supervised. Equal
    // ticks stay legal because the clock tick can contain both creations.
    if manager_ticks > main_start_ticks {
        return Err(invalid(
            "system manager started after the service main process",
        ));
    }
    Ok(())
}

fn nonempty_string(value: &Datum, label: &str) -> Result<String> {
    let Datum::String(value) = value else {
        return Err(invalid(format!("{label} absent")));
    };
    if value.is_empty() || value.len() > 255 {
        return Err(invalid(format!("{label} differs")));
    }
    Ok(value.clone())
}

/// Exact terminal tuple emitted by the deployment service manager.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdministrativeTerminal {
    unit: String,
    invocation: String,
    result: String,
    code: String,
    status: String,
}

impl AdministrativeTerminal {
    /// Parses all five ordered, bounded terminal fields and joins unit and
    /// invocation to independently selected service-manager identity.
    ///
    /// # Errors
    /// Refuses malformed fields and any independently selected identity mismatch.
    pub fn parse_selected(line: &str, unit: &str, invocation: &str) -> Result<Self> {
        if unit.is_empty() || invocation.is_empty() || unit.len() > 255 || invocation.len() > 255 {
            return Err(invalid("selected administrative terminal identity differs"));
        }
        Self::parse_fields(line, unit, invocation)
    }

    /// Parses all five ordered, bounded terminal fields and joins unit and
    /// invocation to the typed service correlation.
    ///
    /// # Errors
    /// Refuses malformed fields and any service-correlation mismatch.
    pub fn parse(line: &str, service: &AdministrativeServiceCorrelation) -> Result<Self> {
        Self::parse_fields(line, &service.unit, &service.invocation)
    }

    fn parse_fields(line: &str, unit: &str, invocation: &str) -> Result<Self> {
        let parts = line.split_ascii_whitespace().collect::<Vec<_>>();
        if parts.len() != 6 || parts[0] != "SIM_COMPONENT_TERMINAL" {
            return Err(invalid("malformed administrative terminal"));
        }
        let names = ["unit", "invocation", "result", "code", "status"];
        let mut values = Vec::with_capacity(names.len());
        for (name, part) in names.iter().zip(&parts[1..]) {
            let (actual, value) = part
                .split_once('=')
                .ok_or_else(|| invalid("administrative terminal field absent"))?;
            if actual != *name || value.is_empty() || value.len() > 255 {
                return Err(invalid("administrative terminal field differs"));
            }
            values.push(value.to_owned());
        }
        if values[0] != unit || values[1] != invocation {
            return Err(invalid("terminal and service correlation differ"));
        }
        Ok(Self {
            unit: values.remove(0),
            invocation: values.remove(0),
            result: values.remove(0),
            code: values.remove(0),
            status: values.remove(0),
        })
    }

    /// Returns the service unit.
    #[must_use]
    pub fn unit(&self) -> &str {
        &self.unit
    }

    /// Returns the invocation identity.
    #[must_use]
    pub fn invocation(&self) -> &str {
        &self.invocation
    }

    /// Returns systemd's terminal result.
    #[must_use]
    pub fn result(&self) -> &str {
        &self.result
    }

    /// Returns systemd's exit-code class.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns systemd's exact status text.
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }
}
