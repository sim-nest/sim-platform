// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn validate_activation_observation(
    anchor: &Datum,
    observed: &Datum,
    plan: &Selection,
) -> Result<()> {
    let before = fields(anchor, "systemd-activation-anchor-v1", &ANCHOR_FIELDS)?;
    let after = fields(
        observed,
        "systemd-activation-observation-v1",
        &OBSERVATION_FIELDS,
    )?;
    // Every field the anchor binds is unchanged at the terminal observation.
    for name in ANCHOR_FIELDS {
        same(
            field(after, name)?,
            field(before, name)?,
            "activation anchor",
        )?;
    }
    expect_string(field(after, "boot")?, &plan.boot_id, "observed boot")?;
    expect_string(field(after, "unit")?, &plan.unit, "observed unit")?;
    // The readiness predicate requires a control group, and replay requires the
    // exact system-slice cgroup of the unit, never an absent or other value.
    expect_string(
        field(after, "control-group")?,
        &format!("/system.slice/{}", plan.unit),
        "observed control group",
    )?;
    expect_string(
        field(after, "service-type")?,
        "notify",
        "observed service type",
    )?;
    expect_string(
        field(after, "notify-access")?,
        "main",
        "observed notify access",
    )?;
    expect_string(field(after, "active")?, "active", "observed active state")?;
    expect_string(field(after, "sub")?, "running", "observed sub state")?;
    expect_string(
        field(after, "result")?,
        "success",
        "observed manager result",
    )?;
    if field(after, "remain-after-exit")? != &Datum::Bool(true) {
        return Err("service-start observed retention differs".into());
    }
    expect_string(
        field(after, "kill-mode")?,
        "control-group",
        "observed kill mode",
    )?;
    positive_decimal(field(after, "main-pid")?, "observed main pid")?;
    expect_string(field(after, "main-code")?, "0", "observed main code")?;
    expect_string(field(after, "main-status")?, "0", "observed main status")?;
    if field(after, "needs-daemon-reload")? != &Datum::Bool(false)
        || !matches!(field(after, "invocation")?, Datum::String(value) if !value.is_empty())
    {
        return Err("service-start readiness observation differs".into());
    }
    Ok(())
}

fn validate_manager_receipt(value: &Datum, unit: &str) -> Result<()> {
    let receipt = fields(
        value,
        "systemd-start-performer-response-v1",
        &["unit", "attempt", "postflight"],
    )?;
    expect_string(field(receipt, "unit")?, unit, "manager receipt unit")?;
    let attempt = validate_manager_attempt(field(receipt, "attempt")?)?;
    let ManagerAttempt::Completed { fields: attempt } = attempt else {
        return Err("manager process did not complete".into());
    };
    let provider = field(attempt, "provider")?;
    if !matches!(provider, Datum::String(value) if !value.is_empty()) {
        return Err("manager process provider is absent".into());
    }
    positive_decimal_or_zero(
        field(attempt, "elapsed-monotonic-nanoseconds")?,
        "manager elapsed time",
    )?;
    let result = qualified_fields(
        field(attempt, "result")?,
        "exec",
        "process-result-v1",
        &["stdout", "stderr", "exit", "truncated"],
    )?;
    expect_string(field(result, "exit")?, "0", "manager exit")?;
    if field(result, "truncated")? != &Datum::Bool(false) {
        return Err("manager result was truncated".into());
    }
    if validate_manager_postflight(field(receipt, "postflight")?)? != ManagerPostflight::Current {
        return Err("manager postflight authority is not current".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ManagerAttempt<'a> {
    Completed { fields: &'a [(Symbol, Datum)] },
    NotDispatched,
    Stopped,
    UnknownAfterDispatch,
}

fn validate_manager_attempt(value: &Datum) -> Result<ManagerAttempt<'_>> {
    let Datum::Node { tag, .. } = value else {
        return Err("manager process attempt node absent".into());
    };
    if tag == &Symbol::qualified("platform", "systemd-start-not-dispatched-v1") {
        let values = fields(
            value,
            "systemd-start-not-dispatched-v1",
            &["stage", "detail"],
        )?;
        nonempty_string(field(values, "stage")?, "manager refusal stage")?;
        nonempty_string(field(values, "detail")?, "manager refusal detail")?;
        return Ok(ManagerAttempt::NotDispatched);
    }
    if tag == &Symbol::qualified("exec", "process-attempt-not-dispatched-v1") {
        let values = qualified_fields(
            value,
            "exec",
            "process-attempt-not-dispatched-v1",
            &["kind", "detail"],
        )?;
        match field(values, "kind")? {
            Datum::Symbol(kind)
                if ["invalid", "refused", "spawn-failed"]
                    .iter()
                    .any(|name| kind == &Symbol::qualified("process-refusal", *name)) => {}
            _ => return Err("manager process refusal kind differs".into()),
        }
        nonempty_string(field(values, "detail")?, "manager process refusal detail")?;
        return Ok(ManagerAttempt::NotDispatched);
    }
    if tag == &Symbol::qualified("exec", "process-attempt-unknown-after-dispatch-v1") {
        let values = qualified_fields(
            value,
            "exec",
            "process-attempt-unknown-after-dispatch-v1",
            &["provider", "stage", "detail"],
        )?;
        for (name, role) in [
            ("provider", "manager process provider"),
            ("stage", "manager process ambiguity stage"),
            ("detail", "manager process ambiguity detail"),
        ] {
            nonempty_string(field(values, name)?, role)?;
        }
        return Ok(ManagerAttempt::UnknownAfterDispatch);
    }
    if tag == &Symbol::qualified("exec", "process-attempt-stopped-v1") {
        let values = qualified_fields(
            value,
            "exec",
            "process-attempt-stopped-v1",
            &[
                "cause",
                "provider",
                "elapsed-monotonic-nanoseconds",
                "cleanup",
            ],
        )?;
        match field(values, "cause")? {
            Datum::Symbol(cause)
                if ["timeout", "cancellation"]
                    .iter()
                    .any(|name| cause == &Symbol::qualified("process-stop", *name)) => {}
            _ => return Err("manager process stop cause differs".into()),
        }
        nonempty_string(field(values, "provider")?, "manager process provider")?;
        positive_decimal_or_zero(
            field(values, "elapsed-monotonic-nanoseconds")?,
            "manager elapsed time",
        )?;
        nonempty_string(field(values, "cleanup")?, "manager process cleanup")?;
        return Ok(ManagerAttempt::Stopped);
    }
    let values = qualified_fields(
        value,
        "exec",
        "process-attempt-completed-v1",
        &["provider", "elapsed-monotonic-nanoseconds", "result"],
    )?;
    nonempty_string(field(values, "provider")?, "manager process provider")?;
    positive_decimal_or_zero(
        field(values, "elapsed-monotonic-nanoseconds")?,
        "manager elapsed time",
    )?;
    let result = qualified_fields(
        field(values, "result")?,
        "exec",
        "process-result-v1",
        &["stdout", "stderr", "exit", "truncated"],
    )?;
    string(field(result, "stdout")?, "manager stdout")?;
    string(field(result, "stderr")?, "manager stderr")?;
    signed_decimal(field(result, "exit")?, "manager exit")?;
    if !matches!(field(result, "truncated")?, Datum::Bool(_)) {
        return Err("manager result truncation marker differs".into());
    }
    Ok(ManagerAttempt::Completed { fields: values })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ManagerPostflight {
    Current,
    NotEntered,
    Unavailable,
}

fn validate_manager_postflight(value: &Datum) -> Result<ManagerPostflight> {
    let Datum::Node { fields: values, .. } = value else {
        return Err("manager postflight node absent".into());
    };
    let status = field(values, "status")?;
    let current = Datum::Symbol(Symbol::qualified("platform", "current"));
    let not_entered = Datum::Symbol(Symbol::qualified("platform", "not-entered"));
    let unavailable = Datum::Symbol(Symbol::qualified("platform", "unavailable"));
    if status == &current {
        fields(value, "systemd-start-postflight-v1", &["status"])?;
        return Ok(ManagerPostflight::Current);
    }
    if status == &not_entered {
        fields(value, "systemd-start-postflight-v1", &["status"])?;
        return Ok(ManagerPostflight::NotEntered);
    }
    if status == &unavailable {
        let values = fields(
            value,
            "systemd-start-postflight-v1",
            &["status", "stage", "detail"],
        )?;
        nonempty_string(field(values, "stage")?, "manager postflight stage")?;
        nonempty_string(field(values, "detail")?, "manager postflight detail")?;
        return Ok(ManagerPostflight::Unavailable);
    }
    Err("manager postflight status differs".into())
}

fn fields<'a>(value: &'a Datum, tag: &str, names: &[&str]) -> Result<&'a [(Symbol, Datum)]> {
    qualified_fields(value, "platform", tag, names)
}

fn qualified_fields<'a>(
    value: &'a Datum,
    namespace: &str,
    tag: &str,
    names: &[&str],
) -> Result<&'a [(Symbol, Datum)]> {
    let Datum::Node {
        tag: actual,
        fields,
    } = value
    else {
        return Err(format!("{tag} node absent").into());
    };
    if actual != &Symbol::qualified(namespace, tag) || fields.len() != names.len() {
        return Err(format!("{tag} schema differs").into());
    }
    for name in names {
        field(fields, name)?;
    }
    value.content_id()?;
    Ok(fields)
}

fn field<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> Result<&'a Datum> {
    let mut matches = fields.iter().filter(|(key, _)| key == &Symbol::new(name));
    let value = &matches
        .next()
        .ok_or_else(|| format!("{name} field absent"))?
        .1;
    if matches.next().is_some() {
        return Err(format!("{name} field duplicated").into());
    }
    Ok(value)
}

fn same(actual: &Datum, expected: &Datum, role: &str) -> Result<()> {
    if actual.canonical_bytes()? != expected.canonical_bytes()? {
        return Err(format!("service-start {role} differs").into());
    }
    Ok(())
}

fn expect_string(value: &Datum, expected: &str, role: &str) -> Result<()> {
    if value != &Datum::String(expected.into()) {
        return Err(format!("service-start {role} differs").into());
    }
    Ok(())
}

fn string<'a>(value: &'a Datum, role: &str) -> Result<&'a str> {
    let Datum::String(text) = value else {
        return Err(format!("service-start {role} is not text").into());
    };
    Ok(text)
}

fn nonempty_string<'a>(value: &'a Datum, role: &str) -> Result<&'a str> {
    let text = string(value, role)?;
    if text.is_empty() {
        return Err(format!("service-start {role} is empty").into());
    }
    Ok(text)
}

fn signed_decimal(value: &Datum, role: &str) -> Result<i32> {
    let text = string(value, role)?;
    let number = text
        .parse::<i32>()
        .map_err(|_| format!("service-start {role} is not signed decimal text"))?;
    if number.to_string() != text {
        return Err(format!("service-start {role} is noncanonical").into());
    }
    Ok(number)
}

fn positive_decimal(value: &Datum, role: &str) -> Result<u64> {
    let number = positive_decimal_or_zero(value, role)?;
    if number == 0 {
        return Err(format!("service-start {role} is zero").into());
    }
    Ok(number)
}

fn positive_decimal_or_zero(value: &Datum, role: &str) -> Result<u64> {
    let Datum::String(text) = value else {
        return Err(format!("service-start {role} is not decimal text").into());
    };
    let number = text
        .parse::<u64>()
        .map_err(|_| format!("service-start {role} is not decimal text"))?;
    if number.to_string() != *text {
        return Err(format!("service-start {role} is noncanonical").into());
    }
    Ok(number)
}

fn node(tag: &str, fields: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("platform", tag),
        fields: fields
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

fn id_datum(id: &ContentId) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("platform", "content-id-v1"),
        fields: vec![
            (
                Symbol::new("algorithm"),
                Datum::Symbol(id.algorithm.clone()),
            ),
            (Symbol::new("digest"), Datum::Bytes(id.bytes.to_vec())),
        ],
    }
}

fn content_text(id: &ContentId) -> String {
    format!(
        "{}:{}",
        id.algorithm,
        id.bytes.map(|byte| format!("{byte:02x}")).concat()
    )
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
