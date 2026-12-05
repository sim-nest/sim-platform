// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

fn require_selected_query_limits(query: &Datum, inputs: &Datum) -> Result<()> {
    let consumed = exact_node(
        inputs,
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
    let Datum::Bytes(configuration) = field(consumed, "configuration")? else {
        return Err(super::invalid("observer configuration bytes absent"));
    };
    let limits = crate::administrative_installation::startup::selected_query_limits(configuration)
        .map_err(|error| super::invalid(error.to_string()))?;
    let number = |name: &str, expected: u64| -> Result<()> {
        if canonical_u64(field(query, name)?, name)? != expected {
            return Err(super::invalid(
                "observer query quota differs from the selected limits",
            ));
        }
        Ok(())
    };
    number("cpu-quota-us", limits.cpu_quota_us)?;
    number("cpu-period-us", limits.cpu_period_us)?;
    number("cpu-burst-us", limits.cpu_burst_us)?;
    number("memory-limit", limits.memory_bytes)?;
    number("swap-limit", limits.swap_bytes)?;
    number("task-limit", limits.tasks)?;
    let Datum::Bool(group_oom_kill) = field(query, "group-oom-kill")? else {
        return Err(super::invalid("group-oom-kill is not boolean"));
    };
    if *group_oom_kill != limits.group_oom_kill {
        return Err(super::invalid(
            "observer query quota differs from the selected limits",
        ));
    }
    Ok(())
}

fn require_consumed_main_process(service: &Datum, inputs: &Datum) -> Result<()> {
    let correlated = AdministrativeServiceCorrelation::try_from_datum(service.clone())?;
    let consumed = exact_node(
        inputs,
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
    let pid = canonical_u64(field(consumed, "pid")?, "startup process pid")?;
    let start_ticks = canonical_u64(field(consumed, "start-ticks")?, "startup process start ticks")?;
    if pid == 0 || pid > u64::from(u32::MAX) || start_ticks == 0 {
        return Err(super::invalid("startup process identity differs"));
    }
    if correlated.main_process() != (pid, start_ticks) {
        return Err(super::invalid(
            "consumed startup and service main process differ",
        ));
    }
    Ok(())
}

fn require_observer_service_boot(query: &Datum, service: &Datum) -> Result<()> {
    let correlated = AdministrativeServiceCorrelation::try_from_datum(service.clone())?;
    let query_boot = nonempty_string(field(field(query, "clock")?, "boot")?, "boot identity")?;
    let service_boot = nonempty_string(field(correlated.canonical_datum(), "boot")?, "service boot")?;
    if service_boot.replace('-', "") != query_boot {
        return Err(super::invalid(
            "observer query boot differs from the service boot",
        ));
    }
    Ok(())
}

fn require_main_process_query_member(query: &Datum, service: &Datum) -> Result<()> {
    let correlated = AdministrativeServiceCorrelation::try_from_datum(service.clone())?;
    let (pid, _) = correlated.main_process();
    let Datum::List(members) = field(query, "members")? else {
        return Err(super::invalid("startup domain member list absent"));
    };
    for member in members {
        if canonical_u64(member, "startup domain member")? == pid {
            return Ok(());
        }
    }
    Err(super::invalid(
        "service main process is not an observer query member",
    ))
}

fn require_query_member_count(query: &Datum) -> Result<()> {
    let Datum::List(members) = field(query, "members")? else {
        return Err(super::invalid("startup domain member list absent"));
    };
    let tasks = canonical_u64(field(query, "current-tasks")?, "current tasks")?;
    if usize::try_from(tasks).ok() != Some(members.len()) {
        return Err(super::invalid(
            "observer query task count differs from its members",
        ));
    }
    Ok(())
}

fn require_query_populated(query: &Datum) -> Result<()> {
    let Datum::Bool(populated) = field(query, "populated")? else {
        return Err(super::invalid("populated is not boolean"));
    };
    let tasks = canonical_u64(field(query, "current-tasks")?, "current tasks")?;
    if *populated != (tasks != 0) {
        return Err(super::invalid(
            "observer query populated flag differs from its task count",
        ));
    }
    Ok(())
}

pub(crate) fn validate_post_terminal_observer_startup(
    value: &Datum,
    selection: &Datum,
) -> Result<()> {
    let startup = exact_node(
        value,
        "administrative-startup-observation-v1",
        &["inputs", "query", "service", "m5-qualified", "volume"],
    )?;
    let inputs = field(startup, "inputs")?;
    domain(
        field(startup, "query")?,
        "administrative-query-observed-v1",
        inputs,
    )?;
    require_selected_query_limits(field(startup, "query")?, inputs)?;
    require_consumed_main_process(field(startup, "service")?, inputs)?;
    require_observer_service_boot(field(startup, "query")?, field(startup, "service")?)?;
    require_main_process_query_member(field(startup, "query")?, field(startup, "service")?)?;
    require_query_member_count(field(startup, "query")?)?;
    require_query_populated(field(startup, "query")?)?;
    volume_observation(field(startup, "volume")?, selection)?;
    if field(startup, "m5-qualified")? != &Datum::Bool(false) {
        return Err(super::invalid("observer startup claims qualification"));
    }
    Ok(())
}

fn distinct_volume_objects(value: &Datum) -> Result<()> {
    let configuration = object_identity(field(value, "configuration")?)?;
    let image = object_identity(field(value, "image")?)?;
    let workspace = object_identity(field(value, "workspace")?)?;
    let mount_namespace = object_identity(field(value, "mount-namespace")?)?;
    // Configuration and workspace are directories and may share one inode
    // through a bind mount. The image is a file under the configuration
    // root, and the mount namespace is a different kernel object.
    if image == configuration
        || image == workspace
        || image == mount_namespace
        || mount_namespace == configuration
        || mount_namespace == workspace
    {
        return Err(super::invalid(
            "startup volume kernel objects are not distinct",
        ));
    }
    Ok(())
}

fn volume_observation(value: &Datum, selection: &Datum) -> Result<()> {
    let selected = lifecycle::volume_selection(selection)
        .map_err(|error| super::invalid(error.to_string()))?;
    let value = exact_node(
        value,
        "administrative-volume-observed-v1",
        &[
            "selection",
            "configuration",
            "image",
            "workspace",
            "mount-namespace",
            "allocated-bytes",
            "allocated-inodes",
            "m5-qualified",
        ],
    )?;
    if !same(field(value, "selection")?, selection)?
        || field(value, "m5-qualified")? != &Datum::Bool(false)
    {
        return Err(super::invalid("startup volume selection differs"));
    }
    for name in ["configuration", "image", "workspace", "mount-namespace"] {
        object(field(value, name)?)?;
    }
    distinct_volume_objects(value)?;
    if object_identity(field(value, "workspace")?)?
        != (selected.workspace_device, selected.workspace_inode)
    {
        return Err(super::invalid(
            "startup volume workspace identity differs from selection",
        ));
    }
    crate::native_volume_contract::validate_usage(
        selected.hard_bytes,
        selected.hard_inodes,
        canonical_u64(field(value, "allocated-bytes")?, "allocated bytes")?,
        canonical_u64(field(value, "allocated-inodes")?, "allocated inodes")?,
    )
    .map_err(super::invalid)
}

pub(crate) fn validate_post_terminal_volume(value: &Datum, selection: &Datum) -> Result<()> {
    volume_observation(value, selection)
}

pub(crate) fn complete_installed_job_claim(
    snapshot: &VerifiedSnapshot,
) -> Result<(sim_kernel::ContentId, evidence_exec::CommandId, u32)> {
    installed_job_claim(snapshot, COMPLETE_SUFFIX)
}

pub(crate) fn incomplete_installed_job_claim(
    snapshot: &VerifiedSnapshot,
) -> Result<(sim_kernel::ContentId, evidence_exec::CommandId, u32)> {
    installed_job_claim(snapshot, INCOMPLETE_SUFFIX)
}

pub(crate) fn terminalized_incomplete_installed_job_claim(
    snapshot: &VerifiedSnapshot,
) -> Result<(sim_kernel::ContentId, evidence_exec::CommandId, u32)> {
    installed_job_claim(snapshot, TERMINALIZED_INCOMPLETE_SUFFIX)
}
