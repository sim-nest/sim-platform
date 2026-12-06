// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exact protected startup data; decoding grants no native authority.

use super::super::data_error;
use super::{CONFIG_BYTES, CgroupV2Limits, invalid, io};
use crate::boot_data;
use sim_codec_binary::{DecodeLimits, decode_located_tree_frame_with_limits};
use sim_kernel::{CodecId, Datum};
use std::path::PathBuf;

pub(super) struct StartupSelection {
    pub installation: PathBuf,
    pub journal: PathBuf,
    #[cfg(any(test, feature = "test-support"))]
    pub parent: String,
    #[cfg(any(test, feature = "test-support"))]
    pub supervisor: String,
    pub query_name: String,
    pub parent_limits: CgroupV2Limits,
    pub query_limits: CgroupV2Limits,
    #[cfg(any(test, feature = "test-support"))]
    pub timeout_ms: u64,
    pub volume: Option<super::volume::VolumeSelection>,
    pub job: Option<PathBuf>,
    pub projection_job: Option<PathBuf>,
    pub projection_boundary: Option<PathBuf>,
    pub projection_controller: Option<PathBuf>,
    pub controller: Option<PathBuf>,
    #[cfg(any(test, feature = "test-support"))]
    pub service_start: Option<PathBuf>,
    pub historical: Option<super::historical::HistoricalSelection>,
    pub acceptance: Option<super::acceptance::Selection>,
}

impl StartupSelection {
    pub(super) fn decode(bytes: &[u8]) -> io::Result<Self> {
        let (_, located) = decode_located_tree_frame_with_limits(
            CodecId(0),
            bytes,
            DecodeLimits {
                max_frame_bytes: CONFIG_BYTES,
                max_string_bytes: 4096,
                max_blob_bytes: 0,
                max_table_entries: 64,
                max_expr_nodes: 128,
                max_depth: 7,
                max_trivia_items: 0,
            },
        )
        .map_err(data_error)?;
        Self::value(&Datum::try_from(located.expr).map_err(data_error)?)
    }

    fn selected_acceptance(value: &Datum) -> io::Result<Self> {
        let (acceptance, startup) = super::acceptance::Selection::decode(value)?;
        // An installed build controller (startup-v4) is admitted only for the
        // one acceptance it can witness: the lifecycle owner's observed
        // operation, cancelled by that controller after release (G2).
        let controlled = acceptance.owner == super::acceptance::Owner::OperationLifecycle
            && acceptance.mode == super::acceptance::Mode::Observe;
        let admitted = |version: &str| {
            matches!(startup, Datum::Node { tag, .. }
                if tag == &sim_kernel::Symbol::qualified("local-check", version))
        };
        if !(admitted("native-administrative-startup-v3")
            || (controlled && admitted("native-administrative-startup-v4")))
        {
            return Err(invalid(
                "native acknowledgement specimen requires exact startup-v3, or startup-v4 for a controlled lifecycle observation",
            ));
        }
        let mut selection = Self::value(startup)?;
        selection.acceptance = Some(acceptance);
        Ok(selection)
    }

    fn value(value: &Datum) -> io::Result<Self> {
        if matches!(value, Datum::Node { tag, .. }
            if tag == &sim_kernel::Symbol::qualified("local-check", "native-administrative-acceptance-v1")
                || tag == &sim_kernel::Symbol::qualified("local-check", "native-administrative-acceptance-v2"))
        {
            return Self::selected_acceptance(value);
        }
        let (schema, count, version) = match value {
            Datum::Node { tag, .. } => match tag.as_qualified_str().as_str() {
                "local-check/native-administrative-startup-v2" => {
                    ("native-administrative-startup-v2", 9, 2)
                }
                "local-check/native-administrative-startup-v3" => {
                    ("native-administrative-startup-v3", 10, 3)
                }
                "local-check/native-administrative-startup-v4" => {
                    ("native-administrative-startup-v4", 11, 4)
                }
                "local-check/native-administrative-startup-v5" => {
                    ("native-administrative-startup-v5", 10, 5)
                }
                "local-check/native-administrative-startup-v6" => {
                    ("native-administrative-startup-v6", 9, 6)
                }
                "local-check/native-administrative-startup-v7" => {
                    ("native-administrative-startup-v7", 11, 7)
                }
                "local-check/native-administrative-startup-v8" => {
                    ("native-administrative-startup-v8", 12, 8)
                }
                "local-check/native-administrative-startup-v9" => {
                    ("native-administrative-startup-v9", 13, 9)
                }
                _ => ("native-administrative-startup-v1", 8, 1),
            },
            _ => ("native-administrative-startup-v1", 8, 1),
        };
        let fields = boot_data::fields(value, schema, count).map_err(data_error)?;
        let volume = matches!(version, 2..=5 | 7..=9)
            .then(|| {
                super::volume::VolumeSelection::decode(
                    boot_data::field(fields, "volume").map_err(data_error)?,
                )
            })
            .transpose()?;
        let path = |present: bool, name| present.then(|| selected_path(fields, name)).transpose();
        let job = path(matches!(version, 3 | 4 | 7..=9), "job")?;
        let projection_job = path(version >= 7, "projection-job")?;
        let projection_boundary = path(version >= 8, "projection-boundary")?;
        let projection_controller = path(version == 9, "projection-controller")?;
        let controller = path(version == 4, "controller")?;
        let service_start = path(version == 6, "service-start")?;
        let historical = (version == 5)
            .then(|| {
                super::historical::HistoricalSelection::decode(
                    boot_data::field(fields, "historical").map_err(data_error)?,
                )
            })
            .transpose()?;
        let text = |name| -> io::Result<String> {
            Ok(
                boot_data::string(boot_data::field(fields, name).map_err(data_error)?)
                    .map_err(data_error)?
                    .into(),
            )
        };
        let parent = text("parent")?;
        let supervisor = text("supervisor")?;
        let timeout_ms = timeout(fields)?;
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = (parent, supervisor, timeout_ms, service_start);
        Self {
            acceptance: None,
            volume,
            job,
            projection_job,
            projection_boundary,
            projection_controller,
            controller,
            #[cfg(any(test, feature = "test-support"))]
            service_start,
            historical,
            installation: selected_path(fields, "installation")?,
            journal: selected_path(fields, "journal")?,
            #[cfg(any(test, feature = "test-support"))]
            parent,
            #[cfg(any(test, feature = "test-support"))]
            supervisor,
            query_name: text("query-name")?,
            #[cfg(any(test, feature = "test-support"))]
            timeout_ms,
            parent_limits: limits(boot_data::field(fields, "parent-limits").map_err(data_error)?)?,
            query_limits: limits(boot_data::field(fields, "query-limits").map_err(data_error)?)?,
        }
        .validated()
    }

    fn validated(self) -> io::Result<Self> {
        if self
            .job
            .as_ref()
            .zip(self.projection_job.as_ref())
            .is_some_and(|(job, projection)| job == projection)
        {
            return Err(invalid(
                "projection continuation must select a distinct protected job",
            ));
        }
        if self.projection_boundary.is_some() && self.projection_job.is_none() {
            return Err(invalid(
                "projection boundary corpus requires a projection continuation job",
            ));
        }
        if self.projection_controller.is_some()
            && (self.projection_job.is_none() || self.projection_boundary.is_none())
        {
            return Err(invalid(
                "projection controller requires the protected continuation job and boundary corpus",
            ));
        }
        if let Some(boundary) = &self.projection_boundary
            && (boundary == &self.installation
                || boundary == &self.journal
                || self.job.as_ref() == Some(boundary)
                || self.projection_job.as_ref() == Some(boundary)
                || boundary.starts_with(&self.journal))
        {
            return Err(invalid(
                "projection boundary corpus must be a distinct protected input outside the journal",
            ));
        }
        if let Some(projection_controller) = &self.projection_controller
            && (projection_controller == &self.installation
                || projection_controller == &self.journal
                || self.job.as_ref() == Some(projection_controller)
                || self.projection_job.as_ref() == Some(projection_controller)
                || self.projection_boundary.as_ref() == Some(projection_controller)
                || self.controller.as_ref() == Some(projection_controller)
                || projection_controller.starts_with(&self.journal))
        {
            return Err(invalid(
                "projection controller must be a distinct protected input outside the journal",
            ));
        }
        CgroupV2Limits::admit_child(&self.query_name, self.query_limits, self.parent_limits)?;
        if let Some(historical) = &self.historical {
            historical.validate_selection(&self)?;
        }
        Ok(self)
    }
}

fn timeout(fields: &[(sim_kernel::Symbol, Datum)]) -> io::Result<u64> {
    let timeout_ms = boot_data::number(boot_data::field(fields, "timeout-ms").map_err(data_error)?)
        .map_err(data_error)?;
    if !(1..=120_000).contains(&timeout_ms) {
        return Err(invalid(
            "startup deadline must be finite and at most two minutes",
        ));
    }
    Ok(timeout_ms)
}

fn selected_path(fields: &[(sim_kernel::Symbol, Datum)], name: &str) -> io::Result<PathBuf> {
    let path = PathBuf::from(
        boot_data::string(boot_data::field(fields, name).map_err(data_error)?)
            .map_err(data_error)?,
    );
    crate::administrative_installation::controller_selected_path(&path)?;
    Ok(path)
}

fn limits(value: &Datum) -> io::Result<CgroupV2Limits> {
    let fields =
        boot_data::fields(value, "native-administrative-limits-v1", 8).map_err(data_error)?;
    let number = |name| -> io::Result<u64> {
        boot_data::number(boot_data::field(fields, name).map_err(data_error)?).map_err(data_error)
    };
    let limits = CgroupV2Limits {
        cpu_quota_us: number("cpu-quota-us")?,
        cpu_period_us: number("cpu-period-us")?,
        cpu_burst_us: number("cpu-burst-us")?,
        memory_bytes: number("memory-bytes")?,
        swap_bytes: number("swap-bytes")?,
        tasks: number("tasks")?,
        group_oom_kill: match number("group-oom-kill")? {
            1 => true,
            _ => {
                return Err(invalid(
                    "administrative owner requires whole-group OOM handling",
                ));
            }
        },
    };
    // The eighth field binds the semantics and rejects a silent future unit change.
    if boot_data::string(boot_data::field(fields, "units").map_err(data_error)?)
        .map_err(data_error)?
        != "linux-cgroup-v2"
    {
        return Err(invalid("administrative resource units differ"));
    }
    if limits.memory_bytes == 0
        || limits.tasks == 0
        || limits.cpu_quota_us == 0
        || !(1_000..=1_000_000).contains(&limits.cpu_period_us)
        || limits.cpu_burst_us != 0
    {
        return Err(invalid(
            "administrative resource limits are not finite and strict",
        ));
    }
    Ok(limits)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod tests {
    use super::*;
    mod acceptance;
    mod version_eight;
    pub(crate) mod version_five;
    pub(crate) mod version_four;
    mod version_nine;
    mod version_seven;
    mod version_six;
    pub(crate) mod version_three;
    use sim_codec_binary::encode_frame;
    use sim_kernel::{Expr, Symbol};
    use std::path::Path;

    fn finite() -> Datum {
        boot_data::node(
            "native-administrative-limits-v1",
            vec![
                ("cpu-quota-us", Datum::String("100000".into())),
                ("cpu-period-us", Datum::String("100000".into())),
                ("cpu-burst-us", Datum::String("0".into())),
                ("memory-bytes", Datum::String("536870912".into())),
                ("swap-bytes", Datum::String("0".into())),
                ("tasks", Datum::String("64".into())),
                ("group-oom-kill", Datum::String("1".into())),
                ("units", Datum::String("linux-cgroup-v2".into())),
            ],
        )
    }

    fn plan() -> Datum {
        boot_data::node(
            "native-administrative-startup-v1",
            vec![
                ("installation", Datum::String("/etc/sim/native.sxb".into())),
                (
                    "journal",
                    Datum::String("/var/lib/sim/native/journal".into()),
                ),
                (
                    "parent",
                    Datum::String("/system.slice/native.service".into()),
                ),
                (
                    "supervisor",
                    Datum::String("/system.slice/native.service/supervisor".into()),
                ),
                ("query-name", Datum::String("query".into())),
                ("parent-limits", finite()),
                ("query-limits", finite()),
                ("timeout-ms", Datum::String("120000".into())),
            ],
        )
    }

    #[test]
    fn exact_startup_plan_decodes_without_opening_resources() {
        let bytes = encode_frame(&Expr::from(plan())).unwrap().0;
        let selection = StartupSelection::decode(&bytes).unwrap();
        assert!(selection.controller.is_none());
        assert_eq!(selection.parent_limits.memory_bytes, 536_870_912);
        assert_eq!(selection.query_limits.swap_bytes, 0);
        assert_eq!(selection.timeout_ms, 120_000);
        assert_eq!(selection.installation, Path::new("/etc/sim/native.sxb"));
        assert!(StartupSelection::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn startup_fields_cannot_add_grants_or_replace_exact_resource_units() {
        for defect in [
            "extra",
            "duplicate",
            "relative",
            "traversal",
            "journal-relative",
            "journal-traversal",
            "zero-time",
            "long-time",
            "unbounded",
            "oom",
            "units",
        ] {
            let mut value = plan();
            let Datum::Node { fields, .. } = &mut value else {
                unreachable!()
            };
            match defect {
                "extra" => fields.push((Symbol::new("grant"), Datum::String("root".into()))),
                "duplicate" => fields[1] = fields[0].clone(),
                "relative" => {
                    *field_mut(fields, "installation") = Datum::String("relative.sxb".into());
                }
                "traversal" => {
                    *field_mut(fields, "installation") = Datum::String("/etc/../native.sxb".into());
                }
                "journal-relative" => {
                    *field_mut(fields, "journal") = Datum::String("relative".into());
                }
                "journal-traversal" => {
                    *field_mut(fields, "journal") = Datum::String("/var/../journal".into());
                }
                "zero-time" => *field_mut(fields, "timeout-ms") = Datum::String("0".into()),
                "long-time" => *field_mut(fields, "timeout-ms") = Datum::String("120001".into()),
                _ => {
                    let Datum::Node { fields, .. } = field_mut(fields, "parent-limits") else {
                        unreachable!()
                    };
                    let (field, text) = match defect {
                        "unbounded" => ("memory-bytes", "max"),
                        "oom" => ("group-oom-kill", "0"),
                        _ => ("units", "kilobytes"),
                    };
                    *field_mut(fields, field) = Datum::String(text.into());
                }
            }
            assert!(StartupSelection::value(&value).is_err(), "{defect}");
        }
    }

    #[test]
    fn volume_startup_schema_is_explicit_and_cannot_discard_selected_custody() {
        let mut value = plan();
        let Datum::Node { tag, .. } = &mut value else {
            panic!("node")
        };
        *tag = Symbol::qualified("local-check", "native-administrative-startup-v2");
        assert!(StartupSelection::value(&value).is_err());
        let Datum::Node { fields, .. } = &mut value else {
            panic!("node")
        };
        fields.push((
            Symbol::new("volume"),
            super::super::volume::volume_selection(),
        ));
        let frame = encode_frame(&Expr::from(value.clone())).unwrap().0;
        let accepted = StartupSelection::decode(&frame).unwrap();
        assert!(accepted.controller.is_none());
        assert_eq!(accepted.volume.unwrap().reserved_bytes, 2_147_483_648);
        let Datum::Node { tag, .. } = &mut value else {
            panic!("node")
        };
        *tag = Symbol::qualified("local-check", "native-administrative-startup-v1");
        assert!(StartupSelection::value(&value).is_err());
    }

    #[test]
    fn complete_query_selection_refuses_before_any_native_construction() {
        for name in ["../foreign", "/absolute", "cpu.max", "", "UPPER"] {
            let mut value = plan();
            let Datum::Node { fields, .. } = &mut value else {
                unreachable!()
            };
            *field_mut(fields, "query-name") = Datum::String(name.into());
            assert!(StartupSelection::value(&value).is_err(), "{name:?}");
        }
        for field in ["cpu-quota-us", "memory-bytes", "tasks"] {
            let mut value = plan();
            let Datum::Node { fields, .. } = &mut value else {
                unreachable!()
            };
            let Datum::Node { fields, .. } = field_mut(fields, "query-limits") else {
                unreachable!()
            };
            fields
                .iter_mut()
                .find(|(key, _)| key == &Symbol::new(field))
                .unwrap()
                .1 = Datum::String(u64::MAX.to_string());
            assert!(StartupSelection::value(&value).is_err(), "{field}");
        }
    }

    fn field_mut<'a>(fields: &'a mut [(Symbol, Datum)], name: &str) -> &'a mut Datum {
        &mut fields
            .iter_mut()
            .find(|(key, _)| key == &Symbol::new(name))
            .unwrap()
            .1
    }
}
