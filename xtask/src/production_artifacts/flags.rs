// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{
    BuildInputs, ContinuationInputs, Inputs, KNOWN_FLAGS, OwnerFile, StartupInputs,
    canonical_number, parse_digest,
};
use sim_platform_linux::CgroupV2Limits;
use sim_platform_ubuntu_pc::ReadOnlyTreeLimits;
use std::{collections::BTreeMap, path::PathBuf};

impl Inputs {
    pub(super) fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut flags = Flags::parse(args)?;
        let output_directory = flags.absolute_path("--output-dir")?;
        let materialization = flags.owner_file("--materialization")?;
        let build_command = flags.owner_file("--build-command")?;
        let build_request = flags.owner_file("--build-request")?;
        let continuation_command = flags.owner_file("--continuation-command")?;
        let continuation_request = flags.owner_file("--continuation-request")?;
        let installation = flags.owner_file("--installation")?;
        let volume = flags.owner_file("--volume")?;
        let boundary = flags.owner_file("--boundary")?;
        let controller = flags.owner_file("--controller")?;
        let unit_graph = flags.owner_file("--unit-graph")?;
        let analyzer = flags.owner_file("--analyzer")?;

        let build = BuildInputs {
            bwrap: flags.absolute_path("--build-bwrap")?,
            prlimit: flags.absolute_path("--build-prlimit")?,
            cargo: flags.absolute_path("--build-cargo")?,
            source_root: flags.absolute_path("--source-root")?,
            vendor_root: flags.absolute_path("--vendor-root")?,
            sources: flags.path_map("--build-source", 14)?,
            source_limits: flags.limit_map("--build-limit", 14)?,
            operation_journal: flags.absolute_path("--build-operation-journal")?,
            roadmap_journal: flags.absolute_path("--build-roadmap-journal")?,
            uid: flags.number("--build-uid")?,
            lease_ms: flags.number("--build-lease-ms")?,
        };
        let continuation = ContinuationInputs {
            bwrap: flags.absolute_path("--continuation-bwrap")?,
            prlimit: flags.absolute_path("--continuation-prlimit")?,
            retained_artifact: flags.absolute_path("--retained-artifact")?,
            sources: flags.path_map("--continuation-source", 16)?,
            operation_journal: flags.absolute_path("--continuation-operation-journal")?,
            uid: flags.number("--continuation-uid")?,
            lease_ms: flags.number("--continuation-lease-ms")?,
        };
        let startup = StartupInputs {
            journal: flags.absolute_path("--startup-journal")?,
            parent: flags.one("--startup-parent")?,
            supervisor: flags.one("--startup-supervisor")?,
            query_name: flags.one("--startup-query-name")?,
            parent_limits: flags.cgroup_limits("parent")?,
            query_limits: flags.cgroup_limits("query")?,
            timeout_ms: flags.number("--startup-timeout-ms")?,
        };
        let roadmap = flags.one("--roadmap")?;
        let phase = flags.one("--phase")?;
        let target_triple = flags.one("--target-triple")?;
        let source_path_mappings = flags.string_map("--source-map", 256)?;
        flags.finish()?;

        Ok(Self {
            materialization,
            build_command,
            build_request,
            continuation_command,
            continuation_request,
            installation,
            volume,
            boundary,
            controller,
            unit_graph,
            analyzer,
            output_directory,
            build,
            continuation,
            startup,
            roadmap,
            phase,
            target_triple,
            source_path_mappings,
        })
    }
}

pub(super) struct Flags(pub(super) BTreeMap<String, Vec<String>>);

impl Flags {
    pub(super) fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        if args.next().as_deref() != Some("emit") {
            return Err("usage: production-artifacts emit --output-dir ABSOLUTE ...".into());
        }
        let mut values = BTreeMap::<String, Vec<String>>::new();
        while let Some(flag) = args.next() {
            if !flag.starts_with("--") || !KNOWN_FLAGS.contains(&flag.as_str()) {
                return Err(format!("unknown production-artifacts argument `{flag}`"));
            }
            let value = args
                .next()
                .ok_or_else(|| format!("{flag} requires one value"))?;
            if value.starts_with("--") || value.is_empty() || value.len() > 4096 {
                return Err(format!("{flag} has an invalid or unbounded value"));
            }
            values.entry(flag).or_default().push(value);
        }
        Ok(Self(values))
    }

    pub(super) fn one(&mut self, flag: &str) -> Result<String, String> {
        let values = self
            .0
            .remove(flag)
            .ok_or_else(|| format!("missing required {flag}"))?;
        let [value] = values.as_slice() else {
            return Err(format!("{flag} must occur exactly once"));
        };
        Ok(value.clone())
    }

    fn owner_file(&mut self, flag: &str) -> Result<OwnerFile, String> {
        let path = self.absolute_path(flag)?;
        let digest_flag = format!("{flag}-sha256");
        let sha256 = parse_digest(&self.one(&digest_flag)?)?;
        Ok(OwnerFile { path, sha256 })
    }

    fn absolute_path(&mut self, flag: &str) -> Result<PathBuf, String> {
        let value = self.one(flag)?;
        let path = PathBuf::from(&value);
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(format!("{flag} must be an absolute path without `..`"));
        }
        Ok(path)
    }

    fn number<T>(&mut self, flag: &str) -> Result<T, String>
    where
        T: std::str::FromStr + ToString,
    {
        let text = self.one(flag)?;
        let value = text
            .parse::<T>()
            .map_err(|_| format!("{flag} is not an unsigned decimal integer"))?;
        if value.to_string() != text {
            return Err(format!(
                "{flag} is not a canonical unsigned decimal integer"
            ));
        }
        Ok(value)
    }

    pub(super) fn path_map(
        &mut self,
        flag: &str,
        maximum: usize,
    ) -> Result<BTreeMap<String, PathBuf>, String> {
        self.string_map(flag, maximum)?
            .into_iter()
            .map(|(name, value)| {
                let path = PathBuf::from(&value);
                if !path.is_absolute()
                    || path
                        .components()
                        .any(|part| matches!(part, std::path::Component::ParentDir))
                {
                    return Err(format!("{flag} value for `{name}` is not an absolute path"));
                }
                Ok((name, path))
            })
            .collect()
    }

    fn string_map(
        &mut self,
        flag: &str,
        maximum: usize,
    ) -> Result<BTreeMap<String, String>, String> {
        let values = self.0.remove(flag).unwrap_or_default();
        if values.len() > maximum {
            return Err(format!("{flag} exceeds its finite count"));
        }
        let mut result = BTreeMap::new();
        for value in values {
            let (key, item) = value
                .split_once('=')
                .ok_or_else(|| format!("{flag} must be NAME=VALUE"))?;
            if key.is_empty() || item.is_empty() || result.insert(key.into(), item.into()).is_some()
            {
                return Err(format!("{flag} contains an empty or duplicate key"));
            }
        }
        Ok(result)
    }

    pub(super) fn limit_map(
        &mut self,
        flag: &str,
        maximum: usize,
    ) -> Result<BTreeMap<String, ReadOnlyTreeLimits>, String> {
        let raw = self.string_map(flag, maximum)?;
        raw.into_iter()
            .map(|(name, value)| {
                let (entries, bytes) = value
                    .split_once(':')
                    .ok_or_else(|| format!("{flag} must be ID=ENTRIES:BYTES"))?;
                let entries = canonical_number(entries, flag)?;
                let bytes = canonical_number(bytes, flag)?;
                let limits = ReadOnlyTreeLimits::production_input(entries, bytes)
                    .map_err(|error| format!("{flag} for `{name}` is invalid: {error}"))?;
                Ok((name, limits))
            })
            .collect()
    }

    fn cgroup_limits(&mut self, prefix: &str) -> Result<CgroupV2Limits, String> {
        let name = |suffix: &str| format!("--startup-{prefix}-{suffix}");
        Ok(CgroupV2Limits {
            cpu_quota_us: self.number(&name("cpu-quota-us"))?,
            cpu_period_us: self.number(&name("cpu-period-us"))?,
            cpu_burst_us: self.number(&name("cpu-burst-us"))?,
            memory_bytes: self.number(&name("memory-bytes"))?,
            swap_bytes: self.number(&name("swap-bytes"))?,
            tasks: self.number(&name("tasks"))?,
            group_oom_kill: match self.one(&name("group-oom-kill"))?.as_str() {
                "0" => false,
                "1" => true,
                _ => return Err(format!("{} must be 0 or 1", name("group-oom-kill"))),
            },
        })
    }

    fn finish(self) -> Result<(), String> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "unused production-artifacts arguments: {:?}",
                self.0.keys()
            ))
        }
    }
}
