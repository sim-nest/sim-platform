// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exact contract for the record of one native payload-domain stop.
//!
//! The native path stops a payload by one `cgroup.kill` write, which the kernel
//! delivers as SIGKILL to the whole selected subtree. There is no TERM phase to
//! escalate from. "Signal escalation bounded" therefore means: exactly one kill
//! request, against a target that excludes the stopping owner and every
//! ancestor of it, completed (child reaped, domain empty) within a finite bound
//! no larger than [`MAX_STOP_BOUND_NANOSECONDS`]. The record's `target-group`
//! is the kernel identity of the killed domain, observed in the check that
//! gated the write; verifiers bind it to the domain later observed empty.

use super::{Datum, Result, exact_node, field, invalid};

/// Largest stop bound the contract admits as "bounded".
pub(crate) const MAX_STOP_BOUND_NANOSECONDS: u128 = 5_000_000_000;

const FIELDS: [&str; 7] = [
    "mechanism",
    "request-attempts",
    "bound-nanoseconds",
    "elapsed-nanoseconds",
    "target-domain",
    "target-group",
    "owner-domain",
];

/// Validated facts of one `native-stop-record-v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StopRecordFacts {
    pub(crate) bound_nanoseconds: u128,
    pub(crate) elapsed_nanoseconds: u128,
    pub(crate) target_domain: String,
    pub(crate) target_group: Datum,
    pub(crate) owner_domain: String,
}

/// Validates one stop record exactly and returns its typed facts.
///
/// # Errors
/// Refuses any schema difference, a mechanism other than `cgroup-kill`, a
/// request count other than one, a non-canonical, zero or oversized bound, an
/// elapsed time beyond the bound, and a target that is the root, the owner, or
/// an ancestor of the owner.
pub(crate) fn validate_stop_record(value: &Datum) -> Result<StopRecordFacts> {
    let record = exact_node(value, "native-stop-record-v1", &FIELDS)?;
    if text(record, "mechanism")? != "cgroup-kill" {
        return Err(invalid("native stop mechanism is not one cgroup kill"));
    }
    if decimal(record, "request-attempts")? != 1 {
        return Err(invalid("native stop was not exactly one kill request"));
    }
    let bound_nanoseconds = decimal(record, "bound-nanoseconds")?;
    let elapsed_nanoseconds = decimal(record, "elapsed-nanoseconds")?;
    if bound_nanoseconds == 0 || bound_nanoseconds > MAX_STOP_BOUND_NANOSECONDS {
        return Err(invalid("native stop bound is not finite and small"));
    }
    if elapsed_nanoseconds > bound_nanoseconds {
        return Err(invalid("native stop exceeded its bound"));
    }
    let target_domain = cgroup_path(record, "target-domain")?;
    let target_group = exact_node(
        field(record, "target-group")?,
        "native-object-correlation-v1",
        &["device", "inode"],
    )?;
    decimal(target_group, "device")?;
    decimal(target_group, "inode")?;
    let target_group = target_group.clone();
    let owner_domain = cgroup_path(record, "owner-domain")?;
    if target_domain == "/"
        || target_domain == owner_domain
        || owner_domain
            .strip_prefix(target_domain.as_str())
            .is_some_and(|suffix| suffix.starts_with('/'))
    {
        return Err(invalid("native stop target contains its owner"));
    }
    Ok(StopRecordFacts {
        bound_nanoseconds,
        elapsed_nanoseconds,
        target_domain,
        target_group,
        owner_domain,
    })
}

fn text<'a>(record: &'a Datum, name: &str) -> Result<&'a str> {
    match field(record, name)? {
        Datum::String(value) => Ok(value.as_str()),
        _ => Err(invalid(format!("native stop {name} is not text"))),
    }
}

fn decimal(record: &Datum, name: &str) -> Result<u128> {
    let value = text(record, name)?;
    let canonical = !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    if !canonical {
        return Err(invalid(format!(
            "native stop {name} is not a canonical decimal"
        )));
    }
    value
        .parse()
        .map_err(|_| invalid(format!("native stop {name} is out of range")))
}

fn cgroup_path(record: &Datum, name: &str) -> Result<String> {
    let value = text(record, name)?;
    let canonical = value.starts_with('/')
        && value.len() <= 2048
        && value.is_ascii()
        && !value.bytes().any(|byte| byte.is_ascii_control())
        && (value == "/"
            || value
                .split('/')
                .skip(1)
                .all(|part| !part.is_empty() && part != "." && part != ".."));
    if !canonical {
        return Err(invalid(format!(
            "native stop {name} is not a canonical cgroup path"
        )));
    }
    Ok(value.to_owned())
}

#[cfg(any(test, feature = "test-support"))]
fn test_stop_record(target: &str, owner: &str, bound: u128, elapsed: u128) -> Datum {
    super::node(
        "native-stop-record-v1",
        vec![
            ("mechanism", Datum::String("cgroup-kill".into())),
            ("request-attempts", Datum::String("1".into())),
            ("bound-nanoseconds", Datum::String(bound.to_string())),
            ("elapsed-nanoseconds", Datum::String(elapsed.to_string())),
            ("target-domain", Datum::String(target.into())),
            (
                "target-group",
                super::node(
                    "native-object-correlation-v1",
                    vec![
                        ("device", Datum::String("30".into())),
                        ("inode", Datum::String("10".into())),
                    ],
                ),
            ),
            ("owner-domain", Datum::String(owner.into())),
        ],
    )
}

#[cfg(any(test, feature = "test-support"))]
mod tests {
    use super::*;
    use sim_kernel::Symbol;

    const TARGET: &str = "/sim.slice/job-1/payload";
    const OWNER: &str = "/system.slice/sim-admin.service/supervisor";

    fn with(name: &str, value: &str) -> Datum {
        let Datum::Node { tag, fields } = test_stop_record(TARGET, OWNER, 500_000_000, 1_000)
        else {
            unreachable!()
        };
        Datum::Node {
            tag,
            fields: fields
                .into_iter()
                .map(|(key, old)| {
                    if key == Symbol::new(name) {
                        (key, Datum::String(value.into()))
                    } else {
                        (key, old)
                    }
                })
                .collect(),
        }
    }

    #[test]
    fn exact_single_kill_within_bound_is_accepted() {
        let facts =
            validate_stop_record(&test_stop_record(TARGET, OWNER, 500_000_000, 499_999_999))
                .unwrap();
        assert_eq!(facts.bound_nanoseconds, 500_000_000);
        assert_eq!(facts.elapsed_nanoseconds, 499_999_999);
        assert_eq!(facts.target_domain, TARGET);
        assert_eq!(facts.owner_domain, OWNER);
    }

    #[test]
    fn escalation_outside_one_bounded_kill_is_refused() {
        for (name, value) in [
            ("mechanism", "sigterm-then-sigkill"),
            ("request-attempts", "2"),
            ("request-attempts", "01"),
            ("bound-nanoseconds", "0"),
            ("bound-nanoseconds", "5000000001"),
            ("elapsed-nanoseconds", "500000001"),
            ("elapsed-nanoseconds", "-1"),
            ("bound-nanoseconds", "0500000000"),
            ("owner-domain", "/system.slice//x"),
            ("owner-domain", "/system.slice/\u{7}"),
            ("target-domain", "/caf\u{e9}"),
        ] {
            assert!(
                validate_stop_record(&with(name, value)).is_err(),
                "{name}={value} was admitted"
            );
        }
    }

    #[test]
    fn target_group_with_a_non_decimal_inode_is_refused() {
        let Datum::Node { tag, fields } = test_stop_record(TARGET, OWNER, 500_000_000, 1) else {
            unreachable!()
        };
        let fields = fields
            .into_iter()
            .map(|(key, old)| {
                if key == Symbol::new("target-group") {
                    (
                        key,
                        super::super::node(
                            "native-object-correlation-v1",
                            vec![
                                ("device", Datum::String("30".into())),
                                ("inode", Datum::String("ten".into())),
                            ],
                        ),
                    )
                } else {
                    (key, old)
                }
            })
            .collect();
        assert!(validate_stop_record(&Datum::Node { tag, fields }).is_err());
    }

    #[test]
    fn elapsed_equal_to_the_bound_is_bounded() {
        assert!(
            validate_stop_record(&test_stop_record(TARGET, OWNER, 500_000_000, 500_000_000))
                .is_ok()
        );
    }

    #[test]
    fn non_text_fields_and_malformed_target_group_are_refused() {
        let Datum::Node { tag, fields } = test_stop_record(TARGET, OWNER, 500_000_000, 1) else {
            unreachable!()
        };
        for replaced in ["request-attempts", "target-group", "owner-domain"] {
            let fields = fields
                .iter()
                .cloned()
                .map(|(key, old)| {
                    if key == Symbol::new(replaced) {
                        (key, Datum::Bool(true))
                    } else {
                        (key, old)
                    }
                })
                .collect();
            assert!(
                validate_stop_record(&Datum::Node {
                    tag: tag.clone(),
                    fields
                })
                .is_err(),
                "{replaced} as bool was admitted"
            );
        }
    }

    #[test]
    fn target_containing_the_owner_is_refused() {
        for (target, owner) in [
            ("/", OWNER),
            (OWNER, OWNER),
            ("/system.slice", OWNER),
            ("/system.slice/sim-admin.service", OWNER),
            ("/sim.slice/../system.slice", OWNER),
            ("relative/path", OWNER),
        ] {
            assert!(
                validate_stop_record(&test_stop_record(target, owner, 500_000_000, 1)).is_err(),
                "{target} over {owner} was admitted"
            );
        }
        assert!(
            validate_stop_record(&test_stop_record(
                "/system.slice/sim-admin",
                "/system.slice/sim-admin.service",
                500_000_000,
                1
            ))
            .is_ok(),
            "a sibling sharing a name prefix is not an ancestor"
        );
    }

    #[test]
    fn schema_differences_are_refused() {
        let Datum::Node { tag, mut fields } = test_stop_record(TARGET, OWNER, 500_000_000, 1)
        else {
            unreachable!()
        };
        fields.pop();
        assert!(validate_stop_record(&Datum::Node { tag, fields }).is_err());
    }
}
