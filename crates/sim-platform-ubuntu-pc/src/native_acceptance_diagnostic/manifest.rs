// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exact contract for an owner-manifest-bound interpreter command.
//!
//! A command may declare that its interpreter script is one string field of an
//! owner manifest held in a pinned read-only resource. Before execution the
//! administrative owner reads that manifest through its retained view,
//! extracts the field, requires its bytes to equal the script, and records the
//! manifest and script identities. Writers and readers use only this module.

use super::{ContentId, Datum, Result, exact_node, field, invalid, node};
use evidence_exec::{CommandInvocation, CommandSpec};

#[cfg(any(test, feature = "test-support"))]
use evidence_exec::ManifestSelection;

/// Extracts the selected string field from a TOML owner manifest.
///
/// The manifest's `table` must be an array of tables in which exactly one
/// entry has a `name` key equal to `selection.name`; that entry's
/// `selection.field` must be a string.
///
/// # Errors
/// Refuses non-UTF-8 or invalid TOML, a missing or non-array table, zero or
/// several matching entries, and a missing or non-string field.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn extract_manifest_field(
    bytes: &[u8],
    selection: &ManifestSelection,
) -> Result<String> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("owner manifest is not UTF-8"))?;
    let manifest: toml::Table = toml::from_str(text)
        .map_err(|error| invalid(format!("owner manifest is not TOML: {error}")))?;
    let Some(toml::Value::Array(entries)) = manifest.get(&selection.table) else {
        return Err(invalid("owner manifest table is absent or not an array"));
    };
    let mut matches = entries.iter().filter(|entry| {
        entry.get("name").and_then(toml::Value::as_str) == Some(selection.name.as_str())
    });
    let entry = matches
        .next()
        .ok_or_else(|| invalid("owner manifest has no selected entry"))?;
    if matches.next().is_some() {
        return Err(invalid("owner manifest selected entry is ambiguous"));
    }
    entry
        .get(&selection.field)
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid("owner manifest selected field is absent or not text"))
}

/// Exact script bytes of an interpreter command.
pub(crate) fn interpreter_script(command: &CommandSpec) -> Result<&[u8]> {
    match command.invocation() {
        CommandInvocation::Interpreter { script, .. } => Ok(script),
        CommandInvocation::Argv(_) => Err(invalid("manifest command is not an interpreter")),
    }
}

/// Builds `native-manifest-command-v1`.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn manifest_command_datum(
    selection: &ManifestSelection,
    manifest: &ContentId,
    script: &ContentId,
) -> Datum {
    node(
        "native-manifest-command-v1",
        vec![
            ("resource", Datum::String(selection.resource.clone())),
            ("path", Datum::String(selection.path.clone())),
            ("table", Datum::String(selection.table.clone())),
            ("name", Datum::String(selection.name.clone())),
            ("field", Datum::String(selection.field.clone())),
            ("manifest-content", content_datum(manifest)),
            ("script-content", content_datum(script)),
        ],
    )
}

/// Validated manifest-command facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManifestCommandFacts {
    /// Content identity of the whole owner manifest.
    pub(crate) manifest: ContentId,
    /// Content identity of the exact script bytes.
    pub(crate) script: ContentId,
}

/// Validates a manifest-command record exactly against its command.
///
/// # Errors
/// Refuses a schema difference, a selection other than the command's, and a
/// script identity other than the command's interpreter script.
pub(crate) fn validate_manifest_command(
    value: &Datum,
    command: &CommandSpec,
) -> Result<ManifestCommandFacts> {
    let selection = command
        .manifest()
        .ok_or_else(|| invalid("command declares no owner manifest"))?;
    let value = exact_node(
        value,
        "native-manifest-command-v1",
        &[
            "resource",
            "path",
            "table",
            "name",
            "field",
            "manifest-content",
            "script-content",
        ],
    )?;
    for (name, expected) in [
        ("resource", &selection.resource),
        ("path", &selection.path),
        ("table", &selection.table),
        ("name", &selection.name),
        ("field", &selection.field),
    ] {
        if field(value, name)? != &Datum::String(expected.clone()) {
            return Err(invalid("manifest command record differs from its command"));
        }
    }
    let script = super::checkout::content(field(value, "script-content")?)?;
    if script
        != Datum::Bytes(interpreter_script(command)?.to_vec())
            .content_id()
            .map_err(|error| invalid(error.to_string()))?
    {
        return Err(invalid("manifest command script differs from its command"));
    }
    Ok(ManifestCommandFacts {
        manifest: super::checkout::content(field(value, "manifest-content")?)?,
        script,
    })
}

/// The four owner gates a validation command must run.
pub(crate) const OWNER_GATES: [&str; 4] = [
    "cargo fmt --check",
    "cargo test",
    "cargo clippy",
    "cargo doc",
];

/// Flags a gate may carry; anything else (including `--help`, `--no-run` or
/// any free-form argument) could let a gate succeed without checking.
const GATE_FLAGS: [&str; 6] = [
    "--workspace",
    "--all",
    "--all-targets",
    "--offline",
    "--locked",
    "--all-features",
];

/// Whether `script` is exactly `G1 && G2 && G3 && G4`: each of the four
/// owner gates exactly once, joined only by ` && `, each with only allowed
/// flags (clippy may end with `-- -D warnings`). Under `&&`, a successful exit
/// of this exact script proves every gate ran and passed (Codex C2 H2).
///
/// # Errors
/// Refuses any other shape: a missing, repeated or unknown command, another
/// separator, substitution, redirection, or any other argument.
pub(crate) fn validate_owner_gates_script(script: &[u8]) -> Result<()> {
    let refuse = || invalid("validation command is not exactly the four owner gates");
    let text = std::str::from_utf8(script).map_err(|_| refuse())?;
    let segments = text.split(" && ").collect::<Vec<_>>();
    if segments.len() != OWNER_GATES.len() {
        return Err(refuse());
    }
    let mut seen = [false; 4];
    for segment in segments {
        let (index, rest) = OWNER_GATES
            .iter()
            .enumerate()
            .find_map(|(index, gate)| {
                if segment == *gate {
                    Some((index, ""))
                } else {
                    segment
                        .strip_prefix(gate)
                        .and_then(|rest| rest.strip_prefix(' '))
                        .map(|rest| (index, rest))
                }
            })
            .ok_or_else(refuse)?;
        if std::mem::replace(&mut seen[index], true) {
            return Err(refuse());
        }
        let rest = if OWNER_GATES[index] == "cargo clippy" {
            rest.strip_suffix("-- -D warnings")
                .map_or(rest, str::trim_end)
        } else {
            rest
        };
        let mut flags = rest
            .split(' ')
            .filter(|flag| !flag.is_empty())
            .collect::<Vec<_>>();
        let count = flags.len();
        flags.sort_unstable();
        flags.dedup();
        if flags.len() != count || flags.iter().any(|flag| !GATE_FLAGS.contains(flag)) {
            return Err(refuse());
        }
        if rest.contains("  ") || rest.starts_with(' ') {
            return Err(refuse());
        }
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
mod gates_tests {
    use super::validate_owner_gates_script as gates;

    #[test]
    fn exactly_the_four_owner_gates_prove_reachability() {
        for honest in [
            "cargo fmt --check && cargo test --workspace && cargo clippy --workspace -- -D warnings && cargo doc --workspace",
            "cargo doc && cargo clippy && cargo test && cargo fmt --check",
            "cargo fmt --check --all && cargo test --workspace --offline --locked && cargo clippy --all-targets -- -D warnings && cargo doc --workspace --offline",
        ] {
            assert!(gates(honest.as_bytes()).is_ok(), "{honest}");
        }
        let full = "cargo fmt --check && cargo test --workspace && cargo clippy --workspace -- -D warnings && cargo doc --workspace";
        let mut mutants = vec![
            "true".to_owned(),
            "cargo test --workspace".to_owned(),
            full.replace(" && cargo doc --workspace", ""),
            full.replace("cargo doc --workspace", "cargo test --workspace"),
            full.replace(" && cargo doc", " ; cargo doc"),
            full.replace(" && cargo doc", " || cargo doc"),
            full.replace("cargo test --workspace", "cargo test --workspace --help"),
            full.replace("cargo test --workspace", "cargo test --no-run"),
            full.replace("cargo fmt --check", "cargo fmt"),
            full.replace("cargo doc --workspace", "cargo doc --workspace $(curl x)"),
            full.replace("cargo doc --workspace", "cargo doc --workspace > /dev/null"),
            full.replace(
                "cargo test --workspace",
                "cargo test --workspace --workspace",
            ),
            format!("{full}\n"),
            format!("{full} && true"),
        ];
        for gate in [
            "cargo fmt --check",
            "cargo test",
            "cargo clippy",
            "cargo doc",
        ] {
            mutants.push(full.replace(gate, "echo"));
        }
        for mutant in mutants {
            assert!(gates(mutant.as_bytes()).is_err(), "{mutant}");
        }
    }
}

/// The owner's refusal of a manifest-bound command whose interpreter script is
/// not the selected manifest field.
///
/// This is the one typed cause the native owner records for a refused owner
/// command. Installation admits no interpreter command without an owner
/// manifest, so an installed script that differs from its field is the one
/// remaining way a check could run bytes other than the owner's command.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(any(test, feature = "test-support"))]
pub(crate) struct ManifestRefusal {
    selection: ManifestSelection,
    manifest: ContentId,
    field: ContentId,
    script: ContentId,
}

#[cfg(any(test, feature = "test-support"))]
impl ManifestRefusal {
    /// Types the mismatch of `field` and `script` read from `manifest`.
    ///
    /// # Errors
    /// Refuses equal bytes, which are no refusal, and noncanonical identities.
    pub(crate) fn mismatch(
        selection: &ManifestSelection,
        manifest: &[u8],
        field: &[u8],
        script: &[u8],
    ) -> Result<Self> {
        if field == script {
            return Err(invalid("manifest command script equals its field"));
        }
        let id = |bytes: &[u8]| {
            Datum::Bytes(bytes.to_vec())
                .content_id()
                .map_err(|error| invalid(error.to_string()))
        };
        Ok(Self {
            selection: selection.clone(),
            manifest: id(manifest)?,
            field: id(field)?,
            script: id(script)?,
        })
    }

    /// Builds `native-owner-refusal-v1`.
    pub(crate) fn datum(&self) -> Datum {
        let selection = &self.selection;
        node(
            "native-owner-refusal-v1",
            vec![
                ("kind", Datum::String(MANIFEST_SCRIPT_MISMATCH.into())),
                ("resource", Datum::String(selection.resource.clone())),
                ("path", Datum::String(selection.path.clone())),
                ("table", Datum::String(selection.table.clone())),
                ("name", Datum::String(selection.name.clone())),
                ("field", Datum::String(selection.field.clone())),
                ("manifest-content", content_datum(&self.manifest)),
                ("field-content", content_datum(&self.field)),
                ("script-content", content_datum(&self.script)),
            ],
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl std::fmt::Display for ManifestRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "manifest command script differs from the owner manifest field {}.{}",
            self.selection.name, self.selection.field
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl std::error::Error for ManifestRefusal {}

/// Builds `native-owner-refusal-cut-v1`: the observation cut of an
/// owner-refusal specimen, which is its retained refusal, not a journal cut.
pub(crate) fn owner_refusal_cut(prepared: Datum, refusal: Datum) -> Datum {
    node(
        "native-owner-refusal-cut-v1",
        vec![
            ("preparation", prepared),
            ("refusal", refusal),
            ("injected", Datum::Bool(false)),
            ("m5-qualified", Datum::Bool(false)),
        ],
    )
}

/// Kind of the one owner refusal the native owner records.
const MANIFEST_SCRIPT_MISMATCH: &str = "manifest-script-mismatch";

/// Validated owner-refusal facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OwnerRefusalFacts {
    /// Content identity of the whole owner manifest the owner read.
    pub(crate) manifest: ContentId,
    /// Content identity of the selected field's bytes in that manifest.
    pub(crate) field: ContentId,
    /// Content identity of the refused command's script bytes.
    pub(crate) script: ContentId,
}

/// Validates an owner refusal exactly against its command.
///
/// The recorded kind is not trusted: the script identity is recomputed from
/// the command, the selection must be the command's own, and the field must
/// differ from the script.
///
/// # Errors
/// Refuses a schema or kind difference, a selection other than the command's,
/// a script other than the command's interpreter script, and equal field and
/// script identities.
pub(crate) fn validate_owner_refusal(
    value: &Datum,
    command: &CommandSpec,
) -> Result<OwnerRefusalFacts> {
    let selection = command
        .manifest()
        .ok_or_else(|| invalid("refused command declares no owner manifest"))?;
    let value = exact_node(
        value,
        "native-owner-refusal-v1",
        &[
            "kind",
            "resource",
            "path",
            "table",
            "name",
            "field",
            "manifest-content",
            "field-content",
            "script-content",
        ],
    )?;
    if field(value, "kind")? != &Datum::String(MANIFEST_SCRIPT_MISMATCH.into()) {
        return Err(invalid("owner refusal kind differs"));
    }
    for (name, expected) in [
        ("resource", &selection.resource),
        ("path", &selection.path),
        ("table", &selection.table),
        ("name", &selection.name),
        ("field", &selection.field),
    ] {
        if field(value, name)? != &Datum::String(expected.clone()) {
            return Err(invalid("owner refusal selection differs from its command"));
        }
    }
    let script = super::checkout::content(field(value, "script-content")?)?;
    if script
        != Datum::Bytes(interpreter_script(command)?.to_vec())
            .content_id()
            .map_err(|error| invalid(error.to_string()))?
    {
        return Err(invalid("owner refusal script differs from its command"));
    }
    let field_content = super::checkout::content(field(value, "field-content")?)?;
    if field_content == script {
        return Err(invalid("owner refusal field equals the refused script"));
    }
    Ok(OwnerRefusalFacts {
        manifest: super::checkout::content(field(value, "manifest-content")?)?,
        field: field_content,
        script,
    })
}

#[cfg(any(test, feature = "test-support"))]
fn content_datum(id: &ContentId) -> Datum {
    super::checkout::content_datum(id)
}

#[cfg(any(test, feature = "test-support"))]
mod tests {
    use super::*;

    const MANIFEST: &str = r#"
[[repo]]
name = "sim-kernel"
validation_command = "cargo fmt --all --check && cargo test"
docs_command = "cargo doc --no-deps"

[[repo]]
name = "sim-other"
validation_command = "true"
"#;

    fn selection(name: &str, field: &str) -> ManifestSelection {
        ManifestSelection {
            resource: "manifest".into(),
            path: "repos.toml".into(),
            table: "repo".into(),
            name: name.into(),
            field: field.into(),
        }
    }

    #[test]
    fn the_selected_field_is_extracted_exactly() {
        assert_eq!(
            extract_manifest_field(
                MANIFEST.as_bytes(),
                &selection("sim-kernel", "validation_command")
            )
            .unwrap(),
            "cargo fmt --all --check && cargo test"
        );
        assert_eq!(
            extract_manifest_field(
                MANIFEST.as_bytes(),
                &selection("sim-kernel", "docs_command")
            )
            .unwrap(),
            "cargo doc --no-deps"
        );
    }

    #[test]
    fn missing_ambiguous_and_malformed_selections_are_refused() {
        for selection in [
            selection("sim-absent", "validation_command"),
            selection("sim-other", "docs_command"),
            ManifestSelection {
                table: "crate".into(),
                ..selection("sim-kernel", "validation_command")
            },
        ] {
            assert!(extract_manifest_field(MANIFEST.as_bytes(), &selection).is_err());
        }
        let twice =
            format!("{MANIFEST}\n[[repo]]\nname = \"sim-kernel\"\nvalidation_command = \"x\"\n");
        assert!(
            extract_manifest_field(
                twice.as_bytes(),
                &selection("sim-kernel", "validation_command")
            )
            .is_err()
        );
        assert!(
            extract_manifest_field(b"\xff", &selection("sim-kernel", "validation_command"))
                .is_err()
        );
        assert!(
            extract_manifest_field(b"[[repo]", &selection("sim-kernel", "validation_command"))
                .is_err()
        );
    }
}
