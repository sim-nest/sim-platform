// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Construction of exact measured-image, source and preparation bindings.

use super::{
    AcceptanceInputs, ContentId, Datum, NativeAcceptanceClass, Result, Symbol, VerifiedNativeJob,
    VerifiedOperationLocalSpecimenBinding, VerifiedSnapshot, exact_fields, field, id_datum,
    project_verified_lifecycle_records,
};
pub(crate) fn specimen_binding(
    class: NativeAcceptanceClass,
    inputs: &AcceptanceInputs<'_>,
) -> Result<VerifiedOperationLocalSpecimenBinding> {
    let measured_images_datum = measured_images(inputs.startup)?;
    let preparation_datum = preparation_binding(inputs.operation, inputs.startup)?;
    let source_datum = source_binding(inputs.installed)?;
    let measured_images = measured_images_datum.content_id()?;
    let installed_images = installed_image_projection(&measured_images_datum)?.content_id()?;
    let source = source_datum.content_id()?;
    let preparation = preparation_datum.content_id()?;
    let native_inputs = inputs.installed.native_inputs.content_id()?;
    let canonical = binding_datum(
        class,
        inputs.installed,
        &native_inputs,
        &measured_images_datum,
        &source_datum,
        &preparation_datum,
    );
    let identity = canonical.content_id()?;
    Ok(VerifiedOperationLocalSpecimenBinding {
        canonical,
        identity,
        measured_images,
        installed_images,
        source,
        preparation,
    })
}

/// The observed guest mount of a pinned runtime: `platform/pinned-guest-runtime-
/// mount-v1` with exactly its nine fields. Five are read (the mount shape); the
/// rest are run-particular and named here so that none is added unseen.
fn closed_guest(guest: &Datum) -> Result<()> {
    const FIELDS: [&str; 9] = [
        "point",
        "mount-id",
        "namespace-id",
        "attributes",
        "propagation",
        "peer-group",
        "master",
        "directory",
        "members",
    ];
    let Datum::Node { tag, fields } = guest else {
        return Err("pinned guest runtime mount node absent".into());
    };
    if tag != &Symbol::qualified("platform", "pinned-guest-runtime-mount-v1")
        || fields.len() != FIELDS.len()
    {
        return Err("pinned guest runtime mount schema differs".into());
    }
    for name in FIELDS {
        field(guest, name)?;
    }
    Ok(())
}

/// The installed image content of one specimen's measured images, without the
/// particulars of one run or role (see `installed_images`).
///
/// Kept: the `sha256` of the administrative and the query image; the entry
/// digest, the `bwrap` digest, the pinned runtime's canonical record, `rid`,
/// `directory` and member digests, and the shape of its guest mount (point,
/// attributes, propagation, peer group, master). Dropped: the device and inode of
/// the installed copies, the runtime's source and guest object identities, the
/// mount and namespace ids, and the payload (`program`, `dependencies`).
pub(super) fn installed_image_projection(images: &Datum) -> Result<Datum> {
    exact_fields(
        images,
        "verified-native-images-v1",
        &["administrative", "query", "entry"],
    )?;
    let measurement = |name: &str| -> Result<Datum> {
        let installed = field(images, name)?;
        exact_fields(
            installed,
            "installed-file-measurement-v1",
            &["device", "inode", "sha256"],
        )?;
        Ok(field(installed, "sha256")?.clone())
    };
    let entry = field(images, "entry")?;
    exact_fields(
        entry,
        "native-prepared-images-v2",
        &["entry", "entry-runtime", "program", "bwrap", "dependencies"],
    )?;
    let runtime = field(entry, "entry-runtime")?;
    let runtime = if matches!(runtime, Datum::Node { .. }) {
        exact_fields(
            runtime,
            "entry-runtime-pinned-v1",
            &[
                "runtime",
                "rid",
                "directory",
                "members",
                "source-directory",
                "source-members",
                "guest",
            ],
        )?;
        // The guest node is held to its closed schema here too, so a field the
        // platform adds later is decided (kept or dropped) instead of vanishing.
        let guest = field(runtime, "guest")?;
        closed_guest(guest)?;
        Datum::Node {
            tag: Symbol::qualified("local-check", "verified-installed-runtime-v1"),
            fields: vec![
                (Symbol::new("runtime"), field(runtime, "runtime")?.clone()),
                (Symbol::new("rid"), field(runtime, "rid")?.clone()),
                (
                    Symbol::new("directory"),
                    field(runtime, "directory")?.clone(),
                ),
                (Symbol::new("members"), field(runtime, "members")?.clone()),
                (Symbol::new("point"), field(guest, "point")?.clone()),
                (
                    Symbol::new("attributes"),
                    field(guest, "attributes")?.clone(),
                ),
                (
                    Symbol::new("propagation"),
                    field(guest, "propagation")?.clone(),
                ),
                (
                    Symbol::new("peer-group"),
                    field(guest, "peer-group")?.clone(),
                ),
                (Symbol::new("master"), field(guest, "master")?.clone()),
            ],
        }
    } else if runtime == &Datum::Symbol(Symbol::qualified("local-check", "entry-runtime-plain-v1"))
    {
        // An explicitly plain image keeps its explicit plain value; nothing else
        // stands in for it.
        runtime.clone()
    } else {
        return Err("entry-runtime is neither plain nor pinned".into());
    };
    Ok(Datum::Node {
        tag: Symbol::qualified("local-check", "verified-installed-images-v1"),
        fields: vec![
            (
                Symbol::new("administrative"),
                measurement("administrative")?,
            ),
            (Symbol::new("query"), measurement("query")?),
            (Symbol::new("entry"), field(entry, "entry")?.clone()),
            (Symbol::new("bwrap"), field(entry, "bwrap")?.clone()),
            (Symbol::new("runtime"), runtime),
        ],
    })
}

fn measured_images(snapshot: &VerifiedSnapshot) -> Result<Datum> {
    let startup = consumed_startup(snapshot)?;
    let installation = field(startup, "installation")?;
    exact_fields(
        installation,
        "administrative-consumed-installation-v1",
        &[
            "configuration",
            "configuration-file",
            "image",
            "query-image",
        ],
    )?;
    let native = native_preparation(snapshot)?;
    validate_native_preparation(native)?;
    Ok(Datum::Node {
        tag: Symbol::qualified("local-check", "verified-native-images-v1"),
        fields: vec![
            (
                Symbol::new("administrative"),
                field(installation, "image")?.clone(),
            ),
            (
                Symbol::new("query"),
                field(installation, "query-image")?.clone(),
            ),
            (Symbol::new("entry"), field(native, "entry-image")?.clone()),
        ],
    })
}

fn consumed_startup(snapshot: &VerifiedSnapshot) -> Result<&Datum> {
    let startup = first_payload(snapshot)?;
    let startup = if matches!(startup, Datum::Node { tag, .. }
        if tag == &Symbol::qualified("local-check", "administrative-consumed-startup-v2"))
    {
        exact_fields(
            startup,
            "administrative-consumed-startup-v2",
            &["startup", "job"],
        )?;
        field(startup, "startup")?
    } else {
        startup
    };
    exact_fields(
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
    Ok(startup)
}

fn preparation_binding(operation: &VerifiedSnapshot, startup: &VerifiedSnapshot) -> Result<Datum> {
    let records = project_verified_lifecycle_records(operation)?;
    if records.len() != 1 {
        return Err("native specimen does not contain exactly one lifecycle".into());
    }
    let record = records
        .values()
        .next()
        .ok_or("native specimen lifecycle absent")?;
    let lifecycle_preparation = match record.preparations() {
        [] => Datum::Nil,
        [preparation] => preparation.canonical_datum(),
        _ => return Err("native specimen contains ambiguous lifecycle preparations".into()),
    };
    let native = native_preparation(startup)?;
    validate_native_preparation(native)?;
    Ok(Datum::Node {
        tag: Symbol::qualified("local-check", "verified-native-preparation-v1"),
        fields: vec![
            (Symbol::new("entry"), native.clone()),
            (Symbol::new("lifecycle"), lifecycle_preparation),
            (
                Symbol::new("operation-head"),
                id_datum(
                    &operation
                        .head()
                        .ok_or("native operation head absent")?
                        .entry,
                ),
            ),
        ],
    })
}

/// Borrows the durable native preparation of a startup journal: the
/// `administrative-entry-observed` payload, or, when the owner refused inside
/// acknowledgement, the preparation its `v2` abandonment record retains.
pub(in crate::native_acceptance_verifier) fn native_preparation(
    snapshot: &VerifiedSnapshot,
) -> Result<&Datum> {
    let entry = snapshot
        .entries()
        .get(physical(snapshot, 14)?)
        .ok_or("native startup entry absent")?;
    if entry.kind == Symbol::qualified("local-check", "administrative-entry-observed") {
        return payload(snapshot, 14);
    }
    if entry.kind
        != Symbol::qualified(
            "local-check",
            "administrative-preparation-abandonment-intent",
        )
    {
        return Err("native startup preparation row differs".into());
    }
    let abandonment = payload(snapshot, 14)?;
    exact_fields(
        abandonment,
        "native-preparation-abandonment-intent-v1",
        &["destination", "failure"],
    )?;
    let failure = field(abandonment, "failure")?;
    exact_fields(
        failure,
        "native-preparation-abandonment-v2",
        &[
            "cause",
            "owner-refusal",
            "acknowledgement-owner",
            "preparation",
            "payload-release-attempted",
            "completion-qualified",
        ],
    )?;
    Ok(field(failure, "preparation")?)
}

fn validate_native_preparation(native: &Datum) -> Result<()> {
    crate::native_acceptance_diagnostic::native_entry_preparation(native)?;
    if field(native, "m5-qualified")? != &Datum::Bool(false) {
        return Err("native specimen preparation claims M5 qualification".into());
    }
    Ok(())
}

fn source_binding(installed: &VerifiedNativeJob) -> Result<Datum> {
    exact_fields(
        &installed.native_inputs,
        "verified-installed-native-job-v1",
        &[
            "installed-job",
            "command",
            "request",
            "intended-result",
            "bwrap",
            "prlimit",
            "program",
            "sources",
            "journal",
            "workload-uid",
            "lease-ms",
            "mode",
            "roadmap-profile",
            "roadmap-journal",
            "durable-lease",
            "content-pins",
        ],
    )?;
    Ok(Datum::Node {
        tag: Symbol::qualified("local-check", "verified-native-source-v1"),
        fields: vec![
            (Symbol::new("request"), installed.request.canonical_datum()),
            (
                Symbol::new("sources"),
                field(&installed.native_inputs, "sources")?.clone(),
            ),
        ],
    })
}

fn first_payload(snapshot: &VerifiedSnapshot) -> Result<&Datum> {
    payload(snapshot, 0)
}

/// Borrows the one payload of the startup journal entry at `index`,
/// requiring that entry to be of `kind`.
pub(in crate::native_acceptance_verifier) fn payload_of_kind<'a>(
    snapshot: &'a VerifiedSnapshot,
    index: usize,
    kind: &str,
) -> Result<&'a Datum> {
    let physical = physical(snapshot, index)?;
    let entry = snapshot
        .entries()
        .get(physical)
        .ok_or("native startup entry absent")?;
    if entry.kind != Symbol::qualified("local-check", kind) {
        return Err("native startup entry kind differs from its fixed position".into());
    }
    payload_at(snapshot, physical)
}

/// The physical position of the row at uncontrolled position `index`.
fn physical(snapshot: &VerifiedSnapshot, index: usize) -> Result<usize> {
    Ok(crate::native_acceptance_diagnostic::startup_physical_index(
        snapshot, index,
    )?)
}

/// Borrows the one payload of the startup row at uncontrolled position
/// `index` (installed controller rows never shift it).
fn payload(snapshot: &VerifiedSnapshot, index: usize) -> Result<&Datum> {
    payload_at(snapshot, physical(snapshot, index)?)
}

/// Borrows the one payload of the startup row at physical position `physical`.
fn payload_at(snapshot: &VerifiedSnapshot, physical: usize) -> Result<&Datum> {
    let entry = snapshot
        .entries()
        .get(physical)
        .ok_or("native startup entry absent")?;
    let [payload] = entry.payloads.as_slice() else {
        return Err("native startup entry does not contain one payload".into());
    };
    snapshot
        .datum(payload)
        .ok_or_else(|| "native startup input payload absent".into())
}

fn binding_datum(
    class: NativeAcceptanceClass,
    installed: &VerifiedNativeJob,
    native_inputs: &ContentId,
    measured_images: &Datum,
    source: &Datum,
    preparation: &Datum,
) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", "verified-operation-local-binding-v1"),
        fields: vec![
            (
                Symbol::new("role"),
                Datum::Symbol(Symbol::qualified("operation-local-role", class.as_str())),
            ),
            (Symbol::new("installed-job"), id_datum(&installed.identity)),
            (Symbol::new("native-inputs"), id_datum(native_inputs)),
            (Symbol::new("measured-images"), measured_images.clone()),
            (Symbol::new("source"), source.clone()),
            (Symbol::new("preparation"), preparation.clone()),
            (Symbol::new("native-authority"), Datum::Bool(false)),
            (Symbol::new("m5-qualified"), Datum::Bool(false)),
        ],
    }
}

#[cfg(any(test, feature = "test-support"))]
mod tests;
