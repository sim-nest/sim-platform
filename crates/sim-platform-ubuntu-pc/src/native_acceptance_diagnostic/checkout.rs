// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Exact contract for an owned workspace checkout and its output images.
//!
//! A command with a checkout has its input files copied by the administrative
//! owner into the empty payload workspace before the gate opens. The owner then
//! records the exact bytes it wrote and what each declared output path held
//! before the payload ran. At cleanup it records what the payload left, before
//! the workspace is emptied. Writers build these records only through this
//! module and readers validate them only through this module.

#[cfg(any(test, feature = "test-support"))]
use super::node;
use super::{ContentId, Datum, Result, Symbol, exact_node, field, invalid};
use evidence_exec::{CommandSpec, OutputState, RetainedOutputImage};

/// One observed output image.
pub(crate) type OutputImage = RetainedOutputImage;

/// Every declared output of a command, in contract order.
pub(crate) fn declared_outputs(command: &CommandSpec) -> Vec<(String, String)> {
    command
        .outputs()
        .outputs()
        .iter()
        .map(|output| (output.resource.clone(), output.relative_path.clone()))
        .collect()
}

/// Builds `native-workspace-checkout-v1` from the copied contents and the
/// pre-images observed after copying.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn checkout_datum(
    command: &CommandSpec,
    contents: &[ContentId],
    preimages: &[OutputImage],
) -> Datum {
    node(
        "native-workspace-checkout-v1",
        vec![
            (
                "files",
                Datum::Vector(
                    command
                        .checkout()
                        .iter()
                        .zip(contents)
                        .map(|(file, content)| {
                            node(
                                "native-checkout-file-v1",
                                vec![
                                    ("resource", Datum::String(file.resource.clone())),
                                    ("path", Datum::String(file.path.clone())),
                                    ("target", Datum::String(file.target.clone())),
                                    ("content", content_datum(content)),
                                ],
                            )
                        })
                        .collect(),
                ),
            ),
            ("output-preimages", images_datum(command, preimages)),
        ],
    )
}

/// Builds the image vector over every declared output, in contract order.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn images_datum(command: &CommandSpec, images: &[OutputImage]) -> Datum {
    Datum::Vector(
        declared_outputs(command)
            .into_iter()
            .zip(images)
            .map(|((resource, path), image)| {
                node(
                    "native-output-image-v2",
                    vec![
                        ("resource", Datum::String(resource)),
                        ("relative-path", Datum::String(path)),
                        ("observed", image_datum(image)),
                    ],
                )
            })
            .collect(),
    )
}

#[cfg(any(test, feature = "test-support"))]
fn image_datum(image: &OutputImage) -> Datum {
    match image {
        RetainedOutputImage::Absent => {
            Datum::Symbol(Symbol::qualified("output-observation", "absent"))
        }
        RetainedOutputImage::Present => {
            Datum::Symbol(Symbol::qualified("output-observation", "present-unread"))
        }
        RetainedOutputImage::Unobservable => {
            Datum::Symbol(Symbol::qualified("output-observation", "unobservable"))
        }
        RetainedOutputImage::File(id) => content_datum(id),
    }
}

/// Validated checkout facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CheckoutFacts {
    /// Content identity of each copied file, in the command's checkout order.
    pub(crate) contents: Vec<ContentId>,
    /// Pre-image of each declared output, in contract order.
    pub(crate) preimages: Vec<OutputImage>,
}

/// Validates a checkout record exactly against its command.
///
/// Only the owner writes before the gate opens, so each declared output of
/// the working root must hold exactly the copied content when it is a checkout
/// target and nothing otherwise.
///
/// # Errors
/// Refuses a schema difference, a file list that is not exactly the command's
/// checkout, an image list that is not exactly its declared outputs, and any
/// pre-image other than the copied content or absence.
pub(crate) fn validate_workspace_checkout(
    value: &Datum,
    command: &CommandSpec,
) -> Result<CheckoutFacts> {
    let value = exact_node(
        value,
        "native-workspace-checkout-v1",
        &["files", "output-preimages"],
    )?;
    let Datum::Vector(files) = field(value, "files")? else {
        return Err(invalid("workspace checkout files are not a vector"));
    };
    if command.checkout().is_empty() || files.len() != command.checkout().len() {
        return Err(invalid("workspace checkout differs from its command"));
    }
    let mut contents = Vec::with_capacity(files.len());
    for (file, expected) in files.iter().zip(command.checkout()) {
        let file = exact_node(
            file,
            "native-checkout-file-v1",
            &["resource", "path", "target", "content"],
        )?;
        if field(file, "resource")? != &Datum::String(expected.resource.clone())
            || field(file, "path")? != &Datum::String(expected.path.clone())
            || field(file, "target")? != &Datum::String(expected.target.clone())
        {
            return Err(invalid("workspace checkout file differs from its command"));
        }
        contents.push(content(field(file, "content")?)?);
    }
    let preimages = validate_images(field(value, "output-preimages")?, command)?;
    for ((resource, path), image) in declared_outputs(command).iter().zip(&preimages) {
        if resource != command.root().as_str() {
            return Err(invalid(
                "workspace checkout outputs must be in the working root",
            ));
        }
        let copied = command
            .checkout()
            .iter()
            .zip(&contents)
            .find(|(file, _)| &file.target == path)
            .map(|(_, content)| content);
        let expected = copied.map_or(RetainedOutputImage::Absent, |copied| {
            RetainedOutputImage::File(copied.clone())
        });
        if image != &expected {
            return Err(invalid(
                "workspace checkout pre-image is not the copied content or absence",
            ));
        }
    }
    Ok(CheckoutFacts {
        contents,
        preimages,
    })
}

/// Validates an output image vector exactly against a command's contract.
///
/// # Errors
/// Refuses any schema difference or an image list that is not exactly the
/// command's declared outputs in contract order.
pub(crate) fn validate_images(value: &Datum, command: &CommandSpec) -> Result<Vec<OutputImage>> {
    let Datum::Vector(images) = value else {
        return Err(invalid("output images are not a vector"));
    };
    let outputs = declared_outputs(command);
    if images.len() != outputs.len() {
        return Err(invalid("output images differ from the output contract"));
    }
    images
        .iter()
        .zip(outputs)
        .map(|(image, (resource, path))| {
            let image = exact_node(
                image,
                "native-output-image-v2",
                &["resource", "relative-path", "observed"],
            )?;
            if field(image, "resource")? != &Datum::String(resource)
                || field(image, "relative-path")? != &Datum::String(path)
            {
                return Err(invalid("output image differs from the output contract"));
            }
            match field(image, "observed")? {
                Datum::Symbol(symbol)
                    if symbol == &Symbol::qualified("output-observation", "absent") =>
                {
                    Ok(RetainedOutputImage::Absent)
                }
                Datum::Symbol(symbol)
                    if symbol == &Symbol::qualified("output-observation", "present-unread") =>
                {
                    Ok(RetainedOutputImage::Present)
                }
                // An unobservable output proves nothing; no evidence built on
                // it verifies.
                Datum::Symbol(symbol)
                    if symbol == &Symbol::qualified("output-observation", "unobservable") =>
                {
                    Err(invalid("an unobservable output image proves nothing"))
                }
                observed => content(observed).map(RetainedOutputImage::File),
            }
        })
        .collect()
}

/// One output that changed from the copied input to the expected content.
pub(crate) type OutputChange = (String, String, ContentId, ContentId);

/// Derives the output mutation of a completed checkout command.
///
/// Holds only when the command declares at least one `FileContent` output
/// and, for every one of them, the output is a checkout target, its pre-image
/// is the copied content, its post-image is a regular file with exactly the
/// contract's expected content, and that content differs from the pre-image.
/// Returns `None` otherwise: an unchanged, missing, unread or unexpected
/// output is never a mutation.
pub(crate) fn output_mutation(
    command: &CommandSpec,
    checkout: &CheckoutFacts,
    postimages: &[OutputImage],
) -> Option<Vec<OutputChange>> {
    let mut changes = Vec::new();
    for ((output, pre), post) in command
        .outputs()
        .outputs()
        .iter()
        .zip(&checkout.preimages)
        .zip(postimages)
    {
        let OutputState::FileContent(expected) = &output.state else {
            continue;
        };
        let copied = command
            .checkout()
            .iter()
            .zip(&checkout.contents)
            .find(|(file, _)| file.target == output.relative_path)
            .map(|(_, content)| content)?;
        let (RetainedOutputImage::File(pre), RetainedOutputImage::File(post)) = (pre, post) else {
            return None;
        };
        if pre != copied || post != expected || pre == post {
            return None;
        }
        changes.push((
            output.resource.clone(),
            output.relative_path.clone(),
            pre.clone(),
            post.clone(),
        ));
    }
    (!changes.is_empty()).then_some(changes)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn content_datum(id: &ContentId) -> Datum {
    node(
        "content-id-v1",
        vec![
            ("algorithm", Datum::Symbol(id.algorithm.clone())),
            ("digest", Datum::Bytes(id.bytes.to_vec())),
        ],
    )
}

pub(super) fn content(value: &Datum) -> Result<ContentId> {
    let value = exact_node(value, "content-id-v1", &["algorithm", "digest"])?;
    let (Datum::Symbol(algorithm), Datum::Bytes(digest)) =
        (field(value, "algorithm")?, field(value, "digest")?)
    else {
        return Err(invalid("output content identity is malformed"));
    };
    let digest: [u8; 32] = digest
        .as_slice()
        .try_into()
        .map_err(|_| invalid("output content digest width differs"))?;
    if algorithm != &Symbol::qualified("core", "sha256-datum-v1") {
        return Err(invalid("output content algorithm differs"));
    }
    Ok(ContentId::from_bytes(algorithm.clone(), digest))
}

#[cfg(any(test, feature = "test-support"))]
mod tests {
    use super::*;
    use evidence_exec::{OutputContract, OutputExpectation};

    fn command_with(outputs: Vec<OutputExpectation>) -> CommandSpec {
        crate::administrative_installation::test_lifecycle_checkout_job(
            OutputContract::new([0], outputs).unwrap(),
        )
        .1
    }

    fn command() -> CommandSpec {
        command_with(vec![
            OutputExpectation {
                resource: "work".into(),
                relative_path: "result.bin".into(),
                state: OutputState::FileContent(id(b"formatted")),
            },
            OutputExpectation {
                resource: "work".into(),
                relative_path: "absent.bin".into(),
                state: OutputState::Absent,
            },
        ])
    }

    fn id(bytes: &[u8]) -> ContentId {
        Datum::Bytes(bytes.to_vec()).content_id().unwrap()
    }

    fn file(bytes: &[u8]) -> OutputImage {
        RetainedOutputImage::File(id(bytes))
    }

    fn facts(command: &CommandSpec) -> CheckoutFacts {
        let record = checkout_datum(
            command,
            &[id(b"input")],
            &[file(b"input"), RetainedOutputImage::Absent],
        );
        validate_workspace_checkout(&record, command).unwrap()
    }

    #[test]
    fn exact_checkout_record_round_trips() {
        let command = command();
        let facts = facts(&command);
        assert_eq!(facts.contents, vec![id(b"input")]);
        assert_eq!(
            facts.preimages,
            vec![file(b"input"), RetainedOutputImage::Absent]
        );
        let images = images_datum(
            &command,
            &[RetainedOutputImage::Present, RetainedOutputImage::Absent],
        );
        assert_eq!(
            validate_images(&images, &command).unwrap(),
            vec![RetainedOutputImage::Present, RetainedOutputImage::Absent]
        );
    }

    #[test]
    fn an_unobservable_output_image_never_validates() {
        let command = command();
        let images = images_datum(
            &command,
            &[
                RetainedOutputImage::Unobservable,
                RetainedOutputImage::Absent,
            ],
        );
        assert!(validate_images(&images, &command).is_err());
    }

    #[test]
    fn preimages_must_be_the_copied_content_or_absence() {
        let command = command();
        for preimages in [
            [RetainedOutputImage::Absent, RetainedOutputImage::Absent],
            [file(b"other"), RetainedOutputImage::Absent],
            [RetainedOutputImage::Present, RetainedOutputImage::Absent],
            [file(b"input"), file(b"stray")],
        ] {
            let record = checkout_datum(&command, &[id(b"input")], &preimages);
            assert!(validate_workspace_checkout(&record, &command).is_err());
        }
    }

    #[test]
    fn records_that_differ_from_the_command_are_refused() {
        let command = command();
        let Datum::Node { tag, fields } = checkout_datum(
            &command,
            &[id(b"input")],
            &[file(b"input"), RetainedOutputImage::Absent],
        ) else {
            unreachable!()
        };
        let empty_files = Datum::Node {
            tag,
            fields: fields
                .into_iter()
                .map(|(key, value)| {
                    if key == Symbol::new("files") {
                        (key, Datum::Vector(Vec::new()))
                    } else {
                        (key, value)
                    }
                })
                .collect(),
        };
        assert!(validate_workspace_checkout(&empty_files, &command).is_err());
        assert!(validate_images(&Datum::Vector(Vec::new()), &command).is_err());
        let plain = crate::administrative_installation::test_lifecycle_job_with_argument(
            "--version",
            command.outputs().clone(),
        )
        .1;
        let record = checkout_datum(
            &command,
            &[id(b"input")],
            &[file(b"input"), RetainedOutputImage::Absent],
        );
        assert!(validate_workspace_checkout(&record, &plain).is_err());
    }

    #[test]
    fn a_mutation_is_every_file_output_changed_to_its_expected_content() {
        let command = command();
        let facts = facts(&command);
        assert_eq!(
            output_mutation(
                &command,
                &facts,
                &[file(b"formatted"), RetainedOutputImage::Absent]
            ),
            Some(vec![(
                "work".into(),
                "result.bin".into(),
                id(b"input"),
                id(b"formatted")
            )])
        );
        for post in [
            file(b"input"),
            file(b"unexpected"),
            RetainedOutputImage::Absent,
            RetainedOutputImage::Present,
        ] {
            assert_eq!(
                output_mutation(&command, &facts, &[post, RetainedOutputImage::Absent]),
                None
            );
        }
    }

    #[test]
    fn an_already_formatted_input_is_not_a_mutation() {
        let command = command_with(vec![OutputExpectation {
            resource: "work".into(),
            relative_path: "result.bin".into(),
            state: OutputState::FileContent(id(b"input")),
        }]);
        let record = checkout_datum(&command, &[id(b"input")], &[file(b"input")]);
        let facts = validate_workspace_checkout(&record, &command).unwrap();
        assert_eq!(output_mutation(&command, &facts, &[file(b"input")]), None);
    }

    #[test]
    fn a_mutation_needs_a_file_output_that_is_a_checkout_target() {
        let no_file_output = command_with(vec![OutputExpectation {
            resource: "work".into(),
            relative_path: "result.bin".into(),
            state: OutputState::Exists,
        }]);
        let record = checkout_datum(&no_file_output, &[id(b"input")], &[file(b"input")]);
        let facts = validate_workspace_checkout(&record, &no_file_output).unwrap();
        assert_eq!(
            output_mutation(&no_file_output, &facts, &[file(b"formatted")]),
            None
        );
        let untargeted = command_with(vec![OutputExpectation {
            resource: "work".into(),
            relative_path: "other.bin".into(),
            state: OutputState::FileContent(id(b"formatted")),
        }]);
        let record = checkout_datum(&untargeted, &[id(b"input")], &[RetainedOutputImage::Absent]);
        let facts = validate_workspace_checkout(&record, &untargeted).unwrap();
        assert_eq!(
            output_mutation(&untargeted, &facts, &[file(b"formatted")]),
            None
        );
    }
}
