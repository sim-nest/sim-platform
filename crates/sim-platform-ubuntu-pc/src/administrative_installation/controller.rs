// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reconstruct the checked build-controller identity and its recorded request frame.

use crate::{boot_data, service_custody::wire::unit_name};
use evidence_exec::LocalCheckRequest;
use sim_codec_binary::{DecodeLimits, decode_located_tree_frame_with_limits, encode_frame};
use sim_kernel::{CodecId, Datum, Expr, Symbol};
use sim_lib_server::{FrameEnvelope, FrameKind, ServerFrame};
use std::{
    io,
    path::{Path, PathBuf},
};

const POLICY_BYTES: usize = 128 * 1024;
struct Selection {
    unit: String,
    uid: u32,
    request: LocalCheckRequest,
}
impl Selection {
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let (_, tree) = decode_located_tree_frame_with_limits(
            CodecId(0),
            bytes,
            DecodeLimits {
                max_frame_bytes: POLICY_BYTES,
                max_string_bytes: 4096,
                max_blob_bytes: 16 * 1024,
                max_table_entries: 256,
                max_expr_nodes: 4096,
                max_depth: 24,
                max_trivia_items: 0,
            },
        )
        .map_err(io::Error::other)?;
        Self::from_datum(&Datum::try_from(tree.expr).map_err(io::Error::other)?)
    }

    fn from_datum(value: &Datum) -> io::Result<Self> {
        let fields = if matches!(value,Datum::Node{tag,..} if *tag == Symbol::qualified("local-check","native-administrative-controller-v1"))
        {
            boot_data::fields(value, "native-administrative-controller-v1", 6)
                .map_err(io::Error::other)?
        } else {
            let fields = boot_data::fields(value, "native-administrative-controller-v2", 7)
                .map_err(io::Error::other)?;
            if boot_data::field(fields, "seat").map_err(io::Error::other)?
                != &Datum::Symbol(Symbol::qualified("native-controller-seat", "build"))
            {
                return Err(io::Error::other(
                    "controller policy selected another supervision seat",
                ));
            }
            fields
        };
        let field = |name| boot_data::field(fields, name).map_err(io::Error::other);
        let text = |name| -> io::Result<&str> {
            boot_data::string(field(name)?).map_err(io::Error::other)
        };
        let unit = text("unit")?.to_owned();
        unit_name(&unit)?;
        let image = PathBuf::from(text("image")?);
        super::controller_selected_path(&image)?;
        let unit_file = PathBuf::from(text("unit-file")?);
        if unit_file != Path::new("/etc/systemd/system").join(&unit) {
            return Err(io::Error::other(
                "controller requires its exact protected system unit file",
            ));
        }
        let id = |name| -> io::Result<u32> {
            u32::try_from(boot_data::number(field(name)?).map_err(io::Error::other)?)
                .map_err(io::Error::other)
        };

        let uid = id("uid")?;
        let gid = id("gid")?;
        if [uid, gid].iter().any(|id| *id == 0 || *id == u32::MAX) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        Ok(Self {
            unit,
            uid,
            request: LocalCheckRequest::from_datum(field("request")?).map_err(io::Error::other)?,
        })
    }
    fn require_request(&self, request: &LocalCheckRequest) -> io::Result<()> {
        if !boot_data::same_binding(&self.request.canonical_datum(), &request.canonical_datum())? {
            return Err(io::Error::other(
                "controller policy names a different installed job",
            ));
        }
        Ok(())
    }
}

pub(crate) fn configured_identity(
    bytes: &[u8],
    request: &LocalCheckRequest,
) -> io::Result<(u32, String)> {
    let selected = Selection::decode(bytes)?;
    selected.require_request(request)?;
    Ok((selected.uid, selected.unit))
}

pub(crate) fn controller_request_frame(request: &LocalCheckRequest) -> io::Result<ServerFrame> {
    let body = boot_data::node(
        "native-controller-stop-v1",
        vec![
            ("request", request.canonical_datum()),
            (
                "reason",
                Datum::String("installed controller requested cancellation".into()),
            ),
        ],
    );
    let mut frame = ServerFrame::new(
        Symbol::qualified("codec", "binary"),
        FrameKind::Request,
        FrameEnvelope {
            role: Some(Symbol::qualified("local-check", "native-controller-stop")),
            ..FrameEnvelope::default()
        },
        encode_frame(&Expr::from(body)).map_err(io::Error::other)?.0,
    );
    frame.msg_id = Some(1);
    Ok(frame)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn test_policy_configuration(request: &LocalCheckRequest, uid: u32) -> Vec<u8> {
    sim_codec_binary::encode_frame(&Expr::from(boot_data::node(
        "native-administrative-controller-v1",
        vec![
            ("unit", Datum::String("sim-nv12-controller.service".into())),
            (
                "unit-file",
                Datum::String("/etc/systemd/system/sim-nv12-controller.service".into()),
            ),
            ("image", Datum::String("/opt/sim/controller/sim".into())),
            ("uid", Datum::String(uid.to_string())),
            ("gid", Datum::String(uid.to_string())),
            ("request", request.canonical_datum()),
        ],
    )))
    .expect("controller policy fixture")
    .0
}
