// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reconstruct provider observations from a copied plan and journal records.

use sim_kernel::{Datum, Expr, Symbol};
use sim_lib_server::{FrameEnvelope, FrameKind, ServerFrame};

mod activation_schema;
mod provider_evidence;
mod selection;
mod target;
pub use provider_evidence::{
    RecordedProviderBoundAttestation, VerifiedProviderBoundNativeAcceptance,
    VerifiedServiceStartProviderEvidence,
};
pub(crate) use provider_evidence::{RecordedProviderBoundInputs, verify_recorded_provider_bound};

pub(crate) fn service_start_provider_identity(startup: &[u8], installation: Datum) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("platform", "administrative-service-start-provider-v2"),
        fields: vec![
            (Symbol::new("startup"), Datum::Bytes(startup.to_vec())),
            (Symbol::new("installation"), installation),
        ],
    }
}

fn request_frame(selection: &selection::Selection) -> std::io::Result<ServerFrame> {
    let body = request_datum(selection);
    let mut frame = ServerFrame::new(
        Symbol::qualified("codec", "binary"),
        FrameKind::Request,
        FrameEnvelope {
            role: Some(Symbol::qualified("platform", "system-service-start")),
            ..FrameEnvelope::default()
        },
        sim_codec_binary::encode_frame(&Expr::from(body))
            .map_err(std::io::Error::other)?
            .0,
    );
    frame.msg_id = Some(1);
    Ok(frame)
}

fn request_datum(selection: &selection::Selection) -> Datum {
    crate::boot_data::node(
        "system-service-start-request-v1",
        vec![
            ("plan", selection.fence_datum()),
            ("unit", Datum::String(selection.unit.clone())),
        ],
    )
}
