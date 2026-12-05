// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Complete bounded text containing exact existing codec frames.

use super::Result;
use sim_codec_binary::encode_frame;
use sim_kernel::{Datum, Expr};
use sim_lib_journal::VerifiedSnapshot;
use std::fmt::{self, Write};

struct Output {
    text: String,
    remaining: usize,
}

impl Write for Output {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.remaining = self.remaining.checked_sub(text.len()).ok_or(fmt::Error)?;
        self.text.push_str(text);
        Ok(())
    }
}

impl Output {
    fn frame(&mut self, label: &str, datum: Datum) -> Result<()> {
        let frame = encode_frame(&Expr::from(datum))?.0;
        let required = frame
            .len()
            .checked_mul(2)
            .and_then(|bytes| bytes.checked_add(label.len()))
            .and_then(|bytes| bytes.checked_add(1))
            .ok_or("snapshot output length overflow")?;
        if required > self.remaining {
            return Err("snapshot output bound exceeded".into());
        }
        self.write_str(label)?;
        for byte in frame {
            write!(self, "{byte:02x}")?;
        }
        writeln!(self)?;
        Ok(())
    }
}

pub(super) fn snapshot(snapshot: &VerifiedSnapshot, maximum: usize) -> Result<String> {
    let head = snapshot
        .head()
        .ok_or("snapshot has no committed journal head")?;
    if snapshot.entries().is_empty() {
        return Err("snapshot has no committed journal entries".into());
    }
    let mut output = Output {
        text: String::new(),
        remaining: maximum,
    };
    writeln!(
        output,
        "HISTORICAL_DATA_DIAGNOSTIC native-authority=false m5-qualified=false"
    )?;
    writeln!(
        output,
        "head-sequence={} entries={}",
        head.sequence,
        snapshot.entries().len()
    )?;
    output.frame(
        "head-entry-binary=",
        Datum::Vector(vec![
            Datum::Symbol(head.entry.algorithm.clone()),
            Datum::Bytes(head.entry.bytes.to_vec()),
        ]),
    )?;
    for entry in snapshot.entries() {
        writeln!(output, "entry={}", entry.sequence)?;
        output.frame("entry-binary=", entry.canonical_datum())?;
        for id in &entry.payloads {
            let datum = snapshot.datum(id).ok_or("committed datum missing")?;
            output.frame("payload-binary=", datum.clone())?;
        }
    }
    writeln!(output, "END_HISTORICAL_DATA_DIAGNOSTIC")?;
    Ok(output.text)
}
