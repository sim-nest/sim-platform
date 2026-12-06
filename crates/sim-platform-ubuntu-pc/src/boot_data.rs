// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Shared strict Datum field access for capsule-owned binary boot inputs.

use sim_kernel::{Datum, Error, Result, Symbol};

/// Compares durable binding data using the kernel's canonical value contract.
/// Binary journal decoding may reorder named fields without changing identity.
/// Invalid canonical data is an error, including when both operands are invalid.
/// This comparison supplies no authority: callers must retain and revalidate
/// their original live owners, invocation and one-shot lifecycle state.
pub(crate) fn same_binding(original: &Datum, supplied: &Datum) -> std::io::Result<bool> {
    let canonical = |value: &Datum| {
        value.canonical_bytes().map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
        })
    };
    Ok(canonical(original)? == canonical(supplied)?)
}

pub(crate) fn node(tag: &str, fields: Vec<(&str, Datum)>) -> Datum {
    Datum::Node {
        tag: Symbol::qualified("local-check", tag),
        fields: fields
            .into_iter()
            .map(|(name, value)| (Symbol::new(name), value))
            .collect(),
    }
}

pub(crate) fn fields<'a>(
    value: &'a Datum,
    name: &str,
    count: usize,
) -> Result<&'a [(Symbol, Datum)]> {
    match value {
        Datum::Node { tag, fields }
            if tag == &Symbol::qualified("local-check", name) && fields.len() == count =>
        {
            Ok(fields)
        }
        _ => Err(invalid("subordinate installation schema differs")),
    }
}

pub(crate) fn field<'a>(fields: &'a [(Symbol, Datum)], name: &str) -> Result<&'a Datum> {
    let name = Symbol::new(name);
    let mut values = fields.iter().filter(|(key, _)| key == &name);
    let (_, value) = values
        .next()
        .ok_or_else(|| invalid("missing installation field"))?;
    if values.next().is_some() {
        return Err(invalid("duplicate installation field"));
    }
    Ok(value)
}

pub(crate) fn string(value: &Datum) -> Result<&str> {
    match value {
        Datum::String(value) => Ok(value),
        _ => Err(invalid("invalid installation string")),
    }
}

pub(crate) fn number(value: &Datum) -> Result<u64> {
    let value = string(value)?;
    let number = value
        .parse::<u64>()
        .map_err(|_| invalid("invalid installation number"))?;
    if number.to_string() != value {
        return Err(invalid("noncanonical installation number"));
    }
    Ok(number)
}

fn invalid(message: &'static str) -> Error {
    Error::HostError(message.into())
}

#[cfg(any(test, feature = "test-support"))]
mod tests;
