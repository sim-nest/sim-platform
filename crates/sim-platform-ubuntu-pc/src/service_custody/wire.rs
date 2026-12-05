// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Grammar of identities stored in observer records.

use std::io;

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn token(value: &str) -> io::Result<()> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || value.bytes().all(|byte| byte == b'0')
    {
        return Err(invalid("invalid service invocation identity"));
    }
    Ok(())
}

pub(crate) fn boot_id(value: &str) -> io::Result<()> {
    if value.len() != 36
        || value.bytes().enumerate().any(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte != b'-'
            } else {
                !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte)
            }
        })
    {
        return Err(invalid("invalid kernel boot identity"));
    }
    token(&value.replace('-', ""))
}

pub(crate) fn unit_name(value: &str) -> io::Result<()> {
    if value.len() > 255
        || value.len() <= 8
        || !value.ends_with(".service")
        || value.starts_with(['-', '.'])
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.@".contains(&byte))
    {
        return Err(invalid("invalid selected service unit"));
    }
    Ok(())
}

pub(crate) fn control_group(value: &str) -> io::Result<()> {
    if !value.starts_with('/')
        || value.len() < 2
        || value.len() > 4096
        || !value.is_ascii()
        || value.contains(['\0', '\n', '\r'])
        || value
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        return Err(invalid("invalid service control group"));
    }
    Ok(())
}
