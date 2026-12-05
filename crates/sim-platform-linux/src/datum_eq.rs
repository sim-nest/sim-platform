// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The one comparison of a `Datum` built in memory with a `Datum` decoded from
//! a journal, log or evidence file.
//!
//! `Datum`'s derived equality compares a node's fields in declaration order,
//! while the journal storage codec stores them sorted, so a decoded record
//! never equals the freshly built one even when every fact is identical. The
//! canonical encoding (the one behind the content id) orders node fields by
//! name, rejects duplicate field names, and keeps the order of lists and
//! vectors, which is semantic. Comparing canonical encodings therefore ignores
//! the field order of a node and nothing else that this repository's records
//! use (map and set entries are ordered by hash by the encoding; the pinned
//! runtime record contains neither).

use sim_kernel::Datum;

/// Whether two data have the same canonical encoding: equal values, field order
/// of a node ignored, list and vector order significant, and a datum that cannot
/// be canonicalized (a duplicate node field, a duplicate map key) equal to
/// nothing.
#[must_use]
pub fn canonical_datum_eq(left: &Datum, right: &Datum) -> bool {
    match (left.canonical_bytes(), right.canonical_bytes()) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::canonical_datum_eq;
    use sim_kernel::{Datum, Symbol};

    fn node(tag: &str, fields: Vec<(&str, Datum)>) -> Datum {
        Datum::Node {
            tag: Symbol::qualified("test", tag),
            fields: fields
                .into_iter()
                .map(|(name, value)| (Symbol::new(name), value))
                .collect(),
        }
    }

    fn string(text: &str) -> Datum {
        Datum::String(text.into())
    }

    #[test]
    fn node_field_order_is_ignored_at_every_depth() {
        let inner = |a: &str, b: &str| node("inner", vec![("z", string(a)), ("a", string(b))]);
        let left = node("outer", vec![("k", inner("1", "2")), ("b", Datum::Nil)]);
        let right = node("outer", vec![("b", Datum::Nil), ("k", inner("1", "2"))]);
        let reordered_inner = node(
            "outer",
            vec![
                ("b", Datum::Nil),
                (
                    "k",
                    node("inner", vec![("a", string("2")), ("z", string("1"))]),
                ),
            ],
        );
        assert_ne!(left, right, "derived equality sees declaration order");
        assert!(canonical_datum_eq(&left, &right));
        assert!(canonical_datum_eq(&left, &reordered_inner));
    }

    #[test]
    fn everything_else_still_counts() {
        let base = node("n", vec![("a", string("1")), ("b", string("2"))]);
        // A different value, tag, missing or extra field.
        assert!(!canonical_datum_eq(
            &base,
            &node("n", vec![("a", string("1")), ("b", string("3"))])
        ));
        assert!(!canonical_datum_eq(
            &base,
            &node("m", vec![("a", string("1")), ("b", string("2"))])
        ));
        assert!(!canonical_datum_eq(
            &base,
            &node("n", vec![("a", string("1"))])
        ));
        assert!(!canonical_datum_eq(
            &base,
            &node(
                "n",
                vec![("a", string("1")), ("b", string("2")), ("c", Datum::Nil)]
            )
        ));
        // Vector and list order is semantic.
        let ordered = |items: &[&str]| {
            node(
                "v",
                vec![(
                    "items",
                    Datum::Vector(items.iter().map(|i| string(i)).collect()),
                )],
            )
        };
        assert!(canonical_datum_eq(
            &ordered(&["a", "b"]),
            &ordered(&["a", "b"])
        ));
        assert!(!canonical_datum_eq(
            &ordered(&["a", "b"]),
            &ordered(&["b", "a"])
        ));
        // Type and namespace confusions the derived equality separated stay separate.
        let one = |value: Datum| node("t", vec![("v", value)]);
        let pairs = [
            (
                Datum::Vector(vec![string("a")]),
                Datum::List(vec![string("a")]),
            ),
            (
                string("1"),
                Datum::Number(sim_kernel::NumberLiteral {
                    domain: Symbol::new("int"),
                    canonical: "1".into(),
                }),
            ),
            (string("x"), Datum::Bytes(b"x".to_vec())),
            (Datum::Nil, Datum::Vector(Vec::new())),
            (Datum::Nil, string("")),
            (
                Datum::Symbol(Symbol::qualified("a", "b")),
                Datum::Symbol(Symbol::new("a/b")),
            ),
            (
                Datum::Symbol(Symbol::qualified("a/b", "c")),
                Datum::Symbol(Symbol::qualified("a", "b/c")),
            ),
            (Datum::Bool(true), string("true")),
        ];
        for (left, right) in pairs {
            assert!(
                !canonical_datum_eq(&one(left.clone()), &one(right.clone())),
                "{left:?} vs {right:?}"
            );
        }
        // A tag in another namespace is another tag.
        let namespaced = |namespace: &str| Datum::Node {
            tag: Symbol::qualified(namespace, "n"),
            fields: Vec::new(),
        };
        assert!(!canonical_datum_eq(&namespaced("a"), &namespaced("b")));
        // A duplicate field cannot be canonicalized: it equals nothing, itself included.
        let duplicate = node("n", vec![("a", string("1")), ("a", string("1"))]);
        assert!(!canonical_datum_eq(&duplicate, &duplicate));
        assert!(!canonical_datum_eq(
            &duplicate,
            &node("n", vec![("a", string("1"))])
        ));
    }
}
